//! Cost of the four hot JSON-RPC methods through the router, in process and without sockets.
//!
//! Usage: `request_cost [alloc|loop] [N] [method] [version]`
//!
//! - `alloc` (default) sends N requests of each method on a `0.2.0` and a `1.0.0` session and
//!   prints the allocations and allocated bytes per request.
//! - `loop` sends the same requests and prints nothing but a total. Run it under
//!   `perf stat -e instructions`. Pass a method (`axp.index`, `axp.describe`, `state.read`,
//!   `job.start`) and a version (`0.2.0`, `1.0.0`) to measure one pair. Run it twice with
//!   different N and subtract, to remove the start-up cost.
//!
//! N defaults to 2000. The example uses only the public API, so it builds against any version
//! of the crate. The count covers the router call and the read of the response body. It leaves
//! out the build of the request.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use axp_transport::{AppState, ServerPolicy, build_router};
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, header};
use serde_json::{Value, json};
use tower::ServiceExt;

/// Counts allocations while `COUNTING` is set. The flag costs one relaxed load per call.
struct Counting;

static COUNTING: AtomicBool = AtomicBool::new(false);
static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);

fn record(size: usize) {
    if COUNTING.load(Ordering::Relaxed) {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(size as u64, Ordering::Relaxed);
    }
}

#[allow(unsafe_code)]
// SAFETY: every call forwards to `System` with the arguments it received.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record(new_size);
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

type Failure = Box<dyn std::error::Error>;

const METHODS: [&str; 4] = ["axp.index", "axp.describe", "state.read", "job.start"];
const VERSIONS: [&str; 2] = ["0.2.0", "1.0.0"];
const STATE_URI: &str = "state://request-cost/entry";

fn request_of(method: &str, params: &Value) -> Result<Request<Body>, Failure> {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    Ok(Request::builder()
        .method(Method::POST)
        .uri("/")
        .header(header::HOST, "localhost")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))?)
}

async fn call(router: &axum::Router, method: &str, params: &Value) -> Result<Vec<u8>, Failure> {
    let request = request_of(method, params)?;
    let response = router.clone().oneshot(request).await?;
    Ok(to_bytes(response.into_body(), usize::MAX).await?.to_vec())
}

async fn open(
    router: &axum::Router,
    version: &str,
    dir: &str,
) -> Result<(String, String), Failure> {
    let params = json!({
        "protocol_version": version,
        "sandbox_tier": "dev-none",
        "capabilities": ["proc.spawn", "tool:git_diff"],
        "resources": [{ "kind": "workspace", "id": dir }],
    });
    let reply: Value = serde_json::from_slice(&call(router, "session.open", &params).await?)?;
    let field = |name: &str| {
        reply["result"][name]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| format!("session.open on {version} failed: {reply}"))
    };
    Ok((field("session_id")?, field("cap_token")?))
}

fn params_of(method: &str, session: &(String, String)) -> Value {
    let mut params = json!({ "session_id": session.0, "cap_token": session.1 });
    let extra = match method {
        "axp.index" => json!({ "limit": 10 }),
        "axp.describe" => json!({ "name": "git_diff" }),
        "state.read" => json!({ "uri": STATE_URI }),
        _ => json!({ "kind": "command", "command": "true", "dry_run": true }),
    };
    if let (Some(target), Some(extra)) = (params.as_object_mut(), extra.as_object()) {
        target.extend(extra.clone());
    }
    params
}

/// Send one request and fail when the answer is not a success. A cheap error would
/// otherwise pass for a fast request.
async fn checked(router: &axum::Router, method: &str, params: &Value) -> Result<(), Failure> {
    let reply: Value = serde_json::from_slice(&call(router, method, params).await?)?;
    if reply.get("result").is_none() {
        return Err(format!("{method} answered an error: {reply}").into());
    }
    Ok(())
}

async fn run() -> Result<(), Failure> {
    let mut args = std::env::args().skip(1);
    let mode = args.next().unwrap_or_else(|| "alloc".to_owned());
    let count: u64 = match args.next() {
        Some(text) => text.parse()?,
        None => 2000,
    };
    let only_method = args.next();
    let only_version = args.next();
    let print = match mode.as_str() {
        "alloc" => true,
        "loop" => false,
        other => return Err(format!("unknown mode `{other}`: use alloc or loop").into()),
    };

    let dir = std::env::temp_dir().join("axp-request-cost");
    std::fs::create_dir_all(&dir)?;
    let dir = dir.to_string_lossy().into_owned();

    let policy = ServerPolicy::default()
        .with_allow_dev_none(true)
        .with_default_workspace_empty();
    let state = AppState::new().try_with_policy(policy)?;
    state
        .runtime
        .state()
        .set(STATE_URI, "application/json", json!({ "value": 1 }));
    let router = build_router(state);

    for version in VERSIONS {
        if only_version.as_deref().is_some_and(|only| only != version) {
            continue;
        }
        let session = open(&router, version, &dir).await?;
        for method in METHODS {
            if only_method.as_deref().is_some_and(|only| only != method) {
                continue;
            }
            let params = params_of(method, &session);
            // Warm the lazy state of the runtime before the count starts.
            for _ in 0..3 {
                checked(&router, method, &params).await?;
            }
            ALLOCS.store(0, Ordering::Relaxed);
            BYTES.store(0, Ordering::Relaxed);
            for _ in 0..count {
                let request = request_of(method, &params)?;
                COUNTING.store(print, Ordering::Relaxed);
                let response = router.clone().oneshot(request).await?;
                let bytes = to_bytes(response.into_body(), usize::MAX).await;
                COUNTING.store(false, Ordering::Relaxed);
                bytes?;
            }
            if print {
                let allocs = ALLOCS.load(Ordering::Relaxed);
                let bytes = BYTES.load(Ordering::Relaxed);
                println!(
                    "{version} {method:<13} allocs/request {:>7.1}  bytes/request {:>9.1}",
                    allocs as f64 / count as f64,
                    bytes as f64 / count as f64,
                );
            }
        }
    }
    if !print {
        println!("done: {count} requests per pair");
    }
    Ok(())
}

fn main() -> Result<(), Failure> {
    // One thread, so that no other thread adds to the count.
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(run())
}
