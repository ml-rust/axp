//! Live Windows Host Compute Service (`hcs`) provider integration test.
//!
//! Runs only when `AXP_HCS_LIVE_REQUIRED=1`, and returns early otherwise. When it runs,
//! every step must pass, so a host where the provider is unavailable fails the test.
//!
//! - `AXP_HCS_LIVE_IMAGE`: root filesystem image file (erofs or ext4) holding
//!   `/bin/sh`, `uname` and `cat`, added to a temporary image store.
//! - `AXP_HCS_LIVE_KIT`: guest kit tar whose `SHA256SUMS` hash is the compiled
//!   `AXP_VM_KIT_SHA256_<ARCH>` or `AXP_HCS_LIVE_KIT_OVERRIDE_SHA256`.

use std::path::PathBuf;

use axp_core::environment::{
    EnvironmentExec, EnvironmentProvider, EnvironmentSpec, EnvironmentTemplate, ImagePullPolicy,
    ProcessOutput, RootfsMode, ShareSpec,
};
use axp_env_hcs::{HcsEnvironmentProvider, HcsProviderConfig};
use axp_env_vm::store::{VmStore, active_kit_sha256};
use tempfile::tempdir;
use tokio::io::AsyncReadExt;

async fn run_exec(
    handle: &dyn axp_core::environment::EnvironmentHandle,
    argv: Vec<String>,
) -> (Option<i32>, String, String) {
    let mut proc = handle
        .spawn(EnvironmentExec {
            argv,
            env: Vec::new(),
            cwd: PathBuf::from("/"),
            tty: false,
            terminal_size: None,
            stdin: false,
            proxy_password: None,
        })
        .await
        .expect("spawn process in hcs environment");

    let (stdout_str, stderr_str) = match proc.output() {
        ProcessOutput::Pipes {
            mut stdout,
            mut stderr,
        } => {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let (r1, r2) = tokio::join!(stdout.read_to_end(&mut out), stderr.read_to_end(&mut err));
            r1.expect("read stdout");
            r2.expect("read stderr");
            (
                String::from_utf8_lossy(&out).into_owned(),
                String::from_utf8_lossy(&err).into_owned(),
            )
        }
        ProcessOutput::Terminal(_) => panic!("expected pipes output"),
    };

    let status = proc.wait().await.expect("wait for process");
    (status.code, stdout_str, stderr_str)
}

#[tokio::test]
async fn hcs_live_environment_lifecycle() {
    if std::env::var("AXP_HCS_LIVE_REQUIRED").as_deref() != Ok("1") {
        return;
    }

    let image_ref = std::env::var("AXP_HCS_LIVE_IMAGE")
        .expect("AXP_HCS_LIVE_IMAGE must be set when AXP_HCS_LIVE_REQUIRED=1");
    let override_sha256 = std::env::var("AXP_HCS_LIVE_KIT_OVERRIDE_SHA256").ok();
    let state_dir = tempdir().expect("create temp state_root");
    let state_root = state_dir.path().to_path_buf();

    let store = VmStore::open(&state_root).expect("open VmStore");
    let image_path = PathBuf::from(&image_ref);
    let stored_image = store
        .add_image(&image_path, true)
        .expect("add live image to VmStore");

    if let Ok(kit_path) = std::env::var("AXP_HCS_LIVE_KIT") {
        let expected_hash =
            active_kit_sha256(override_sha256.as_deref()).expect("resolve active kit sha256");
        store
            .add_kit(PathBuf::from(&kit_path).as_path(), &expected_hash)
            .expect("add live kit to VmStore");
    }

    let provider = HcsEnvironmentProvider::new(HcsProviderConfig {
        state_root: state_root.clone(),
        vm_kit_override_sha256: override_sha256,
        ..HcsProviderConfig::default()
    });

    let template = EnvironmentTemplate {
        name: "hcs-live".to_owned(),
        description: "Live hcs test template".to_owned(),
        provider: "hcs".to_owned(),
        image: stored_image.image_ref.clone(),
        allow_mutable_image: false,
        pull: ImagePullPolicy::Never,
        user: "1000:1000".to_owned(),
        workdir: PathBuf::from("/"),
        rootfs: RootfsMode::Writable,
        cpus: 1,
        memory_bytes: 512 * 1024 * 1024,
        pids: 128,
        disk_bytes: Some(1024 * 1024 * 1024),
        max_capabilities: Vec::new(),
        create_timeout_ms: 60_000,
    };

    let probe = provider.probe(&template).await;
    assert!(
        probe.available,
        "hcs probe must be available: {:?}",
        probe.reason
    );
    assert!(probe.shares_supported, "hcs must support shares");
    assert!(!probe.survives_restart, "hcs must not survive restart");

    let share_dir = tempdir().expect("create temp share dir");
    let ro_dir = share_dir.path().join("ro");
    let rw_dir = share_dir.path().join("rw");
    std::fs::create_dir_all(&ro_dir).unwrap();
    std::fs::create_dir_all(&rw_dir).unwrap();
    std::fs::write(ro_dir.join("hello.txt"), b"from-host-ro").unwrap();

    // A share appears at the same path inside, mapped per RFC 0008 §8: `C:\x\ro` at `/c/x/ro`.
    let guest_path = |dir: &std::path::Path| {
        axp_env_vm::shares::normalize_windows_share_path(&dir.to_string_lossy())
            .expect("map share path")
            .guest_path
    };
    let ro_guest = guest_path(&ro_dir);
    let rw_guest = guest_path(&rw_dir);

    let spec = EnvironmentSpec {
        host_id: "hcs-live-host".to_owned(),
        environment_id: "env_hcs_live_test".to_owned(),
        generation: 1,
        template,
        config_hash: "0".repeat(64),
        host_managed: false,
        owner_session_id: None,
        shares: vec![
            ShareSpec {
                host_path: ro_dir.clone(),
                container_path: ro_dir.clone(),
                writable: false,
                identity_token: String::new(),
            },
            ShareSpec {
                host_path: rw_dir.clone(),
                container_path: rw_dir.clone(),
                writable: true,
                identity_token: String::new(),
            },
        ],
        has_network: false,
        egress_socket_path: None,
        egress_proxy: None,
    };

    let handle = provider
        .create(spec)
        .await
        .expect("create live hcs environment");

    let (code, stdout, _stderr) =
        run_exec(handle.as_ref(), vec!["uname".to_owned(), "-r".to_owned()]).await;
    assert_eq!(code, Some(0));
    assert!(!stdout.trim().is_empty(), "uname -r must be non-empty");

    // Verify read/write share isolation: writing to rw succeeds, writing to ro fails.
    let (rw_code, rw_stdout, rw_stderr) = run_exec(
        handle.as_ref(),
        vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            format!("echo ok > {rw_guest}/out.txt && cat {ro_guest}/hello.txt"),
        ],
    )
    .await;
    assert_eq!(rw_code, Some(0), "share write/read failed: {rw_stderr}");
    assert_eq!(rw_stdout.trim(), "from-host-ro");
    assert_eq!(
        std::fs::read_to_string(rw_dir.join("out.txt"))
            .unwrap()
            .trim(),
        "ok"
    );

    let (ro_code, _ro_stdout, _ro_stderr) = run_exec(
        handle.as_ref(),
        vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            format!("echo fail > {ro_guest}/fail.txt"),
        ],
    )
    .await;
    assert_ne!(ro_code, Some(0), "writing to read-only share must fail");

    handle.remove().await.expect("remove live hcs environment");

    println!("LIVE_HCS_OK");
}
