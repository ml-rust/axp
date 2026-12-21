#![allow(deprecated)]
//! Real-HTTP tests for `axp-client` against `axp_transport::serve`.

use std::time::Duration;

use axp_client::{AttachJobOptions, Client, ClientBuilder, Error};
use axp_proto::{
    ApprovalDecision, Capability, DescribeRequest, EnforcementTier, IndexRequest, JobAttachRequest,
    JobEventFrame, JobId, JobPayload, JobRespondRequest, JobStartRequest, JobStartResponse,
    JobStatusProto, JobStatusRequest, LogEventFrame, LogStreamProto, PROTOCOL_VERSION,
    SessionAuditRequest, SessionCloseRequest, SessionDelegateRequest, SessionId,
    SessionOpenRequest, SessionOpenResponse, StateListRequest, StateReadRequest,
};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn decode_base64_str(input: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for byte in input.bytes() {
        if byte == b'=' {
            break;
        }
        let val = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'\n' | b'\r' | b' ' | b'\t' => continue,
            other => panic!("unexpected base64 byte: {other}"),
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    out
}

const MCP_PROVIDER: &str = "mcp_docs";
const MCP_BRIDGE: &str = "axp-mcp-bridge";
const MCP_TOOL: &str = "mcp_search";
const MCP_DESC: &str = "Search documentation with an external MCP bridge";

async fn spawn_server() -> String {
    spawn_server_with_state(
        axp_transport::AppState::new()
            .with_policy(axp_transport::ServerPolicy::default().with_allow_dev_none(true)),
    )
    .await
}

async fn spawn_server_with_state(state: axp_transport::AppState) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axp_transport::serve(listener, state).await;
    });
    format!("http://{addr}")
}

async fn missing_route_client() -> Client {
    let base = spawn_server().await;
    Client::new(format!("{base}/missing")).expect("client")
}

fn mcp_search_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "properties": {
            "query": {"type": "string"}
        },
        "required": ["query"],
        "additionalProperties": false
    })
}

fn mcp_search_state(schema: serde_json::Value) -> axp_transport::AppState {
    axp_transport::AppState::with_mcp_tools(
        MCP_PROVIDER.to_owned(),
        MCP_BRIDGE.to_owned(),
        vec!["call".to_owned()],
        vec![(MCP_TOOL.to_owned(), MCP_DESC.to_owned(), schema)],
    )
    .expect("MCP tool state")
}

fn is_terminal(status: &JobStatusProto) -> bool {
    matches!(
        status,
        JobStatusProto::Exited { .. }
            | JobStatusProto::Killed
            | JobStatusProto::Failed { .. }
            | JobStatusProto::Interrupted
    )
}

async fn wait_for_terminal_job(
    client: &Client,
    session: &SessionOpenResponse,
    started: &JobStartResponse,
) {
    let mut terminal = None;
    for _ in 0..100 {
        let status = client
            .job_status(&JobStatusRequest::new(
                session.session_id.clone(),
                session.cap_token.clone(),
                started.job_id.clone(),
            ))
            .await
            .expect("job status");
        if is_terminal(&status.status) {
            terminal = Some(status);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(terminal.is_some(), "job did not reach a terminal state");
}

struct FinishedCommandJob {
    client: Client,
    session: SessionOpenResponse,
    started: JobStartResponse,
    _workspace: tempfile::TempDir,
}

async fn finished_command_job(command: &str) -> FinishedCommandJob {
    let base = spawn_server().await;
    let client = Client::new(&base).expect("client");
    let dir = tempfile::tempdir().expect("tempdir");
    let workspace = dir.path().to_string_lossy().into_owned();

    let session = client
        .open_session(
            &SessionOpenRequest::v0_2()
                .with_workspace_resource(workspace)
                .with_sandbox_tier(EnforcementTier::DevNone)
                .with_capabilities(vec![Capability("proc.spawn".to_owned())]),
        )
        .await
        .expect("open session");

    let started = client
        .start_job(&JobStartRequest::new(
            session.session_id.clone(),
            session.cap_token.clone(),
            JobPayload::Command {
                command: command.to_owned(),
            },
        ))
        .await
        .expect("start job");

    wait_for_terminal_job(&client, &session, &started).await;
    FinishedCommandJob {
        client,
        session,
        started,
        _workspace: dir,
    }
}

fn finished_command_attach_request(fixture: &FinishedCommandJob) -> JobAttachRequest {
    JobAttachRequest::new(
        fixture.session.session_id.clone(),
        fixture.session.cap_token.clone(),
        fixture.started.job_id.clone(),
    )
    .with_from_offset(0)
}

#[tokio::test(flavor = "multi_thread")]
async fn client_drives_session_job_and_attach_over_real_http() {
    let base = spawn_server().await;
    let client = Client::new(&base).expect("client");
    let dir = tempfile::tempdir().expect("tempdir");
    let workspace = dir.path().to_string_lossy().into_owned();

    let session = client
        .open_session(
            &SessionOpenRequest::v1_0()
                .with_workspace_resource(workspace)
                .with_sandbox_tier(EnforcementTier::DevNone)
                .with_capabilities(vec![
                    Capability("proc.spawn".to_owned()),
                    Capability("tool:git_diff".to_owned()),
                ]),
        )
        .await
        .expect("open session");
    assert_eq!(session.protocol_version.as_deref(), Some("1.0.0"));
    assert_eq!(
        client.session_version(&session.session_id).as_deref(),
        Some("1.0.0")
    );

    let index = client
        .index(&IndexRequest::new(
            session.session_id.clone(),
            session.cap_token.clone(),
        ))
        .await
        .expect("index");
    assert!(
        index.entries.iter().any(|entry| entry.name == "git_diff"),
        "expected git_diff in index"
    );

    let started = client
        .start_job(&JobStartRequest::new(
            session.session_id.clone(),
            session.cap_token.clone(),
            JobPayload::Command {
                command: "printf 'axp-client\\n'".to_owned(),
            },
        ))
        .await
        .expect("start job");

    wait_for_terminal_job(&client, &session, &started).await;

    let legacy_err = client
        .attach_job(
            &JobAttachRequest::new(
                session.session_id.clone(),
                session.cap_token.clone(),
                started.job_id.clone(),
            )
            .with_from_offset(0),
        )
        .await
        .expect_err("format=log attach_job must be rejected on 1.x");
    assert!(matches!(legacy_err, Error::UnsupportedByServer(_)));

    let mut events = client
        .attach_job_events_stream(
            &JobAttachRequest::new(
                session.session_id.clone(),
                session.cap_token.clone(),
                started.job_id.clone(),
            )
            .with_from_offset(0),
        )
        .await
        .expect("attach structured stream");
    let mut output = Vec::new();
    let mut saw_terminal = false;
    while let Some(frame) = events.next_event().await.expect("next_event") {
        match frame {
            JobEventFrame::Log { data, .. } => output.extend_from_slice(&decode_base64_str(&data)),
            JobEventFrame::Terminal {
                status: JobStatusProto::Exited { code: 0 },
                ..
            } => saw_terminal = true,
            _ => {}
        }
    }
    assert!(saw_terminal, "expected Terminal Exited(0) frame");
    assert_eq!(String::from_utf8_lossy(&output), "axp-client\n");

    let audit = client
        .session_audit(&SessionAuditRequest::new(
            session.session_id.clone(),
            session.cap_token.clone(),
        ))
        .await
        .expect("session audit");
    assert!(
        audit
            .events
            .iter()
            .any(|event| matches!(event.kind, axp_proto::SessionAuditEventKind::SessionOpened)),
        "expected session_opened audit event"
    );
    assert!(
        audit.events.iter().any(|event| matches!(
            &event.kind,
            axp_proto::SessionAuditEventKind::JobFinished { job_id, .. } if job_id == &started.job_id
        )),
        "expected job_finished audit event"
    );

    let closed = client
        .close_session(&SessionCloseRequest::new(
            session.session_id.clone(),
            session.cap_token.clone(),
        ))
        .await
        .expect("close session");
    assert!(closed.ok);

    let err = client
        .index(&IndexRequest::new(session.session_id, session.cap_token))
        .await
        .expect_err("closed session should not authorize");
    assert!(matches!(err, Error::Rpc { code: -32004, .. }));
}

#[tokio::test(flavor = "multi_thread")]
async fn client_discovers_and_describes_mcp_mounted_tool_over_real_http() {
    let schema = mcp_search_schema();
    let base = spawn_server_with_state(
        mcp_search_state(schema.clone())
            .with_policy(axp_transport::ServerPolicy::default().with_allow_dev_none(true)),
    )
    .await;
    let client = Client::new(&base).expect("client");
    let dir = tempfile::tempdir().expect("tempdir");
    let workspace = dir.path().to_string_lossy().into_owned();

    let session = client
        .open_session(
            &SessionOpenRequest::v1_0()
                .with_workspace_resource(workspace)
                .with_sandbox_tier(EnforcementTier::DevNone)
                .with_capabilities(vec![Capability(format!("tool:{MCP_TOOL}"))]),
        )
        .await
        .expect("open session");

    let index = client
        .index(&IndexRequest::new(
            session.session_id.clone(),
            session.cap_token.clone(),
        ))
        .await
        .expect("index");
    assert!(
        index
            .entries
            .iter()
            .any(|entry| entry.name == MCP_TOOL && entry.desc == MCP_DESC),
        "expected mounted MCP tool in index, got {:?}",
        index.entries
    );

    let detail = client
        .describe(&DescribeRequest::new(
            session.session_id.clone(),
            session.cap_token.clone(),
            MCP_TOOL,
        ))
        .await
        .expect("describe");
    assert_eq!(detail.signature, "mcp_search(input: object): string");
    assert_eq!(detail.schema, schema);

    let closed = client
        .close_session(&SessionCloseRequest::new(
            session.session_id,
            session.cap_token,
        ))
        .await
        .expect("close session");
    assert!(closed.ok);
}

#[tokio::test(flavor = "multi_thread")]
async fn attach_job_preserves_finite_replay_from_start_cursor() {
    let fixture = finished_command_job("printf 'finite-replay\\n'").await;
    let attach = finished_command_attach_request(&fixture);

    let frames = fixture.client.attach_job(&attach).await.expect("attach");

    let output: Vec<u8> = frames.into_iter().flat_map(|frame| frame.data).collect();
    assert_eq!(String::from_utf8_lossy(&output), "finite-replay\n");
}

#[tokio::test(flavor = "multi_thread")]
async fn attach_stream_uses_last_event_id_cursor() {
    let fixture = finished_command_job("printf 'cursor-replay\\n'").await;
    let attach = finished_command_attach_request(&fixture);

    let frames = fixture.client.attach_job(&attach).await.expect("attach");
    let last_seq = frames.last().expect("at least one frame").seq;

    let mut stream = fixture
        .client
        .attach_job_stream_with_options(
            &attach,
            AttachJobOptions::new().with_last_event_id(last_seq),
        )
        .await
        .expect("attach stream");

    let frame = stream.next_frame().await.expect("next frame");
    assert!(
        frame.is_none(),
        "last event id at tail should suppress replayed frames"
    );

    let gap_err = fixture
        .client
        .attach_job_stream_with_options(
            &attach,
            AttachJobOptions::new().with_last_event_id(1_000_000),
        )
        .await
        .expect_err("cursor past retained tail must return replay_gap");
    assert!(
        matches!(gap_err, Error::Rpc { code: -32005, .. }),
        "expected Error::Rpc(-32005 replay_gap), got {gap_err:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn attach_stream_next_frame_replays_multiple_frames() {
    let fixture =
        finished_command_job("printf 'stream-one\\n'; sleep 0.1; printf 'stream-two\\n'").await;
    let attach = finished_command_attach_request(&fixture);

    let mut stream = fixture
        .client
        .attach_job_stream_with_options(&attach, AttachJobOptions::new())
        .await
        .expect("attach stream");

    let frames = tokio::time::timeout(Duration::from_secs(2), async {
        let mut frames = Vec::new();
        while let Some(frame) = stream.next_frame().await.expect("next frame") {
            frames.push(frame);
        }
        assert!(
            stream.next_frame().await.expect("stream eof").is_none(),
            "stream should stay at EOF after replay is drained"
        );
        frames
    })
    .await
    .expect("attach stream should end");

    assert!(
        frames.len() >= 2,
        "expected at least two replayed frames, got {frames:?}"
    );
    for (expected, frame) in frames.iter().enumerate() {
        assert_eq!(
            frame.seq, expected as u64,
            "replayed seqs must be contiguous"
        );
    }

    let output: Vec<u8> = frames.into_iter().flat_map(|frame| frame.data).collect();
    let output = String::from_utf8_lossy(&output);
    assert!(output.contains("stream-one\n"), "got output: {output:?}");
    assert!(output.contains("stream-two\n"), "got output: {output:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn attach_stream_next_frame_reads_live_running_job() {
    let base = spawn_server().await;
    let client = Client::new(&base).expect("client");
    let dir = tempfile::tempdir().expect("tempdir");
    let workspace = dir.path().to_string_lossy().into_owned();

    let session = client
        .open_session(
            &SessionOpenRequest::v0_2()
                .with_workspace_resource(workspace)
                .with_sandbox_tier(EnforcementTier::DevNone)
                .with_capabilities(vec![Capability("proc.spawn".to_owned())]),
        )
        .await
        .expect("open session");

    let started = client
        .start_job(&JobStartRequest::new(
            session.session_id.clone(),
            session.cap_token.clone(),
            JobPayload::Command {
                command: "printf 'live-one\\n'; sleep 0.2; printf 'live-two\\n'".to_owned(),
            },
        ))
        .await
        .expect("start job");

    let attach = JobAttachRequest::new(
        session.session_id.clone(),
        session.cap_token.clone(),
        started.job_id.clone(),
    )
    .with_from_offset(0);
    let mut stream = client
        .attach_job_stream_with_options(&attach, AttachJobOptions::new())
        .await
        .expect("attach stream");

    let first = tokio::time::timeout(Duration::from_secs(2), stream.next_frame())
        .await
        .expect("first live frame before timeout")
        .expect("first frame")
        .expect("stream should remain open until live output arrives");
    assert_eq!(first.data, b"live-one\n");

    let status = client
        .job_status(&JobStatusRequest::new(
            session.session_id.clone(),
            session.cap_token.clone(),
            started.job_id.clone(),
        ))
        .await
        .expect("job status");
    assert!(
        !is_terminal(&status.status),
        "first live frame should arrive before terminal job status"
    );

    let second = tokio::time::timeout(Duration::from_secs(2), stream.next_frame())
        .await
        .expect("second live frame before timeout")
        .expect("second frame")
        .expect("stream should remain open until live output arrives");
    assert_eq!(second.data, b"live-two\n");
    assert!(
        first.seq < second.seq,
        "live frame seqs must be monotonic: first={}, second={}",
        first.seq,
        second.seq
    );

    wait_for_terminal_job(&client, &session, &started).await;

    assert!(
        tokio::time::timeout(Duration::from_secs(2), stream.next_frame())
            .await
            .expect("stream eof before timeout")
            .expect("stream eof")
            .is_none(),
        "stream should be at EOF after terminal output"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn attach_job_decodes_rpc_error_response() {
    let fixture = finished_command_job("printf 'attach-error\\n'").await;
    let attach = finished_command_attach_request(&fixture);

    let mut wrong_attach = attach;
    wrong_attach.cap_token = "ct_wrong".to_owned();
    let err = fixture
        .client
        .attach_job(&wrong_attach)
        .await
        .expect_err("structured attach should return an RPC error");

    let Error::Rpc { code, .. } = err else {
        panic!("structured attach error should decode to Error::Rpc, got {err:?}");
    };
    assert_eq!(code, -32004);
}

#[tokio::test(flavor = "multi_thread")]
async fn attach_job_returns_http_status_for_non_rpc_not_found_response() {
    let client = missing_route_client().await;

    let err = client
        .attach_job(
            &JobAttachRequest::new(
                SessionId("s_dummy".to_owned()),
                "ct_dummy",
                JobId("j_dummy".to_owned()),
            )
            .with_from_offset(0),
        )
        .await
        .expect_err("non-RPC 404 response");

    assert!(matches!(err, Error::HttpStatus(404)));
}

#[tokio::test(flavor = "multi_thread")]
async fn index_returns_http_status_for_non_rpc_not_found_response() {
    let client = missing_route_client().await;

    let err = client
        .index(&IndexRequest::new(
            SessionId("s_dummy".to_owned()),
            "ct_dummy",
        ))
        .await
        .expect_err("non-RPC 404 response");

    assert!(matches!(err, Error::HttpStatus(404)));
}

#[tokio::test(flavor = "multi_thread")]
async fn rpc_error_response_is_explicit() {
    let base = spawn_server().await;
    let client = Client::new(&base).expect("client");
    let err = client
        .index(&IndexRequest::new(
            axp_proto::SessionId("s_missing".to_owned()),
            "ct_missing",
        ))
        .await
        .expect_err("rpc error");
    assert!(matches!(err, Error::Rpc { code: -32004, .. }));
}

async fn spawn_one_shot_http_server(
    response: Vec<u8>,
) -> (
    String,
    tokio::sync::oneshot::Receiver<String>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let (tx, rx) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut req_buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let n = stream.read(&mut chunk).await.expect("read request");
            if n == 0 {
                break;
            }
            req_buf.extend_from_slice(&chunk[..n]);
            if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let _ = tx.send(String::from_utf8_lossy(&req_buf).into_owned());
        stream.write_all(&response).await.expect("write response");
        stream.flush().await.expect("flush response");
        let _ = stream.shutdown().await;
    });
    (format!("http://{addr}"), rx, handle)
}

#[test]
fn client_rejects_bad_base_urls_for_query_fragment_and_credentials() {
    for bad in [
        "http://127.0.0.1:7300?cap_token=secret",
        "http://127.0.0.1:7300#section",
        "http://alice@127.0.0.1:7300",
        "http://alice:secret@127.0.0.1:7300",
    ] {
        assert!(
            matches!(Client::new(bad), Err(Error::InvalidBaseUrl(_))),
            "Client::new must reject {bad}"
        );
        assert!(
            matches!(ClientBuilder::new(bad), Err(Error::InvalidBaseUrl(_))),
            "ClientBuilder::new must reject {bad}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rpc_decodes_null_id_error_over_real_http() {
    let body =
        br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"invalid request"}}"#;
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut raw = response.into_bytes();
    raw.extend_from_slice(body);

    let (base, _req_rx, server) = spawn_one_shot_http_server(raw).await;
    let client = Client::new(&base).expect("client");
    let err = client
        .index(&IndexRequest::new(SessionId("s_1".to_owned()), "ct_1"))
        .await
        .expect_err("null id JSON-RPC error");
    assert!(
        matches!(err, Error::Rpc { code: -32600, ref message, .. } if message == "invalid request"),
        "expected Error::Rpc(-32600), got {err:?}"
    );
    server.await.expect("server join");
}

#[tokio::test(flavor = "multi_thread")]
async fn attach_rejects_non_sse_content_type_on_200_ok() {
    for (content_type, body) in [
        ("application/json", b"{}".as_slice()),
        ("text/plain", b"not sse".as_slice()),
    ] {
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let mut raw = header.into_bytes();
        raw.extend_from_slice(body);

        let (base, _req_rx, server) = spawn_one_shot_http_server(raw).await;
        let client = Client::new(&base).expect("client");
        let req =
            JobAttachRequest::new(SessionId("s_1".to_owned()), "ct_1", JobId("j_1".to_owned()))
                .with_from_offset(0);
        let err = if content_type == "application/json" {
            client
                .attach_job(&req)
                .await
                .expect_err("non-SSE attach_job must fail")
        } else {
            client
                .attach_job_stream(&req)
                .await
                .expect_err("non-SSE attach_job_stream must fail")
        };
        assert!(
            matches!(err, Error::InvalidRpcResponse(_)),
            "expected InvalidRpcResponse for {content_type}, got {err:?}"
        );
        server.await.expect("server join");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn attach_sends_bearer_auth_and_omits_query_cap_token() {
    let frame = LogEventFrame::new(
        JobId("j_bearer".to_owned()),
        0,
        LogStreamProto::Stdout,
        b"bearer-ok\n".to_vec(),
        42,
    );
    let sse_body = format!(
        "id: 0\ndata: {}\n\n",
        serde_json::to_string(&frame).expect("json")
    );
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        sse_body.len()
    );
    let mut raw = header.into_bytes();
    raw.extend_from_slice(sse_body.as_bytes());

    let (base, req_rx, server) = spawn_one_shot_http_server(raw).await;
    let client = Client::new(&base).expect("client");
    let frames = client
        .attach_job(
            &JobAttachRequest::new(
                SessionId("s_bearer".to_owned()),
                "ct_bearer_secret",
                JobId("j_bearer".to_owned()),
            )
            .with_from_offset(0),
        )
        .await
        .expect("bearer attach");
    assert_eq!(frames, vec![frame]);

    let raw_req = tokio::time::timeout(Duration::from_secs(2), req_rx)
        .await
        .expect("captured request timeout")
        .expect("captured request");
    let request_line = raw_req.lines().next().unwrap_or("");
    assert!(
        request_line.starts_with("POST /job/attach"),
        "unexpected request line: {request_line}"
    );
    assert!(
        !request_line.contains("cap_token"),
        "cap_token must not appear in attach query string: {request_line}"
    );
    assert!(
        raw_req.lines().any(|line| {
            line.split_once(':').is_some_and(|(name, value)| {
                name.eq_ignore_ascii_case("authorization")
                    && value.trim() == "Bearer ct_bearer_secret"
            })
        }),
        "expected Authorization: Bearer header in request:\n{raw_req}"
    );
    server.await.expect("server join");
}

#[tokio::test(flavor = "multi_thread")]
async fn client_negotiates_version_paginates_index_delegates_and_reads_state_over_http() {
    let state = axp_transport::AppState::new()
        .with_policy(axp_transport::ServerPolicy::default().with_allow_dev_none(true));
    state.runtime.state().set(
        "state://project/mesh",
        "application/json",
        serde_json::json!({ "elements": 64 }),
    );
    state.runtime.state().set(
        "state://solver/config",
        "application/json",
        serde_json::json!({ "tol": 1e-5 }),
    );
    let base = spawn_server_with_state(state).await;
    let client = Client::new(&base).expect("client");
    let dir = tempfile::tempdir().expect("tempdir");
    let workspace = dir.path().to_string_lossy().into_owned();

    // 1. Version negotiation (refuse 0.1.0 and incompatible major version 2.0.0; accept 1.0.0).
    let rejected_0_1 = client
        .open_session(
            &SessionOpenRequest::new(workspace.clone(), EnforcementTier::DevNone, Vec::new())
                .with_protocol_version("0.1.0"),
        )
        .await
        .expect_err("legacy 0.1.0 must be rejected");
    assert!(matches!(rejected_0_1, Error::Rpc { code: -32602, .. }));

    let bad_ver = client
        .open_session(
            &SessionOpenRequest::v1_0()
                .with_workspace_resource(workspace.clone())
                .with_sandbox_tier(EnforcementTier::DevNone)
                .with_protocol_version("2.0.0"),
        )
        .await
        .expect_err("major version 2.0.0 must be rejected");
    assert!(matches!(bad_ver, Error::Rpc { code: -32602, .. }));

    let session = client
        .open_session(
            &SessionOpenRequest::v1_0()
                .with_workspace_resource(workspace)
                .with_sandbox_tier(EnforcementTier::DevNone)
                .with_capabilities(vec![
                    Capability("tool:git_diff".to_owned()),
                    Capability("tool:git_log".to_owned()),
                    Capability("tool:read_file".to_owned()),
                ]),
        )
        .await
        .expect("open session");
    assert_eq!(session.protocol_version.as_deref(), Some("1.0.0"));
    assert_eq!(
        client.session_version(&session.session_id).as_deref(),
        Some("1.0.0")
    );

    // 2. Paginated and namespace-filtered axp.index.
    let p1 = client
        .index(
            &IndexRequest::new(session.session_id.clone(), session.cap_token.clone())
                .with_namespace("native")
                .with_limit(2),
        )
        .await
        .expect("index page 1");
    assert_eq!(
        p1.entries
            .iter()
            .map(|e| e.name.as_str())
            .collect::<Vec<_>>(),
        vec!["git_diff", "git_log"]
    );
    assert_eq!(p1.next_cursor.as_deref(), Some("2"));

    let p2 = client
        .index(
            &IndexRequest::new(session.session_id.clone(), session.cap_token.clone())
                .with_namespace("native")
                .with_limit(2)
                .with_cursor(p1.next_cursor.unwrap_or_default()),
        )
        .await
        .expect("index page 2");
    assert_eq!(
        p2.entries
            .iter()
            .map(|e| e.name.as_str())
            .collect::<Vec<_>>(),
        vec!["read_file"]
    );
    assert_eq!(p2.next_cursor, None);

    // 3. session.delegate + attenuated index + state.list/state.read.
    let child = client
        .delegate_session(
            &SessionDelegateRequest::new(session.session_id.clone(), session.cap_token.clone())
                .with_capabilities(vec![Capability("tool:git_diff".to_owned())])
                .with_ttl_secs(120),
        )
        .await
        .expect("delegate session");
    assert_eq!(
        client.session_version(&child.session_id).as_deref(),
        Some("1.0.0")
    );

    let child_index = client
        .index(&IndexRequest::new(
            child.session_id.clone(),
            child.cap_token.clone(),
        ))
        .await
        .expect("child index");
    assert_eq!(
        child_index
            .entries
            .iter()
            .map(|e| e.name.as_str())
            .collect::<Vec<_>>(),
        vec!["git_diff"]
    );

    let states = client
        .list_state(
            &StateListRequest::new(child.session_id.clone(), child.cap_token.clone())
                .with_prefix("state://project/"),
        )
        .await
        .expect("list_state");
    assert_eq!(states.entries.len(), 1);
    assert_eq!(states.entries[0].uri, "state://project/mesh");
    assert_eq!(states.entries[0].revision, 1);

    let read = client
        .read_state(&StateReadRequest::new(
            child.session_id.clone(),
            child.cap_token.clone(),
            "state://project/mesh",
        ))
        .await
        .expect("read_state");
    assert_eq!(read.value, serde_json::json!({ "elements": 64 }));

    let missing = client
        .read_state(&StateReadRequest::new(
            child.session_id.clone(),
            child.cap_token.clone(),
            "state://missing",
        ))
        .await
        .expect_err("missing state must fail");
    assert!(matches!(missing, Error::Rpc { code: -32001, .. }));

    // 4. Closing parent revokes delegated child over HTTP.
    let closed = client
        .close_session(&SessionCloseRequest::new(
            session.session_id,
            session.cap_token,
        ))
        .await
        .expect("close parent");
    assert!(closed.ok);

    let child_revoked = client
        .list_state(&StateListRequest::new(child.session_id, child.cap_token))
        .await
        .expect_err("child must be revoked after parent close");
    assert!(matches!(child_revoked, Error::Rpc { code: -32004, .. }));
}

#[tokio::test(flavor = "multi_thread")]
async fn client_start_job_with_wait_ms_returns_inline_status_over_http() {
    let base = spawn_server().await;
    let client = Client::new(&base).expect("client");
    let dir = tempfile::tempdir().expect("tempdir");
    let workspace = dir.path().to_string_lossy().into_owned();

    let session = client
        .open_session(
            &SessionOpenRequest::v1_0()
                .with_workspace_resource(workspace)
                .with_sandbox_tier(EnforcementTier::DevNone)
                .with_capabilities(vec![Capability("proc.spawn".to_owned())]),
        )
        .await
        .expect("open session");

    let fast = client
        .start_job(
            &JobStartRequest::new(
                session.session_id.clone(),
                session.cap_token.clone(),
                JobPayload::Command {
                    command: "printf 'fast-http\\n'".to_owned(),
                },
            )
            .with_wait_ms(2_000),
        )
        .await
        .expect("start fast job");
    assert_eq!(fast.status, Some(JobStatusProto::Exited { code: 0 }));

    let slow = client
        .start_job(
            &JobStartRequest::new(
                session.session_id.clone(),
                session.cap_token.clone(),
                JobPayload::Command {
                    command: "sleep 1".to_owned(),
                },
            )
            .with_wait_ms(10),
        )
        .await
        .expect("start slow job");
    assert_eq!(slow.status, None);

    let _ = client
        .close_session(&SessionCloseRequest::new(
            session.session_id,
            session.cap_token,
        ))
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn client_query_filters_index_and_describe_batch_works_over_http() {
    let base = spawn_server().await;
    let client = Client::new(&base).expect("client");
    let dir = tempfile::tempdir().expect("tempdir");
    let workspace = dir.path().to_string_lossy().into_owned();

    let session = client
        .open_session(
            &SessionOpenRequest::v1_0()
                .with_workspace_resource(workspace)
                .with_sandbox_tier(EnforcementTier::DevNone)
                .with_capabilities(vec![
                    Capability("tool:git_diff".to_owned()),
                    Capability("tool:git_log".to_owned()),
                    Capability("tool:read_file".to_owned()),
                ]),
        )
        .await
        .expect("open session");

    let filtered = client
        .index(
            &IndexRequest::new(session.session_id.clone(), session.cap_token.clone())
                .with_query("GIT"),
        )
        .await
        .expect("filtered index");
    assert_eq!(
        filtered
            .entries
            .iter()
            .map(|e| e.name.as_str())
            .collect::<Vec<_>>(),
        vec!["git_diff", "git_log"]
    );

    let batch = client
        .describe_batch(
            &session.session_id,
            &session.cap_token,
            vec!["git_diff".to_owned(), "read_file".to_owned()],
        )
        .await
        .expect("describe_batch");
    assert_eq!(batch.capabilities.len(), 2);
    assert_eq!(
        batch.capabilities["git_diff"].signature,
        "git_diff(): string"
    );
    assert_eq!(
        batch.capabilities["read_file"].signature,
        "read_file(path: string): string"
    );

    let _ = client
        .close_session(&SessionCloseRequest::new(
            session.session_id,
            session.cap_token,
        ))
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn client_read_state_batch_works_over_http() {
    let state = axp_transport::AppState::new()
        .with_policy(axp_transport::ServerPolicy::default().with_allow_dev_none(true));
    state.runtime.state().set(
        "state://project/mesh",
        "application/json",
        serde_json::json!({ "elements": 5000 }),
    );
    state.runtime.state().set(
        "state://solver/config",
        "application/json",
        serde_json::json!({ "tol": 1e-5 }),
    );
    let base = spawn_server_with_state(state).await;
    let client = Client::new(&base).expect("client");
    let dir = tempfile::tempdir().expect("tempdir");
    let workspace = dir.path().to_string_lossy().into_owned();

    let session = client
        .open_session(
            &SessionOpenRequest::v1_0()
                .with_workspace_resource(workspace)
                .with_sandbox_tier(EnforcementTier::DevNone),
        )
        .await
        .expect("open session");

    let batch = client
        .read_state_batch(
            &session.session_id,
            &session.cap_token,
            vec![
                "state://project/mesh".to_owned(),
                "state://solver/config".to_owned(),
            ],
        )
        .await
        .expect("read_state_batch");
    assert_eq!(batch.entries.len(), 2);
    assert_eq!(
        batch.entries["state://project/mesh"].value,
        serde_json::json!({ "elements": 5000 })
    );
    assert_eq!(
        batch.entries["state://solver/config"].value,
        serde_json::json!({ "tol": 1e-5 })
    );

    let missing = client
        .read_state_batch(
            &session.session_id,
            &session.cap_token,
            vec![
                "state://project/mesh".to_owned(),
                "state://missing".to_owned(),
            ],
        )
        .await
        .expect_err("missing URI must fail");
    assert!(matches!(missing, Error::Rpc { code: -32001, .. }));

    let _ = client
        .close_session(&SessionCloseRequest::new(
            session.session_id,
            session.cap_token,
        ))
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn client_open_session_with_bootstrap_token_over_http() {
    let policy = axp_transport::ServerPolicy::default()
        .with_allow_dev_none(true)
        .with_bootstrap_token("bootstrap-secret")
        .expect("bootstrap policy");
    let base = spawn_server_with_state(axp_transport::AppState::new().with_policy(policy)).await;
    let client = Client::new(&base).expect("client");
    let dir = tempfile::tempdir().expect("tempdir");
    let req = SessionOpenRequest::v1_0()
        .with_workspace_resource(dir.path().to_string_lossy().into_owned())
        .with_sandbox_tier(EnforcementTier::DevNone)
        .with_capabilities(vec![Capability("tool:git_diff".to_owned())]);

    let missing_err = client
        .open_session(&req)
        .await
        .expect_err("missing bootstrap token must fail");
    assert!(matches!(missing_err, Error::Rpc { code: -32004, .. }));

    let wrong_err = client
        .open_session_with_token(&req, "wrong-bootstrap")
        .await
        .expect_err("wrong bootstrap token must fail");
    assert!(matches!(wrong_err, Error::Rpc { code: -32004, .. }));

    let session = client
        .open_session_with_token(&req, "bootstrap-secret")
        .await
        .expect("valid bootstrap token must open session");
    let index = client
        .index(&IndexRequest::new(
            session.session_id.clone(),
            session.cap_token.clone(),
        ))
        .await
        .expect("index on bootstrap-opened session");
    assert!(index.entries.iter().any(|entry| entry.name == "git_diff"));

    let closed = client
        .close_session(&SessionCloseRequest::new(
            session.session_id,
            session.cap_token,
        ))
        .await
        .expect("close session");
    assert!(closed.ok);
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut chunk).await.expect("read request headers");
        assert!(n > 0, "unexpected EOF while reading HTTP request headers");
        buf.extend_from_slice(&chunk[..n]);
    };
    let headers = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let content_len = headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = stream.read(&mut chunk).await.expect("read request body");
        assert!(n > 0, "unexpected EOF while reading HTTP request body");
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = buf[header_end..header_end + content_len].to_vec();
    (headers, body)
}

async fn write_http_chunk(stream: &mut tokio::net::TcpStream, payload: &[u8]) {
    let size_line = format!("{:x}\r\n", payload.len());
    stream
        .write_all(size_line.as_bytes())
        .await
        .expect("chunk size");
    stream.write_all(payload).await.expect("chunk body");
    stream.write_all(b"\r\n").await.expect("chunk crlf");
    stream.flush().await.expect("chunk flush");
}

fn format_sse_job_event(frame: &JobEventFrame) -> Vec<u8> {
    format!(
        "id:{}\ndata:{}\n\n",
        frame.seq(),
        serde_json::to_string(frame).expect("serialize JobEventFrame")
    )
    .into_bytes()
}

fn has_header_value(raw_headers: &str, expected_name: &str, expected_value: &str) -> bool {
    raw_headers.lines().any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.eq_ignore_ascii_case(expected_name) && value.trim() == expected_value
        })
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn client_attach_job_events_stream_and_respond_job_hitl_over_http() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("local addr"));
    let (decision_tx, decision_rx) = tokio::sync::mpsc::channel::<ApprovalDecision>(1);

    let server_task = tokio::spawn(async move {
        let mut decision_rx = Some(decision_rx);
        let mut handles = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let (headers, body) = read_http_request(&mut stream).await;
            let request_line = headers.lines().next().unwrap_or("");
            if request_line.starts_with("POST /job/attach") {
                let body_str = String::from_utf8_lossy(&body);
                assert!(
                    !body_str.contains("\"format\""),
                    "expected 1.x job/attach to omit format in {body_str}"
                );
                assert!(body_str.contains("\"job_id\":\"j_hitl\""));
                assert!(has_header_value(&headers, "x-axp-session-id", "s_hitl"));
                assert!(has_header_value(
                    &headers,
                    "authorization",
                    "Bearer ct_hitl"
                ));
                assert!(has_header_value(&headers, "x-axp-session-id", "s_hitl"));

                let mut rx = decision_rx.take().expect("single attach connection");
                handles.push(tokio::spawn(async move {
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                        )
                        .await
                        .expect("write sse headers");
                    write_http_chunk(
                        &mut stream,
                        &format_sse_job_event(&JobEventFrame::Progress {
                            job_id: JobId("j_hitl".to_owned()),
                            seq: 1,
                            ts_millis: 100,
                            percent: 50.0,
                            message: "awaiting approval".to_owned(),
                            metrics: None,
                        }),
                    )
                    .await;
                    write_http_chunk(
                        &mut stream,
                        &format_sse_job_event(&JobEventFrame::AwaitingApproval {
                            job_id: JobId("j_hitl".to_owned()),
                            seq: 2,
                            ts_millis: 200,
                            approval_id: "apr_hitl_1".to_owned(),
                            summary: "Apply changes".to_owned(),
                            impact: "Writes output".to_owned(),
                            input_schema: Some(serde_json::json!({ "type": "object" })),
                        }),
                    )
                    .await;

                    let decision = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                        .await
                        .expect("approval timeout")
                        .expect("approval channel open");
                    assert_eq!(decision, ApprovalDecision::Approve);

                    write_http_chunk(
                        &mut stream,
                        &format_sse_job_event(&JobEventFrame::Result {
                            job_id: JobId("j_hitl".to_owned()),
                            seq: 3,
                            ts_millis: 300,
                            value: serde_json::json!({ "applied": true }),
                            revision: Some("rev_hitl".to_owned()),
                            undo_token: Some("undo_hitl".to_owned()),
                        }),
                    )
                    .await;
                    write_http_chunk(
                        &mut stream,
                        &format_sse_job_event(&JobEventFrame::Terminal {
                            job_id: JobId("j_hitl".to_owned()),
                            seq: 4,
                            ts_millis: 400,
                            status: JobStatusProto::Exited { code: 0 },
                        }),
                    )
                    .await;
                    stream.write_all(b"0\r\n\r\n").await.expect("end chunk");
                    stream.flush().await.expect("flush end");
                    let _ = stream.shutdown().await;
                }));
            } else if request_line.starts_with("POST / ") {
                let decision_tx = decision_tx.clone();
                handles.push(tokio::spawn(async move {
                    let rpc_req: serde_json::Value =
                        serde_json::from_slice(&body).expect("json-rpc body");
                    assert_eq!(rpc_req["method"], "job.respond");
                    let respond_req: JobRespondRequest =
                        serde_json::from_value(rpc_req["params"].clone())
                            .expect("JobRespondRequest");
                    assert_eq!(respond_req.session_id, SessionId("s_hitl".to_owned()));
                    assert_eq!(respond_req.cap_token, "ct_hitl");
                    assert_eq!(respond_req.job_id, JobId("j_hitl".to_owned()));
                    assert_eq!(respond_req.approval_id, "apr_hitl_1");
                    assert_eq!(respond_req.decision, ApprovalDecision::Approve);
                    assert_eq!(
                        respond_req.input,
                        Some(serde_json::json!({ "note": "approved" }))
                    );

                    let resp_body = br#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#;
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    stream
                        .write_all(header.as_bytes())
                        .await
                        .expect("write rpc header");
                    stream.write_all(resp_body).await.expect("write rpc body");
                    stream.flush().await.expect("flush rpc");
                    let _ = stream.shutdown().await;
                    decision_tx
                        .send(respond_req.decision)
                        .await
                        .expect("notify sse task");
                }));
            } else {
                panic!("unexpected request line: {request_line}");
            }
        }
        for handle in handles {
            handle.await.expect("connection task join");
        }
    });

    let client = Client::new(&base).expect("client");
    let mut events = client
        .attach_job_events_stream(
            &JobAttachRequest::new(
                SessionId("s_hitl".to_owned()),
                "ct_hitl",
                JobId("j_hitl".to_owned()),
            )
            .with_from_offset(0),
        )
        .await
        .expect("attach_job_events_stream");

    let first = tokio::time::timeout(Duration::from_secs(2), events.next_event())
        .await
        .expect("progress timeout")
        .expect("progress event")
        .expect("progress frame");
    assert!(matches!(first, JobEventFrame::Progress { seq: 1, .. }));

    let second = tokio::time::timeout(Duration::from_secs(2), events.next_event())
        .await
        .expect("awaiting timeout")
        .expect("awaiting event")
        .expect("awaiting frame");
    let approval_id = match second {
        JobEventFrame::AwaitingApproval {
            seq: 2,
            approval_id,
            ..
        } => approval_id,
        other => panic!("expected AwaitingApproval frame, got {other:?}"),
    };

    let respond = client
        .respond_job(
            &JobRespondRequest::new(
                SessionId("s_hitl".to_owned()),
                "ct_hitl",
                JobId("j_hitl".to_owned()),
                approval_id,
                ApprovalDecision::Approve,
            )
            .with_input(serde_json::json!({ "note": "approved" })),
        )
        .await
        .expect("respond_job");
    assert!(respond.ok);

    let third = tokio::time::timeout(Duration::from_secs(2), events.next_event())
        .await
        .expect("result timeout")
        .expect("result event")
        .expect("result frame");
    assert!(matches!(
        &third,
        JobEventFrame::Result {
            seq: 3,
            value,
            revision: Some(rev),
            undo_token: Some(undo),
            ..
        } if value["applied"] == true && rev == "rev_hitl" && undo == "undo_hitl"
    ));

    let fourth = tokio::time::timeout(Duration::from_secs(2), events.next_event())
        .await
        .expect("terminal timeout")
        .expect("terminal event")
        .expect("terminal frame");
    assert!(matches!(
        fourth,
        JobEventFrame::Terminal {
            seq: 4,
            status: JobStatusProto::Exited { code: 0 },
            ..
        }
    ));

    let eof = tokio::time::timeout(Duration::from_secs(2), events.next_event())
        .await
        .expect("eof timeout")
        .expect("eof event");
    assert!(eof.is_none());

    server_task.await.expect("server join");
}

#[tokio::test(flavor = "multi_thread")]
async fn client_attach_job_events_stream_and_respond_job_against_axp_transport() {
    let fixture = finished_command_job("printf 'structured-transport\\n'").await;
    let attach = finished_command_attach_request(&fixture);

    let mut events = fixture
        .client
        .attach_job_events_stream(&attach)
        .await
        .expect("attach structured stream");
    let mut frames = Vec::new();
    while let Some(frame) = tokio::time::timeout(Duration::from_secs(2), events.next_event())
        .await
        .expect("frame timeout")
        .expect("next_event")
    {
        frames.push(frame);
    }
    assert!(
        frames
            .iter()
            .any(|frame| matches!(frame, JobEventFrame::Log { .. })),
        "expected Log frame in structured stream: {frames:?}"
    );
    assert!(
        matches!(
            frames.last(),
            Some(JobEventFrame::Terminal {
                status: JobStatusProto::Exited { code: 0 },
                ..
            })
        ),
        "expected Terminal Exited(0) frame last: {frames:?}"
    );

    let last_seq = frames.last().expect("at least one event frame").seq();
    let mut resumed = fixture
        .client
        .attach_job_events_stream_with_options(
            &attach,
            &AttachJobOptions::new().with_last_event_id(last_seq),
        )
        .await
        .expect("resumed structured stream");
    assert!(
        resumed
            .next_event()
            .await
            .expect("resumed next_event")
            .is_none(),
        "Last-Event-ID at tail must suppress earlier structured frames"
    );

    let gap_err = fixture
        .client
        .attach_job_events_stream_with_options(
            &attach,
            &AttachJobOptions::new().with_last_event_id(1_000_000),
        )
        .await
        .expect_err("cursor past retained tail must return replay_gap");
    assert!(
        matches!(gap_err, Error::Rpc { code: -32005, .. }),
        "expected Error::Rpc(-32005 replay_gap), got {gap_err:?}"
    );

    let respond_err = fixture
        .client
        .respond_job(&JobRespondRequest::new(
            fixture.session.session_id.clone(),
            fixture.session.cap_token.clone(),
            fixture.started.job_id.clone(),
            "apr_missing",
            ApprovalDecision::Approve,
        ))
        .await
        .expect_err("respond_job without pending approval must return NOT_FOUND");
    assert!(matches!(respond_err, Error::Rpc { code: -32001, .. }));
}

#[tokio::test(flavor = "multi_thread")]
async fn client_put_get_and_range_artifact_over_http() {
    let base = spawn_server().await;
    let client = Client::new(&base).expect("client");
    let dir = tempfile::tempdir().expect("tempdir");

    let session = client
        .open_session(
            &SessionOpenRequest::v1_0()
                .with_workspace_resource(dir.path().to_string_lossy().into_owned())
                .with_sandbox_tier(EnforcementTier::DevNone)
                .with_capabilities(vec![Capability("artifact.read(*)".into())]),
        )
        .await
        .expect("open session");

    let payload = b"0123456789abcdef".to_vec();
    let meta = client
        .put_artifact(
            &session.session_id,
            &session.cap_token,
            "text/plain",
            payload.clone(),
        )
        .await
        .expect("put_artifact");
    assert_eq!(meta.media_type, "text/plain");
    assert_eq!(meta.byte_len, payload.len() as u64);
    assert_eq!(meta.id.len(), 64);

    let (content_type, full_bytes) = client
        .get_artifact(&session.session_id, &session.cap_token, &meta.id)
        .await
        .expect("get_artifact");
    assert_eq!(content_type, "text/plain");
    assert_eq!(full_bytes, payload);

    let (range_ct, range_bytes) = client
        .get_artifact_range(
            &session.session_id,
            &session.cap_token,
            &meta.id,
            "bytes=2-5",
        )
        .await
        .expect("get_artifact_range");
    assert_eq!(range_ct, "text/plain");
    assert_eq!(range_bytes, b"2345");

    let unauth_err = client
        .put_artifact(&session.session_id, "ct_wrong", "text/plain", payload)
        .await
        .expect_err("wrong bearer token must return RPC unauthorized error");
    assert!(matches!(unauth_err, Error::Rpc { code: -32004, .. }));

    let missing_err = client
        .get_artifact(&session.session_id, &session.cap_token, &"0".repeat(64))
        .await
        .expect_err("missing artifact must return RPC not found error");
    assert!(matches!(missing_err, Error::Rpc { code: -32001, .. }));

    let bad_range_err = client
        .get_artifact_range(
            &session.session_id,
            &session.cap_token,
            &meta.id,
            "bytes=100-200",
        )
        .await
        .expect_err("unsatisfiable range must return 416");
    assert!(matches!(bad_range_err, Error::HttpStatus(416)));

    let _ = client
        .close_session(&SessionCloseRequest::new(
            session.session_id,
            session.cap_token,
        ))
        .await;
}

#[tokio::test]
async fn client_discovers_and_round_trips_under_base_path() {
    let policy = axp_transport::ServerPolicy::default()
        .with_allow_dev_none(true)
        .with_base_path("/axp")
        .expect("base_path")
        .with_title("Pilot Studio")
        .expect("title");
    let base = spawn_server_with_state(axp_transport::AppState::new().with_policy(policy)).await;
    // Pass without trailing slash to exercise parse_base_url + dual /axp & /axp/ mount.
    let client = Client::new(format!("{base}/axp")).expect("client");

    let doc = client.discover().await.expect("discover");
    assert_eq!(doc.protocol, "axp");
    assert_eq!(doc.protocol_version, PROTOCOL_VERSION);
    assert_eq!(doc.title, "Pilot Studio");
    assert_eq!(doc.endpoints.rpc, "/axp");
    assert_eq!(doc.endpoints.attach, "/axp/job/attach");
    assert_eq!(doc.endpoints.artifacts.as_deref(), Some("/axp/artifacts"));
    assert_eq!(doc.endpoints.mcp.as_deref(), Some("/axp/mcp"));

    let workspace = tempfile::tempdir().expect("tempdir");
    let session = client
        .open_session(
            &SessionOpenRequest::v1_0()
                .with_workspace_resource(workspace.path().to_string_lossy().into_owned())
                .with_sandbox_tier(EnforcementTier::DevNone)
                .with_capabilities(vec![
                    Capability("tool:read_file".into()),
                    Capability("proc.spawn".into()),
                    Capability("artifact.read(*)".into()),
                ]),
        )
        .await
        .expect("open_session under /axp");

    let index = client
        .index(&IndexRequest::new(
            session.session_id.clone(),
            session.cap_token.clone(),
        ))
        .await
        .expect("index under /axp");
    assert!(index.entries.iter().any(|e| e.name == "read_file"));

    let meta = client
        .put_artifact(
            &session.session_id,
            &session.cap_token,
            "text/plain",
            b"base-path artifact".to_vec(),
        )
        .await
        .expect("put_artifact under /axp");
    let (ct, bytes) = client
        .get_artifact(&session.session_id, &session.cap_token, &meta.id)
        .await
        .expect("get_artifact under /axp");
    assert_eq!(ct, "text/plain");
    assert_eq!(bytes, b"base-path artifact");

    let started = client
        .start_job(
            &JobStartRequest::new(
                session.session_id.clone(),
                session.cap_token.clone(),
                JobPayload::Command {
                    command: "echo base-path-ok".into(),
                },
            )
            .with_wait_ms(5_000),
        )
        .await
        .expect("start_job under /axp");
    assert_eq!(started.status, Some(JobStatusProto::Exited { code: 0 }));

    let mut events = client
        .attach_job_events_stream(
            &JobAttachRequest::new(
                session.session_id.clone(),
                session.cap_token.clone(),
                started.job_id,
            )
            .with_from_offset(0),
        )
        .await
        .expect("attach_job_events_stream under /axp");
    let mut out = Vec::new();
    while let Some(frame) = events.next_event().await.expect("next_event") {
        if let JobEventFrame::Log { data, .. } = frame {
            out.extend_from_slice(&decode_base64_str(&data));
        }
    }
    assert!(String::from_utf8_lossy(&out).contains("base-path-ok"));
}

#[tokio::test]
async fn client_connect_local_and_subscribe_state_with_presence() {
    let run_dir = tempfile::tempdir().expect("run_dir");
    let workspace = tempfile::tempdir().expect("workspace");
    let bootstrap = "local-boot-token-42";
    let policy = axp_transport::ServerPolicy::default()
        .with_allow_dev_none(true)
        .with_base_path("/axp")
        .expect("base_path")
        .with_bootstrap_token(bootstrap)
        .expect("bootstrap")
        .with_title("Acme CAD")
        .expect("title");
    let state = axp_transport::AppState::new().with_policy(policy);
    let runtime = state.runtime.clone();
    let base = spawn_server_with_state(state).await;

    let guard = axp_transport::LocalEndpointGuard::publish_in(
        run_dir.path(),
        "acme",
        format!("{base}/axp"),
        Some(bootstrap.to_owned()),
        Some("Acme CAD".to_owned()),
        "0.2.0",
    )
    .expect("publish local manifest");

    let conn = Client::connect_local_in(run_dir.path(), "acme").expect("connect_local_in");
    assert_eq!(
        axp_client::select_protocol_version_from_manifest(&conn.manifest).as_deref(),
        Some("1.0.0"),
        "a published manifest must pass the client's version selection"
    );
    assert_eq!(conn.manifest.app, "acme");
    assert_eq!(conn.manifest.bootstrap_token.as_deref(), Some(bootstrap));

    let session = conn
        .client
        .open_session_with_token(
            &SessionOpenRequest::v1_0()
                .with_workspace_resource(workspace.path().to_string_lossy().into_owned())
                .with_sandbox_tier(EnforcementTier::DevNone),
            conn.manifest
                .bootstrap_token
                .as_deref()
                .expect("bootstrap_token"),
        )
        .await
        .expect("open_session_with_token");

    let mut sub = conn
        .client
        .subscribe_state(
            &axp_proto::StateSubscribeRequest::new(
                session.session_id.clone(),
                session.cap_token.clone(),
            )
            .with_prefix("state://host/")
            .with_from_seq(0),
        )
        .await
        .expect("subscribe_state");

    runtime.state().set_presence(
        &axp_proto::HostPresence::new(axp_proto::HostActor::Human, true, 1_733_520_000_001)
            .with_reason("dragging curve"),
    );

    let evt = tokio::time::timeout(Duration::from_secs(2), sub.next_event())
        .await
        .expect("event within timeout")
        .expect("sse ok")
        .expect("event present");
    assert_eq!(evt.uri, axp_proto::HOST_PRESENCE_URI);
    assert_eq!(evt.kind, axp_proto::StateChangeKind::Updated);
    assert_eq!(evt.revision, 1);

    let presence_entry = conn
        .client
        .read_state(&StateReadRequest::new(
            session.session_id.clone(),
            session.cap_token.clone(),
            axp_proto::HOST_PRESENCE_URI,
        ))
        .await
        .expect("read presence");
    assert_eq!(presence_entry.value["actor"], "human");
    assert_eq!(presence_entry.value["busy"], true);

    conn.client
        .close_session(&SessionCloseRequest::new(
            session.session_id,
            session.cap_token,
        ))
        .await
        .expect("close session");
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), sub.next_event())
            .await
            .expect("stream closes on session.close")
            .expect("sse ok"),
        None
    );

    drop(guard);
    assert!(Client::connect_local_in(run_dir.path(), "acme").is_err());
}

#[tokio::test]
async fn client_streaming_artifact_download_verifies_sha256_and_supports_filename() {
    let workspace = tempfile::tempdir().expect("workspace");
    let policy = axp_transport::ServerPolicy::default()
        .with_allow_dev_none(true)
        .with_enforce_artifact_read_grant(false)
        .with_default_workspace_per_session(workspace.path())
        .expect("default workspace")
        .with_default_sandbox_tier(EnforcementTier::DevNone);
    let base = spawn_server_with_state(axp_transport::AppState::new().with_policy(policy)).await;
    let client = Client::new(&base).expect("client");

    // Zero-install session.open using server defaults (workspace/tier/capabilities all omitted).
    let session = client
        .open_session(&SessionOpenRequest::default())
        .await
        .expect("default session.open");

    let payload = b"STEP-3D-MODEL-PAYLOAD-0123456789".to_vec();
    let meta = client
        .put_artifact_with_filename(
            &session.session_id,
            &session.cap_token,
            "model/step",
            Some("bracket.step"),
            payload.clone(),
        )
        .await
        .expect("put_artifact_with_filename");
    assert_eq!(meta.filename.as_deref(), Some("bracket.step"));

    let mut out = Vec::new();
    let (ct, len) = client
        .download_artifact_to_writer(&session.session_id, &session.cap_token, &meta.id, &mut out)
        .await
        .expect("download_artifact_to_writer");
    assert_eq!(ct, "model/step");
    assert_eq!(len, payload.len() as u64);
    assert_eq!(out, payload);

    // Reject traversal artifact_id before issuing request.
    assert!(
        client
            .download_artifact_to_writer(
                &session.session_id,
                &session.cap_token,
                "../etc/passwd",
                &mut out
            )
            .await
            .is_err()
    );

    client
        .close_session(&SessionCloseRequest::new(
            session.session_id,
            session.cap_token,
        ))
        .await
        .expect("close");
}

#[tokio::test]
async fn client_run_tool_sync_and_start_job_wait_handle_fast_and_slow_paths() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("hello.txt"), "hello-sync\n").expect("write");
    let base = spawn_server_with_state(
        axp_transport::AppState::new()
            .with_policy(axp_transport::ServerPolicy::default().with_allow_dev_none(true)),
    )
    .await;
    let client = Client::new(&base).expect("client");
    let session = client
        .open_session(
            &SessionOpenRequest::v1_0()
                .with_workspace_resource(dir.path().to_string_lossy().into_owned())
                .with_sandbox_tier(EnforcementTier::DevNone)
                .with_capabilities(vec![
                    Capability("tool:read_file".into()),
                    Capability("fs.read($workspace)".into()),
                    Capability("proc.spawn".into()),
                ]),
        )
        .await
        .expect("open_session");

    // 1. 1-RTT fast path via run_tool_sync using built-in read_file capability.
    let fast = client
        .run_tool_sync(
            &session.session_id,
            &session.cap_token,
            "read_file",
            serde_json::json!({"path": "hello.txt"}),
            5_000,
        )
        .await
        .expect("fast run_tool_sync");
    assert_eq!(fast.status, Some(JobStatusProto::Exited { code: 0 }));

    // 2. Slow path: wait_ms expires before command completes; start_job_wait falls back to
    //    structured SSE and returns the terminal status once finished.
    let slow = client
        .start_job_wait(
            &JobStartRequest::new(
                session.session_id.clone(),
                session.cap_token.clone(),
                JobPayload::Command {
                    command: "sleep 0.12 && printf done".to_owned(),
                },
            )
            .with_wait_ms(10),
        )
        .await
        .expect("slow start_job_wait");
    assert_eq!(slow.status, Some(JobStatusProto::Exited { code: 0 }));

    // 3. Dry-run structured Result path via start_job_wait returns inline result in 1 RTT.
    let dry = client
        .start_job_wait(
            &JobStartRequest::new(
                session.session_id.clone(),
                session.cap_token.clone(),
                JobPayload::Command {
                    command: "echo hi".to_owned(),
                },
            )
            .with_dry_run(true)
            .with_wait_ms(2_000),
        )
        .await
        .expect("dry start_job_wait");
    assert_eq!(dry.status, Some(JobStatusProto::Exited { code: 0 }));
    assert_eq!(
        dry.result.as_ref().and_then(|v| v.get("dry_run")),
        Some(&serde_json::json!(true))
    );

    client
        .close_session(&SessionCloseRequest::new(
            session.session_id,
            session.cap_token,
        ))
        .await
        .expect("close");
}

#[tokio::test]
async fn client_start_job_wait_errors_on_premature_sse_eof_when_job_still_running() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let server = tokio::spawn(async move {
        let mut handled = 0usize;
        while handled < 3 {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 4096];
            let n = socket.read(&mut buf).await.expect("read");
            let req = String::from_utf8_lossy(&buf[..n]);
            let response = if req.starts_with("POST ") && req.contains("\"job.start\"") {
                let body = r#"{"jsonrpc":"2.0","id":1,"result":{"job_id":"j_stuck","status":{"status":"running"}}}"#;
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
            } else if req.starts_with("POST /job/attach") {
                // Clean EOF with zero terminal frames.
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_owned()
            } else if req.starts_with("POST ") && req.contains("\"job.status\"") {
                let body = r#"{"jsonrpc":"2.0","id":1,"result":{"job_id":"j_stuck","status":{"status":"running"},"seq":0}}"#;
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
            } else {
                panic!("unexpected request: {req}");
            };
            socket.write_all(response.as_bytes()).await.expect("write");
            handled += 1;
        }
    });

    let client = Client::new(format!("http://{addr}")).expect("client");
    let err = client
        .start_job_wait(
            &JobStartRequest::new(
                SessionId("s_1".into()),
                "ct_1",
                JobPayload::Command {
                    command: "sleep 60".into(),
                },
            )
            .with_wait_ms(10),
        )
        .await
        .expect_err("premature SSE EOF while Running must error");
    assert!(
        matches!(err, Error::InvalidRpcResponse(ref msg) if msg.contains("closed before terminal status")),
        "unexpected error: {err:?}"
    );
    server.await.expect("server join");
}

#[tokio::test]
async fn client_opens_v0_2_session_and_delegates_resources_and_grants_over_http() {
    let base = spawn_server().await;
    let client = Client::new(base).expect("client");
    let workspace = tempfile::tempdir().expect("tempdir");
    let canonical = workspace.path().canonicalize().expect("canonicalize");
    let ws_str = canonical.to_string_lossy().into_owned();

    let mut profiles = std::collections::BTreeMap::new();
    profiles.insert(axp_proto::PROFILE_CORE.to_owned(), vec!["0.2".to_owned()]);
    profiles.insert(
        axp_proto::PROFILE_EXECUTION.to_owned(),
        vec!["0.2".to_owned()],
    );

    let open_req = SessionOpenRequest::v0_2()
        .with_sandbox_tier(EnforcementTier::DevNone)
        .with_capabilities(vec![
            Capability("proc.spawn".to_owned()),
            Capability("fs.read($workspace)".to_owned()),
        ])
        .with_workspace_resource(&ws_str)
        .with_profiles(profiles)
        .with_required_profiles(vec![axp_proto::PROFILE_CORE.to_owned()]);

    let opened = client.open_session(&open_req).await.expect("open_session");
    assert_eq!(opened.protocol_version.as_deref(), Some("0.2.0"));
    assert_eq!(
        client.session_version(&opened.session_id).as_deref(),
        Some("0.2.0")
    );
    assert!(opened.host_id.is_some());

    let bound_resources = opened.resources.as_ref().expect("resources");
    assert!(
        bound_resources
            .iter()
            .any(|r| r.kind == "workspace" && r.id == ws_str),
        "expected bound workspace in {bound_resources:?}"
    );

    let negotiated_profiles = opened.profiles.as_ref().expect("profiles");
    assert!(negotiated_profiles.contains_key(axp_proto::PROFILE_CORE));
    let exec_profile = negotiated_profiles
        .get(axp_proto::PROFILE_EXECUTION)
        .expect("axp.execution profile");
    assert!(
        exec_profile.optional.iter().any(|o| o == "capability"),
        "expected capability in optional: {:?}",
        exec_profile.optional
    );

    let grants = opened.grants.as_ref().expect("grants");
    assert!(!grants.is_empty());
    assert!(grants.iter().all(|g| matches!(
        g.enforced_by,
        axp_proto::EnforcedBy::None
            | axp_proto::EnforcedBy::Runtime
            | axp_proto::EnforcedBy::Os
            | axp_proto::EnforcedBy::Provider
    )));
    assert!(opened.lifecycle.is_some());

    // Attenuate by dropping workspace resource.
    let dropped = client
        .delegate_session(
            &SessionDelegateRequest::new(opened.session_id.clone(), opened.cap_token.clone())
                .with_capabilities(vec![Capability("proc.spawn".to_owned())])
                .with_ttl_secs(60)
                .with_resources(vec![]),
        )
        .await
        .expect("delegate dropping workspace");
    assert_eq!(
        client.session_version(&dropped.session_id).as_deref(),
        Some("0.2.0")
    );
    assert_eq!(dropped.resources, Some(vec![]));
    assert!(
        dropped
            .grants
            .as_ref()
            .is_some_and(|g| g.len() == 1 && g[0].grant == Capability("proc.spawn".to_owned()))
    );

    // Attenuate keeping workspace resource.
    let kept = client
        .delegate_session(
            &SessionDelegateRequest::new(opened.session_id.clone(), opened.cap_token.clone())
                .with_capabilities(vec![Capability("fs.read($workspace)".to_owned())])
                .with_ttl_secs(60)
                .with_resources(vec![axp_proto::ResourceRef::workspace(&ws_str)]),
        )
        .await
        .expect("delegate keeping workspace");
    assert!(kept.resources.as_ref().is_some_and(|r| {
        r.iter()
            .any(|res| res.kind == "workspace" && res.id == ws_str)
    }));
    assert!(kept.grants.as_ref().is_some_and(|g| g.len() == 1));

    // Widening resources must return an RPC error.
    let other_ws = tempfile::tempdir().expect("other tempdir");
    let widen_err = client
        .delegate_session(
            &SessionDelegateRequest::new(opened.session_id, opened.cap_token)
                .with_capabilities(vec![Capability("proc.spawn".to_owned())])
                .with_ttl_secs(60)
                .with_resources(vec![axp_proto::ResourceRef::workspace(
                    other_ws.path().to_string_lossy().into_owned(),
                )]),
        )
        .await
        .expect_err("widening resources must fail");
    assert!(
        matches!(widen_err, Error::Rpc { .. }),
        "expected Error::Rpc, got {widen_err:?}"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn client_connects_over_unix_socket_for_rpc_sse_and_tickets() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let sock_dir = tmp.path().join("run");
    std::fs::create_dir(&sock_dir).expect("create sock dir");
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700))
        .expect("chmod 0700");
    let sock_path = sock_dir.join("axp.sock");

    let state = axp_transport::AppState::new()
        .with_policy(axp_transport::ServerPolicy::default().with_allow_dev_none(true));
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let serve_path = sock_path.clone();
    let server = tokio::spawn(async move {
        axp_transport::serve_unix_with_shutdown(&serve_path, state, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });

    // Wait for the Unix socket listener to accept connections.
    let mut ready = false;
    for _ in 0..100 {
        if tokio::net::UnixStream::connect(&sock_path).await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(ready, "Unix socket server did not start listening");

    // Both `Client::new_unix` and `Client::new("unix://...")` must discover the server.
    let client = Client::new_unix(&sock_path).expect("Client::new_unix");
    let doc_direct = client.discover().await.expect("discover via new_unix");
    assert_eq!(doc_direct.protocol_version, PROTOCOL_VERSION);

    let url_client =
        Client::new(format!("unix://{}", sock_path.display())).expect("Client::new unix://");
    let doc_url = url_client.discover().await.expect("discover via unix://");
    assert_eq!(doc_url.protocol_version, PROTOCOL_VERSION);

    // Open session, start command job, attach SSE stream, mint attach ticket, and close session.
    let workspace = tmp.path().to_string_lossy().into_owned();
    let session = client
        .open_session(
            &SessionOpenRequest::v1_0()
                .with_workspace_resource(workspace)
                .with_sandbox_tier(EnforcementTier::DevNone)
                .with_capabilities(vec![Capability("proc.spawn".to_owned())]),
        )
        .await
        .expect("open_session over UDS");

    let started = client
        .start_job(&JobStartRequest::new(
            session.session_id.clone(),
            session.cap_token.clone(),
            JobPayload::Command {
                command: "echo uds-ok".to_owned(),
            },
        ))
        .await
        .expect("start_job over UDS");

    wait_for_terminal_job(&client, &session, &started).await;

    let mut events = client
        .attach_job_events_stream(
            &JobAttachRequest::new(
                session.session_id.clone(),
                session.cap_token.clone(),
                started.job_id.clone(),
            )
            .with_from_offset(0),
        )
        .await
        .expect("attach_job_events_stream over UDS");
    let mut out = Vec::new();
    while let Some(frame) = events.next_event().await.expect("next_event") {
        if let JobEventFrame::Log { data, .. } = frame {
            out.extend_from_slice(&decode_base64_str(&data));
        }
    }
    assert!(
        String::from_utf8_lossy(&out).contains("uds-ok"),
        "expected job output frame over UDS SSE"
    );

    let ticket = client
        .attach_ticket(
            &axp_proto::JobAttachTicketRequest::new(
                session.session_id.clone(),
                axp_proto::AttachTicketTarget::Job {
                    job_id: started.job_id.clone(),
                },
            )
            .with_cap_token(session.cap_token.clone()),
        )
        .await
        .expect("attach_ticket over UDS");
    assert!(!ticket.ticket.is_empty());

    client
        .close_session(&SessionCloseRequest::new(
            session.session_id,
            session.cap_token,
        ))
        .await
        .expect("close_session over UDS");

    let _ = shutdown_tx.send(());
    server
        .await
        .expect("server task join")
        .expect("serve_unix_with_shutdown returned Ok");
    assert!(
        !sock_path.exists(),
        "socket file should be removed on shutdown"
    );
}

#[cfg(all(unix, feature = "preview"))]
async fn recv_channel_frame_with_timeout(
    conn: &mut axp_client::ChannelConnection,
) -> Option<axp_client::ChannelFrame> {
    tokio::time::timeout(Duration::from_secs(5), conn.recv())
        .await
        .expect("channel recv timed out")
        .expect("channel recv error")
}

#[cfg(all(unix, feature = "preview"))]
#[tokio::test(flavor = "multi_thread")]
async fn client_drives_terminal_channel_over_tcp() {
    use axp_client::ChannelFrame;
    use axp_proto::{
        ChannelAttachTicketRequest, ChannelBindingSpec, ChannelCloseReason, ChannelCloseRequest,
        ChannelControlFrame, ChannelDirection, ChannelListRequest, ChannelOpenRequest, ChannelRole,
        ChannelState, ChannelStatusRequest, PROFILE_CHANNEL, PROFILE_CORE, PROFILE_TERMINAL,
        TerminalOpenParams, TerminalSignal,
    };

    let base = spawn_server().await;
    let client = Client::new(base).expect("client");
    let workspace = tempfile::tempdir().expect("tempdir");
    let canonical = workspace.path().canonicalize().expect("canonicalize");
    let ws_str = canonical.to_string_lossy().into_owned();

    let mut profiles = std::collections::BTreeMap::new();
    profiles.insert(PROFILE_CORE.to_owned(), vec!["0.2".to_owned()]);
    profiles.insert(PROFILE_CHANNEL.to_owned(), vec!["0.1".to_owned()]);
    profiles.insert(PROFILE_TERMINAL.to_owned(), vec!["0.1".to_owned()]);

    let session = client
        .open_session(
            &SessionOpenRequest::v0_2()
                .with_sandbox_tier(EnforcementTier::DevNone)
                .with_capabilities(vec![
                    Capability("proc.spawn".to_owned()),
                    Capability("pty.open".to_owned()),
                ])
                .with_workspace_resource(&ws_str)
                .with_profiles(profiles)
                .with_required_profiles(vec![
                    PROFILE_CORE.to_owned(),
                    PROFILE_CHANNEL.to_owned(),
                    PROFILE_TERMINAL.to_owned(),
                ]),
        )
        .await
        .expect("open_session");

    let open_params = serde_json::to_value(TerminalOpenParams {
        argv: Some(vec!["/bin/sh".to_owned(), "-i".to_owned()]),
        cols: Some(80),
        rows: Some(24),
        ..TerminalOpenParams::default()
    })
    .expect("serialize TerminalOpenParams");

    let opened = client
        .channel_open(&ChannelOpenRequest {
            session_id: session.session_id.clone(),
            cap_token: session.cap_token.clone(),
            kind: "terminal".to_owned(),
            resource: None,
            params: Some(open_params),
            bindings: vec![ChannelBindingSpec::ws()],
            idempotency_key: None,
        })
        .await
        .expect("channel_open");
    assert_eq!(opened.kind, "terminal");
    assert_eq!(opened.state, ChannelState::Open);
    assert_eq!(opened.binding.binding, "ws");

    let status = client
        .channel_status(&ChannelStatusRequest {
            session_id: session.session_id.clone(),
            cap_token: session.cap_token.clone(),
            channel_id: opened.channel_id.clone(),
        })
        .await
        .expect("channel_status");
    assert_eq!(status.channel_id, opened.channel_id);
    assert_eq!(status.state, ChannelState::Open);
    assert_eq!(status.kind, "terminal");

    let listed = client
        .channel_list(&ChannelListRequest {
            session_id: session.session_id.clone(),
            cap_token: session.cap_token.clone(),
            kind: Some("terminal".to_owned()),
        })
        .await
        .expect("channel_list");
    assert!(
        listed
            .entries
            .iter()
            .any(|entry| entry.channel_id == opened.channel_id),
        "expected opened channel in list: {:?}",
        listed.entries
    );

    // Attach as controller with bearer authentication.
    let mut ctl = client
        .channel_attach(
            &session.session_id,
            &session.cap_token,
            &opened.channel_id,
            ChannelRole::Control,
            None,
        )
        .await
        .expect("channel_attach control");
    assert_eq!(ctl.hello().channel_id, opened.channel_id);
    assert_eq!(ctl.hello().role, ChannelRole::Control);

    let mut up_seq = ctl.hello().up_next_seq;
    let cmd_seq = up_seq;
    ctl.send_data(cmd_seq, b"echo axp_tcp_\"\"ok\n")
        .await
        .expect("send_data");
    up_seq += 1;

    // Collect output + upstream ack, acknowledging downstream frames.
    let mut output = Vec::new();
    let mut saw_cmd_ack = false;
    while !(saw_cmd_ack && String::from_utf8_lossy(&output).contains("axp_tcp_ok")) {
        match recv_channel_frame_with_timeout(&mut ctl).await {
            Some(ChannelFrame::Data { seq, payload }) => {
                output.extend_from_slice(&payload);
                ctl.send_ack(ChannelDirection::Down, seq)
                    .await
                    .expect("send_ack");
            }
            Some(ChannelFrame::Control(ChannelControlFrame::Ack {
                dir: ChannelDirection::Up,
                seq,
            })) if seq == cmd_seq => {
                saw_cmd_ack = true;
            }
            Some(ChannelFrame::Control(_)) => {}
            None => panic!(
                "channel closed before expected output (output so far: {:?})",
                String::from_utf8_lossy(&output)
            ),
        }
    }

    // Resize terminal and await upstream ack.
    let resize_seq = up_seq;
    ctl.send_resize(resize_seq, 120, 40)
        .await
        .expect("send_resize");
    up_seq += 1;
    loop {
        match recv_channel_frame_with_timeout(&mut ctl).await {
            Some(ChannelFrame::Data { seq, .. }) => {
                ctl.send_ack(ChannelDirection::Down, seq)
                    .await
                    .expect("send_ack");
            }
            Some(ChannelFrame::Control(ChannelControlFrame::Ack {
                dir: ChannelDirection::Up,
                seq,
            })) if seq == resize_seq => break,
            Some(ChannelFrame::Control(_)) => {}
            None => panic!("channel closed before resize ack"),
        }
    }

    // Mint an observer attach ticket and attach with replay from seq 0.
    let obs_ticket = client
        .channel_attach_ticket(&ChannelAttachTicketRequest {
            session_id: session.session_id.clone(),
            cap_token: session.cap_token.clone(),
            channel_id: opened.channel_id.clone(),
            role: ChannelRole::Observe,
        })
        .await
        .expect("channel_attach_ticket observe");
    assert!(!obs_ticket.ticket.is_empty());

    let mut obs = client
        .channel_attach_with_ticket(
            &opened.channel_id,
            ChannelRole::Observe,
            &obs_ticket.ticket,
            Some(0),
        )
        .await
        .expect("channel_attach_with_ticket observe");
    assert_eq!(obs.hello().channel_id, opened.channel_id);
    assert_eq!(obs.hello().role, ChannelRole::Observe);

    let mut obs_output = Vec::new();
    while !String::from_utf8_lossy(&obs_output).contains("axp_tcp_ok") {
        match recv_channel_frame_with_timeout(&mut obs).await {
            Some(ChannelFrame::Data { seq, payload }) => {
                obs_output.extend_from_slice(&payload);
                obs.send_ack(ChannelDirection::Down, seq)
                    .await
                    .expect("observer send_ack");
            }
            Some(ChannelFrame::Control(_)) => {}
            None => panic!(
                "observer closed before replayed output (output so far: {:?})",
                String::from_utf8_lossy(&obs_output)
            ),
        }
    }

    // Send POSIX signal and await upstream ack.
    let signal_seq = up_seq;
    ctl.send_signal(signal_seq, TerminalSignal::Int)
        .await
        .expect("send_signal");
    loop {
        match recv_channel_frame_with_timeout(&mut ctl).await {
            Some(ChannelFrame::Data { seq, .. }) => {
                ctl.send_ack(ChannelDirection::Down, seq)
                    .await
                    .expect("send_ack");
            }
            Some(ChannelFrame::Control(ChannelControlFrame::Ack {
                dir: ChannelDirection::Up,
                seq,
            })) if seq == signal_seq => break,
            Some(ChannelFrame::Control(_)) => {}
            None => panic!("channel closed before signal ack"),
        }
    }

    // Close the channel and verify the server delivers an End frame.
    let closed = client
        .channel_close(&ChannelCloseRequest {
            session_id: session.session_id.clone(),
            cap_token: session.cap_token.clone(),
            channel_id: opened.channel_id.clone(),
        })
        .await
        .expect("channel_close");
    assert!(closed.ok);

    let mut saw_end = false;
    while let Some(frame) = recv_channel_frame_with_timeout(&mut ctl).await {
        if let ChannelFrame::Control(ChannelControlFrame::End { close_reason, .. }) = frame {
            assert_eq!(close_reason, ChannelCloseReason::Client);
            saw_end = true;
            break;
        }
    }
    assert!(
        saw_end,
        "expected ChannelControlFrame::End after channel_close"
    );

    ctl.close().await.expect("close controller ws");
    obs.close().await.expect("close observer ws");

    client
        .close_session(&SessionCloseRequest::new(
            session.session_id,
            session.cap_token,
        ))
        .await
        .expect("close_session");
}

#[cfg(all(unix, feature = "preview"))]
#[tokio::test(flavor = "multi_thread")]
async fn client_drives_terminal_channel_over_unix_socket() {
    use std::os::unix::fs::PermissionsExt;

    use axp_client::ChannelFrame;
    use axp_proto::{
        ChannelBindingSpec, ChannelCloseReason, ChannelCloseRequest, ChannelControlFrame,
        ChannelDirection, ChannelOpenRequest, ChannelRole, PROFILE_CHANNEL, PROFILE_CORE,
        PROFILE_TERMINAL, TerminalOpenParams,
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let sock_dir = tmp.path().join("run");
    std::fs::create_dir(&sock_dir).expect("create sock dir");
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700))
        .expect("chmod 0700");
    let sock_path = sock_dir.join("axp.sock");

    let state = axp_transport::AppState::new()
        .with_policy(axp_transport::ServerPolicy::default().with_allow_dev_none(true));
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let serve_path = sock_path.clone();
    let server = tokio::spawn(async move {
        axp_transport::serve_unix_with_shutdown(&serve_path, state, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });

    let mut ready = false;
    for _ in 0..100 {
        if tokio::net::UnixStream::connect(&sock_path).await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(ready, "Unix socket server did not start listening");

    let client = Client::new_unix(&sock_path).expect("Client::new_unix");
    let ws_str = tmp
        .path()
        .canonicalize()
        .expect("canonicalize")
        .to_string_lossy()
        .into_owned();

    let mut profiles = std::collections::BTreeMap::new();
    profiles.insert(PROFILE_CORE.to_owned(), vec!["0.2".to_owned()]);
    profiles.insert(PROFILE_CHANNEL.to_owned(), vec!["0.1".to_owned()]);
    profiles.insert(PROFILE_TERMINAL.to_owned(), vec!["0.1".to_owned()]);

    let session = client
        .open_session(
            &SessionOpenRequest::v0_2()
                .with_sandbox_tier(EnforcementTier::DevNone)
                .with_capabilities(vec![
                    Capability("proc.spawn".to_owned()),
                    Capability("pty.open".to_owned()),
                ])
                .with_workspace_resource(&ws_str)
                .with_profiles(profiles)
                .with_required_profiles(vec![
                    PROFILE_CORE.to_owned(),
                    PROFILE_CHANNEL.to_owned(),
                    PROFILE_TERMINAL.to_owned(),
                ]),
        )
        .await
        .expect("open_session over UDS");

    let open_params = serde_json::to_value(TerminalOpenParams {
        argv: Some(vec!["/bin/sh".to_owned(), "-i".to_owned()]),
        cols: Some(80),
        rows: Some(24),
        ..TerminalOpenParams::default()
    })
    .expect("serialize TerminalOpenParams");

    let opened = client
        .channel_open(&ChannelOpenRequest {
            session_id: session.session_id.clone(),
            cap_token: session.cap_token.clone(),
            kind: "terminal".to_owned(),
            resource: None,
            params: Some(open_params),
            bindings: vec![ChannelBindingSpec::ws()],
            idempotency_key: None,
        })
        .await
        .expect("channel_open over UDS");

    let mut conn = client
        .channel_attach(
            &session.session_id,
            &session.cap_token,
            &opened.channel_id,
            ChannelRole::Control,
            None,
        )
        .await
        .expect("channel_attach over UDS");
    assert_eq!(conn.hello().channel_id, opened.channel_id);
    assert_eq!(conn.hello().role, ChannelRole::Control);

    let cmd_seq = conn.hello().up_next_seq;
    conn.send_data(cmd_seq, b"echo axp_uds_\"\"ok\n")
        .await
        .expect("send_data over UDS");

    let mut output = Vec::new();
    let mut saw_ack = false;
    while !(saw_ack && String::from_utf8_lossy(&output).contains("axp_uds_ok")) {
        match recv_channel_frame_with_timeout(&mut conn).await {
            Some(ChannelFrame::Data { seq, payload }) => {
                output.extend_from_slice(&payload);
                conn.send_ack(ChannelDirection::Down, seq)
                    .await
                    .expect("send_ack over UDS");
            }
            Some(ChannelFrame::Control(ChannelControlFrame::Ack {
                dir: ChannelDirection::Up,
                seq,
            })) if seq == cmd_seq => {
                saw_ack = true;
            }
            Some(ChannelFrame::Control(_)) => {}
            None => panic!(
                "UDS channel closed before expected output (output so far: {:?})",
                String::from_utf8_lossy(&output)
            ),
        }
    }

    let closed = client
        .channel_close(&ChannelCloseRequest {
            session_id: session.session_id.clone(),
            cap_token: session.cap_token.clone(),
            channel_id: opened.channel_id.clone(),
        })
        .await
        .expect("channel_close over UDS");
    assert!(closed.ok);

    let mut saw_end = false;
    while let Some(frame) = recv_channel_frame_with_timeout(&mut conn).await {
        if let ChannelFrame::Control(ChannelControlFrame::End { close_reason, .. }) = frame {
            assert_eq!(close_reason, ChannelCloseReason::Client);
            saw_end = true;
            break;
        }
    }
    assert!(saw_end, "expected ChannelControlFrame::End over UDS");

    conn.close().await.expect("close UDS ws");

    client
        .close_session(&SessionCloseRequest::new(
            session.session_id,
            session.cap_token,
        ))
        .await
        .expect("close_session over UDS");

    let _ = shutdown_tx.send(());
    server
        .await
        .expect("server task join")
        .expect("serve_unix_with_shutdown returned Ok");
    assert!(
        !sock_path.exists(),
        "socket file should be removed on shutdown"
    );
}

#[cfg(all(unix, feature = "preview"))]
async fn run_lease_lifecycle_scenario(client: &Client, ws_str: &str) {
    use axp_client::{ChannelFrame, UpFrameSettlement};
    use axp_proto::{
        ChannelAttachTicketRequest, ChannelBindingSpec, ChannelCloseRequest, ChannelControlFrame,
        ChannelDirection, ChannelOpenRequest, ChannelRole, LeaseAcquireRequest, LeaseActor,
        LeaseMode, LeaseReleaseRequest, LeaseRenewRequest, LeaseRoleReason, LeaseState,
        PROFILE_CHANNEL, PROFILE_CORE, PROFILE_LEASE, PROFILE_TERMINAL, TerminalOpenParams,
    };

    let mut profiles = std::collections::BTreeMap::new();
    profiles.insert(PROFILE_CORE.to_owned(), vec!["0.2".to_owned()]);
    profiles.insert(PROFILE_CHANNEL.to_owned(), vec!["0.1".to_owned()]);
    profiles.insert(PROFILE_TERMINAL.to_owned(), vec!["0.1".to_owned()]);
    profiles.insert(PROFILE_LEASE.to_owned(), vec!["0.1".to_owned()]);

    let human = client
        .open_session(
            &SessionOpenRequest::v0_2()
                .with_sandbox_tier(EnforcementTier::DevNone)
                .with_capabilities(vec![
                    Capability("proc.spawn".to_owned()),
                    Capability("pty.open".to_owned()),
                    Capability("channel.takeover(terminal)".to_owned()),
                ])
                .with_workspace_resource(ws_str)
                .with_profiles(profiles)
                .with_required_profiles(vec![
                    PROFILE_CORE.to_owned(),
                    PROFILE_CHANNEL.to_owned(),
                    PROFILE_TERMINAL.to_owned(),
                    PROFILE_LEASE.to_owned(),
                ]),
        )
        .await
        .expect("open human session");

    let agent = client
        .delegate_session(
            &SessionDelegateRequest::new(human.session_id.clone(), human.cap_token.clone())
                .with_capabilities(vec![
                    Capability("proc.spawn".to_owned()),
                    Capability("channel.control(terminal)".to_owned()),
                    Capability("channel.observe(terminal)".to_owned()),
                ])
                .with_ttl_secs(60),
        )
        .await
        .expect("delegate agent session");

    let open_params = serde_json::to_value(TerminalOpenParams {
        argv: Some(vec!["/bin/sh".to_owned(), "-i".to_owned()]),
        cols: Some(80),
        rows: Some(24),
        ..TerminalOpenParams::default()
    })
    .expect("serialize TerminalOpenParams");

    let opened = client
        .channel_open(&ChannelOpenRequest {
            session_id: human.session_id.clone(),
            cap_token: human.cap_token.clone(),
            kind: "terminal".to_owned(),
            resource: None,
            params: Some(open_params),
            bindings: vec![ChannelBindingSpec::ws()],
            idempotency_key: None,
        })
        .await
        .expect("channel_open");

    // 1. Agent acquires lease with mode=if_free and attaches as controller.
    let agent_lease = client
        .lease_acquire(&LeaseAcquireRequest {
            session_id: agent.session_id.clone(),
            cap_token: Some(agent.cap_token.clone()),
            channel_id: opened.channel_id.clone(),
            mode: LeaseMode::IfFree,
            ttl_ms: Some(30_000),
            actor: Some(LeaseActor::Agent),
            note: Some("running command".to_owned()),
        })
        .await
        .expect("lease_acquire if_free");
    assert_eq!(agent_lease.state, LeaseState::Held);
    assert_eq!(agent_lease.channel_id, opened.channel_id);
    assert_eq!(agent_lease.control_epoch, 1);
    assert_eq!(agent_lease.depth, Some(1));
    assert!(agent_lease.expires_at_millis.is_some());

    let mut agent_conn = client
        .channel_attach(
            &agent.session_id,
            &agent.cap_token,
            &opened.channel_id,
            ChannelRole::Control,
            None,
        )
        .await
        .expect("agent channel_attach control");
    assert_eq!(agent_conn.role(), ChannelRole::Control);
    assert_eq!(agent_conn.control_epoch(), Some(1));
    assert_eq!(agent_conn.hello().role, ChannelRole::Control);
    assert_eq!(agent_conn.hello().control_epoch, Some(1));
    assert_eq!(
        agent_conn.hello().lease_id.as_ref(),
        Some(&agent_lease.lease_id)
    );

    let agent_cmd_seq = agent_conn.hello().up_next_seq;
    agent_conn
        .send_data(agent_cmd_seq, b"echo lease_agent_\"\"ok\n")
        .await
        .expect("agent send_data");

    let mut agent_out = Vec::new();
    let mut saw_agent_ack = false;
    while !(saw_agent_ack && String::from_utf8_lossy(&agent_out).contains("lease_agent_ok")) {
        match recv_channel_frame_with_timeout(&mut agent_conn).await {
            Some(ChannelFrame::Data { seq, payload }) => {
                agent_out.extend_from_slice(&payload);
                agent_conn
                    .send_ack(ChannelDirection::Down, seq)
                    .await
                    .expect("agent send_ack");
            }
            Some(ChannelFrame::Control(ChannelControlFrame::Ack {
                dir: ChannelDirection::Up,
                seq,
            })) if seq == agent_cmd_seq => {
                saw_agent_ack = true;
            }
            Some(ChannelFrame::Control(_)) => {}
            None => panic!("agent channel closed before initial output"),
        }
    }

    // 2. Human takes over the lease; agent is demoted in-place and auto-acks.
    let human_lease = client
        .lease_acquire(&LeaseAcquireRequest {
            session_id: human.session_id.clone(),
            cap_token: Some(human.cap_token.clone()),
            channel_id: opened.channel_id.clone(),
            mode: LeaseMode::Takeover,
            ttl_ms: Some(30_000),
            actor: Some(LeaseActor::Human),
            note: Some("human takeover".to_owned()),
        })
        .await
        .expect("lease_acquire takeover");
    assert_eq!(human_lease.state, LeaseState::Held);
    assert_eq!(human_lease.control_epoch, 2);
    assert_eq!(human_lease.depth, Some(2));

    let agent_epoch1_end_seq;
    loop {
        match recv_channel_frame_with_timeout(&mut agent_conn).await {
            Some(ChannelFrame::Data { seq, .. }) => {
                agent_conn
                    .send_ack(ChannelDirection::Down, seq)
                    .await
                    .expect("agent send_ack during demotion");
            }
            Some(ChannelFrame::Control(ChannelControlFrame::Role {
                role,
                reason,
                control_epoch,
                epoch_end_seq,
                ..
            })) => {
                assert_eq!(role, ChannelRole::Observe);
                assert_eq!(reason, LeaseRoleReason::Takeover);
                assert_eq!(control_epoch, 2);
                agent_epoch1_end_seq = epoch_end_seq.expect("demotion carries epoch_end_seq");
                assert_eq!(agent_epoch1_end_seq, agent_cmd_seq + 1);
                break;
            }
            Some(ChannelFrame::Control(_)) => {}
            None => panic!("agent channel closed before Role demotion frame"),
        }
    }
    assert_eq!(agent_conn.role(), ChannelRole::Observe);
    assert_eq!(agent_conn.control_epoch(), Some(2));
    assert_eq!(agent_conn.hello().role, ChannelRole::Observe);
    assert_eq!(agent_conn.hello().control_epoch, Some(2));
    assert_eq!(agent_conn.hello().lease_id, None);

    // 3. Human attaches as controller, sends input, renews lease, and releases with restore=true.
    let mut human_conn = client
        .channel_attach(
            &human.session_id,
            &human.cap_token,
            &opened.channel_id,
            ChannelRole::Control,
            None,
        )
        .await
        .expect("human channel_attach control");
    assert_eq!(human_conn.role(), ChannelRole::Control);
    assert_eq!(human_conn.control_epoch(), Some(2));
    assert_eq!(
        human_conn.hello().lease_id.as_ref(),
        Some(&human_lease.lease_id)
    );

    let human_cmd_seq = human_conn.hello().up_next_seq;
    assert!(human_cmd_seq >= agent_epoch1_end_seq);
    human_conn
        .send_data(human_cmd_seq, b"echo lease_human_\"\"ok\n")
        .await
        .expect("human send_data");

    let mut human_out = Vec::new();
    let mut saw_human_ack = false;
    while !(saw_human_ack && String::from_utf8_lossy(&human_out).contains("lease_human_ok")) {
        match recv_channel_frame_with_timeout(&mut human_conn).await {
            Some(ChannelFrame::Data { seq, payload }) => {
                human_out.extend_from_slice(&payload);
                human_conn
                    .send_ack(ChannelDirection::Down, seq)
                    .await
                    .expect("human send_ack");
            }
            Some(ChannelFrame::Control(ChannelControlFrame::Ack {
                dir: ChannelDirection::Up,
                seq,
            })) if seq == human_cmd_seq => {
                saw_human_ack = true;
            }
            Some(ChannelFrame::Control(_)) => {}
            None => panic!("human channel closed before output"),
        }
    }

    // Demoted agent continues receiving output as observer (proving role_ack succeeded).
    let mut agent_obs_out = Vec::new();
    while !String::from_utf8_lossy(&agent_obs_out).contains("lease_human_ok") {
        match recv_channel_frame_with_timeout(&mut agent_conn).await {
            Some(ChannelFrame::Data { seq, payload }) => {
                agent_obs_out.extend_from_slice(&payload);
                agent_conn
                    .send_ack(ChannelDirection::Down, seq)
                    .await
                    .expect("agent observer send_ack");
            }
            Some(ChannelFrame::Control(_)) => {}
            None => panic!("demoted agent closed before observing human output"),
        }
    }

    let renewed = client
        .lease_renew(&LeaseRenewRequest {
            session_id: human.session_id.clone(),
            cap_token: Some(human.cap_token.clone()),
            lease_id: human_lease.lease_id.clone(),
            ttl_ms: Some(45_000),
        })
        .await
        .expect("lease_renew");
    assert_eq!(renewed.lease_id, human_lease.lease_id);
    assert!(renewed.expires_at_millis >= human_lease.expires_at_millis.unwrap_or(0));

    let released = client
        .lease_release(&LeaseReleaseRequest {
            session_id: human.session_id.clone(),
            cap_token: Some(human.cap_token.clone()),
            lease_id: human_lease.lease_id.clone(),
            restore: true,
        })
        .await
        .expect("lease_release restore=true");
    assert!(released.ok);
    assert_eq!(released.control_epoch, 3);

    // Human connection receives Released demotion; agent connection receives Restored upgrade.
    let human_epoch2_end_seq;
    loop {
        match recv_channel_frame_with_timeout(&mut human_conn).await {
            Some(ChannelFrame::Data { seq, .. }) => {
                human_conn
                    .send_ack(ChannelDirection::Down, seq)
                    .await
                    .expect("human send_ack during release");
            }
            Some(ChannelFrame::Control(ChannelControlFrame::Role {
                role,
                reason,
                control_epoch,
                epoch_end_seq,
                ..
            })) => {
                assert_eq!(role, ChannelRole::Observe);
                assert_eq!(reason, LeaseRoleReason::Released);
                assert_eq!(control_epoch, 3);
                human_epoch2_end_seq = epoch_end_seq.expect("released role carries epoch_end_seq");
                assert_eq!(human_epoch2_end_seq, human_cmd_seq + 1);
                break;
            }
            Some(ChannelFrame::Control(_)) => {}
            None => panic!("human channel closed before Released Role frame"),
        }
    }
    assert_eq!(human_conn.role(), ChannelRole::Observe);
    assert_eq!(human_conn.control_epoch(), Some(3));

    let restored_up_next_seq;
    let restored_lease_id;
    loop {
        match recv_channel_frame_with_timeout(&mut agent_conn).await {
            Some(ChannelFrame::Data { seq, .. }) => {
                agent_conn
                    .send_ack(ChannelDirection::Down, seq)
                    .await
                    .expect("agent send_ack before restore");
            }
            Some(ChannelFrame::Control(ChannelControlFrame::Role {
                role,
                reason,
                control_epoch,
                up_next_seq,
                lease_id,
                ..
            })) => {
                assert_eq!(role, ChannelRole::Control);
                assert_eq!(reason, LeaseRoleReason::Restored);
                assert_eq!(control_epoch, 3);
                restored_up_next_seq = up_next_seq;
                restored_lease_id = lease_id.expect("restored Role carries lease_id");
                break;
            }
            Some(ChannelFrame::Control(_)) => {}
            None => panic!("agent channel closed before Restored Role frame"),
        }
    }
    assert_eq!(agent_conn.role(), ChannelRole::Control);
    assert_eq!(agent_conn.control_epoch(), Some(3));
    assert_eq!(agent_conn.hello().role, ChannelRole::Control);
    assert_eq!(agent_conn.hello().control_epoch, Some(3));
    assert_eq!(
        agent_conn.hello().lease_id.as_ref(),
        Some(&restored_lease_id)
    );

    // Sending input as the restored controller only succeeds if recv() auto-sent role_ack(3).
    agent_conn
        .send_data(restored_up_next_seq, b"echo lease_restored_\"\"ok\n")
        .await
        .expect("restored agent send_data");

    let mut restored_out = Vec::new();
    let mut saw_restored_ack = false;
    while !(saw_restored_ack
        && String::from_utf8_lossy(&restored_out).contains("lease_restored_ok"))
    {
        match recv_channel_frame_with_timeout(&mut agent_conn).await {
            Some(ChannelFrame::Data { seq, payload }) => {
                restored_out.extend_from_slice(&payload);
                agent_conn
                    .send_ack(ChannelDirection::Down, seq)
                    .await
                    .expect("restored agent send_ack");
            }
            Some(ChannelFrame::Control(ChannelControlFrame::Ack {
                dir: ChannelDirection::Up,
                seq,
            })) if seq == restored_up_next_seq => {
                saw_restored_ack = true;
            }
            Some(ChannelFrame::Control(_)) => {}
            None => panic!("restored agent channel closed before output"),
        }
    }

    // 4. Reattach with prior control_epoch via bearer and ticket; settle unacked seqs.
    let mut epoch1_reattach = client
        .channel_attach_with_epoch(
            &agent.session_id,
            &agent.cap_token,
            &opened.channel_id,
            ChannelRole::Observe,
            None,
            Some(1),
        )
        .await
        .expect("channel_attach_with_epoch");
    assert_eq!(epoch1_reattach.hello().control_epoch, Some(3));
    assert_eq!(
        epoch1_reattach.hello().prior_epoch_end_seq,
        Some(agent_epoch1_end_seq)
    );
    assert_eq!(epoch1_reattach.hello().prior_epoch_unknown, None);
    assert_eq!(
        epoch1_reattach.hello().settle_prior_up_seq(agent_cmd_seq),
        Some(UpFrameSettlement::Applied)
    );
    assert_eq!(
        epoch1_reattach
            .hello()
            .settle_prior_up_seq(agent_epoch1_end_seq),
        Some(UpFrameSettlement::Discarded)
    );

    let obs_ticket = client
        .channel_attach_ticket(&ChannelAttachTicketRequest {
            session_id: human.session_id.clone(),
            cap_token: human.cap_token.clone(),
            channel_id: opened.channel_id.clone(),
            role: ChannelRole::Observe,
        })
        .await
        .expect("channel_attach_ticket observe");
    let mut epoch2_reattach = client
        .channel_attach_ticket_with_epoch(
            &opened.channel_id,
            ChannelRole::Observe,
            &obs_ticket.ticket,
            None,
            Some(2),
        )
        .await
        .expect("channel_attach_ticket_with_epoch");
    assert_eq!(epoch2_reattach.hello().control_epoch, Some(3));
    assert_eq!(
        epoch2_reattach.hello().prior_epoch_end_seq,
        Some(human_epoch2_end_seq)
    );
    assert_eq!(
        epoch2_reattach.hello().settle_prior_up_seq(human_cmd_seq),
        Some(UpFrameSettlement::Applied)
    );
    assert_eq!(
        epoch2_reattach
            .hello()
            .settle_prior_up_seq(human_epoch2_end_seq),
        Some(UpFrameSettlement::Discarded)
    );

    epoch1_reattach.close().await.expect("close epoch1");
    epoch2_reattach.close().await.expect("close epoch2");
    human_conn.close().await.expect("close human");
    agent_conn.close().await.expect("close agent");

    let closed = client
        .channel_close(&ChannelCloseRequest {
            session_id: human.session_id.clone(),
            cap_token: human.cap_token.clone(),
            channel_id: opened.channel_id,
        })
        .await
        .expect("channel_close");
    assert!(closed.ok);

    client
        .close_session(&SessionCloseRequest::new(agent.session_id, agent.cap_token))
        .await
        .expect("close agent session");
    client
        .close_session(&SessionCloseRequest::new(human.session_id, human.cap_token))
        .await
        .expect("close human session");
}

#[cfg(all(unix, feature = "preview"))]
#[tokio::test(flavor = "multi_thread")]
async fn client_drives_control_lease_lifecycle_over_tcp() {
    let base = spawn_server().await;
    let client = Client::new(base).expect("client");
    let workspace = tempfile::tempdir().expect("tempdir");
    let ws_str = workspace
        .path()
        .canonicalize()
        .expect("canonicalize")
        .to_string_lossy()
        .into_owned();
    run_lease_lifecycle_scenario(&client, &ws_str).await;
}

#[cfg(all(unix, feature = "preview"))]
#[tokio::test(flavor = "multi_thread")]
async fn client_drives_control_lease_lifecycle_over_unix_socket() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let sock_dir = tmp.path().join("run");
    std::fs::create_dir(&sock_dir).expect("create sock dir");
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700))
        .expect("chmod 0700");
    let sock_path = sock_dir.join("axp.sock");

    let state = axp_transport::AppState::new()
        .with_policy(axp_transport::ServerPolicy::default().with_allow_dev_none(true));
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let serve_path = sock_path.clone();
    let server = tokio::spawn(async move {
        axp_transport::serve_unix_with_shutdown(&serve_path, state, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });

    let mut ready = false;
    for _ in 0..100 {
        if tokio::net::UnixStream::connect(&sock_path).await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(ready, "Unix socket server did not start listening");

    let client = Client::new_unix(&sock_path).expect("Client::new_unix");
    let ws_str = tmp
        .path()
        .canonicalize()
        .expect("canonicalize")
        .to_string_lossy()
        .into_owned();

    run_lease_lifecycle_scenario(&client, &ws_str).await;

    let _ = shutdown_tx.send(());
    server
        .await
        .expect("server task join")
        .expect("serve_unix_with_shutdown returned Ok");
    assert!(
        !sock_path.exists(),
        "socket file should be removed on shutdown"
    );
}

/// Answer every connection with `response` and report the raw requests.
async fn spawn_canned_server(
    response: String,
) -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut raw = Vec::new();
            let mut chunk = [0_u8; 4096];
            loop {
                let n = stream.read(&mut chunk).await.unwrap_or(0);
                raw.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&raw);
                let complete = text.split_once("\r\n\r\n").is_some_and(|(head, body)| {
                    let length = head
                        .lines()
                        .filter_map(|line| line.split_once(':'))
                        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    body.len() >= length
                });
                if complete || n == 0 {
                    break;
                }
            }
            let _ = tx.send(String::from_utf8_lossy(&raw).into_owned());
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    (format!("http://{addr}"), rx)
}

#[tokio::test]
async fn redirects_are_refused_and_never_forward_the_session_token() {
    const TOKEN: &str = "ct_redirect_secret";
    let sid = SessionId("s_redirect".to_owned());
    let artifact_id = "a".repeat(64);

    for status in [301_u16, 302, 303, 307, 308] {
        let (target, mut target_requests) = spawn_canned_server(
            "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}".to_owned(),
        )
        .await;
        let (origin, mut origin_requests) = spawn_canned_server(format!(
            "HTTP/1.1 {status} Redirect\r\nlocation: {}/moved?ticket=leak#part\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            target.replace("http://", "http://user:pass@")
        ))
        .await;
        let client = Client::new(&origin).expect("client");
        let mut sink = Vec::new();

        let errors = [
            client.discover().await.expect_err("discover"),
            client
                .index(&IndexRequest::new(sid.clone(), TOKEN))
                .await
                .expect_err("index"),
            client
                .attach_job_events_stream(&JobAttachRequest::new(
                    sid.clone(),
                    TOKEN,
                    JobId("j_1".to_owned()),
                ))
                .await
                .expect_err("attach"),
            client
                .put_artifact(&sid, TOKEN, "text/plain", b"data".to_vec())
                .await
                .expect_err("put"),
            client
                .get_artifact(&sid, TOKEN, &artifact_id)
                .await
                .expect_err("get"),
            client
                .download_artifact_to_writer(&sid, TOKEN, &artifact_id, &mut sink)
                .await
                .expect_err("download"),
        ];
        for err in &errors {
            assert!(
                matches!(err, Error::RedirectRefused { status: got, location: Some(location) }
                    if *got == status && *location == format!("{target}/moved")),
                "status {status}: unexpected error {err:?}"
            );
        }

        let mut token_requests = 0;
        for _ in 0..errors.len() {
            let request = origin_requests.recv().await.expect("origin request");
            token_requests += usize::from(request.contains(TOKEN));
        }
        assert_eq!(
            token_requests,
            errors.len() - 1,
            "only discover has no token"
        );
        assert!(
            target_requests.try_recv().is_err(),
            "status {status}: the redirect target received a request"
        );
    }
}

#[tokio::test]
async fn call_with_bearer_decodes_jsonrpc_error_on_non_2xx() {
    for (status, code, message) in [
        (401_u16, -32004_i64, "unauthorized"),
        (403_u16, -32003_i64, "forbidden"),
        (500_u16, -32603_i64, "internal error"),
    ] {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "error": {
                "code": code,
                "message": message,
            }
        })
        .to_string();
        let response = format!(
            "HTTP/1.1 {status} Error\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        let (base, _requests) = spawn_canned_server(response).await;
        let client = Client::new(&base).expect("client");
        let err = client
            .index(&IndexRequest::new(SessionId("s_err".to_owned()), "ct_err"))
            .await
            .expect_err("non-2xx jsonrpc error");
        match err {
            Error::Rpc {
                code: got_code,
                message: got_message,
                ..
            } => {
                assert_eq!(got_code, code, "status {status}");
                assert_eq!(got_message, message, "status {status}");
            }
            other => panic!("status {status}: expected Error::Rpc, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn call_with_bearer_falls_back_to_http_status_on_non_rpc_body() {
    for (status, content_type, body) in [
        (502_u16, "text/plain", "bad gateway"),
        (403_u16, "text/html", "<html><body>Forbidden</body></html>"),
    ] {
        let response = format!(
            "HTTP/1.1 {status} Error\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        let (base, _requests) = spawn_canned_server(response).await;
        let client = Client::new(&base).expect("client");
        let err = client
            .index(&IndexRequest::new(SessionId("s_err".to_owned()), "ct_err"))
            .await
            .expect_err("non-rpc non-2xx body");
        assert!(
            matches!(err, Error::HttpStatus(got) if got == status),
            "expected HttpStatus({status}), got {err:?}"
        );
    }
}

#[tokio::test]
async fn call_with_bearer_caps_oversized_non_2xx_error_body() {
    let padding = "x".repeat(64 * 1024 + 1024);
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "error": {
            "code": -32603,
            "message": padding,
        }
    })
    .to_string();
    let response = format!(
        "HTTP/1.1 500 Internal Server Error\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let (base, _requests) = spawn_canned_server(response).await;
    let client = Client::new(&base).expect("client");
    let err = client
        .index(&IndexRequest::new(SessionId("s_err".to_owned()), "ct_err"))
        .await
        .expect_err("oversized non-2xx body");
    assert!(
        matches!(err, Error::HttpStatus(500)),
        "expected HttpStatus(500), got {err:?}"
    );
}
