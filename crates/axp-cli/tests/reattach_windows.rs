#![cfg(windows)]
//! RFC 0009 over the real `axp.exe`: a server process that a test kills, its
//! keepers, and their named pipe links.
//!
//! `AXP_HELPER_EXE` names the binary when the test runs away from its build.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};

use axp_client::{ChannelFrame, Client};
use axp_proto::{
    ChannelControlFrame, ChannelDirection, ChannelId, ChannelRole, ChannelState, JobId,
    JobStatusProto, JobStatusResponse, PROTOCOL_VERSION, PROTOCOL_VERSION_0_2,
};
use base64::Engine as _;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

const WAIT: Duration = Duration::from_secs(30);
const START_WAIT: Duration = Duration::from_secs(120);
const TOKEN: &str = "reattach-windows-secret";
/// Runs until the workspace has a file `go`, then exits with code 9.
const JOB: &str = "echo one& for /l %i in (1,0,2) do @if exist go (echo two& exit 9) else ping -n 2 127.0.0.1 >nul";

struct Host {
    dir: tempfile::TempDir,
    exe: PathBuf,
}

struct Server {
    child: std::process::Child,
    client: Client,
}

struct Session(Value);

impl Host {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join("ws")).expect("workspace");
        std::fs::create_dir(dir.path().join("secret")).expect("token directory");
        std::fs::write(dir.path().join("secret").join("token"), TOKEN).expect("token");
        Self {
            dir,
            exe: std::env::var_os("AXP_HELPER_EXE")
                .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_axp")), PathBuf::from),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    async fn start(&self, window_secs: u64) -> Server {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("free port")
            .port();
        let log = std::fs::File::create(self.path("server.log")).expect("server log");
        let mut child = std::process::Command::new(&self.exe)
            .args(["serve", "--allow-dev-none", "--addr"])
            .arg(format!("127.0.0.1:{port}"))
            .arg("--bootstrap-token-file")
            .arg(self.path("secret").join("token"))
            .arg("--workspace-root")
            .arg(self.path("ws"))
            .arg("--state-dir")
            .arg(self.path("state"))
            .args(["--reattach-window-secs", &window_secs.to_string()])
            .stdin(Stdio::null())
            .stdout(log.try_clone().expect("server log"))
            .stderr(log)
            .spawn()
            .expect("start axp serve");
        let client = Client::new(format!("http://127.0.0.1:{port}")).expect("client");
        let deadline = Instant::now() + START_WAIT;
        while client.discover().await.is_err() {
            let ended = child.try_wait().expect("try_wait");
            assert!(
                ended.is_none() && Instant::now() < deadline,
                "server did not start: {}",
                std::fs::read_to_string(self.path("server.log")).unwrap_or_default()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Server { child, client }
    }

    fn state_stop(&self) -> std::process::Output {
        std::process::Command::new(&self.exe)
            .args(["state", "stop", "--state-dir"])
            .arg(self.path("state"))
            .output()
            .expect("run axp state stop")
    }

    fn keeper_alive(&self, owner: &str) -> bool {
        axp_core::keeper::records::read_identity(&self.path("state").join("keepers").join(owner))
            .ok()
            .flatten()
            .is_some_and(|id| axp_core::keeper::records::is_keeper_identity_alive(&id))
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.state_stop();
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    async fn open(&self, host: &Host, tier: &str) -> Session {
        let open = self
            .client
            .open_session_with_token(
                &from(json!({
                    "protocol_version": PROTOCOL_VERSION,
                    "resources": [{ "kind": "workspace", "id": host.path("ws") }],
                    "sandbox_tier": tier,
                    "capabilities": [
                        "fs.read($workspace)",
                        "fs.write($workspace)",
                        "proc.spawn",
                        "channel.open(terminal)",
                        "channel.control(terminal)",
                        "channel.observe(terminal)",
                    ],
                    "profiles": {
                        "axp.core": ["1.0"],
                        "axp.execution": ["1.0"],
                        "axp.state": ["1.0"],
                        "axp.artifact": ["1.0"],
                        "axp.channel": ["0.1"],
                        "axp.terminal": ["0.1"],
                    },
                })),
                TOKEN,
            )
            .await
            .expect("session.open");
        Session(json!({ "session_id": open.session_id, "cap_token": open.cap_token }))
    }

    async fn start_job(&self, session: &Session, command: &str) -> JobId {
        self.client
            .start_job(&session.with(json!({ "kind": "command", "command": command })))
            .await
            .expect("job.start")
            .job_id
    }

    async fn job(&self, session: &Session, id: &JobId) -> JobStatusResponse {
        self.client
            .job_status(&session.with(json!({ "job_id": id })))
            .await
            .expect("job.status")
    }

    async fn job_end(&self, session: &Session, id: &JobId) -> JobStatusProto {
        let deadline = Instant::now() + WAIT;
        loop {
            let status = self.job(session, id).await.status;
            if !matches!(status, JobStatusProto::Running) {
                return status;
            }
            assert!(Instant::now() < deadline, "job {} still runs", id.as_str());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn output(&self, session: &Session, id: &JobId) -> String {
        // The session is `1.0.0`: structured events with 1-based sequence numbers and base64
        // log data. A client of a restarted server has no version on record and sends no
        // `format`, which is what `1.x` needs.
        let mut stream = self
            .client
            .attach_job_events_stream(&session.with(json!({ "job_id": id, "from_offset": 0 })))
            .await
            .expect("job log");
        let mut seqs = Vec::new();
        let mut bytes = Vec::new();
        while let Some(frame) = stream.next_event().await.expect("job event") {
            seqs.push(frame.seq());
            if let axp_proto::JobEventFrame::Log { data, .. } = frame {
                bytes.extend(
                    base64::engine::general_purpose::STANDARD
                        .decode(data)
                        .expect("base64 log data"),
                );
            }
        }
        assert_eq!(seqs, (1..=seqs.len() as u64).collect::<Vec<_>>());
        String::from_utf8_lossy(&bytes).into_owned()
    }

    async fn open_terminal(&self, session: &Session) -> ChannelId {
        self.client
            .channel_open(&session.with(json!({
                "kind": "terminal",
                "params": { "argv": ["cmd.exe", "/d", "/k", "echo READY_%OS%"] },
            })))
            .await
            .expect("channel.open")
            .channel_id
    }

    async fn attach(&self, session: &Session, id: &ChannelId) -> Terminal {
        let sid = from(session.0["session_id"].clone());
        let token: String = from(session.0["cap_token"].clone());
        let deadline = Instant::now() + WAIT;
        loop {
            match self
                .client
                .channel_attach(&sid, &token, id, ChannelRole::Control, Some(0))
                .await
            {
                Ok(conn) => {
                    return Terminal {
                        conn,
                        output: String::new(),
                        acked: None,
                    };
                }
                Err(err) => assert!(Instant::now() < deadline, "attach: {err}"),
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

impl Session {
    fn with<T: DeserializeOwned>(&self, extra: Value) -> T {
        let mut params = self.0.clone();
        for (k, v) in extra.as_object().expect("object") {
            params[k] = v.clone();
        }
        from(params)
    }
}

fn from<T: DeserializeOwned>(value: Value) -> T {
    serde_json::from_value(value).expect("request shape")
}

struct Terminal {
    conn: axp_client::ChannelConnection,
    output: String,
    acked: Option<u64>,
}

impl Terminal {
    async fn recv(&mut self) {
        let frame = tokio::time::timeout(WAIT, self.conn.recv())
            .await
            .unwrap_or_else(|_| panic!("no terminal frame in time after {:?}", self.output))
            .expect("terminal frame");
        match frame {
            Some(ChannelFrame::Data { seq, payload }) => {
                self.output.push_str(&String::from_utf8_lossy(&payload));
                let _ = self.conn.send_ack(ChannelDirection::Down, seq).await;
            }
            Some(ChannelFrame::Control(ChannelControlFrame::Ack {
                dir: ChannelDirection::Up,
                seq,
                ..
            })) => self.acked = Some(seq),
            Some(ChannelFrame::Control(ChannelControlFrame::End { .. })) | None => {
                panic!("the terminal ended after {:?}", self.output)
            }
            Some(_) => {}
        }
    }

    async fn until_output(&mut self, text: &str) {
        while !self.output.contains(text) {
            self.recv().await;
        }
    }

    async fn type_line(&mut self, seq: u64, line: &str) {
        self.conn
            .send_data(seq, format!("{line}\r").as_bytes())
            .await
            .expect("send input");
        while self.acked.is_none_or(|a| a < seq) {
            self.recv().await;
        }
    }
}

async fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + WAIT;
    while !check() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn crash_keeps_job_and_terminal(tier: &str) {
    let host = Host::new();
    let server = host.start(120).await;
    let session = server.open(&host, tier).await;
    let job = server.start_job(&session, JOB).await;
    assert_eq!(server.job(&session, &job).await.reattachable, Some(true));
    let channel = server.open_terminal(&session).await;
    let mut terminal = server.attach(&session, &channel).await;
    terminal.until_output("READY_Windows_NT").await;
    terminal.type_line(0, "echo A_%OS%").await;
    terminal.until_output("A_Windows_NT").await;
    terminal.conn.send_resize(1, 100, 40).await.expect("resize");
    terminal.type_line(2, "echo B_%OS%").await;
    terminal.until_output("B_Windows_NT").await;
    drop(terminal);
    // `TerminateProcess`: no shutdown code runs.
    drop(server);
    assert!(host.keeper_alive(job.as_str()));
    assert!(host.keeper_alive(channel.as_str()));
    std::fs::write(host.path("ws").join("go"), b"").expect("go");
    let keepers = host.path("state").join("keepers");
    eventually("the job ends while no server runs", || {
        keepers.join(job.as_str()).join("exit").exists()
    })
    .await;

    let server = host.start(120).await;
    assert_eq!(
        server.job_end(&session, &job).await,
        JobStatusProto::Exited { code: 9 }
    );
    let output = server.output(&session, &job).await;
    assert!(output.contains("one") && output.contains("two"), "{output}");

    let mut terminal = server.attach(&session, &channel).await;
    assert_eq!(terminal.conn.hello().up_next_seq, 3);
    terminal.type_line(3, "echo C_%OS%").await;
    terminal.until_output("C_Windows_NT").await;
    assert!(terminal.output.contains("READY_Windows_NT"));
    drop(terminal);

    server
        .client
        .channel_close(&session.with(json!({ "channel_id": channel })))
        .await
        .expect("channel.close");
    eventually("the close ends the keeper", || {
        !host.keeper_alive(channel.as_str())
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn crash_keeps_a_dev_none_job_and_terminal() {
    crash_keeps_job_and_terminal("dev-none").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn crash_keeps_a_process_token_job_and_terminal() {
    crash_keeps_job_and_terminal("process-token").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reattached_job_still_runs_and_can_be_cancelled() {
    let host = Host::new();
    let server = host.start(120).await;
    let session = server.open(&host, "dev-none").await;
    let job = server.start_job(&session, JOB).await;
    drop(server);

    let server = host.start(120).await;
    assert_eq!(
        server.job(&session, &job).await.status,
        JobStatusProto::Running
    );
    server
        .client
        .cancel_job(&session.with(json!({ "job_id": job })))
        .await
        .expect("job.cancel");
    assert_eq!(server.job_end(&session, &job).await, JobStatusProto::Killed);
    eventually("the keeper ends", || !host.keeper_alive(job.as_str())).await;
}

/// RFC 0009 §7: output past the log byte cap kills the tree.
#[tokio::test(flavor = "multi_thread")]
async fn output_past_the_log_cap_fails_the_job() {
    let host = Host::new();
    std::fs::write(host.path("ws").join("big"), vec![b'x'; 1 << 20]).expect("output file");
    let server = host.start(120).await;
    let session = server.open(&host, "dev-none").await;
    let job = server
        .start_job(&session, "for /l %i in (1,0,2) do @type big")
        .await;
    let status = server.job_end(&session, &job).await;
    assert!(
        matches!(&status, JobStatusProto::Failed { reason, .. } if reason == "log buffer overflow"),
        "{status:?}"
    );
    eventually("the keeper ends", || !host.keeper_alive(job.as_str())).await;
}

/// Windows cannot enforce `kernel-lsm` or a `container` without an environment.
/// Nothing starts under them, with or without a keeper. A `1.x` session with a tier that the
/// host cannot run does not even open.
#[tokio::test(flavor = "multi_thread")]
async fn tier_that_windows_cannot_enforce_starts_nothing() {
    for window_secs in [0, 120] {
        let host = Host::new();
        let server = host.start(window_secs).await;
        for (tier, version) in [
            ("kernel-lsm", PROTOCOL_VERSION),
            ("kernel-lsm", PROTOCOL_VERSION_0_2),
            ("container", PROTOCOL_VERSION),
            ("container", PROTOCOL_VERSION_0_2),
        ] {
            let case = format!("{tier} {version}, window {window_secs}");
            let request = json!({
                "protocol_version": version,
                "sandbox_tier": tier,
                "resources": [{ "kind": "workspace", "id": host.path("ws") }],
                "capabilities": ["proc.spawn"],
            });
            let open = server
                .client
                .open_session_with_token(&from(request), TOKEN)
                .await;
            if tier == "kernel-lsm" && version == PROTOCOL_VERSION {
                let err = open.expect_err("the host cannot run kernel-lsm");
                assert!(
                    err.to_string()
                        .contains("tier `kernel-lsm` unavailable: this host does not support it"),
                    "{case}: {err}"
                );
                continue;
            }
            let open = open.unwrap_or_else(|err| panic!("{case}: {err}"));
            let session =
                Session(json!({ "session_id": open.session_id, "cap_token": open.cap_token }));
            let job = server
                .client
                .start_job(&session.with(json!({ "kind": "command", "command": "echo x> ran" })))
                .await;
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(!host.path("ws").join("ran").exists(), "{case}: a job ran");
            assert!(job.is_err(), "{case}: {job:?}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn window_end_and_state_stop_end_the_keepers() {
    let host = Host::new();
    let server = host.start(2).await;
    let session = server.open(&host, "dev-none").await;
    let job = server.start_job(&session, JOB).await;
    let channel = server.open_terminal(&session).await;
    let refused = host.state_stop();
    assert!(!refused.status.success());
    drop(server);
    eventually("the window ends both keepers", || {
        !host.keeper_alive(job.as_str()) && !host.keeper_alive(channel.as_str())
    })
    .await;

    let server = host.start(120).await;
    assert_eq!(
        server.job_end(&session, &job).await,
        JobStatusProto::Interrupted
    );
    assert_eq!(
        server
            .client
            .channel_status(&session.with(json!({ "channel_id": channel })))
            .await
            .expect("channel.status")
            .state,
        ChannelState::Closed
    );
    let job = server.start_job(&session, JOB).await;
    drop(server);
    assert!(host.keeper_alive(job.as_str()));
    let stopped = host.state_stop();
    assert!(
        stopped.status.success(),
        "{}",
        String::from_utf8_lossy(&stopped.stderr)
    );
    assert!(
        !host.keeper_alive(job.as_str()),
        "a keeper outlived the stop"
    );
}

/// RFC 0009 §3: a keeper must leave the server's Job Object. A `dev-none` job
/// runs in one that forbids it.
#[tokio::test(flavor = "multi_thread")]
async fn server_in_a_job_object_without_breakaway_refuses_to_start() {
    let host = Host::new();
    let server = host.start(120).await;
    let session = server.open(&host, "dev-none").await;
    let nested = server
        .start_job(
            &session,
            &format!(
                "{} serve --addr 127.0.0.1:0 --workspace-root {ws} --bootstrap-token-file {} \
                 --state-dir {} --reattach-window-secs 60",
                host.exe.display(),
                host.path("secret").join("token").display(),
                host.path("nested-state").display(),
                ws = host.path("ws").display(),
            ),
        )
        .await;
    let status = server.job_end(&session, &nested).await;
    assert!(
        matches!(status, JobStatusProto::Exited { code } if code != 0),
        "{status:?}"
    );
    let output = server.output(&session, &nested).await;
    assert!(output.contains("Job Object"), "{output}");
}

/// RFC 0009 §4: the Job Object ends with its keeper, and the next start
/// removes the job's AppContainer profile.
#[tokio::test(flavor = "multi_thread")]
async fn lost_keeper_takes_its_tree_with_it() {
    let host = Host::new();
    let server = host.start(120).await;
    let session = server.open(&host, "process-token").await;
    // Waits without `ping`, so the file grows as long as the tree lives.
    let job = server
        .start_job(
            &session,
            "for /l %i in (1,0,2) do @(echo x>>beat& ping -n 2 127.0.0.1 >nul)",
        )
        .await;
    let beat = host.path("ws").join("beat");
    eventually("the tree runs", || beat.exists()).await;
    let keepers = host.path("state").join("keepers");
    let identity = axp_core::keeper::records::read_identity(&keepers.join(job.as_str()))
        .expect("read identity")
        .expect("keeper identity");
    let killed = std::process::Command::new("taskkill")
        .args(["/F", "/PID", &identity.pid.to_string()])
        .output()
        .expect("taskkill");
    assert!(killed.status.success());
    assert_eq!(
        server.job_end(&session, &job).await,
        JobStatusProto::Interrupted
    );
    let size = || std::fs::metadata(&beat).expect("beat").len();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let before = size();
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(size(), before, "the tree outlived its keeper");

    // The same loss with no server: the next start reports it.
    let job = server.start_job(&session, JOB).await;
    let identity = axp_core::keeper::records::read_identity(&keepers.join(job.as_str()))
        .expect("read identity")
        .expect("keeper identity");
    drop(server);
    let killed = std::process::Command::new("taskkill")
        .args(["/F", "/PID", &identity.pid.to_string()])
        .output()
        .expect("taskkill");
    assert!(killed.status.success());
    let server = host.start(120).await;
    assert_eq!(
        server.job_end(&session, &job).await,
        JobStatusProto::Interrupted
    );
}
