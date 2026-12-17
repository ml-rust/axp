#![cfg(any(target_os = "linux", target_os = "macos"))]
//! RFC 0009 conformance over the real `axp` binary: the server is a process
//! that a test kills, and every keeper runs from `<state_dir>/bin/axp-<sha256>`.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use axp_client::{ChannelFrame, Client};
use axp_proto::{
    ChannelCloseReason, ChannelControlFrame, ChannelDirection, ChannelId, ChannelRole,
    ChannelState, ChannelStatusResponse, JobId, JobStatusProto, JobStatusResponse,
    PROTOCOL_VERSION,
};
use base64::Engine as _;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const WAIT: Duration = Duration::from_secs(15);
/// A start hashes and copies a debug binary of several hundred megabytes.
const START_WAIT: Duration = Duration::from_secs(90);

// ── Host ────────────────────────────────────────────────────────────────────

struct Host {
    dir: tempfile::TempDir,
    exe: PathBuf,
}

struct Server {
    child: std::process::Child,
    client: Client,
}

/// The credentials of one session, merged into every request.
struct Session(Value);

impl Host {
    fn new() -> Self {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
        std::fs::create_dir(dir.path().join("ws")).expect("workspace");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("private socket directory");
        let exe = PathBuf::from(env!("CARGO_BIN_EXE_axp"));
        let host = Self { dir, exe };
        host.link_staged_binary();
        host
    }

    /// Link the binary where the server stages its keeper. The server would
    /// copy it, and a debug binary is hundreds of megabytes.
    fn link_staged_binary(&self) {
        let bin = self.path("state").join("bin");
        std::fs::create_dir_all(&bin).expect("keeper binary directory");
        std::fs::hard_link(&self.exe, bin.join(staged_name(&self.exe)))
            .expect("link the staged binary");
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn ws(&self, name: &str) -> PathBuf {
        self.path("ws").join(name)
    }

    fn touch(&self, name: &str) {
        std::fs::write(self.ws(name), b"").expect("touch");
    }

    async fn start(&self, window_secs: u64, extra: &[&str]) -> Server {
        let socket = self.path("axp.sock");
        let _ = std::fs::remove_file(&socket);
        let log = std::fs::File::create(self.path("server.log")).expect("server log");
        let mut child = std::process::Command::new(&self.exe)
            .arg("serve")
            .arg("--allow-dev-none")
            .arg("--socket")
            .arg(&socket)
            .arg("--state-dir")
            .arg(self.path("state"))
            .args(["--reattach-window-secs", &window_secs.to_string()])
            .args(extra)
            .stdin(Stdio::null())
            .stdout(log.try_clone().expect("server log"))
            .stderr(log)
            .spawn()
            .expect("start axp serve");
        let deadline = Instant::now() + START_WAIT;
        loop {
            if socket.exists() {
                let client = Client::new_unix(&socket).expect("client");
                if client.discover().await.is_ok() {
                    return Server { child, client };
                }
            }
            let ended = child.try_wait().expect("try_wait");
            assert!(
                ended.is_none() && Instant::now() < deadline,
                "server did not start: {}",
                std::fs::read_to_string(self.path("server.log")).unwrap_or_default()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// What a reader of a CI log needs to see why `owner` does not end.
    fn describe(&self, server: &Server, owner: &str) -> String {
        let run = |program: &str, args: &[&str]| {
            let out = std::process::Command::new(program).args(args).output();
            out.map_or_else(
                |e| format!("{program}: {e}"),
                |o| String::from_utf8_lossy(&o.stdout).into_owned(),
            )
        };
        let keeper = self.keeper_pid(owner).to_string();
        let server_pid = server.child.id().to_string();
        let tree: String = run("ps", &["-axo", "pid,ppid,pgid,stat,etime,command"])
            .lines()
            .filter(|l| l.split_whitespace().take(3).any(|f| f == keeper))
            .map(|l| format!("{}\n", l.chars().take(160).collect::<String>()))
            .collect();
        let dir = self.path("state").join("keepers").join(owner);
        let files: Vec<_> = std::fs::read_dir(&dir)
            .map(|d| d.flatten().map(|e| e.file_name()).collect())
            .unwrap_or_default();
        let read = |path: PathBuf| std::fs::read_to_string(path).unwrap_or_default();
        let mut text = format!(
            "{owner}: keeper {keeper}, files {files:?}\n{tree}keeper.log:\n{}\nserver.log:\n{}\n",
            read(dir.join("keeper.log")),
            read(self.path("server.log")),
        );
        if cfg!(target_os = "macos") {
            for pid in [&keeper, &server_pid] {
                let open = run("lsof", &["-p", pid]).lines().count();
                text += &format!("\n{pid}: {open} open files\n");
                text.extend(
                    run("sample", &[pid, "1", "-mayDie"])
                        .lines()
                        .take(140)
                        .map(|l| format!("{}\n", l.chars().take(200).collect::<String>())),
                );
            }
        }
        text
    }

    fn state_stop(&self) -> std::process::Output {
        std::process::Command::new(&self.exe)
            .args(["state", "stop", "--state-dir"])
            .arg(self.path("state"))
            .output()
            .expect("run axp state stop")
    }

    fn keeper_pid(&self, owner: &str) -> i32 {
        let identity = axp_core::keeper::records::read_identity(
            &self.path("state").join("keepers").join(owner),
        )
        .expect("read identity")
        .expect("keeper identity");
        i32::try_from(identity.pid).expect("pid")
    }
}

impl Drop for Host {
    /// Leave no keeper behind. Every server of the test has ended by now.
    fn drop(&mut self) {
        let _ = self.state_stop();
    }
}

impl Server {
    /// End the server with `SIGKILL`: no shutdown code runs.
    fn crash(mut self) {
        self.child.kill().expect("kill the server");
        self.child.wait().expect("reap the server");
    }

    async fn open(&self, host: &Host) -> Session {
        self.open_with(host, &[]).await
    }

    /// Open a session that also holds the `extra` capabilities.
    async fn open_with(&self, host: &Host, extra: &[&str]) -> Session {
        self.open_profiles(host, extra, false).await
    }

    /// Like `open_with`, and also asks for `axp.code`. The server needs `--allow-code-jobs`.
    async fn open_with_code(&self, host: &Host, extra: &[&str]) -> Session {
        self.open_profiles(host, extra, true).await
    }

    async fn open_profiles(&self, host: &Host, extra: &[&str], code: bool) -> Session {
        let mut capabilities = vec![
            "fs.read($workspace)",
            "fs.write($workspace)",
            "proc.spawn",
            "channel.open(terminal)",
            "channel.control(terminal)",
            "channel.observe(terminal)",
        ];
        capabilities.extend(extra);
        let mut profiles = json!({
            "axp.core": ["1.0"],
            "axp.execution": ["1.0"],
            "axp.state": ["1.0"],
            "axp.artifact": ["1.0"],
            "axp.channel": ["0.1"],
            "axp.terminal": ["0.1"],
            "axp.lease": ["0.1"],
        });
        if code {
            profiles["axp.code"] = json!(["0.1"]);
        }
        let open = self
            .client
            .open_session(&from(json!({
                "protocol_version": PROTOCOL_VERSION,
                "resources": [{ "kind": "workspace", "id": host.path("ws") }],
                "sandbox_tier": "dev-none",
                "capabilities": capabilities,
                "profiles": profiles,
            })))
            .await
            .expect("session.open");
        Session(json!({ "session_id": open.session_id, "cap_token": open.cap_token }))
    }

    async fn start_job(&self, session: &Session, extra: Value) -> JobId {
        let mut params = json!({ "kind": "command" });
        merge(&mut params, extra);
        self.client
            .start_job(&session.with(params))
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
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn open_terminal(&self, session: &Session, script: &str) -> ChannelId {
        self.client
            .channel_open(&session.with(json!({
                "kind": "terminal",
                "params": { "argv": ["/bin/sh", "-c", script] },
            })))
            .await
            .expect("channel.open")
            .channel_id
    }

    async fn channel(&self, session: &Session, id: &ChannelId) -> ChannelStatusResponse {
        self.client
            .channel_status(&session.with(json!({ "channel_id": id })))
            .await
            .expect("channel.status")
    }

    async fn attach(&self, session: &Session, id: &ChannelId, role: ChannelRole) -> Terminal {
        self.attach_after(session, id, role, None).await
    }

    /// Attach as a client that last held control in `epoch`.
    async fn attach_after(
        &self,
        session: &Session,
        id: &ChannelId,
        role: ChannelRole,
        epoch: Option<u64>,
    ) -> Terminal {
        let (sid, token) = session.parts();
        // A reattached terminal takes control once its keeper answered.
        let deadline = Instant::now() + WAIT;
        loop {
            match self
                .client
                .channel_attach_with_epoch(&sid, &token, id, role, Some(0), epoch)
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

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Session {
    fn with<T: DeserializeOwned>(&self, extra: Value) -> T {
        let mut params = self.0.clone();
        merge(&mut params, extra);
        from(params)
    }

    fn parts(&self) -> (axp_proto::SessionId, String) {
        (
            from(self.0["session_id"].clone()),
            from(self.0["cap_token"].clone()),
        )
    }
}

fn merge(params: &mut Value, extra: Value) {
    for (k, v) in extra.as_object().expect("object") {
        params[k] = v.clone();
    }
}

fn from<T: DeserializeOwned>(value: Value) -> T {
    serde_json::from_value(value).expect("request shape")
}

/// An attached terminal and everything it printed.
struct Terminal {
    conn: axp_client::ChannelConnection,
    output: String,
    acked: Option<u64>,
}

impl Terminal {
    async fn recv(&mut self) -> bool {
        let frame = tokio::time::timeout(WAIT, self.conn.recv())
            .await
            .expect("a terminal frame in time")
            .expect("terminal frame");
        match frame {
            Some(ChannelFrame::Data { seq, payload }) => {
                self.output.push_str(&String::from_utf8_lossy(&payload));
                // The server closes an ended terminal without waiting for this.
                let _ = self.conn.send_ack(ChannelDirection::Down, seq).await;
                true
            }
            Some(ChannelFrame::Control(ChannelControlFrame::Ack {
                dir: ChannelDirection::Up,
                seq,
                ..
            })) => {
                self.acked = Some(seq);
                true
            }
            Some(ChannelFrame::Control(ChannelControlFrame::End { .. })) | None => false,
            Some(_) => true,
        }
    }

    async fn until_output(&mut self, text: &str) {
        while !self.output.contains(text) {
            assert!(
                self.recv().await,
                "the terminal ended before `{text}`: {:?}",
                self.output
            );
        }
    }

    async fn type_line(&mut self, seq: u64, line: &str) {
        self.conn
            .send_data(seq, format!("{line}\n").as_bytes())
            .await
            .expect("send input");
        while self.acked.is_none_or(|a| a < seq) {
            assert!(self.recv().await, "the terminal ended before the ack");
        }
    }
}

// ── Processes ───────────────────────────────────────────────────────────────

/// Whether `pid` runs. A zombie counts as ended.
fn alive(pid: i32) -> bool {
    ps(pid, "stat=").is_some_and(|stat| !stat.starts_with(['Z', 'X']))
}

/// One `ps` column of `pid`, or `None` when no such process exists.
fn ps(pid: i32, column: &str) -> Option<String> {
    let out = std::process::Command::new("ps")
        .args(["-o", column, "-p", &pid.to_string()])
        .output()
        .expect("run ps");
    let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!text.is_empty()).then_some(text)
}

fn signal(name: &str, pid: i32) {
    let status = std::process::Command::new("kill")
        .args([name, &pid.to_string()])
        .status()
        .expect("run kill");
    assert!(status.success(), "kill {name} {pid}");
}

async fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + WAIT;
    while !check() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn read_pid(path: &Path) -> i32 {
    let mut pid = None;
    eventually("a pid file", || {
        pid = std::fs::read_to_string(path)
            .ok()
            .and_then(|s| s.trim().parse().ok());
        pid.is_some()
    })
    .await;
    pid.expect("pid")
}

fn staged_name(exe: &Path) -> String {
    format!("axp-{}", sha256_file(exe))
}

fn sha256_file(path: &Path) -> String {
    Sha256::digest(std::fs::read(path).expect("read binary"))
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn crash_keeps_a_job_and_a_terminal_that_still_takes_input() {
    let host = Host::new();
    let server = host.start(60, &[]).await;
    let session = server.open(&host).await;
    let job = server
        .start_job(
            &session,
            json!({
                "command": "echo one; while [ ! -e go ]; do sleep 0.02; done; \
                            echo two; touch wrote; while [ ! -e end ]; do sleep 0.02; done; exit 9",
                "idempotency_key": "build-1",
            }),
        )
        .await;
    let channel = server
        .open_terminal(
            &session,
            "stty -echo; echo READY; while IFS= read -r l; do echo \"GOT[$l]\"; done",
        )
        .await;
    let mut terminal = server
        .attach(&session, &channel, ChannelRole::Control)
        .await;
    terminal.until_output("READY").await;
    terminal.type_line(0, "before").await;
    terminal.until_output("GOT[before]").await;
    // A resize uses a number of the same sequence as the input around it.
    terminal.conn.send_resize(1, 100, 40).await.expect("resize");
    terminal.type_line(2, "resized").await;
    terminal.until_output("GOT[resized]").await;

    // Both keepers run the staged copy of this server's binary.
    let staged = host.path("state").join("bin").join(staged_name(&host.exe));
    for owner in [job.as_str(), channel.as_str()] {
        let args = ps(host.keeper_pid(owner), "args=").expect("keeper command line");
        assert!(
            args.starts_with(&*staged.to_string_lossy()),
            "{args} does not run {}",
            staged.display()
        );
    }

    server.crash();
    host.touch("go");
    eventually("output while no server runs", || host.ws("wrote").exists()).await;

    let server = host.start(60, &[]).await;
    let status = server.job(&session, &job).await;
    assert_eq!(status.status, JobStatusProto::Running);
    assert_eq!(status.reattachable, Some(true));
    // A retry under the key finds the running job and starts nothing.
    let retry = server
        .start_job(
            &session,
            json!({
                "command": "echo one; while [ ! -e go ]; do sleep 0.02; done; \
                            echo two; touch wrote; while [ ! -e end ]; do sleep 0.02; done; exit 9",
                "idempotency_key": "build-1",
            }),
        )
        .await;
    assert_eq!(retry, job);

    // The terminal replays what it printed, drops a resent frame, and reads on.
    let epoch = terminal.conn.control_epoch();
    let mut terminal = server
        .attach_after(&session, &channel, ChannelRole::Control, epoch)
        .await;
    terminal.until_output("GOT[resized]").await;
    assert_eq!(terminal.conn.hello().up_next_seq, 3);
    // `hello` settles the input of the epoch that the crash ended: all of it
    // reached the terminal.
    assert_eq!(terminal.conn.hello().prior_epoch_end_seq, Some(3));
    terminal
        .conn
        .send_data(2, b"resized\n")
        .await
        .expect("resend input");
    terminal.type_line(3, "after").await;
    terminal.until_output("GOT[after]").await;
    assert_eq!(terminal.output.matches("GOT[resized]").count(), 1);

    host.touch("end");
    assert_eq!(
        server.job_end(&session, &job).await,
        JobStatusProto::Exited { code: 9 }
    );
    assert_eq!(output(&server, &session, &job).await, "one\ntwo\n");
}

/// The whole output of an ended job, from its structured events.
///
/// The session is `1.0.0`: 1-based sequence numbers and base64 log data. A client of a
/// restarted server has no version on record and sends no `format`, which is what `1.x` needs.
async fn output(server: &Server, session: &Session, job: &JobId) -> String {
    let mut stream = server
        .client
        .attach_job_events_stream(&session.with(json!({ "job_id": job, "from_offset": 0 })))
        .await
        .expect("job log");
    let mut seqs = Vec::new();
    let mut text = Vec::new();
    while let Some(frame) = stream.next_event().await.expect("job event") {
        seqs.push(frame.seq());
        if let axp_proto::JobEventFrame::Log { data, .. } = frame {
            text.extend(
                base64::engine::general_purpose::STANDARD
                    .decode(data)
                    .expect("base64 log data"),
            );
        }
    }
    assert_eq!(seqs, (1..=seqs.len() as u64).collect::<Vec<_>>());
    String::from_utf8_lossy(&text).into_owned()
}

/// A job that also ends while no server runs: the next server reads the output and the exit
/// code from the files of the keeper.
#[tokio::test(flavor = "multi_thread")]
async fn job_that_ends_with_no_server_keeps_its_output_and_exit() {
    let host = Host::new();
    let server = host.start(60, &[]).await;
    let session = server.open(&host).await;
    let job = server
        .start_job(
            &session,
            json!({
                "command": "echo one; while [ ! -e go ]; do sleep 0.02; done; echo two; exit 9",
            }),
        )
        .await;
    let keeper = host.keeper_pid(job.as_str());
    server.crash();
    host.touch("go");
    eventually("the keeper ends while no server runs", || !alive(keeper)).await;

    let server = host.start(60, &[]).await;
    assert_eq!(
        server.job_end(&session, &job).await,
        JobStatusProto::Exited { code: 9 }
    );
    assert_eq!(output(&server, &session, &job).await, "one\ntwo\n");
}

#[tokio::test(flavor = "multi_thread")]
async fn window_end_leaves_no_process_and_reports_interrupted() {
    let host = Host::new();
    let server = host.start(1, &[]).await;
    let session = server.open(&host).await;
    // On Linux, a descendant that left the process group and the session, and
    // lost its parent. Only the Linux teardown reaches one.
    let detach = if cfg!(target_os = "linux") {
        "setsid "
    } else {
        ""
    };
    let job = server
        .start_job(
            &session,
            json!({
                "command": format!(
                    "echo $$ > leader; \
                     ({detach}sh -c 'echo $$ > stray; exec sleep 300' &) ; sleep 300"
                ),
            }),
        )
        .await;
    let channel = server
        .open_terminal(&session, "echo $$ > term; sleep 300")
        .await;
    let mut pids = vec![
        host.keeper_pid(job.as_str()),
        host.keeper_pid(channel.as_str()),
    ];
    for name in ["leader", "stray", "term"] {
        pids.push(read_pid(&host.ws(name)).await);
    }
    assert!(pids.iter().all(|p| alive(*p)));

    server.crash();
    eventually("every process ends with the window", || {
        !pids.iter().any(|p| alive(*p))
    })
    .await;

    let server = host.start(1, &[]).await;
    assert_eq!(
        server.job_end(&session, &job).await,
        JobStatusProto::Interrupted
    );
    let status = server.channel(&session, &channel).await;
    assert_eq!(status.state, ChannelState::Closed);
    assert_eq!(status.close_reason, Some(ChannelCloseReason::Interrupted));
}

#[tokio::test(flavor = "multi_thread")]
async fn stopped_keeper_is_killed_by_identity_when_the_window_ends() {
    let host = Host::new();
    let server = host.start(2, &[]).await;
    let session = server.open(&host).await;
    let job = server
        .start_job(
            &session,
            json!({ "command": "echo $$ > leader; sleep 300" }),
        )
        .await;
    let leader = read_pid(&host.ws("leader")).await;
    let keeper = host.keeper_pid(job.as_str());
    signal("-STOP", keeper);
    server.crash();

    // Startup does not wait for the keeper, and the job is not given up early.
    let server = host.start(2, &[]).await;
    assert_eq!(
        server.job(&session, &job).await.status,
        JobStatusProto::Running
    );
    assert_eq!(
        server.job_end(&session, &job).await,
        JobStatusProto::Interrupted
    );
    eventually("the keeper and its tree are gone", || {
        !alive(keeper) && !alive(leader)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn lost_keeper_takes_its_job_with_it() {
    let host = Host::new();
    let server = host.start(60, &[]).await;
    let session = server.open(&host).await;
    let job = server
        .start_job(
            &session,
            json!({ "command": "sleep 300 & echo $! > child; echo $$ > leader; wait" }),
        )
        .await;
    let leader = read_pid(&host.ws("leader")).await;
    let child = read_pid(&host.ws("child")).await;
    signal("-KILL", host.keeper_pid(job.as_str()));
    assert_eq!(
        server.job_end(&session, &job).await,
        JobStatusProto::Interrupted
    );
    eventually("the group dies with its keeper", || {
        !alive(leader) && !alive(child)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn lost_keeper_takes_its_terminal_with_it() {
    let host = Host::new();
    let server = host.start(60, &[]).await;
    let session = server.open(&host).await;
    // The processes ignore the hangup that the closed terminal sends.
    let channel = server
        .open_terminal(
            &session,
            "trap '' HUP; sleep 300 & echo $! > child; echo $$ > leader; wait",
        )
        .await;
    let leader = read_pid(&host.ws("leader")).await;
    let child = read_pid(&host.ws("child")).await;
    signal("-KILL", host.keeper_pid(channel.as_str()));
    eventually("the group dies with its keeper", || {
        !alive(leader) && !alive(child)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn state_stop_needs_the_lock_and_ends_every_tree() {
    let host = Host::new();
    let server = host.start(60, &[]).await;
    let session = server.open(&host).await;
    let job = server
        .start_job(
            &session,
            json!({ "command": "echo $$ > leader; sleep 300" }),
        )
        .await;
    let channel = server
        .open_terminal(&session, "echo $$ > term; sleep 300")
        .await;
    let pids = [
        host.keeper_pid(job.as_str()),
        host.keeper_pid(channel.as_str()),
        read_pid(&host.ws("leader")).await,
        read_pid(&host.ws("term")).await,
    ];

    let refused = host.state_stop();
    assert!(!refused.status.success());
    let message = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(message.contains("store lock"), "{message}");
    assert!(pids.iter().all(|p| alive(*p)));

    server.crash();
    let stopped = host.state_stop();
    assert!(
        stopped.status.success(),
        "{}",
        String::from_utf8_lossy(&stopped.stderr)
    );
    assert!(!pids.iter().any(|p| alive(*p)), "a tree outlived the stop");

    let server = host.start(60, &[]).await;
    assert_ne!(
        server.job(&session, &job).await.status,
        JobStatusProto::Running
    );
    assert_eq!(
        server.channel(&session, &channel).await.state,
        ChannelState::Closed
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn terminal_that_exits_with_no_server_keeps_its_output_and_exit() {
    let host = Host::new();
    let server = host.start(60, &[]).await;
    let session = server.open(&host).await;
    let channel = server
        .open_terminal(
            &session,
            "echo START; while [ ! -e go ]; do sleep 0.02; done; echo LAST; touch done; exit 5",
        )
        .await;
    server
        .attach(&session, &channel, ChannelRole::Observe)
        .await
        .until_output("START")
        .await;
    server.crash();
    host.touch("go");
    eventually("the terminal ends", || host.ws("done").exists()).await;

    let server = host.start(60, &[]).await;
    let deadline = Instant::now() + WAIT;
    let status = loop {
        let status = server.channel(&session, &channel).await;
        if status.state == ChannelState::Closed {
            break status;
        }
        assert!(Instant::now() < deadline, "the channel stays open");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(status.close_reason, Some(ChannelCloseReason::SourceEnded));
    assert_eq!(status.detail.expect("exit detail")["exit_code"], 5);
    let mut terminal = server
        .attach(&session, &channel, ChannelRole::Observe)
        .await;
    terminal.until_output("LAST").await;
    assert!(terminal.output.contains("START"));
}

#[tokio::test(flavor = "multi_thread")]
async fn job_past_the_keeper_limit_runs_without_one() {
    let host = Host::new();
    let server = host.start(60, &["--max-keepers", "1"]).await;
    let session = server.open(&host).await;
    let kept = server
        .start_job(&session, json!({ "command": "sleep 300" }))
        .await;
    let plain = server
        .start_job(&session, json!({ "command": "sleep 300" }))
        .await;
    assert_eq!(server.job(&session, &kept).await.reattachable, Some(true));
    assert_ne!(server.job(&session, &plain).await.reattachable, Some(true));
    server.crash();

    let server = host.start(60, &["--max-keepers", "1"]).await;
    assert_eq!(
        server.job(&session, &kept).await.status,
        JobStatusProto::Running
    );
    assert_eq!(
        server.job(&session, &plain).await.status,
        JobStatusProto::Interrupted
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn upgraded_server_reattaches_the_old_binarys_keeper() {
    let mut host = Host::new();
    let server = host.start(60, &[]).await;
    let session = server.open(&host).await;
    let job = server
        .start_job(
            &session,
            json!({ "command": "while [ ! -e go ]; do sleep 0.02; done; exit 4" }),
        )
        .await;
    server.crash();

    // The same program with another hash stands in for a new release.
    let upgraded = host.path("axp-upgraded");
    std::fs::copy(&host.exe, &upgraded).expect("copy axp");
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&upgraded)
        .expect("open copy");
    std::io::Write::write_all(&mut file, b"upgrade").expect("change the hash");
    drop(file);
    host.exe = upgraded;
    host.link_staged_binary();

    let server = host.start(60, &[]).await;
    assert_eq!(
        server.job(&session, &job).await.status,
        JobStatusProto::Running
    );
    host.touch("go");
    assert_eq!(
        server.job_end(&session, &job).await,
        JobStatusProto::Exited { code: 4 }
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn held_lease_survives_a_crash() {
    let host = Host::new();
    let server = host.start(60, &[]).await;
    let session = server.open(&host).await;
    let held = server.open_terminal(&session, "sleep 300").await;
    let lease = server
        .client
        .lease_acquire(&session.with(json!({ "channel_id": held, "mode": "if_free" })))
        .await
        .expect("lease.acquire");
    let epoch = server.channel(&session, &held).await.lease.expect("lease");
    server.crash();

    let server = host.start(60, &[]).await;
    // The table comes back from the keeper, so wait for the renew to succeed.
    let deadline = Instant::now() + WAIT;
    let renewed = loop {
        match server
            .client
            .lease_renew(&session.with(json!({ "lease_id": lease.lease_id })))
            .await
        {
            Ok(renewed) => break renewed,
            Err(err) => assert!(Instant::now() < deadline, "lease.renew: {err}"),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(renewed.lease_id, lease.lease_id);
    let now = server.channel(&session, &held).await.lease.expect("lease");
    assert_eq!(now.control_epoch, epoch.control_epoch);
}

// ── Queued input at a change of control ─────────────────────────────────────

/// Reads nothing until `go` exists, then copies its input to `got`.
const READS_LATE: &str = "stty raw -echo; echo READY; \
                          while [ ! -e go ]; do sleep 0.02; done; exec cat > got";
/// More input than any terminal buffers for a program that does not read.
const QUEUED_FRAMES: u64 = 32;

/// Frame `n` of the input a busy terminal leaves queued.
fn queued_frame(n: u64) -> Vec<u8> {
    let mut frame = format!("<{n}>").into_bytes();
    frame.resize(8 * 1024, b'.');
    frame
}

/// Open a terminal that reads late and queue `QUEUED_FRAMES` data frames, a
/// resize and one more data frame behind it. Returns the next free `seq`.
async fn queue_input(server: &Server, session: &Session) -> (ChannelId, Terminal, u64) {
    let channel = server.open_terminal(session, READS_LATE).await;
    let mut terminal = server.attach(session, &channel, ChannelRole::Control).await;
    terminal.until_output("READY").await;
    for seq in 0..QUEUED_FRAMES {
        terminal
            .conn
            .send_data(seq, &queued_frame(seq))
            .await
            .expect("send input");
    }
    let resize = QUEUED_FRAMES;
    terminal
        .conn
        .send_resize(resize, 100, 40)
        .await
        .expect("send resize");
    terminal
        .conn
        .send_data(resize + 1, &queued_frame(resize + 1))
        .await
        .expect("send input");
    let next = resize + 2;
    let deadline = Instant::now() + WAIT;
    while server.channel(session, &channel).await.up_seq < next {
        assert!(Instant::now() < deadline, "the server read no input");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    (channel, terminal, next)
}

#[tokio::test(flavor = "multi_thread")]
async fn new_holder_types_after_a_takeover_discards_queued_input() {
    let host = Host::new();
    let server = host.start(60, &[]).await;
    let agent = server
        .open_with(&host, &["channel.takeover(terminal)"])
        .await;
    let (channel, _agent_terminal, next) = queue_input(&server, &agent).await;

    let child = server
        .client
        .delegate_session(&agent.with(json!({
            "capabilities": [
                "channel.control(terminal)",
                "channel.observe(terminal)",
                "channel.takeover(terminal)",
            ],
            "ttl_secs": 600,
        })))
        .await
        .expect("session.delegate");
    let human = Session(json!({ "session_id": child.session_id, "cap_token": child.cap_token }));
    server
        .client
        .lease_acquire(&human.with(json!({ "channel_id": channel, "mode": "takeover" })))
        .await
        .expect("lease.acquire");
    let mut terminal = server.attach(&human, &channel, ChannelRole::Control).await;
    assert_eq!(terminal.conn.hello().up_next_seq, next);
    host.touch("go");
    terminal.type_line(next, "<human>").await;

    eventually("the new holder's input", || {
        std::fs::read_to_string(host.ws("got")).is_ok_and(|got| got.contains("<human>"))
    })
    .await;
    let got = std::fs::read_to_string(host.ws("got")).expect("got");
    assert!(!got.contains(&format!("<{}>", next - 1)), "discarded input");
    assert_eq!(
        server.channel(&human, &channel).await.state,
        ChannelState::Open
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn reconnect_keeps_the_input_a_busy_terminal_has_queued() {
    let host = Host::new();
    let server = host.start(60, &[]).await;
    let session = server.open(&host).await;
    let (channel, terminal, next) = queue_input(&server, &session).await;
    drop(terminal);
    let deadline = Instant::now() + WAIT;
    while !server
        .channel(&session, &channel)
        .await
        .attachments
        .is_empty()
    {
        assert!(Instant::now() < deadline, "the attachment did not end");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let mut terminal = server
        .attach(&session, &channel, ChannelRole::Control)
        .await;
    assert_eq!(terminal.conn.hello().up_next_seq, next);
    host.touch("go");
    terminal.type_line(next, "<after>").await;

    eventually("the input after the reconnect", || {
        std::fs::read_to_string(host.ws("got")).is_ok_and(|got| got.contains("<after>"))
    })
    .await;
    let got = std::fs::read_to_string(host.ws("got")).expect("got");
    let lost: Vec<u64> = (0..next)
        .filter(|&n| n != QUEUED_FRAMES && !got.contains(&format!("<{n}>")))
        .collect();
    assert!(
        lost.is_empty(),
        "acknowledged input never arrived: {lost:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn crash_keeps_the_input_a_busy_terminal_has_queued() {
    let host = Host::new();
    let server = host.start(60, &[]).await;
    let session = server.open(&host).await;
    let channel = server.open_terminal(&session, READS_LATE).await;
    let mut terminal = server
        .attach(&session, &channel, ChannelRole::Control)
        .await;
    terminal.until_output("READY").await;
    for seq in 0..QUEUED_FRAMES {
        terminal
            .conn
            .send_data(seq, &queued_frame(seq))
            .await
            .expect("send input");
    }
    let deadline = Instant::now() + WAIT;
    while server.channel(&session, &channel).await.up_seq < QUEUED_FRAMES {
        assert!(Instant::now() < deadline, "the server read no input");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The relay to the keeper is one local message behind `up_seq`.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let epoch = terminal.conn.control_epoch();
    server.crash();

    let server = host.start(60, &[]).await;
    let mut terminal = server
        .attach_after(&session, &channel, ChannelRole::Control, epoch)
        .await;
    let next = terminal.conn.hello().up_next_seq;
    assert_eq!(next, QUEUED_FRAMES);
    assert_eq!(terminal.conn.hello().prior_epoch_end_seq, Some(next));
    host.touch("go");
    terminal.type_line(next, "<after>").await;
    eventually("the input after the crash", || {
        std::fs::read_to_string(host.ws("got")).is_ok_and(|got| got.contains("<after>"))
    })
    .await;
    let got = std::fs::read_to_string(host.ws("got")).expect("got");
    let lost: Vec<u64> = (0..next)
        .filter(|n| !got.contains(&format!("<{n}>")))
        .collect();
    assert!(lost.is_empty(), "input `hello` called applied: {lost:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn no_session_takes_control_before_the_keeper_returns_the_lease() {
    let host = Host::new();
    let server = host.start(60, &[]).await;
    let holder = server.open(&host).await;
    let channel = server.open_terminal(&holder, "sleep 300").await;
    server
        .client
        .lease_acquire(&holder.with(json!({ "channel_id": channel, "mode": "if_free" })))
        .await
        .expect("lease.acquire");
    let child = server
        .client
        .delegate_session(&holder.with(json!({
            "capabilities": ["channel.control(terminal)", "channel.observe(terminal)"],
            "ttl_secs": 600,
        })))
        .await
        .expect("session.delegate");
    let other = Session(json!({ "session_id": child.session_id, "cap_token": child.cap_token }));
    let keeper = host.keeper_pid(channel.as_str());
    server.crash();

    // The keeper answers one second after the other session asks for control.
    signal("-STOP", keeper);
    let server = host.start(60, &[]).await;
    let resume = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(1)).await;
        signal("-CONT", keeper);
    });
    let (sid, token) = other.parts();
    let attached = server
        .client
        .channel_attach_with_epoch(&sid, &token, &channel, ChannelRole::Control, Some(0), None)
        .await;
    resume.await.expect("resume the keeper");
    assert!(attached.is_err(), "control went past the held lease");
    let lease = server
        .channel(&holder, &channel)
        .await
        .lease
        .expect("lease");
    assert_eq!(lease.status, axp_proto::LeaseStatus::Held);
    assert_eq!(
        lease.holder,
        Some(axp_proto::LeaseHolderRelation::SelfHolder)
    );
}

/// The reason and the `retryable` flag of a refused request.
fn refusal(err: &axp_client::Error) -> (String, bool) {
    let axp_client::Error::Rpc {
        data: Some(data), ..
    } = err
    else {
        panic!("expected an RPC error with details: {err}");
    };
    (
        data["details"]["reason"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        data["retryable"].as_bool().unwrap_or_default(),
    )
}

/// Until the keeper answers, the server does not know the lease. It must say
/// so, and never report a held lease as free or missing.
#[tokio::test(flavor = "multi_thread")]
async fn held_lease_is_never_reported_free_or_missing_after_a_restart() {
    let host = Host::new();
    let server = host.start(60, &[]).await;
    let open = server
        .client
        .open_session(&from(json!({
            "protocol_version": PROTOCOL_VERSION,
            "resources": [{ "kind": "workspace", "id": host.path("ws") }],
            "sandbox_tier": "dev-none",
            "capabilities": [
                "fs.read($workspace)", "fs.write($workspace)", "proc.spawn",
                "channel.open(terminal)", "channel.control(terminal)",
                "channel.observe(terminal)",
            ],
            "profiles": {
                "axp.core": ["1.0"],
                "axp.execution": ["1.0"],
                "axp.state": ["1.0"],
                "axp.artifact": ["1.0"],
                "axp.channel": ["0.1"],
                "axp.terminal": ["0.1"],
                "axp.lease": ["0.1"],
            },
        })))
        .await
        .expect("session.open");
    let holder = Session(json!({ "session_id": open.session_id, "cap_token": open.cap_token }));
    let channel = server.open_terminal(&holder, "sleep 300").await;
    let lease = server
        .client
        .lease_acquire(&holder.with(json!({ "channel_id": channel, "mode": "if_free" })))
        .await
        .expect("lease.acquire")
        .lease_id;
    let uri = format!("state://channel/{}/lease", channel.as_str());
    let keeper = host.keeper_pid(channel.as_str());
    server.crash();

    // The keeper stays silent for longer than a request waits for it.
    signal("-STOP", keeper);
    let server = host.start(60, &[]).await;
    let client = &server.client;
    let status_request = holder.with(json!({ "channel_id": channel }));
    let read_request = holder.with(json!({ "uri": uri }));
    let renew_request = holder.with(json!({ "lease_id": lease }));
    let (status, read, renew) = tokio::join!(
        client.channel_status(&status_request),
        client.read_state(&read_request),
        client.lease_renew(&renew_request),
    );
    let status = status.expect("channel.status");
    assert_eq!(status.state, axp_proto::ChannelState::Open);
    assert!(status.lease.is_none(), "{:?}", status.lease);
    let unknown = ("resource_unavailable".to_owned(), true);
    assert_eq!(refusal(&read.expect_err("state.read")), unknown);
    assert_eq!(refusal(&renew.expect_err("lease.renew")), unknown);

    // The keeper answers while the requests wait.
    let resume = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        signal("-CONT", keeper);
    });
    let (status, renew) = tokio::join!(
        client.channel_status(&status_request),
        client.lease_renew(&renew_request),
    );
    resume.await.expect("resume the keeper");
    let view = status.expect("channel.status").lease.expect("lease");
    assert_eq!(view.status, axp_proto::LeaseStatus::Held);
    assert_eq!(renew.expect("lease.renew").lease_id, lease);
    let entry = client.read_state(&read_request).await.expect("state.read");
    assert_eq!(entry.value["status"], "held");
}

/// A terminal takes longer to start than its session takes to close. The close
/// cannot see the terminal yet, so the open must end it.
#[tokio::test(flavor = "multi_thread")]
async fn session_that_closes_during_an_open_leaves_no_terminal() {
    for window_secs in [0, 60] {
        let host = Host::new();
        let server = host.start(window_secs, &[]).await;
        for round in 0..20 {
            let session = server.open(&host).await;
            let pid_file = host.ws(&format!("pid{round}"));
            let script = format!("echo $$ > {}; exec sleep 600", pid_file.display());
            let request = session.with(json!({
                "kind": "terminal",
                "params": { "argv": ["/bin/sh", "-c", script] },
            }));
            let open = server.client.channel_open(&request);
            let close = async {
                tokio::time::sleep(Duration::from_micros(500 * round)).await;
                server.client.close_session(&session.with(json!({}))).await
            };
            let (_opened, closed) = tokio::join!(open, close);
            closed.expect("session.close");
        }
        // A terminal that started late writes its file by then.
        tokio::time::sleep(Duration::from_millis(500)).await;
        for round in 0..20 {
            let Ok(text) = std::fs::read_to_string(host.ws(&format!("pid{round}"))) else {
                continue;
            };
            if let Ok(pid) = text.trim().parse::<i32>() {
                eventually("the terminal of a closed session ends", || !alive(pid)).await;
            }
        }
        server.crash();
    }
}

/// The server drops a request whose client disconnects. What the request
/// started must still belong to its session.
#[tokio::test(flavor = "multi_thread")]
async fn client_that_disconnects_during_a_start_leaves_nothing_behind() {
    for window_secs in [0, 60] {
        let host = Host::new();
        let server = host.start(window_secs, &[]).await;
        let session = server.open(&host).await;
        let script = |name: &str, round: u64| {
            let file = host.ws(&format!("{name}{round}"));
            format!("echo $$ > {}; exec sleep 600", file.display())
        };
        for round in 0..30 {
            let patience = Duration::from_millis(round);
            let job = session.with(json!({ "kind": "command", "command": script("job", round) }));
            let _ = tokio::time::timeout(patience, server.client.start_job(&job)).await;
            let terminal = session.with(json!({
                "kind": "terminal",
                "params": { "argv": ["/bin/sh", "-c", script("terminal", round)] },
            }));
            let _ = tokio::time::timeout(patience, server.client.channel_open(&terminal)).await;
        }
        // A slow machine needs seconds to start the first tree.
        eventually("a tree starts", || {
            ["job", "terminal"]
                .iter()
                .any(|name| (0..30).any(|round| host.ws(&format!("{name}{round}")).exists()))
        })
        .await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        server
            .client
            .close_session(&session.with(json!({})))
            .await
            .expect("session.close");
        // A tree that outlived the close writes its file by then.
        tokio::time::sleep(Duration::from_millis(500)).await;
        for name in ["job", "terminal"] {
            for round in 0..30 {
                let Ok(text) = std::fs::read_to_string(host.ws(&format!("{name}{round}"))) else {
                    continue;
                };
                // The close can end a tree before it writes its id.
                let Ok(pid) = text.trim().parse::<i32>() else {
                    continue;
                };
                let what = format!("{name} {round} ends with its session, window {window_secs}");
                eventually(&what, || !alive(pid)).await;
            }
        }
        server.crash();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn lease_of_a_session_that_expired_while_no_server_runs_ends() {
    let host = Host::new();
    let server = host.start(60, &[]).await;
    let owner = server.open(&host).await;
    let channel = server.open_terminal(&owner, "sleep 300").await;
    let child = server
        .client
        .delegate_session(&owner.with(json!({
            "capabilities": ["channel.control(terminal)", "channel.observe(terminal)"],
            "ttl_secs": 3,
        })))
        .await
        .expect("session.delegate");
    let child = Session(json!({ "session_id": child.session_id, "cap_token": child.cap_token }));
    server
        .client
        .lease_acquire(&child.with(json!({ "channel_id": channel, "mode": "if_free" })))
        .await
        .expect("lease.acquire");
    server.crash();
    tokio::time::sleep(Duration::from_secs(4)).await;

    let server = host.start(60, &[]).await;
    // `attach` fails the test when the ended session keeps control.
    let _terminal = server.attach(&owner, &channel, ChannelRole::Control).await;
}

// ── Deadlines and identity with no server ───────────────────────────────────

impl Server {
    /// A child session of `parent` that ends after `ttl_secs`.
    async fn delegate(&self, parent: &Session, ttl_secs: u64) -> Session {
        let child = self
            .client
            .delegate_session(&parent.with(json!({
                "capabilities": ["proc.spawn", "fs.read($workspace)", "fs.write($workspace)"],
                "ttl_secs": ttl_secs,
            })))
            .await
            .expect("session.delegate");
        Session(json!({ "session_id": child.session_id, "cap_token": child.cap_token }))
    }
}

impl Host {
    /// The exit record a keeper left, as JSON.
    fn exit_record(&self, owner: &str) -> Option<Value> {
        let path = self.path("state").join("keepers").join(owner).join("exit");
        serde_json::from_slice(&std::fs::read(path).ok()?).ok()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn session_expiry_ends_the_tree_while_no_server_runs() {
    let host = Host::new();
    let server = host.start(120, &[]).await;
    let parent = server.open(&host).await;
    let session = server.delegate(&parent, 4).await;
    let job = server
        .start_job(
            &session,
            json!({ "command": "echo $$ > leader; sleep 300" }),
        )
        .await;
    let leader = read_pid(&host.ws("leader")).await;
    server.crash();

    eventually("the keeper kills the tree at expiry", || !alive(leader)).await;
    let mut record = None;
    eventually("the keeper records why", || {
        record = host.exit_record(job.as_str());
        record.is_some()
    })
    .await;
    assert_eq!(record.expect("exit record")["reason"], "session_expired");

    let server = host.start(120, &[]).await;
    server
        .client
        .job_status(&session.with(json!({ "job_id": job })))
        .await
        .expect_err("the session is over");
}

#[tokio::test(flavor = "multi_thread")]
async fn session_that_expired_stops_a_keeper_that_does_not_answer() {
    let host = Host::new();
    let server = host.start(120, &[]).await;
    let parent = server.open(&host).await;
    let session = server.delegate(&parent, 2).await;
    let job = server
        .start_job(
            &session,
            json!({ "command": "echo $$ > leader; sleep 300" }),
        )
        .await;
    let leader = read_pid(&host.ws("leader")).await;
    let keeper = host.keeper_pid(job.as_str());
    signal("-STOP", keeper);
    server.crash();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(alive(leader), "a stopped keeper enforces nothing");

    let _server = host.start(120, &[]).await;
    eventually("startup stops both by identity", || {
        !alive(keeper) && !alive(leader)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn crash_while_stopping_an_ended_sessions_keeper_leaves_nothing() {
    let host = Host::new();
    let server = host.start(120, &[]).await;
    let parent = server.open(&host).await;
    let session = server.delegate(&parent, 2).await;
    let job = server
        .start_job(
            &session,
            json!({ "command": "echo $$ > leader; sleep 300" }),
        )
        .await;
    let leader = read_pid(&host.ws("leader")).await;
    let keeper = host.keeper_pid(job.as_str());
    signal("-STOP", keeper);
    server.crash();
    tokio::time::sleep(Duration::from_secs(3)).await;

    // This start drops the session's records, and dies before its stop of the
    // keeper is done. `SIGSTOP` again undoes the `SIGCONT` of that stop.
    let server = host.start(120, &[]).await;
    server.crash();
    // The keeper can also end first.
    let stopped = std::process::Command::new("kill")
        .args(["-STOP", &keeper.to_string()])
        .status()
        .expect("run kill");
    assert!(stopped.success() || !alive(keeper), "kill -STOP {keeper}");
    assert!(host.state_stop().status.success());
    assert!(!alive(keeper), "nothing knows the keeper any more");
    assert!(!alive(leader), "the tree outlived its keeper's record");
}

#[tokio::test(flavor = "multi_thread")]
async fn window_zero_start_that_crashes_leaves_the_keeper_to_state_stop() {
    let host = Host::new();
    let server = host.start(120, &[]).await;
    let session = server.open(&host).await;
    let job = server
        .start_job(
            &session,
            json!({ "command": "echo $$ > leader; sleep 300" }),
        )
        .await;
    let leader = read_pid(&host.ws("leader")).await;
    let keeper = host.keeper_pid(job.as_str());
    signal("-STOP", keeper);
    server.crash();

    // With window `0` the server asks the keeper to stop for 30 seconds.
    let server = host.start(0, &[]).await;
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert!(host.path("state").join("spawn").join(job.as_str()).exists());
    server.crash();
    assert!(host.state_stop().status.success());
    assert!(!alive(keeper), "nothing knows the keeper any more");
    assert!(!alive(leader));
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_reaches_a_keeper_that_has_not_answered() {
    let host = Host::new();
    let server = host.start(120, &[]).await;
    let session = server.open(&host).await;
    let job = server
        .start_job(
            &session,
            json!({ "command": "echo $$ > leader; sleep 300" }),
        )
        .await;
    let leader = read_pid(&host.ws("leader")).await;
    let keeper = host.keeper_pid(job.as_str());
    signal("-STOP", keeper);
    server.crash();

    let server = host.start(120, &[]).await;
    server
        .client
        .cancel_job(&session.with(json!({ "job_id": job })))
        .await
        .expect("job.cancel");
    assert_eq!(server.job_end(&session, &job).await, JobStatusProto::Killed);
    eventually("the keeper and its tree are gone", || {
        !alive(keeper) && !alive(leader)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reused_process_id_is_not_taken_for_the_keeper() {
    let host = Host::new();
    let server = host.start(120, &[]).await;
    let session = server.open(&host).await;
    let job = server
        .start_job(&session, json!({ "command": "sleep 300" }))
        .await;
    signal("-STOP", i32::try_from(server.child.id()).expect("pid"));
    signal("-KILL", host.keeper_pid(job.as_str()));
    server.crash();

    // The keeper's id now belongs to a process that has nothing to do with AXP.
    // Linux counts start times in 10 ms ticks, and an id cannot come around
    // again within one. Started at once, the two can share a tick.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut bystander = std::process::Command::new("sleep")
        .arg("300")
        .spawn()
        .expect("bystander");
    let path = host
        .path("state")
        .join("keepers")
        .join(job.as_str())
        .join("identity");
    let mut identity: Value =
        serde_json::from_slice(&std::fs::read(&path).expect("identity")).expect("identity JSON");
    identity["pid"] = json!(bystander.id());
    std::fs::write(&path, identity.to_string()).expect("write identity");

    let server = host.start(120, &[]).await;
    assert_eq!(
        server.job_end(&session, &job).await,
        JobStatusProto::Interrupted
    );
    assert!(
        bystander.try_wait().expect("try_wait").is_none(),
        "the server killed a process that is not its keeper"
    );
    bystander.kill().expect("end the bystander");
    bystander.wait().expect("reap the bystander");
}

#[tokio::test(flavor = "multi_thread")]
async fn forged_exit_record_is_ignored() {
    let host = Host::new();
    let server = host.start(120, &[]).await;
    let session = server.open(&host).await;
    let job = server
        .start_job(
            &session,
            json!({ "command": "while [ ! -e go ]; do sleep 0.02; done; exit 1" }),
        )
        .await;
    server.crash();
    host.touch("go");
    let mut record = None;
    eventually("the exit record", || {
        record = host.exit_record(job.as_str());
        record.is_some()
    })
    .await;
    let mut record = record.expect("exit record");
    assert_eq!(record["exit_code"], 1);
    record["exit_code"] = json!(0);
    let path = host
        .path("state")
        .join("keepers")
        .join(job.as_str())
        .join("exit");
    std::fs::write(path, record.to_string()).expect("forge the record");

    let server = host.start(120, &[]).await;
    assert_eq!(
        server.job_end(&session, &job).await,
        JobStatusProto::Interrupted
    );
}

/// A component whose `run` calls the capability `slow` and waits for it. Code
/// that only loops runs out of fuel within milliseconds.
const WAITING_COMPONENT: &str = r#"
    (component
      (import "axp:capability/invoke"
        (func $invoke (param "name" string) (param "params-json" string) (result string)))
      (core module $memory
        (memory (export "memory") 1)
        (data (i32.const 32) "slow")
        (data (i32.const 64) "{}")
        (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32) i32.const 1024))
      (core instance $mem (instantiate $memory))
      (alias core export $mem "memory" (core memory $bytes))
      (alias core export $mem "cabi_realloc" (core func $realloc))
      (core func $lowered
        (canon lower (func $invoke) (memory $bytes) (realloc $realloc) string-encoding=utf8))
      (core instance $host (export "invoke" (func $lowered)))
      (core module $m
        (import "host" "invoke" (func $call (param i32 i32 i32 i32 i32)))
        (func (export "run")
          (call $call (i32.const 32) (i32.const 4) (i32.const 64) (i32.const 2) (i32.const 128))))
      (core instance $i (instantiate $m (with "host" (instance $host))))
      (func (export "run") (canon lift (core func $i "run"))))
"#;

#[tokio::test(flavor = "multi_thread")]
async fn code_job_has_no_keeper_and_ends_with_the_server() {
    let host = Host::new();
    let bridge = host.path("bridge.sh");
    let called = host.ws("called");
    std::fs::write(
        &bridge,
        format!("#!/bin/sh\ntouch '{}'\nexec sleep 300\n", called.display()),
    )
    .expect("bridge script");
    std::fs::set_permissions(&bridge, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let bridge = bridge.to_string_lossy().into_owned();
    let mcp = [
        "--allow-code-jobs",
        "--mcp-provider",
        "test",
        "--mcp-tool",
        "slow",
        "--mcp-desc",
        "Never answers",
        "--mcp-bridge",
        &bridge,
    ];
    let server = host.start(120, &mcp).await;
    let session = server.open_with_code(&host, &["tool:slow"]).await;
    let component = wat::parse_str(WAITING_COMPONENT).expect("component");
    let code = base64::engine::general_purpose::STANDARD.encode(component);
    let job = server
        .start_job(&session, json!({ "kind": "code", "code": code }))
        .await;
    let deadline = Instant::now() + WAIT;
    while !called.exists() {
        let status = server.job(&session, &job).await.status;
        assert!(
            status == JobStatusProto::Running && Instant::now() < deadline,
            "the code did not call its capability: {status:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let status = server.job(&session, &job).await;
    assert_eq!(status.status, JobStatusProto::Running);
    assert_eq!(status.reattachable, Some(false));
    server.crash();
    let server = host.start(120, &mcp).await;
    assert_eq!(
        server.job_end(&session, &job).await,
        JobStatusProto::Interrupted
    );
}

// ── Teardown ────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn window_end_reaches_descendants_of_an_exited_leader() {
    let host = Host::new();
    let server = host.start(1, &[]).await;
    let session = server.open(&host).await;
    let job = server
        .start_job(
            &session,
            json!({ "command": "sleep 300 & echo $! > child; exit 0" }),
        )
        .await;
    let child = read_pid(&host.ws("child")).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    // The child holds the output stream, so the job has not ended.
    assert_eq!(
        server.job(&session, &job).await.status,
        JobStatusProto::Running
    );
    server.crash();
    eventually("the window ends the child", || !alive(child)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn tree_that_kills_its_keeper_ends_interrupted() {
    let host = Host::new();
    let server = host.start(120, &[]).await;
    let session = server.open(&host).await;
    let job = server
        .start_job(
            &session,
            json!({
                "command": "until [ -e go ]; do sleep 0.05; done; kill -KILL $PPID; sleep 300",
            }),
        )
        .await;
    host.touch("go");
    assert_eq!(
        server.job_end(&session, &job).await,
        JobStatusProto::Interrupted
    );
}

/// The tree can kill its keeper before the keeper reports the start. The start
/// then fails, and no process stays behind.
#[tokio::test(flavor = "multi_thread")]
async fn tree_that_kills_its_keeper_at_once_leaves_nothing() {
    let host = Host::new();
    let server = host.start(120, &[]).await;
    let session = server.open(&host).await;
    for round in 0..20 {
        let request = session.with(json!({
            "kind": "command",
            "command": format!("echo $$ > pid{round}; kill -KILL $PPID; sleep 300"),
        }));
        if let Ok(started) = server.client.start_job(&request).await {
            assert_eq!(
                server.job_end(&session, &started.job_id).await,
                JobStatusProto::Interrupted
            );
        }
        let pid = read_pid(&host.ws(&format!("pid{round}"))).await;
        eventually("the tree ends with its keeper", || !alive(pid)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn next_start_kills_the_group_of_a_lost_keeper() {
    let host = Host::new();
    let server = host.start(120, &[]).await;
    let session = server.open(&host).await;
    let job = server
        .start_job(
            &session,
            json!({ "command": "sleep 300 & echo $! > child; echo $$ > leader; wait" }),
        )
        .await;
    let child = read_pid(&host.ws("child")).await;
    let leader = read_pid(&host.ws("leader")).await;
    let keeper = host.keeper_pid(job.as_str());
    server.crash();
    signal("-KILL", keeper);
    if cfg!(target_os = "linux") {
        eventually("the leader dies at once", || !alive(leader)).await;
    }

    let server = host.start(120, &[]).await;
    eventually("the next start kills the rest", || {
        !alive(child) && !alive(leader)
    })
    .await;
    assert_eq!(
        server.job_end(&session, &job).await,
        JobStatusProto::Interrupted
    );
}

/// Every process whose working directory is the host's workspace.
#[cfg(target_os = "linux")]
fn in_workspace(host: &Host) -> Vec<i32> {
    let ws = host.path("ws").canonicalize().expect("workspace");
    std::fs::read_dir("/proc")
        .expect("/proc")
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .filter(|pid| std::fs::read_link(format!("/proc/{pid}/cwd")).is_ok_and(|cwd| cwd == ws))
        .collect()
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn teardown_outruns_a_tree_that_keeps_forking() {
    let host = Host::new();
    let server = host.start(1, &[]).await;
    let session = server.open(&host).await;
    // Each turn leaves a process in a session of its own. The sleeps bound the
    // damage when the teardown misses one.
    server
        .start_job(
            &session,
            json!({
                "command": "while :; do setsid sleep 20 & setsid sh -c 'sleep 20 & sleep 20' & \
                            sleep 0.01; done",
            }),
        )
        .await;
    eventually("the tree grows", || in_workspace(&host).len() > 40).await;
    server.crash();
    tokio::time::sleep(Duration::from_secs(1)).await;
    eventually("no process is left", || in_workspace(&host).is_empty()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(in_workspace(&host), Vec::<i32>::new(), "the tree grew back");
}

// ── Crash points and scale ──────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn keeper_without_a_spec_listens_on_nothing_and_exits() {
    let host = Host::new();
    let dir = host.path("state").join("keepers").join("j_1");
    std::fs::create_dir_all(&dir).expect("keeper directory");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    std::fs::write(dir.join("key"), [7u8; 32]).expect("key");
    let (held, link) = std::os::unix::net::UnixStream::pair().expect("link");
    let started = Instant::now();
    let mut keeper = std::process::Command::new(&host.exe)
        .arg(axp_core::keeper::KEEPER_RUN_ARG)
        .arg(&dir)
        .args(["j_1", "0"])
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(link)))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start a keeper");
    eventually("the keeper identifies itself", || {
        dir.join("identity").exists()
    })
    .await;
    let mut status = None;
    eventually("the keeper gives up on the spec", || {
        assert!(!dir.join("sock").exists(), "a keeper with no tree listens");
        status = keeper.try_wait().expect("try_wait");
        status.is_some()
    })
    .await;
    assert!(status.expect("exit status").success());
    assert!(
        started.elapsed() >= Duration::from_secs(9),
        "it gave up early"
    );
    drop(held);
}

#[tokio::test(flavor = "multi_thread")]
async fn server_answers_before_it_reconnects_256_keepers() {
    const JOBS: usize = 256;
    let host = Host::new();
    let server = host.start(120, &[]).await;
    let session = server.open(&host).await;
    let mut jobs = Vec::with_capacity(JOBS);
    for i in 0..JOBS {
        // A keyed job keeps its status past the retention limit of a session.
        jobs.push(
            server
                .start_job(
                    &session,
                    json!({
                        "command": "while [ ! -e gate ]; do sleep 1; done; exit 3",
                        "idempotency_key": format!("k{i}"),
                    }),
                )
                .await,
        );
    }
    for job in &jobs {
        let status = server.job(&session, job).await;
        assert_eq!(status.status, JobStatusProto::Running, "{}", job.as_str());
        assert_eq!(status.reattachable, Some(true));
    }
    // With every keeper stopped, a server that waited for one would not answer.
    let keepers: Vec<i32> = jobs.iter().map(|j| host.keeper_pid(j.as_str())).collect();
    for keeper in &keepers {
        signal("-STOP", *keeper);
    }
    server.crash();

    let server = host.start(120, &[]).await;
    for job in &jobs {
        assert_eq!(
            server.job(&session, job).await.status,
            JobStatusProto::Running
        );
    }
    for keeper in &keepers {
        signal("-CONT", *keeper);
    }
    host.touch("gate");
    let deadline = Instant::now() + Duration::from_secs(60);
    for job in &jobs {
        loop {
            match server.job(&session, job).await.status {
                JobStatusProto::Running => {
                    if Instant::now() >= deadline {
                        let mut stuck = Vec::new();
                        for job in &jobs {
                            if server.job(&session, job).await.status == JobStatusProto::Running {
                                stuck.push(job.as_str());
                            }
                        }
                        panic!(
                            "{} jobs still run: {stuck:?}\n{}",
                            stuck.len(),
                            host.describe(&server, stuck.first().unwrap_or(&job.as_str()))
                        );
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                status => {
                    assert_eq!(status, JobStatusProto::Exited { code: 3 });
                    break;
                }
            }
        }
    }
}

// ── systemd ─────────────────────────────────────────────────────────────────

/// Run the server as a user unit with `kill_mode`, restart the unit, and
/// return the job's status afterwards. `None` without a systemd user manager.
#[cfg(target_os = "linux")]
async fn across_a_unit_restart(kill_mode: &str) -> Option<JobStatusProto> {
    let systemctl = |args: &[&str]| {
        std::process::Command::new("systemctl")
            .arg("--user")
            .args(args)
            .output()
    };
    let usable = systemctl(&["show-environment"]).is_ok_and(|o| o.status.success());
    if !usable {
        eprintln!("SKIP KillMode={kill_mode}: no systemd user manager");
        return None;
    }
    let host = Host::new();
    let unit = format!("axp-reattach-{}-{kill_mode}", std::process::id());
    let socket = host.path("axp.sock");
    let started = std::process::Command::new("systemd-run")
        .args(["--user", "-q", "--unit", &unit, "-p", "RemainAfterExit=no"])
        .arg(format!("--property=KillMode={kill_mode}"))
        .arg(&host.exe)
        .args(["serve", "--allow-dev-none", "--reattach-window-secs", "120"])
        .arg("--socket")
        .arg(&socket)
        .arg("--state-dir")
        .arg(host.path("state"))
        .status()
        .expect("systemd-run");
    assert!(started.success());

    let ready = || async {
        let deadline = Instant::now() + START_WAIT;
        loop {
            let client = Client::new_unix(&socket).expect("client");
            if client.discover().await.is_ok() {
                return client;
            }
            assert!(Instant::now() < deadline, "the unit did not serve");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let placeholder = || {
        std::process::Command::new("true")
            .spawn()
            .expect("placeholder child")
    };
    let server = Server {
        child: placeholder(),
        client: ready().await,
    };
    let session = server.open(&host).await;
    let job = server
        .start_job(&session, json!({ "command": "sleep 300" }))
        .await;
    let keeper = host.keeper_pid(job.as_str());
    let restarted = systemctl(&["restart", &unit]).expect("systemctl restart");
    assert!(
        restarted.status.success(),
        "{}",
        String::from_utf8_lossy(&restarted.stderr)
    );
    let server = Server {
        child: placeholder(),
        client: ready().await,
    };
    let mut status = server.job(&session, &job).await.status;
    if !alive(keeper) {
        status = server.job_end(&session, &job).await;
    }
    let _ = systemctl(&["stop", &unit]);
    Some(status)
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn systemd_kill_mode_process_keeps_jobs() {
    if let Some(status) = across_a_unit_restart("process").await {
        assert_eq!(status, JobStatusProto::Running);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn systemd_kill_mode_control_group_and_mixed_end_jobs() {
    for mode in ["control-group", "mixed"] {
        if let Some(status) = across_a_unit_restart(mode).await {
            assert_eq!(status, JobStatusProto::Interrupted, "KillMode={mode}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn keeper_killed_during_terminal_reconnect_closes_channel_and_unblocks_callers() {
    let host = Host::new();
    let server = host.start(60, &[]).await;
    let session = server.open(&host).await;
    let channel = server
        .open_terminal(
            &session,
            "trap '' HUP; sleep 300 & echo $! > child; echo $$ > leader; wait",
        )
        .await;
    let leader = read_pid(&host.ws("leader")).await;
    let child = read_pid(&host.ws("child")).await;
    let lease = server
        .client
        .lease_acquire(&session.with(json!({ "channel_id": channel, "mode": "if_free" })))
        .await
        .expect("lease.acquire");
    let keeper = host.keeper_pid(channel.as_str());
    server.crash();

    signal("-STOP", keeper);
    let server = host.start(2, &[]).await;

    let renew_client = Client::new_unix(host.path("axp.sock")).expect("client");
    let renew_req = session.with(json!({ "lease_id": lease.lease_id }));
    let renew = tokio::spawn(async move { renew_client.lease_renew(&renew_req).await });

    tokio::time::sleep(Duration::from_millis(150)).await;
    signal("-KILL", keeper);

    let res = tokio::time::timeout(Duration::from_secs(5), renew)
        .await
        .expect("lease.renew did not unblock within 5s")
        .expect("lease.renew task");
    assert!(
        res.is_err(),
        "lease.renew should fail after keeper kill: {res:?}"
    );

    let deadline = Instant::now() + WAIT;
    let status = loop {
        let status = server.channel(&session, &channel).await;
        if status.state == ChannelState::Closed {
            break status;
        }
        assert!(Instant::now() < deadline, "channel stayed open: {status:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(status.close_reason, Some(ChannelCloseReason::Interrupted));
    eventually("terminal child processes die with the keeper", || {
        !alive(leader) && !alive(child)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn keeper_killed_during_lease_takeover_closes_channel() {
    let host = Host::new();
    let server = host.start(60, &[]).await;
    let session1 = server
        .open_with(&host, &["channel.takeover(terminal)"])
        .await;
    let channel = server
        .open_terminal(
            &session1,
            "trap '' HUP; sleep 300 & echo $! > child; echo $$ > leader; wait",
        )
        .await;
    let leader = read_pid(&host.ws("leader")).await;
    let child = read_pid(&host.ws("child")).await;
    server
        .client
        .lease_acquire(&session1.with(json!({ "channel_id": channel, "mode": "if_free" })))
        .await
        .expect("lease.acquire");
    let delegated = server
        .client
        .delegate_session(&session1.with(json!({
            "capabilities": [
                "channel.control(terminal)",
                "channel.observe(terminal)",
                "channel.takeover(terminal)",
            ],
            "ttl_secs": 600,
        })))
        .await
        .expect("session.delegate");
    let session2 = Session(json!({
        "session_id": delegated.session_id,
        "cap_token": delegated.cap_token,
    }));
    let keeper = host.keeper_pid(channel.as_str());

    signal("-STOP", keeper);
    let takeover_client = Client::new_unix(host.path("axp.sock")).expect("client");
    let takeover_req = session2.with(json!({ "channel_id": channel, "mode": "takeover" }));
    let takeover = tokio::spawn(async move { takeover_client.lease_acquire(&takeover_req).await });

    tokio::time::sleep(Duration::from_millis(150)).await;
    signal("-KILL", keeper);

    let res = tokio::time::timeout(Duration::from_secs(5), takeover)
        .await
        .expect("takeover did not finish within 5s")
        .expect("takeover task");
    assert!(
        res.is_err(),
        "takeover should fail after keeper kill: {res:?}"
    );

    let deadline = Instant::now() + WAIT;
    let status = loop {
        let status = server.channel(&session1, &channel).await;
        if status.state == ChannelState::Closed {
            break status;
        }
        assert!(Instant::now() < deadline, "channel stayed open: {status:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(status.close_reason, Some(ChannelCloseReason::Interrupted));
    eventually("terminal child processes die with the keeper", || {
        !alive(leader) && !alive(child)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn server_killed_during_lease_takeover_preserves_original_holder() {
    let host = Host::new();
    let server = host.start(60, &[]).await;
    let session1 = server
        .open_with(&host, &["channel.takeover(terminal)"])
        .await;
    let channel = server.open_terminal(&session1, "sleep 300").await;
    let lease = server
        .client
        .lease_acquire(&session1.with(json!({ "channel_id": channel, "mode": "if_free" })))
        .await
        .expect("lease.acquire");
    let initial_epoch = server
        .channel(&session1, &channel)
        .await
        .lease
        .expect("lease")
        .control_epoch;
    let delegated = server
        .client
        .delegate_session(&session1.with(json!({
            "capabilities": [
                "channel.control(terminal)",
                "channel.observe(terminal)",
                "channel.takeover(terminal)",
            ],
            "ttl_secs": 600,
        })))
        .await
        .expect("session.delegate");
    let session2 = Session(json!({
        "session_id": delegated.session_id,
        "cap_token": delegated.cap_token,
    }));
    let keeper = host.keeper_pid(channel.as_str());

    signal("-STOP", keeper);
    let takeover_client = Client::new_unix(host.path("axp.sock")).expect("client");
    let takeover_req = session2.with(json!({ "channel_id": channel, "mode": "takeover" }));
    let takeover = tokio::spawn(async move { takeover_client.lease_acquire(&takeover_req).await });

    tokio::time::sleep(Duration::from_millis(150)).await;
    server.crash();
    signal("-CONT", keeper);
    let _ = takeover.await;

    let server = host.start(60, &[]).await;
    let deadline = Instant::now() + WAIT;
    let view1 = loop {
        let status = server.channel(&session1, &channel).await;
        assert_eq!(status.state, ChannelState::Open);
        if let Some(view) = status.lease {
            break view;
        }
        assert!(Instant::now() < deadline, "lease table did not return");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(view1.status, axp_proto::LeaseStatus::Held);
    let view2 = server
        .channel(&session2, &channel)
        .await
        .lease
        .expect("lease for session2");
    assert_eq!(view2.control_epoch, view1.control_epoch);

    if view1.control_epoch == initial_epoch {
        assert_eq!(
            view1.holder,
            Some(axp_proto::LeaseHolderRelation::SelfHolder)
        );
        assert_eq!(view2.holder, Some(axp_proto::LeaseHolderRelation::Other));
        let renewed = server
            .client
            .lease_renew(&session1.with(json!({ "lease_id": lease.lease_id })))
            .await
            .expect("lease.renew by original holder");
        assert_eq!(renewed.lease_id, lease.lease_id);
    } else {
        // On Unix stream sockets, a `LeaseCommit` already written to the kernel
        // buffer before `SIGKILL` may be read and committed atomically by the
        // keeper upon `SIGCONT`. Verify it committed cleanly with no split state.
        assert_eq!(view1.control_epoch, initial_epoch + 1);
        assert_eq!(view1.holder, Some(axp_proto::LeaseHolderRelation::Other));
        assert_eq!(
            view2.holder,
            Some(axp_proto::LeaseHolderRelation::SelfHolder)
        );
        let renew = server
            .client
            .lease_renew(&session1.with(json!({ "lease_id": lease.lease_id })))
            .await;
        assert!(
            renew.is_err(),
            "superseded holder's lease.renew must fail: {renew:?}"
        );
    }

    let _ = server
        .client
        .channel_close(&session1.with(json!({ "channel_id": channel })))
        .await;
}
