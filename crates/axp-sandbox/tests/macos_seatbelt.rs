#![cfg(target_os = "macos")]
//! Real macOS Seatbelt (`sandbox_init`) runtime confinement tests for `axp-sandbox`.
//!
//! Spawns child processes under `EnforcementTier::ProcessToken` and asserts that
//! the macOS Seatbelt kernel enforces filesystem read/write scope, outbound
//! network confinement (including exclusive loopback proxy port access), and
//! process-spawn denial.

use std::fs;
use std::net::TcpListener;
use std::process::Stdio;

use axp_sandbox::{EgressHandoff, EnforcementTier, SandboxPolicy};
use tempfile::tempdir;

/// Run `cmd` to completion. A spawn error panics with the step message from the handoff.
async fn run(cmd: &mut tokio::process::Command, handoff: &EgressHandoff) -> std::process::Output {
    match cmd.output().await {
        Ok(out) => out,
        Err(e) => panic!(
            "spawn failed: {} (io error: {e})",
            handoff.describe_spawn_error(&e)
        ),
    }
}

/// The program started and exited by itself, so a Seatbelt denial showed up as
/// an exit code and not as a failed spawn or a kill by signal.
fn assert_ran_and_exited(out: &std::process::Output, what: &str) {
    assert!(
        out.status.code().is_some(),
        "{what} must exit normally, not die by signal: status={:?}",
        out.status
    );
}

#[tokio::test]
async fn seatbelt_starts_system_program_with_no_grants() {
    let policy =
        SandboxPolicy::from_parts(EnforcementTier::ProcessToken, vec![], vec![], false, false);
    let mut cmd = tokio::process::Command::new("/usr/bin/true");
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::piped());
    let handoff = policy.apply(&mut cmd).expect("apply seatbelt policy");
    let out = run(&mut cmd, &handoff).await;
    assert!(
        out.status.success(),
        "expected /usr/bin/true to start under a policy with no grants, status={:?}, stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test]
async fn seatbelt_confines_fs_read_to_granted_dir() {
    let work_tmp = tempdir().expect("create work dir");
    let outside_tmp = tempdir().expect("create outside dir");

    let work = fs::canonicalize(work_tmp.path()).expect("canonicalize work dir");
    let outside = fs::canonicalize(outside_tmp.path()).expect("canonicalize outside dir");

    let allowed = work.join("allowed.txt");
    fs::write(&allowed, "OK").expect("write allowed.txt");
    let secret = outside.join("secret.txt");
    fs::write(&secret, "TOPSECRET").expect("write secret.txt");

    let policy = SandboxPolicy::from_parts(
        EnforcementTier::ProcessToken,
        vec![work],
        vec![],
        true,
        false,
    );

    // Negative: reading outside the granted directory must fail and leak no secret bytes.
    {
        let mut cmd = tokio::process::Command::new("/bin/cat");
        cmd.arg(&secret);
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        let handoff = policy.apply(&mut cmd).expect("apply seatbelt policy");
        let out = run(&mut cmd, &handoff).await;
        assert_ran_and_exited(&out, "/bin/cat of outside path");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("Operation not permitted"),
            "cat must run and be refused by Seatbelt, stderr={:?}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !out.status.success(),
            "expected /bin/cat of outside path to fail under Seatbelt, status={:?}",
            out.status
        );
        assert!(
            !out.stdout
                .windows(b"TOPSECRET".len())
                .any(|w| w == b"TOPSECRET"),
            "stdout leaked secret bytes: {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    // Positive: reading inside the granted directory must succeed.
    {
        let mut cmd = tokio::process::Command::new("/bin/cat");
        cmd.arg(&allowed);
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        let handoff = policy.apply(&mut cmd).expect("apply seatbelt policy");
        let out = run(&mut cmd, &handoff).await;
        assert!(
            out.status.success(),
            "expected /bin/cat of granted path to succeed under Seatbelt, status={:?}, stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("OK"),
            "expected stdout to contain OK, got {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

#[tokio::test]
async fn seatbelt_confines_fs_write_to_granted_dir() {
    let ro_tmp = tempdir().expect("create ro dir");
    let rw_tmp = tempdir().expect("create rw dir");
    let outside_tmp = tempdir().expect("create outside dir");

    let ro_dir = fs::canonicalize(ro_tmp.path()).expect("canonicalize ro dir");
    let rw_dir = fs::canonicalize(rw_tmp.path()).expect("canonicalize rw dir");
    let outside = fs::canonicalize(outside_tmp.path()).expect("canonicalize outside dir");

    let policy = SandboxPolicy::from_parts(
        EnforcementTier::ProcessToken,
        vec![ro_dir.clone(), rw_dir.clone()],
        vec![rw_dir.clone()],
        true,
        false,
    );

    // Negative 1: writing to a read-only granted directory must fail.
    let ro_target = ro_dir.join("fail.txt");
    {
        let mut cmd = tokio::process::Command::new("/bin/sh");
        cmd.args(["-c", r#"echo x > "$1""#, "--"]).arg(&ro_target);
        cmd.stdout(Stdio::null());
        cmd.stderr(Stdio::piped());
        let handoff = policy.apply(&mut cmd).expect("apply seatbelt policy");
        let out = run(&mut cmd, &handoff).await;
        assert_ran_and_exited(&out, "write to read-only dir");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("Operation not permitted"),
            "sh must run and be refused by Seatbelt, stderr={:?}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !out.status.success(),
            "expected write to read-only dir to fail under Seatbelt, status={:?}",
            out.status
        );
        assert!(
            !ro_target.exists(),
            "file must not be created in read-only dir"
        );
    }

    // Negative 2: writing to an ungranted outside directory must fail.
    let outside_target = outside.join("fail.txt");
    {
        let mut cmd = tokio::process::Command::new("/bin/sh");
        cmd.args(["-c", r#"echo x > "$1""#, "--"])
            .arg(&outside_target);
        cmd.stdout(Stdio::null());
        cmd.stderr(Stdio::piped());
        let handoff = policy.apply(&mut cmd).expect("apply seatbelt policy");
        let out = run(&mut cmd, &handoff).await;
        assert_ran_and_exited(&out, "write to outside dir");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("Operation not permitted"),
            "sh must run and be refused by Seatbelt, stderr={:?}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !out.status.success(),
            "expected write to outside dir to fail under Seatbelt, status={:?}",
            out.status
        );
        assert!(
            !outside_target.exists(),
            "file must not be created in outside dir"
        );
    }

    // Positive: writing to the granted read-write directory must succeed.
    let rw_target = rw_dir.join("ok.txt");
    {
        let mut cmd = tokio::process::Command::new("/bin/sh");
        cmd.args(["-c", r#"echo x > "$1""#, "--"]).arg(&rw_target);
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        let handoff = policy.apply(&mut cmd).expect("apply seatbelt policy");
        let out = run(&mut cmd, &handoff).await;
        assert!(
            out.status.success(),
            "expected write to rw_dir to succeed under Seatbelt, status={:?}, stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        let content = fs::read_to_string(&rw_target).expect("read ok.txt");
        assert!(
            content.contains('x'),
            "expected ok.txt to contain 'x', got {content:?}"
        );
    }
}

#[tokio::test]
async fn seatbelt_blocks_egress_and_permits_only_bound_proxy_port() {
    let work_tmp = tempdir().expect("create work dir");
    let work = fs::canonicalize(work_tmp.path()).expect("canonicalize work dir");

    // Bind an arbitrary local listener that must remain unreachable from Seatbelt.
    let unallowed_listener = TcpListener::bind("127.0.0.1:0").expect("bind unallowed listener");
    let unallowed_port = unallowed_listener
        .local_addr()
        .expect("unallowed local addr")
        .port();

    // Part A: egress_proxy = false blocks both loopback and external TCP connects.
    {
        let policy = SandboxPolicy::from_parts(
            EnforcementTier::ProcessToken,
            vec![work.clone()],
            vec![],
            true,
            false,
        );

        let mut cmd_local = tokio::process::Command::new("/usr/bin/nc");
        cmd_local.args([
            "-n",
            "-z",
            "-w",
            "1",
            "127.0.0.1",
            &unallowed_port.to_string(),
        ]);
        cmd_local.stdout(Stdio::null());
        cmd_local.stderr(Stdio::null());
        let handoff = policy
            .apply(&mut cmd_local)
            .expect("apply egress_proxy=false");
        let out = run(&mut cmd_local, &handoff).await;
        assert_ran_and_exited(&out, "nc to localhost");
        assert!(
            !out.status.success(),
            "expected localhost TCP connect to fail when egress_proxy=false, status={:?}",
            out.status
        );

        let mut cmd_ext = tokio::process::Command::new("/usr/bin/nc");
        cmd_ext.args(["-n", "-z", "-w", "1", "192.0.2.1", "80"]);
        cmd_ext.stdout(Stdio::null());
        cmd_ext.stderr(Stdio::null());
        let handoff = policy
            .apply(&mut cmd_ext)
            .expect("apply egress_proxy=false");
        let out = run(&mut cmd_ext, &handoff).await;
        assert_ran_and_exited(&out, "nc to external address");
        assert!(
            !out.status.success(),
            "expected external TCP connect to fail when egress_proxy=false, status={:?}",
            out.status
        );
    }

    // Control: the same program reaches the same listener without a sandbox, so
    // the Part A refusals come from Seatbelt and not from nc or the target.
    {
        let out = tokio::process::Command::new("/usr/bin/nc")
            .args([
                "-n",
                "-z",
                "-w",
                "1",
                "127.0.0.1",
                &unallowed_port.to_string(),
            ])
            .output()
            .await
            .expect("spawn unsandboxed nc");
        assert!(
            out.status.success(),
            "unsandboxed nc must reach the local listener, status={:?}",
            out.status
        );
    }

    // Part B: egress_proxy = true permits ONLY the bound loopback proxy port and
    // still denies other localhost ports and external IPs under the same profile.
    {
        let policy = SandboxPolicy::from_parts(
            EnforcementTier::ProcessToken,
            vec![work],
            vec![],
            true,
            true,
        );

        let mut cmd = tokio::process::Command::new("/bin/sh");
        let handoff = policy.apply(&mut cmd).expect("apply egress_proxy=true");
        let proxy_port = handoff
            .proxy_port()
            .expect("proxy port must be assigned on macOS when egress_proxy=true");

        cmd.args([
            "-c",
            r#"
            /usr/bin/nc -n -z -w 2 127.0.0.1 "$1" || exit 10
            if /usr/bin/nc -n -z -w 1 127.0.0.1 "$2"; then exit 11; fi
            if /usr/bin/nc -n -z -w 1 192.0.2.1 80; then exit 12; fi
            exit 0
            "#,
            "--",
            &proxy_port.to_string(),
            &unallowed_port.to_string(),
        ]);
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());

        let out = run(&mut cmd, &handoff).await;
        let _listeners = handoff.finish().expect("finish macOS egress handoff");
        assert!(
            out.status.success(),
            "egress_proxy=true check failed (10=proxy blocked, 11=unallowed local allowed, 12=external allowed): status={:?}, stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    drop(unallowed_listener);
}

#[tokio::test]
async fn seatbelt_denies_proc_spawn_when_disallowed() {
    let work_tmp = tempdir().expect("create work dir");
    let work = fs::canonicalize(work_tmp.path()).expect("canonicalize work dir");

    let policy = SandboxPolicy::from_parts(
        EnforcementTier::ProcessToken,
        vec![work],
        vec![],
        false,
        false,
    );

    // Chaining `&& /bin/true` prevents `/bin/sh` from tail-call optimizing the
    // first command into a direct `execve`, forcing a `fork` that Seatbelt denies.
    let mut cmd = tokio::process::Command::new("/bin/sh");
    cmd.args(["-c", "/bin/echo spawned && /bin/true"]);
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::null());
    let handoff = policy
        .apply(&mut cmd)
        .expect("apply allow_proc_spawn=false");
    let out = run(&mut cmd, &handoff).await;

    assert_ran_and_exited(&out, "sh with allow_proc_spawn=false");

    assert!(
        !out.status.success(),
        "expected child fork/exec to fail when allow_proc_spawn=false, status={:?}",
        out.status
    );
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("spawned"),
        "stdout must not contain 'spawned', got {:?}",
        String::from_utf8_lossy(&out.stdout)
    );

    // Control: the same shell starts under the same policy and runs a builtin,
    // so the refusal above is the denied fork and not a failed start.
    let mut ctl = tokio::process::Command::new("/bin/sh");
    ctl.args(["-c", "echo ready"]);
    ctl.stdout(Stdio::piped());
    ctl.stderr(Stdio::piped());
    let handoff = policy
        .apply(&mut ctl)
        .expect("apply allow_proc_spawn=false");
    let out = run(&mut ctl, &handoff).await;
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("ready"),
        "sh builtin must run under the same policy, status={:?}, stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}
