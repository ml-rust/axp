//! Live Windows tests for the Job Object, pipe and delete code of RFC 0007.
//!
//! These tests start real processes without an AppContainer, so they run on any
//! Windows host, including a GitHub `windows-latest` runner.
#![cfg(target_os = "windows")]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axp_sandbox::windows::process::{
    WindowsCommandSpec, build_windows_cmd_line, build_windows_env_block, spawn_windows_process,
    windows_system_root,
};
use axp_sandbox::windows::profile::delete_tree_safe;
use axp_sandbox::windows::{WindowsJobExit, WindowsJobLimits, WindowsJobObject};
use tokio::io::AsyncReadExt;

fn spec_for(command: &str, job: Arc<WindowsJobObject>, pipes: bool) -> WindowsCommandSpec {
    let (cmd_exe, line) = build_windows_cmd_line(command).expect("cmd line");
    let root = windows_system_root().expect("system root");
    let temp = std::env::temp_dir().to_string_lossy().into_owned();
    let path = format!(r"{root}\System32;{root}");
    WindowsCommandSpec {
        application_name: cmd_exe,
        command_line: line,
        current_dir: None,
        env_block: build_windows_env_block(&[], &root, &temp, &path),
        job,
        app_container: None,
        allow_proc_spawn: true,
        create_no_window: true,
        inherit_stdio_pipes: pipes,
        pseudoconsole: None,
    }
}

fn limits(cpu_secs: Option<u64>, data_bytes: Option<u64>) -> WindowsJobLimits {
    WindowsJobLimits {
        allow_proc_spawn: true,
        data_bytes,
        cpu_secs,
    }
}

const BUSY_LOOP: &str = "for /l %i in (1,1,2000000000) do @rem";

#[tokio::test]
async fn cpu_time_limit_ends_the_tree_with_the_cpu_exit() {
    let job = Arc::new(WindowsJobObject::create(&limits(Some(1), None)).expect("job"));
    let child = spawn_windows_process(spec_for(BUSY_LOOP, Arc::clone(&job), false)).expect("spawn");
    let exit = tokio::time::timeout(Duration::from_secs(60), child.wait())
        .await
        .expect("the CPU limit must end the process")
        .expect("wait");
    assert_eq!(exit, WindowsJobExit::CpuTimeLimit);
    assert!(job.cpu_limit_hit());
}

/// Child mode of `job_memory_limit_event_is_recorded`: commit and touch 800 MB.
#[test]
fn memory_hog_child() {
    if std::env::var_os("AXP_TEST_HOG").is_none() {
        return;
    }
    let mut hog: Vec<Vec<u8>> = Vec::new();
    for _ in 0..80 {
        let mut chunk = Vec::new();
        if chunk.try_reserve_exact(10 * 1024 * 1024).is_err() {
            // The job limit refused the commit.
            std::process::exit(3);
        }
        chunk.resize(10 * 1024 * 1024, 1u8);
        hog.push(chunk);
    }
    std::process::exit(0);
}

#[tokio::test]
async fn job_memory_limit_event_is_recorded() {
    let job =
        Arc::new(WindowsJobObject::create(&limits(None, Some(200 * 1024 * 1024))).expect("job"));
    let exe = std::env::current_exe().expect("test exe path");
    let mut spec = spec_for("rem", Arc::clone(&job), false);
    spec.command_line = format!(
        "\"{}\" --exact memory_hog_child --test-threads=1",
        exe.display()
    );
    spec.application_name = exe;
    let root = windows_system_root().expect("system root");
    let temp = std::env::temp_dir().to_string_lossy().into_owned();
    spec.env_block = build_windows_env_block(
        &[("AXP_TEST_HOG".to_owned(), "1".to_owned())],
        &root,
        &temp,
        &format!(r"{root}\System32;{root}"),
    );
    let child = spawn_windows_process(spec).expect("spawn");
    let exit = tokio::time::timeout(Duration::from_secs(60), child.wait()).await;
    let mut events = job.memory_events();
    for _ in 0..50 {
        if !events.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        events = job.memory_events();
    }
    assert!(
        events.iter().any(|e| e.contains("memory limit")),
        "no memory event recorded (child exit {exit:?}): {events:?}"
    );
}

#[tokio::test]
async fn drain_wakes_on_the_active_process_zero_message() {
    let job = Arc::new(WindowsJobObject::create(&limits(None, None)).expect("job"));
    let _child = spawn_windows_process(spec_for(
        "ping -n 60 127.0.0.1 >nul",
        Arc::clone(&job),
        false,
    ))
    .expect("spawn");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(job.active_process_count().expect("count") > 0);
    let started = Instant::now();
    let drained = job
        .terminate_and_drain_async(Duration::from_secs(30))
        .await
        .expect("drain");
    assert!(drained, "the tree must drain");
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "the drain must wake on the zero message, took {:?}",
        started.elapsed()
    );
    // The sync variant also returns at once on an empty job.
    assert!(
        job.terminate_and_drain_with_timeout(Duration::from_secs(5))
            .expect("sync drain")
    );
}

#[tokio::test]
async fn dropped_read_futures_lose_no_output() {
    let job = Arc::new(WindowsJobObject::create(&limits(None, None)).expect("job"));
    let command =
        "echo first&ping -n 3 127.0.0.1 >nul&echo second&ping -n 2 127.0.0.1 >nul&echo third";
    let mut child = spawn_windows_process(spec_for(command, job, true)).expect("spawn");
    let mut stdout = child.stdout.take().expect("stdout pipe");
    let mut collected = Vec::new();
    let mut buf = [0u8; 16];
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        assert!(Instant::now() < deadline, "output did not end");
        // A 20 ms timeout drops the read future most of the time.
        match tokio::time::timeout(Duration::from_millis(20), stdout.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => collected.extend_from_slice(&buf[..n]),
            Ok(Err(e)) => panic!("read failed: {e}"),
            Err(_) => {}
        }
    }
    let text = String::from_utf8_lossy(&collected).into_owned();
    for word in ["first", "second", "third"] {
        assert!(text.contains(word), "`{word}` lost from {text:?}");
    }
}

#[tokio::test]
async fn closing_stdin_ends_a_reader_child() {
    use tokio::io::AsyncWriteExt;
    let job = Arc::new(WindowsJobObject::create(&limits(None, None)).expect("job"));
    let mut child = spawn_windows_process(spec_for("more", job, true)).expect("spawn");
    let mut stdin = child.stdin.take().expect("stdin pipe");
    stdin.write_all(b"line\r\n").await.expect("write");
    stdin.shutdown().await.expect("shutdown closes stdin");
    let exit = tokio::time::timeout(Duration::from_secs(30), child.wait())
        .await
        .expect("the child must see end of input")
        .expect("wait");
    assert_eq!(exit, WindowsJobExit::Exited(0));
}

#[test]
fn deep_tree_delete_needs_no_deep_stack() {
    let base = tempfile::tempdir().expect("temp dir");
    let root = base.path().join("deep");
    std::fs::create_dir(&root).expect("create root");
    // 3000 levels are enough to overflow a 256 KiB stack in a recursive delete.
    let mut verbatim = PathBuf::from(format!(r"\\?\{}", root.display()));
    for _ in 0..3_000 {
        verbatim.push("a");
        std::fs::create_dir(&verbatim).expect("create level");
    }
    std::fs::write(verbatim.join("leaf.txt"), b"x").expect("write leaf");
    // A 256 KiB stack proves the delete does not recurse once per level.
    let target = root.clone();
    let result = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(move || delete_tree_safe(&target))
        .expect("spawn delete thread")
        .join()
        .expect("the delete must not overflow its stack");
    result.expect("delete");
    assert!(!root.exists(), "the tree must be gone");
}
