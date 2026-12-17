//! Run the client under test as a child process.

use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::task::JoinHandle;

/// Most of stdout that the runner keeps.
const STDOUT_LIMIT: usize = 1024 * 1024;
/// Most of stderr that the runner keeps.
const STDERR_LIMIT: usize = 64 * 1024;
/// How long the runner waits for a pipe to close after the client ended.
const PIPE_GRACE: Duration = Duration::from_secs(2);

/// How the client ended.
#[derive(Debug)]
pub(crate) enum Exit {
    /// The client ended by itself. `None` means a signal.
    Code(Option<i32>),
    /// The client did not end in time, and the runner killed it.
    TimedOut,
    /// The runner could not start or wait for the client.
    Failed(String),
}

/// What the client left behind.
#[derive(Debug)]
pub(crate) struct ClientRun {
    pub exit: Exit,
    pub stdout: String,
    pub stderr: String,
}

impl ClientRun {
    fn failed(text: String) -> Self {
        Self {
            exit: Exit::Failed(text),
            stdout: String::new(),
            stderr: String::new(),
        }
    }
}

/// Start `command`, hand it the task in the environment and on stdin, and
/// wait for it for at most `limit`.
pub(crate) async fn run(command: &[String], url: &str, task: &str, limit: Duration) -> ClientRun {
    let Some((program, args)) = command.split_first() else {
        return ClientRun::failed("no client command".to_owned());
    };
    let mut child = match Command::new(program)
        .args(args)
        .env("AXP_URL", url)
        .env("AXP_SCENARIO", task)
        // The scripted server is on the loopback interface. A proxy of the
        // machine must not stand between it and the client.
        .env("NO_PROXY", "127.0.0.1,localhost")
        .env("no_proxy", "127.0.0.1,localhost")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(child) => child,
        Err(e) => return ClientRun::failed(format!("cannot start `{program}`: {e}")),
    };

    let stdout = tokio::spawn(read_capped(child.stdout.take(), STDOUT_LIMIT));
    let stderr = tokio::spawn(read_capped(child.stderr.take(), STDERR_LIMIT));
    if let Some(mut stdin) = child.stdin.take() {
        let bytes = task.as_bytes().to_vec();
        // The client can end before it reads stdin. The write then fails and
        // the error does not matter. Dropping stdin closes the pipe.
        tokio::spawn(async move {
            let _ = stdin.write_all(&bytes).await;
        });
    }

    let exit = match tokio::time::timeout(limit, child.wait()).await {
        Ok(Ok(status)) => Exit::Code(status.code()),
        Ok(Err(e)) => Exit::Failed(format!("cannot wait for the client: {e}")),
        Err(_) => {
            let _ = child.kill().await;
            Exit::TimedOut
        }
    };
    ClientRun {
        exit,
        stdout: join_text(stdout).await,
        stderr: join_text(stderr).await,
    }
}

async fn read_capped<R: AsyncRead + Unpin>(pipe: Option<R>, limit: usize) -> String {
    let Some(mut pipe) = pipe else {
        return String::new();
    };
    let mut kept: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match pipe.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                // Keep reading after the limit, so the client does not block on a full pipe.
                if kept.len() < limit {
                    let room = limit - kept.len();
                    kept.extend_from_slice(&chunk[..n.min(room)]);
                }
            }
        }
    }
    String::from_utf8_lossy(&kept).into_owned()
}

/// Wait for a reader task. A descendant of the client can keep the pipe open
/// after the client has ended, so the wait has a limit.
async fn join_text(mut handle: JoinHandle<String>) -> String {
    match tokio::time::timeout(PIPE_GRACE, &mut handle).await {
        Ok(Ok(text)) => text,
        _ => {
            handle.abort();
            String::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_missing_program_is_reported() {
        let run = run(
            &["axp-conformance-no-such-program".to_owned()],
            "http://127.0.0.1:1/axp",
            "{}",
            Duration::from_secs(5),
        )
        .await;
        assert!(matches!(run.exit, Exit::Failed(_)), "{:?}", run.exit);
    }

    #[tokio::test]
    async fn the_reader_keeps_only_the_limit() {
        let data: &[u8] = b"0123456789";
        let text = read_capped(Some(data), 4).await;
        assert_eq!(text, "0123");
    }
}
