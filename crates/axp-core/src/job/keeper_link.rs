//! The runtime's end of a Unix job keeper link, for a job this runtime started
//! and for one it reattached (RFC 0009 §§7, 11, 13).

use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use axp_proto::{JobId, SessionId};
use tokio::sync::oneshot;

use super::engine::{JobEngine, WAIT_TIMEOUT, sleep_or_pending};
use super::{Job, JobStatus};
use crate::environment::EnvironmentJobStopMode;
use crate::environment::kept_tree::KeptEnvTree;
use crate::keeper::job_runner::{
    exit_record_to_job_status_with_retryable, recv_control_buffered, send_control_async,
};
use crate::keeper::protocol::KeeperControl;
use crate::keeper::records::{KeeperExitReason, KeeperExitRecord};
use crate::keeper::tail_reader::JobLogTailReader;

/// The environment side of a job whose tree runs in an environment.
#[derive(Clone)]
pub(super) struct EnvJobTree {
    pub(super) tree: Arc<KeptEnvTree>,
    /// Why the environment stopped the job, set before the cancel.
    pub(super) stop_mode: Arc<Mutex<Option<EnvironmentJobStopMode>>>,
}

impl EnvJobTree {
    fn stop_mode(&self) -> Option<EnvironmentJobStopMode> {
        *self.stop_mode.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// A keeper link and the job state its messages update.
pub(super) struct KeeperLink<'a> {
    pub(super) stream: tokio::net::UnixStream,
    /// The keeper process when this runtime started it.
    pub(super) keeper_child: Option<&'a mut std::process::Child>,
    pub(super) keeper_dir: &'a Path,
    pub(super) spawn_dir: Option<&'a Path>,
    pub(super) owner: &'a str,
    pub(super) key: [u8; 32],
    pub(super) job_id: &'a JobId,
    pub(super) session_id: &'a SessionId,
    pub(super) handle: &'a Arc<RwLock<Job>>,
    pub(super) tail_reader: &'a mut Option<JobLogTailReader>,
    /// The session deadlines the tree already has.
    pub(super) last_deadlines: (Option<u64>, Option<u64>),
    pub(super) cancel_rx: &'a mut oneshot::Receiver<()>,
    pub(super) detach_rx: &'a mut oneshot::Receiver<()>,
    pub(super) env: Option<&'a EnvJobTree>,
    pub(super) timeout_retryable: bool,
}

/// How a keeper link ended.
pub(super) enum LinkEnd {
    /// The runtime stops and leaves the tree to its keeper.
    Detached,
    /// The job ended.
    Ended(JobStatus),
}

const fn stopped_status(reason: KeeperExitReason) -> JobStatus {
    match reason {
        KeeperExitReason::Interrupted => JobStatus::Interrupted,
        _ => JobStatus::Killed,
    }
}

impl JobEngine {
    /// Serve `link` until the job ends or the runtime detaches from it.
    pub(super) async fn run_keeper_link(&self, mut link: KeeperLink<'_>) -> LinkEnd {
        type ExitFuture = Pin<Box<dyn Future<Output = KeeperControl> + Send>>;

        let mut env_exit: Option<ExitFuture> = link
            .env
            .map(|env| Box::pin(Arc::clone(&env.tree).exit()) as ExitFuture);
        let mut read_buf = Vec::new();
        let mut cancel_sent: Option<KeeperExitReason> = None;
        let mut cancel_deadline: Option<Pin<Box<tokio::time::Sleep>>> = None;
        let mut last_deadline_sent_at = tokio::time::Instant::now();
        let mut deadline_tick = tokio::time::interval(Duration::from_secs(15));
        deadline_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let _ = deadline_tick.tick().await;

        let status = loop {
            enum Action {
                Detach,
                Cancel,
                CancelTimeout,
                TreeExited(KeeperControl),
                Msg(crate::Result<KeeperControl>),
                DeadlineTick,
            }
            let action = tokio::select! {
                biased;
                _ = &mut *link.detach_rx => Action::Detach,
                _ = &mut *link.cancel_rx, if cancel_sent.is_none() => Action::Cancel,
                _ = sleep_or_pending(&mut cancel_deadline), if cancel_deadline.is_some() => Action::CancelTimeout,
                exit = async {
                    match env_exit.as_mut() {
                        Some(exit) => exit.await,
                        None => std::future::pending().await,
                    }
                }, if env_exit.is_some() => Action::TreeExited(exit),
                msg = recv_control_buffered(&mut link.stream, &mut read_buf) => Action::Msg(msg),
                _ = deadline_tick.tick() => Action::DeadlineTick,
            };
            match action {
                Action::Detach => {
                    let _ = send_control_async(&mut link.stream, &KeeperControl::Detach).await;
                    return LinkEnd::Detached;
                }
                Action::Cancel => {
                    let env_interrupted = link.env.and_then(EnvJobTree::stop_mode)
                        == Some(EnvironmentJobStopMode::Interrupted);
                    let reason = if env_interrupted || self.shutting_down.load(Ordering::SeqCst) {
                        KeeperExitReason::Interrupted
                    } else {
                        KeeperExitReason::Killed
                    };
                    cancel_sent = Some(reason);
                    // The tree's last output reaches the keeper before `Kill`.
                    if let Some(env) = link.env {
                        env.tree.kill().await;
                    }
                    if send_control_async(&mut link.stream, &KeeperControl::Kill { reason })
                        .await
                        .is_err()
                    {
                        link.stop_keeper().await;
                        break stopped_status(reason);
                    }
                    cancel_deadline = Some(Box::pin(tokio::time::sleep(
                        WAIT_TIMEOUT + Duration::from_secs(1),
                    )));
                }
                Action::CancelTimeout => {
                    link.stop_keeper().await;
                    break stopped_status(cancel_sent.unwrap_or(KeeperExitReason::Killed));
                }
                Action::TreeExited(exit) => {
                    env_exit = None;
                    // A link error shows on the next receive.
                    let _ = send_control_async(&mut link.stream, &exit).await;
                }
                Action::Msg(Ok(KeeperControl::Appended { .. })) => link.sync_tail().await,
                Action::Msg(Ok(KeeperControl::Exited {
                    reason,
                    exit_code,
                    signal,
                })) => {
                    link.sync_tail().await;
                    let record = link.read_exit().await.unwrap_or_else(|| KeeperExitRecord {
                        owner: link.owner.to_owned(),
                        exit_code,
                        signal,
                        reason,
                        retained_frames: Vec::new(),
                        hmac_hex: String::new(),
                    });
                    break exit_record_to_job_status_with_retryable(
                        &record,
                        link.timeout_retryable,
                    );
                }
                Action::Msg(Ok(_)) => {}
                Action::Msg(Err(_)) => {
                    link.wait_keeper_child().await;
                    link.sync_tail().await;
                    break match link.read_exit().await {
                        Some(rec) => {
                            exit_record_to_job_status_with_retryable(&rec, link.timeout_retryable)
                        }
                        None => {
                            // The keeper ended before its tree did, so nothing
                            // else ends the tree.
                            link.stop_keeper().await;
                            stopped_status(cancel_sent.unwrap_or(KeeperExitReason::Interrupted))
                        }
                    };
                }
                Action::DeadlineTick => {
                    let current = self.session_deadline_snapshot(link.session_id);
                    if crate::keeper::deadlines::should_send_deadlines(
                        link.last_deadlines,
                        current,
                        last_deadline_sent_at,
                    ) {
                        link.last_deadlines = current;
                        last_deadline_sent_at = tokio::time::Instant::now();
                        match link.env {
                            Some(env) => env.tree.update_deadlines(current).await,
                            None => {
                                let _ = send_control_async(
                                    &mut link.stream,
                                    &KeeperControl::Deadlines {
                                        session_expires_at_ms: current.0,
                                        session_idle_deadline_ms: current.1,
                                    },
                                )
                                .await;
                            }
                        }
                    }
                }
            }
        };

        let Some(env) = link.env else {
            return LinkEnd::Ended(status);
        };
        // The keeper can end first, for example when the log reaches its cap.
        env.tree.kill().await;
        LinkEnd::Ended(match (env.stop_mode(), status) {
            (Some(EnvironmentJobStopMode::Killed), JobStatus::Interrupted | JobStatus::Killed) => {
                JobStatus::Killed
            }
            (
                Some(EnvironmentJobStopMode::Interrupted),
                JobStatus::Interrupted | JobStatus::Killed,
            ) => JobStatus::Interrupted,
            (_, status) => status,
        })
    }
}

impl KeeperLink<'_> {
    async fn sync_tail(&mut self) {
        if let Err(err) =
            JobEngine::sync_tail_reader_async(self.tail_reader, self.handle, self.job_id).await
        {
            crate::durable::log_line(&format!(
                "tail reader error on job `{}`: {err}",
                self.job_id.as_str()
            ));
        }
    }

    async fn read_exit(&self) -> Option<KeeperExitRecord> {
        JobEngine::read_and_verify_exit_async(self.keeper_dir, self.key, self.owner)
            .await
            .ok()
            .flatten()
    }

    async fn stop_keeper(&mut self) {
        JobEngine::stop_keeper_and_tree_async(self.keeper_dir, self.spawn_dir, self.owner).await;
        if let Some(child) = self.keeper_child.as_mut() {
            let _ = child.kill();
        }
    }

    /// After the link closed, give the keeper a moment to write its exit record.
    async fn wait_keeper_child(&mut self) {
        let Some(child) = self.keeper_child.as_mut() else {
            return;
        };
        let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
        while tokio::time::Instant::now() < deadline && !matches!(child.try_wait(), Ok(Some(_))) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}
