//! A process tree inside an environment whose streams a keeper owns and whose
//! exit the environment agent owns (RFC 0009 §11).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axp_proto::{EnvironmentState, SessionId};

use super::{EnvironmentHandle, EnvironmentRegistry, ExitStatus, ProcessSignal};
use crate::Result;
use crate::egress::{EgressOwner, EnvironmentTreeGuard};
use crate::keeper::protocol::KeeperControl;
use crate::keeper::records::KeeperExitReason;

/// How often a restored tree looks for its adopted environment.
const ADOPTION_POLL: Duration = Duration::from_millis(50);

/// How long an environment can be missing or failed before its tree counts as
/// lost. Adoption starts after the jobs and channels are restored.
const ADOPTION_GRACE: Duration = Duration::from_secs(30);

/// Longest wait for one kill before it goes on in the background.
const KILL_WAIT: Duration = Duration::from_secs(2);

/// One kept environment tree, started by this runtime or restored after a
/// restart.
pub(crate) struct KeptEnvTree {
    registry: Option<EnvironmentRegistry>,
    environment_id: String,
    generation: u64,
    tree_id: String,
    exited: AtomicBool,
    kill_sent: AtomicBool,
    egress: Mutex<Option<EnvironmentTreeGuard>>,
}

impl KeptEnvTree {
    pub(crate) fn new(
        registry: Option<EnvironmentRegistry>,
        (environment_id, generation): (String, u64),
        tree_id: String,
        egress: Option<EnvironmentTreeGuard>,
    ) -> Arc<Self> {
        Arc::new(Self {
            registry,
            environment_id,
            generation,
            tree_id,
            exited: AtomicBool::new(false),
            kill_sent: AtomicBool::new(false),
            egress: Mutex::new(egress),
        })
    }

    /// The environment and generation the tree runs in.
    pub(crate) fn binding(&self) -> (String, u64) {
        (self.environment_id.clone(), self.generation)
    }

    /// The provider-assigned tree identifier.
    pub(crate) fn tree_id(&self) -> &str {
        &self.tree_id
    }

    /// The environment's live handle, waiting for adoption after a restart.
    /// `None` when the environment ended or never came back.
    async fn handle(&self) -> Option<Arc<dyn EnvironmentHandle>> {
        let registry = self.registry.as_ref()?;
        let mut missing_since = tokio::time::Instant::now();
        loop {
            match registry.kept_tree_environment(&self.environment_id, self.generation) {
                Some((_, Some(handle))) => return Some(handle),
                Some((EnvironmentState::Removed, None)) => return None,
                Some((EnvironmentState::Failed, None)) | None => {
                    if missing_since.elapsed() >= ADOPTION_GRACE {
                        return None;
                    }
                }
                Some((_, None)) => missing_since = tokio::time::Instant::now(),
            }
            tokio::time::sleep(ADOPTION_POLL).await;
        }
    }

    /// Wait for the tree's exit and return it as the message its keeper
    /// records. A tree the agent no longer knows was `interrupted`.
    pub(crate) async fn exit(self: Arc<Self>) -> KeeperControl {
        let exit = match self.handle().await {
            Some(handle) => handle.wait_kept_tree_exit(self.tree_id.clone()).await.ok(),
            None => None,
        };
        self.exited.store(true, Ordering::Release);
        exit_message(exit)
    }

    /// Kill the tree through its agent, once. A kill that the environment
    /// cannot take yet goes on in the background.
    pub(crate) async fn kill(self: &Arc<Self>) {
        if self.exited.load(Ordering::Acquire) || self.kill_sent.swap(true, Ordering::AcqRel) {
            return;
        }
        let tree = Arc::clone(self);
        let task = tokio::spawn(async move {
            if let Some(handle) = tree.handle().await
                && let Err(err) = handle.kill_kept_tree(tree.tree_id.clone()).await
            {
                crate::durable::log_line(&format!(
                    "cannot kill tree `{}` in environment `{}`: {err}",
                    tree.tree_id, tree.environment_id
                ));
            }
        });
        let _ = tokio::time::timeout(KILL_WAIT, task).await;
    }

    /// Hang up a terminal tree, and kill it when it still runs after `grace`.
    pub(crate) async fn close_with_grace(self: &Arc<Self>, grace: Duration) {
        if self.exited.load(Ordering::Acquire) {
            return;
        }
        if self.signal(ProcessSignal::Hangup).await.is_ok()
            && tokio::time::timeout(grace, Arc::clone(self).exit())
                .await
                .is_ok()
        {
            return;
        }
        self.kill().await;
    }

    /// Deliver `signal` to the tree's first process group.
    pub(crate) async fn signal(&self, signal: ProcessSignal) -> Result<()> {
        let handle = self.ready_handle()?;
        handle.signal_kept_tree(self.tree_id.clone(), signal).await
    }

    /// Give the agent the session's current stop deadlines. A tree that is not
    /// adopted yet keeps the deadlines it has.
    pub(crate) async fn update_deadlines(&self, deadlines: (Option<u64>, Option<u64>)) {
        if let Ok(handle) = self.ready_handle()
            && let Err(err) = handle
                .update_kept_tree_deadlines(self.tree_id.clone(), deadlines.0, deadlines.1)
                .await
        {
            crate::durable::log_line(&format!(
                "cannot update the deadlines of tree `{}` in environment `{}`: {err}",
                self.tree_id, self.environment_id
            ));
        }
    }

    /// Let a restored tree use the environment's egress proxy again under the
    /// credential its keeper held (RFC 0009 §10).
    pub(crate) async fn restore_egress(
        self: Arc<Self>,
        owner: EgressOwner,
        session_id: SessionId,
        password: String,
    ) {
        if self.handle().await.is_none() || self.exited.load(Ordering::Acquire) {
            return;
        }
        let Some(registry) = &self.registry else {
            return;
        };
        match registry.restore_egress_tree(&self.environment_id, owner, session_id, password) {
            Ok(guard) => {
                *self.egress.lock().unwrap_or_else(|p| p.into_inner()) = guard;
            }
            Err(err) => crate::durable::log_line(&format!(
                "cannot restore egress for tree `{}` in environment `{}`: {err}",
                self.tree_id, self.environment_id
            )),
        }
    }

    /// Withdraw the tree's egress credential and write its egress summary.
    pub(crate) async fn finish_egress(&self) {
        let guard = self.egress.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(guard) = guard {
            guard.finish().await;
        }
    }

    fn ready_handle(&self) -> Result<Arc<dyn EnvironmentHandle>> {
        self.registry
            .as_ref()
            .and_then(|r| r.kept_tree_environment(&self.environment_id, self.generation))
            .and_then(|(_, handle)| handle)
            .ok_or_else(|| crate::Error::ResourceUnavailable {
                reason: format!("environment `{}` is not running", self.environment_id),
            })
    }
}

fn exit_message(exit: Option<ExitStatus>) -> KeeperControl {
    let Some(exit) = exit else {
        return KeeperControl::TreeExited {
            reason: KeeperExitReason::Interrupted,
            exit_code: None,
            signal: None,
        };
    };
    let reason = match exit.reason.as_deref() {
        Some("timed_out") => KeeperExitReason::TimedOut,
        Some("session_expired") => KeeperExitReason::SessionExpired,
        Some("interrupted") => KeeperExitReason::Interrupted,
        _ => KeeperExitReason::Exited,
    };
    KeeperControl::TreeExited {
        reason,
        exit_code: exit.code,
        signal: exit.signal.as_deref().and_then(signal_number),
    }
}

/// The number of a signal the agent reports by name, or by number once the
/// exit was kept.
fn signal_number(signal: &str) -> Option<i32> {
    signal
        .parse()
        .ok()
        .or_else(|| crate::keeper::terminal_runner::signal_name_to_number(signal))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exit(code: Option<i32>, signal: Option<&str>, reason: Option<&str>) -> KeeperControl {
        exit_message(Some(ExitStatus {
            code,
            signal: signal.map(str::to_owned),
            reason: reason.map(str::to_owned),
        }))
    }

    fn message(
        reason: KeeperExitReason,
        exit_code: Option<i32>,
        signal: Option<i32>,
    ) -> KeeperControl {
        KeeperControl::TreeExited {
            reason,
            exit_code,
            signal,
        }
    }

    #[test]
    fn agent_exits_map_to_keeper_exit_reasons() {
        assert_eq!(
            exit(Some(3), None, None),
            message(KeeperExitReason::Exited, Some(3), None)
        );
        // Live exits name the signal. Kept exits carry its number.
        for signal in ["SIGKILL", "9"] {
            assert_eq!(
                exit(None, Some(signal), Some("timed_out")),
                message(KeeperExitReason::TimedOut, None, Some(9))
            );
        }
        assert_eq!(
            exit(None, Some("9"), Some("session_expired")),
            message(KeeperExitReason::SessionExpired, None, Some(9))
        );
        assert_eq!(
            exit(None, Some("9"), Some("interrupted")),
            message(KeeperExitReason::Interrupted, None, Some(9))
        );
        assert_eq!(
            exit_message(None),
            message(KeeperExitReason::Interrupted, None, None)
        );
    }
}
