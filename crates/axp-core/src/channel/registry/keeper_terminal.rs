//! Keeper-backed terminal channels: open, pump, and reattach after a
//! runtime restart (RFC 0009 §§5, 8, 9, 12, 13, 14).

#[cfg(windows)]
use std::path::Path;

use super::*;
#[cfg(unix)]
use crate::environment::kept_tree::KeptEnvTree;
use crate::keeper::protocol::QueuedInput;
use crate::keeper::restart::stop_keeper_by_identity_async;

/// The runtime's end of a terminal keeper link.
#[cfg(unix)]
type KeeperStream = tokio::net::UnixStream;
/// The runtime's end of a terminal keeper link.
#[cfg(windows)]
type KeeperStream = tokio::net::windows::named_pipe::NamedPipeClient;

/// Removes a keeper directory unless the open path disarms it.
struct KeeperDirGuard(Option<PathBuf>);

impl Drop for KeeperDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// Everything [`run_keeper_terminal_pump`] owns besides the link.
struct KeeperPump {
    channel: Arc<Channel>,
    sessions: SessionStore,
    cmd_rx: tokio::sync::mpsc::UnboundedReceiver<crate::channel::KeeperChannelCmd>,
    shutdown_rx: tokio::sync::watch::Receiver<Option<ChannelCloseReason>>,
    egress_proxy: Option<EgressProxyHandle>,
    keeper_dir: PathBuf,
    spawn_log_path: Option<PathBuf>,
    slot_guard: ChannelKeeperSlotGuard,
    keeper_child: Option<std::process::Child>,
    /// The tree's environment side when it runs in one (RFC 0009 §11).
    #[cfg(unix)]
    env_tree: Option<Arc<KeptEnvTree>>,
    #[cfg(windows)]
    windows_profile: WindowsKeeperProfile,
}

/// A terminal whose keeper confirmed `Spawned`, before its channel exists.
struct OpenedKeeperTerminal<'a> {
    channel_id: ChannelId,
    session_id: &'a SessionId,
    owner_has_lease_profile: bool,
    resource: Option<ResourceRef>,
    selected_binding: ChannelBindingSpec,
    policy: ChannelLimitsPolicy,
    /// Columns and rows.
    size: (u16, u16),
    store: Arc<crate::durable::DurableStore>,
    kref: crate::keeper::records::KeeperRef,
    keeper_dir_guard: KeeperDirGuard,
    spawn_log_path: Option<PathBuf>,
    link: KeeperStream,
    keeper_child: std::process::Child,
    egress_proxy: Option<EgressProxyHandle>,
    slot_guard: OpenSlotGuard<'a>,
    keeper_slot: ChannelKeeperSlotGuard,
    #[cfg(unix)]
    env_tree: Option<Arc<KeptEnvTree>>,
    #[cfg(windows)]
    windows_profile: WindowsKeeperProfile,
}

/// A keeper link after `Hello` and `StatusResp` on reconnect (RFC 0009 §12).
struct ReattachedKeeper {
    stream: KeeperStream,
    /// Bytes read past `StatusResp`, consumed before the stream.
    read_buf: Vec<u8>,
    up_next_seq: u64,
    last_written_seq: Option<u64>,
    up_queued: Option<QueuedInput>,
    lease_table_json: Option<String>,
    egress_credential: Option<String>,
    listeners: Vec<std::net::TcpListener>,
}

/// Reconnect timeout for one login plus `Hello` and `StatusResp`.
const REATTACH_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);

/// One reconnect to the keeper in `keeper_dir`: login, `Hello`, `StatusReq`,
/// `StatusResp`, and the egress listener handoff (RFC 0009 §§6, 10, 12).
#[cfg(unix)]
async fn reattach_attempt(
    keeper_dir: PathBuf,
    key: [u8; 32],
    env_tree: bool,
) -> Result<ReattachedKeeper> {
    use crate::keeper::link::connect_and_authenticate_with_timeout;
    use crate::keeper::protocol::KeeperControl;

    let res = tokio::task::spawn_blocking(move || -> Result<_> {
        let mut link =
            connect_and_authenticate_with_timeout(&keeper_dir, &key, REATTACH_ATTEMPT_TIMEOUT)?;
        let io_err = |e: std::io::Error| Error::ExecutionFailed {
            reason: format!("set keeper link timeout failed: {e}"),
        };
        link.set_read_timeout(Some(REATTACH_ATTEMPT_TIMEOUT))
            .map_err(io_err)?;
        link.set_write_timeout(Some(REATTACH_ATTEMPT_TIMEOUT))
            .map_err(io_err)?;
        let hello = link.recv_control()?;
        if !matches!(hello, KeeperControl::Hello { .. }) {
            return Err(Error::ExecutionFailed {
                reason: format!("expected keeper Hello, got {hello:?}"),
            });
        }
        link.send_control(&KeeperControl::StatusReq)?;
        let status = link.recv_control()?;
        let KeeperControl::StatusResp {
            up_next_seq,
            last_written_seq,
            up_queued,
            lease_table_json,
            egress_credential,
            ..
        } = status
        else {
            return Err(Error::ExecutionFailed {
                reason: format!("expected keeper StatusResp, got {status:?}"),
            });
        };
        let mut listeners = Vec::new();
        // An environment tree's credential comes without listeners: the
        // environment has one shared proxy.
        if egress_credential.is_some() && !env_tree {
            let fds = link.recv_fds(4).map_err(|e| Error::ExecutionFailed {
                reason: format!("egress listener handoff from the keeper failed: {e}"),
            })?;
            listeners.extend(fds.into_iter().map(std::net::TcpListener::from));
        }
        link.set_read_timeout(None).map_err(io_err)?;
        link.set_write_timeout(None).map_err(io_err)?;
        let std_stream = link.into_stream();
        std_stream
            .set_nonblocking(true)
            .map_err(|e| Error::ExecutionFailed {
                reason: format!("failed setting reattached keeper stream nonblocking: {e}"),
            })?;
        Ok((
            std_stream,
            up_next_seq,
            last_written_seq,
            up_queued,
            lease_table_json,
            egress_credential,
            listeners,
        ))
    })
    .await
    .map_err(|e| Error::ExecutionFailed {
        reason: format!("keeper reconnect task failed: {e}"),
    })??;
    let (
        std_stream,
        up_next_seq,
        last_written_seq,
        up_queued,
        lease_table_json,
        egress_credential,
        listeners,
    ) = res;
    let stream =
        tokio::net::UnixStream::from_std(std_stream).map_err(|e| Error::ExecutionFailed {
            reason: format!("failed registering reattached keeper stream: {e}"),
        })?;
    Ok(ReattachedKeeper {
        stream,
        read_buf: Vec::new(),
        up_next_seq,
        last_written_seq,
        up_queued,
        lease_table_json,
        egress_credential,
        listeners,
    })
}

/// One reconnect to the keeper in `keeper_dir`: login, `Hello`, `StatusReq`
/// and `StatusResp` (RFC 0009 §§6, 12).
#[cfg(windows)]
async fn reattach_attempt(keeper_dir: PathBuf, key: [u8; 32]) -> Result<ReattachedKeeper> {
    use crate::keeper::frame_io::{recv_control_buffered, send_control_async};
    use crate::keeper::link::connect_and_authenticate_async;
    use crate::keeper::protocol::KeeperControl;

    let deadline = tokio::time::Instant::now() + REATTACH_ATTEMPT_TIMEOUT;
    let timed_out = || Error::ExecutionFailed {
        reason: "keeper reconnect timed out".to_owned(),
    };
    let (mut stream, _proto) =
        connect_and_authenticate_async(&keeper_dir, &key, REATTACH_ATTEMPT_TIMEOUT).await?;
    let mut read_buf = Vec::new();
    let hello =
        tokio::time::timeout_at(deadline, recv_control_buffered(&mut stream, &mut read_buf))
            .await
            .map_err(|_| timed_out())??;
    if !matches!(hello, KeeperControl::Hello { .. }) {
        return Err(Error::ExecutionFailed {
            reason: format!("expected keeper Hello, got {hello:?}"),
        });
    }
    tokio::time::timeout_at(
        deadline,
        send_control_async(&mut stream, &KeeperControl::StatusReq),
    )
    .await
    .map_err(|_| timed_out())??;
    let status =
        tokio::time::timeout_at(deadline, recv_control_buffered(&mut stream, &mut read_buf))
            .await
            .map_err(|_| timed_out())??;
    let KeeperControl::StatusResp {
        up_next_seq,
        last_written_seq,
        up_queued,
        lease_table_json,
        egress_credential,
        ..
    } = status
    else {
        return Err(Error::ExecutionFailed {
            reason: format!("expected keeper StatusResp, got {status:?}"),
        });
    };
    Ok(ReattachedKeeper {
        stream,
        read_buf,
        up_next_seq,
        last_written_seq,
        up_queued,
        lease_table_json,
        egress_credential,
        listeners: Vec::new(),
    })
}

/// The AppContainer profile and environment of a Windows keeper terminal,
/// before the keeper starts.
#[cfg(windows)]
pub(super) struct WindowsKeeperSandbox {
    profile: Option<Arc<crate::job::SharedProfile>>,
    /// The profile is the terminal's own, not its session's.
    dedicated: bool,
    app_container: Option<axp_sandbox::WindowsAppContainerSpec>,
    env: Vec<(String, String)>,
}

#[cfg(windows)]
impl WindowsKeeperSandbox {
    /// Remove a dedicated profile after the keeper did not start.
    async fn release(self) {
        if self.dedicated
            && let Some(p) = self.profile
        {
            p.release().await;
        }
    }

    /// Name the started keeper as the owner of a dedicated profile, so the
    /// startup sweep keeps it while the keeper runs (RFC 0009 §14).
    async fn hand_to_keeper(self, keeper_dir: &Path) -> WindowsKeeperProfile {
        if self.dedicated
            && let Some(name) = self.profile.as_ref().and_then(|p| p.profile_name())
        {
            crate::job::hand_profile_to_keeper(&name, keeper_dir).await;
        }
        WindowsKeeperProfile::Held {
            profile: self.profile,
            dedicated: self.dedicated,
        }
    }
}

/// The profile a Windows keeper terminal holds until its keeper ends.
#[cfg(windows)]
pub(super) enum WindowsKeeperProfile {
    /// Opened by this runtime. A session profile is shared, a dedicated one
    /// is the terminal's own.
    Held {
        profile: Option<Arc<crate::job::SharedProfile>>,
        dedicated: bool,
    },
    /// Restored after a restart: the dedicated profile name from the record.
    Reattached(Option<String>),
}

#[cfg(windows)]
impl WindowsKeeperProfile {
    fn dedicated_name(&self) -> Option<String> {
        match self {
            Self::Held {
                profile: Some(p),
                dedicated: true,
            } => p.profile_name().map(|n| n.as_str().to_owned()),
            Self::Held { .. } => None,
            Self::Reattached(name) => name.clone(),
        }
    }

    /// Keep a dedicated profile for the keeper across a runtime restart.
    fn keep_for_keeper(self) {
        if let Self::Held {
            profile: Some(p),
            dedicated: true,
        } = &self
        {
            p.set_keep_on_drop(true);
        }
    }

    /// Remove a dedicated profile after its keeper ended. The removal waits
    /// for the keeper process to end first.
    async fn release_after_keeper(self) {
        let name = self.dedicated_name();
        if let Self::Held {
            profile: Some(p),
            dedicated: true,
        } = &self
        {
            p.set_keep_on_drop(true);
        }
        drop(self);
        if let Some(name) = name {
            crate::job::remove_keeper_profile(&name).await;
        }
    }
}

impl ChannelRegistry {
    /// Prepare the AppContainer profile and environment of a Windows keeper
    /// terminal, as the in-process terminal path does (RFC 0007 §§2, 3).
    /// A dev-none tree gets no `TEMP`: its keeper creates one that outlives
    /// a runtime restart.
    #[cfg(windows)]
    async fn prepare_windows_keeper_terminal(
        &self,
        session_id: &SessionId,
        channel_id: &ChannelId,
        ws: &Workspace,
        policy: &axp_sandbox::SandboxPolicy,
        validated: &terminal::ValidatedTerminalParams,
    ) -> Result<WindowsKeeperSandbox> {
        const GRANT: &str = "channel.open(terminal)";
        crate::job::require_windows_tier(policy.tier)?;
        let sandboxes = self
            .sandboxes
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let held = crate::job::held_sandbox(&sandboxes, session_id)?;
        let lpac = axp_sandbox::windows_probe_mode() == axp_sandbox::WindowsProbeMode::Lpac;
        let (session_profile, _session_tmp) = held.unwrap_or((None, None));
        let mut profile = None;
        let mut dedicated = false;
        if policy.tier == EnforcementTier::ProcessToken {
            let key = crate::job::FsKey::new(&policy.fs_read, &policy.fs_write);
            match session_profile {
                Some(p) if p.fs_key == key => profile = Some(p),
                other => {
                    let p = crate::job::create_profile(
                        &policy.fs_read,
                        &policy.fs_write,
                        session_id.as_str(),
                        Some(&format!("terminal-{}", channel_id.as_str())),
                        None,
                        other,
                        lpac,
                    )
                    .await?;
                    p.set_keep_on_drop(true);
                    dedicated = true;
                    profile = Some(p);
                }
            }
        }
        let sandbox = WindowsKeeperSandbox {
            profile,
            dedicated,
            app_container: None,
            env: Vec::new(),
        };
        let built = (|| -> Result<_> {
            let app_container = match &sandbox.profile {
                Some(p) => Some(axp_sandbox::WindowsAppContainerSpec {
                    profile_name: p.profile_name().ok_or_else(|| Error::JobSpawn {
                        reason: "the AppContainer profile handle has already been released"
                            .to_owned(),
                    })?,
                    lpac: p.launch.lpac,
                }),
                None => None,
            };
            let system_root = axp_sandbox::windows::process::windows_system_root()
                .map_err(|e| crate::job::map_windows_sandbox_error(GRANT, e))?;
            let system_path = axp_sandbox::windows::process::build_windows_system_path(
                &system_root,
                std::env::var("PATH").ok().as_deref(),
            );
            let home = axp_sandbox::windows::process::strip_verbatim_drive_prefix(ws.root())
                .to_string_lossy()
                .into_owned();
            let mut env = axp_sandbox::windows::process::with_windows_tree_defaults(
                validated.env.clone(),
                Some(&home),
                &axp_sandbox::windows::process::host_windows_env_values(),
                &validated.term,
            );
            env.push(("SystemRoot".to_owned(), system_root.clone()));
            env.push(("WINDIR".to_owned(), system_root));
            env.push(("PATH".to_owned(), system_path));
            if let Some(p) = &sandbox.profile {
                env.push(("TEMP".to_owned(), p.temp_dir.clone()));
                env.push(("TMP".to_owned(), p.temp_dir.clone()));
            }
            Ok((app_container, env))
        })();
        match built {
            Ok((app_container, env)) => Ok(WindowsKeeperSandbox {
                app_container,
                env,
                ..sandbox
            }),
            Err(err) => {
                sandbox.release().await;
                Err(err)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn open_terminal_channel_via_keeper(
        &self,
        session_id: &SessionId,
        ws: &Workspace,
        tier: EnforcementTier,
        capabilities: &CapabilitySet,
        is_v0_2: bool,
        owner_has_lease_profile: bool,
        resource: Option<ResourceRef>,
        selected_binding: ChannelBindingSpec,
        reserved_id: Option<ChannelId>,
        policy: ChannelLimitsPolicy,
        validated: terminal::ValidatedTerminalParams,
        slot_guard: OpenSlotGuard<'_>,
        store: Arc<crate::durable::DurableStore>,
        keeper_exe: PathBuf,
        reattach_window: Duration,
        keeper_slot: ChannelKeeperSlotGuard,
    ) -> Result<ChannelOpenResponse> {
        use crate::keeper::job_runner::KeeperSpawnRequest;
        use crate::keeper::protocol::KeeperSpawnSpec;
        use crate::keeper::records::{KeeperRef, prepare_keeper_dir, sha256_hex};
        use crate::keeper::terminal_runner::spawn_keeper_terminal;

        let egress_state = Arc::clone(&self.egress_state.read().unwrap_or_else(|p| p.into_inner()));
        let implicit_workspace_read = !is_v0_2;
        let sandbox_policy =
            crate::job::build_sandbox_policy(tier, Some(ws), capabilities, implicit_workspace_read)
                .with_tty(true);

        // Windows trees reach the network through their AppContainer
        // capabilities. The loopback egress proxy is Unix-only.
        let use_egress =
            cfg!(unix) && sandbox_policy.egress_proxy && tier != EnforcementTier::DevNone;
        let (fd_guard, password) = if use_egress {
            let fd_guard = egress_state
                .try_reserve_tree(3)
                .ok_or_else(|| Error::grant_unenforced_with_cause("net.connect", "egress_limit"))?;
            let password = crate::egress::generate_proxy_password()?;
            (Some(fd_guard), Some(password))
        } else {
            (None, None)
        };

        let first_net_grant = capabilities
            .grants()
            .iter()
            .find_map(|g| match g {
                RuntimeCapability::NetConnect(t) => Some(format!("net.connect({t})")),
                _ => None,
            })
            .unwrap_or_else(|| "net.connect".to_owned());

        let channel_id = match reserved_id {
            Some(id) => id,
            None => self.next_channel_id()?,
        };
        let owner = channel_id.as_str().to_owned();
        let (keeper_dir, key) = prepare_keeper_dir(store.dir(), &owner).await?;
        let key_sha256 = sha256_hex(&key);
        let keeper_dir_guard = KeeperDirGuard(Some(keeper_dir.clone()));

        let spawn_log_path = if cfg!(any(target_os = "linux", target_os = "macos")) {
            Some(store.dir().join("spawn").join(&owner))
        } else {
            None
        };

        let (session_expires_at_ms, session_idle_deadline_ms) =
            crate::keeper::deadlines::session_deadline_snapshot(&self.sessions, session_id);
        let terminal_snapshot = self
            .screens
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
            && self.session_has_terminal_snapshot(session_id);

        #[cfg(unix)]
        let argv = validated.argv.clone();
        #[cfg(windows)]
        let argv = terminal::resolve_windows_argv(&validated.argv, &validated.cwd)?;
        #[cfg(unix)]
        let (env_pairs, windows_app_container) = (
            terminal::build_keeper_env_pairs(ws, &validated, use_egress),
            None,
        );
        #[cfg(windows)]
        let win_sandbox = self
            .prepare_windows_keeper_terminal(
                session_id,
                &channel_id,
                ws,
                &sandbox_policy,
                &validated,
            )
            .await?;
        #[cfg(windows)]
        let (env_pairs, windows_app_container) =
            (win_sandbox.env.clone(), win_sandbox.app_container.clone());
        let spec = KeeperSpawnSpec {
            argv,
            env: env_pairs,
            cwd: validated.cwd.clone(),
            policy: sandbox_policy,
            tty: true,
            cols: validated.cols,
            rows: validated.rows,
            log_path: None,
            log_cap_bytes: None,
            spawn_log_path: spawn_log_path.clone(),
            terminal_retention_bytes: Some(
                usize::try_from(policy.replay_bytes).unwrap_or(usize::MAX),
            ),
            terminal_window_bytes: Some(usize::try_from(policy.window_bytes).unwrap_or(usize::MAX)),
            terminal_max_frame_bytes: Some(
                usize::try_from(policy.max_frame_bytes).unwrap_or(usize::MAX),
            ),
            terminal_snapshot,
            reattach_window_ms: u64::try_from(reattach_window.as_millis()).unwrap_or(u64::MAX),
            job_timeout_ms: None,
            session_expires_at_ms,
            session_idle_deadline_ms,
            egress_proxy: use_egress,
            egress_credential: password.clone(),
            windows_app_container,
            env_tree: false,
        };

        #[cfg_attr(windows, allow(unused_mut))]
        let mut conn = match spawn_keeper_terminal(KeeperSpawnRequest {
            keeper_exe,
            keeper_dir: keeper_dir.clone(),
            owner: owner.clone(),
            spec,
            first_net_grant: first_net_grant.clone(),
        })
        .await
        {
            Ok(conn) => conn,
            Err(err) => {
                #[cfg(windows)]
                win_sandbox.release().await;
                return Err(err);
            }
        };
        #[cfg(windows)]
        let windows_profile = win_sandbox.hand_to_keeper(&keeper_dir).await;

        #[cfg(unix)]
        let egress_proxy = if use_egress {
            let egress_policy = self
                .egress_policy
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let mut tokio_listeners = Vec::with_capacity(conn.egress_listeners.len());
            for std_listener in conn.egress_listeners.drain(..) {
                if std_listener.set_nonblocking(true).is_err() {
                    stop_keeper_by_identity_async(
                        &keeper_dir,
                        spawn_log_path.as_deref(),
                        Duration::from_secs(2),
                    )
                    .await;
                    return Err(Error::grant_unenforced_with_cause(
                        &first_net_grant,
                        "egress_setup_failed",
                    ));
                }
                match tokio::net::TcpListener::from_std(std_listener) {
                    Ok(l) => tokio_listeners.push(l),
                    Err(_) => {
                        stop_keeper_by_identity_async(
                            &keeper_dir,
                            spawn_log_path.as_deref(),
                            Duration::from_secs(2),
                        )
                        .await;
                        return Err(Error::grant_unenforced_with_cause(
                            &first_net_grant,
                            "egress_setup_failed",
                        ));
                    }
                }
            }
            if tokio_listeners.is_empty() {
                stop_keeper_by_identity_async(
                    &keeper_dir,
                    spawn_log_path.as_deref(),
                    Duration::from_secs(2),
                )
                .await;
                return Err(Error::grant_unenforced_with_cause(
                    &first_net_grant,
                    "egress_setup_failed",
                ));
            }
            let grants = capabilities.net_connect_targets();
            let resolver = egress_state.resolver();
            Some(EgressProxyHandle::spawn(
                tokio_listeners,
                EgressOwner::Channel(channel_id.clone()),
                session_id.clone(),
                self.sessions.clone(),
                grants,
                password.unwrap_or_default(),
                egress_policy,
                (*egress_state).clone(),
                resolver,
                fd_guard,
            ))
        } else {
            None
        };
        #[cfg(windows)]
        let egress_proxy: Option<EgressProxyHandle> = {
            let _ = (fd_guard, password, egress_state);
            None
        };

        let kref = KeeperRef {
            owner: owner.clone(),
            dir: keeper_dir.clone(),
            key_sha256,
            #[cfg(unix)]
            pipe_name: None,
            #[cfg(windows)]
            pipe_name: conn.pipe_name.clone(),
            #[cfg(unix)]
            windows_profile: None,
            #[cfg(windows)]
            windows_profile: windows_profile.dedicated_name(),
        };
        self.run_opened_keeper_terminal(OpenedKeeperTerminal {
            channel_id,
            session_id,
            owner_has_lease_profile,
            resource,
            selected_binding,
            policy,
            size: (validated.cols, validated.rows),
            store,
            kref,
            keeper_dir_guard,
            spawn_log_path,
            link: conn.link,
            keeper_child: conn.keeper_child,
            egress_proxy,
            slot_guard,
            keeper_slot,
            #[cfg(unix)]
            env_tree: None,
            #[cfg(windows)]
            windows_profile,
        })
        .await
    }

    /// Open a terminal whose tree an environment agent keeps across a runtime
    /// restart, and hand its PTY master to a keeper (RFC 0009 §11).
    #[cfg(unix)]
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn open_env_terminal_via_keeper(
        &self,
        session_id: &SessionId,
        channel_id: ChannelId,
        owner_has_lease_profile: bool,
        resource: Option<ResourceRef>,
        selected_binding: ChannelBindingSpec,
        policy: ChannelLimitsPolicy,
        env: BoundEnvironmentInfo,
        env_reg: Option<EnvironmentRegistry>,
        exec: EnvironmentExec,
        size: (u16, u16),
        tree_guard: Option<crate::egress::EnvironmentTreeGuard>,
        slot_guard: OpenSlotGuard<'_>,
        store: Arc<crate::durable::DurableStore>,
        keeper_exe: PathBuf,
        reattach_window: Duration,
        keeper_slot: ChannelKeeperSlotGuard,
    ) -> Result<ChannelOpenResponse> {
        use crate::environment::TreeReattachSpec;
        use crate::keeper::job_runner::{KeeperSpawnRequest, spawn_env_tree_keeper};
        use crate::keeper::protocol::KeeperSpawnSpec;
        use crate::keeper::records::{KeeperRef, prepare_keeper_dir, sha256_hex};

        let owner = channel_id.as_str().to_owned();
        let (keeper_dir, key) = prepare_keeper_dir(store.dir(), &owner).await?;
        let keeper_dir_guard = KeeperDirGuard(Some(keeper_dir.clone()));
        let deadlines =
            crate::keeper::deadlines::session_deadline_snapshot(&self.sessions, session_id);
        let terminal_snapshot = self
            .screens
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
            && self.session_has_terminal_snapshot(session_id);
        let spec = KeeperSpawnSpec::for_env_terminal(
            size,
            &policy,
            terminal_snapshot,
            reattach_window,
            exec.proxy_password.clone(),
        );

        let kept = env
            .handle
            .spawn_kept(
                exec,
                TreeReattachSpec {
                    reattach_window_secs: Some(reattach_window.as_secs()),
                    session_expires_at_ms: deadlines.0,
                    session_idle_deadline_ms: deadlines.1,
                    job_timeout_ms: None,
                },
            )
            .await;
        let kept = match kept {
            Ok(kept) => kept,
            Err(err) => {
                if let Some(guard) = tree_guard {
                    guard.finish().await;
                }
                return Err(err);
            }
        };
        let tree = KeptEnvTree::new(
            env_reg,
            (env.environment_id, env.generation),
            kept.tree_id,
            tree_guard,
        );
        let conn = match spawn_env_tree_keeper(
            KeeperSpawnRequest {
                keeper_exe,
                keeper_dir: keeper_dir.clone(),
                owner: owner.clone(),
                spec,
                first_net_grant: "net.connect".to_owned(),
            },
            kept.streams,
        )
        .await
        {
            Ok(conn) => conn,
            Err(err) => {
                tree.kill().await;
                tree.finish_egress().await;
                return Err(err);
            }
        };

        let opened = self
            .run_opened_keeper_terminal(OpenedKeeperTerminal {
                channel_id,
                session_id,
                owner_has_lease_profile,
                resource,
                selected_binding,
                policy,
                size,
                store,
                kref: KeeperRef {
                    owner,
                    dir: keeper_dir,
                    key_sha256: sha256_hex(&key),
                    pipe_name: None,
                    windows_profile: None,
                },
                keeper_dir_guard,
                spawn_log_path: None,
                link: conn.link,
                keeper_child: conn.keeper_child,
                egress_proxy: None,
                slot_guard,
                keeper_slot,
                env_tree: Some(Arc::clone(&tree)),
            })
            .await;
        if opened.is_err() {
            tree.kill().await;
            tree.finish_egress().await;
        }
        opened
    }

    /// Register a terminal channel whose keeper runs, store its record and
    /// serve its link in the background.
    async fn run_opened_keeper_terminal(
        &self,
        opened: OpenedKeeperTerminal<'_>,
    ) -> Result<ChannelOpenResponse> {
        let OpenedKeeperTerminal {
            channel_id,
            session_id,
            owner_has_lease_profile,
            resource,
            selected_binding,
            policy,
            size,
            store,
            kref,
            mut keeper_dir_guard,
            spawn_log_path,
            link,
            keeper_child,
            egress_proxy,
            slot_guard,
            keeper_slot,
            #[cfg(unix)]
            env_tree,
            #[cfg(windows)]
            windows_profile,
        } = opened;
        let keeper_dir = kref.dir.clone();
        #[cfg(unix)]
        let (environment_binding, env_tree_id) = match &env_tree {
            Some(tree) => (Some(tree.binding()), Some(tree.tree_id().to_owned())),
            None => (None, None),
        };
        #[cfg(windows)]
        let (environment_binding, env_tree_id) = (None, None);

        let directions = ChannelDirections {
            down: Some(ChannelDirectionSpec {
                delivery: DeliveryClass::reliable(),
            }),
            up: Some(ChannelDirectionSpec {
                delivery: DeliveryClass::reliable(),
            }),
        };
        let down_hook = self
            .down_chunk_hook
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let resize_hook = self
            .resize_hook
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let state_store = self
            .state_store
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();

        let (channel, shutdown_rx) = Channel::new_with_environment(
            channel_id.clone(),
            "terminal".to_owned(),
            session_id.clone(),
            resource.clone(),
            directions,
            selected_binding,
            policy,
            Arc::new(crate::channel::KeeperSource),
            self.sessions.clone(),
            down_hook,
            resize_hook,
            true,
            owner_has_lease_profile,
            environment_binding.clone(),
        )?;
        channel.set_lease_context(
            Arc::clone(&self.next_lease_id),
            state_store,
            Arc::clone(&self.lease_index),
        );

        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
        channel.set_keeper_bridge(Some(crate::channel::KeeperChannelBridge::new(cmd_tx)));
        channel.set_keeper_ref(Some(kref.clone()));
        channel.set_env_tree_id(env_tree_id.clone());
        channel.set_environments(
            self.environments
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone(),
        );

        let open_resp = channel.open_response();
        let record = crate::durable::ChannelRecord {
            owner_session_id: session_id.clone(),
            open: open_resp.clone(),
            resource,
            environment_binding,
            idempotency: None,
            close_reason: None,
            detail: None,
            down_seq: 0,
            up_seq: 0,
            keeper: Some(kref),
            env_tree_id,
        };
        let put_store = Arc::clone(&store);
        let put = tokio::task::spawn_blocking(move || put_store.put_channel(&record))
            .await
            .map_err(|e| Error::ExecutionFailed {
                reason: format!("channel record write task failed: {e}"),
            })
            .and_then(|res| res);
        if let Err(err) = put {
            stop_keeper_by_identity_async(
                &keeper_dir,
                spawn_log_path.as_deref(),
                Duration::from_secs(2),
            )
            .await;
            #[cfg(windows)]
            windows_profile.release_after_keeper().await;
            channel.transition_closed(ChannelCloseReason::Interrupted, None);
            channel.mark_source_finished();
            return Err(err);
        }
        keeper_dir_guard.0 = None;

        {
            let mut map = self.channels.write().unwrap_or_else(|p| p.into_inner());
            map.insert(channel_id.clone(), Arc::clone(&channel));
        }
        drop(slot_guard);

        if channel.is_lease_managed() {
            channel.notify_lease_state_changed(1);
        }

        let open_hook = self
            .open_hook
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(hook) = open_hook {
            hook(&channel_id, "terminal", size.0, size.1);
        }

        record_session_audit(
            &self.sessions,
            session_id,
            AuditEventKind::ChannelOpened {
                channel_id: channel_id.clone(),
                kind: "terminal".to_owned(),
            },
        );

        let pump = KeeperPump {
            channel: Arc::clone(&channel),
            sessions: self.sessions.clone(),
            cmd_rx,
            shutdown_rx,
            egress_proxy,
            keeper_dir,
            spawn_log_path,
            slot_guard: keeper_slot,
            keeper_child: Some(keeper_child),
            #[cfg(unix)]
            env_tree,
            #[cfg(windows)]
            windows_profile,
        };
        #[cfg(unix)]
        {
            let use_tokio_spawn = tokio::runtime::Handle::current().runtime_flavor()
                == tokio::runtime::RuntimeFlavor::MultiThread;
            if use_tokio_spawn {
                tokio::spawn(run_keeper_terminal_pump(pump, link, Vec::new()));
            } else {
                // A current-thread caller runtime can stop before the tree
                // ends, so the pump gets its own runtime thread.
                let std_stream = link.into_std().map_err(|e| Error::ExecutionFailed {
                    reason: format!("failed converting keeper link to std stream: {e}"),
                })?;
                let _ = std::thread::Builder::new()
                    .name("axp-keeper-pump".to_owned())
                    .spawn(move || {
                        if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                        {
                            rt.block_on(async move {
                                if let Ok(stream) = tokio::net::UnixStream::from_std(std_stream) {
                                    run_keeper_terminal_pump(pump, stream, Vec::new()).await;
                                }
                            });
                        }
                    });
            }
        }
        #[cfg(windows)]
        tokio::spawn(run_keeper_terminal_pump(pump, link, Vec::new()));

        Ok(open_resp)
    }

    /// Reattach a restored terminal to its keeper and serve it until it ends.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn reattach_keeper_channel(
        &self,
        channel: Arc<Channel>,
        store: Arc<crate::durable::DurableStore>,
        kref: crate::keeper::records::KeeperRef,
        reattach_window: Duration,
        cmd_rx: tokio::sync::mpsc::UnboundedReceiver<crate::channel::KeeperChannelCmd>,
        shutdown_rx: tokio::sync::watch::Receiver<Option<ChannelCloseReason>>,
        slot_guard: ChannelKeeperSlotGuard,
        lease_gate: Option<tokio::sync::OwnedMutexGuard<()>>,
    ) {
        #[cfg(unix)]
        let env_tree = channel.env_tree_id().and_then(|tree_id| {
            let (env_id, generation) = channel.environment_binding()?;
            Some(KeptEnvTree::new(
                self.environments
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone(),
                (env_id.to_owned(), generation),
                tree_id,
                None,
            ))
        });
        self.reattach_keeper_channel_task(
            Arc::clone(&channel),
            store,
            kref,
            reattach_window,
            cmd_rx,
            shutdown_rx,
            slot_guard,
            lease_gate,
            #[cfg(unix)]
            env_tree.clone(),
        )
        .await;
        #[cfg(unix)]
        if let Some(tree) = env_tree {
            // A channel that ended without its keeper leaves the tree running
            // in the environment.
            if !channel.is_detached_for_restart() {
                tree.kill().await;
            }
            tree.finish_egress().await;
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn reattach_keeper_channel_task(
        &self,
        channel: Arc<Channel>,
        store: Arc<crate::durable::DurableStore>,
        kref: crate::keeper::records::KeeperRef,
        reattach_window: Duration,
        cmd_rx: tokio::sync::mpsc::UnboundedReceiver<crate::channel::KeeperChannelCmd>,
        mut shutdown_rx: tokio::sync::watch::Receiver<Option<ChannelCloseReason>>,
        slot_guard: ChannelKeeperSlotGuard,
        lease_gate: Option<tokio::sync::OwnedMutexGuard<()>>,
        #[cfg(unix)] env_tree: Option<Arc<KeptEnvTree>>,
    ) {
        use crate::keeper::frame_io::{recv_control_buffered, send_control_async};
        use crate::keeper::link::is_protocol_mismatch;
        use crate::keeper::protocol::KeeperControl;
        use crate::keeper::records::{KeeperExitReason, read_and_verify_exit, read_and_verify_key};

        let spawn_log_path = store.dir().join("spawn").join(&kref.owner);
        #[cfg(windows)]
        let windows_profile = WindowsKeeperProfile::Reattached(kref.windows_profile.clone());

        let key_dir = kref.dir.clone();
        let key_sha = kref.key_sha256.clone();
        let key = tokio::task::spawn_blocking(move || read_and_verify_key(&key_dir, &key_sha))
            .await
            .ok()
            .and_then(std::result::Result::ok);
        let Some(key) = key else {
            stop_keeper_by_identity_async(&kref.dir, Some(&spawn_log_path), Duration::from_secs(5))
                .await;
            #[cfg(windows)]
            windows_profile.release_after_keeper().await;
            channel.transition_closed(ChannelCloseReason::Interrupted, None);
            channel.mark_source_finished();
            return;
        };

        let deadline = tokio::time::Instant::now() + reattach_window;
        let mut backoff = Duration::from_millis(250);
        let mut connected: Option<ReattachedKeeper> = None;

        loop {
            let attempt = reattach_attempt(
                kref.dir.clone(),
                key,
                #[cfg(unix)]
                env_tree.is_some(),
            );

            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if shutdown_rx.borrow().is_some() {
                        let reason = shutdown_rx.borrow().unwrap_or(ChannelCloseReason::Interrupted);
                        stop_keeper_by_identity_async(
                            &kref.dir,
                            Some(&spawn_log_path),
                            Duration::from_secs(5),
                        )
                        .await;
                        #[cfg(windows)]
                        windows_profile.release_after_keeper().await;
                        channel.transition_closed(reason, None);
                        channel.mark_source_finished();
                        return;
                    }
                }
                res = attempt => {
                    match res {
                        Ok(link) => {
                            connected = Some(link);
                            break;
                        }
                        Err(err)
                            if matches!(err, Error::InvalidToken { .. })
                                || is_protocol_mismatch(&err) =>
                        {
                            break;
                        }
                        Err(_) => {}
                    }
                }
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            let sleep_dur = backoff.min(deadline.saturating_duration_since(now));
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if shutdown_rx.borrow().is_some() {
                        let reason = shutdown_rx.borrow().unwrap_or(ChannelCloseReason::Interrupted);
                        stop_keeper_by_identity_async(
                            &kref.dir,
                            Some(&spawn_log_path),
                            Duration::from_secs(5),
                        )
                        .await;
                        #[cfg(windows)]
                        windows_profile.release_after_keeper().await;
                        channel.transition_closed(reason, None);
                        channel.mark_source_finished();
                        return;
                    }
                }
                _ = tokio::time::sleep(sleep_dur) => {}
            }
            backoff = (backoff * 2).min(Duration::from_secs(5));
        }

        let Some(ReattachedKeeper {
            mut stream,
            mut read_buf,
            up_next_seq,
            last_written_seq,
            up_queued,
            lease_table_json,
            egress_credential: egress_cred,
            listeners,
        }) = connected
        else {
            stop_keeper_by_identity_async(&kref.dir, Some(&spawn_log_path), Duration::from_secs(5))
                .await;
            #[cfg(windows)]
            windows_profile.release_after_keeper().await;
            channel.transition_closed(ChannelCloseReason::Interrupted, None);
            channel.mark_source_finished();
            return;
        };

        // The input position comes first: the import can end a control epoch,
        // and the epoch ends where the written input ends.
        channel.restore_input(up_next_seq, last_written_seq, up_queued);
        let pending_reattach_lease_commit = if let Some(table_json) = lease_table_json {
            channel
                .import_lease_table_json_for_reattach(&table_json)
                .ok()
                .flatten()
        } else {
            None
        };

        let mut link_closed = false;
        if let Some(commit) = pending_reattach_lease_commit.as_ref()
            && send_control_async(
                &mut stream,
                &KeeperControl::LeaseCommit {
                    table_json: commit.table_json.clone(),
                    new_control_epoch: Some(commit.control_epoch),
                    input: Some(commit.input),
                },
            )
            .await
            .is_err()
        {
            link_closed = true;
        }
        if !link_closed
            && send_control_async(&mut stream, &KeeperControl::TerminalFetch { from_seq: 0 })
                .await
                .is_err()
        {
            link_closed = true;
        }
        if !link_closed
            && send_control_async(&mut stream, &KeeperControl::TerminalScreenReq)
                .await
                .is_err()
        {
            link_closed = true;
        }

        let mut got_screen = false;
        let mut got_lease_commit = pending_reattach_lease_commit.is_none();
        let mut exited_info: Option<(KeeperExitReason, Option<i32>, Option<i32>)> = None;
        while !link_closed && !(got_screen && got_lease_commit) {
            match tokio::time::timeout(
                Duration::from_secs(5),
                recv_control_buffered(&mut stream, &mut read_buf),
            )
            .await
            {
                Ok(Ok(KeeperControl::TerminalScreenResp { screen_json })) => {
                    if self.session_has_terminal_snapshot(channel.owner_session_id())
                        && let Some(screens) = self
                            .screens
                            .read()
                            .unwrap_or_else(|p| p.into_inner())
                            .clone()
                    {
                        screens.hydrate_from_json(channel.id(), &screen_json);
                    }
                    got_screen = true;
                }
                Ok(Ok(KeeperControl::LeaseCommitted {
                    control_epoch,
                    epoch_end_seq,
                })) => {
                    if let Some(end_seq) = epoch_end_seq {
                        channel.set_keeper_epoch_end(control_epoch.saturating_sub(1), end_seq);
                    }
                    got_lease_commit = true;
                }
                Ok(Ok(KeeperControl::TerminalWritten { ack_seq })) => {
                    channel.note_up_written(ack_seq);
                }
                Ok(Ok(KeeperControl::TerminalDown { seq, data })) => {
                    channel.push_down_chunk_at_seq(seq, bytes::Bytes::from(data));
                    let _ =
                        send_control_async(&mut stream, &KeeperControl::TerminalDownAck { seq })
                            .await;
                }
                Ok(Ok(KeeperControl::Exited {
                    reason,
                    exit_code,
                    signal,
                })) => {
                    exited_info = Some((reason, exit_code, signal));
                    break;
                }
                Ok(Ok(_)) => {}
                Ok(Err(_)) => {
                    link_closed = true;
                    break;
                }
                Err(_) => break,
            }
        }
        if exited_info.is_none() && !got_lease_commit {
            link_closed = true;
        }

        // A keeper whose tree ended before the restart sends `Exited` once its
        // retained frames are confirmed. The pump below waits for it.
        let ended = match exited_info {
            Some(info) => Some(info),
            None if link_closed => {
                let dir = kref.dir.clone();
                let owner = kref.owner.clone();
                let rec = tokio::task::spawn_blocking(move || {
                    read_and_verify_exit(&dir, &key, &owner).ok().flatten()
                })
                .await
                .ok()
                .flatten();
                if rec.is_none() {
                    // The keeper ended before its tree did.
                    stop_keeper_by_identity_async(
                        &kref.dir,
                        Some(&spawn_log_path),
                        Duration::from_secs(5),
                    )
                    .await;
                }
                Some(
                    rec.map_or((KeeperExitReason::Interrupted, None, None), |rec| {
                        (rec.reason, rec.exit_code, rec.signal)
                    }),
                )
            }
            None => None,
        };
        if let Some((reason, exit_code, signal)) = ended {
            drop(stream);
            #[cfg(windows)]
            windows_profile.release_after_keeper().await;
            let (close_reason, detail) =
                map_keeper_exit_to_channel_close(reason, exit_code, signal);
            channel.transition_closed(close_reason, detail);
            channel.mark_source_finished();
            channel.lease_table_returned();
            drop(lease_gate);
            let _ = std::fs::remove_file(&spawn_log_path);
            return;
        }

        #[cfg(windows)]
        let egress_proxy: Option<EgressProxyHandle> = {
            let _ = (egress_cred, listeners);
            None
        };
        #[cfg(unix)]
        let egress_proxy = if let Some(tree) = &env_tree {
            // The environment's shared proxy serves the tree.
            if let Some(password) = egress_cred {
                tokio::spawn(Arc::clone(tree).restore_egress(
                    EgressOwner::Channel(channel.id().clone()),
                    channel.owner_session_id().clone(),
                    password,
                ));
            }
            None
        } else if let Some(password) = egress_cred
            && !listeners.is_empty()
        {
            let egress_policy = self
                .egress_policy
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let egress_state =
                Arc::clone(&self.egress_state.read().unwrap_or_else(|p| p.into_inner()));
            let mut tokio_listeners = Vec::with_capacity(listeners.len());
            for std_listener in listeners {
                if std_listener.set_nonblocking(true).is_ok()
                    && let Ok(l) = tokio::net::TcpListener::from_std(std_listener)
                {
                    tokio_listeners.push(l);
                }
            }
            if tokio_listeners.is_empty() {
                None
            } else {
                let grants = self
                    .sessions
                    .get(channel.owner_session_id())
                    .map(|h| {
                        h.read()
                            .unwrap_or_else(|p| p.into_inner())
                            .capabilities
                            .net_connect_targets()
                    })
                    .unwrap_or_default();
                let fd_guard = egress_state.try_reserve_tree(tokio_listeners.len());
                let resolver = egress_state.resolver();
                Some(EgressProxyHandle::spawn(
                    tokio_listeners,
                    EgressOwner::Channel(channel.id().clone()),
                    channel.owner_session_id().clone(),
                    self.sessions.clone(),
                    grants,
                    password,
                    egress_policy,
                    (*egress_state).clone(),
                    resolver,
                    fd_guard,
                ))
            }
        } else {
            None
        };

        let pump = KeeperPump {
            channel,
            sessions: self.sessions.clone(),
            cmd_rx,
            shutdown_rx,
            egress_proxy,
            keeper_dir: kref.dir,
            spawn_log_path: Some(spawn_log_path),
            slot_guard,
            keeper_child: None,
            #[cfg(unix)]
            env_tree,
            #[cfg(windows)]
            windows_profile,
        };
        pump.channel.lease_table_returned();
        drop(lease_gate);
        run_keeper_terminal_pump(pump, stream, read_buf).await;
    }
}

fn map_keeper_exit_to_channel_close(
    reason: crate::keeper::records::KeeperExitReason,
    exit_code: Option<i32>,
    signal: Option<i32>,
) -> (ChannelCloseReason, Option<serde_json::Value>) {
    use crate::keeper::records::KeeperExitReason;

    let close_reason = match reason {
        KeeperExitReason::Exited => ChannelCloseReason::SourceEnded,
        KeeperExitReason::Killed => ChannelCloseReason::Client,
        KeeperExitReason::SessionExpired => ChannelCloseReason::SessionEnded,
        KeeperExitReason::Interrupted => ChannelCloseReason::Interrupted,
        KeeperExitReason::TimedOut | KeeperExitReason::LogOverflow => ChannelCloseReason::Error,
    };
    let detail = if exit_code.is_some() || signal.is_some() {
        Some(serde_json::json!({
            "exit_code": exit_code,
            "signal": signal,
        }))
    } else {
        None
    };
    (close_reason, detail)
}

fn terminal_signal_name(sig: axp_proto::TerminalSignal) -> &'static str {
    use axp_proto::TerminalSignal;
    match sig {
        TerminalSignal::Hup => "SIGHUP",
        TerminalSignal::Int => "SIGINT",
        TerminalSignal::Quit => "SIGQUIT",
        TerminalSignal::Term => "SIGTERM",
        TerminalSignal::Kill => "SIGKILL",
    }
}

/// Move terminal frames between `pump.channel` and its keeper over `stream`
/// until the tree ends, the channel closes, or the runtime detaches it
/// (RFC 0009 §§8, 9, 13).
///
/// `read_buf` holds link bytes that the caller read and did not consume.
async fn run_keeper_terminal_pump(
    pump: KeeperPump,
    mut stream: KeeperStream,
    mut read_buf: Vec<u8>,
) {
    use crate::keeper::frame_io::{recv_control_buffered, send_control_async};
    use crate::keeper::protocol::KeeperControl;
    use crate::keeper::records::KeeperExitReason;

    let KeeperPump {
        channel,
        sessions,
        mut cmd_rx,
        mut shutdown_rx,
        egress_proxy,
        keeper_dir,
        spawn_log_path,
        slot_guard: _slot_guard,
        mut keeper_child,
        #[cfg(unix)]
        env_tree,
        #[cfg(windows)]
        windows_profile,
    } = pump;
    #[cfg(unix)]
    let has_env_tree = env_tree.is_some();
    #[cfg(windows)]
    let has_env_tree = false;
    let mut env_exited = false;
    #[cfg(unix)]
    let env_exit = {
        let tree = env_tree.clone();
        async move {
            match tree {
                Some(tree) => tree.exit().await,
                None => std::future::pending().await,
            }
        }
    };
    #[cfg(windows)]
    let env_exit = std::future::pending::<KeeperControl>();
    tokio::pin!(env_exit);
    // The highest `TerminalDown` seq not yet acknowledged. The pump sends one
    // ack for every run of frames that arrive together.
    let mut pending_down_ack: Option<u64> = None;
    let mut pending_up_acks: VecDeque<(
        u64,
        tokio::sync::oneshot::Sender<crate::channel::KeeperUpAck>,
    )> = VecDeque::new();
    #[allow(clippy::type_complexity)]
    let mut pending_lease_commits: VecDeque<
        tokio::sync::oneshot::Sender<Result<(u64, Option<u64>)>>,
    > = VecDeque::new();
    let mut last_deadlines =
        crate::keeper::deadlines::session_deadline_snapshot(&sessions, channel.owner_session_id());
    let mut last_deadline_sent_at = tokio::time::Instant::now();
    let mut deadline_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(15),
        Duration::from_secs(15),
    );
    deadline_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let shutdown_reason = *shutdown_rx.borrow();
        if let Some(reason) = shutdown_reason {
            if !channel.is_detached_for_restart() {
                let kreason = match reason {
                    ChannelCloseReason::SessionEnded => KeeperExitReason::SessionExpired,
                    ChannelCloseReason::Interrupted => KeeperExitReason::Interrupted,
                    _ => KeeperExitReason::Killed,
                };
                #[cfg(unix)]
                if let Some(tree) = &env_tree {
                    tree.close_with_grace(Duration::from_millis(channel.limits().close_grace_ms))
                        .await;
                }
                let _ =
                    send_control_async(&mut stream, &KeeperControl::Kill { reason: kreason }).await;
                stop_keeper_by_identity_async(
                    &keeper_dir,
                    spawn_log_path.as_deref(),
                    Duration::from_secs(2),
                )
                .await;
                channel.transition_closed(reason, None);
            }
            break;
        }

        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                // The top of the loop acts on the reason.
            }
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else {
                    break;
                };
                match cmd {
                    crate::channel::KeeperChannelCmd::TerminalUp {
                        seq,
                        control_epoch,
                        data,
                        ack_tx,
                    } => {
                        let msg = KeeperControl::TerminalUp {
                            seq,
                            control_epoch,
                            data: data.to_vec(),
                        };
                        if let Err(e) = send_control_async(&mut stream, &msg).await {
                            let _ = ack_tx.send(crate::channel::KeeperUpAck::Io(std::io::Error::other(
                                e.to_string(),
                            )));
                        } else {
                            pending_up_acks.push_back((seq, ack_tx));
                        }
                    }
                    crate::channel::KeeperChannelCmd::Resize {
                        seq,
                        control_epoch,
                        cols,
                        rows,
                        ack_tx,
                    } => {
                        let res = send_control_async(
                            &mut stream,
                            &KeeperControl::TerminalResize {
                                seq,
                                control_epoch,
                                cols,
                                rows,
                            },
                        )
                        .await
                        .map_err(|e| std::io::Error::other(e.to_string()));
                        let _ = ack_tx.send(res);
                    }
                    crate::channel::KeeperChannelCmd::Signal {
                        seq,
                        control_epoch,
                        signal,
                        ack_tx,
                    } => {
                        #[cfg_attr(windows, allow(unused_mut))]
                        let mut res = send_control_async(
                            &mut stream,
                            &KeeperControl::TerminalSignal {
                                seq,
                                control_epoch,
                                signal: terminal_signal_name(signal).to_owned(),
                            },
                        )
                        .await
                        .map_err(|e| std::io::Error::other(e.to_string()));
                        // The keeper is outside the environment's PID
                        // namespace. It counts the request, and the agent
                        // delivers the signal.
                        #[cfg(unix)]
                        if let (Ok(()), Some(tree)) = (&res, &env_tree) {
                            res = tree
                                .signal(terminal::terminal_signal_to_process_signal(signal))
                                .await
                                .map_err(|e| std::io::Error::other(e.to_string()));
                        }
                        let _ = ack_tx.send(res);
                    }
                    crate::channel::KeeperChannelCmd::LeaseCommit { commit, reply } => {
                        if let Err(e) = send_control_async(
                            &mut stream,
                            &KeeperControl::LeaseCommit {
                                table_json: commit.table_json,
                                new_control_epoch: Some(commit.control_epoch),
                                input: Some(commit.input),
                            },
                        )
                        .await
                        {
                            let _ = reply.send(Err(e));
                        } else {
                            pending_lease_commits.push_back(reply);
                        }
                    }
                    crate::channel::KeeperChannelCmd::Detach { ack_tx } => {
                        while let Some(reply) = pending_lease_commits.pop_front() {
                            let _ = reply.send(Err(Error::ExecutionFailed {
                                reason: "terminal keeper detached during LeaseCommit".to_owned(),
                            }));
                        }
                        while let Some((_, tx)) = pending_up_acks.pop_front() {
                            let _ = tx.send(crate::channel::KeeperUpAck::Io(std::io::Error::new(
                                std::io::ErrorKind::BrokenPipe,
                                "terminal keeper detached",
                            )));
                        }
                        if let Some(seq) = pending_down_ack.take() {
                            let _ = send_control_async(
                                &mut stream,
                                &KeeperControl::TerminalDownAck { seq },
                            )
                            .await;
                        }
                        let _ = send_control_async(&mut stream, &KeeperControl::Detach).await;
                        let _ = ack_tx.send(());
                        drop(egress_proxy);
                        #[cfg(unix)]
                        if let Some(tree) = &env_tree {
                            tree.finish_egress().await;
                        }
                        #[cfg(windows)]
                        windows_profile.keep_for_keeper();
                        return;
                    }
                }
            }
            exit = &mut env_exit, if has_env_tree && !env_exited => {
                env_exited = true;
                // A link error shows on the next receive.
                let _ = send_control_async(&mut stream, &exit).await;
            }
            res = recv_control_buffered(&mut stream, &mut read_buf) => {
                match res {
                    Ok(KeeperControl::TerminalDown { seq, data }) => {
                        channel.push_down_chunk_at_seq(seq, bytes::Bytes::from(data));
                        pending_down_ack = Some(pending_down_ack.map_or(seq, |s| s.max(seq)));
                    }
                    Ok(KeeperControl::TerminalWritten { ack_seq }) => {
                        channel.note_up_written(ack_seq);
                        while let Some((seq, _)) = pending_up_acks.front() {
                            if *seq <= ack_seq {
                                if let Some((_, tx)) = pending_up_acks.pop_front() {
                                    let _ = tx.send(crate::channel::KeeperUpAck::Written);
                                }
                            } else {
                                break;
                            }
                        }
                    }
                    Ok(KeeperControl::TerminalUpRejected {
                        seq,
                        up_next_seq,
                        reason,
                    }) => {
                        if let Some(pos) = pending_up_acks.iter().position(|(s, _)| *s == seq)
                            && let Some((_, tx)) = pending_up_acks.remove(pos)
                        {
                            let ack = match reason.as_str() {
                                "duplicate" => crate::channel::KeeperUpAck::Duplicate,
                                "stale_epoch" => crate::channel::KeeperUpAck::FencedOrDiscarded,
                                _ => crate::channel::KeeperUpAck::Rejected {
                                    up_next_seq,
                                    reason,
                                },
                            };
                            let _ = tx.send(ack);
                        }
                    }
                    Ok(KeeperControl::LeaseCommitted {
                        control_epoch,
                        epoch_end_seq,
                    }) => {
                        if let Some(end_seq) = epoch_end_seq {
                            let mut kept = VecDeque::with_capacity(pending_up_acks.len());
                            while let Some((seq, tx)) = pending_up_acks.pop_front() {
                                if seq >= end_seq {
                                    let _ = tx.send(crate::channel::KeeperUpAck::FencedOrDiscarded);
                                } else {
                                    kept.push_back((seq, tx));
                                }
                            }
                            pending_up_acks = kept;
                        }
                        if let Some(reply) = pending_lease_commits.pop_front() {
                            let _ = reply.send(Ok((control_epoch, epoch_end_seq)));
                        }
                    }
                    Ok(KeeperControl::Exited {
                        reason,
                        exit_code,
                        signal,
                    }) => {
                        while let Some(reply) = pending_lease_commits.pop_front() {
                            let _ = reply.send(Err(Error::ExecutionFailed {
                                reason: "terminal keeper exited".to_owned(),
                            }));
                        }
                        while let Some((_, tx)) = pending_up_acks.pop_front() {
                            let _ = tx.send(crate::channel::KeeperUpAck::Io(std::io::Error::new(
                                std::io::ErrorKind::BrokenPipe,
                                "terminal keeper exited",
                            )));
                        }
                        let (close_reason, detail) =
                            map_keeper_exit_to_channel_close(reason, exit_code, signal);
                        channel.transition_closed(close_reason, detail);
                        if let Some(p) = spawn_log_path.as_deref() {
                            let _ = std::fs::remove_file(p);
                        }
                        break;
                    }
                    Ok(_) => {}
                    Err(_) => {
                        while let Some(reply) = pending_lease_commits.pop_front() {
                            let _ = reply.send(Err(Error::ExecutionFailed {
                                reason: "keeper link closed".to_owned(),
                            }));
                        }
                        while let Some((_, tx)) = pending_up_acks.pop_front() {
                            let _ = tx.send(crate::channel::KeeperUpAck::Io(std::io::Error::new(
                                std::io::ErrorKind::BrokenPipe,
                                "keeper link closed",
                            )));
                        }
                        if !channel.is_detached_for_restart() {
                            // The keeper ended before its tree did, so nothing
                            // else ends the tree.
                            stop_keeper_by_identity_async(
                                &keeper_dir,
                                spawn_log_path.as_deref(),
                                Duration::from_secs(2),
                            )
                            .await;
                            channel.transition_closed(ChannelCloseReason::Interrupted, None);
                        }
                        break;
                    }
                }
            }
            () = std::future::ready(()), if pending_down_ack.is_some() => {
                // Reached only when no frame is ready, so the ack covers every
                // `TerminalDown` that arrived together.
                if let Some(seq) = pending_down_ack.take() {
                    let _ = send_control_async(
                        &mut stream,
                        &KeeperControl::TerminalDownAck { seq },
                    )
                    .await;
                }
            }
            _ = deadline_tick.tick() => {
                let current = crate::keeper::deadlines::session_deadline_snapshot(
                    &sessions,
                    channel.owner_session_id(),
                );
                if crate::keeper::deadlines::should_send_deadlines(
                    last_deadlines,
                    current,
                    last_deadline_sent_at,
                ) {
                    last_deadlines = current;
                    last_deadline_sent_at = tokio::time::Instant::now();
                    #[cfg(unix)]
                    if let Some(tree) = &env_tree {
                        tree.update_deadlines(current).await;
                        continue;
                    }
                    let _ = send_control_async(
                        &mut stream,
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

    while let Some(reply) = pending_lease_commits.pop_front() {
        let _ = reply.send(Err(Error::ExecutionFailed {
            reason: "keeper pump ended".to_owned(),
        }));
    }
    while let Some((_, tx)) = pending_up_acks.pop_front() {
        let _ = tx.send(crate::channel::KeeperUpAck::Io(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "keeper pump ended",
        )));
    }
    drop(stream);
    if let Some(mut child) = keeper_child.take() {
        let _ = tokio::task::spawn_blocking(move || {
            let _ = child.wait();
        })
        .await;
    }
    drop(egress_proxy);
    #[cfg(unix)]
    if let Some(tree) = env_tree {
        // The keeper can end before the tree does.
        if !channel.is_detached_for_restart() {
            tree.kill().await;
        }
        tree.finish_egress().await;
    }
    #[cfg(windows)]
    if channel.is_detached_for_restart() {
        windows_profile.keep_for_keeper();
    } else {
        windows_profile.release_after_keeper().await;
    }
    channel.mark_source_finished();
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    async fn keeper_pump_pipelines_terminal_up_and_resolves_rejection() {
        use crate::keeper::frame_io::{recv_control_buffered, send_control_async};
        use crate::keeper::protocol::KeeperControl;

        let sessions = SessionStore::new();
        let owner = SessionId("s_pipe".to_owned());
        let caps = CapabilitySet::new(vec![
            RuntimeCapability::ChannelOpen {
                kind: "terminal".to_owned(),
            },
            RuntimeCapability::ChannelControl {
                kind: "terminal".to_owned(),
                channel_id: None,
            },
        ]);
        let token = crate::auth::CapToken::generate().expect("token");
        sessions
            .open(
                owner.clone(),
                None,
                EnforcementTier::DevNone,
                caps.clone(),
                token,
            )
            .expect("open session");

        let (ch, shutdown_rx) = Channel::new(
            ChannelId("c_pipe".to_owned()),
            "terminal".to_owned(),
            owner.clone(),
            None,
            ChannelDirections {
                down: Some(ChannelDirectionSpec {
                    delivery: DeliveryClass::reliable(),
                }),
                up: Some(ChannelDirectionSpec {
                    delivery: DeliveryClass::reliable(),
                }),
            },
            ChannelBindingSpec::ws(),
            ChannelLimitsPolicy::default(),
            Arc::new(crate::channel::KeeperSource),
            sessions.clone(),
            None,
            None,
            true,
            true,
        )
        .expect("create channel");

        let (server_stream, mut keeper_stream) = tokio::net::UnixStream::pair().expect("unix pair");
        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
        ch.set_keeper_bridge(Some(crate::channel::KeeperChannelBridge::new(cmd_tx)));

        let dir = tempfile::tempdir().expect("tempdir");
        let active_keepers = Arc::new(AtomicUsize::new(1));
        let slot_guard = ChannelKeeperSlotGuard(Arc::clone(&active_keepers));
        let pump_ch = Arc::clone(&ch);
        let pump_sessions = sessions.clone();
        let pump_dir = dir.path().to_path_buf();
        tokio::spawn(run_keeper_terminal_pump(
            KeeperPump {
                channel: pump_ch,
                sessions: pump_sessions,
                cmd_rx,
                shutdown_rx,
                egress_proxy: None,
                keeper_dir: pump_dir,
                spawn_log_path: None,
                slot_guard,
                keeper_child: None,
                env_tree: None,
            },
            server_stream,
            Vec::new(),
        ));

        let ch_attach = Arc::clone(&ch);
        let attach_handle = tokio::spawn(async move {
            ch_attach
                .attach(owner, ChannelRole::Control, None, true, None)
                .await
        });

        // Wait for implicit LeaseCommit from attach and reply LeaseCommitted.
        let mut read_buf = Vec::new();
        match recv_control_buffered(&mut keeper_stream, &mut read_buf)
            .await
            .expect("recv LeaseCommit")
        {
            KeeperControl::LeaseCommit { .. } => {
                send_control_async(
                    &mut keeper_stream,
                    &KeeperControl::LeaseCommitted {
                        control_epoch: 0,
                        epoch_end_seq: None,
                    },
                )
                .await
                .expect("send LeaseCommitted");
            }
            other => panic!("expected LeaseCommit, got {other:?}"),
        }

        let att = attach_handle
            .await
            .expect("join attach")
            .expect("attach control");
        let up = att.up_writer();

        // Enqueue two TerminalUp frames back-to-back before keeper acks either.
        let rx0 = match up
            .try_enqueue_up_data(0, bytes::Bytes::from_static(b"one"))
            .expect("enqueue 0")
        {
            crate::channel::UpEnqueueOutcome::Queued(rx) => rx,
            other => panic!("expected Queued, got {other:?}"),
        };
        let rx1 = match up
            .try_enqueue_up_data(1, bytes::Bytes::from_static(b"two"))
            .expect("enqueue 1")
        {
            crate::channel::UpEnqueueOutcome::Queued(rx) => rx,
            other => panic!("expected Queued, got {other:?}"),
        };

        // Both frames must arrive on keeper_stream without serializing on seq 0's ack.
        let f0 = recv_control_buffered(&mut keeper_stream, &mut read_buf)
            .await
            .expect("recv f0");
        let f1 = recv_control_buffered(&mut keeper_stream, &mut read_buf)
            .await
            .expect("recv f1");
        assert_eq!(
            f0,
            KeeperControl::TerminalUp {
                seq: 0,
                control_epoch: 1,
                data: b"one".to_vec(),
            }
        );
        assert_eq!(
            f1,
            KeeperControl::TerminalUp {
                seq: 1,
                control_epoch: 1,
                data: b"two".to_vec(),
            }
        );

        // Ack seq 0 and reject seq 1; neither waiter may hang.
        send_control_async(
            &mut keeper_stream,
            &KeeperControl::TerminalWritten { ack_seq: 0 },
        )
        .await
        .expect("send written");
        send_control_async(
            &mut keeper_stream,
            &KeeperControl::TerminalUpRejected {
                seq: 1,
                up_next_seq: 1,
                reason: "window_full".to_owned(),
            },
        )
        .await
        .expect("send rejected");

        assert_eq!(
            rx0.await.expect("rx0"),
            crate::channel::UpApplyOutcome::Applied { seq: 0 }
        );
        assert!(matches!(
            rx1.await.expect("rx1"),
            crate::channel::UpApplyOutcome::SourceFailed { .. }
        ));

        ch.close_and_wait(ChannelCloseReason::Client).await;
    }
}
