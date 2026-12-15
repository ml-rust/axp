use std::collections::{BTreeMap, HashMap};
use std::pin::Pin;
use std::sync::{Arc, Mutex, atomic::Ordering};
use std::time::Duration;

use axp_proto::{
    Capability, CapabilityDetail, ChannelBindingSpec, ChannelCloseReason, ChannelRole,
    ChannelState, EnforcementTier, JobPayload, JobStartRequest, JobStatusProto, LeaseMode,
    NegotiatedProfile, ResourceRef,
};
use tokio::io::{AsyncRead, AsyncWrite, duplex};
use tokio::sync::Notify;

use super::config::{EnvironmentPolicy, EnvironmentTemplateConfig, HostEnvironmentConfig};
use super::provider::{
    BoxFuture, EnvironmentExec, EnvironmentHandle, EnvironmentLoss, EnvironmentProcess,
    EnvironmentProvider, EnvironmentRecord, EnvironmentSpec, EnvironmentTemplate, ExitStatus,
    ImagePullPolicy, InstanceValidation, ProbeReport, ProcessOutput, ProcessSignal, RootfsMode,
    ShareVerification, TerminalSize,
};
use super::state::environment_uri;
use crate::{
    AxpRuntime, CapabilityListing, CapabilitySet, EnvironmentFailureCause, Error, ExecutionTrust,
    JobStatus, Provider, ProviderRegistry, Result, SessionOptions,
};

struct MockEnvProcess {
    stdout_rx: Option<Pin<Box<dyn AsyncRead + Send>>>,
    stderr_rx: Option<Pin<Box<dyn AsyncRead + Send>>>,
    stdin_tx: Option<Pin<Box<dyn AsyncWrite + Send>>>,
    tty: bool,
    exit_notify: Arc<Notify>,
    killed: Arc<std::sync::atomic::AtomicBool>,
    exit_code: Arc<Mutex<Option<i32>>>,
}

impl EnvironmentProcess for MockEnvProcess {
    fn input(&mut self) -> Option<Pin<Box<dyn AsyncWrite + Send>>> {
        self.stdin_tx.take()
    }

    fn output(&mut self) -> ProcessOutput {
        if self.tty {
            ProcessOutput::Terminal(self.stdout_rx.take().expect("terminal stdout"))
        } else {
            ProcessOutput::Pipes {
                stdout: self.stdout_rx.take().expect("pipe stdout"),
                stderr: self.stderr_rx.take().expect("pipe stderr"),
            }
        }
    }

    fn resize(&self, _size: TerminalSize) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn signal(&self, signal: ProcessSignal) -> BoxFuture<'_, Result<()>> {
        let notify = Arc::clone(&self.exit_notify);
        let killed = Arc::clone(&self.killed);
        Box::pin(async move {
            if matches!(signal, ProcessSignal::Hangup | ProcessSignal::Kill) {
                killed.store(true, Ordering::Release);
                notify.notify_waiters();
            }
            Ok(())
        })
    }

    fn kill_tree(&self) -> BoxFuture<'_, Result<()>> {
        let notify = Arc::clone(&self.exit_notify);
        let killed = Arc::clone(&self.killed);
        Box::pin(async move {
            killed.store(true, Ordering::Release);
            notify.notify_waiters();
            Ok(())
        })
    }

    fn wait(&mut self) -> BoxFuture<'_, Result<ExitStatus>> {
        let notify = Arc::clone(&self.exit_notify);
        let killed = Arc::clone(&self.killed);
        let exit_code = Arc::clone(&self.exit_code);
        Box::pin(async move {
            if !killed.load(Ordering::Acquire) && exit_code.lock().unwrap().is_none() {
                notify.notified().await;
            }
            if killed.load(Ordering::Acquire) {
                Ok(ExitStatus {
                    code: None,
                    signal: Some("SIGKILL".to_owned()),
                    reason: None,
                })
            } else {
                let code = *exit_code.lock().unwrap();
                Ok(ExitStatus {
                    code: Some(code.unwrap_or(0)),
                    signal: None,
                    reason: None,
                })
            }
        })
    }
}

struct MockEnvHandle {
    validation: InstanceValidation,
    lost_notify: Arc<Notify>,
    spawn_output: Arc<Mutex<Option<String>>>,
    hold_open: bool,
    spawned_cwds: Arc<Mutex<Vec<std::path::PathBuf>>>,
}

impl EnvironmentHandle for MockEnvHandle {
    fn validation(&self) -> &InstanceValidation {
        &self.validation
    }

    fn spawn(&self, spec: EnvironmentExec) -> BoxFuture<'_, Result<Box<dyn EnvironmentProcess>>> {
        self.spawned_cwds.lock().unwrap().push(spec.cwd.clone());
        let output = self.spawn_output.lock().unwrap().clone();
        let hold_open = self.hold_open;
        Box::pin(async move {
            let (mut stdout_w, stdout_r) = duplex(4096);
            let (_stderr_w, stderr_r) = duplex(4096);
            let (stdin_w, _stdin_r) = duplex(4096);
            let exit_notify = Arc::new(Notify::new());
            let killed = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let exit_code = Arc::new(Mutex::new(None));

            if let Some(text) = output {
                use tokio::io::AsyncWriteExt;
                let _ = stdout_w.write_all(text.as_bytes()).await;
            }
            if !hold_open {
                drop(stdout_w);
                *exit_code.lock().unwrap() = Some(0);
                exit_notify.notify_waiters();
            } else {
                // Keep writer alive until process is killed/dropped via a background task
                let exit_n = Arc::clone(&exit_notify);
                tokio::spawn(async move {
                    exit_n.notified().await;
                    drop(stdout_w);
                });
            }

            Ok(Box::new(MockEnvProcess {
                stdout_rx: Some(Box::pin(stdout_r)),
                stderr_rx: Some(Box::pin(stderr_r)),
                stdin_tx: Some(Box::pin(stdin_w)),
                tty: spec.tty,
                exit_notify,
                killed,
                exit_code,
            }) as Box<dyn EnvironmentProcess>)
        })
    }

    fn lost(&self) -> BoxFuture<'_, EnvironmentLoss> {
        let notify = Arc::clone(&self.lost_notify);
        Box::pin(async move {
            notify.notified().await;
            EnvironmentLoss {
                cause: EnvironmentFailureCause::Lost,
                check: None,
                message: "mock container lost".to_owned(),
            }
        })
    }

    fn remove(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

#[derive(Clone)]
struct MockEnvProvider {
    id: String,
    spawn_output: Arc<Mutex<Option<String>>>,
    hold_open: bool,
    lost_notifies: Arc<Mutex<HashMap<String, Arc<Notify>>>>,
    spawned_cwds: Arc<Mutex<Vec<std::path::PathBuf>>>,
}

impl MockEnvProvider {
    fn new(id: &str, hold_open: bool, output: Option<&str>) -> Self {
        Self {
            id: id.to_owned(),
            spawn_output: Arc::new(Mutex::new(output.map(str::to_owned))),
            hold_open,
            lost_notifies: Arc::new(Mutex::new(HashMap::new())),
            spawned_cwds: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn trigger_lost(&self, env_id: &str) {
        if let Some(n) = self.lost_notifies.lock().unwrap().get(env_id) {
            n.notify_waiters();
        }
    }
}

impl EnvironmentProvider for MockEnvProvider {
    fn id(&self) -> &str {
        &self.id
    }

    fn probe<'a>(&'a self, _template: &'a EnvironmentTemplate) -> BoxFuture<'a, ProbeReport> {
        Box::pin(async {
            ProbeReport::ok(
                EnforcementTier::Container,
                vec![
                    "env.process_isolation".to_owned(),
                    "env.host_fs_scope".to_owned(),
                    "env.host_ipc_none".to_owned(),
                    "env.network_none".to_owned(),
                ],
                vec!["command".to_owned(), "terminal".to_owned()],
            )
        })
    }

    fn create(&self, spec: EnvironmentSpec) -> BoxFuture<'_, Result<Box<dyn EnvironmentHandle>>> {
        let lost_notifies = Arc::clone(&self.lost_notifies);
        let spawn_output = Arc::clone(&self.spawn_output);
        let hold_open = self.hold_open;
        let spawned_cwds = Arc::clone(&self.spawned_cwds);
        Box::pin(async move {
            let shares_verified = spec
                .shares
                .iter()
                .map(|s| ShareVerification {
                    host_path: s.host_path.clone(),
                    container_path: s.container_path.clone(),
                    verified: true,
                })
                .collect();
            let lost_notify = Arc::new(Notify::new());
            lost_notifies
                .lock()
                .unwrap()
                .insert(spec.environment_id.clone(), Arc::clone(&lost_notify));
            Ok(Box::new(MockEnvHandle {
                validation: InstanceValidation {
                    guarantees: vec![
                        "env.process_isolation".to_owned(),
                        "env.host_fs_scope".to_owned(),
                        "env.host_ipc_none".to_owned(),
                        "env.network_none".to_owned(),
                    ],
                    checks_run: vec!["mock".to_owned()],
                    shares_verified,
                },
                lost_notify,
                spawn_output,
                hold_open,
                spawned_cwds,
            }) as Box<dyn EnvironmentHandle>)
        })
    }

    fn existing<'a>(&'a self, _host_id: &'a str) -> BoxFuture<'a, Result<Vec<EnvironmentRecord>>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn adopt<'a>(
        &'a self,
        _record: &'a EnvironmentRecord,
    ) -> BoxFuture<'a, Result<Box<dyn EnvironmentHandle>>> {
        Box::pin(async { Err(Error::NotImplemented("mock adopt")) })
    }
}

struct MockSubprocessProvider {
    id: String,
    name: String,
}

impl MockSubprocessProvider {
    fn new(id: &str, name: &str) -> Self {
        Self {
            id: id.to_owned(),
            name: name.to_owned(),
        }
    }
}

impl Provider for MockSubprocessProvider {
    fn id(&self) -> &str {
        &self.id
    }

    fn trust(&self) -> ExecutionTrust {
        ExecutionTrust::SandboxedSubprocess
    }

    fn index(&self) -> Result<Vec<CapabilityListing>> {
        Ok(vec![CapabilityListing {
            name: self.name.clone(),
            desc: "Runs a mock subprocess tool for environment testing.".to_owned(),
        }])
    }

    fn describe(&self, local_name: &str) -> Result<CapabilityDetail> {
        if local_name != self.name {
            return Err(Error::CapabilityNotFound {
                name: local_name.to_owned(),
            });
        }
        Ok(CapabilityDetail {
            signature: format!("{local_name}(): string"),
            schema: serde_json::json!({ "type": "object", "properties": {} }),
            output_schema: None,
            annotations: None,
        })
    }

    fn resolve(
        &self,
        local_name: &str,
        _params: &serde_json::Value,
    ) -> Result<crate::ResolvedCommand> {
        if local_name != self.name {
            return Err(Error::CapabilityNotFound {
                name: local_name.to_owned(),
            });
        }
        Ok(crate::ResolvedCommand {
            program: "echo".to_owned(),
            args: vec!["ok".to_owned()],
        })
    }
}

fn v02_env_options(resources: Vec<ResourceRef>) -> SessionOptions {
    let mut profiles = BTreeMap::new();
    for p in [
        axp_proto::PROFILE_EXECUTION,
        axp_proto::PROFILE_STATE,
        axp_proto::PROFILE_CHANNEL,
        axp_proto::PROFILE_TERMINAL,
        axp_proto::PROFILE_LEASE,
        axp_proto::PROFILE_ENVIRONMENT,
    ] {
        profiles.insert(
            p.to_owned(),
            NegotiatedProfile {
                version: "0.1".to_owned(),
                optional: Vec::new(),
            },
        );
    }
    SessionOptions {
        protocol_version: axp_proto::PROTOCOL_VERSION.to_owned(),
        negotiated_profiles: profiles,
        resources,
        ..Default::default()
    }
}

fn test_template(name: &str, max_caps: Vec<Capability>) -> EnvironmentTemplateConfig {
    EnvironmentTemplateConfig {
        name: name.to_owned(),
        description: "test".to_owned(),
        provider: "mock".to_owned(),
        image: "alpine@sha256:0000000000000000000000000000000000000000000000000000000000000000"
            .to_owned(),
        allow_mutable_image: false,
        pull: ImagePullPolicy::Never,
        allow_mutable_image_set: false,
        pull_set: false,
        user: "1000:1000".to_owned(),
        workdir: "/work".to_owned(),
        rootfs: RootfsMode::Writable,
        cpus: 1,
        memory_bytes: 128 * 1024 * 1024,
        pids: 32,
        disk_bytes: None,
        max_capabilities: max_caps,
        create_timeout_ms: 5_000,
    }
}

async fn setup_runtime_with_host_env(
    hold_open: bool,
    output: Option<&str>,
    share_dir: &std::path::Path,
) -> (AxpRuntime, MockEnvProvider) {
    let mut reg = ProviderRegistry::new();
    reg.register(Arc::new(MockSubprocessProvider::new("sub", "ping")))
        .unwrap();
    let rt = AxpRuntime::with_registry(reg);
    let provider = MockEnvProvider::new("mock", hold_open, output);
    rt.environments()
        .register_provider(Arc::new(provider.clone()))
        .unwrap();

    let share_cap = Capability(format!("fs.read({})", share_dir.display()));
    let mut policy = EnvironmentPolicy::default();
    policy
        .environment_templates
        .push(test_template("base", vec![share_cap.clone()]));
    policy.host_environments.push(HostEnvironmentConfig {
        id: "shared-env".to_owned(),
        template: "base".to_owned(),
        capabilities: vec![share_cap],
    });
    rt.environments().set_policy(policy);
    rt.environments()
        .startup_reconcile("local", false, &std::collections::HashSet::new())
        .await
        .unwrap();
    for _ in 0..200 {
        if let Ok(snap) = rt
            .environments()
            .get_environment_binding_snapshot("shared-env")
            && snap.state == axp_proto::EnvironmentState::Running
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    (rt, provider)
}

#[tokio::test]
async fn point1a_open_session_binding_invariant_and_redaction() {
    let dir = tempfile::tempdir().unwrap();
    let (rt, _) = setup_runtime_with_host_env(false, Some("ok\n"), dir.path()).await;

    // Missing fs.read(dir), WITH environment.observe -> uncovered is Some(...)
    let caps_obs = CapabilitySet::from_wire(&[
        Capability("environment.bind(shared-env)".into()),
        Capability("environment.observe(shared-env)".into()),
    ])
    .unwrap();
    let opts = v02_env_options(vec![ResourceRef {
        kind: "environment".to_owned(),
        id: "shared-env".to_owned(),
        host: None,
    }]);
    let err = rt
        .open_session(None, EnforcementTier::Container, caps_obs, opts.clone())
        .unwrap_err();
    match err {
        Error::EnvironmentGrantMismatch { uncovered } => {
            assert!(
                uncovered.is_some(),
                "uncovered must be present when observable"
            );
        }
        other => panic!("expected EnvironmentGrantMismatch, got {other:?}"),
    }

    // Missing fs.read(dir), with environment.bind only (bind implies observe per RFC 0006 §3) -> uncovered is Some(...)
    let caps_bind_only =
        CapabilitySet::from_wire(&[Capability("environment.bind(shared-env)".into())]).unwrap();
    let err = rt
        .open_session(
            None,
            EnforcementTier::Container,
            caps_bind_only,
            opts.clone(),
        )
        .unwrap_err();
    match err {
        Error::EnvironmentGrantMismatch { uncovered } => {
            assert!(
                uncovered.is_some(),
                "environment.bind implies observe, so uncovered must be present"
            );
        }
        other => panic!("expected EnvironmentGrantMismatch, got {other:?}"),
    }

    // With covering grant -> open succeeds and stamps bound_environment
    let caps_ok = CapabilitySet::from_wire(&[
        Capability("environment.bind(shared-env)".into()),
        Capability(format!("fs.read({})", dir.path().display())),
    ])
    .unwrap();
    let (sid, _) = rt
        .open_session(None, EnforcementTier::Container, caps_ok, opts)
        .unwrap();
    let sess = rt.sessions().get(&sid).unwrap();
    assert_eq!(
        sess.read().unwrap().bound_environment(),
        Some(("shared-env", 1))
    );
}

#[tokio::test]
async fn point1b_2_3_and_errors_in_bound_and_unbound_container() {
    let dir = tempfile::tempdir().unwrap();
    let (rt, _provider) = setup_runtime_with_host_env(false, Some("hello env\n"), dir.path()).await;

    // Unbound Container session -> Command job returns EnvironmentRequired
    let (unbound_sid, _) = rt
        .open_session(
            None,
            EnforcementTier::Container,
            CapabilitySet::from_wire(&[Capability("proc.spawn".into())]).unwrap(),
            v02_env_options(vec![]),
        )
        .unwrap();
    let err = rt
        .start_job(&JobStartRequest {
            session_id: unbound_sid,
            cap_token: String::new(),
            payload: JobPayload::Command {
                command: "echo hi".to_owned(),
            },
            cwd: None,
            capabilities: Vec::new(),
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
            wait_ms: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, Error::EnvironmentRequired));

    // Owner creates session-owned environment and delegates with Point 1b
    let (owner_sid, _) = rt
        .open_session(
            None,
            EnforcementTier::DevNone,
            CapabilitySet::from_wire(&[
                Capability("environment.create(base)".into()),
                Capability(format!("fs.read({})", dir.path().display())),
                Capability("proc.spawn".into()),
                Capability("channel.open(terminal)".into()),
                Capability("tool:ping".into()),
            ])
            .unwrap(),
            v02_env_options(vec![]),
        )
        .unwrap();

    let report = rt
        .environments()
        .create_environment(
            &owner_sid,
            "base",
            &[Capability(format!("fs.read({})", dir.path().display()))],
            None,
            None,
        )
        .await
        .unwrap();
    let env_id = report.environment_id.clone();
    let env_status = rt
        .environments()
        .status(&owner_sid, env_id.as_str(), Some(5_000))
        .await
        .unwrap();
    assert_eq!(env_status.state, axp_proto::EnvironmentState::Running);

    // Point 1b: delegate from owner (who does NOT have environment.bind in parent.capabilities!)
    // Child tier is promoted to Container and bound_environment is stamped.
    let child = rt
        .delegate_session_with_resources(
            &owner_sid,
            &[
                Capability(format!("environment.bind({env_id})")),
                Capability(format!("environment.observe({env_id})")),
                Capability(format!("fs.read({})", dir.path().display())),
                Capability("proc.spawn".into()),
                Capability("channel.open(terminal)".into()),
                Capability("tool:ping".into()),
            ],
            Some(&[ResourceRef {
                kind: "environment".to_owned(),
                id: env_id.to_string(),
                host: None,
            }]),
            None,
            None,
            false,
        )
        .unwrap();
    assert_eq!(child.granted_tier, EnforcementTier::Container);

    // Point 2: Command job runs inside bound env WITHOUT workspace
    let job_id = rt
        .start_job(&JobStartRequest {
            session_id: child.session_id.clone(),
            cap_token: String::new(),
            payload: JobPayload::Command {
                command: "echo hi".to_owned(),
            },
            cwd: None,
            capabilities: Vec::new(),
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
            wait_ms: None,
        })
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(50)).await;
    let status = rt.job_status(&child.session_id, &job_id).unwrap();
    assert_eq!(status.status, JobStatusProto::Exited { code: 0 });

    // SandboxedSubprocess capability job in bound env -> EnvironmentJobUnsupported
    let err = rt
        .start_job(&JobStartRequest {
            session_id: child.session_id.clone(),
            cap_token: String::new(),
            payload: JobPayload::Capability {
                name: "ping".to_owned(),
                params: serde_json::json!({}),
            },
            cwd: None,
            capabilities: Vec::new(),
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
            wait_ms: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::EnvironmentJobUnsupported { .. }),
        "expected EnvironmentJobUnsupported, got: {err:?}"
    );

    // Point 3: Terminal channel opens inside bound env WITHOUT workspace
    let ch_resp = rt
        .open_channel(
            &child.session_id,
            "terminal",
            None,
            None,
            vec![ChannelBindingSpec::ws()],
            None,
        )
        .await
        .unwrap();
    assert_eq!(ch_resp.state, ChannelState::Open);

    // Point 2 uncovered check via job-level capability attenuation (omitting fs.read)
    let err = rt
        .start_job(&JobStartRequest {
            session_id: child.session_id.clone(),
            cap_token: String::new(),
            payload: JobPayload::Command {
                command: "echo hi".to_owned(),
            },
            cwd: None,
            capabilities: vec![Capability("proc.spawn".into())],
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
            wait_ms: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        Error::EnvironmentGrantMismatch { uncovered: Some(_) }
    ));
}

#[tokio::test]
async fn point4_5_6_channel_attach_lease_and_handoff() {
    let dir = tempfile::tempdir().unwrap();
    let (rt, _) = setup_runtime_with_host_env(true, None, dir.path()).await;

    let full_caps = CapabilitySet::from_wire(&[
        Capability("environment.bind(shared-env)".into()),
        Capability("environment.observe(shared-env)".into()),
        Capability(format!("fs.read({})", dir.path().display())),
        Capability("proc.spawn".into()),
        Capability("channel.open(terminal)".into()),
        Capability("channel.control(terminal)".into()),
        Capability("channel.observe(terminal)".into()),
        Capability("channel.takeover(terminal)".into()),
    ])
    .unwrap();
    let opts = v02_env_options(vec![ResourceRef {
        kind: "environment".to_owned(),
        id: "shared-env".to_owned(),
        host: None,
    }]);

    let (holder_sid, _) = rt
        .open_session(
            None,
            EnforcementTier::Container,
            full_caps.clone(),
            opts.clone(),
        )
        .unwrap();
    let ch = rt
        .open_channel(
            &holder_sid,
            "terminal",
            None,
            None,
            vec![ChannelBindingSpec::ws()],
            None,
        )
        .await
        .unwrap();

    // Holder acquires explicit lease
    let lease = rt
        .lease_acquire(
            &holder_sid,
            &ch.channel_id,
            LeaseMode::IfFree,
            Some(30_000),
            None,
            None,
        )
        .await
        .unwrap();

    // Open a delegated DevNone child session under holder WITHOUT fs.read(dir) or environment.* grants
    // so it can reach `ch` but cannot observe `shared-env` (uncovered must be None).
    let other_sid = axp_proto::SessionId("other-no-env".to_owned());
    let other_caps = CapabilitySet::from_wire(&[
        Capability(format!("channel.control(terminal,{})", ch.channel_id.0)),
        Capability(format!("channel.observe(terminal,{})", ch.channel_id.0)),
        Capability(format!("channel.takeover(terminal,{})", ch.channel_id.0)),
    ])
    .unwrap();
    rt.sessions()
        .open_delegated(
            other_sid.clone(),
            holder_sid.clone(),
            None,
            EnforcementTier::DevNone,
            other_caps,
            crate::auth::CapToken::generate().unwrap(),
            v02_env_options(vec![]),
            None,
        )
        .unwrap();

    // Point 4: attach(role=observe) is ALLOWED even without covering env grants
    let obs_att = rt
        .attach_channel(&other_sid, &ch.channel_id, ChannelRole::Observe, None)
        .await
        .unwrap();
    drop(obs_att);

    // Point 4: attach(role=control) is REJECTED with EnvironmentGrantMismatch { uncovered: None }
    let err = rt
        .attach_channel(&other_sid, &ch.channel_id, ChannelRole::Control, None)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        Error::EnvironmentGrantMismatch { uncovered: None }
    ));

    // Point 5: lease_acquire(Takeover) is REJECTED and leaves holder intact
    let err = rt
        .lease_acquire(
            &other_sid,
            &ch.channel_id,
            LeaseMode::Takeover,
            Some(10_000),
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        Error::EnvironmentGrantMismatch { uncovered: None }
    ));
    let st = rt.channel_status(&holder_sid, &ch.channel_id).unwrap();
    assert_eq!(st.owner_session_id, holder_sid);
    assert!(st.lease.is_some());
    rt.lease_release(&holder_sid, &lease.lease_id, false)
        .await
        .unwrap();
}

#[tokio::test]
async fn owner_close_and_provider_lost_lifecycle_and_state_visibility() {
    let dir = tempfile::tempdir().unwrap();
    let (rt, provider) = setup_runtime_with_host_env(true, None, dir.path()).await;

    // 1. Owner session close -> Removing/Removed (OwnerEnded), jobs Killed, terminals Revoked
    let (owner_sid, _) = rt
        .open_session(
            None,
            EnforcementTier::DevNone,
            CapabilitySet::from_wire(&[
                Capability("environment.create(base)".into()),
                Capability(format!("fs.read({})", dir.path().display())),
                Capability("proc.spawn".into()),
                Capability("channel.open(terminal)".into()),
            ])
            .unwrap(),
            v02_env_options(vec![]),
        )
        .unwrap();

    let report = rt
        .environments()
        .create_environment(
            &owner_sid,
            "base",
            &[Capability(format!("fs.read({})", dir.path().display()))],
            None,
            None,
        )
        .await
        .unwrap();
    let owned_env_id = report.environment_id.clone();
    let owned_status = rt
        .environments()
        .status(&owner_sid, owned_env_id.as_str(), Some(5_000))
        .await
        .unwrap();
    assert_eq!(owned_status.state, axp_proto::EnvironmentState::Running);

    let child = rt
        .delegate_session_with_resources(
            &owner_sid,
            &[
                Capability(format!("environment.bind({owned_env_id})")),
                Capability(format!("fs.read({})", dir.path().display())),
                Capability("proc.spawn".into()),
                Capability("channel.open(terminal)".into()),
            ],
            Some(&[ResourceRef {
                kind: "environment".to_owned(),
                id: owned_env_id.to_string(),
                host: None,
            }]),
            None,
            None,
            false,
        )
        .unwrap();

    let job_id = rt
        .start_job(&JobStartRequest {
            session_id: child.session_id.clone(),
            cap_token: String::new(),
            payload: JobPayload::Command {
                command: "sleep 60".to_owned(),
            },
            cwd: None,
            capabilities: Vec::new(),
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
            wait_ms: None,
        })
        .await
        .unwrap();

    let ch = rt
        .open_channel(
            &child.session_id,
            "terminal",
            None,
            None,
            vec![ChannelBindingSpec::ws()],
            None,
        )
        .await
        .unwrap();

    // State visibility: owner can read/list state://environment/<owned_env_id>, unrelated cannot
    let (unrelated_sid, _) = rt
        .open_session(
            None,
            EnforcementTier::DevNone,
            CapabilitySet::default(),
            v02_env_options(vec![]),
        )
        .unwrap();
    let env_uri = environment_uri(owned_env_id.as_str());
    assert!(rt.read_state(&owner_sid, &env_uri).is_ok());
    assert!(matches!(
        rt.read_state(&unrelated_sid, &env_uri),
        Err(Error::StateNotFound { .. })
    ));
    let listed_unrelated = rt
        .list_state(&unrelated_sid, Some("state://environment/"))
        .unwrap();
    assert!(!listed_unrelated.entries.iter().any(|e| e.uri == env_uri));

    // Subscribe state on owner vs unrelated
    let mut owner_sub = rt
        .subscribe_state(&owner_sid, Some("state://environment/".to_owned()), 1)
        .unwrap();
    let mut unrelated_sub = rt
        .subscribe_state(&unrelated_sid, Some("state://environment/".to_owned()), 1)
        .unwrap();

    // Capture handles before close_session_async (cascade evicts child jobs from JobStore).
    let job_handle = rt.jobs().get(&job_id).unwrap();
    let ch_obj = rt.channels().get(&ch.channel_id).unwrap();

    // Close owner session -> triggers OwnerEnded removal
    rt.close_session_async(&owner_sid).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert!(matches!(
        job_handle.read().unwrap().status,
        JobStatus::Killed
    ));
    assert_eq!(ch_obj.state(), ChannelState::Closed);
    assert_eq!(
        ch_obj.status_snapshot(&child.session_id).close_reason,
        Some(ChannelCloseReason::Revoked)
    );

    // Owner stream saw the state entry; unrelated stream must not see it
    let first = tokio::time::timeout(Duration::from_millis(100), owner_sub.next()).await;
    assert!(first.is_ok());
    let unrel = tokio::time::timeout(Duration::from_millis(50), unrelated_sub.next()).await;
    assert!(unrel.is_err());

    // 2. Provider lost() on host-managed env -> Failed, jobs Interrupted, terminals Error
    let (host_sid, _) = rt
        .open_session(
            None,
            EnforcementTier::Container,
            CapabilitySet::from_wire(&[
                Capability("environment.bind(shared-env)".into()),
                Capability(format!("fs.read({})", dir.path().display())),
                Capability("proc.spawn".into()),
                Capability("channel.open(terminal)".into()),
            ])
            .unwrap(),
            v02_env_options(vec![ResourceRef {
                kind: "environment".to_owned(),
                id: "shared-env".to_owned(),
                host: None,
            }]),
        )
        .unwrap();

    let host_job = rt
        .start_job(&JobStartRequest {
            session_id: host_sid.clone(),
            cap_token: String::new(),
            payload: JobPayload::Command {
                command: "sleep 60".to_owned(),
            },
            cwd: None,
            capabilities: Vec::new(),
            idempotency_key: None,
            dry_run: false,
            expected_revision: None,
            wait_ms: None,
        })
        .await
        .unwrap();
    let host_ch = rt
        .open_channel(
            &host_sid,
            "terminal",
            None,
            None,
            vec![ChannelBindingSpec::ws()],
            None,
        )
        .await
        .unwrap();

    provider.trigger_lost("shared-env");
    tokio::time::sleep(Duration::from_millis(50)).await;

    let hj = rt.jobs().get(&host_job).unwrap();
    assert!(matches!(hj.read().unwrap().status, JobStatus::Interrupted));
    let hc = rt.channels().get(&host_ch.channel_id).unwrap();
    assert_eq!(hc.state(), ChannelState::Closed);
    assert_eq!(
        hc.status_snapshot(&host_sid).close_reason,
        Some(ChannelCloseReason::Error)
    );
}
