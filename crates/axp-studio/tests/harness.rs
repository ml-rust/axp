//! Agent harness, meta-tools, intent gating, persistence, and compaction with
//! a mock studio domain and a mock LLM.

mod support;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use axp_core::{AxpRuntime, InProcessOutput, InProcessProvider};
use axp_proto::{CapabilityAnnotations, EnforcementTier, SessionId};
use axp_studio::{
    ActivityBus, ActivityPhase, AssistantHarness, AssistantProfile, AssistantStreamEvent,
    CompactionMode, Error, HarnessLabels, IntentLexicon, LlmConfig, MAX_SESSION_FILE_BYTES,
    PersistedTurn, PinnedFacts, PinnedSlot, RunTool, StudioDomain, StudioHost, TurnIntent, TurnIo,
    WorkerSpec, capability_set_for_tools, classify_turn_intent, load_persisted_session_rkyv,
    meta_tool_chat, openai_to_capability_name, resolve_workspace_output_path, wrap_untrusted_text,
};
use serde_json::{Value, json};
use support::{Actor, MockLlm, Reply, TestResult, start_mock_llm, text_reply, tool_reply};

const ALL_CAPS: &[&str] = &[
    "demo.add_box",
    "demo.list_bodies",
    "demo.reset",
    "demo.delete_all",
    "demo.set_camera",
];

const PROFILE: AssistantProfile = AssistantProfile {
    namespace: "demo",
    capability_names: ALL_CAPS,
    approval_gated_capabilities: &[],
    camera_capability: Some("demo.set_camera"),
    read_only_capabilities: &["demo.list_bodies"],
    workers: &[WorkerSpec {
        name: "modeler",
        capabilities: &["demo.add_box", "demo.list_bodies", "demo.reset"],
    }],
    skill_prompt: "You are a demo assistant.",
    worker_prompt: "You are the modeler worker.",
    meta_tool_prompt: "Use the meta-tools.",
    delegate_description: "Delegate a sub-task to a specialist worker.",
    consult_directive: "\nConsult first.",
    analyze_directive: "\nRead-only analysis.",
    blackboard_uris: &["state://project/summary"],
    pinned_fact_uris: &["state://project/summary"],
    pinned_slots: &[PinnedSlot {
        key: "active_body",
        fallback: "none",
    }],
    default_revision_tag: "rev-0",
    fixed_overhead_tokens: 100,
    session_magic: *b"DEMOSES2",
    compaction: CompactionMode::Deterministic,
    lexicon: IntentLexicon {
        units: &["mm", "cm", "m"],
        write_words: &["add", "build", "create", "delete"],
        write_phrases: &[&["make", "a"]],
        analysis_words: &["list", "inspect", "check"],
        analysis_phrases: &[&["how", "many"]],
    },
    labels: HarnessLabels::DEFAULT,
};

struct Demo {
    host: StudioHost,
    revision: Arc<AtomicU64>,
    calls: Arc<AtomicU64>,
}

impl StudioDomain for Demo {
    type Actor = Actor;

    fn host(&self) -> &StudioHost {
        &self.host
    }

    fn profile(&self) -> &AssistantProfile {
        &PROFILE
    }

    async fn revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    async fn revision_tag(&self) -> String {
        format!("rev-{}", self.revision.load(Ordering::Acquire))
    }

    fn sync_state(&self) {
        let rev = self.revision.load(Ordering::Acquire);
        self.host.runtime().state().set(
            "state://project/summary",
            "application/json",
            json!({ "revision_tag": format!("rev-{rev}"), "bodies": rev }),
        );
    }

    fn worker_actor(&self, _worker: &str) -> Actor {
        Actor::WorkerModeler
    }

    fn select_direct_tools(&self, _prompt: &str) -> Vec<&'static str> {
        vec![
            "demo.add_box",
            "demo.reset",
            "demo.delete_all",
            "demo.add_box",
        ]
    }

    fn record_tool_facts(&self, facts: &mut PinnedFacts, capability: &str, result: &Value) {
        if capability == "demo.add_box"
            && let Some(id) = result.get("body_id").and_then(Value::as_str)
        {
            facts.set_slot("active_body", id);
        }
    }
}

fn object_schema() -> Value {
    json!({ "type": "object" })
}

fn build_demo(workspace: &Path) -> Result<(Demo, SessionId), Error> {
    let revision = Arc::new(AtomicU64::new(0));
    let calls = Arc::new(AtomicU64::new(0));
    let rev_add = Arc::clone(&revision);
    let calls_add = Arc::clone(&calls);
    let calls_reset = Arc::clone(&calls);
    let destructive = CapabilityAnnotations::new()
        .with_read_only(false)
        .with_destructive(true)
        .with_idempotent(false)
        .with_requires_approval(false);
    let provider = InProcessProvider::builder("demo")
        .capability(
            "demo.add_box",
            "Add a box body",
            "demo.add_box(size: number): object",
            object_schema(),
            move |_params, _ctx| {
                let rev_add = Arc::clone(&rev_add);
                let calls_add = Arc::clone(&calls_add);
                Box::pin(async move {
                    calls_add.fetch_add(1, Ordering::AcqRel);
                    let rev = rev_add.fetch_add(1, Ordering::AcqRel) + 1;
                    InProcessOutput::json(&json!({
                        "body_id": format!("b{rev}"),
                        "revision_tag": format!("rev-{rev}"),
                        "step_artifact_id": format!("art-{rev}"),
                    }))
                })
            },
        )
        .capability(
            "demo.list_bodies",
            "List bodies",
            "demo.list_bodies(): object",
            object_schema(),
            |_params, _ctx| Box::pin(async { InProcessOutput::json(&json!({ "bodies": [] })) }),
        )
        .capability(
            "demo.reset",
            "Reset the document",
            "demo.reset(): object",
            object_schema(),
            move |_params, _ctx| {
                let calls_reset = Arc::clone(&calls_reset);
                Box::pin(async move {
                    calls_reset.fetch_add(100, Ordering::AcqRel);
                    InProcessOutput::json(&json!({ "reset": true }))
                })
            },
        )
        .capability_with_meta(
            "demo.delete_all",
            "Delete every body",
            "demo.delete_all(): object",
            object_schema(),
            None,
            Some(destructive),
            |_params, _ctx| Box::pin(async { InProcessOutput::json(&json!({ "deleted": true })) }),
        )
        .capability(
            "demo.set_camera",
            "Move the camera",
            "demo.set_camera(): object",
            object_schema(),
            |_params, _ctx| Box::pin(async { InProcessOutput::json(&json!({ "ok": true })) }),
        )
        .build()?;
    let runtime = AxpRuntime::new();
    runtime.register_provider(Arc::new(provider))?;
    let host = StudioHost::new(Arc::new(runtime));
    let (sid, _token) = host.open_session(
        workspace,
        EnforcementTier::DevNone,
        capability_set_for_tools(ALL_CAPS),
    )?;
    let demo = Demo {
        host,
        revision,
        calls,
    };
    demo.sync_state();
    Ok((demo, sid))
}

fn tool_names(request: &Value) -> Vec<String> {
    request
        .get("tools")
        .and_then(Value::as_array)
        .map(|tools| {
            tools
                .iter()
                .filter_map(|t| t["function"]["name"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn tool_messages(request: &Value) -> Vec<String> {
    request["messages"]
        .as_array()
        .map(|msgs| {
            msgs.iter()
                .filter(|m| m["role"] == "tool")
                .filter_map(|m| m["content"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

async fn setup(
    replies: Vec<Reply>,
) -> Result<(tempfile::TempDir, Demo, SessionId, MockLlm), Box<dyn std::error::Error + Send + Sync>>
{
    let dir = tempfile::tempdir()?;
    let (demo, sid) = build_demo(dir.path())?;
    let mock = start_mock_llm(replies, 200).await?;
    Ok((dir, demo, sid, mock))
}

#[tokio::test]
async fn write_turn_dispatches_direct_tool_and_records_facts() -> TestResult {
    let (_dir, demo, sid, mock) = setup(vec![
        tool_reply("call_1", "demo_add_box", &json!({ "size": 10 })),
        text_reply("Added a 10 mm box."),
    ])
    .await?;
    let bus: ActivityBus<Actor, ()> = ActivityBus::new();
    let cancel = AtomicBool::new(false);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut harness = AssistantHarness::new();

    let resp = harness
        .chat_turn(
            &demo,
            &sid,
            &mock.config(),
            "add a 10 mm box",
            TurnIo::new(&cancel).with_events(&tx).with_activity(&bus),
        )
        .await?;

    assert_eq!(resp.reply, "Added a 10 mm box.");
    assert_eq!(resp.tool_calls_made, vec!["demo.add_box".to_owned()]);
    assert_eq!(resp.revision, 1);
    assert_eq!(demo.calls.load(Ordering::Acquire), 1);

    let requests = mock.script.requests();
    let offered = tool_names(&requests[0]);
    assert_eq!(
        offered,
        vec!["demo_add_box".to_owned(), "delegate_worker".to_owned()]
    );
    assert!(tool_messages(&requests[1])[0].contains("b1"));

    let pinned = &harness.memory.pinned;
    assert_eq!(pinned.revision_tag, "rev-1");
    assert_eq!(pinned.slot("active_body"), Some("b1"));
    assert_eq!(pinned.artifact_ids, vec!["art-1".to_owned()]);
    assert_eq!(harness.turns.len(), 2);

    let snapshot = bus.replay_since(0);
    assert!(matches!(
        snapshot.last().map(|e| &e.phase),
        Some(ActivityPhase::Responded { actions: 1, .. })
    ));
    let mut saw_reply = false;
    while let Ok(ev) = rx.try_recv() {
        saw_reply |= matches!(ev, AssistantStreamEvent::AssistantReply { .. });
    }
    assert!(saw_reply);
    Ok(())
}

#[tokio::test]
async fn delegated_worker_runs_in_attenuated_session() -> TestResult {
    let (_dir, demo, sid, mock) = setup(vec![
        tool_reply(
            "c1",
            "delegate_worker",
            &json!({ "worker": "modeler", "task": "add a box" }),
        ),
        tool_reply("w1", "demo_add_box", &json!({ "size": 5 })),
        text_reply("box added"),
        text_reply("Done."),
    ])
    .await?;
    let bus: ActivityBus<Actor, ()> = ActivityBus::new();
    let cancel = AtomicBool::new(false);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut harness = AssistantHarness::new();

    let resp = harness
        .chat_turn(
            &demo,
            &sid,
            &mock.config(),
            "build a bracket",
            TurnIo::new(&cancel).with_events(&tx).with_activity(&bus),
        )
        .await?;

    assert_eq!(resp.reply, "Done.");
    assert_eq!(
        resp.tool_calls_made,
        vec![
            "demo.add_box".to_owned(),
            "delegate_worker:modeler".to_owned()
        ]
    );
    let requests = mock.script.requests();
    let worker_tools = tool_names(&requests[1]);
    assert!(worker_tools.contains(&"demo_add_box".to_owned()));
    assert!(!worker_tools.contains(&"demo_reset".to_owned()));
    assert!(!worker_tools.contains(&"delegate_worker".to_owned()));

    let mut finished_ok = false;
    while let Ok(ev) = rx.try_recv() {
        if let AssistantStreamEvent::WorkerFinished { ok, .. } = ev {
            finished_ok = ok;
        }
    }
    assert!(finished_ok);
    assert!(
        bus.replay_since(0)
            .iter()
            .any(|e| e.actor == Actor::WorkerModeler)
    );
    Ok(())
}

#[tokio::test]
async fn consult_turn_offers_no_tools() -> TestResult {
    let (_dir, demo, sid, mock) = setup(vec![text_reply("Here are some options.")]).await?;
    let cancel = AtomicBool::new(false);
    let mut harness = AssistantHarness::new();
    harness
        .chat_turn(
            &demo,
            &sid,
            &mock.config(),
            "what would suit a shelf?",
            TurnIo::new(&cancel),
        )
        .await?;
    let requests = mock.script.requests();
    assert!(requests[0].get("tools").is_none());
    let system = requests[0]["messages"][0]["content"].as_str().unwrap_or("");
    assert!(system.contains("Consult first."));
    assert!(system.contains("[Blackboard]"));
    Ok(())
}

#[tokio::test]
async fn analysis_turn_rejects_out_of_scope_write_and_delegation() -> TestResult {
    let (_dir, demo, sid, mock) = setup(vec![
        tool_reply("c1", "demo_add_box", &json!({})),
        tool_reply(
            "c2",
            "delegate_worker",
            &json!({ "worker": "modeler", "task": "x" }),
        ),
        text_reply("There are no bodies."),
    ])
    .await?;
    let cancel = AtomicBool::new(false);
    let mut harness = AssistantHarness::new();
    harness
        .chat_turn(
            &demo,
            &sid,
            &mock.config(),
            "list the bodies",
            TurnIo::new(&cancel),
        )
        .await?;
    assert_eq!(demo.calls.load(Ordering::Acquire), 0);
    let requests = mock.script.requests();
    assert_eq!(
        tool_names(&requests[0]),
        vec!["demo_list_bodies".to_owned()]
    );
    assert!(tool_messages(&requests[1])[0].contains("not allowed in the active scope"));
    assert!(tool_messages(&requests[2])[1].contains("delegation is disabled"));
    Ok(())
}

#[tokio::test]
async fn cancelled_turn_reports_and_resets_to_idle() -> TestResult {
    let (_dir, demo, sid, mock) = setup(vec![text_reply("never")]).await?;
    let bus: ActivityBus<Actor, ()> = ActivityBus::new();
    let cancel = AtomicBool::new(true);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut harness = AssistantHarness::new();
    let result = harness
        .chat_turn(
            &demo,
            &sid,
            &mock.config(),
            "add a box",
            TurnIo::new(&cancel).with_events(&tx).with_activity(&bus),
        )
        .await;
    assert!(matches!(result, Err(Error::Cancelled)));
    assert!(mock.script.requests().is_empty());
    let mut saw_cancel = false;
    while let Ok(ev) = rx.try_recv() {
        saw_cancel |= ev == AssistantStreamEvent::Cancelled;
    }
    assert!(saw_cancel);
    assert!(matches!(
        bus.replay_since(0).last().map(|e| &e.phase),
        Some(ActivityPhase::Idle)
    ));
    assert!(harness.turns.is_empty());
    Ok(())
}

#[tokio::test]
async fn llm_failure_is_reported_once_as_error() -> TestResult {
    let (_dir, demo, sid, mock) = setup(vec![Reply::Status(503, "busy".to_owned())]).await?;
    let bus: ActivityBus<Actor, ()> = ActivityBus::new();
    let cancel = AtomicBool::new(false);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut harness = AssistantHarness::new();
    let result = harness
        .chat_turn(
            &demo,
            &sid,
            &mock.config(),
            "add a box",
            TurnIo::new(&cancel).with_events(&tx).with_activity(&bus),
        )
        .await;
    assert!(matches!(result, Err(Error::Llm(_))));
    let mut errors = 0;
    while let Ok(ev) = rx.try_recv() {
        errors += usize::from(matches!(ev, AssistantStreamEvent::Error(_)));
    }
    assert_eq!(errors, 1);
    assert!(matches!(
        bus.replay_since(0).last().map(|e| &e.phase),
        Some(ActivityPhase::Error { .. })
    ));
    Ok(())
}

#[tokio::test]
async fn meta_tool_loop_blocks_gated_and_camera_calls() -> TestResult {
    let (_dir, demo, sid, mock) = setup(vec![
        tool_reply("c1", "run_tool", &json!({ "name": "demo.reset" })),
        tool_reply(
            "c2",
            "run_tool",
            &json!({ "name": "demo.set_camera", "params": {} }),
        ),
        tool_reply(
            "c3",
            "find_tools",
            &json!({ "namespace": "demo", "query": "box" }),
        ),
        text_reply("ok"),
    ])
    .await?;
    let mut config = mock.config();
    config.allow_camera_control = false;
    let cancel = AtomicBool::new(false);
    let resp = meta_tool_chat(&demo, &sid, &config, &[], "reset it", TurnIo::new(&cancel)).await?;
    assert_eq!(
        resp.tool_calls_made,
        vec![
            "run_tool:demo.reset".to_owned(),
            "run_tool:demo.set_camera".to_owned(),
            "find_tools".to_owned(),
        ]
    );
    assert_eq!(demo.calls.load(Ordering::Acquire), 0);
    let requests = mock.script.requests();
    let offered = tool_names(&requests[0]);
    assert_eq!(offered.len(), 5);
    assert!(!offered.contains(&"approve_job".to_owned()));
    assert!(tool_messages(&requests[1])[0].contains("requires explicit human approval"));
    assert!(tool_messages(&requests[2])[1].contains("camera control is disabled"));
    assert!(tool_messages(&requests[3])[2].contains("demo.add_box"));
    Ok(())
}

#[tokio::test]
async fn host_meta_tools_cover_discovery_state_and_execution() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (demo, sid) = build_demo(dir.path())?;
    let host = &demo.host;

    let found = host.find_tools(&sid, Some("demo"), Some("box"), None, Some(10))?;
    let names: Vec<&str> = found.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["demo.add_box"]);

    let details = host.inspect_tools(&sid, &["demo.delete_all".to_owned()])?;
    let annotations = details
        .capabilities
        .get("demo.delete_all")
        .and_then(|d| d.annotations)
        .ok_or("missing annotations")?;
    assert!(annotations.destructive);

    let state = host.read_state(&sid, &["state://project/summary".to_owned()])?;
    assert_eq!(
        state.entries["state://project/summary"].value["revision_tag"],
        "rev-0"
    );

    let resp = host
        .run_tool(&sid, RunTool::new("demo.add_box", json!({})))
        .await?;
    assert_eq!(
        resp.result.as_ref().map(|r| r["body_id"].clone()),
        Some(json!("b1"))
    );

    assert!(matches!(
        host.read_artifact("0000", None, None),
        Err(Error::ArtifactNotFound(_))
    ));
    Ok(())
}

#[test]
fn intent_gate_classifies_with_lexicon() {
    let cases = [
        ("what would suit a shelf?", TurnIntent::ConsultOnly),
        ("how many bodies are there", TurnIntent::AnalyzeReadOnly),
        ("inspect the bracket", TurnIntent::AnalyzeReadOnly),
        ("a 20mm plate", TurnIntent::ExecuteWrite),
        ("a 20 x 30 plate", TurnIntent::ExecuteWrite),
        ("make a shelf", TurnIntent::ExecuteWrite),
        ("yes go ahead", TurnIntent::ExecuteWrite),
        ("ok", TurnIntent::ExecuteWrite),
        ("ok?", TurnIntent::ConsultOnly),
        (
            "[Active Context] add 5mm\n[User Request] what is a fillet?",
            TurnIntent::ConsultOnly,
        ),
    ];
    for (prompt, want) in cases {
        assert_eq!(
            classify_turn_intent(prompt, &PROFILE.lexicon),
            want,
            "{prompt}"
        );
    }
}

#[test]
fn openai_names_map_back_only_to_ungated_capabilities() {
    assert_eq!(
        openai_to_capability_name(&PROFILE, "demo_add_box"),
        Some("demo.add_box")
    );
    assert_eq!(openai_to_capability_name(&PROFILE, "demo_reset"), None);
    assert_eq!(openai_to_capability_name(&PROFILE, "demo_unknown"), None);
}

fn sample_harness() -> AssistantHarness {
    let mut harness = AssistantHarness::new();
    harness.memory.pinned.revision_tag = "rev-9".to_owned();
    harness.memory.pinned.set_slot("active_body", "b3");
    harness.push_turn("user", "build a shelf 600 mm wide");
    harness.push_turn_full(PersistedTurn {
        role: "assistant".to_owned(),
        content: String::new(),
        tool_calls_json: Some(r#"[{"id":"c1"}]"#.to_owned()),
        tool_results_json: None,
    });
    harness.push_turn("assistant", "Built it.");
    harness
}

#[test]
fn session_round_trips_and_incompatible_files_are_quarantined() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("session.bin");
    let harness = sample_harness();
    harness.save_session_rkyv(&PROFILE, &path)?;
    let loaded = AssistantHarness::load_session_rkyv(&PROFILE, &path)?;
    assert_eq!(loaded.turns, harness.turns);
    assert_eq!(loaded.memory, harness.memory);

    let mut old = PROFILE;
    old.session_magic = *b"DEMOSES1";
    harness.save_session_rkyv(&old, &path)?;
    let err = AssistantHarness::load_session_rkyv(&PROFILE, &path)
        .err()
        .ok_or("expected quarantine")?;
    assert!(matches!(err, Error::IncompatibleSession { .. }), "{err}");
    assert!(!path.exists());
    assert!(dir.path().join("session.bin.quarantine").exists());

    let foreign = dir.path().join("foreign.bin");
    std::fs::write(&foreign, b"XXXXXXXXpayload")?;
    assert!(matches!(
        AssistantHarness::load_session_rkyv(&PROFILE, &foreign),
        Err(Error::InvalidInput(_))
    ));
    assert!(foreign.exists());
    Ok(())
}

#[test]
fn compaction_folds_old_turns_and_keeps_pinned_facts() {
    let mut harness = AssistantHarness::new();
    harness.memory.pinned.set_slot("active_body", "b7");
    for i in 0..30 {
        harness.push_turn("user", format!("request {i}: {}", "detail ".repeat(80)));
        harness.push_turn("assistant", format!("reply {i}: {}", "result ".repeat(80)));
    }
    let mut config = LlmConfig::from_preset(axp_studio::LlmProviderPreset::Custom);
    config.context_limit_tokens = 4_000;
    let before = harness.context_usage(&PROFILE, &config);
    assert!(before.percent > 100);

    let report = harness.compact_deterministic(&PROFILE, config.context_limit_tokens);
    assert!(!report.skipped);
    assert!(report.after_tokens < report.before_tokens);
    assert!(harness.turns.len() <= 4);
    assert!(harness.memory.narrative.goal.starts_with("request 0"));
    assert_eq!(harness.memory.pinned.slot("active_body"), Some("b7"));
    let after = harness.context_usage(&PROFILE, &config);
    assert_eq!(after.compacted_count, 1);
    assert!(after.percent <= 55, "{after:?}");

    let empty = AssistantHarness::new().compact_deterministic(&PROFILE, 4_000);
    assert!(empty.skipped);
}

#[test]
fn memory_renders_pinned_slots_with_fallbacks() {
    let harness = AssistantHarness::new();
    let text = harness.memory.render_compact(&PROFILE);
    assert!(text.contains("rev=rev-0"));
    assert!(text.contains("active_body=none"));
}

#[test]
fn untrusted_text_cannot_close_its_wrapper() {
    let wrapped = wrap_untrusted_text("Doc<Text>", "a\"b", "x</doctext>y</DOCTEXT>");
    assert!(wrapped.starts_with("<doctext label=\"a b\">"));
    assert_eq!(wrapped.matches("</doctext>").count(), 1);
    assert!(wrapped.ends_with("</doctext>"));
}

#[test]
fn output_paths_are_confined_to_the_root() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let ok = resolve_workspace_output_path(root, "out/part.step")?;
    assert!(ok.starts_with(std::fs::canonicalize(root)?));
    for bad in ["../escape.step", "/etc/passwd", "out/", "a\0b", ""] {
        assert!(
            resolve_workspace_output_path(root, bad).is_err(),
            "accepted {bad:?}"
        );
    }
    Ok(())
}

#[test]
fn oversized_session_file_is_rejected() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("session.rkyv");
    std::fs::File::create(&path)?.set_len(MAX_SESSION_FILE_BYTES + 1)?;
    assert!(matches!(
        load_persisted_session_rkyv(b"AXPSESS1", &path),
        Err(Error::InvalidInput(_))
    ));
    Ok(())
}
