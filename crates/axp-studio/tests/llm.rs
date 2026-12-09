//! LLM client rounds, SSE streaming, error paths, connection tests, and config.

mod support;

use std::sync::atomic::AtomicBool;

use axp_studio::{
    AssistantStreamEvent, ChatClient, DefaultStatusLabels, Error, LlmConfig, LlmProviderPreset,
    MAX_CONFIG_FILE_BYTES, RoundOptions, test_connection, validate_base_url,
};
use serde_json::json;
use support::{Reply, TestResult, start_mock_llm, text_reply};

fn opts<'a>(
    cancel: &'a AtomicBool,
    events: Option<&'a tokio::sync::mpsc::UnboundedSender<AssistantStreamEvent>>,
) -> RoundOptions<'a> {
    RoundOptions {
        cancel,
        events,
        emit_token_deltas: true,
        labels: &DefaultStatusLabels,
    }
}

#[tokio::test]
async fn json_round_returns_reply_and_usage() -> TestResult {
    let mock = start_mock_llm(vec![text_reply("hello")], 200).await?;
    let config = mock.config();
    let client = ChatClient::new(&config)?;
    let cancel = AtomicBool::new(false);
    let completion = client
        .complete(
            &config,
            &[json!({"role": "user", "content": "hi"})],
            &[],
            opts(&cancel, None),
        )
        .await?;
    assert_eq!(
        completion.choices[0].message.content.as_deref(),
        Some("hello")
    );
    assert_eq!(completion.usage.map(|u| u.prompt_tokens), Some(50));
    let requests = mock.script.requests();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].get("stream").is_none());
    assert!(requests[0].get("tools").is_none());
    Ok(())
}

#[tokio::test]
async fn sse_round_streams_token_deltas() -> TestResult {
    let c1 = json!({"choices":[{"delta":{"content":"Hel"}}]});
    let c2 = json!({"choices":[{"delta":{"content":"lo"}}]});
    let body = format!("data: {c1}\n\ndata: {c2}\n\ndata: [DONE]\n\n");
    let mock = start_mock_llm(vec![Reply::Sse(body)], 200).await?;
    let config = mock.config();
    let client = ChatClient::new(&config)?;
    let cancel = AtomicBool::new(false);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let completion = client
        .complete(&config, &[], &[], opts(&cancel, Some(&tx)))
        .await?;
    assert_eq!(
        completion.choices[0].message.content.as_deref(),
        Some("Hello")
    );
    let mut deltas = String::new();
    while let Ok(ev) = rx.try_recv() {
        if let AssistantStreamEvent::TokenDelta { delta } = ev {
            deltas.push_str(&delta);
        }
    }
    assert_eq!(deltas, "Hello");
    assert_eq!(mock.script.requests()[0]["stream"], true);
    Ok(())
}

#[tokio::test]
async fn http_error_status_is_reported_with_body_preview() -> TestResult {
    let mock = start_mock_llm(vec![Reply::Status(500, "model crashed".to_owned())], 200).await?;
    let config = mock.config();
    let client = ChatClient::new(&config)?;
    let cancel = AtomicBool::new(false);
    let err = client
        .complete(&config, &[], &[], opts(&cancel, None))
        .await
        .err()
        .ok_or("expected an error")?;
    let text = err.to_string();
    assert!(matches!(err, Error::Llm(_)), "{text}");
    assert!(
        text.contains("500") && text.contains("model crashed"),
        "{text}"
    );
    Ok(())
}

#[tokio::test]
async fn sse_error_frame_fails_the_round() -> TestResult {
    let body = "data: {\"error\":{\"message\":\"overloaded\"}}\n\n".to_owned();
    let mock = start_mock_llm(vec![Reply::Sse(body)], 200).await?;
    let config = mock.config();
    let client = ChatClient::new(&config)?;
    let cancel = AtomicBool::new(false);
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let result = client
        .complete(&config, &[], &[], opts(&cancel, Some(&tx)))
        .await;
    assert!(matches!(result, Err(Error::Llm(_))));
    Ok(())
}

#[tokio::test]
async fn invalid_json_body_is_an_llm_error() -> TestResult {
    let mock = start_mock_llm(vec![Reply::Json(json!({"unexpected": true}))], 200).await?;
    let config = mock.config();
    let client = ChatClient::new(&config)?;
    let cancel = AtomicBool::new(false);
    let result = client
        .complete(&config, &[], &[], opts(&cancel, None))
        .await;
    assert!(matches!(result, Err(Error::Llm(_))));
    Ok(())
}

#[tokio::test]
async fn preset_cancel_flag_short_circuits() -> TestResult {
    let mock = start_mock_llm(vec![text_reply("never")], 200).await?;
    let config = mock.config();
    let client = ChatClient::new(&config)?;
    let cancel = AtomicBool::new(true);
    let result = client
        .complete(&config, &[], &[], opts(&cancel, None))
        .await;
    assert!(matches!(result, Err(Error::Cancelled)));
    assert!(mock.script.requests().is_empty());
    Ok(())
}

#[tokio::test]
async fn connection_test_counts_models() -> TestResult {
    let mock = start_mock_llm(Vec::new(), 200).await?;
    let result = test_connection(&mock.config()).await?;
    assert!(result.ok, "{}", result.message);
    assert_eq!(result.models_found, 2);
    Ok(())
}

#[tokio::test]
async fn connection_test_reports_auth_failure() -> TestResult {
    let mock = start_mock_llm(Vec::new(), 401).await?;
    let result = test_connection(&mock.config()).await?;
    assert!(!result.ok);
    assert_eq!(result.status_code, 401);
    Ok(())
}

#[tokio::test]
async fn connection_test_falls_back_to_ollama_tags_on_loopback_404() -> TestResult {
    let mock = start_mock_llm(Vec::new(), 404).await?;
    let result = test_connection(&mock.config()).await?;
    assert!(result.ok, "{}", result.message);
    assert_eq!(result.models_found, 1);
    Ok(())
}

#[test]
fn base_url_validation_rejects_unsafe_urls() {
    assert!(validate_base_url("http://127.0.0.1:8080/v1").is_ok());
    assert!(validate_base_url("https://api.openai.com/v1").is_ok());
    assert!(validate_base_url("ftp://example.com").is_err());
    assert!(validate_base_url("http://user:pw@127.0.0.1/v1").is_err());
    assert!(validate_base_url("not a url").is_err());
}

#[test]
fn env_lookup_overrides_and_never_persists_env_key() -> TestResult {
    let config = LlmConfig::from_env_lookup("STUDIO", |key| match key {
        "STUDIO_LLM_BASE_URL" => Some("http://127.0.0.1:9/v1".to_owned()),
        "STUDIO_LLM_MODEL" => Some("m1".to_owned()),
        "STUDIO_LLM_API_KEY" => Some("secret-key".to_owned()),
        "STUDIO_LLM_ALLOW_CAMERA_CONTROL" => Some("false".to_owned()),
        _ => None,
    });
    assert_eq!(config.base_url, "http://127.0.0.1:9/v1");
    assert_eq!(config.model, "m1");
    assert_eq!(config.bearer_token(), Some("secret-key"));
    assert!(!config.allow_camera_control);

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("llm.json");
    config.save_to_disk(&path)?;
    let raw = std::fs::read_to_string(&path)?;
    assert!(!raw.contains("secret-key"), "env key leaked to disk: {raw}");
    let loaded = LlmConfig::load_from_disk(&path)?;
    assert_eq!(loaded.model, "m1");
    Ok(())
}

#[test]
fn legacy_context_window_field_is_accepted() -> TestResult {
    let mut value = serde_json::to_value(LlmConfig::from_preset(LlmProviderPreset::OllamaLocal))?;
    let obj = value.as_object_mut().ok_or("config is not an object")?;
    obj.remove("context_limit_tokens");
    obj.remove("max_tool_rounds");
    obj.insert("context_window_tokens".to_owned(), json!(4096));
    let config: LlmConfig = serde_json::from_value(value)?;
    assert_eq!(config.context_limit_tokens, 4096);
    assert!(config.max_tool_rounds > 0);
    Ok(())
}

#[test]
fn oversized_config_file_is_rejected() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("llm.json");
    std::fs::File::create(&path)?.set_len(MAX_CONFIG_FILE_BYTES + 1)?;
    assert!(matches!(
        LlmConfig::load_from_disk(&path),
        Err(Error::InvalidInput(_))
    ));
    Ok(())
}
