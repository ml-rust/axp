//! Bring-your-own-key OpenAI-compatible LLM configuration, provider presets,
//! secret redaction, and SSRF-hardened endpoint validation.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use reqwest::Url;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::fsutil::{read_file_bounded, write_private_file_atomic};

/// Default maximum number of tool-calling rounds per chat turn.
pub const DEFAULT_MAX_TOOL_ROUNDS: usize = 8;

/// Default sampling temperature.
pub const DEFAULT_TEMPERATURE: f32 = 0.2;

/// Default context limit in tokens when a config file omits it.
pub const DEFAULT_CONTEXT_LIMIT_TOKENS: usize = 128_000;

/// TCP/TLS connect timeout for outbound LLM requests.
pub const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Total request timeout for [`crate::test_connection`] probes.
pub const HTTP_PROBE_TIMEOUT: Duration = Duration::from_secs(15);

/// Total request timeout for one `/chat/completions` round.
pub const HTTP_CHAT_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum response body size (8 MiB) accepted from an LLM endpoint.
/// Largest LLM config file [`LlmConfig::load_from_disk`] will read.
pub const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;

pub const MAX_LLM_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Known OpenAI-compatible endpoint preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmProviderPreset {
    /// Local Blazr inference server (`http://127.0.0.1:8080/v1`).
    BlazrLocal,
    /// Local Ollama daemon (`http://localhost:11434/v1`).
    OllamaLocal,
    /// Ollama Cloud (`https://ollama.com/v1`).
    OllamaCloud,
    /// OpenAI API (`https://api.openai.com/v1`).
    OpenAi,
    /// User-supplied OpenAI-compatible endpoint.
    Custom,
}

impl LlmProviderPreset {
    /// All presets in display order.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::BlazrLocal,
            Self::OllamaLocal,
            Self::OllamaCloud,
            Self::OpenAi,
            Self::Custom,
        ]
    }

    /// Human-readable display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::BlazrLocal => "Blazr (Local)",
            Self::OllamaLocal => "Ollama (Local)",
            Self::OllamaCloud => "Ollama Cloud",
            Self::OpenAi => "OpenAI",
            Self::Custom => "Custom",
        }
    }

    /// Default base URL.
    #[must_use]
    pub const fn default_base_url(self) -> &'static str {
        match self {
            Self::BlazrLocal | Self::Custom => "http://127.0.0.1:8080/v1",
            Self::OllamaLocal => "http://localhost:11434/v1",
            Self::OllamaCloud => "https://ollama.com/v1",
            Self::OpenAi => "https://api.openai.com/v1",
        }
    }

    /// Default model identifier.
    #[must_use]
    pub const fn default_model(self) -> &'static str {
        match self {
            Self::BlazrLocal | Self::Custom => "default",
            Self::OllamaLocal => "qwen2.5-coder:14b",
            Self::OllamaCloud => "deepseek-v4.1-flash:cloud",
            Self::OpenAi => "gpt-4o",
        }
    }

    /// Default context limit in tokens.
    #[must_use]
    pub const fn default_context_limit_tokens(self) -> usize {
        match self {
            Self::OllamaCloud | Self::OpenAi | Self::Custom => 128_000,
            Self::OllamaLocal | Self::BlazrLocal => 8_192,
        }
    }

    /// Detects a preset from a base URL, falling back to [`Self::Custom`].
    #[must_use]
    pub fn detect_from_url(base_url: &str) -> Self {
        let trimmed = base_url.trim().trim_end_matches('/');
        [
            Self::OllamaCloud,
            Self::OllamaLocal,
            Self::OpenAi,
            Self::BlazrLocal,
        ]
        .into_iter()
        .find(|preset| preset.default_base_url() == trimmed)
        .unwrap_or(Self::Custom)
    }
}

/// Secret string that always formats as `[REDACTED]`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RedactedSecret(String);

impl RedactedSecret {
    /// Wraps a secret.
    #[must_use]
    pub fn new(secret: impl Into<String>) -> Self {
        Self(secret.into())
    }

    /// Exposes the raw secret, for building an `Authorization` header only.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Returns `true` when the secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for RedactedSecret {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for RedactedSecret {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl fmt::Debug for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Returns `true` when `host` (no port) is `localhost`, `127.0.0.1`, or `::1`.
pub(crate) fn is_loopback_endpoint_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host == "[::1]"
        || host == "::1"
}

fn invalid(msg: String) -> Error {
    Error::InvalidInput(msg)
}

/// Validates and normalizes an OpenAI-compatible base URL.
///
/// Allows `https://` for any host and `http://` only for `localhost`,
/// `127.0.0.1`, and `[::1]`. Rejects empty or malformed URLs, URLs without a
/// host authority, embedded credentials, query strings, fragments, and
/// non-HTTP(S) schemes. A trailing `/` is removed.
///
/// # Errors
///
/// Returns [`Error::InvalidInput`] describing the first rule the URL breaks.
pub fn validate_base_url(url: &str) -> Result<Url> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(invalid("LLM base_url must not be empty".to_owned()));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|err| invalid(format!("malformed LLM base_url `{trimmed}`: {err}")))?;
    if parsed.cannot_be_a_base() {
        return Err(invalid(format!(
            "LLM base_url `{trimmed}` is missing a host authority"
        )));
    }
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(invalid(format!(
            "unsupported LLM base_url scheme `{scheme}`: only https:// (or loopback http://) is allowed"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(invalid(
            "LLM base_url must not contain embedded userinfo credentials".to_owned(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(invalid(
            "LLM base_url must not contain query parameters or fragments".to_owned(),
        ));
    }
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| invalid("LLM base_url is missing a valid host".to_owned()))?;
    if scheme == "http" && !is_loopback_endpoint_host(host) {
        return Err(invalid(format!(
            "insecure http:// base_url is only allowed for loopback hosts (localhost, 127.0.0.1, [::1]), got `{host}`"
        )));
    }

    let normalized = trimmed.trim_end_matches('/');
    if normalized.len() == trimmed.len() {
        return Ok(parsed);
    }
    Url::parse(normalized)
        .map_err(|err| invalid(format!("malformed LLM base_url `{trimmed}`: {err}")))
}

/// Joins `base_url` and `suffix` with exactly one `/` between them.
#[must_use]
pub fn join_endpoint(base_url: &Url, suffix: &str) -> String {
    let base = base_url.as_str().trim_end_matches('/');
    let rel = suffix.trim_start_matches('/');
    format!("{base}/{rel}")
}

const fn default_max_tool_rounds() -> usize {
    DEFAULT_MAX_TOOL_ROUNDS
}

const fn default_temperature() -> f32 {
    DEFAULT_TEMPERATURE
}

const fn default_context_limit_tokens() -> usize {
    DEFAULT_CONTEXT_LIMIT_TOKENS
}

const fn default_true() -> bool {
    true
}

/// Configuration for an OpenAI-compatible LLM endpoint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmConfig {
    /// Active provider preset.
    pub preset: LlmProviderPreset,
    /// API base URL, without `/chat/completions`.
    pub base_url: String,
    /// Optional bearer API key.
    pub api_key: Option<RedactedSecret>,
    /// Model name sent in the `model` field.
    pub model: String,
    /// Maximum tool-execution rounds before the turn fails.
    #[serde(default = "default_max_tool_rounds")]
    pub max_tool_rounds: usize,
    /// Sampling temperature.
    #[serde(default = "default_temperature")]
    pub temperature: f32,
    /// Context limit in tokens used for budget tracking and compaction.
    #[serde(
        default = "default_context_limit_tokens",
        alias = "context_window_tokens"
    )]
    pub context_limit_tokens: usize,
    /// Whether the assistant may call the studio's camera-control capability.
    #[serde(default = "default_true")]
    pub allow_camera_control: bool,
    /// `true` when `api_key` came from the environment; such keys are never saved.
    #[serde(skip)]
    pub api_key_from_env: bool,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self::from_preset(LlmProviderPreset::OllamaLocal)
    }
}

impl LlmConfig {
    /// Builds a configuration with the defaults of `preset`.
    #[must_use]
    pub fn from_preset(preset: LlmProviderPreset) -> Self {
        Self {
            preset,
            base_url: preset.default_base_url().to_owned(),
            api_key: None,
            model: preset.default_model().to_owned(),
            max_tool_rounds: DEFAULT_MAX_TOOL_ROUNDS,
            temperature: DEFAULT_TEMPERATURE,
            context_limit_tokens: preset.default_context_limit_tokens(),
            allow_camera_control: true,
            api_key_from_env: false,
        }
    }

    /// Builds a configuration from process environment variables.
    ///
    /// With `prefix = "CALIBR"` this reads `CALIBR_LLM_BASE_URL`,
    /// `CALIBR_LLM_MODEL`, `CALIBR_LLM_ALLOW_CAMERA_CONTROL`, and
    /// `CALIBR_LLM_API_KEY`. `OLLAMA_API_KEY` applies only to
    /// [`LlmProviderPreset::OllamaCloud`] and `OPENAI_API_KEY` only to
    /// [`LlmProviderPreset::OpenAi`].
    #[must_use]
    pub fn from_env(prefix: &str) -> Self {
        Self::from_env_lookup(prefix, |key| std::env::var(key).ok())
    }

    /// Builds a configuration using a custom environment lookup.
    #[must_use]
    pub fn from_env_lookup<F>(prefix: &str, mut lookup: F) -> Self
    where
        F: FnMut(&str) -> Option<String>,
    {
        let mut get = |name: &str| -> Option<String> {
            lookup(name).and_then(|raw| {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_owned())
                }
            })
        };
        let prefixed = |suffix: &str| format!("{prefix}_LLM_{suffix}");

        let env_url = get(&prefixed("BASE_URL"));
        let env_key = get(&prefixed("API_KEY"));
        let env_model = get(&prefixed("MODEL"));
        let allow_camera_control = get(&prefixed("ALLOW_CAMERA_CONTROL")).is_none_or(|raw| {
            !matches!(
                raw.to_ascii_lowercase().as_str(),
                "0" | "false" | "no" | "off"
            )
        });
        let ollama_key = get("OLLAMA_API_KEY");
        let openai_key = get("OPENAI_API_KEY");

        let preset = if let Some(url) = env_url.as_deref() {
            LlmProviderPreset::detect_from_url(url)
        } else if ollama_key.is_some() {
            LlmProviderPreset::OllamaCloud
        } else if openai_key.is_some() {
            LlmProviderPreset::OpenAi
        } else {
            LlmProviderPreset::OllamaLocal
        };

        let api_key = match preset {
            LlmProviderPreset::OllamaCloud => env_key.or(ollama_key),
            LlmProviderPreset::OpenAi => env_key.or(openai_key),
            LlmProviderPreset::OllamaLocal
            | LlmProviderPreset::BlazrLocal
            | LlmProviderPreset::Custom => env_key,
        }
        .map(RedactedSecret::new);

        Self {
            preset,
            base_url: env_url.unwrap_or_else(|| preset.default_base_url().to_owned()),
            api_key_from_env: api_key.is_some(),
            api_key,
            model: env_model.unwrap_or_else(|| preset.default_model().to_owned()),
            max_tool_rounds: DEFAULT_MAX_TOOL_ROUNDS,
            temperature: DEFAULT_TEMPERATURE,
            context_limit_tokens: preset.default_context_limit_tokens(),
            allow_camera_control,
        }
    }

    /// Returns the trimmed bearer token, if configured and non-empty.
    #[must_use]
    pub fn bearer_token(&self) -> Option<&str> {
        self.api_key
            .as_ref()
            .map(|secret| secret.expose().trim())
            .filter(|s| !s.is_empty())
    }

    /// Returns `~/.config/<app_dir>/<file_name>`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Filesystem`] when neither `HOME` nor `USERPROFILE` is set.
    pub fn default_config_path(app_dir: &str, file_name: &str) -> Result<PathBuf> {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .ok_or_else(|| {
                Error::Filesystem(
                    "could not resolve user home directory from HOME or USERPROFILE".to_owned(),
                )
            })?;
        Ok(PathBuf::from(home)
            .join(".config")
            .join(app_dir)
            .join(file_name))
    }

    /// Loads a JSON configuration file.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] when the file exceeds
    /// [`MAX_CONFIG_FILE_BYTES`] and [`Error::Filesystem`] when it cannot be
    /// read or parsed.
    pub fn load_from_disk(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let raw = read_file_bounded(path, MAX_CONFIG_FILE_BYTES)?;
        serde_json::from_slice(&raw).map_err(|err| {
            Error::Filesystem(format!(
                "failed to parse LLM config `{}`: {err}",
                path.display()
            ))
        })
    }

    /// Atomically saves this configuration as pretty JSON with owner-only permissions.
    ///
    /// API keys loaded from the environment are never written.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Filesystem`] when serialization or the write fails.
    pub fn save_to_disk(&self, path: impl AsRef<Path>) -> Result<()> {
        let mut to_save = self.clone();
        if to_save.api_key_from_env {
            to_save.api_key = None;
        }
        let encoded = serde_json::to_string_pretty(&to_save)
            .map_err(|err| Error::Filesystem(format!("failed to serialize LLM config: {err}")))?;
        write_private_file_atomic(path.as_ref(), encoded.as_bytes())
    }
}
