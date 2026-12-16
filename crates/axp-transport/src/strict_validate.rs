#![allow(dead_code)]

//! Table-driven strict RFC 0010 §4 raw JSON and query parameter validator.
//!
//! Validates incoming JSON-RPC `params` and HTTP `job/attach` / `state/subscribe`
//! query/body payloads before typed `serde_json::from_value` deserialization,
//! ensuring unknown fields, `1.x` removed fields, out-of-range integers, unknown
//! enum values, and non-strict capability strings fail closed with structured
//! JSON Pointer `field_path` and `reason` metadata.

use axp_core::CapabilitySet;
use axp_proto::{Capability, MAX_SAFE_INTEGER};

use crate::error::TransportError;

/// Structured error produced by strict `1.x` wire validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StrictValidationError {
    pub field_path: String,
    pub reason: &'static str,
    pub message: String,
    pub supported_versions: Option<Vec<String>>,
}

impl StrictValidationError {
    fn new(field_path: String, reason: &'static str, message: impl Into<String>) -> Self {
        Self {
            field_path,
            reason,
            message: message.into(),
            supported_versions: None,
        }
    }

    fn with_supported_versions(mut self, versions: Option<&[String]>) -> Self {
        self.supported_versions = versions.map(|v| v.to_vec());
        self
    }
}

impl std::fmt::Display for StrictValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for StrictValidationError {}

impl From<StrictValidationError> for TransportError {
    fn from(err: StrictValidationError) -> Self {
        Self::StrictValidation {
            field_path: err.field_path,
            reason: err.reason,
            message: err.message,
            supported_versions: err.supported_versions,
        }
    }
}

/// Format an RFC 6901 JSON Pointer from unescaped path segments.
///
/// Escapes `~` as `~0` and `/` as `~1`. An empty slice returns `""`.
pub(crate) fn json_pointer(segments: &[&str]) -> String {
    if segments.is_empty() {
        return String::new();
    }
    let total_len: usize = segments.iter().map(|s| s.len() + 1).sum();
    let mut out = String::with_capacity(total_len);
    for seg in segments {
        out.push('/');
        if seg.contains('~') || seg.contains('/') {
            for ch in seg.chars() {
                match ch {
                    '~' => out.push_str("~0"),
                    '/' => out.push_str("~1"),
                    _ => out.push(ch),
                }
            }
        } else {
            out.push_str(seg);
        }
    }
    out
}

/// Validate that `val` is a non-negative integer in `0..=MAX_SAFE_INTEGER`.
pub(crate) fn check_safe_u64(
    val: &serde_json::Value,
    path: &[&str],
) -> Result<(), StrictValidationError> {
    let fp = json_pointer(path);
    if let Some(n) = val.as_u64() {
        if n <= MAX_SAFE_INTEGER {
            return Ok(());
        }
        return Err(StrictValidationError::new(
            fp.clone(),
            "integer_out_of_range",
            format!("integer at `{fp}` exceeds MAX_SAFE_INTEGER ({MAX_SAFE_INTEGER})"),
        ));
    }
    if val.as_i64().is_some() {
        return Err(StrictValidationError::new(
            fp.clone(),
            "integer_out_of_range",
            format!("integer at `{fp}` must be >= 0"),
        ));
    }
    if let Some(num) = val.as_number() {
        let s = num.to_string();
        let digits = s.strip_prefix('-').unwrap_or(&s);
        let is_pure_integer = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
        if is_pure_integer
            || num.as_f64().is_some_and(|f| {
                f.is_finite()
                    && f.fract() == 0.0
                    && !(0.0..=(axp_proto::MAX_SAFE_INTEGER as f64)).contains(&f)
            })
        {
            return Err(StrictValidationError::new(
                fp.clone(),
                "integer_out_of_range",
                format!("integer at `{fp}` is out of safe range 0..={MAX_SAFE_INTEGER}"),
            ));
        }
        return Err(StrictValidationError::new(
            fp.clone(),
            "invalid_type",
            format!("expected integer at `{fp}`"),
        ));
    }
    Err(StrictValidationError::new(
        fp.clone(),
        "invalid_type",
        format!("expected integer at `{fp}`"),
    ))
}

fn check_safe_u64_query_str(raw: &str, key: &str) -> Result<(), StrictValidationError> {
    let fp = json_pointer(&[key]);
    if let Ok(n) = raw.parse::<u64>() {
        if n <= MAX_SAFE_INTEGER {
            return Ok(());
        }
        return Err(StrictValidationError::new(
            fp.clone(),
            "integer_out_of_range",
            format!("integer at `{fp}` exceeds MAX_SAFE_INTEGER ({MAX_SAFE_INTEGER})"),
        ));
    }
    let digits = raw.strip_prefix('-').unwrap_or(raw);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(StrictValidationError::new(
            fp.clone(),
            "integer_out_of_range",
            format!("integer at `{fp}` is out of safe range 0..={MAX_SAFE_INTEGER}"),
        ));
    }
    Err(StrictValidationError::new(
        fp.clone(),
        "invalid_type",
        format!("expected integer at `{fp}`"),
    ))
}

fn is_extension_key(key: &str) -> bool {
    key.starts_with("x-")
}

fn validate_allowed_object_keys(
    obj: &serde_json::Map<String, serde_json::Value>,
    prefix: &[&str],
    allowed: &[&str],
) -> Result<(), StrictValidationError> {
    for key in obj.keys() {
        if is_extension_key(key) || allowed.contains(&key.as_str()) {
            continue;
        }
        let mut path = Vec::with_capacity(prefix.len() + 1);
        path.extend_from_slice(prefix);
        path.push(key.as_str());
        return Err(StrictValidationError::new(
            json_pointer(&path),
            "unknown_field",
            format!("unknown field `{key}`"),
        ));
    }
    Ok(())
}

fn validate_resource_ref_array(
    val: &serde_json::Value,
    field: &str,
) -> Result<(), StrictValidationError> {
    if val.is_null() {
        return Ok(());
    }
    let Some(arr) = val.as_array() else {
        return Err(StrictValidationError::new(
            json_pointer(&[field]),
            "invalid_type",
            format!("expected array at `{}`", json_pointer(&[field])),
        ));
    };
    for (idx, item) in arr.iter().enumerate() {
        let idx_str = idx.to_string();
        let Some(obj) = item.as_object() else {
            return Err(StrictValidationError::new(
                json_pointer(&[field, &idx_str]),
                "invalid_type",
                format!("expected object at `{}`", json_pointer(&[field, &idx_str])),
            ));
        };
        validate_allowed_object_keys(obj, &[field, &idx_str], &["host", "kind", "id"])?;
    }
    Ok(())
}

fn validate_resource_ref_object(
    val: &serde_json::Value,
    field: &str,
) -> Result<(), StrictValidationError> {
    if val.is_null() {
        return Ok(());
    }
    let Some(obj) = val.as_object() else {
        return Err(StrictValidationError::new(
            json_pointer(&[field]),
            "invalid_type",
            format!("expected object at `{}`", json_pointer(&[field])),
        ));
    };
    validate_allowed_object_keys(obj, &[field], &["host", "kind", "id"])
}

fn validate_strict_capabilities(
    val: &serde_json::Value,
    field: &str,
) -> Result<(), StrictValidationError> {
    if val.is_null() {
        return Ok(());
    }
    let Some(arr) = val.as_array() else {
        return Err(StrictValidationError::new(
            json_pointer(&[field]),
            "invalid_type",
            format!("expected array at `{}`", json_pointer(&[field])),
        ));
    };
    let mut wire = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let Some(s) = item.as_str() else {
            let idx_str = idx.to_string();
            return Err(StrictValidationError::new(
                json_pointer(&[field, &idx_str]),
                "invalid_type",
                format!("expected string at `{}`", json_pointer(&[field, &idx_str])),
            ));
        };
        wire.push(Capability(s.to_owned()));
    }
    let base_path = json_pointer(&[field]);
    if let Err(err) = CapabilitySet::from_wire_strict_indexed(&wire, &base_path) {
        return match err {
            axp_core::Error::UnknownGrant { grant, field_path } => Err(StrictValidationError::new(
                field_path.unwrap_or(base_path),
                "unknown_grant",
                format!("unknown capability grant `{grant}`"),
            )),
            axp_core::Error::InvalidGrant {
                grant,
                reason,
                field_path,
            } => Err(StrictValidationError::new(
                field_path.unwrap_or(base_path),
                "invalid_grant",
                format!("invalid capability grant `{grant}`: {reason}"),
            )),
            other => Err(StrictValidationError::new(
                base_path,
                "invalid_grant",
                other.to_string(),
            )),
        };
    }
    Ok(())
}

fn validate_string_enum(
    val: &serde_json::Value,
    field: &str,
    allowed: &[&str],
) -> Result<(), StrictValidationError> {
    if val.is_null() {
        return Ok(());
    }
    let fp = json_pointer(&[field]);
    let Some(s) = val.as_str() else {
        return Err(StrictValidationError::new(
            fp.clone(),
            "invalid_type",
            format!("expected string at `{fp}`"),
        ));
    };
    if !allowed.contains(&s) {
        return Err(StrictValidationError::new(
            fp,
            "unknown_value",
            format!("unknown value `{s}` for `{field}`"),
        ));
    }
    Ok(())
}

fn validate_session_open(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), StrictValidationError> {
    const ALLOWED: &[&str] = &[
        "protocol_version",
        "sandbox_tier",
        "capabilities",
        "resources",
        "profiles",
        "required_profiles",
        "required_guarantees",
    ];
    for key in obj.keys() {
        if key == "workspace" || key == "features" {
            return Err(StrictValidationError::new(
                json_pointer(&[key]),
                "version_field_mismatch",
                format!("field `{key}` is not supported in protocol_version 1.x"),
            ));
        }
        if is_extension_key(key) || ALLOWED.contains(&key.as_str()) {
            continue;
        }
        return Err(StrictValidationError::new(
            json_pointer(&[key]),
            "unknown_field",
            format!("unknown field `{key}`"),
        ));
    }
    if let Some(tier) = obj.get("sandbox_tier") {
        validate_string_enum(
            tier,
            "sandbox_tier",
            &["kernel-lsm", "process-token", "container", "dev-none"],
        )?;
    }
    if let Some(resources) = obj.get("resources") {
        validate_resource_ref_array(resources, "resources")?;
    }
    if let Some(capabilities) = obj.get("capabilities") {
        validate_strict_capabilities(capabilities, "capabilities")?;
    }
    Ok(())
}

fn validate_job_start(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), StrictValidationError> {
    const COMMON: &[&str] = &[
        "session_id",
        "cap_token",
        "kind",
        "cwd",
        "capabilities",
        "idempotency_key",
        "dry_run",
        "expected_revision",
        "wait_ms",
    ];
    let kind_specific: &[&str] = match obj.get("kind") {
        Some(kind_val) => {
            let Some(kind_str) = kind_val.as_str() else {
                return Err(StrictValidationError::new(
                    json_pointer(&["kind"]),
                    "invalid_type",
                    "expected string at `/kind`",
                ));
            };
            match kind_str {
                "command" => &["command"],
                "code" => &["code", "lang"],
                "capability" => &["name", "params"],
                other => {
                    return Err(StrictValidationError::new(
                        json_pointer(&["kind"]),
                        "unknown_value",
                        format!("unknown job kind `{other}`"),
                    ));
                }
            }
        }
        None => &[],
    };
    for key in obj.keys() {
        if is_extension_key(key)
            || COMMON.contains(&key.as_str())
            || kind_specific.contains(&key.as_str())
        {
            continue;
        }
        return Err(StrictValidationError::new(
            json_pointer(&[key]),
            "unknown_field",
            format!("unknown field `{key}`"),
        ));
    }
    if let Some(wait_ms) = obj.get("wait_ms")
        && !wait_ms.is_null()
    {
        check_safe_u64(wait_ms, &["wait_ms"])?;
    }
    if let Some(capabilities) = obj.get("capabilities") {
        validate_strict_capabilities(capabilities, "capabilities")?;
    }
    Ok(())
}

fn validate_job_attach_ticket(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), StrictValidationError> {
    const COMMON: &[&str] = &["session_id", "cap_token", "kind"];
    let kind_specific: &[&str] = match obj.get("kind") {
        Some(kind_val) => {
            let Some(kind_str) = kind_val.as_str() else {
                return Err(StrictValidationError::new(
                    json_pointer(&["kind"]),
                    "invalid_type",
                    "expected string at `/kind`",
                ));
            };
            match kind_str {
                "job" => &["job_id"],
                "state_subscribe" => &["prefix"],
                "channel" => &["channel_id", "role"],
                other => {
                    return Err(StrictValidationError::new(
                        json_pointer(&["kind"]),
                        "unknown_value",
                        format!("unknown attach ticket target kind `{other}`"),
                    ));
                }
            }
        }
        None => &[],
    };
    for key in obj.keys() {
        if is_extension_key(key)
            || COMMON.contains(&key.as_str())
            || kind_specific.contains(&key.as_str())
        {
            continue;
        }
        return Err(StrictValidationError::new(
            json_pointer(&[key]),
            "unknown_field",
            format!("unknown field `{key}`"),
        ));
    }
    Ok(())
}

/// Validate raw JSON-RPC `params` under strict `1.x` rules (RFC 0010 §4).
pub(crate) fn validate_rpc_params_v1(
    method: &str,
    params: &serde_json::Value,
    supported_versions_for_open: Option<&[String]>,
) -> Result<(), StrictValidationError> {
    let empty_obj = serde_json::Map::new();
    let obj = if let Some(obj) = params.as_object() {
        obj
    } else if params.is_null()
        && matches!(
            method,
            "session.open"
                | "session.close"
                | "session.audit"
                | "axp.index"
                | "state.list"
                | "channel.list"
                | "environment.list"
        )
    {
        &empty_obj
    } else {
        let err = StrictValidationError::new(
            String::new(),
            "invalid_type",
            "params must be a JSON object",
        );
        return Err(if method == "session.open" {
            err.with_supported_versions(supported_versions_for_open)
        } else {
            err
        });
    };

    let res = match method {
        "session.open" => validate_session_open(obj),
        "session.delegate" => {
            validate_allowed_object_keys(
                obj,
                &[],
                &[
                    "session_id",
                    "cap_token",
                    "capabilities",
                    "ttl_secs",
                    "allow_in_process_providers",
                    "resources",
                ],
            )?;
            if let Some(ttl) = obj.get("ttl_secs")
                && !ttl.is_null()
            {
                check_safe_u64(ttl, &["ttl_secs"])?;
            }
            if let Some(resources) = obj.get("resources") {
                validate_resource_ref_array(resources, "resources")?;
            }
            if let Some(capabilities) = obj.get("capabilities") {
                validate_strict_capabilities(capabilities, "capabilities")?;
            }
            Ok(())
        }
        "session.close" | "session.audit" => {
            validate_allowed_object_keys(obj, &[], &["session_id", "cap_token"])
        }
        "axp.index" => {
            validate_allowed_object_keys(
                obj,
                &[],
                &[
                    "session_id",
                    "cap_token",
                    "namespace",
                    "query",
                    "limit",
                    "cursor",
                ],
            )?;
            if let Some(limit) = obj.get("limit")
                && !limit.is_null()
            {
                check_safe_u64(limit, &["limit"])?;
            }
            Ok(())
        }
        "axp.describe" => {
            validate_allowed_object_keys(obj, &[], &["session_id", "cap_token", "name"])
        }
        "axp.describe_batch" => {
            validate_allowed_object_keys(obj, &[], &["session_id", "cap_token", "names"])
        }
        "state.list" => {
            validate_allowed_object_keys(obj, &[], &["session_id", "cap_token", "prefix"])
        }
        "state.read" => validate_allowed_object_keys(obj, &[], &["session_id", "cap_token", "uri"]),
        "state.read_batch" => {
            validate_allowed_object_keys(obj, &[], &["session_id", "cap_token", "uris"])
        }
        "job.start" => validate_job_start(obj),
        "job.status" | "job.cancel" => {
            validate_allowed_object_keys(obj, &[], &["session_id", "cap_token", "job_id"])
        }
        "job.respond" => {
            validate_allowed_object_keys(
                obj,
                &[],
                &[
                    "session_id",
                    "cap_token",
                    "job_id",
                    "approval_id",
                    "decision",
                    "input",
                ],
            )?;
            if let Some(decision) = obj.get("decision") {
                validate_string_enum(decision, "decision", &["approve", "reject"])?;
            }
            Ok(())
        }
        "job.attach_ticket" => validate_job_attach_ticket(obj),
        "channel.open" => {
            validate_allowed_object_keys(
                obj,
                &[],
                &[
                    "session_id",
                    "cap_token",
                    "kind",
                    "resource",
                    "params",
                    "bindings",
                    "idempotency_key",
                ],
            )?;
            if let Some(resource) = obj.get("resource") {
                validate_resource_ref_object(resource, "resource")?;
            }
            Ok(())
        }
        "channel.status" | "channel.close" => {
            validate_allowed_object_keys(obj, &[], &["session_id", "cap_token", "channel_id"])
        }
        "channel.list" => {
            validate_allowed_object_keys(obj, &[], &["session_id", "cap_token", "kind"])
        }
        "channel.attach_ticket" => validate_allowed_object_keys(
            obj,
            &[],
            &["session_id", "cap_token", "channel_id", "role"],
        ),
        "lease.acquire" => {
            validate_allowed_object_keys(
                obj,
                &[],
                &[
                    "session_id",
                    "cap_token",
                    "channel_id",
                    "mode",
                    "ttl_ms",
                    "actor",
                    "note",
                ],
            )?;
            if let Some(ttl_ms) = obj.get("ttl_ms")
                && !ttl_ms.is_null()
            {
                check_safe_u64(ttl_ms, &["ttl_ms"])?;
            }
            Ok(())
        }
        "lease.renew" => {
            validate_allowed_object_keys(
                obj,
                &[],
                &["session_id", "cap_token", "lease_id", "ttl_ms"],
            )?;
            if let Some(ttl_ms) = obj.get("ttl_ms")
                && !ttl_ms.is_null()
            {
                check_safe_u64(ttl_ms, &["ttl_ms"])?;
            }
            Ok(())
        }
        "lease.release" => validate_allowed_object_keys(
            obj,
            &[],
            &["session_id", "cap_token", "lease_id", "restore"],
        ),
        "environment.create" => {
            validate_allowed_object_keys(
                obj,
                &[],
                &[
                    "session_id",
                    "cap_token",
                    "template",
                    "capabilities",
                    "required_guarantees",
                    "idempotency_key",
                ],
            )?;
            if let Some(capabilities) = obj.get("capabilities") {
                validate_strict_capabilities(capabilities, "capabilities")?;
            }
            Ok(())
        }
        "environment.status" => {
            validate_allowed_object_keys(
                obj,
                &[],
                &["session_id", "cap_token", "environment_id", "wait_ms"],
            )?;
            if let Some(wait_ms) = obj.get("wait_ms")
                && !wait_ms.is_null()
            {
                check_safe_u64(wait_ms, &["wait_ms"])?;
            }
            Ok(())
        }
        "environment.list" => validate_allowed_object_keys(obj, &[], &["session_id", "cap_token"]),
        "environment.remove" => {
            validate_allowed_object_keys(obj, &[], &["session_id", "cap_token", "environment_id"])
        }
        _ => Ok(()),
    };

    if method == "session.open" {
        res.map_err(|e| e.with_supported_versions(supported_versions_for_open))
    } else {
        res
    }
}

/// Validate `GET /job/attach` query parameters under strict `1.x` rules.
pub(crate) fn validate_job_attach_query_v1(
    pairs: &[(String, String)],
) -> Result<(), StrictValidationError> {
    const ALLOWED: &[&str] = &["session_id", "cap_token", "ticket", "job_id", "from_offset"];
    for (key, value) in pairs {
        if is_extension_key(key) {
            continue;
        }
        if !ALLOWED.contains(&key.as_str()) {
            return Err(StrictValidationError::new(
                json_pointer(&[key]),
                "unknown_field",
                format!("unknown query parameter `{key}`"),
            ));
        }
        if key == "from_offset" {
            check_safe_u64_query_str(value, "from_offset")?;
        }
    }
    Ok(())
}

/// Validate `POST /job/attach` JSON body under strict `1.x` rules.
pub(crate) fn validate_job_attach_body_v1(
    body: &serde_json::Value,
) -> Result<(), StrictValidationError> {
    let Some(obj) = body.as_object() else {
        return Err(StrictValidationError::new(
            String::new(),
            "invalid_type",
            "request body must be a JSON object",
        ));
    };
    validate_allowed_object_keys(
        obj,
        &[],
        &["session_id", "cap_token", "job_id", "from_offset"],
    )?;
    if let Some(from_offset) = obj.get("from_offset")
        && !from_offset.is_null()
    {
        check_safe_u64(from_offset, &["from_offset"])?;
    }
    Ok(())
}

/// Validate `GET /state/subscribe` query parameters under strict `1.x` rules.
pub(crate) fn validate_state_subscribe_query_v1(
    pairs: &[(String, String)],
) -> Result<(), StrictValidationError> {
    const ALLOWED: &[&str] = &["session_id", "cap_token", "ticket", "prefix", "from_seq"];
    for (key, value) in pairs {
        if is_extension_key(key) {
            continue;
        }
        if !ALLOWED.contains(&key.as_str()) {
            return Err(StrictValidationError::new(
                json_pointer(&[key]),
                "unknown_field",
                format!("unknown query parameter `{key}`"),
            ));
        }
        if key == "from_seq" {
            check_safe_u64_query_str(value, "from_seq")?;
        }
    }
    Ok(())
}

/// Validate `POST /state/subscribe` JSON body under strict `1.x` rules.
pub(crate) fn validate_state_subscribe_body_v1(
    body: &serde_json::Value,
) -> Result<(), StrictValidationError> {
    let Some(obj) = body.as_object() else {
        return Err(StrictValidationError::new(
            String::new(),
            "invalid_type",
            "request body must be a JSON object",
        ));
    };
    validate_allowed_object_keys(obj, &[], &["session_id", "cap_token", "prefix", "from_seq"])?;
    if let Some(from_seq) = obj.get("from_seq")
        && !from_seq.is_null()
    {
        check_safe_u64(from_seq, &["from_seq"])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_pointer_escapes_tilde_and_slash_per_rfc6901() {
        assert_eq!(json_pointer(&[]), "");
        assert_eq!(json_pointer(&["a/b", "c~d", "e~1/f"]), "/a~1b/c~0d/e~01~1f");
    }

    #[test]
    fn check_safe_u64_enforces_range_and_type() {
        assert!(check_safe_u64(&serde_json::json!(0), &["limit"]).is_ok());
        assert!(check_safe_u64(&serde_json::json!(MAX_SAFE_INTEGER), &["limit"]).is_ok());

        let above_safe: serde_json::Value =
            serde_json::from_str("9007199254740992").expect("parse MAX_SAFE_INTEGER + 1");
        let err = check_safe_u64(&above_safe, &["limit"]).expect_err("must reject 2^53");
        assert_eq!(err.reason, "integer_out_of_range");
        assert_eq!(err.field_path, "/limit");

        let huge_int: serde_json::Value =
            serde_json::from_str("99999999999999999999999").expect("parse > u64::MAX");
        let err = check_safe_u64(&huge_int, &["limit"]).expect_err("must reject > u64::MAX");
        assert_eq!(err.reason, "integer_out_of_range");
        assert_eq!(err.field_path, "/limit");

        let neg = check_safe_u64(&serde_json::json!(-1), &["limit"]).expect_err("must reject -1");
        assert_eq!(neg.reason, "integer_out_of_range");

        let frac =
            check_safe_u64(&serde_json::json!(1.5), &["limit"]).expect_err("must reject 1.5");
        assert_eq!(frac.reason, "invalid_type");

        let float_int =
            check_safe_u64(&serde_json::json!(1.0), &["limit"]).expect_err("must reject 1.0");
        assert_eq!(float_int.reason, "invalid_type");

        let sci_huge =
            check_safe_u64(&serde_json::json!(1e22), &["limit"]).expect_err("must reject 1e22");
        assert_eq!(sci_huge.reason, "integer_out_of_range");

        let str_val =
            check_safe_u64(&serde_json::json!("10"), &["limit"]).expect_err("must reject string");
        assert_eq!(str_val.reason, "invalid_type");
    }

    #[test]
    fn session_open_rejects_v0_1_fields_and_attaches_supported_versions() {
        let supported = vec!["1.0.0".to_owned()];

        for removed in ["workspace", "features"] {
            let params = serde_json::json!({
                "protocol_version": "1.0.0",
                removed: "val"
            });
            let err = validate_rpc_params_v1("session.open", &params, Some(&supported))
                .expect_err("removed field must fail");
            assert_eq!(err.reason, "version_field_mismatch");
            assert_eq!(err.field_path, format!("/{removed}"));
            assert_eq!(
                err.supported_versions.as_deref(),
                Some(supported.as_slice())
            );
        }

        let bad_tier = serde_json::json!({
            "protocol_version": "1.0.0",
            "sandbox_tier": "hypervisor"
        });
        let err = validate_rpc_params_v1("session.open", &bad_tier, Some(&supported))
            .expect_err("unknown sandbox_tier must fail");
        assert_eq!(err.reason, "unknown_value");
        assert_eq!(err.field_path, "/sandbox_tier");
        assert_eq!(
            err.supported_versions.as_deref(),
            Some(supported.as_slice())
        );

        let bad_resource = serde_json::json!({
            "protocol_version": "1.0.0",
            "resources": [{"kind": "workspace", "id": "/tmp", "extra": 1}]
        });
        let err = validate_rpc_params_v1("session.open", &bad_resource, Some(&supported))
            .expect_err("unknown resource field must fail");
        assert_eq!(err.reason, "unknown_field");
        assert_eq!(err.field_path, "/resources/0/extra");

        let ok = serde_json::json!({
            "protocol_version": "1.0.0",
            "sandbox_tier": "kernel-lsm",
            "capabilities": ["tool:read_file", "fs.read($workspace)"],
            "resources": [{"host": "local", "kind": "workspace", "id": "/tmp", "x-note": "ok"}],
            "x-client": "test"
        });
        assert!(validate_rpc_params_v1("session.open", &ok, Some(&supported)).is_ok());
    }

    #[test]
    fn capabilities_strict_distinguishes_unknown_and_invalid_grant_with_index() {
        let supported = vec!["1.0.0".to_owned()];

        let unknown = serde_json::json!({
            "protocol_version": "1.0.0",
            "capabilities": ["fs.read($workspace)", "read_file"]
        });
        let err = validate_rpc_params_v1("session.open", &unknown, Some(&supported))
            .expect_err("bare word must fail as unknown_grant");
        assert_eq!(err.reason, "unknown_grant");
        assert_eq!(err.field_path, "/capabilities/1");
        assert_eq!(
            err.supported_versions.as_deref(),
            Some(supported.as_slice())
        );

        let invalid = serde_json::json!({
            "protocol_version": "1.0.0",
            "capabilities": ["net.connect(https://example.com)"]
        });
        let err = validate_rpc_params_v1("session.open", &invalid, Some(&supported))
            .expect_err("invalid net.connect URL scheme must fail as invalid_grant");
        assert_eq!(err.reason, "invalid_grant");
        assert_eq!(err.field_path, "/capabilities/0");
    }

    #[test]
    fn job_start_validates_kind_and_exempts_capability_params() {
        let mismatch = serde_json::json!({
            "session_id": "s1",
            "cap_token": "t1",
            "kind": "command",
            "code": "print(1)"
        });
        let err = validate_rpc_params_v1("job.start", &mismatch, None)
            .expect_err("command kind must reject code field");
        assert_eq!(err.reason, "unknown_field");
        assert_eq!(err.field_path, "/code");

        let cap_job = serde_json::json!({
            "session_id": "s1",
            "cap_token": "t1",
            "kind": "capability",
            "name": "tool:custom",
            "params": {
                "arbitrary": 9007199254740992u64,
                "nested": { "anything": true }
            },
            "wait_ms": 1000,
            "x-trace": "abc"
        });
        assert!(validate_rpc_params_v1("job.start", &cap_job, None).is_ok());

        let bad_kind = serde_json::json!({
            "session_id": "s1",
            "cap_token": "t1",
            "kind": "shell"
        });
        let err = validate_rpc_params_v1("job.start", &bad_kind, None)
            .expect_err("unknown kind must fail");
        assert_eq!(err.reason, "unknown_value");
        assert_eq!(err.field_path, "/kind");
    }

    #[test]
    fn job_respond_exempts_input_and_validates_decision() {
        let ok = serde_json::json!({
            "session_id": "s1",
            "cap_token": "t1",
            "job_id": "j1",
            "approval_id": "a1",
            "decision": "approve",
            "input": { "custom_key": 9007199254740992u64 }
        });
        assert!(validate_rpc_params_v1("job.respond", &ok, None).is_ok());

        let bad = serde_json::json!({
            "session_id": "s1",
            "cap_token": "t1",
            "job_id": "j1",
            "approval_id": "a1",
            "decision": "maybe"
        });
        let err = validate_rpc_params_v1("job.respond", &bad, None)
            .expect_err("unknown decision must fail");
        assert_eq!(err.reason, "unknown_value");
        assert_eq!(err.field_path, "/decision");
    }

    #[test]
    fn job_attach_and_state_subscribe_reject_format_and_check_safe_integers() {
        let pairs = vec![
            ("job_id".to_owned(), "j1".to_owned()),
            ("format".to_owned(), "log".to_owned()),
        ];
        let err = validate_job_attach_query_v1(&pairs)
            .expect_err("format is not defined on 1.x job/attach");
        assert_eq!(err.reason, "unknown_field");
        assert_eq!(err.field_path, "/format");

        let body = serde_json::json!({
            "job_id": "j1",
            "format": "structured"
        });
        let err = validate_job_attach_body_v1(&body)
            .expect_err("format is not defined on 1.x POST job/attach");
        assert_eq!(err.reason, "unknown_field");
        assert_eq!(err.field_path, "/format");

        let ok_query = vec![
            ("ticket".to_owned(), "tk".to_owned()),
            ("job_id".to_owned(), "j1".to_owned()),
            ("from_offset".to_owned(), "42".to_owned()),
            ("x-client".to_owned(), "1".to_owned()),
        ];
        assert!(validate_job_attach_query_v1(&ok_query).is_ok());

        let bad_offset = vec![
            ("job_id".to_owned(), "j1".to_owned()),
            ("from_offset".to_owned(), "9007199254740992".to_owned()),
        ];
        let err = validate_job_attach_query_v1(&bad_offset)
            .expect_err("from_offset > MAX_SAFE_INTEGER must fail");
        assert_eq!(err.reason, "integer_out_of_range");
        assert_eq!(err.field_path, "/from_offset");

        let bad_seq = serde_json::json!({
            "prefix": "app/",
            "from_seq": -1
        });
        let err =
            validate_state_subscribe_body_v1(&bad_seq).expect_err("negative from_seq must fail");
        assert_eq!(err.reason, "integer_out_of_range");
        assert_eq!(err.field_path, "/from_seq");

        let ok_sub_query = vec![
            ("prefix".to_owned(), "app/".to_owned()),
            ("from_seq".to_owned(), "0".to_owned()),
            ("x-trace".to_owned(), "1".to_owned()),
        ];
        assert!(validate_state_subscribe_query_v1(&ok_sub_query).is_ok());
    }

    #[test]
    fn preview_methods_and_x_extensions_are_validated() {
        let lease_bad = serde_json::json!({
            "session_id": "s1",
            "channel_id": "c1",
            "mode": "exclusive",
            "ttl_ms": 9007199254740992u64
        });
        let err = validate_rpc_params_v1("lease.acquire", &lease_bad, None)
            .expect_err("ttl_ms > MAX_SAFE_INTEGER must fail");
        assert_eq!(err.reason, "integer_out_of_range");
        assert_eq!(err.field_path, "/ttl_ms");

        let env_bad_cap = serde_json::json!({
            "session_id": "s1",
            "template": "default",
            "capabilities": ["read_file"]
        });
        let err = validate_rpc_params_v1("environment.create", &env_bad_cap, None)
            .expect_err("environment.create must strictly validate capabilities");
        assert_eq!(err.reason, "unknown_grant");
        assert_eq!(err.field_path, "/capabilities/0");

        let channel_ok = serde_json::json!({
            "session_id": "s1",
            "kind": "terminal",
            "params": { "cols": 80, "rows": 24 },
            "x-vendor": { "anything": 1 }
        });
        assert!(validate_rpc_params_v1("channel.open", &channel_ok, None).is_ok());
    }
}
