//! JSON-RPC 2.0 envelope types: request, response, and error.
//!
//! These types cover the wire format only — no business logic here.

use serde::{Deserialize, Serialize};

// ── Standard JSON-RPC error codes ─────────────────────────────────────────────

/// JSON-RPC 2.0 standard: Parse error (invalid JSON received).
pub const PARSE_ERROR: i64 = -32700;
/// JSON-RPC 2.0 standard: Invalid Request (JSON was valid but not a valid
/// Request object).
pub const INVALID_REQUEST: i64 = -32600;
/// JSON-RPC 2.0 standard: Method not found.
pub const METHOD_NOT_FOUND: i64 = -32601;
/// JSON-RPC 2.0 standard: Invalid params.
pub const INVALID_PARAMS: i64 = -32602;
/// JSON-RPC 2.0 standard: Internal error.
pub const INTERNAL_ERROR: i64 = -32603;

// ── AXP application-range error codes ─────────────────────────────────────────

/// AXP application error: resource not found (session, job, or capability).
pub const NOT_FOUND: i64 = -32001;
/// AXP application error: capability access denied.
pub const DENIED: i64 = -32002;
/// AXP application error: method or feature not yet implemented.
pub const NOT_IMPLEMENTED: i64 = -32003;
/// AXP application error: authentication/authorization failed (unknown session
/// or invalid capability token).
pub const UNAUTHORIZED: i64 = -32004;
/// AXP application error: optimistic-concurrency revision or state conflict.
pub const CONFLICT: i64 = -32005;

// ── JsonRpcRequest ─────────────────────────────────────────────────────────────

fn invalid_request(message: impl Into<String>) -> JsonRpcError {
    JsonRpcError {
        code: INVALID_REQUEST,
        message: message.into(),
        data: None,
    }
}

pub(crate) fn is_valid_id(id: &serde_json::Value) -> bool {
    matches!(
        id,
        serde_json::Value::Null | serde_json::Value::String(_) | serde_json::Value::Number(_)
    )
}

/// An inbound JSON-RPC 2.0 request object.
///
/// `id` and `params` default when absent so notifications and parameterless
/// requests decode cleanly while [`JsonRpcRequest::from_value`] enforces strict
/// JSON-RPC 2.0 envelope rules.
#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    /// The JSON-RPC protocol version string. Must be `"2.0"`.
    pub jsonrpc: String,

    /// Client-supplied correlation id. `None` when the field is absent
    /// (i.e. a notification; AXP does not use notifications but we accept
    /// them without crashing).
    #[serde(default)]
    pub id: Option<serde_json::Value>,

    /// The method name to dispatch.
    pub method: String,

    /// Method parameters. Defaults to JSON `null` when absent.
    #[serde(default)]
    pub params: serde_json::Value,
}

impl JsonRpcRequest {
    /// Validate and decode a parsed JSON [`serde_json::Value`] as a JSON-RPC 2.0
    /// request object.
    ///
    /// Returns `(id, JsonRpcError)` with [`INVALID_REQUEST`] when the envelope
    /// violates JSON-RPC 2.0 rules. Echoes a valid `id` (`null`, string, or
    /// number) or `null` when the `id` is absent or invalid.
    pub fn from_value(value: serde_json::Value) -> Result<Self, (serde_json::Value, JsonRpcError)> {
        let serde_json::Value::Object(mut obj) = value else {
            return Err((
                serde_json::Value::Null,
                invalid_request("request must be a JSON object"),
            ));
        };

        let id = match obj.remove("id") {
            None => None,
            Some(id) if is_valid_id(&id) => Some(id),
            Some(_) => {
                return Err((
                    serde_json::Value::Null,
                    invalid_request("request id must be a string, number, or null"),
                ));
            }
        };

        let jsonrpc = match obj.remove("jsonrpc") {
            Some(serde_json::Value::String(version)) if version == "2.0" => version,
            _ => {
                return Err((
                    id.unwrap_or(serde_json::Value::Null),
                    invalid_request("jsonrpc must be \"2.0\""),
                ));
            }
        };

        let method = match obj.remove("method") {
            Some(serde_json::Value::String(method)) => method,
            _ => {
                return Err((
                    id.unwrap_or(serde_json::Value::Null),
                    invalid_request("method must be a string"),
                ));
            }
        };

        let params = match obj.remove("params") {
            None => serde_json::Value::Null,
            Some(
                params @ (serde_json::Value::Object(_)
                | serde_json::Value::Array(_)
                | serde_json::Value::Null),
            ) => params,
            Some(_) => {
                return Err((
                    id.unwrap_or(serde_json::Value::Null),
                    invalid_request("params must be an object, array, or null"),
                ));
            }
        };

        Ok(Self {
            jsonrpc,
            id,
            method,
            params,
        })
    }
}

// ── JsonRpcError ───────────────────────────────────────────────────────────────

/// A JSON-RPC 2.0 error object, embedded in a `JsonRpcResponse` on failure.
#[derive(Debug, Serialize)]
pub struct JsonRpcError {
    /// Numeric error code. See the `PARSE_ERROR`, `METHOD_NOT_FOUND`, etc.
    /// constants in this module.
    pub code: i64,

    /// Human-readable error message.
    pub message: String,

    /// Optional structured additional data. Omitted from serialization when
    /// `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

// ── JsonRpcBody (private tagged-union) ────────────────────────────────────────

/// The success/failure body flattened into a [`JsonRpcResponse`].
#[derive(Debug, Serialize)]
#[serde(untagged)]
enum JsonRpcBody {
    /// Successful response — carries a `result` field.
    Success { result: serde_json::Value },
    /// Error response — carries an `error` field.
    Failure { error: JsonRpcError },
}

// ── JsonRpcResponse ────────────────────────────────────────────────────────────

/// An outbound JSON-RPC 2.0 response object.
///
/// The `jsonrpc` field is always `"2.0"`.  The `id` mirrors the request's id
/// (or `null` when the request had no id).  Exactly one of `result` or `error`
/// appears in the serialized form, enforced by the flattened `JsonRpcBody`.
#[derive(Debug, Serialize)]
pub struct JsonRpcResponse {
    /// Always `"2.0"`.
    pub jsonrpc: &'static str,

    /// Echoed correlation id from the request, or `null` for notifications /
    /// parse failures.
    pub id: serde_json::Value,

    /// Flattened — serializes as either `"result": ...` or `"error": {...}`.
    #[serde(flatten)]
    body: JsonRpcBody,
}

impl JsonRpcResponse {
    /// Build a success response carrying the given `result` value.
    pub fn success(id: serde_json::Value, result: serde_json::Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            body: JsonRpcBody::Success { result },
        }
    }

    /// Build an error response carrying the given [`JsonRpcError`].
    pub fn error(id: serde_json::Value, error: JsonRpcError) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            body: JsonRpcBody::Failure { error },
        }
    }
}

pub(crate) fn is_valid_raw_id(id: &serde_json::value::RawValue) -> bool {
    let s = id.get();
    s == "null"
        || s.starts_with('"')
        || s.as_bytes()
            .first()
            .is_some_and(|b| *b == b'-' || b.is_ascii_digit())
}

/// Serializer-agnostic borrowed JSON-RPC 2.0 request ID.
///
/// Avoids `serde_json::value::RawValue`'s private serializer token so both
/// `serde_json` and `--features sonic` (`sonic-rs`) emit identical JSON with
/// zero allocation for null, numeric, and unescaped string IDs.
pub(crate) enum BorrowedRpcId<'a> {
    Null,
    Int(i64),
    Uint(u64),
    Float(f64),
    Str(std::borrow::Cow<'a, str>),
}

impl<'a> BorrowedRpcId<'a> {
    pub(crate) fn from_raw(raw: Option<&'a serde_json::value::RawValue>) -> Self {
        let Some(raw) = raw else {
            return Self::Null;
        };
        let s = raw.get();
        if s == "null" {
            return Self::Null;
        }
        if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
            let inner = &s[1..s.len() - 1];
            if !inner.contains('\\') {
                return Self::Str(std::borrow::Cow::Borrowed(inner));
            }
            if let Ok(unescaped) = serde_json::from_str::<String>(s) {
                return Self::Str(std::borrow::Cow::Owned(unescaped));
            }
            return Self::Null;
        }
        if let Ok(u) = s.parse::<u64>() {
            return Self::Uint(u);
        }
        // `-0` reads as a float, as it does in a `Value`.
        if let Ok(i) = s.parse::<i64>()
            && i != 0
        {
            return Self::Int(i);
        }
        if let Ok(f) = s.parse::<f64>() {
            return Self::Float(f);
        }
        Self::Null
    }
}

impl Serialize for BorrowedRpcId<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Int(i) => serializer.serialize_i64(*i),
            Self::Uint(u) => serializer.serialize_u64(*u),
            Self::Float(f) => serializer.serialize_f64(*f),
            Self::Str(s) => serializer.serialize_str(s),
        }
    }
}

/// Zero-`Value` outbound JSON-RPC 2.0 success response borrowing the result.
#[derive(Serialize)]
pub(crate) struct JsonRpcSuccessResponse<'a, R: Serialize> {
    pub jsonrpc: &'static str,
    pub id: BorrowedRpcId<'a>,
    pub result: &'a R,
}

#[derive(Deserialize)]
struct RawJsonRpcEnvelope<'a> {
    #[serde(borrow, default)]
    jsonrpc: Option<&'a serde_json::value::RawValue>,
    #[serde(borrow, default)]
    id: Option<&'a serde_json::value::RawValue>,
    #[serde(borrow, default)]
    method: Option<&'a serde_json::value::RawValue>,
    #[serde(borrow, default)]
    params: Option<&'a serde_json::value::RawValue>,
}

pub(crate) struct ParsedRawRequest<'a> {
    pub id: Option<&'a serde_json::value::RawValue>,
    pub method: std::borrow::Cow<'a, str>,
    pub params: Option<&'a serde_json::value::RawValue>,
}

pub(crate) fn parse_raw_envelope(
    body: &[u8],
) -> Result<ParsedRawRequest<'_>, (serde_json::Value, JsonRpcError)> {
    if body.iter().find(|b| !b.is_ascii_whitespace()).copied() != Some(b'{') {
        return match serde_json::from_slice::<serde::de::IgnoredAny>(body) {
            Ok(_) => Err((
                serde_json::Value::Null,
                invalid_request("request must be a JSON object"),
            )),
            Err(e) => Err((
                serde_json::Value::Null,
                JsonRpcError {
                    code: PARSE_ERROR,
                    message: format!("parse error: {e}"),
                    data: None,
                },
            )),
        };
    }

    let env: RawJsonRpcEnvelope<'_> = match serde_json::from_slice(body) {
        Ok(env) => env,
        Err(e) => {
            if e.is_data()
                && let Ok(_) = serde_json::from_slice::<serde::de::IgnoredAny>(body)
            {
                return Err((
                    serde_json::Value::Null,
                    invalid_request(format!("invalid JSON-RPC request: {e}")),
                ));
            }
            return Err((
                serde_json::Value::Null,
                JsonRpcError {
                    code: PARSE_ERROR,
                    message: format!("parse error: {e}"),
                    data: None,
                },
            ));
        }
    };

    let id = match env.id {
        None => None,
        Some(id) if is_valid_raw_id(id) => Some(id),
        Some(_) => {
            return Err((
                serde_json::Value::Null,
                invalid_request("request id must be a string, number, or null"),
            ));
        }
    };

    let is_v2 = match env.jsonrpc {
        Some(raw) => {
            let s = raw.get();
            if s == "\"2.0\"" {
                true
            } else if s.starts_with('"') && s.contains('\\') {
                serde_json::from_str::<String>(s).is_ok_and(|v| v == "2.0")
            } else {
                false
            }
        }
        None => false,
    };
    let raw_id_to_value = |raw: Option<&serde_json::value::RawValue>| {
        raw.and_then(|r| serde_json::from_str::<serde_json::Value>(r.get()).ok())
            .unwrap_or(serde_json::Value::Null)
    };

    if !is_v2 {
        return Err((
            raw_id_to_value(id),
            invalid_request("jsonrpc must be \"2.0\""),
        ));
    }

    let method: std::borrow::Cow<'_, str> = match env.method {
        Some(raw) => {
            let s = raw.get();
            if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
                let inner = &s[1..s.len() - 1];
                if !inner.contains('\\') {
                    std::borrow::Cow::Borrowed(inner)
                } else {
                    match serde_json::from_str::<String>(s) {
                        Ok(m) => std::borrow::Cow::Owned(m),
                        Err(_) => {
                            return Err((
                                raw_id_to_value(id),
                                invalid_request("method must be a string"),
                            ));
                        }
                    }
                }
            } else {
                return Err((
                    raw_id_to_value(id),
                    invalid_request("method must be a string"),
                ));
            }
        }
        None => {
            return Err((
                raw_id_to_value(id),
                invalid_request("method must be a string"),
            ));
        }
    };

    let params = match env.params {
        None => None,
        Some(raw) => {
            let trimmed = raw.get().trim_start();
            match trimmed.as_bytes().first().copied() {
                Some(b'{') | Some(b'[') | Some(b'n') => Some(raw),
                _ => {
                    return Err((
                        raw_id_to_value(id),
                        invalid_request("params must be an object, array, or null"),
                    ));
                }
            }
        }
    };

    Ok(ParsedRawRequest { id, method, params })
}

// ── Tests ──────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn request_round_trip_full() {
        let raw = r#"{"jsonrpc":"2.0","id":1,"method":"axp.index","params":{}}"#;
        let req: JsonRpcRequest = serde_json::from_str(raw).unwrap();
        assert_eq!(req.jsonrpc, "2.0");
        assert_eq!(req.id, Some(json!(1)));
        assert_eq!(req.method, "axp.index");
        assert_eq!(req.params, json!({}));
    }

    #[test]
    fn request_defaults_applied_when_fields_absent() {
        // No `id` and no `params` — both should default gracefully.
        let raw = r#"{"jsonrpc":"2.0","method":"ping"}"#;
        let req: JsonRpcRequest = serde_json::from_str(raw).unwrap();
        assert_eq!(req.jsonrpc, "2.0");
        assert_eq!(req.id, None);
        assert_eq!(req.method, "ping");
        assert_eq!(req.params, serde_json::Value::Null);
    }

    #[test]
    fn from_value_rejects_non_object_json() {
        for value in [
            json!([]),
            json!(123),
            json!("ping"),
            json!(true),
            json!(null),
        ] {
            let (id, err) = JsonRpcRequest::from_value(value).unwrap_err();
            assert_eq!(id, serde_json::Value::Null);
            assert_eq!(err.code, INVALID_REQUEST);
        }
    }

    #[test]
    fn from_value_rejects_missing_or_wrong_jsonrpc() {
        for value in [
            json!({"id": "r1", "method": "ping"}),
            json!({"jsonrpc": "1.0", "id": "r1", "method": "ping"}),
            json!({"jsonrpc": 2.0, "id": "r1", "method": "ping"}),
            json!({"jsonrpc": null, "id": "r1", "method": "ping"}),
        ] {
            let (id, err) = JsonRpcRequest::from_value(value).unwrap_err();
            assert_eq!(id, json!("r1"));
            assert_eq!(err.code, INVALID_REQUEST);
        }
    }

    #[test]
    fn from_value_rejects_non_string_method() {
        for value in [
            json!({"jsonrpc": "2.0", "id": 7}),
            json!({"jsonrpc": "2.0", "id": 7, "method": 42}),
            json!({"jsonrpc": "2.0", "id": 7, "method": null}),
            json!({"jsonrpc": "2.0", "id": 7, "method": []}),
            json!({"jsonrpc": "2.0", "id": 7, "method": {}}),
        ] {
            let (id, err) = JsonRpcRequest::from_value(value).unwrap_err();
            assert_eq!(id, json!(7));
            assert_eq!(err.code, INVALID_REQUEST);
        }
    }

    #[test]
    fn from_value_rejects_invalid_id_types() {
        for bad_id in [json!(true), json!(false), json!([]), json!({})] {
            let (id, err) = JsonRpcRequest::from_value(json!({
                "jsonrpc": "2.0",
                "id": bad_id,
                "method": "ping"
            }))
            .unwrap_err();
            assert_eq!(id, serde_json::Value::Null);
            assert_eq!(err.code, INVALID_REQUEST);
        }
    }

    #[test]
    fn from_value_validates_params_and_defaults() {
        for bad_params in [json!(true), json!(42), json!("bad")] {
            let (id, err) = JsonRpcRequest::from_value(json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "ping",
                "params": bad_params
            }))
            .unwrap_err();
            assert_eq!(id, json!(3));
            assert_eq!(err.code, INVALID_REQUEST);
        }

        let req = JsonRpcRequest::from_value(json!({
            "jsonrpc": "2.0",
            "id": null,
            "method": "ping"
        }))
        .expect("null id without params");
        assert_eq!(req.id, Some(serde_json::Value::Null));
        assert_eq!(req.params, serde_json::Value::Null);

        let arr_req = JsonRpcRequest::from_value(json!({
            "jsonrpc": "2.0",
            "id": "a",
            "method": "ping",
            "params": [1, 2]
        }))
        .expect("array params");
        assert_eq!(arr_req.params, json!([1, 2]));
    }

    #[test]
    fn success_response_serializes_correctly() {
        let resp = JsonRpcResponse::success(json!(1), json!({"ok": true}));
        let s = serde_json::to_string(&resp).unwrap();
        assert!(
            s.contains(r#""jsonrpc":"2.0""#),
            "missing jsonrpc field: {s}"
        );
        assert!(s.contains(r#""result""#), "missing result field: {s}");
        assert!(
            !s.contains(r#""error""#),
            "must not contain error field: {s}"
        );
    }

    #[test]
    fn error_response_serializes_correctly() {
        let err = JsonRpcError {
            code: METHOD_NOT_FOUND,
            message: "method not found: foo".into(),
            data: None,
        };
        let resp = JsonRpcResponse::error(json!(42), err);
        let s = serde_json::to_string(&resp).unwrap();
        assert!(
            s.contains(r#""jsonrpc":"2.0""#),
            "missing jsonrpc field: {s}"
        );
        assert!(s.contains(r#""error""#), "missing error field: {s}");
        assert!(s.contains("-32601"), "missing code: {s}");
        assert!(
            !s.contains(r#""result""#),
            "must not contain result field: {s}"
        );
    }

    #[test]
    fn error_data_none_is_omitted() {
        let err = JsonRpcError {
            code: INTERNAL_ERROR,
            message: "boom".into(),
            data: None,
        };
        let s = serde_json::to_string(&err).unwrap();
        assert!(!s.contains("data"), "data:None should be omitted: {s}");
    }

    #[test]
    fn borrowed_rpc_id_serializes_natively_under_active_codec() {
        for (raw_str, expected_id) in [
            ("1", json!(1)),
            ("-7", json!(-7)),
            ("\"req-1\"", json!("req-1")),
            ("\"a\\\"b\"", json!("a\"b")),
            ("null", json!(null)),
        ] {
            let raw = serde_json::value::RawValue::from_string(raw_str.to_owned()).unwrap();
            let env = JsonRpcSuccessResponse {
                jsonrpc: "2.0",
                id: BorrowedRpcId::from_raw(Some(&raw)),
                result: &true,
            };
            let bytes = crate::codec::to_vec(&env).expect("serialize envelope");
            let parsed: serde_json::Value = serde_json::from_slice(&bytes).expect("valid json");
            assert_eq!(parsed["id"], expected_id, "for raw id {raw_str}");
            assert_eq!(parsed["result"], json!(true));
        }
    }
}
