//! What a refusal must look like.

use serde_json::Value;

use crate::ctx::Ctx;
use crate::http::{Reply, Rpc};
use crate::schemas::clip;

pub(crate) const INVALID_REQUEST: i64 = -32600;
pub(crate) const METHOD_NOT_FOUND: i64 = -32601;
pub(crate) const PARSE_ERROR: i64 = -32700;
pub(crate) const DENIED: i64 = -32002;
pub(crate) const NOT_IMPLEMENTED: i64 = -32003;
pub(crate) const UNAUTHORIZED: i64 = -32004;
pub(crate) const INVALID_PARAMS: i64 = -32602;

/// What a caller expects of an error object.
#[derive(Debug, Clone, Default)]
pub(crate) struct Want {
    /// `details.reason`. The catalog gives the code and the kind that go with it.
    pub reason: Option<String>,
    /// JSON-RPC code, when there is no reason.
    pub code: Option<i64>,
    /// `field_path`.
    pub path: Option<String>,
    /// `details.supported_versions` must list the versions of the server.
    pub versions: bool,
}

impl Want {
    pub(crate) fn reason(reason: &str) -> Self {
        Self {
            reason: Some(reason.to_owned()),
            ..Self::default()
        }
    }

    pub(crate) fn code(code: i64) -> Self {
        Self {
            code: Some(code),
            ..Self::default()
        }
    }

    pub(crate) fn path(mut self, path: &str) -> Self {
        self.path = Some(path.to_owned());
        self
    }

    pub(crate) fn versions(mut self) -> Self {
        self.versions = true;
        self
    }
}

impl Ctx<'_> {
    /// Check a JSON-RPC answer that must be an error.
    pub(crate) fn err(&self, rpc: &Rpc, want: &Want) -> Result<(), String> {
        if rpc.status != 200 {
            return Err(format!(
                "JSON-RPC errors travel in an HTTP 200 body, got HTTP {}: {}",
                rpc.status,
                clip(&rpc.body.to_string(), 200)
            ));
        }
        let err = rpc.error().ok_or_else(|| {
            format!(
                "expected an error, got {}",
                clip(&rpc.body.to_string(), 300)
            )
        })?;
        self.check_error(err, want)
    }

    /// Check an HTTP error answer of a route that is not JSON-RPC.
    ///
    /// The status comes from the JSON-RPC code of the body (RFC 0010 section 8).
    pub(crate) fn http_err(&self, reply: &Reply, want: &Want) -> Result<(), String> {
        let body = reply.json()?;
        let err = body.get("error").ok_or_else(|| {
            format!(
                "HTTP {}: the body has no error object: {body}",
                reply.status
            )
        })?;
        let code = err
            .get("code")
            .and_then(Value::as_i64)
            .ok_or_else(|| format!("the error has no integer code: {err}"))?;
        let expected = self.catalog.http_status(code);
        if reply.status != expected {
            return Err(format!(
                "code {code} must travel with HTTP {expected}, got HTTP {}",
                reply.status
            ));
        }
        self.check_error(err, want)
    }

    /// Check the error object itself: shape, reason, code, kind and path.
    pub(crate) fn check_error(&self, err: &Value, want: &Want) -> Result<(), String> {
        let code = err
            .get("code")
            .and_then(Value::as_i64)
            .ok_or_else(|| format!("the error has no integer code: {err}"))?;
        if err.get("message").and_then(Value::as_str).is_none() {
            return Err(format!("the error has no message: {err}"));
        }
        let data = err.get("data").filter(|d| !d.is_null());
        if let Some(data) = data {
            self.schemas
                .check("common.json", "#/$defs/error_detail", data)
                .map_err(|e| format!("error.data {e}"))?;
        }
        let reason = data
            .and_then(|d| d.get("details"))
            .and_then(|d| d.get("reason"))
            .and_then(Value::as_str);
        if let Some(found) = reason
            && self.catalog.reason(found).is_none()
        {
            return Err(format!(
                "details.reason `{found}` is not in schemas/v1.0/error-reasons.json: {err}"
            ));
        }

        if let Some(expected) = &want.reason {
            let entry = self.catalog.reason(expected).ok_or_else(|| {
                format!("the suite expects `{expected}`, which the catalog lacks")
            })?;
            if reason != Some(expected.as_str()) {
                return Err(format!(
                    "expected details.reason `{expected}`, got {reason:?}: {}",
                    clip(&err.to_string(), 300)
                ));
            }
            if let Some(expected_code) = entry.code
                && expected_code != code
            {
                return Err(format!(
                    "reason `{expected}` goes with code {expected_code}, got {code}"
                ));
            }
            let kind = data.and_then(|d| d.get("kind")).and_then(Value::as_str);
            if kind != Some(entry.kind.as_str()) {
                return Err(format!(
                    "reason `{expected}` goes with kind `{}`, got {kind:?}",
                    entry.kind
                ));
            }
        }
        if let Some(expected_code) = want.code
            && expected_code != code
        {
            return Err(format!(
                "expected error code {expected_code}, got {code}: {}",
                clip(&err.to_string(), 300)
            ));
        }
        if let Some(path) = &want.path {
            let found = data
                .and_then(|d| d.get("field_path"))
                .and_then(Value::as_str);
            if found != Some(path.as_str()) {
                return Err(format!("expected field_path `{path}`, got {found:?}"));
            }
        }
        if want.versions {
            let list = data
                .and_then(|d| d.get("details"))
                .and_then(|d| d.get("supported_versions"))
                .and_then(Value::as_array)
                .ok_or_else(|| "details.supported_versions is missing".to_owned())?;
            if list.is_empty() || list.iter().any(|v| v.as_str().is_none()) {
                return Err(format!(
                    "details.supported_versions must list version strings: {list:?}"
                ));
            }
        }
        Ok(())
    }

    /// Same as [`Self::err`], from the `error` object of a call to an authenticated method.
    pub(crate) async fn call_err(
        &self,
        s: &crate::ctx::Session,
        method: &str,
        extra: Value,
        want: &Want,
    ) -> Result<(), String> {
        let rpc = self.call(s, method, extra).await?;
        self.err(&rpc, want).map_err(|e| format!("{method}: {e}"))
    }
}

/// The `data.details` of an error object, if any.
pub(crate) fn details_of(err: &Value) -> Option<&Value> {
    err.get("data").and_then(|d| d.get("details"))
}

/// The `details.reason` of an error object, if any.
pub(crate) fn reason_of(err: &Value) -> Option<&str> {
    details_of(err)
        .and_then(|d| d.get("reason"))
        .and_then(Value::as_str)
}
