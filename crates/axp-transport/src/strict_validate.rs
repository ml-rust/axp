//! Table-driven strict RFC 0010 §4 raw JSON and query parameter validator.
//!
//! Validates incoming JSON-RPC `params` and HTTP `job/attach` / `state/subscribe`
//! query/body payloads before typed `serde_json::from_value` deserialization,
//! ensuring unknown fields, `1.x` removed fields, missing required fields,
//! out-of-range integers, unknown enum values, and non-strict capability strings
//! fail closed with structured JSON Pointer `field_path` and `reason` metadata.
//!
//! `METHODS` is the one source of the field list of every method. The published
//! request schemas in `schemas/v1.0/` must list the same fields. The borrowed reader
//! in `raw_params` reads the same table, so a field is never listed twice.
//!
//! A parsed `serde_json::Value` keeps the last of two equal names, so the repeated-name
//! check reads the request text. It walks the objects that `METHODS` defines and builds
//! no tree.

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::HashSet;
use std::fmt;

use axp_core::RuntimeCapability;
use axp_proto::MAX_SAFE_INTEGER;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use crate::error::{TransportError, reason};
use crate::raw_params::Key;

/// Structured error produced by strict `1.x` wire validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StrictValidationError {
    pub field_path: String,
    pub reason: &'static str,
    pub message: String,
    pub supported_versions: Option<Vec<String>>,
}

impl StrictValidationError {
    pub(crate) fn new(
        field_path: String,
        reason: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            field_path,
            reason,
            message: message.into(),
            supported_versions: None,
        }
    }

    /// A field that the schema leaves optional but this server needs, because it has no default.
    pub(crate) fn missing_without_default(field: &str) -> Self {
        Self::new(
            json_pointer(&[field]),
            reason::MISSING_FIELD,
            format!("missing {field}: the server has no default for it"),
        )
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

/// Check that `val` is an integer in `0..=MAX_SAFE_INTEGER`. `pointer` builds the field path and
/// runs only for an error.
fn check_safe_u64_at(
    val: &serde_json::Value,
    pointer: impl FnOnce() -> String,
) -> Result<(), StrictValidationError> {
    if val.as_u64().is_some_and(|n| n <= MAX_SAFE_INTEGER) {
        return Ok(());
    }
    let fp = pointer();
    if val.as_u64().is_some() {
        return Err(StrictValidationError::new(
            fp.clone(),
            reason::INTEGER_OUT_OF_RANGE,
            format!("integer at `{fp}` exceeds MAX_SAFE_INTEGER ({MAX_SAFE_INTEGER})"),
        ));
    }
    if val.as_i64().is_some() {
        return Err(StrictValidationError::new(
            fp.clone(),
            reason::INTEGER_OUT_OF_RANGE,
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
                reason::INTEGER_OUT_OF_RANGE,
                format!("integer at `{fp}` is out of safe range 0..={MAX_SAFE_INTEGER}"),
            ));
        }
        return Err(StrictValidationError::new(
            fp.clone(),
            reason::INVALID_TYPE,
            format!("expected integer at `{fp}`"),
        ));
    }
    Err(StrictValidationError::new(
        fp.clone(),
        reason::INVALID_TYPE,
        format!("expected integer at `{fp}`"),
    ))
}

fn check_safe_u64_query_str(raw: &str, key: &str) -> Result<(), StrictValidationError> {
    if raw.parse::<u64>().is_ok_and(|n| n <= MAX_SAFE_INTEGER) {
        return Ok(());
    }
    let fp = json_pointer(&[key]);
    if raw.parse::<u64>().is_ok() {
        return Err(StrictValidationError::new(
            fp.clone(),
            reason::INTEGER_OUT_OF_RANGE,
            format!("integer at `{fp}` exceeds MAX_SAFE_INTEGER ({MAX_SAFE_INTEGER})"),
        ));
    }
    let digits = raw.strip_prefix('-').unwrap_or(raw);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(StrictValidationError::new(
            fp.clone(),
            reason::INTEGER_OUT_OF_RANGE,
            format!("integer at `{fp}` is out of safe range 0..={MAX_SAFE_INTEGER}"),
        ));
    }
    Err(StrictValidationError::new(
        fp.clone(),
        reason::INVALID_TYPE,
        format!("expected integer at `{fp}`"),
    ))
}

pub(crate) fn is_extension_key(key: &str) -> bool {
    key.starts_with("x-")
}

// ── Field tables ───────────────────────────────────────────────────────────────

/// The JSON type that a field must have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ty {
    Str,
    Bool,
    SafeU64,
    StrArray,
    /// Array of capability grant strings, checked under the strict grant grammar.
    Grants,
    /// Array of resource references.
    Resources,
    /// One resource reference.
    Resource,
    /// String from a closed set.
    Enum(&'static [&'static str]),
    /// Object that maps names to arrays of strings.
    StrArrayMap,
    /// Any JSON value, `null` included. AXP does not define its content.
    Any,
}

/// One field of a request object.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Field {
    pub name: &'static str,
    pub ty: Ty,
    pub required: bool,
}

const fn opt(name: &'static str, ty: Ty) -> Field {
    Field {
        name,
        ty,
        required: false,
    }
}

const fn req(name: &'static str, ty: Ty) -> Field {
    Field {
        name,
        ty,
        required: true,
    }
}

/// Fields that only one value of `kind` defines.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct Variant {
    pub kind: &'static str,
    /// The `kind` belongs to a preview profile. The published schema leaves it out.
    pub preview: bool,
    pub fields: &'static [Field],
}

/// A method, or a route that takes a JSON body or query.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct MethodSpec {
    pub method: &'static str,
    /// The method belongs to a preview profile.
    pub preview: bool,
    pub fields: &'static [Field],
    /// Non-empty when `kind` selects the remaining fields.
    pub variants: &'static [Variant],
    /// Fields that an older version defines and `1.x` refuses.
    pub removed: &'static [&'static str],
    /// `params: null` stands for an empty object.
    pub null_params: bool,
}

const TIERS: &[&str] = &["kernel-lsm", "process-token", "container", "dev-none"];
const DECISIONS: &[&str] = &["approve", "reject"];
const ROLES: &[&str] = &["observe", "control"];

const SID: Field = req("session_id", Ty::Str);
const TOKEN: Field = req("cap_token", Ty::Str);
/// Credentials of a preview method. Its handler reports a missing one.
const SID_ANY: Field = opt("session_id", Ty::Any);
const TOKEN_ANY: Field = opt("cap_token", Ty::Any);

const RESOURCE_FIELDS: &[Field] = &[
    opt("host", Ty::Str),
    req("kind", Ty::Str),
    req("id", Ty::Str),
];

/// `job/attach`, as a POST body or a GET query.
const JOB_ATTACH: MethodSpec = MethodSpec {
    method: "job/attach",
    preview: false,
    fields: &[
        opt("session_id", Ty::Str),
        opt("cap_token", Ty::Str),
        opt("ticket", Ty::Str),
        req("job_id", Ty::Str),
        opt("from_offset", Ty::SafeU64),
    ],
    variants: &[],
    removed: &[],
    null_params: false,
};

/// `state/subscribe`, as a POST body or a GET query.
const STATE_SUBSCRIBE: MethodSpec = MethodSpec {
    method: "state/subscribe",
    preview: false,
    fields: &[
        opt("session_id", Ty::Str),
        opt("cap_token", Ty::Str),
        opt("ticket", Ty::Str),
        opt("prefix", Ty::Str),
        opt("from_seq", Ty::SafeU64),
    ],
    variants: &[],
    removed: &[],
    null_params: false,
};

/// Every method and route that `1.x` validates.
pub(crate) const METHODS: &[MethodSpec] = &[
    MethodSpec {
        method: "session.open",
        preview: false,
        fields: &[
            req("protocol_version", Ty::Str),
            opt("sandbox_tier", Ty::Enum(TIERS)),
            opt("capabilities", Ty::Grants),
            opt("resources", Ty::Resources),
            opt("profiles", Ty::StrArrayMap),
            opt("required_profiles", Ty::StrArray),
            opt("required_guarantees", Ty::StrArray),
        ],
        variants: &[],
        removed: &["workspace", "features"],
        null_params: true,
    },
    MethodSpec {
        method: "session.delegate",
        preview: false,
        fields: &[
            SID,
            TOKEN,
            opt("capabilities", Ty::Grants),
            opt("ttl_secs", Ty::SafeU64),
            opt("allow_in_process_providers", Ty::Bool),
            opt("resources", Ty::Resources),
        ],
        variants: &[],
        removed: &[],
        null_params: false,
    },
    MethodSpec {
        method: "session.close",
        preview: false,
        fields: &[SID, TOKEN],
        variants: &[],
        removed: &[],
        null_params: true,
    },
    MethodSpec {
        method: "session.audit",
        preview: false,
        fields: &[
            SID,
            TOKEN,
            opt("after_seq", Ty::SafeU64),
            opt("limit", Ty::SafeU64),
        ],
        variants: &[],
        removed: &[],
        null_params: true,
    },
    MethodSpec {
        method: "axp.index",
        preview: false,
        fields: &[
            SID,
            TOKEN,
            opt("namespace", Ty::Str),
            opt("query", Ty::Str),
            opt("limit", Ty::SafeU64),
            opt("cursor", Ty::Str),
        ],
        variants: &[],
        removed: &[],
        null_params: true,
    },
    MethodSpec {
        method: "axp.describe",
        preview: false,
        fields: &[SID, TOKEN, req("name", Ty::Str)],
        variants: &[],
        removed: &[],
        null_params: false,
    },
    MethodSpec {
        method: "axp.describe_batch",
        preview: false,
        fields: &[SID, TOKEN, req("names", Ty::StrArray)],
        variants: &[],
        removed: &[],
        null_params: false,
    },
    MethodSpec {
        method: "state.list",
        preview: false,
        fields: &[SID, TOKEN, opt("prefix", Ty::Str)],
        variants: &[],
        removed: &[],
        null_params: true,
    },
    MethodSpec {
        method: "state.read",
        preview: false,
        fields: &[SID, TOKEN, req("uri", Ty::Str)],
        variants: &[],
        removed: &[],
        null_params: false,
    },
    MethodSpec {
        method: "state.read_batch",
        preview: false,
        fields: &[SID, TOKEN, req("uris", Ty::StrArray)],
        variants: &[],
        removed: &[],
        null_params: false,
    },
    MethodSpec {
        method: "job.start",
        preview: false,
        fields: &[
            SID,
            TOKEN,
            req("kind", Ty::Str),
            opt("cwd", Ty::Str),
            opt("capabilities", Ty::Grants),
            opt("idempotency_key", Ty::Str),
            opt("dry_run", Ty::Bool),
            opt("expected_revision", Ty::Str),
            opt("wait_ms", Ty::SafeU64),
        ],
        variants: &[
            Variant {
                kind: "command",
                preview: false,
                fields: &[req("command", Ty::Str)],
            },
            Variant {
                kind: "code",
                preview: true,
                fields: &[req("code", Ty::Str), opt("lang", Ty::Str)],
            },
            Variant {
                kind: "capability",
                preview: false,
                fields: &[req("name", Ty::Str), req("params", Ty::Any)],
            },
        ],
        removed: &[],
        null_params: false,
    },
    MethodSpec {
        method: "job.status",
        preview: false,
        fields: &[SID, TOKEN, req("job_id", Ty::Str)],
        variants: &[],
        removed: &[],
        null_params: false,
    },
    MethodSpec {
        method: "job.cancel",
        preview: false,
        fields: &[SID, TOKEN, req("job_id", Ty::Str)],
        variants: &[],
        removed: &[],
        null_params: false,
    },
    MethodSpec {
        method: "job.respond",
        preview: false,
        fields: &[
            SID,
            TOKEN,
            req("job_id", Ty::Str),
            req("approval_id", Ty::Str),
            req("decision", Ty::Enum(DECISIONS)),
            opt("input", Ty::Any),
        ],
        variants: &[],
        removed: &[],
        null_params: false,
    },
    MethodSpec {
        method: "job.attach_ticket",
        preview: false,
        fields: &[SID, TOKEN, req("kind", Ty::Str)],
        variants: &[
            Variant {
                kind: "job",
                preview: false,
                fields: &[req("job_id", Ty::Str)],
            },
            Variant {
                kind: "state_subscribe",
                preview: false,
                fields: &[opt("prefix", Ty::Str)],
            },
            Variant {
                kind: "channel",
                preview: true,
                fields: &[req("channel_id", Ty::Str), req("role", Ty::Enum(ROLES))],
            },
        ],
        removed: &[],
        null_params: false,
    },
    JOB_ATTACH,
    STATE_SUBSCRIBE,
    MethodSpec {
        method: "channel.open",
        preview: true,
        fields: &[
            SID_ANY,
            TOKEN_ANY,
            opt("kind", Ty::Any),
            opt("resource", Ty::Resource),
            opt("params", Ty::Any),
            opt("bindings", Ty::Any),
            opt("idempotency_key", Ty::Any),
        ],
        variants: &[],
        removed: &[],
        null_params: false,
    },
    MethodSpec {
        method: "channel.status",
        preview: true,
        fields: &[SID_ANY, TOKEN_ANY, opt("channel_id", Ty::Any)],
        variants: &[],
        removed: &[],
        null_params: false,
    },
    MethodSpec {
        method: "channel.close",
        preview: true,
        fields: &[SID_ANY, TOKEN_ANY, opt("channel_id", Ty::Any)],
        variants: &[],
        removed: &[],
        null_params: false,
    },
    MethodSpec {
        method: "channel.list",
        preview: true,
        fields: &[SID_ANY, TOKEN_ANY, opt("kind", Ty::Any)],
        variants: &[],
        removed: &[],
        null_params: true,
    },
    MethodSpec {
        method: "channel.attach_ticket",
        preview: true,
        fields: &[
            SID_ANY,
            TOKEN_ANY,
            opt("channel_id", Ty::Any),
            opt("role", Ty::Any),
        ],
        variants: &[],
        removed: &[],
        null_params: false,
    },
    MethodSpec {
        method: "lease.acquire",
        preview: true,
        fields: &[
            SID_ANY,
            TOKEN_ANY,
            opt("channel_id", Ty::Any),
            opt("mode", Ty::Any),
            opt("ttl_ms", Ty::SafeU64),
            opt("actor", Ty::Any),
            opt("note", Ty::Any),
        ],
        variants: &[],
        removed: &[],
        null_params: false,
    },
    MethodSpec {
        method: "lease.renew",
        preview: true,
        fields: &[
            SID_ANY,
            TOKEN_ANY,
            opt("lease_id", Ty::Any),
            opt("ttl_ms", Ty::SafeU64),
        ],
        variants: &[],
        removed: &[],
        null_params: false,
    },
    MethodSpec {
        method: "lease.release",
        preview: true,
        fields: &[
            SID_ANY,
            TOKEN_ANY,
            opt("lease_id", Ty::Any),
            opt("restore", Ty::Any),
        ],
        variants: &[],
        removed: &[],
        null_params: false,
    },
    MethodSpec {
        method: "environment.create",
        preview: true,
        fields: &[
            SID_ANY,
            TOKEN_ANY,
            opt("template", Ty::Any),
            opt("capabilities", Ty::Grants),
            opt("required_guarantees", Ty::Any),
            opt("idempotency_key", Ty::Any),
        ],
        variants: &[],
        removed: &[],
        null_params: false,
    },
    MethodSpec {
        method: "environment.status",
        preview: true,
        fields: &[
            SID_ANY,
            TOKEN_ANY,
            opt("environment_id", Ty::Any),
            opt("wait_ms", Ty::SafeU64),
        ],
        variants: &[],
        removed: &[],
        null_params: false,
    },
    MethodSpec {
        method: "environment.list",
        preview: true,
        fields: &[SID_ANY, TOKEN_ANY],
        variants: &[],
        removed: &[],
        null_params: true,
    },
    MethodSpec {
        method: "environment.remove",
        preview: true,
        fields: &[SID_ANY, TOKEN_ANY, opt("environment_id", Ty::Any)],
        variants: &[],
        removed: &[],
        null_params: false,
    },
];

pub(crate) fn spec_for(method: &str) -> Option<&'static MethodSpec> {
    METHODS.iter().find(|spec| spec.method == method)
}

// ── Validation ─────────────────────────────────────────────────────────────────

/// A location in a request. It borrows its segments, so a valid request allocates no path.
#[derive(Clone, Copy)]
enum Path<'a> {
    Root,
    Key(&'a Path<'a>, &'a str),
    Index(&'a Path<'a>, usize),
}

impl Path<'_> {
    /// The RFC 6901 pointer to this location. Callers build it only for an error.
    fn pointer(&self) -> String {
        let mut out = String::new();
        self.write_pointer(&mut out);
        out
    }

    fn write_pointer(&self, out: &mut String) {
        match self {
            Path::Root => {}
            Path::Key(parent, key) => {
                parent.write_pointer(out);
                out.push_str(&json_pointer(&[*key]));
            }
            Path::Index(parent, idx) => {
                parent.write_pointer(out);
                out.push('/');
                out.push_str(&idx.to_string());
            }
        }
    }
}

fn wrong_type(path: &Path<'_>, expected: &str) -> StrictValidationError {
    let fp = path.pointer();
    StrictValidationError::new(
        fp.clone(),
        reason::INVALID_TYPE,
        format!("expected {expected} at `{fp}`"),
    )
}

fn missing(path: &Path<'_>) -> StrictValidationError {
    let fp = path.pointer();
    StrictValidationError::new(
        fp.clone(),
        reason::MISSING_FIELD,
        format!("missing required field at `{fp}`"),
    )
}

fn validate_strict_capabilities(val: &Value, path: &Path<'_>) -> Result<(), StrictValidationError> {
    let Some(arr) = val.as_array() else {
        return Err(wrong_type(path, "array"));
    };
    for (idx, item) in arr.iter().enumerate() {
        let Some(s) = item.as_str() else {
            return Err(wrong_type(&Path::Index(path, idx), "string"));
        };
        if let Err(err) = RuntimeCapability::parse_str_strict(s) {
            let item_path = Path::Index(path, idx).pointer();
            return Err(match err {
                axp_core::Error::UnknownGrant { grant, .. } => StrictValidationError::new(
                    item_path,
                    reason::UNKNOWN_GRANT,
                    format!("unknown capability grant `{grant}`"),
                ),
                axp_core::Error::InvalidGrant {
                    grant, reason: why, ..
                } => StrictValidationError::new(
                    item_path,
                    reason::INVALID_GRANT,
                    format!("invalid capability grant `{grant}`: {why}"),
                ),
                other => StrictValidationError::new(
                    path.pointer(),
                    reason::INVALID_GRANT,
                    other.to_string(),
                ),
            });
        }
    }
    Ok(())
}

fn validate_type(val: &Value, ty: Ty, path: &Path<'_>) -> Result<(), StrictValidationError> {
    match ty {
        Ty::Any => Ok(()),
        Ty::Str => val
            .is_string()
            .then_some(())
            .ok_or_else(|| wrong_type(path, "string")),
        Ty::Bool => val
            .is_boolean()
            .then_some(())
            .ok_or_else(|| wrong_type(path, "boolean")),
        Ty::SafeU64 => check_safe_u64_at(val, || path.pointer()),
        Ty::StrArray => {
            let Some(items) = val.as_array() else {
                return Err(wrong_type(path, "array"));
            };
            for (idx, item) in items.iter().enumerate() {
                if !item.is_string() {
                    return Err(wrong_type(&Path::Index(path, idx), "string"));
                }
            }
            Ok(())
        }
        Ty::Grants => validate_strict_capabilities(val, path),
        Ty::Resources => {
            let Some(items) = val.as_array() else {
                return Err(wrong_type(path, "array"));
            };
            for (idx, item) in items.iter().enumerate() {
                validate_type(item, Ty::Resource, &Path::Index(path, idx))?;
            }
            Ok(())
        }
        Ty::Resource => {
            let Some(obj) = val.as_object() else {
                return Err(wrong_type(path, "object"));
            };
            validate_object(obj, path, &[RESOURCE_FIELDS])
        }
        Ty::Enum(allowed) => {
            let Some(s) = val.as_str() else {
                return Err(wrong_type(path, "string"));
            };
            if allowed.contains(&s) {
                return Ok(());
            }
            let fp = path.pointer();
            Err(StrictValidationError::new(
                fp.clone(),
                reason::UNKNOWN_VALUE,
                format!("unknown value `{s}` at `{fp}`"),
            ))
        }
        Ty::StrArrayMap => {
            let Some(obj) = val.as_object() else {
                return Err(wrong_type(path, "object"));
            };
            for (name, members) in obj {
                validate_type(members, Ty::StrArray, &Path::Key(path, name))?;
            }
            Ok(())
        }
    }
}

/// Check one object against the fields of every group. A key that no group names
/// and that does not start with `x-` is an unknown field.
fn validate_object(
    obj: &Map<String, Value>,
    prefix: &Path<'_>,
    groups: &[&[Field]],
) -> Result<(), StrictValidationError> {
    let fields = || groups.iter().flat_map(|group| group.iter());
    for key in obj.keys() {
        if is_extension_key(key) || fields().any(|f| f.name == key.as_str()) {
            continue;
        }
        return Err(StrictValidationError::new(
            Path::Key(prefix, key).pointer(),
            reason::UNKNOWN_FIELD,
            format!("unknown field `{key}`"),
        ));
    }
    for field in fields() {
        let path = Path::Key(prefix, field.name);
        let present = obj
            .get(field.name)
            .filter(|v| field.ty == Ty::Any || !v.is_null());
        let Some(value) = present else {
            if field.required {
                return Err(missing(&path));
            }
            continue;
        };
        if field.required && field.ty == Ty::Str && value.as_str() == Some("") {
            return Err(missing(&path));
        }
        validate_type(value, field.ty, &path)?;
    }
    Ok(())
}

fn validate_method(
    spec: &MethodSpec,
    obj: &Map<String, Value>,
) -> Result<(), StrictValidationError> {
    for key in obj.keys() {
        if spec.removed.contains(&key.as_str()) {
            return Err(StrictValidationError::new(
                json_pointer(&[key]),
                reason::VERSION_FIELD_MISMATCH,
                format!("field `{key}` is not supported in protocol_version 1.x"),
            ));
        }
    }
    if spec.variants.is_empty() {
        return validate_object(obj, &Path::Root, &[spec.fields]);
    }
    let kind_path = Path::Key(&Path::Root, "kind");
    let kind = match obj.get("kind").filter(|v| !v.is_null()) {
        None => return Err(missing(&kind_path)),
        Some(v) => v.as_str().ok_or_else(|| wrong_type(&kind_path, "string"))?,
    };
    let Some(variant) = spec.variants.iter().find(|v| v.kind == kind) else {
        return Err(StrictValidationError::new(
            kind_path.pointer(),
            reason::UNKNOWN_VALUE,
            format!("unknown `kind` value `{kind}` for `{}`", spec.method),
        ));
    };
    validate_object(obj, &Path::Root, &[spec.fields, variant.fields])
}

// ── Repeated names ─────────────────────────────────────────────────────────────

/// What the scan expects at one place of a request. It reads the field tables, so the list
/// of objects that AXP defines exists once.
#[derive(Clone, Copy)]
enum Shape {
    /// The object of a method or route.
    Method(&'static MethodSpec),
    /// One resource reference.
    Resource,
    /// An array of resource references.
    Resources,
    /// An object that maps profile names to version lists.
    Names,
    /// A place that AXP does not define, or that another party owns: the `params` of a
    /// `capability` job, the `input` of an approval, the value of an `x-` field.
    Other,
}

impl Shape {
    fn of(ty: Ty) -> Self {
        match ty {
            Ty::Resource => Shape::Resource,
            Ty::Resources => Shape::Resources,
            Ty::StrArrayMap => Shape::Names,
            _ => Shape::Other,
        }
    }

    /// The shape of the member `name`. The check cannot rely on `kind`, because `kind` can
    /// be the repeated name, so a method looks in every variant.
    fn member(self, name: &str) -> Self {
        let field = match self {
            Shape::Method(spec) => spec
                .fields
                .iter()
                .chain(spec.variants.iter().flat_map(|variant| variant.fields))
                .find(|field| field.name == name),
            Shape::Resource => RESOURCE_FIELDS.iter().find(|field| field.name == name),
            _ => None,
        };
        field.map_or(Shape::Other, |field| Shape::of(field.ty))
    }

    /// The place holds an object whose names must be unique.
    fn is_object(self) -> bool {
        matches!(self, Shape::Method(_) | Shape::Resource | Shape::Names)
    }
}

/// Walks the text of one request and records the first repeated name. An error from the walk
/// stops it.
#[derive(Clone, Copy)]
struct Walk<'p> {
    shape: Shape,
    path: &'p Path<'p>,
    found: &'p Cell<Option<String>>,
}

impl<'de> DeserializeSeed<'de> for Walk<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        match self.shape {
            Shape::Other => deserializer.deserialize_ignored_any(IgnoredAny).map(|_| ()),
            _ => deserializer.deserialize_any(self),
        }
    }
}

impl<'de> Visitor<'de> for Walk<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let unique = self.shape.is_object();
        let mut seen: HashSet<Cow<'de, str>> = HashSet::new();
        while let Some(Key(name)) = map.next_key::<Key<'de>>()? {
            if unique && seen.contains(&*name) {
                self.found.set(Some(Path::Key(self.path, &name).pointer()));
                return Err(de::Error::custom("repeated name"));
            }
            let child = Path::Key(self.path, &name);
            map.next_value_seed(Walk {
                shape: self.shape.member(&name),
                path: &child,
                found: self.found,
            })?;
            if unique {
                seen.insert(name);
            }
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let element = if matches!(self.shape, Shape::Resources) {
            Shape::Resource
        } else {
            Shape::Other
        };
        let mut index = 0;
        loop {
            let child = Path::Index(self.path, index);
            let walk = Walk {
                shape: element,
                path: &child,
                found: self.found,
            };
            if seq.next_element_seed(walk)?.is_none() {
                return Ok(());
            }
            index += 1;
        }
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }
}

/// The JSON Pointer to the first name that `text` repeats inside an object that `shape`
/// defines. Text that does not parse gives `None`: the caller parsed it already, so the
/// text is whole.
fn first_repeat(shape: Shape, text: &[u8]) -> Option<String> {
    let found = Cell::new(None);
    let root = Path::Root;
    let walk = Walk {
        shape,
        path: &root,
        found: &found,
    };
    // An error here is a repeated name, which `found` holds.
    let _ = walk.deserialize(&mut serde_json::Deserializer::from_slice(text));
    found.take()
}

/// The first query name that appears twice. Names are decoded.
fn first_repeated_query(pairs: &[(String, String)]) -> Option<&str> {
    let mut seen = HashSet::with_capacity(pairs.len());
    pairs
        .iter()
        .map(|(name, _)| name.as_str())
        .find(|name| !seen.insert(*name))
}

fn repeated_field(pointer: String) -> StrictValidationError {
    StrictValidationError::new(
        pointer.clone(),
        reason::DUPLICATE_FIELD,
        format!("repeated field at `{pointer}`"),
    )
}

/// Refuse request text that names a field twice in an object that `spec` defines. `None`
/// stands for a request that the caller parsed already, which no longer holds a repeat.
fn check_repeats(
    spec: &'static MethodSpec,
    raw: Option<&[u8]>,
) -> Result<(), StrictValidationError> {
    match raw.and_then(|text| first_repeat(Shape::Method(spec), text)) {
        Some(pointer) => Err(repeated_field(pointer)),
        None => Ok(()),
    }
}

/// Validate the `params` of a JSON-RPC request under strict `1.x` rules (RFC 0010 §4).
/// `raw` is the text of `params`. The repeated-name check comes first among the field checks.
pub(crate) fn validate_rpc_request_v1(
    method: &str,
    params: &serde_json::Value,
    raw: Option<&[u8]>,
    supported_versions_for_open: Option<&[String]>,
) -> Result<(), StrictValidationError> {
    if let Some(spec) = spec_for(method)
        && let Err(err) = check_repeats(spec, raw)
    {
        return Err(if method == "session.open" {
            err.with_supported_versions(supported_versions_for_open)
        } else {
            err
        });
    }
    validate_rpc_params_v1(method, params, supported_versions_for_open)
}

/// Validate raw JSON-RPC `params` under strict `1.x` rules (RFC 0010 §4).
pub(crate) fn validate_rpc_params_v1(
    method: &str,
    params: &serde_json::Value,
    supported_versions_for_open: Option<&[String]>,
) -> Result<(), StrictValidationError> {
    let Some(spec) = spec_for(method) else {
        return Ok(());
    };
    let empty_obj = Map::new();
    let obj = if let Some(obj) = params.as_object() {
        obj
    } else if params.is_null() && spec.null_params {
        &empty_obj
    } else {
        let err = StrictValidationError::new(
            String::new(),
            reason::INVALID_TYPE,
            "params must be a JSON object",
        );
        return Err(if method == "session.open" {
            err.with_supported_versions(supported_versions_for_open)
        } else {
            err
        });
    };
    let res = validate_method(spec, obj);
    if method == "session.open" {
        res.map_err(|e| e.with_supported_versions(supported_versions_for_open))
    } else {
        res
    }
}

fn validate_query(
    pairs: &[(String, String)],
    spec: &MethodSpec,
) -> Result<(), StrictValidationError> {
    if let Some(name) = first_repeated_query(pairs) {
        return Err(repeated_field(json_pointer(&[name])));
    }
    for (key, value) in pairs {
        if is_extension_key(key) {
            continue;
        }
        let Some(field) = spec.fields.iter().find(|f| f.name == key.as_str()) else {
            return Err(StrictValidationError::new(
                json_pointer(&[key]),
                reason::UNKNOWN_FIELD,
                format!("unknown query parameter `{key}`"),
            ));
        };
        if field.ty == Ty::SafeU64 {
            check_safe_u64_query_str(value, key)?;
        }
    }
    for field in spec.fields.iter().filter(|f| f.required) {
        if !pairs
            .iter()
            .any(|(key, value)| key.as_str() == field.name && !value.is_empty())
        {
            return Err(missing(&Path::Key(&Path::Root, field.name)));
        }
    }
    Ok(())
}

fn validate_body(
    body: &serde_json::Value,
    raw: Option<&[u8]>,
    spec: &'static MethodSpec,
) -> Result<(), StrictValidationError> {
    check_repeats(spec, raw)?;
    let Some(obj) = body.as_object() else {
        return Err(StrictValidationError::new(
            String::new(),
            reason::INVALID_TYPE,
            "request body must be a JSON object",
        ));
    };
    validate_object(obj, &Path::Root, &[spec.fields])
}

/// Validate `GET /job/attach` query parameters under strict `1.x` rules.
pub(crate) fn validate_job_attach_query_v1(
    pairs: &[(String, String)],
) -> Result<(), StrictValidationError> {
    validate_query(pairs, &JOB_ATTACH)
}

/// Validate `POST /job/attach` JSON body under strict `1.x` rules. `raw` is the body text.
pub(crate) fn validate_job_attach_body_v1(
    body: &serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<(), StrictValidationError> {
    validate_body(body, raw, &JOB_ATTACH)
}

/// Validate `GET /state/subscribe` query parameters under strict `1.x` rules.
pub(crate) fn validate_state_subscribe_query_v1(
    pairs: &[(String, String)],
) -> Result<(), StrictValidationError> {
    validate_query(pairs, &STATE_SUBSCRIBE)
}

/// Validate `POST /state/subscribe` JSON body under strict `1.x` rules. `raw` is the body text.
pub(crate) fn validate_state_subscribe_body_v1(
    body: &serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<(), StrictValidationError> {
    validate_body(body, raw, &STATE_SUBSCRIBE)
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
        let check_safe_u64 =
            |val: &Value, path: &[&str]| check_safe_u64_at(val, || json_pointer(path));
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
        let err = validate_job_attach_body_v1(&body, None)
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
        let err = validate_state_subscribe_body_v1(&bad_seq, None)
            .expect_err("negative from_seq must fail");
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

#[cfg(test)]
mod table_tests {
    use std::collections::BTreeSet;

    use serde_json::{Value, json};

    use super::*;

    fn schema(spec: &MethodSpec) -> Value {
        let file = format!("{}.request.json", spec.method.replace('/', "."));
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/v1.0")
            .join(&file);
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse {file}: {e}"))
    }

    fn keys(schema: &Value) -> BTreeSet<String> {
        schema["properties"]
            .as_object()
            .map(|p| p.keys().cloned().collect())
            .unwrap_or_default()
    }

    fn required(schema: &Value) -> BTreeSet<String> {
        schema["required"]
            .as_array()
            .map(|r| {
                r.iter()
                    .map(|v| v.as_str().expect("required name").to_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn names(groups: &[&[Field]]) -> BTreeSet<String> {
        groups
            .iter()
            .flat_map(|g| g.iter())
            .map(|f| f.name.to_owned())
            .collect()
    }

    fn required_names(groups: &[&[Field]]) -> BTreeSet<String> {
        groups
            .iter()
            .flat_map(|g| g.iter())
            .filter(|f| f.required)
            .map(|f| f.name.to_owned())
            .collect()
    }

    #[test]
    fn every_stable_method_has_a_schema_with_the_same_fields_and_required_set() {
        for spec in METHODS.iter().filter(|s| !s.preview) {
            let doc = schema(spec);
            let method = spec.method;
            let stable: Vec<&Variant> = spec.variants.iter().filter(|v| !v.preview).collect();
            if spec.variants.is_empty() {
                assert_eq!(keys(&doc), names(&[spec.fields]), "{method}: fields");
                assert_eq!(
                    required(&doc),
                    required_names(&[spec.fields]),
                    "{method}: required"
                );
                continue;
            }
            let branches = doc["oneOf"]
                .as_array()
                .unwrap_or_else(|| panic!("{method}: oneOf branches"));
            let branch_kinds: BTreeSet<String> = branches
                .iter()
                .map(|b| {
                    b["properties"]["kind"]["const"]
                        .as_str()
                        .unwrap_or_else(|| panic!("{method}: branch without kind const"))
                        .to_owned()
                })
                .collect();
            let table_kinds: BTreeSet<String> = stable.iter().map(|v| v.kind.to_owned()).collect();
            assert_eq!(branch_kinds, table_kinds, "{method}: kinds");

            let mut schema_fields = keys(&doc);
            let mut table_fields = names(&[spec.fields]);
            for variant in &stable {
                let branch = branches
                    .iter()
                    .find(|b| b["properties"]["kind"]["const"] == variant.kind)
                    .expect("branch of a stable kind");
                schema_fields.extend(keys(branch));
                table_fields.extend(names(&[variant.fields]));
                let mut schema_required = required(&doc);
                schema_required.extend(required(branch));
                assert_eq!(
                    schema_required,
                    required_names(&[spec.fields, variant.fields]),
                    "{method} kind `{}`: required",
                    variant.kind
                );
            }
            assert_eq!(schema_fields, table_fields, "{method}: fields");
        }
    }

    #[test]
    fn required_field_is_reported_as_missing_field() {
        let cases = [
            ("session.open", json!({}), "/protocol_version"),
            (
                "state.read",
                json!({ "session_id": "s", "cap_token": "t" }),
                "/uri",
            ),
            (
                "state.read",
                json!({ "session_id": "s", "cap_token": "t", "uri": "" }),
                "/uri",
            ),
            (
                "job.start",
                json!({ "session_id": "s", "cap_token": "t" }),
                "/kind",
            ),
            (
                "job.start",
                json!({ "session_id": "s", "cap_token": "t", "kind": "command" }),
                "/command",
            ),
            (
                "job.start",
                json!({ "session_id": "s", "cap_token": "t", "kind": "capability", "name": "x" }),
                "/params",
            ),
            (
                "job.attach_ticket",
                json!({ "session_id": "s", "cap_token": "t", "kind": "job" }),
                "/job_id",
            ),
            (
                "session.delegate",
                json!({
                    "session_id": "s", "cap_token": "t",
                    "resources": [{ "kind": "workspace" }]
                }),
                "/resources/0/id",
            ),
        ];
        for (method, params, path) in cases {
            let err = validate_rpc_params_v1(method, &params, None)
                .expect_err(&format!("{method} {params} must fail"));
            assert_eq!(err.reason, reason::MISSING_FIELD, "{method} {params}");
            assert_eq!(err.field_path, path, "{method} {params}");
        }
        let ok = json!({
            "session_id": "s", "cap_token": "t", "kind": "capability",
            "name": "x", "params": null
        });
        assert!(validate_rpc_params_v1("job.start", &ok, None).is_ok());
    }

    #[test]
    fn malformed_resource_entries_carry_a_reason() {
        let base =
            |resources: Value| json!({ "protocol_version": "1.0.0", "resources": resources });
        let cases = [
            (base(json!("x")), reason::INVALID_TYPE, "/resources"),
            (base(json!(["x"])), reason::INVALID_TYPE, "/resources/0"),
            (
                base(json!([{ "kind": 1, "id": "a" }])),
                reason::INVALID_TYPE,
                "/resources/0/kind",
            ),
            (
                base(json!([{ "kind": "workspace", "id": "a", "host": 3 }])),
                reason::INVALID_TYPE,
                "/resources/0/host",
            ),
            (
                base(json!([{ "id": "a" }])),
                reason::MISSING_FIELD,
                "/resources/0/kind",
            ),
        ];
        for (params, expected, path) in cases {
            let err = validate_rpc_params_v1("session.open", &params, None)
                .expect_err(&format!("{params} must fail"));
            assert_eq!(err.reason, expected, "{params}");
            assert_eq!(err.field_path, path, "{params}");
        }
    }

    #[test]
    fn job_attach_routes_require_job_id() {
        let err = validate_job_attach_query_v1(&[("from_offset".to_owned(), "1".to_owned())])
            .expect_err("job_id is required");
        assert_eq!(err.reason, reason::MISSING_FIELD);
        assert_eq!(err.field_path, "/job_id");
        let err = validate_job_attach_body_v1(&json!({ "session_id": "s" }), None)
            .expect_err("job_id is required");
        assert_eq!(err.reason, reason::MISSING_FIELD);
        assert_eq!(err.field_path, "/job_id");
        assert!(validate_state_subscribe_body_v1(&json!({}), None).is_ok());
    }
}

#[cfg(test)]
mod repeat_tests {
    use serde_json::json;

    use super::*;

    fn scan(method: &str, text: &str) -> Option<String> {
        let spec = spec_for(method).expect("method in METHODS");
        first_repeat(Shape::Method(spec), text.as_bytes())
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn a_repeated_top_level_name_is_found_with_its_pointer() {
        assert_eq!(
            scan("axp.index", r#"{"limit":1,"limit":2}"#).as_deref(),
            Some("/limit")
        );
        assert_eq!(
            scan("job.start", r#"{"dry_run":true,"dry_run":false}"#).as_deref(),
            Some("/dry_run")
        );
        assert_eq!(scan("axp.index", r#"{"limit":1,"query":"a"}"#), None);
    }

    #[test]
    fn credentials_and_kind_count_like_any_other_name() {
        for text in [
            r#"{"session_id":"a","session_id":"a"}"#,
            r#"{"cap_token":"a","cap_token":"b"}"#,
            r#"{"kind":"command","kind":"command"}"#,
        ] {
            assert!(scan("job.start", text).is_some(), "{text}");
        }
        assert_eq!(
            scan(
                "session.open",
                r#"{"protocol_version":"1.0.0","protocol_version":"1.0.0"}"#
            )
            .as_deref(),
            Some("/protocol_version")
        );
    }

    #[test]
    fn an_escaped_name_repeats_its_plain_form() {
        assert_eq!(
            scan("axp.index", r#"{"limit":1,"li\u006dit":2}"#).as_deref(),
            Some("/limit")
        );
    }

    #[test]
    fn x_fields_repeat_but_their_values_belong_to_the_vendor() {
        assert_eq!(
            scan("axp.index", r#"{"x-a":1,"x-a":2}"#).as_deref(),
            Some("/x-a")
        );
        assert_eq!(
            scan(
                "axp.index",
                r#"{"x-a":{"b":1,"b":2},"x-c":[{"d":1,"d":2}]}"#
            ),
            None
        );
    }

    #[test]
    fn nested_objects_that_axp_defines_are_walked() {
        assert_eq!(
            scan(
                "session.open",
                r#"{"resources":[{"kind":"workspace","id":"a"},{"kind":"workspace","id":"a","id":"b"}]}"#
            )
            .as_deref(),
            Some("/resources/1/id")
        );
        assert_eq!(
            scan(
                "session.open",
                r#"{"profiles":{"axp.core":["1.0"],"axp.core":["2.0"]}}"#
            )
            .as_deref(),
            Some("/profiles/axp.core")
        );
        assert_eq!(
            scan(
                "channel.open",
                r#"{"resource":{"kind":"k","id":"a","host":"h","host":"i"}}"#
            )
            .as_deref(),
            Some("/resource/host")
        );
    }

    #[test]
    fn every_nested_type_in_the_table_is_walked() {
        for spec in METHODS {
            let fields = spec
                .fields
                .iter()
                .chain(spec.variants.iter().flat_map(|variant| variant.fields));
            for field in fields {
                let name = field.name;
                let (text, expected) = match field.ty {
                    Ty::Resources => (
                        format!(r#"{{"{name}":[{{"kind":"k","id":"a","id":"b"}}]}}"#),
                        format!("/{name}/0/id"),
                    ),
                    Ty::Resource => (
                        format!(r#"{{"{name}":{{"kind":"k","id":"a","id":"b"}}}}"#),
                        format!("/{name}/id"),
                    ),
                    Ty::StrArrayMap => (
                        format!(r#"{{"{name}":{{"p":[],"p":[]}}}}"#),
                        format!("/{name}/p"),
                    ),
                    _ => continue,
                };
                assert_eq!(
                    scan(spec.method, &text),
                    Some(expected),
                    "{} field `{name}`",
                    spec.method
                );
            }
        }
    }

    #[test]
    fn what_others_own_is_not_walked() {
        let capability = r#"{"kind":"capability","name":"n","params":{"a":1,"a":2}}"#;
        assert_eq!(scan("job.start", capability), None);
        let approval =
            r#"{"job_id":"j","approval_id":"a","decision":"approve","input":{"a":1,"a":2}}"#;
        assert_eq!(scan("job.respond", approval), None);
        assert_eq!(scan("axp.index", r#"{"unknown":{"a":1,"a":2}}"#), None);
        assert_eq!(
            scan("axp.index", r#"{"query":"a","limit":[{"a":1,"a":2}]}"#),
            None
        );
    }

    #[test]
    fn text_that_does_not_hold_an_object_has_nothing_to_repeat() {
        for text in ["null", "[1,2]", "5", r#""x""#, "", r#"{"limit":"#] {
            assert_eq!(scan("axp.index", text), None, "{text}");
        }
    }

    #[test]
    fn the_request_check_runs_before_the_other_field_checks() {
        let text = br#"{"session_id":"s","cap_token":"t","bogus":1,"limit":1,"limit":2}"#;
        let parsed: Value = serde_json::from_slice(text).expect("json");
        let err = validate_rpc_request_v1("axp.index", &parsed, Some(text), None)
            .expect_err("repeat must fail");
        assert_eq!(err.reason, reason::DUPLICATE_FIELD);
        assert_eq!(err.field_path, "/limit");
        let err = validate_rpc_request_v1("axp.index", &parsed, None, None)
            .expect_err("without the text the other check runs");
        assert_eq!(err.reason, reason::UNKNOWN_FIELD);
    }

    #[test]
    fn session_open_keeps_its_supported_versions_on_a_repeat() {
        let supported = vec!["1.0.0".to_owned()];
        let text =
            br#"{"protocol_version":"1.0.0","sandbox_tier":"dev-none","sandbox_tier":"dev-none"}"#;
        let parsed: Value = serde_json::from_slice(text).expect("json");
        let err = validate_rpc_request_v1("session.open", &parsed, Some(text), Some(&supported))
            .expect_err("repeat must fail");
        assert_eq!(err.reason, reason::DUPLICATE_FIELD);
        assert_eq!(err.field_path, "/sandbox_tier");
        assert_eq!(
            err.supported_versions.as_deref(),
            Some(supported.as_slice())
        );
    }

    #[test]
    fn a_method_without_an_entry_has_no_check() {
        let text = br#"{"a":1,"a":2}"#;
        let parsed: Value = serde_json::from_slice(text).expect("json");
        assert!(validate_rpc_request_v1("no.such.method", &parsed, Some(text), None).is_ok());
    }

    #[test]
    fn a_repeated_query_name_is_refused_before_anything_else() {
        let err = validate_job_attach_query_v1(&pairs(&[("job_id", "a"), ("job_id", "b")]))
            .expect_err("repeat must fail");
        assert_eq!(err.reason, reason::DUPLICATE_FIELD);
        assert_eq!(err.field_path, "/job_id");

        let err = validate_state_subscribe_query_v1(&pairs(&[("x-a", "1"), ("x-a", "1")]))
            .expect_err("a repeated x- name must fail");
        assert_eq!(err.field_path, "/x-a");

        let err = validate_job_attach_query_v1(&pairs(&[("bogus", "1"), ("bogus", "2")]))
            .expect_err("repeat must fail");
        assert_eq!(err.reason, reason::DUPLICATE_FIELD);

        assert!(
            validate_job_attach_query_v1(&pairs(&[("job_id", "a"), ("from_offset", "1")])).is_ok()
        );
    }

    #[test]
    fn a_repeated_body_name_is_refused() {
        let text = br#"{"job_id":"a","job_id":"b"}"#;
        let parsed: Value = serde_json::from_slice(text).expect("json");
        let err = validate_job_attach_body_v1(&parsed, Some(text)).expect_err("repeat must fail");
        assert_eq!(err.reason, reason::DUPLICATE_FIELD);
        assert_eq!(err.field_path, "/job_id");

        let text = br#"{"prefix":"a","prefix":"b"}"#;
        let parsed: Value = serde_json::from_slice(text).expect("json");
        let err =
            validate_state_subscribe_body_v1(&parsed, Some(text)).expect_err("repeat must fail");
        assert_eq!(err.field_path, "/prefix");

        let parsed = json!({ "job_id": "a" });
        assert!(validate_job_attach_body_v1(&parsed, Some(br#"{"job_id":"a"}"#)).is_ok());
    }
}
