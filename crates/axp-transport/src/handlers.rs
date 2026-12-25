//! JSON-RPC method handlers for the AXP transport layer.
//!
//! Each public function corresponds to one JSON-RPC method.  All handlers take
//! `(state: &AppState, params: serde_json::Value)` and return a `Result` so that
//! `dispatch` can call them uniformly from a `match` arm.  The hot methods return
//! their typed response, which the HTTP edge writes straight to bytes; the rest
//! return a `serde_json::Value`.  [`Reply`] carries either one.
//!
//! The two private helpers [`parse_params`] and [`to_value`] are used by every
//! handler to decode incoming parameters and encode outgoing results; do not
//! duplicate their logic inline.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use axp_core::{ArtifactMeta, AuditEvent, AuditEventKind, CapabilitySet, Workspace};
use axp_proto::{
    ChannelAttachTicketRequest, ChannelAttachTicketResponse, ChannelCloseRequest,
    ChannelListRequest, ChannelOpenRequest, ChannelRole, ChannelStatusRequest,
    DescribeBatchRequest, DescribeRequest, EnforcementTier, IndexRequest, JobCancelRequest,
    JobPayload, JobRespondRequest, JobStartRequest, JobStatusRequest, LeaseAcquireRequest,
    LeaseReleaseRequest, LeaseRenewRequest, NegotiatedProfile, PROFILE_ARTIFACT, PROFILE_CHANNEL,
    PROFILE_CORE, PROFILE_EXECUTION, PROFILE_LEASE, PROFILE_STATE, PROFILE_TERMINAL,
    PROTOCOL_VERSION_0_1, ResourceRef, SUPPORTED_PROFILES, SessionAuditEvent,
    SessionAuditEventKind, SessionAuditRequest, SessionAuditResponse, SessionCloseRequest,
    SessionCloseResponse, SessionDelegateRequest, SessionDelegateResponse, SessionId,
    SessionLifecycle, SessionOpenRequest, SessionOpenResponse, StateListRequest,
    StateReadBatchRequest, StateReadRequest,
};
use axum::{
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Serialize, de::DeserializeOwned};

use crate::{TransportError, state::AppState};

// ── Private helpers ────────────────────────────────────────────────────────────

/// Decode JSON-RPC `params` into a typed request, mapping failure to
/// [`TransportError::InvalidParams`].
fn parse_params<T: DeserializeOwned>(params: serde_json::Value) -> Result<T, TransportError> {
    serde_json::from_value(params).map_err(|e| TransportError::InvalidParams(e.to_string()))
}

/// Serialize a typed response to a [`serde_json::Value`], mapping failure to
/// [`TransportError::Internal`].
fn to_value<T: Serialize>(v: &T) -> Result<serde_json::Value, TransportError> {
    serde_json::to_value(v).map_err(|e| TransportError::Internal(e.to_string()))
}

/// What a handler answers with. A method that returns a large or frequent response keeps
/// it typed, so that the HTTP edge serializes it once, straight to bytes. Every other
/// method answers with a `Value`.
// One reply lives for one request, and a box per response would cost an allocation.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Reply {
    Value(serde_json::Value),
    Index(axp_proto::IndexResponse),
    Describe(axp_proto::CapabilityDetail),
    DescribeBatch(axp_proto::DescribeBatchResponse),
    StateList(axp_proto::StateListResponse),
    StateRead(axp_proto::StateReadResponse),
    StateReadBatch(axp_proto::StateReadBatchResponse),
    JobStart(axp_proto::JobStartResponse),
    JobStatus(axp_proto::JobStatusResponse),
    SessionAudit(SessionAuditResponse),
}

impl Reply {
    /// The reply as a `Value`, for callers that hold a `JsonRpcResponse`.
    pub(crate) fn into_value(self) -> Result<serde_json::Value, TransportError> {
        match self {
            Reply::Value(value) => Ok(value),
            typed => to_value(&typed),
        }
    }
}

impl Serialize for Reply {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Reply::Value(value) => value.serialize(serializer),
            Reply::Index(response) => response.serialize(serializer),
            Reply::Describe(response) => response.serialize(serializer),
            Reply::DescribeBatch(response) => response.serialize(serializer),
            Reply::StateList(response) => response.serialize(serializer),
            Reply::StateRead(response) => response.serialize(serializer),
            Reply::StateReadBatch(response) => response.serialize(serializer),
            Reply::JobStart(response) => response.serialize(serializer),
            Reply::JobStatus(response) => response.serialize(serializer),
            Reply::SessionAudit(response) => response.serialize(serializer),
        }
    }
}

/// Unified authentication gate for every authenticated method.
///
/// Returns `Ok(())` only when `id` names a known session AND `presented` matches
/// that session's capability token. Both the unknown-session case and the
/// wrong-token case return the SAME [`TransportError::Unauthorized`] with the
/// same generic message, so an attacker cannot use the error to learn whether a
/// given session id exists (no existence oracle). The underlying
/// [`SessionStore::authorize`](axp_core::SessionStore::authorize) comparison is
/// constant-time.
fn require_authorized_session(
    state: &AppState,
    id: &SessionId,
    presented: &str,
) -> Result<(), TransportError> {
    if !state.sessions.authorize(id, presented) {
        return Err(TransportError::Unauthorized);
    }
    Ok(())
}

fn require_session_profile(
    state: &AppState,
    session_id: &SessionId,
    profile: &str,
) -> Result<(), TransportError> {
    let session = state
        .sessions
        .get(session_id)
        .ok_or(TransportError::Unauthorized)?;
    let guard = session.read().unwrap_or_else(|p| p.into_inner());
    if guard.is_closing() || guard.is_expired() {
        return Err(TransportError::Unauthorized);
    }
    if !guard.has_profile(profile) {
        return Err(axp_core::Error::NotImplemented("profile not negotiated").into());
    }
    Ok(())
}

/// Reads a credential from `params` and refuses one that is absent, null or not a string.
///
/// This is a shape check only. It runs before any session lookup, so its answer never
/// depends on whether a session exists.
fn credential_field<'a>(
    params: &'a serde_json::Value,
    name: &str,
) -> Result<&'a str, TransportError> {
    let Some(obj) = params.as_object() else {
        return Err(TransportError::InvalidParams(
            "params must be an object".into(),
        ));
    };
    match obj.get(name) {
        None => Err(TransportError::InvalidParams(format!(
            "missing field `{name}`"
        ))),
        Some(serde_json::Value::Null) => Err(TransportError::InvalidParams(format!(
            "field `{name}` must not be null"
        ))),
        Some(serde_json::Value::String(value)) => Ok(value),
        Some(_) => Err(TransportError::InvalidParams(format!(
            "field `{name}` must be a string"
        ))),
    }
}

fn authorize_raw_session(
    state: &AppState,
    params: &serde_json::Value,
    required_profile: Option<&str>,
) -> Result<(SessionId, bool), TransportError> {
    let session_id = SessionId(credential_field(params, "session_id")?.to_owned());
    let cap_token = credential_field(params, "cap_token")?;
    let is_v1 = authorize_session(state, &session_id, cap_token, required_profile)?;
    Ok((session_id, is_v1))
}

/// Authenticate a session and, under the same lock, read what the caller needs from it.
///
/// Returns whether the session speaks `1.x`, and what `read` returns. The answers and their
/// order are those of [`authorize_raw_session`]: an unknown, closing or expired session or a
/// wrong token is `Unauthorized`, and a missing `required_profile` is `NotImplemented`.
pub(crate) fn authorize_session_with<T>(
    state: &AppState,
    session_id: &SessionId,
    cap_token: &str,
    required_profile: Option<&str>,
    read: impl FnOnce(&axp_core::Session) -> T,
) -> Result<(bool, T), TransportError> {
    let (is_v1, is_closing_or_expired, has_profile, out) = state
        .sessions
        .authorize_and_read(session_id, cap_token, |guard| {
            (
                guard.is_v1(),
                guard.is_closing() || guard.is_expired(),
                required_profile.is_none_or(|p| guard.has_profile(p)),
                read(guard),
            )
        })
        .ok_or(TransportError::Unauthorized)?;
    if is_closing_or_expired {
        return Err(TransportError::Unauthorized);
    }
    if !has_profile {
        return Err(axp_core::Error::NotImplemented("profile not negotiated").into());
    }
    Ok((is_v1, out))
}

/// Authenticate a session. Returns whether it speaks `1.x`.
pub(crate) fn authorize_session(
    state: &AppState,
    session_id: &SessionId,
    cap_token: &str,
    required_profile: Option<&str>,
) -> Result<bool, TransportError> {
    authorize_session_with(state, session_id, cap_token, required_profile, |_| ())
        .map(|(is_v1, ())| is_v1)
}

fn authenticated_session_capabilities(
    state: &AppState,
    id: &SessionId,
    presented: &str,
) -> Result<CapabilitySet, TransportError> {
    state
        .sessions
        .authorize_and_read(id, presented, |guard| guard.capabilities.clone())
        .ok_or(TransportError::Unauthorized)
}

fn require_authorized_session_with_profile(
    state: &AppState,
    id: &SessionId,
    presented: &str,
    profile: &str,
) -> Result<(), TransportError> {
    let has_profile = state
        .sessions
        .authorize_and_read(id, presented, |guard| guard.has_profile(profile))
        .ok_or(TransportError::Unauthorized)?;
    if !has_profile {
        return Err(axp_core::Error::NotImplemented("profile not negotiated").into());
    }
    Ok(())
}

pub(crate) fn map_session_missing_to_unauthorized(err: axp_core::Error) -> TransportError {
    match err {
        axp_core::Error::SessionNotFound(_) => TransportError::Unauthorized,
        other => TransportError::Runtime(other),
    }
}

fn is_ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// `requested` is `None` when the client left `protocol_version` out; that case
/// is negotiated as `0.1.0`, but the refusal says the field is missing.
fn negotiate_or_refuse_protocol_version(
    requested: Option<&str>,
    min_version: &str,
) -> Result<String, TransportError> {
    let omitted = requested.is_none();
    let requested = requested.unwrap_or(PROTOCOL_VERSION_0_1);
    if !axp_proto::validate_min_protocol_version(min_version, axp_proto::MAX_V1_MINOR) {
        return Err(TransportError::Internal(
            "invalid server min_protocol_version configuration".into(),
        ));
    }
    if let Some(negotiated) =
        axp_proto::negotiate_protocol_version(requested, min_version, axp_proto::MAX_V1_MINOR)
    {
        return Ok(negotiated);
    }
    let supported_versions =
        axp_proto::supported_versions_for_min(min_version, axp_proto::MAX_V1_MINOR);
    Err(TransportError::StrictValidation {
        field_path: "/protocol_version".to_owned(),
        reason: crate::error::reason::UNSUPPORTED_PROTOCOL_VERSION,
        message: if omitted {
            format!(
                "protocol_version is missing (an omitted version means `{requested}`, which this server does not support); send one of: {}",
                supported_versions.join(", ")
            )
        } else {
            format!("unsupported protocol_version `{requested}`")
        },
        supported_versions: Some(supported_versions),
    })
}

fn check_mixed_version_fields_raw(
    effective_version: &str,
    raw: &serde_json::Value,
) -> Result<(), TransportError> {
    let Some(obj) = raw.as_object() else {
        return Ok(());
    };
    let has_key = |key: &str| obj.get(key).is_some_and(|v| !v.is_null());
    for field in ["workspace", "features"] {
        if has_key(field) {
            return Err(axp_core::Error::VersionFieldMismatch {
                reason: format!("`{field}` is not valid under protocol {effective_version}"),
            }
            .into());
        }
    }
    Ok(())
}

fn is_valid_profile_version(version: &str) -> bool {
    let Some((major, minor)) = version.split_once('.') else {
        return false;
    };
    is_ascii_digits(major) && is_ascii_digits(minor)
}

fn execution_optional_members(policy: &crate::ServerPolicy, is_v1: bool) -> Vec<String> {
    let mut optional = Vec::with_capacity(3);
    if policy.allow_command_jobs {
        optional.push("command".to_owned());
    }
    optional.push("capability".to_owned());
    if !is_v1 && policy.allow_code_jobs && cfg!(feature = "codemode") {
        optional.push("code".to_owned());
    }
    optional
}

/// Picks the highest version of a vendor profile that the server offers and the client lists.
///
/// `wanted` is `None` when the client sent no `profiles`, so every offered version counts.
/// A vendor profile with no registered versions is offered only on `0.2.0`, as in release
/// 0.10.2. On `1.x` the vendor defines the versions, so the server offers nothing.
fn highest_vendor_version(
    policy: &crate::ServerPolicy,
    name: &str,
    is_v1: bool,
    wanted: Option<&[String]>,
) -> Option<String> {
    let legacy = [crate::state::VENDOR_PROFILE_VERSION_ON_0_2_0.to_owned()];
    let offered = match policy.vendor_profile_versions.get(name) {
        Some(versions) => versions.as_slice(),
        None if is_v1 => &[],
        None => &legacy[..],
    };
    offered
        .iter()
        .filter(|v| wanted.is_none_or(|w| w.contains(v)))
        .filter(|v| crate::state::is_canonical_profile_version(v))
        .filter_map(|v| {
            let (major, minor) = v.split_once('.')?;
            Some(((major.parse::<u64>().ok()?, minor.parse::<u64>().ok()?), v))
        })
        .max_by_key(|(key, _)| *key)
        .map(|(_, v)| v.clone())
}

fn negotiate_profiles(
    policy: &crate::ServerPolicy,
    protocol_version: &str,
    requested: Option<&BTreeMap<String, Vec<String>>>,
    required: Option<&[String]>,
) -> Result<BTreeMap<String, NegotiatedProfile>, TransportError> {
    let is_v1 = axp_proto::is_v1_version(protocol_version);
    if let Some(map) = requested {
        for (name, versions) in map {
            for (idx, version) in versions.iter().enumerate() {
                if !is_valid_profile_version(version) {
                    let message = format!(
                        "invalid version `{version}` for profile `{name}`: expected `<major>.<minor>`"
                    );
                    if is_v1 {
                        return Err(crate::strict_validate::StrictValidationError::new(
                            crate::strict_validate::json_pointer(&[
                                "profiles",
                                name,
                                &idx.to_string(),
                            ]),
                            crate::error::reason::UNKNOWN_VALUE,
                            message,
                        )
                        .into());
                    }
                    return Err(TransportError::InvalidParams(message));
                }
            }
        }
        if let Some(req_names) = required {
            for name in req_names {
                if !map.contains_key(name) {
                    return Err(TransportError::InvalidParams(format!(
                        "required profile `{name}` is absent from `profiles`"
                    )));
                }
            }
        }
    }

    let core_version = axp_proto::profile_version_for_protocol(PROFILE_CORE, protocol_version)
        .unwrap_or_else(|| {
            if is_v1 {
                "1.0".to_owned()
            } else {
                "0.2".to_owned()
            }
        });
    let mut negotiated = BTreeMap::new();
    negotiated.insert(
        PROFILE_CORE.to_owned(),
        NegotiatedProfile::new(core_version),
    );

    // Release 0.10.2 took any `x-` name, also one without a dot. `0.2.0` keeps that.
    let is_vendor_profile = |name: &str| -> bool {
        crate::state::is_vendor_profile_name(name)
            || (!is_v1
                && name.len() > 2
                && name.starts_with("x-")
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')))
    };

    // Built-in profiles follow the protocol version. A vendor profile offers the versions that
    // the operator registered, and the client's list picks the highest common one.
    let supported_version = |name: &str, wanted: Option<&[String]>| -> Option<String> {
        if let Some(version) = axp_proto::profile_version_for_protocol(name, protocol_version) {
            Some(version)
        } else if is_vendor_profile(name) {
            highest_vendor_version(policy, name, is_v1, wanted)
        } else {
            None
        }
    };

    let code_enabled = is_v1 && policy.allow_code_jobs && cfg!(feature = "codemode");

    let insert_supported = |negotiated: &mut BTreeMap<String, NegotiatedProfile>,
                            name: &str,
                            wanted: Option<&[String]>| {
        if name == PROFILE_CORE
            || (name == axp_proto::PROFILE_CODE && !code_enabled)
            || (!SUPPORTED_PROFILES.contains(&name)
                && name != axp_proto::PROFILE_CODE
                && !is_vendor_profile(name))
        {
            return;
        }
        let Some(version) = supported_version(name, wanted) else {
            return;
        };
        let optional = if name == PROFILE_EXECUTION {
            execution_optional_members(policy, is_v1)
        } else if name == PROFILE_TERMINAL {
            vec!["snapshot".to_owned()]
        } else if name == axp_proto::PROFILE_ENVIRONMENT {
            if policy.environment_allow_create && !policy.environment_templates.is_empty() {
                vec!["create".to_owned()]
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        negotiated.insert(
            name.to_owned(),
            NegotiatedProfile::new(version).with_optional(optional),
        );
    };

    let effective_profiles = policy.effective_enabled_profiles();
    match requested {
        None => {
            for name in &effective_profiles {
                if name == axp_proto::PROFILE_CODE {
                    continue;
                }
                if is_v1 && !axp_proto::is_stable_profile(name) {
                    continue;
                }
                insert_supported(&mut negotiated, name, None);
            }
            if !is_v1
                && (negotiated.contains_key(PROFILE_TERMINAL)
                    || negotiated.contains_key(PROFILE_LEASE))
                && !negotiated.contains_key(PROFILE_CHANNEL)
            {
                insert_supported(&mut negotiated, PROFILE_CHANNEL, None);
            }
        }
        Some(map) => {
            if let Some(versions) = map.get(PROFILE_CORE) {
                let core_ok = if is_v1 {
                    axp_proto::matches_stable_profile_request(versions)
                } else {
                    versions.iter().any(|v| v == "0.2")
                };
                if !core_ok {
                    return Err(axp_core::Error::ProfileUnavailable {
                        missing: vec![PROFILE_CORE.to_owned()],
                    }
                    .into());
                }
            }
            for (name, versions) in map {
                if name == PROFILE_CORE {
                    continue;
                }
                if name == axp_proto::PROFILE_CODE && !code_enabled {
                    continue;
                }
                let enabled = effective_profiles.iter().any(|p| p == name)
                    || (name == axp_proto::PROFILE_CODE && code_enabled);
                let matches_version = if is_v1 && axp_proto::is_stable_profile(name) {
                    axp_proto::matches_stable_profile_request(versions)
                } else if is_vendor_profile(name) {
                    supported_version(name, Some(versions.as_slice())).is_some()
                } else {
                    supported_version(name, None)
                        .is_some_and(|expected| versions.iter().any(|v| v == &expected))
                };
                if enabled && matches_version {
                    insert_supported(&mut negotiated, name, Some(versions.as_slice()));
                }
            }
            if is_v1 && !negotiated.contains_key(PROFILE_EXECUTION) {
                negotiated.remove(axp_proto::PROFILE_CODE);
            }
            if negotiated.contains_key(PROFILE_TERMINAL)
                && !negotiated.contains_key(PROFILE_CHANNEL)
            {
                let terminal_required = required
                    .is_some_and(|req_names| req_names.iter().any(|r| r == PROFILE_TERMINAL));
                if terminal_required {
                    return Err(axp_core::Error::ProfileUnavailable {
                        missing: vec![PROFILE_CHANNEL.to_owned()],
                    }
                    .into());
                }
                negotiated.remove(PROFILE_TERMINAL);
            }
            if negotiated.contains_key(PROFILE_LEASE) && !negotiated.contains_key(PROFILE_CHANNEL) {
                let lease_required =
                    required.is_some_and(|req_names| req_names.iter().any(|r| r == PROFILE_LEASE));
                if lease_required {
                    return Err(axp_core::Error::ProfileUnavailable {
                        missing: vec![PROFILE_CHANNEL.to_owned()],
                    }
                    .into());
                }
                negotiated.remove(PROFILE_LEASE);
            }
        }
    }

    if let Some(req_names) = required {
        let mut missing = Vec::new();
        for name in req_names {
            if !negotiated.contains_key(name) && !missing.iter().any(|m| m == name) {
                missing.push(name.clone());
            }
        }
        if !missing.is_empty() {
            return Err(axp_core::Error::ProfileUnavailable { missing }.into());
        }
    }

    Ok(negotiated)
}

fn system_time_to_millis(timestamp: SystemTime) -> u64 {
    let millis = timestamp
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0);
    u64::try_from(millis).unwrap_or(u64::MAX)
}

fn audit_event_to_wire(event: &AuditEvent) -> Result<SessionAuditEvent, TransportError> {
    let kind = match &event.kind {
        AuditEventKind::SessionOpened => SessionAuditEventKind::SessionOpened,
        AuditEventKind::SessionClosed => SessionAuditEventKind::SessionClosed,
        AuditEventKind::SessionRestored => SessionAuditEventKind::SessionRestored,
        AuditEventKind::AuditTruncated => SessionAuditEventKind::AuditTruncated,
        AuditEventKind::GrantAclPartial {
            grant,
            skipped_hard_links,
            skipped_reparse_points,
            labelled,
        } => SessionAuditEventKind::GrantAclPartial {
            grant: grant.clone(),
            skipped_hard_links: *skipped_hard_links,
            skipped_reparse_points: *skipped_reparse_points,
            labelled: *labelled,
        },
        AuditEventKind::JobStarted { job_id } => SessionAuditEventKind::JobStarted {
            job_id: job_id.clone(),
        },
        AuditEventKind::JobDenied { required } => SessionAuditEventKind::JobDenied {
            required: required.clone(),
        },
        AuditEventKind::JobFinished { job_id, status } => SessionAuditEventKind::JobFinished {
            job_id: job_id.clone(),
            status: status.clone(),
        },
        AuditEventKind::ApprovalRequested {
            job_id,
            approval_id,
            summary,
        } => SessionAuditEventKind::ApprovalRequested {
            job_id: job_id.clone(),
            approval_id: approval_id.clone(),
            summary: summary.clone(),
        },
        AuditEventKind::ApprovalResponded {
            job_id,
            approval_id,
            decision,
        } => SessionAuditEventKind::ApprovalResponded {
            job_id: job_id.clone(),
            approval_id: approval_id.clone(),
            decision: *decision,
        },
        AuditEventKind::ChannelOpened { channel_id, kind } => {
            SessionAuditEventKind::ChannelOpened {
                channel_id: channel_id.clone(),
                kind: kind.clone(),
            }
        }
        AuditEventKind::ChannelAttached {
            channel_id,
            role,
            attaching_session_id,
        } => SessionAuditEventKind::ChannelAttached {
            channel_id: channel_id.clone(),
            role: *role,
            attaching_session_id: attaching_session_id.clone(),
        },
        AuditEventKind::ChannelDetached {
            channel_id,
            role,
            attaching_session_id,
        } => SessionAuditEventKind::ChannelDetached {
            channel_id: channel_id.clone(),
            role: *role,
            attaching_session_id: attaching_session_id.clone(),
        },
        AuditEventKind::ChannelClosed {
            channel_id,
            close_reason,
        } => SessionAuditEventKind::ChannelClosed {
            channel_id: channel_id.clone(),
            close_reason: *close_reason,
        },
        AuditEventKind::LeaseAcquired {
            channel_id,
            lease_id,
            mode,
            origin,
            actor,
        } => SessionAuditEventKind::LeaseAcquired {
            channel_id: channel_id.clone(),
            lease_id: lease_id.clone(),
            mode: *mode,
            origin: *origin,
            actor: *actor,
        },
        AuditEventKind::LeaseRequested {
            channel_id,
            lease_id,
            actor,
        } => SessionAuditEventKind::LeaseRequested {
            channel_id: channel_id.clone(),
            lease_id: lease_id.clone(),
            actor: *actor,
        },
        AuditEventKind::LeaseTaken {
            channel_id,
            lease_id,
            taker_session_id,
            previous_holder_session_id,
            actor,
        } => SessionAuditEventKind::LeaseTaken {
            channel_id: channel_id.clone(),
            lease_id: lease_id.clone(),
            taker_session_id: taker_session_id.clone(),
            previous_holder_session_id: previous_holder_session_id.clone(),
            actor: *actor,
        },
        AuditEventKind::LeasePassed {
            channel_id,
            from_session_id,
            to_session_id,
            reason,
        } => SessionAuditEventKind::LeasePassed {
            channel_id: channel_id.clone(),
            from_session_id: from_session_id.clone(),
            to_session_id: to_session_id.clone(),
            reason: *reason,
        },
        AuditEventKind::LeaseEnded {
            channel_id,
            lease_id,
            end_reason,
        } => SessionAuditEventKind::LeaseEnded {
            channel_id: channel_id.clone(),
            lease_id: lease_id.clone(),
            end_reason: *end_reason,
        },
        AuditEventKind::EgressDenied {
            job_id,
            channel_id,
            host,
            port,
            reason,
        } => SessionAuditEventKind::EgressDenied {
            job_id: job_id.clone(),
            channel_id: channel_id.clone(),
            host: host.clone(),
            port: *port,
            reason: reason.clone(),
        },
        AuditEventKind::EgressSummary {
            job_id,
            channel_id,
            destinations,
            truncated,
        } => SessionAuditEventKind::EgressSummary {
            job_id: job_id.clone(),
            channel_id: channel_id.clone(),
            destinations: destinations.clone(),
            truncated: *truncated,
        },
        AuditEventKind::EgressAuditTruncated => SessionAuditEventKind::EgressAuditTruncated,
        AuditEventKind::EnvironmentCreated {
            environment_id,
            generation,
            template,
        } => SessionAuditEventKind::EnvironmentCreated {
            environment_id: axp_proto::EnvironmentId(environment_id.clone()),
            generation: *generation,
            template: template.clone(),
        },
        AuditEventKind::EnvironmentFailed {
            environment_id,
            generation,
            cause,
        } => SessionAuditEventKind::EnvironmentFailed {
            environment_id: axp_proto::EnvironmentId(environment_id.clone()),
            generation: *generation,
            cause: cause.clone(),
        },
        AuditEventKind::EnvironmentRemoved {
            environment_id,
            generation,
            reason,
            by_session_id,
        } => SessionAuditEventKind::EnvironmentRemoved {
            environment_id: axp_proto::EnvironmentId(environment_id.clone()),
            generation: *generation,
            reason: *reason,
            by_session_id: by_session_id.clone(),
        },
        AuditEventKind::EnvironmentDenied {
            operation,
            template,
            environment_id,
            reason,
        } => SessionAuditEventKind::EnvironmentDenied {
            operation: *operation,
            template: template.clone(),
            environment_id: environment_id.clone().map(axp_proto::EnvironmentId),
            reason: reason.clone(),
        },
        other => {
            return Err(TransportError::Internal(format!(
                "unsupported session audit event kind: {other:?}"
            )));
        }
    };
    let mut wire = SessionAuditEvent::new(system_time_to_millis(event.timestamp), kind);
    if event.seq > 0 {
        wire = wire.with_seq(event.seq);
    }
    Ok(wire)
}

// ── Method handlers ────────────────────────────────────────────────────────────

/// Handle `session.open`: open an isolated workspace session.
///
/// Parses the workspace path and capability grants from the request, mints a
/// new session id and a fresh sparse-capability [`CapToken`](axp_core::CapToken),
/// stores the token on the session, and returns a [`SessionOpenResponse`]
/// carrying the raw token, the assigned id, and the granted tier.
///
/// The `cap_token` is the unforgeable credential the client must present on
/// subsequent calls; the `session_id` remains a non-secret addressing handle.
/// Subsequent authenticated RPCs enforce the presented token and keep unknown
/// sessions indistinguishable from bad tokens.
pub(crate) async fn session_open(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
    bearer: Option<&str>,
) -> Result<serde_json::Value, TransportError> {
    if state
        .policy
        .bootstrap_token
        .as_ref()
        .is_some_and(|expected| !bearer.is_some_and(|token| expected.verify(token)))
    {
        return Err(TransportError::Unauthorized);
    }

    let normalized_params = if params.is_null() {
        serde_json::json!({})
    } else {
        params
    };
    let requested_version = normalized_params
        .get("protocol_version")
        .and_then(|v| v.as_str());
    let negotiated_version = negotiate_or_refuse_protocol_version(
        requested_version,
        &state.policy.min_protocol_version,
    )?;
    if axp_proto::is_v1_version(&negotiated_version) {
        let supported_versions = axp_proto::supported_versions_for_min(
            &state.policy.min_protocol_version,
            axp_proto::MAX_V1_MINOR,
        );
        crate::strict_validate::validate_rpc_request_v1(
            "session.open",
            &normalized_params,
            raw,
            Some(&supported_versions),
        )?;
    } else {
        check_mixed_version_fields_raw(&negotiated_version, &normalized_params)?;
    }
    let extensions = extract_session_extensions(&normalized_params);
    let mut req = parse_params::<SessionOpenRequest>(normalized_params)?;
    req.protocol_version = Some(negotiated_version);
    let resp = open_session_with_durability_and_extensions(state, &req, true, extensions).await?;
    to_value(&resp)
}

const MAX_SESSION_EXTENSIONS: usize = 32;
const MAX_SESSION_EXTENSIONS_BYTES: usize = 16 * 1024;

struct LimitWriter {
    used: usize,
    limit: usize,
}

impl std::io::Write for LimitWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let next = self.used.saturating_add(buf.len());
        if next > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "extension byte cap exceeded",
            ));
        }
        self.used = next;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn extract_session_extensions(
    params: &serde_json::Value,
) -> std::sync::Arc<BTreeMap<String, serde_json::Value>> {
    let Some(obj) = params.as_object() else {
        return axp_core::empty_session_extensions();
    };
    let mut out = BTreeMap::new();
    let mut used_bytes: usize = 0;
    for (key, value) in obj {
        if !key.starts_with("x-") {
            continue;
        }
        if out.len() >= MAX_SESSION_EXTENSIONS {
            break;
        }
        let Some(remaining) = MAX_SESSION_EXTENSIONS_BYTES
            .checked_sub(used_bytes)
            .and_then(|r| r.checked_sub(key.len()))
        else {
            continue;
        };
        let mut writer = LimitWriter {
            used: 0,
            limit: remaining,
        };
        if serde_json::to_writer(&mut writer, value).is_err() {
            continue;
        }
        used_bytes = used_bytes
            .saturating_add(key.len())
            .saturating_add(writer.used);
        out.insert(key.clone(), value.clone());
    }
    if out.is_empty() {
        axp_core::empty_session_extensions()
    } else {
        std::sync::Arc::new(out)
    }
}

/// Open a session. `durable` is `false` for a session that the server cannot
/// resume after a restart, such as one bound to an MCP connection: it then
/// ends at restart even on a durable host.
pub(crate) async fn open_session_with_durability(
    state: &AppState,
    req: &SessionOpenRequest,
    durable: bool,
) -> Result<SessionOpenResponse, TransportError> {
    open_session_with_durability_and_extensions(
        state,
        req,
        durable,
        axp_core::empty_session_extensions(),
    )
    .await
}

pub(crate) async fn open_session_with_durability_and_extensions(
    state: &AppState,
    req: &SessionOpenRequest,
    durable: bool,
    extensions: std::sync::Arc<BTreeMap<String, serde_json::Value>>,
) -> Result<SessionOpenResponse, TransportError> {
    let negotiated_version = negotiate_or_refuse_protocol_version(
        req.protocol_version.as_deref(),
        &state.policy.min_protocol_version,
    )?;
    let is_v1 = axp_proto::is_v1_version(&negotiated_version);

    if req.workspace.is_some() || !req.features.is_empty() {
        return Err(axp_core::Error::VersionFieldMismatch {
            reason: format!(
                "`workspace` and `features` are not valid under protocol {negotiated_version}"
            ),
        }
        .into());
    }

    let env_default_tier = if req.sandbox_tier.is_none() {
        req.resources
            .as_deref()
            .and_then(|rs| rs.iter().find(|r| r.kind == "environment"))
            .and_then(|r| {
                state
                    .runtime
                    .environments()
                    .get_environment_binding_snapshot(&r.id)
                    .ok()
            })
            .filter(|snap| snap.host_managed)
            .map(|snap| snap.tier)
    } else {
        None
    };

    let sandbox_tier = req
        .sandbox_tier
        .or(env_default_tier)
        .or(state.policy.default_sandbox_tier)
        .ok_or_else(|| -> TransportError {
            if is_v1 {
                crate::strict_validate::StrictValidationError::missing_without_default(
                    "sandbox_tier",
                )
                .into()
            } else {
                TransportError::InvalidParams("missing sandbox_tier".into())
            }
        })?;

    if sandbox_tier == EnforcementTier::DevNone && !state.policy.allow_dev_none {
        let message = "dev-none sandbox tier is disabled by server policy".to_owned();
        return Err(if is_v1 {
            axp_core::Error::TierUnavailable {
                tier: sandbox_tier,
                reason: message,
            }
            .into()
        } else {
            TransportError::PolicyDenied(message)
        });
    }

    let effective_state_dir = state
        .policy
        .state_dir
        .as_deref()
        .or_else(|| state.runtime.durable_dir());

    let check_workspace_roots =
        |ws: &Workspace, reported_path: &std::path::Path| -> Result<(), TransportError> {
            if !state.policy.allowed_workspace_roots.is_empty()
                && !state
                    .policy
                    .allowed_workspace_roots
                    .iter()
                    .any(|root| ws.root().starts_with(root))
            {
                return Err(axp_core::Error::WorkspaceViolation {
                    path: reported_path.to_path_buf(),
                }
                .into());
            }
            if let Some(state_dir) = effective_state_dir
                && axp_core::path_overlaps_reserved(ws.root(), state_dir)
            {
                return Err(axp_core::Error::WorkspaceViolation {
                    path: reported_path.to_path_buf(),
                }
                .into());
            }
            Ok(())
        };

    {
        let negotiated_profiles = negotiate_profiles(
            &state.policy,
            &negotiated_version,
            req.profiles.as_ref(),
            req.required_profiles.as_deref(),
        )?;

        let caps = match &req.capabilities {
            Some(wire_caps) => {
                if is_v1 {
                    CapabilitySet::from_wire_strict_indexed(wire_caps, "/capabilities")?
                } else {
                    CapabilitySet::from_wire_lenient(wire_caps)?
                }
            }
            None => state
                .policy
                .default_capabilities
                .clone()
                .unwrap_or_default(),
        };

        if !(negotiated_profiles.contains_key(axp_proto::PROFILE_TERMINAL)
            && cfg!(any(unix, windows)))
            && caps
                .grants()
                .iter()
                .any(|g| matches!(g, axp_core::RuntimeCapability::PtyOpen))
        {
            return Err(axp_core::Error::GrantUnimplemented {
                grant: "pty.open".to_owned(),
            }
            .into());
        }
        // Release 0.10.2 never refused these grants for a missing profile, so a `0.2.0`
        // session keeps accepting them. Only `1.x` ties them to their preview.
        if is_v1
            && !negotiated_profiles.contains_key(axp_proto::PROFILE_CHANNEL)
            && let Some(grant) = caps.grants().iter().find_map(|g| match g {
                axp_core::RuntimeCapability::ChannelOpen { .. } => Some("channel.open"),
                axp_core::RuntimeCapability::ChannelControl { .. } => Some("channel.control"),
                axp_core::RuntimeCapability::ChannelObserve { .. } => Some("channel.observe"),
                axp_core::RuntimeCapability::ChannelTakeover { .. } => Some("channel.takeover"),
                _ => None,
            })
        {
            return Err(axp_core::Error::GrantUnimplemented {
                grant: grant.to_owned(),
            }
            .into());
        }
        if is_v1
            && !negotiated_profiles.contains_key(axp_proto::PROFILE_ENVIRONMENT)
            && let Some(grant) = caps.grants().iter().find_map(|g| match g {
                axp_core::RuntimeCapability::EnvironmentCreate { .. } => Some("environment.create"),
                axp_core::RuntimeCapability::EnvironmentObserve { .. } => {
                    Some("environment.observe")
                }
                axp_core::RuntimeCapability::EnvironmentBind { .. } => Some("environment.bind"),
                axp_core::RuntimeCapability::EnvironmentRemove { .. } => Some("environment.remove"),
                _ => None,
            })
        {
            return Err(axp_core::Error::GrantUnimplemented {
                grant: grant.to_owned(),
            }
            .into());
        }
        if let Some(max_caps) = &state.policy.max_capabilities {
            let max_has_workspace = max_caps
                .grants()
                .iter()
                .any(|g| g.to_string().contains("$workspace"));
            let has_workspace = req
                .resources
                .as_ref()
                .is_some_and(|rs| rs.iter().any(|r| r.kind == "workspace"))
                || (req.resources.is_none() && state.policy.default_workspace.is_some());
            if !(max_has_workspace && has_workspace) {
                // why: the requested grants are not expanded yet, so a grant
                // passes when the ceiling as written permits it (`pty.open`
                // itself) or the ceiling with `pty.open` expanded to its channel
                // grants does (RFC 0003 §7), as the later check sees it. Then a
                // narrower `channel.observe(terminal)` is not refused here first.
                let ceiling = axp_core::expand_channel_capabilities(
                    max_caps,
                    negotiated_profiles.contains_key(axp_proto::PROFILE_TERMINAL),
                );
                for grant in caps.grants() {
                    if !grant.to_string().contains("$workspace")
                        && !(max_caps.permits(grant) || ceiling.permits(grant))
                    {
                        return Err(TransportError::PolicyDenied(format!(
                            "capability `{grant}` exceeds server policy ceiling"
                        )));
                    }
                }
            }
        }

        let (workspace, resources, opaque_workspace, mut ephemeral_guard, env_snap) = match &req
            .resources
        {
            None => match &state.policy.default_workspace {
                Some(crate::DefaultWorkspace::Shared(root)) => {
                    if !state.policy.allow_workspace_resources {
                        return Err(axp_core::Error::ResourceKindUnsupported {
                            kind: "workspace".to_owned(),
                        }
                        .into());
                    }
                    let ws =
                        Workspace::new(root).map_err(|_| axp_core::Error::InvalidWorkspace {
                            path: PathBuf::from("$workspace"),
                            reason: "default workspace unavailable".into(),
                        })?;
                    check_workspace_roots(&ws, std::path::Path::new("$workspace"))?;
                    let res = vec![
                        ResourceRef::new("workspace", "ws_default")
                            .with_host(state.policy.host_id.clone()),
                    ];
                    (Some(ws), res, true, EphemeralDirGuard(None), None)
                }
                Some(crate::DefaultWorkspace::PerSessionSubdir(root)) => {
                    if !state.policy.allow_workspace_resources {
                        return Err(axp_core::Error::ResourceKindUnsupported {
                            kind: "workspace".to_owned(),
                        }
                        .into());
                    }
                    let dir_path = create_ephemeral_session_dir(root).map_err(|_| {
                        axp_core::Error::InvalidWorkspace {
                            path: PathBuf::from("$workspace"),
                            reason: "default workspace unavailable".into(),
                        }
                    })?;
                    let guard = EphemeralDirGuard(Some(dir_path.clone()));
                    let ws = Workspace::new(&dir_path).map_err(|_| {
                        axp_core::Error::InvalidWorkspace {
                            path: PathBuf::from("$workspace"),
                            reason: "default workspace unavailable".into(),
                        }
                    })?;
                    check_workspace_roots(&ws, std::path::Path::new("$workspace"))?;
                    let res = vec![
                        ResourceRef::new("workspace", "ws_default")
                            .with_host(state.policy.host_id.clone()),
                    ];
                    (Some(ws), res, true, guard, None)
                }
                Some(crate::DefaultWorkspace::Empty) => {
                    (None, Vec::new(), false, EphemeralDirGuard(None), None)
                }
                None => return Err(axp_core::Error::WorkspaceRequired.into()),
            },
            Some(list) if list.is_empty() => {
                (None, Vec::new(), false, EphemeralDirGuard(None), None)
            }
            Some(list) => {
                let mut bound_ws: Option<Workspace> = None;
                let mut bound_env: Option<axp_core::environment::EnvironmentBindingSnapshot> = None;
                let mut resolved_refs = Vec::with_capacity(list.len());
                for r in list {
                    if let Some(h) = &r.host
                        && h != &state.policy.host_id
                    {
                        return Err(axp_core::Error::ResourceUnavailable {
                            reason: format!(
                                "resource host `{h}` is unavailable on `{}`",
                                state.policy.host_id
                            ),
                        }
                        .into());
                    }
                    if r.kind == "environment" {
                        if !negotiated_profiles.contains_key(axp_proto::PROFILE_ENVIRONMENT) {
                            return Err(axp_core::Error::ResourceKindUnsupported {
                                kind: "environment".to_owned(),
                            }
                            .into());
                        }
                        if bound_env.is_some() {
                            return Err(axp_core::Error::resource_limit(
                                "max_environments_per_session",
                                "at most one environment resource may be bound per session",
                            )
                            .into());
                        }
                        let snap = state
                            .runtime
                            .environments()
                            .get_environment_binding_snapshot(&r.id)?;
                        if !snap.host_managed {
                            return Err(axp_core::Error::EnvironmentNotFound {
                                environment_id: r.id.clone(),
                            }
                            .into());
                        }
                        match snap.state {
                            axp_proto::EnvironmentState::Running => {}
                            axp_proto::EnvironmentState::Creating => {
                                return Err(axp_core::Error::EnvironmentNotReady {
                                    environment_id: r.id.clone(),
                                }
                                .into());
                            }
                            _ => {
                                return Err(axp_core::Error::ResourceUnavailable {
                                    reason: format!(
                                        "environment `{}` is in state {:?}",
                                        r.id, snap.state
                                    ),
                                }
                                .into());
                            }
                        }
                        if sandbox_tier != snap.tier {
                            return Err(axp_core::Error::EnvironmentTierMismatch {
                                requested: sandbox_tier,
                                environment: snap.tier,
                            }
                            .into());
                        }
                        resolved_refs.push(
                            ResourceRef::new("environment", r.id.clone())
                                .with_host(state.policy.host_id.clone()),
                        );
                        bound_env = Some(snap);
                        continue;
                    }
                    if r.kind != "workspace" {
                        return Err(axp_core::Error::ResourceKindUnsupported {
                            kind: r.kind.clone(),
                        }
                        .into());
                    }
                    if !state.policy.allow_workspace_resources {
                        return Err(axp_core::Error::ResourceKindUnsupported {
                            kind: "workspace".to_owned(),
                        }
                        .into());
                    }
                    if bound_ws.is_some() {
                        return Err(axp_core::Error::resource_limit(
                            "max_workspaces_per_session",
                            "at most one workspace resource may be bound per session",
                        )
                        .into());
                    }
                    if !std::path::Path::new(&r.id).is_absolute() {
                        return Err(axp_core::Error::InvalidWorkspace {
                            path: PathBuf::from(&r.id),
                            reason: "workspace resource id must be an absolute path".into(),
                        }
                        .into());
                    }
                    let has_roots = !state.policy.allowed_workspace_roots.is_empty();
                    let ws = match Workspace::new(&r.id) {
                        Ok(ws) => ws,
                        Err(_) if has_roots || effective_state_dir.is_some() => {
                            return Err(axp_core::Error::WorkspaceViolation {
                                path: PathBuf::from(&r.id),
                            }
                            .into());
                        }
                        Err(err) => return Err(err.into()),
                    };
                    check_workspace_roots(&ws, std::path::Path::new(&r.id))?;
                    resolved_refs.push(
                        ResourceRef::new("workspace", ws.root().to_string_lossy().into_owned())
                            .with_host(state.policy.host_id.clone()),
                    );
                    bound_ws = Some(ws);
                }
                (
                    bound_ws,
                    resolved_refs,
                    false,
                    EphemeralDirGuard(None),
                    bound_env,
                )
            }
        };

        let has_terminal_profile = negotiated_profiles.contains_key(axp_proto::PROFILE_TERMINAL);
        let resolved_caps = axp_core::expand_channel_capabilities(
            &caps.resolve_workspace(workspace.as_ref())?,
            has_terminal_profile,
        );
        if let Some(max_caps) = &state.policy.max_capabilities {
            let resolved_max = max_caps.resolve_workspace(workspace.as_ref()).ok();
            let ceiling = axp_core::expand_channel_capabilities(
                resolved_max.as_ref().unwrap_or(max_caps),
                has_terminal_profile,
            );
            for grant in resolved_caps.grants() {
                if !ceiling.permits(grant) {
                    let wire =
                        axp_core::wire_capability_for(grant, workspace.as_ref(), opaque_workspace);
                    let wire_str = wire.as_str();
                    return Err(TransportError::PolicyDenied(format!(
                        "capability `{wire_str}` exceeds server policy ceiling"
                    )));
                }
            }
        }

        if let Some(env_snap) = &env_snap {
            let can_observe = resolved_caps.permits(
                &axp_core::RuntimeCapability::EnvironmentObserve(env_snap.environment_id.clone()),
            );
            let can_bind = resolved_caps.permits(&axp_core::RuntimeCapability::EnvironmentBind(
                env_snap.environment_id.clone(),
            ));
            if !can_bind {
                if !can_observe {
                    return Err(axp_core::Error::EnvironmentNotFound {
                        environment_id: env_snap.environment_id.clone(),
                    }
                    .into());
                }
                return Err(axp_core::Error::CapabilityDenied {
                    required: format!("environment.bind({})", env_snap.environment_id),
                }
                .into());
            }
            state
                .runtime
                .environments()
                .check_binding_invariant_for_caps(
                    &env_snap.environment_id,
                    can_observe,
                    &resolved_caps,
                    workspace.as_ref(),
                )?;
        }

        let has_net_connect = resolved_caps
            .grants()
            .iter()
            .any(|g| matches!(g, axp_core::RuntimeCapability::NetConnect(_)));
        let egress = if sandbox_tier != EnforcementTier::DevNone && has_net_connect {
            state
                .runtime
                .egress_availability_for_session(sandbox_tier, env_snap.is_some())
                .await
        } else {
            axp_core::EgressAvailability::BackendUnavailable
        };
        let required_guarantees = req.required_guarantees.as_deref().unwrap_or(&[]);
        let bound_ctx = env_snap
            .as_ref()
            .map(|s| axp_core::BoundEnvironmentContext {
                guarantees: &s.guarantees,
                grants_enforced: s.grants_enforced,
            });
        if let Some(state_dir) = effective_state_dir {
            axp_core::check_grants_against_state_dir(
                &resolved_caps,
                workspace.as_ref(),
                opaque_workspace,
                state_dir,
            )?;
        }

        if is_v1
            && (req.sandbox_tier.is_some()
                || resolved_caps
                    .grants()
                    .iter()
                    .any(|g| matches!(g, axp_core::RuntimeCapability::ProcSpawn)))
            && let Err(reason) = axp_core::host_can_run_tier(sandbox_tier)
        {
            return Err(axp_core::Error::TierUnavailable {
                tier: sandbox_tier,
                reason,
            }
            .into());
        }

        let grants = axp_core::evaluate_grants_with_context(
            &resolved_caps,
            sandbox_tier,
            workspace.as_ref(),
            opaque_workspace,
            state.policy.enforce_artifact_read_grant,
            has_terminal_profile,
            required_guarantees,
            egress,
            bound_ctx,
        )?;

        let max_sessions = state.sessions.max_sessions();
        if state.sessions.len() >= max_sessions {
            return Err(axp_core::Error::resource_limit(
                "max_sessions",
                format!("maximum open sessions ({max_sessions}) reached"),
            )
            .into());
        }
        let id = state.next_session_id()?;
        let cap_token = axp_core::CapToken::generate()?;
        let bound_env_never_adopts = env_snap.as_ref().is_some_and(|s| !s.survives_restart);
        let reattach_running = durable
            && state.runtime.is_durable()
            && !state.policy.reattach_window.is_zero()
            && !bound_env_never_adopts;
        let mut lifecycle = SessionLifecycle::new()
            .with_durable(durable && state.runtime.is_durable())
            .with_reattach_running(reattach_running);
        lifecycle.idle_timeout_ms = state
            .policy
            .session_idle_timeout
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let resp = SessionOpenResponse::new(id.clone(), sandbox_tier, cap_token.expose())
            .with_protocol_version(negotiated_version.clone())
            .with_host_id(state.policy.host_id.clone())
            .with_resources(resources.clone())
            .with_profiles(negotiated_profiles.clone())
            .with_grants(grants)
            .with_lifecycle(lifecycle);
        state.sessions.open_with_options_and_extensions(
            id.clone(),
            workspace,
            sandbox_tier,
            resolved_caps,
            cap_token,
            axp_core::SessionOptions {
                allow_in_process_providers: state.policy.allow_in_process_providers,
                protocol_version: negotiated_version,
                negotiated_profiles,
                resources,
                opaque_workspace,
                idle_timeout: state.policy.session_idle_timeout,
                max_egress_audit_events: state.policy.max_egress_audit_events,
                bound_environment: env_snap
                    .as_ref()
                    .map(|s| (s.environment_id.clone(), s.generation)),
                ephemeral_workspace: stored_ephemeral_dir(&ephemeral_guard),
                durable,
            },
            extensions,
        )?;
        finish_session_sandbox(state, &id, &mut ephemeral_guard).await?;
        Ok(resp)
    }
}

/// The per-session directory a durable host stores with the session, so the
/// server removes it when the session ends after a restart. On Windows the
/// session's AppContainer profile owns it instead (RFC 0007 §5).
fn stored_ephemeral_dir(guard: &EphemeralDirGuard) -> Option<PathBuf> {
    if cfg!(target_os = "windows") {
        None
    } else {
        guard.0.clone()
    }
}

struct EphemeralDirGuard(Option<PathBuf>);

impl Drop for EphemeralDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// Create the Windows sandbox of a session that just opened (RFC 0007 §§2, 5).
///
/// On an error the session closes and the error goes to the client, so
/// `session.open` fails at open. A Windows AppContainer profile takes over an
/// ephemeral workspace and removes it at teardown step 4. Otherwise the server
/// state keeps the directory for the session close.
async fn finish_session_sandbox(
    state: &AppState,
    id: &SessionId,
    ephemeral_guard: &mut EphemeralDirGuard,
) -> Result<(), TransportError> {
    let owned = match state
        .runtime
        .prepare_session_sandbox(id, ephemeral_guard.0.clone(), None)
        .await
    {
        Ok(owned) => owned,
        Err(err) => {
            let _ = state.runtime.close_session_async(id).await;
            return Err(err.into());
        }
    };
    if let Some(dir) = ephemeral_guard.0.take()
        && !owned
    {
        state.register_ephemeral_workspace(id.clone(), dir);
    }
    Ok(())
}

fn create_ephemeral_session_dir(root: &std::path::Path) -> Result<PathBuf, TransportError> {
    let suffix = axp_core::CapToken::generate()?.expose().to_owned();
    let subdir = root.join(format!("sess_{suffix}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&subdir)
            .map_err(|e| TransportError::Internal(format!("create session workspace: {e}")))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir(&subdir)
            .map_err(|e| TransportError::Internal(format!("create session workspace: {e}")))?;
        #[cfg(target_os = "windows")]
        axp_core::ensure_protected_owner_system_dacl(&subdir, true).map_err(|e| {
            TransportError::Internal(format!("protect session workspace DACL: {e}"))
        })?;
    }
    Ok(subdir)
}

/// Handle `session.delegate`: mint an attenuated child session linked to a live parent session.
pub(crate) async fn session_delegate(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<serde_json::Value, TransportError> {
    let (_, is_v1) = authorize_raw_session(state, &params, None)?;
    if is_v1 {
        crate::strict_validate::validate_rpc_request_v1("session.delegate", &params, raw, None)?;
    }
    let req = parse_params::<SessionDelegateRequest>(params)?;
    let delegated = state
        .runtime
        .delegate_session_with_resources(
            &req.session_id,
            &req.capabilities,
            req.resources.as_deref(),
            req.ttl_secs,
            req.allow_in_process_providers,
            state.policy.enforce_artifact_read_grant,
        )
        .map_err(|err| match err {
            axp_core::Error::CapabilityDenied { required } if is_v1 => {
                axp_core::Error::DelegationWidens {
                    reason: format!("the parent session does not hold `{required}`"),
                    uncovered: Some(vec![required]),
                }
                .into()
            }
            other => map_session_missing_to_unauthorized(other),
        })?;
    if let Err(err) = state
        .runtime
        .prepare_session_sandbox(&delegated.session_id, None, Some(&req.session_id))
        .await
    {
        let _ = state
            .runtime
            .close_session_async(&delegated.session_id)
            .await;
        return Err(err.into());
    }
    let mut resp = SessionDelegateResponse::new(
        delegated.session_id,
        delegated.granted_tier,
        delegated.cap_token.expose(),
    );
    resp.resources = Some(delegated.resources);
    resp.grants = Some(delegated.grants);
    to_value(&resp)
}

/// Handle `session.close`: close a live session.
///
/// The caller is authenticated first (unknown session or invalid capability
/// token → `UNAUTHORIZED`, indistinguishably). Marks the session as closing,
/// cancels all running jobs owned by the session, and removes the session from
/// the live store so subsequent authenticated calls fail authorization.
pub(crate) async fn session_close(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<serde_json::Value, TransportError> {
    let (_, is_v1) = authorize_raw_session(state, &params, None)?;
    if is_v1 {
        crate::strict_validate::validate_rpc_request_v1("session.close", &params, raw, None)?;
    }
    let req = parse_params::<SessionCloseRequest>(params)?;
    state
        .runtime
        .close_session_async(&req.session_id)
        .await
        .map_err(|_| TransportError::Unauthorized)?;
    state.cleanup_ephemeral_workspace(&req.session_id);
    state.purge_inactive_attach_tickets();
    to_value(&SessionCloseResponse::new(true))
}

/// Handle `session.audit`: return audit events for a live session.
///
/// The caller is authenticated first (unknown session or invalid capability
/// token → `UNAUTHORIZED`, indistinguishably). Audit events are mapped to wire
/// values while holding the session read lock and serialized after the lock is
/// released.
pub(crate) async fn session_audit(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<SessionAuditResponse, TransportError> {
    let (_, is_v1) = authorize_raw_session(state, &params, None)?;
    if is_v1 {
        crate::strict_validate::validate_rpc_request_v1("session.audit", &params, raw, None)?;
    }
    let req = parse_params::<SessionAuditRequest>(params)?;
    let limit = match req.limit {
        Some(0) => {
            return Err(TransportError::InvalidParams(
                "session.audit `limit` must be between 1 and 10000".to_owned(),
            ));
        }
        Some(n) => {
            let max = axp_core::DEFAULT_MAX_AUDIT_EVENTS as u64;
            if n > max {
                return Err(TransportError::InvalidParams(format!(
                    "session.audit `limit` must be between 1 and {max}"
                )));
            }
            Some(n as usize)
        }
        None => None,
    };
    let (events, truncated, has_more) = {
        let session = state
            .sessions
            .get(&req.session_id)
            .ok_or(TransportError::Unauthorized)?;
        let guard = session.read().unwrap_or_else(|p| p.into_inner());
        let (page, truncated, has_more) = guard.audit_snapshot(req.after_seq, limit);
        let out = page
            .iter()
            .map(audit_event_to_wire)
            .collect::<Result<Vec<_>, _>>()?;
        (out, truncated, has_more)
    };
    Ok(SessionAuditResponse::new(events)
        .with_truncated(truncated)
        .with_has_more(has_more))
}

/// Handle `axp.index`: return the capability catalog for a session.
///
/// The caller is authenticated first (unknown session or invalid capability
/// token → `UNAUTHORIZED`, indistinguishably). The returned catalog is scoped
/// to the session grants and optional namespace, keyword query, and pagination.
pub(crate) async fn index_typed(
    state: &AppState,
    req: IndexRequest,
) -> Result<axp_proto::IndexResponse, TransportError> {
    require_authorized_session(state, &req.session_id, &req.cap_token)?;
    state
        .runtime
        .index_filtered_with_query(
            &req.session_id,
            req.namespace.as_deref(),
            req.query.as_deref(),
            req.cursor.as_deref(),
            req.limit,
        )
        .map_err(map_session_missing_to_unauthorized)
}

pub(crate) async fn index(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<axp_proto::IndexResponse, TransportError> {
    let (_, is_v1) = authorize_raw_session(state, &params, None)?;
    if is_v1 {
        crate::strict_validate::validate_rpc_request_v1("axp.index", &params, raw, None)?;
    }
    let req = parse_params::<IndexRequest>(params)?;
    index_typed(state, req).await
}

/// Handle `state.list`: list read-only host state summaries, optionally filtered by URI prefix.
pub(crate) async fn state_list(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<axp_proto::StateListResponse, TransportError> {
    let (_, is_v1) = authorize_raw_session(state, &params, Some(PROFILE_STATE))?;
    if is_v1 {
        crate::strict_validate::validate_rpc_request_v1("state.list", &params, raw, None)?;
    }
    let req = parse_params::<StateListRequest>(params)?;
    state
        .runtime
        .list_state(&req.session_id, req.prefix.as_deref())
        .map_err(map_session_missing_to_unauthorized)
}

/// Handle `state.read`: read one host state entry by URI.
pub(crate) async fn state_read_typed(
    state: &AppState,
    req: StateReadRequest,
) -> Result<axp_proto::StateReadResponse, TransportError> {
    require_authorized_session_with_profile(state, &req.session_id, &req.cap_token, PROFILE_STATE)?;
    state
        .runtime
        .read_state_when_known(&req.session_id, &req.uri)
        .await
        .map_err(map_session_missing_to_unauthorized)
}

pub(crate) async fn state_read(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<axp_proto::StateReadResponse, TransportError> {
    let (_, is_v1) = authorize_raw_session(state, &params, Some(PROFILE_STATE))?;
    if is_v1 {
        crate::strict_validate::validate_rpc_request_v1("state.read", &params, raw, None)?;
    }
    let req = parse_params::<StateReadRequest>(params)?;
    state_read_typed(state, req).await
}

/// Handle `state.read_batch`: read multiple host state entries by URI.
pub(crate) async fn state_read_batch(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<axp_proto::StateReadBatchResponse, TransportError> {
    let (_, is_v1) = authorize_raw_session(state, &params, Some(PROFILE_STATE))?;
    if is_v1 {
        crate::strict_validate::validate_rpc_request_v1("state.read_batch", &params, raw, None)?;
    }
    let req = parse_params::<StateReadBatchRequest>(params)?;
    state
        .runtime
        .read_state_batch_when_known(&req.session_id, &req.uris)
        .await
        .map_err(map_session_missing_to_unauthorized)
}

/// Handle `axp.describe`: return full detail for one capability by name.
///
/// The caller is authenticated first (unknown session or invalid capability
/// token → `UNAUTHORIZED`, indistinguishably). The capability name is then
/// resolved within the session-scoped catalog (unknown or ungranted name →
/// `NOT_FOUND`).
pub(crate) async fn describe_typed(
    state: &AppState,
    req: DescribeRequest,
) -> Result<axp_proto::CapabilityDetail, TransportError> {
    let capabilities = authenticated_session_capabilities(state, &req.session_id, &req.cap_token)?;
    let reg = state.registry.read().unwrap_or_else(|p| p.into_inner());
    Ok(reg.describe_for_capabilities(&req.name, &capabilities)?)
}

pub(crate) async fn describe(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<axp_proto::CapabilityDetail, TransportError> {
    let (_, is_v1) = authorize_raw_session(state, &params, None)?;
    if is_v1 {
        crate::strict_validate::validate_rpc_request_v1("axp.describe", &params, raw, None)?;
    }
    let req = parse_params::<DescribeRequest>(params)?;
    describe_typed(state, req).await
}

/// Handle `axp.describe_batch`: return full detail for multiple capabilities by name.
///
/// The caller is authenticated first (unknown session or invalid capability
/// token → `UNAUTHORIZED`, indistinguishably). Every requested capability name
/// is validated within the session-scoped catalog (unknown or ungranted name →
/// `NOT_FOUND`).
pub(crate) async fn describe_batch(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<axp_proto::DescribeBatchResponse, TransportError> {
    let (_, is_v1) = authorize_raw_session(state, &params, None)?;
    if is_v1 {
        crate::strict_validate::validate_rpc_request_v1("axp.describe_batch", &params, raw, None)?;
    }
    let req = parse_params::<DescribeBatchRequest>(params)?;
    state
        .runtime
        .describe_batch(&req.session_id, &req.names)
        .map_err(map_session_missing_to_unauthorized)
}

fn profile_not_negotiated() -> TransportError {
    axp_core::Error::NotImplemented("profile not negotiated").into()
}

fn payload_kind_not_enabled() -> TransportError {
    axp_core::Error::NotImplemented("execution payload kind not enabled").into()
}

/// What the gate of `job.start` needs from a session: the `execution` profile, and support for
/// the payload kind `member`.
pub(crate) fn job_start_facts(session: &axp_core::Session, member: &str) -> (bool, bool) {
    (
        session.has_profile(PROFILE_EXECUTION),
        if member == "code" {
            session.supports_code_jobs()
        } else {
            session.supports_execution_member(member)
        },
    )
}

/// Refuse a `job.start` whose session lacks the `execution` profile or the payload kind.
/// `kind_first` puts the kind check before the profile check, as a `code` job needs.
pub(crate) fn job_start_gate(
    kind_first: bool,
    has_execution: bool,
    supports_member: bool,
) -> Result<(), TransportError> {
    if kind_first && !supports_member {
        return Err(payload_kind_not_enabled());
    }
    if !has_execution {
        return Err(profile_not_negotiated());
    }
    if !supports_member {
        return Err(payload_kind_not_enabled());
    }
    Ok(())
}

/// Handle `job.start`: start a new job in an existing session.
///
/// The caller is authenticated first (unknown session or invalid capability
/// token → `UNAUTHORIZED`, indistinguishably) BEFORE any engine delegation.
/// On success, delegates to [`JobEngine::start`]; the engine performs all
/// capability/cwd validation.
pub(crate) async fn job_start_typed(
    state: &AppState,
    req: JobStartRequest,
) -> Result<axp_proto::JobStartResponse, TransportError> {
    let member = match &req.payload {
        JobPayload::Command { .. } => "command",
        JobPayload::Code { .. } => "code",
        JobPayload::Capability { .. } => "capability",
        _ => "unknown",
    };
    let (has_profile, supports_member) = state
        .sessions
        .authorize_and_read(&req.session_id, &req.cap_token, |guard| {
            job_start_facts(guard, member)
        })
        .ok_or(TransportError::Unauthorized)?;
    job_start_gate(false, has_profile, supports_member)?;
    state
        .runtime
        .start_job_response(&req)
        .await
        .map_err(map_session_missing_to_unauthorized)
}

pub(crate) async fn job_start(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<axp_proto::JobStartResponse, TransportError> {
    let (session_id, is_v1) = authorize_raw_session(state, &params, None)?;
    let raw_kind = params.get("kind").and_then(|v| v.as_str());
    let (has_execution, supports_code) = state
        .sessions
        .get(&session_id)
        .map(|handle| {
            let guard = handle.read().unwrap_or_else(|p| p.into_inner());
            (
                guard.has_profile(PROFILE_EXECUTION),
                guard.supports_code_jobs(),
            )
        })
        .ok_or(TransportError::Unauthorized)?;
    if raw_kind == Some("code") {
        if !supports_code {
            return Err(payload_kind_not_enabled());
        }
    } else if !has_execution {
        return Err(profile_not_negotiated());
    }
    if is_v1 {
        crate::strict_validate::validate_rpc_request_v1("job.start", &params, raw, None)?;
    }
    let req = parse_params::<JobStartRequest>(params)?;
    job_start_typed(state, req).await
}

/// Handle `job.status`: return the current status of a job.
///
/// The caller is authenticated first (unknown session or invalid capability
/// token → `UNAUTHORIZED`, indistinguishably) BEFORE any engine delegation.
/// Delegates to [`JobEngine::status`]; returns `NOT_FOUND` if the job is
/// unknown or not owned by the specified session.
pub(crate) async fn job_status(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<axp_proto::JobStatusResponse, TransportError> {
    let (_, is_v1) = authorize_raw_session(state, &params, Some(PROFILE_EXECUTION))?;
    if is_v1 {
        crate::strict_validate::validate_rpc_request_v1("job.status", &params, raw, None)?;
    }
    let req = parse_params::<JobStatusRequest>(params)?;
    Ok(state.engine.status(&req)?)
}

/// Handle `job.attach_ticket`: mint a short-lived, single-use ticket for `GET` SSE streams.
pub(crate) async fn job_attach_ticket(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<serde_json::Value, TransportError> {
    let (session_id, is_v1) = authorize_raw_session(state, &params, None)?;
    if is_v1 {
        // The target is flattened into `params`, so `kind` sits at the top level. The
        // profile of the kind comes before the field checks. A `0.2.0` session keeps its
        // order: parse first, then the profile.
        match params.get("kind").and_then(|v| v.as_str()) {
            Some("job") => require_session_profile(state, &session_id, PROFILE_EXECUTION)?,
            Some("state_subscribe") => {
                require_session_profile(state, &session_id, PROFILE_STATE)?;
            }
            Some("channel") => require_session_profile(state, &session_id, PROFILE_CHANNEL)?,
            _ => {}
        }
        crate::strict_validate::validate_rpc_request_v1("job.attach_ticket", &params, raw, None)?;
    }
    let req = parse_params::<axp_proto::JobAttachTicketRequest>(params)?;
    match &req.target {
        axp_proto::AttachTicketTarget::Job { job_id } => {
            require_session_profile(state, &req.session_id, PROFILE_EXECUTION)?;
            let _ = state.engine.status(&JobStatusRequest::new(
                req.session_id.clone(),
                req.cap_token.clone(),
                job_id.clone(),
            ))?;
        }
        axp_proto::AttachTicketTarget::StateSubscribe { .. } => {
            require_session_profile(state, &req.session_id, PROFILE_STATE)?;
        }
        axp_proto::AttachTicketTarget::Channel { .. } => {
            return Err(TransportError::InvalidParams(
                "use channel.attach_ticket for channel attachments".to_string(),
            ));
        }
        _ => {
            return Err(TransportError::InvalidParams(
                "unsupported attach ticket target".to_string(),
            ));
        }
    }
    let resp = state
        .mint_attach_ticket(req.session_id, req.target)
        .map_err(TransportError::from)?;
    to_value(&resp)
}

/// Handle `job.cancel`: cancel a running job.
///
/// The caller is authenticated first (unknown session or invalid capability
/// token → `UNAUTHORIZED`, indistinguishably) BEFORE any engine delegation.
/// Delegates to [`JobEngine::cancel`]; returns `NOT_FOUND` if the job is
/// unknown or not owned by the specified session.  Returns `ok: false` (not an
/// error) when the job has already finished.
pub(crate) async fn job_cancel(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<serde_json::Value, TransportError> {
    let (_, is_v1) = authorize_raw_session(state, &params, Some(PROFILE_EXECUTION))?;
    if is_v1 {
        crate::strict_validate::validate_rpc_request_v1("job.cancel", &params, raw, None)?;
    }
    let req = parse_params::<JobCancelRequest>(params)?;
    let resp = state.engine.cancel(&req)?;
    to_value(&resp)
}

/// Handle `job.respond`: resolve a pending approval prompt on a paused job.
pub(crate) async fn job_respond(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<serde_json::Value, TransportError> {
    let (_, is_v1) = authorize_raw_session(state, &params, Some(PROFILE_EXECUTION))?;
    if is_v1 {
        crate::strict_validate::validate_rpc_request_v1("job.respond", &params, raw, None)?;
    }
    let req = parse_params::<JobRespondRequest>(params)?;
    let resp = state.engine.respond(&req)?;
    to_value(&resp)
}

// ── Channel handlers (RFC 0003) ────────────────────────────────────────────────

/// Handle `channel.open`: open a session-scoped channel and populate the configured binding path.
pub(crate) async fn channel_open(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<serde_json::Value, TransportError> {
    let (_, is_v1) = authorize_raw_session(state, &params, Some(PROFILE_CHANNEL))?;
    if is_v1 {
        crate::strict_validate::validate_rpc_request_v1("channel.open", &params, raw, None)?;
    }
    let req = parse_params::<ChannelOpenRequest>(params)?;
    let mut resp = state
        .runtime
        .open_channel(
            &req.session_id,
            &req.kind,
            req.resource,
            req.params,
            req.bindings,
            req.idempotency_key.as_deref(),
        )
        .await
        .map_err(map_session_missing_to_unauthorized)?;
    resp.binding.path = Some(state.policy.base_path.channel_attach_path());
    to_value(&resp)
}

/// Handle `channel.status`: return current status of a reachable channel.
pub(crate) async fn channel_status(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<serde_json::Value, TransportError> {
    let (_, is_v1) = authorize_raw_session(state, &params, Some(PROFILE_CHANNEL))?;
    if is_v1 {
        crate::strict_validate::validate_rpc_request_v1("channel.status", &params, raw, None)?;
    }
    let req = parse_params::<ChannelStatusRequest>(params)?;
    let resp = state
        .runtime
        .channel_status_when_known(&req.session_id, &req.channel_id)
        .await
        .map_err(map_session_missing_to_unauthorized)?;
    to_value(&resp)
}

/// Handle `channel.list`: list all reachable channels covered by the session's grants.
pub(crate) async fn channel_list(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<serde_json::Value, TransportError> {
    let (_, is_v1) = authorize_raw_session(state, &params, Some(PROFILE_CHANNEL))?;
    if is_v1 {
        crate::strict_validate::validate_rpc_request_v1("channel.list", &params, raw, None)?;
    }
    let req = parse_params::<ChannelListRequest>(params)?;
    let resp = state
        .runtime
        .list_channels(&req.session_id, req.kind.as_deref())
        .map_err(map_session_missing_to_unauthorized)?;
    to_value(&resp)
}

/// Handle `channel.close`: close a reachable channel covered by a `channel.control` grant.
pub(crate) async fn channel_close(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<serde_json::Value, TransportError> {
    let (_, is_v1) = authorize_raw_session(state, &params, Some(PROFILE_CHANNEL))?;
    if is_v1 {
        crate::strict_validate::validate_rpc_request_v1("channel.close", &params, raw, None)?;
    }
    let req = parse_params::<ChannelCloseRequest>(params)?;
    let resp = state
        .runtime
        .close_channel(&req.session_id, &req.channel_id)
        .await
        .map_err(map_session_missing_to_unauthorized)?;
    to_value(&resp)
}

/// Handle `channel.attach_ticket`: mint a short-lived, single-use WebSocket attach ticket.
pub(crate) async fn channel_attach_ticket(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<serde_json::Value, TransportError> {
    let (_, is_v1) = authorize_raw_session(state, &params, Some(PROFILE_CHANNEL))?;
    if is_v1 {
        crate::strict_validate::validate_rpc_request_v1(
            "channel.attach_ticket",
            &params,
            raw,
            None,
        )?;
    }
    let req = parse_params::<ChannelAttachTicketRequest>(params)?;
    let caps = authenticated_session_capabilities(state, &req.session_id, &req.cap_token)?;

    let channel = state
        .runtime
        .channels()
        .get(&req.channel_id)
        .ok_or_else(|| axp_core::Error::ChannelNotFound {
            channel_id: req.channel_id.clone(),
        })?;
    if !axp_core::is_session_reachable(&state.sessions, &req.session_id, channel.owner_session_id())
    {
        return Err(axp_core::Error::ChannelNotFound {
            channel_id: req.channel_id.clone(),
        }
        .into());
    }

    let kind = channel.kind();
    let required_cap = match req.role {
        ChannelRole::Control => axp_core::RuntimeCapability::ChannelControl {
            kind: kind.to_owned(),
            channel_id: Some(req.channel_id.clone()),
        },
        ChannelRole::Observe => axp_core::RuntimeCapability::ChannelObserve {
            kind: kind.to_owned(),
            channel_id: Some(req.channel_id.clone()),
        },
    };
    if !caps.permits(&required_cap) {
        let required = match req.role {
            ChannelRole::Control => format!("channel.control({kind},{})", req.channel_id),
            ChannelRole::Observe => format!("channel.observe({kind},{})", req.channel_id),
        };
        return Err(axp_core::Error::CapabilityDenied { required }.into());
    }

    let ticket_resp = state
        .mint_attach_ticket(
            req.session_id,
            axp_proto::AttachTicketTarget::Channel {
                channel_id: req.channel_id,
                role: req.role,
            },
        )
        .map_err(TransportError::from)?;
    let resp = ChannelAttachTicketResponse {
        ticket: ticket_resp.ticket,
        expires_at_millis: ticket_resp.expires_at_millis,
    };
    to_value(&resp)
}

// ── Lease handlers (RFC 0004) ──────────────────────────────────────────────────

/// Handle `lease.acquire`: acquire, request, or take over a control lease on a channel.
pub(crate) async fn lease_acquire(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<serde_json::Value, TransportError> {
    let (_, is_v1) = authorize_raw_session(state, &params, Some(PROFILE_LEASE))?;
    if is_v1 {
        crate::strict_validate::validate_rpc_request_v1("lease.acquire", &params, raw, None)?;
    }
    let req = parse_params::<LeaseAcquireRequest>(params)?;
    let resp = state
        .runtime
        .lease_acquire(
            &req.session_id,
            &req.channel_id,
            req.mode,
            req.ttl_ms,
            req.actor,
            req.note,
        )
        .await
        .map_err(map_session_missing_to_unauthorized)?;
    to_value(&resp)
}

/// Handle `lease.renew`: renew a held control lease.
pub(crate) async fn lease_renew(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<serde_json::Value, TransportError> {
    let (_, is_v1) = authorize_raw_session(state, &params, Some(PROFILE_LEASE))?;
    if is_v1 {
        crate::strict_validate::validate_rpc_request_v1("lease.renew", &params, raw, None)?;
    }
    let req = parse_params::<LeaseRenewRequest>(params)?;
    let resp = state
        .runtime
        .lease_renew(&req.session_id, &req.lease_id, req.ttl_ms)
        .await
        .map_err(map_session_missing_to_unauthorized)?;
    to_value(&resp)
}

/// Handle `lease.release`: release a held control lease or cancel a pending lease request.
pub(crate) async fn lease_release(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<serde_json::Value, TransportError> {
    let (_, is_v1) = authorize_raw_session(state, &params, Some(PROFILE_LEASE))?;
    if is_v1 {
        crate::strict_validate::validate_rpc_request_v1("lease.release", &params, raw, None)?;
    }
    let req = parse_params::<LeaseReleaseRequest>(params)?;
    let resp = state
        .runtime
        .lease_release(&req.session_id, &req.lease_id, req.restore)
        .await
        .map_err(map_session_missing_to_unauthorized)?;
    to_value(&resp)
}

// ── Environment handlers (RFC 0006) ────────────────────────────────────────────

fn has_environment_create_member(
    state: &AppState,
    session_id: &SessionId,
) -> Result<bool, TransportError> {
    Ok(state
        .sessions
        .get(session_id)
        .ok_or(TransportError::Unauthorized)?
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .negotiated_profiles
        .get(axp_proto::PROFILE_ENVIRONMENT)
        .is_some_and(|p| p.optional.iter().any(|m| m == "create")))
}

fn require_environment_create_member(
    state: &AppState,
    session_id: &SessionId,
) -> Result<(), TransportError> {
    if !has_environment_create_member(state, session_id)? {
        return Err(axp_core::Error::NotImplemented(
            "environment create/remove is not enabled on this host",
        )
        .into());
    }
    Ok(())
}

/// Handle `environment.create`: create a new host-managed environment from a template.
pub(crate) async fn environment_create(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<serde_json::Value, TransportError> {
    let (session_id, is_v1) =
        authorize_raw_session(state, &params, Some(axp_proto::PROFILE_ENVIRONMENT))?;
    require_environment_create_member(state, &session_id)?;
    if is_v1 {
        crate::strict_validate::validate_rpc_request_v1("environment.create", &params, raw, None)?;
    }
    let req = parse_params::<axp_proto::EnvironmentCreateRequest>(params)?;
    let resp = state
        .runtime
        .environments()
        .create_environment(
            &req.session_id,
            &req.template,
            &req.capabilities,
            req.required_guarantees.as_deref(),
            req.idempotency_key.as_deref(),
        )
        .await?;
    to_value(&resp)
}

/// Handle `environment.status`: return current status of a reachable environment.
pub(crate) async fn environment_status(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<serde_json::Value, TransportError> {
    let (_, is_v1) = authorize_raw_session(state, &params, Some(axp_proto::PROFILE_ENVIRONMENT))?;
    if is_v1 {
        crate::strict_validate::validate_rpc_request_v1("environment.status", &params, raw, None)?;
    }
    let req = parse_params::<axp_proto::EnvironmentStatusRequest>(params)?;
    let resp = state
        .runtime
        .environments()
        .status(&req.session_id, req.environment_id.as_str(), req.wait_ms)
        .await?;
    to_value(&resp)
}

/// Handle `environment.list`: list reachable environments and templates.
pub(crate) async fn environment_list(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<serde_json::Value, TransportError> {
    let (_, is_v1) = authorize_raw_session(state, &params, Some(axp_proto::PROFILE_ENVIRONMENT))?;
    if is_v1 {
        crate::strict_validate::validate_rpc_request_v1("environment.list", &params, raw, None)?;
    }
    let req = parse_params::<axp_proto::EnvironmentListRequest>(params)?;
    let allow_create = has_environment_create_member(state, &req.session_id)?;
    let mut resp = state.runtime.environments().list(&req.session_id).await?;
    if !allow_create {
        resp.templates.clear();
    }
    to_value(&resp)
}

/// Handle `environment.remove`: remove a dynamically created environment.
pub(crate) async fn environment_remove(
    state: &AppState,
    params: serde_json::Value,
    raw: Option<&[u8]>,
) -> Result<serde_json::Value, TransportError> {
    let (session_id, is_v1) =
        authorize_raw_session(state, &params, Some(axp_proto::PROFILE_ENVIRONMENT))?;
    require_environment_create_member(state, &session_id)?;
    if is_v1 {
        crate::strict_validate::validate_rpc_request_v1("environment.remove", &params, raw, None)?;
    }
    let req = parse_params::<axp_proto::EnvironmentRemoveRequest>(params)?;
    let resp = state
        .runtime
        .environments()
        .remove(&req.session_id, req.environment_id.as_str())
        .await?;
    to_value(&resp)
}

// ── Artifact data plane handlers ───────────────────────────────────────────────

fn default_error_detail_for_code(code: i64) -> axp_proto::ErrorDetail {
    use axp_proto::{ErrorDetail, ErrorKind};

    let kind = match code {
        crate::jsonrpc::UNAUTHORIZED => ErrorKind::Unauthorized,
        crate::jsonrpc::DENIED => ErrorKind::Forbidden,
        crate::jsonrpc::CONFLICT => ErrorKind::Conflict,
        crate::jsonrpc::INVALID_PARAMS
        | crate::jsonrpc::NOT_FOUND
        | crate::jsonrpc::NOT_IMPLEMENTED => ErrorKind::InvalidParams,
        _ => ErrorKind::Internal,
    };
    ErrorDetail::new(kind)
}

/// Build a JSON error response with an HTTP `status` and `{ error: { code, message, data } }` body.
pub(crate) fn artifact_error_response(status: StatusCode, code: i64, message: &str) -> Response {
    artifact_error_response_with_detail(status, code, message, None)
}

/// Build a JSON error response with an HTTP `status` and structured [`axp_proto::ErrorDetail`].
pub(crate) fn artifact_error_response_with_detail(
    status: StatusCode,
    code: i64,
    message: &str,
    detail: Option<axp_proto::ErrorDetail>,
) -> Response {
    let resolved = detail.unwrap_or_else(|| default_error_detail_for_code(code));
    let error = match serde_json::to_value(resolved).ok() {
        Some(data) => serde_json::json!({ "code": code, "message": message, "data": data }),
        None => serde_json::json!({ "code": code, "message": message }),
    };
    crate::codec::json_response(status, &serde_json::json!({ "error": error }))
}

/// Authenticate an HTTP request using `Authorization: Bearer <token>` and `x-axp-session-id`.
///
/// Rejects missing, duplicate, or invalid credentials and closing/expired sessions with
/// [`StatusCode::UNAUTHORIZED`].
pub(crate) fn require_header_session(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<SessionId, StatusCode> {
    let Some(token) = crate::router::extract_bearer_token(headers) else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    let Some(sid_trimmed) = crate::router::extract_session_id_header(headers) else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    let session_id = SessionId(sid_trimmed.to_owned());
    if !state.sessions.authorize(&session_id, token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let Some(session) = state.sessions.get(&session_id) else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    let guard = session.read().unwrap_or_else(|p| p.into_inner());
    if guard.is_closing() || guard.is_expired() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(session_id)
}

fn parse_ascii_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

fn parse_byte_range(raw: &str, total_len: u64) -> Option<(u64, u64)> {
    if total_len == 0 {
        return None;
    }
    let trimmed = raw.trim();
    let (unit, spec) = trimmed.split_once('=')?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let spec = spec.trim();
    if spec.contains(',') {
        return None;
    }
    let (start_str, end_str) = spec.split_once('-')?;
    let start_str = start_str.trim();
    let end_str = end_str.trim();

    match (start_str.is_empty(), end_str.is_empty()) {
        (true, true) => None,
        (true, false) => {
            let suffix = parse_ascii_u64(end_str)?;
            if suffix == 0 {
                return None;
            }
            let end = total_len - 1;
            let start = total_len.saturating_sub(suffix);
            Some((start, end))
        }
        (false, true) => {
            let start = parse_ascii_u64(start_str)?;
            if start >= total_len {
                return None;
            }
            Some((start, total_len - 1))
        }
        (false, false) => {
            let start = parse_ascii_u64(start_str)?;
            let end = parse_ascii_u64(end_str)?;
            if start > end || start >= total_len {
                return None;
            }
            Some((start, end.min(total_len - 1)))
        }
    }
}

fn artifact_headers(meta: &ArtifactMeta) -> HeaderMap {
    let mut headers = HeaderMap::new();
    let content_type = HeaderValue::from_str(&meta.media_type)
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
    headers.insert(header::CONTENT_TYPE, content_type);
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Ok(etag_val) = HeaderValue::from_str(&format!("\"{}\"", meta.id)) {
        headers.insert(header::ETAG, etag_val);
    }
    if let Some(filename) = &meta.filename {
        let safe: String = filename
            .chars()
            .filter(|c| !matches!(c, '"' | '\\' | ';' | '/' | '\r' | '\n') && !c.is_control())
            .collect();
        if !safe.is_empty()
            && let Ok(disp) = HeaderValue::from_str(&format!("attachment; filename=\"{safe}\""))
        {
            headers.insert(header::CONTENT_DISPOSITION, disp);
        }
    }
    headers
}

fn range_not_satisfiable_response(total_len: u64) -> Response {
    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&format!("bytes */{total_len}")) {
        headers.insert(header::CONTENT_RANGE, val);
    }
    (StatusCode::RANGE_NOT_SATISFIABLE, headers).into_response()
}

/// Handle `PUT /artifacts`: store raw artifact bytes and return `201 Created` JSON `ArtifactMeta`.
pub(crate) async fn put_artifact(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let session_id = match require_header_session(&state, &headers) {
        Ok(sid) => sid,
        Err(status) => {
            return artifact_error_response(status, crate::jsonrpc::UNAUTHORIZED, "unauthorized");
        }
    };
    if let Err(err) = require_session_profile(&state, &session_id, PROFILE_ARTIFACT) {
        let rpc = err.to_jsonrpc_error();
        let status = if rpc.code == crate::jsonrpc::NOT_IMPLEMENTED {
            StatusCode::NOT_IMPLEMENTED
        } else {
            StatusCode::UNAUTHORIZED
        };
        return artifact_error_response_with_detail(
            status,
            rpc.code,
            &rpc.message,
            Some(err.to_error_detail()),
        );
    }

    let media_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("application/octet-stream")
        .to_owned();

    let filename = match headers.get("x-axp-filename") {
        Some(val) => match val.to_str() {
            Ok(s) => Some(s.to_owned()),
            Err(_) => {
                return artifact_error_response(
                    StatusCode::BAD_REQUEST,
                    crate::jsonrpc::INVALID_PARAMS,
                    "x-axp-filename must be valid UTF-8",
                );
            }
        },
        None => None,
    };

    match state
        .runtime
        .artifacts()
        .put_with_filename(media_type, filename, body)
    {
        Ok(meta) => crate::codec::json_response(StatusCode::CREATED, &meta),
        Err(axp_core::Error::LogBufferOverflow { cap }) => artifact_error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            crate::jsonrpc::INVALID_PARAMS,
            &format!("artifact exceeds maximum byte capacity of {cap}"),
        ),
        Err(axp_core::Error::InvalidParams { reason }) => artifact_error_response(
            StatusCode::BAD_REQUEST,
            crate::jsonrpc::INVALID_PARAMS,
            &reason,
        ),
        Err(err) => artifact_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            crate::jsonrpc::INTERNAL_ERROR,
            &err.to_string(),
        ),
    }
}

/// Answer for an artifact id that the store does not hold. A `1.x` session gets the reason
/// `not_found`. A `0.2.0` session keeps the shape of that version.
fn artifact_not_found(state: &AppState, session_id: &SessionId, id: &str) -> Response {
    let is_v1 = state
        .sessions
        .get(session_id)
        .is_some_and(|handle| handle.read().unwrap_or_else(|p| p.into_inner()).is_v1());
    let detail = is_v1.then(|| {
        default_error_detail_for_code(crate::jsonrpc::NOT_FOUND)
            .with_details(serde_json::json!({ "reason": crate::error::reason::NOT_FOUND }))
    });
    artifact_error_response_with_detail(
        StatusCode::NOT_FOUND,
        crate::jsonrpc::NOT_FOUND,
        &format!("artifact not found: {id}"),
        detail,
    )
}

/// Handle `GET /artifacts/{id}`: stream raw artifact bytes with `ETag`, `Content-Type`, and `Range`.
pub(crate) async fn get_artifact(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let session_id = match require_header_session(&state, &headers) {
        Ok(sid) => sid,
        Err(status) => {
            return artifact_error_response(status, crate::jsonrpc::UNAUTHORIZED, "unauthorized");
        }
    };
    if let Err(err) = require_session_profile(&state, &session_id, PROFILE_ARTIFACT) {
        let rpc = err.to_jsonrpc_error();
        let status = if rpc.code == crate::jsonrpc::NOT_IMPLEMENTED {
            StatusCode::NOT_IMPLEMENTED
        } else {
            StatusCode::UNAUTHORIZED
        };
        return artifact_error_response_with_detail(
            status,
            rpc.code,
            &rpc.message,
            Some(err.to_error_detail()),
        );
    }
    if state.policy.enforce_artifact_read_grant {
        let Some(handle) = state.sessions.get(&session_id) else {
            return artifact_error_response(
                StatusCode::UNAUTHORIZED,
                crate::jsonrpc::UNAUTHORIZED,
                "unauthorized",
            );
        };
        let permitted = {
            let session = handle.read().unwrap_or_else(|p| p.into_inner());
            session
                .capabilities
                .permits(&axp_core::RuntimeCapability::ArtifactRead(None))
                || (axp_core::is_valid_artifact_id(&id)
                    && session
                        .capabilities
                        .permits(&axp_core::RuntimeCapability::ArtifactRead(Some(id.clone()))))
        };
        if !permitted {
            return artifact_error_response(
                StatusCode::FORBIDDEN,
                crate::jsonrpc::DENIED,
                &format!("capability denied: requires `artifact.read({id})`"),
            );
        }
    }
    if !axp_core::is_valid_artifact_id(&id) {
        return artifact_not_found(&state, &session_id, &id);
    }

    let mut range_headers = headers.get_all(header::RANGE).iter();
    if let Some(first_range) = range_headers.next() {
        let Some(meta) = state.runtime.artifacts().meta(&id) else {
            return artifact_not_found(&state, &session_id, &id);
        };
        let total_len = meta.byte_len;
        let valid_single = range_headers.next().is_none();
        let parsed = if valid_single {
            first_range
                .to_str()
                .ok()
                .and_then(|raw| parse_byte_range(raw, total_len))
        } else {
            None
        };

        let Some((start, end)) = parsed else {
            return range_not_satisfiable_response(total_len);
        };
        let Some(end_exclusive) = end.checked_add(1) else {
            return range_not_satisfiable_response(total_len);
        };
        let Some(slice) = state
            .runtime
            .artifacts()
            .get_range(&id, start, end_exclusive)
        else {
            if state.runtime.artifacts().meta(&id).is_none() {
                return artifact_not_found(&state, &session_id, &id);
            }
            return range_not_satisfiable_response(total_len);
        };

        if slice.len() as u64 != end_exclusive - start {
            return artifact_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                crate::jsonrpc::INTERNAL_ERROR,
                "artifact byte range truncated",
            );
        }
        let mut out_headers = artifact_headers(&meta);
        if let Ok(range_val) = HeaderValue::from_str(&format!("bytes {start}-{end}/{total_len}")) {
            out_headers.insert(header::CONTENT_RANGE, range_val);
        }
        if let Ok(len_val) = HeaderValue::from_str(&slice.len().to_string()) {
            out_headers.insert(header::CONTENT_LENGTH, len_val);
        }
        return (StatusCode::PARTIAL_CONTENT, out_headers, Body::from(slice)).into_response();
    }

    let Some(artifact) = state.runtime.artifacts().get(&id) else {
        return artifact_not_found(&state, &session_id, &id);
    };

    let mut out_headers = artifact_headers(&artifact.meta);
    if let Ok(len_val) = HeaderValue::from_str(&artifact.data.len().to_string()) {
        out_headers.insert(header::CONTENT_LENGTH, len_val);
    }
    (StatusCode::OK, out_headers, Body::from(artifact.data)).into_response()
}

// ── Tests ──────────────────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use std::path::PathBuf;

    use axp_proto::{
        EnforcementTier, PROFILE_ARTIFACT, PROFILE_CHANNEL, PROFILE_CORE, PROFILE_EXECUTION,
        PROFILE_LEASE, PROFILE_STATE, PROFILE_TERMINAL, ResourceRef, SessionId, SessionOpenRequest,
    };
    use serde_json::{Value, json};

    use crate::{
        AppState, TransportError,
        jsonrpc::{
            INVALID_PARAMS, INVALID_REQUEST, JsonRpcRequest, JsonRpcResponse, METHOD_NOT_FOUND,
            NOT_FOUND, UNAUTHORIZED,
        },
        router::dispatch,
    };

    /// Call `dispatch` and return the JSON-serialized response as a `Value`.
    async fn call(state: &AppState, method: &str, params: Value) -> Value {
        let req = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(1)),
            method: method.into(),
            params,
        };
        let resp: JsonRpcResponse = dispatch(state, req).await;
        serde_json::to_value(&resp).expect("JsonRpcResponse must serialize")
    }

    /// Open a session over a real tempdir and return `(session_id, cap_token)`.
    /// Keep the caller's `dir` alive for the duration of the test so the path
    /// remains valid. The returned `cap_token` is the credential every
    /// authenticated call must present.
    async fn open_session(state: &AppState, dir: &tempfile::TempDir) -> (SessionId, String) {
        open_session_with_capabilities(state, dir, &["proc.spawn"]).await
    }

    async fn open_session_with_capabilities(
        state: &AppState,
        dir: &tempfile::TempDir,
        capabilities: &[&str],
    ) -> (SessionId, String) {
        let ws = dir.path().to_string_lossy().into_owned();
        let v = call(
            state,
            "session.open",
            json!({
                "protocol_version": "1.0.0",
                "resources": [{ "kind": "workspace", "id": ws }],
                "sandbox_tier": "dev-none",
                "capabilities": capabilities
            }),
        )
        .await;
        let id_str = v["result"]["session_id"]
            .as_str()
            .expect("session_id must be a string")
            .to_owned();
        let token = v["result"]["cap_token"]
            .as_str()
            .expect("cap_token must be a string")
            .to_owned();
        (SessionId(id_str), token)
    }

    // ── session.open ──────────────────────────────────────────────────────────

    #[tokio::test]
    async fn session_open_returns_session_id_with_s_prefix() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let v = call(
            &state,
            "session.open",
            json!({
                "protocol_version": "1.0.0",
                "resources": [{ "kind": "workspace", "id": dir.path().to_string_lossy() }],
                "sandbox_tier": "dev-none",
                "capabilities": ["proc.spawn"]
            }),
        )
        .await;
        let id = v["result"]["session_id"].as_str().expect("session_id");
        assert!(id.starts_with("s_"), "expected s_ prefix, got: {id}");
        let _dir = dir; // keep alive
    }

    // ── axp.index ─────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn session_close_invalidates_session() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session(&state, &dir).await;

        let closed = call(
            &state,
            "session.close",
            json!({ "session_id": sid.0, "cap_token": token }),
        )
        .await;
        assert_eq!(closed["result"], json!({ "ok": true }));

        let v = call(
            &state,
            "axp.index",
            json!({ "session_id": sid.0, "cap_token": token }),
        )
        .await;
        assert_eq!(
            v["error"]["code"], UNAUTHORIZED,
            "expected UNAUTHORIZED after close: {v}"
        );
        let _dir = dir;
    }

    #[tokio::test]
    async fn session_close_bad_token_returns_unauthorized() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, _token) = open_session(&state, &dir).await;

        let v = call(
            &state,
            "session.close",
            json!({ "session_id": sid.0, "cap_token": "ct_wrong" }),
        )
        .await;
        assert_eq!(
            v["error"]["code"], UNAUTHORIZED,
            "expected UNAUTHORIZED for bad token: {v}"
        );
        let _dir = dir;
    }

    #[tokio::test]
    async fn session_close_cancels_running_jobs() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session(&state, &dir).await;

        let started = call(
            &state,
            "job.start",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "kind": "command",
                "command": "sleep 30"
            }),
        )
        .await;
        let job_id = axp_proto::JobId(
            started["result"]["job_id"]
                .as_str()
                .expect("job_id must be string")
                .to_owned(),
        );
        let handle = state
            .engine
            .jobs()
            .get(&job_id)
            .expect("job must exist in store");

        let closed = call(
            &state,
            "session.close",
            json!({ "session_id": sid.0, "cap_token": token }),
        )
        .await;
        assert_eq!(closed["result"], json!({ "ok": true }));

        let mut final_status = None;
        for _ in 0..200 {
            let status = handle.read().unwrap().status.clone();
            if status.is_terminal() {
                final_status = Some(status);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(
            final_status,
            Some(axp_core::JobStatus::Killed),
            "running job should be killed when session closes"
        );
        let _dir = dir;
    }

    #[tokio::test]
    async fn session_audit_includes_open_and_job_events() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session(&state, &dir).await;

        let started = call(
            &state,
            "job.start",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "kind": "command",
                "command": "printf audit"
            }),
        )
        .await;
        let job_id = started["result"]["job_id"]
            .as_str()
            .expect("job_id must be string")
            .to_owned();

        let mut terminal = false;
        for _ in 0..100 {
            let status = call(
                &state,
                "job.status",
                json!({ "session_id": sid.0, "cap_token": token, "job_id": job_id }),
            )
            .await;
            if matches!(
                status["result"]["status"]["status"].as_str(),
                Some("exited" | "killed" | "failed")
            ) {
                terminal = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(terminal, "job did not reach terminal state");

        let audit = call(
            &state,
            "session.audit",
            json!({ "session_id": sid.0, "cap_token": token }),
        )
        .await;
        let events = audit["result"]["events"]
            .as_array()
            .expect("events must be an array");
        let names: Vec<&str> = events
            .iter()
            .filter_map(|event| event["event"].as_str())
            .collect();
        assert!(names.contains(&"session_opened"), "events: {events:?}");
        assert!(names.contains(&"job_started"), "events: {events:?}");
        assert!(names.contains(&"job_finished"), "events: {events:?}");
        assert!(
            events
                .iter()
                .all(|event| event["ts_millis"].as_u64().is_some()),
            "expected timestamps on audit events: {events:?}"
        );
        let _dir = dir;
    }

    #[tokio::test]
    async fn session_audit_records_job_start_denied_by_grants() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session_with_capabilities(&state, &dir, &[]).await;

        let denied = call(
            &state,
            "job.start",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "kind": "command",
                "command": "printf denied"
            }),
        )
        .await;
        assert!(denied["error"].is_object(), "expected an error: {denied}");

        let audit = call(
            &state,
            "session.audit",
            json!({ "session_id": sid.0, "cap_token": token }),
        )
        .await;
        let events = audit["result"]["events"]
            .as_array()
            .expect("events must be an array");
        let denied_event = events
            .iter()
            .find(|event| event["event"] == "job_denied")
            .unwrap_or_else(|| panic!("expected a job_denied event: {events:?}"));
        assert_eq!(denied_event["required"], "proc.spawn", "{denied_event}");
        assert!(
            !events.iter().any(|event| event["event"] == "job_started"),
            "a refused job must not be recorded as started: {events:?}"
        );
        let _dir = dir;
    }

    #[tokio::test]
    async fn session_audit_bad_token_returns_unauthorized() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, _token) = open_session(&state, &dir).await;

        let v = call(
            &state,
            "session.audit",
            json!({ "session_id": sid.0, "cap_token": "ct_wrong" }),
        )
        .await;
        assert_eq!(
            v["error"]["code"], UNAUTHORIZED,
            "expected UNAUTHORIZED for bad token: {v}"
        );
        let _dir = dir;
    }

    #[tokio::test]
    async fn index_valid_session_returns_builtin_entries() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) =
            open_session_with_capabilities(&state, &dir, &["tool:git_diff", "tool:git_log"]).await;

        let v = call(
            &state,
            "axp.index",
            json!({ "session_id": sid.0, "cap_token": token }),
        )
        .await;
        let entries = v["result"]["entries"]
            .as_array()
            .expect("entries must be an array");
        let names: Vec<&str> = entries.iter().filter_map(|e| e["name"].as_str()).collect();
        assert!(
            names.contains(&"git_diff"),
            "expected git_diff in index: {names:?}"
        );
        assert!(
            names.contains(&"git_log"),
            "expected git_log in index: {names:?}"
        );
        let _dir = dir; // keep alive
    }

    #[tokio::test]
    async fn index_proc_spawn_alone_returns_empty_entries() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session(&state, &dir).await;

        let v = call(
            &state,
            "axp.index",
            json!({ "session_id": sid.0, "cap_token": token }),
        )
        .await;
        let entries = v["result"]["entries"]
            .as_array()
            .expect("entries must be an array");
        assert!(
            entries.is_empty(),
            "proc.spawn alone must return empty index, got: {entries:?}"
        );

        let desc = call(
            &state,
            "axp.describe",
            json!({ "session_id": sid.0, "cap_token": token, "name": "git_diff" }),
        )
        .await;
        assert_eq!(
            desc["error"]["code"], NOT_FOUND,
            "proc.spawn alone must not expose git_diff in describe: {desc}"
        );
        let _dir = dir; // keep alive
    }

    #[tokio::test]
    async fn index_unknown_session_returns_unauthorized() {
        // Unknown session at an authenticated endpoint is deliberately
        // indistinguishable from a bad token: both yield UNAUTHORIZED (no
        // existence oracle).
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let v = call(
            &state,
            "axp.index",
            json!({ "session_id": "s_unknown", "cap_token": "ct_whatever" }),
        )
        .await;
        assert_eq!(
            v["error"]["code"], UNAUTHORIZED,
            "expected UNAUTHORIZED for unknown session: {v}"
        );
    }

    #[tokio::test]
    async fn index_tool_grant_returns_only_matching_capability() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session_with_capabilities(&state, &dir, &["tool:git_diff"]).await;

        let v = call(
            &state,
            "axp.index",
            json!({ "session_id": sid.0, "cap_token": token }),
        )
        .await;
        let entries = v["result"]["entries"]
            .as_array()
            .expect("entries must be an array");
        let names: Vec<&str> = entries.iter().filter_map(|e| e["name"].as_str()).collect();
        assert_eq!(
            names,
            vec!["git_diff"],
            "unexpected index entries: {names:?}"
        );
        let _dir = dir; // keep alive
    }

    // ── axp.describe ──────────────────────────────────────────────────────────

    #[tokio::test]
    async fn describe_unknown_capability_returns_not_found() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session(&state, &dir).await;

        let v = call(
            &state,
            "axp.describe",
            json!({ "session_id": sid.0, "cap_token": token, "name": "nonexistent_cap" }),
        )
        .await;
        assert_eq!(
            v["error"]["code"], NOT_FOUND,
            "expected NOT_FOUND for unknown capability: {v}"
        );
        let _dir = dir; // keep alive
    }

    #[tokio::test]
    async fn describe_bad_token_returns_unauthorized() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, _token) = open_session(&state, &dir).await;

        let v = call(
            &state,
            "axp.describe",
            json!({ "session_id": sid.0, "cap_token": "ct_wrong", "name": "git_diff" }),
        )
        .await;
        assert_eq!(
            v["error"]["code"], UNAUTHORIZED,
            "expected UNAUTHORIZED for bad token: {v}"
        );
        let _dir = dir; // keep alive
    }

    #[tokio::test]
    async fn describe_tool_grant_returns_matching_capability_detail() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session_with_capabilities(&state, &dir, &["tool:git_diff"]).await;

        let v = call(
            &state,
            "axp.describe",
            json!({ "session_id": sid.0, "cap_token": token, "name": "git_diff" }),
        )
        .await;
        assert_eq!(
            v["result"]["signature"], "git_diff(): string",
            "expected git_diff detail: {v}"
        );
        let _dir = dir; // keep alive
    }

    #[tokio::test]
    async fn describe_tool_grant_hides_other_capabilities() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session_with_capabilities(&state, &dir, &["tool:git_diff"]).await;

        let v = call(
            &state,
            "axp.describe",
            json!({ "session_id": sid.0, "cap_token": token, "name": "git_log" }),
        )
        .await;
        assert_eq!(
            v["error"]["code"], NOT_FOUND,
            "expected NOT_FOUND for ungranted capability: {v}"
        );
        let _dir = dir; // keep alive
    }

    // ── job.start ─────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn job_start_returns_job_id() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session(&state, &dir).await;

        let v = call(
            &state,
            "job.start",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "kind": "command",
                "command": "echo hi"
            }),
        )
        .await;
        let job_id = v["result"]["job_id"]
            .as_str()
            .expect("job_id must be string");
        assert!(
            job_id.starts_with("j_"),
            "expected j_ prefix, got: {job_id}"
        );
        let _dir = dir; // keep alive
    }

    #[tokio::test]
    async fn job_start_malformed_params_returns_invalid_params() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session(&state, &dir).await;
        let v = call(
            &state,
            "job.start",
            json!({ "session_id": sid.0, "cap_token": token /* missing kind */ }),
        )
        .await;
        assert_eq!(
            v["error"]["code"], INVALID_PARAMS,
            "expected INVALID_PARAMS for missing kind: {v}"
        );
    }

    // ── unknown / deferred methods ─────────────────────────────────────────────

    #[tokio::test]
    async fn unknown_method_returns_method_not_found() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let v = call(&state, "frobnicate", json!(null)).await;
        assert_eq!(
            v["error"]["code"], METHOD_NOT_FOUND,
            "expected METHOD_NOT_FOUND for unknown method: {v}"
        );
    }

    #[tokio::test]
    async fn job_attach_directs_to_streaming_endpoint() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let v = call(&state, "job.attach", json!(null)).await;
        assert_eq!(
            v["error"]["code"], INVALID_REQUEST,
            "expected INVALID_REQUEST for job.attach (served over GET /job/attach): {v}"
        );
    }

    #[tokio::test]
    async fn session_open_negotiates_version_and_features() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");

        let omitted_open = call(
            &state,
            "session.open",
            json!({
                "resources": [{ "kind": "workspace", "id": dir.path().to_string_lossy() }],
                "sandbox_tier": "dev-none",
                "capabilities": []
            }),
        )
        .await;
        assert_eq!(omitted_open["error"]["code"], INVALID_PARAMS);
        assert_eq!(
            omitted_open["error"]["data"]["details"]["reason"],
            "unsupported_protocol_version"
        );

        let v1_open = call(
            &state,
            "session.open",
            json!({
                "protocol_version": "1.0.0",
                "resources": [{ "kind": "workspace", "id": dir.path().to_string_lossy() }],
                "sandbox_tier": "dev-none",
                "capabilities": []
            }),
        )
        .await;
        assert_eq!(v1_open["result"]["protocol_version"], "1.0.0");

        let bad_major = call(
            &state,
            "session.open",
            json!({
                "resources": [{ "kind": "workspace", "id": dir.path().to_string_lossy() }],
                "sandbox_tier": "dev-none",
                "capabilities": [],
                "protocol_version": "2.0.0"
            }),
        )
        .await;
        assert_eq!(bad_major["error"]["code"], INVALID_PARAMS);
        assert_eq!(
            bad_major["error"]["data"]["details"]["reason"],
            "unsupported_protocol_version"
        );
    }

    #[tokio::test]
    async fn index_supports_namespace_pagination_and_rejects_bad_cursor() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session_with_capabilities(
            &state,
            &dir,
            &["tool:git_diff", "tool:git_log", "tool:read_file"],
        )
        .await;

        let p1 = call(
            &state,
            "axp.index",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "namespace": "native",
                "limit": 2
            }),
        )
        .await;
        assert_eq!(
            p1["result"]["entries"],
            json!([
                {"name": "git_diff", "desc": p1["result"]["entries"][0]["desc"]},
                {"name": "git_log", "desc": p1["result"]["entries"][1]["desc"]},
            ])
        );
        let cursor = p1["result"]["next_cursor"]
            .as_str()
            .expect("next_cursor")
            .to_owned();

        let p2 = call(
            &state,
            "axp.index",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "namespace": "native",
                "limit": 2,
                "cursor": cursor
            }),
        )
        .await;
        assert_eq!(p2["result"]["entries"].as_array().unwrap().len(), 1);
        assert_eq!(p2["result"]["entries"][0]["name"], "read_file");
        assert!(p2["result"].get("next_cursor").is_none());

        let bad_limit = call(
            &state,
            "axp.index",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "limit": 0
            }),
        )
        .await;
        assert_eq!(bad_limit["error"]["code"], INVALID_PARAMS);

        let bad_cursor = call(
            &state,
            "axp.index",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "cursor": "bad"
            }),
        )
        .await;
        assert_eq!(bad_cursor["error"]["code"], INVALID_PARAMS);
    }

    #[tokio::test]
    async fn session_delegate_and_state_dispatch_end_to_end() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        state.runtime.state().set(
            "state://project/mesh",
            "application/json",
            json!({"elements": 128}),
        );
        state.runtime.state().set(
            "state://solver/tol",
            "application/json",
            json!({"tol": 1e-6}),
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) =
            open_session_with_capabilities(&state, &dir, &["tool:git_diff", "tool:git_log"]).await;

        let delegated = call(
            &state,
            "session.delegate",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "capabilities": ["tool:git_diff"],
                "ttl_secs": 120
            }),
        )
        .await;
        assert!(
            delegated.get("error").is_none(),
            "delegate error: {delegated}"
        );
        let child_sid = delegated["result"]["session_id"]
            .as_str()
            .expect("child session_id")
            .to_owned();
        let child_tok = delegated["result"]["cap_token"]
            .as_str()
            .expect("child cap_token")
            .to_owned();

        let child_idx = call(
            &state,
            "axp.index",
            json!({ "session_id": child_sid, "cap_token": child_tok }),
        )
        .await;
        assert_eq!(child_idx["result"]["entries"].as_array().unwrap().len(), 1);
        assert_eq!(child_idx["result"]["entries"][0]["name"], "git_diff");

        let listed = call(
            &state,
            "state.list",
            json!({
                "session_id": child_sid,
                "cap_token": child_tok,
                "prefix": "state://project/"
            }),
        )
        .await;
        assert_eq!(
            listed["result"]["entries"],
            json!([{
                "uri": "state://project/mesh",
                "content_type": "application/json",
                "revision": 1
            }])
        );

        let read = call(
            &state,
            "state.read",
            json!({
                "session_id": child_sid,
                "cap_token": child_tok,
                "uri": "state://project/mesh"
            }),
        )
        .await;
        assert_eq!(read["result"]["value"], json!({"elements": 128}));

        let missing = call(
            &state,
            "state.read",
            json!({
                "session_id": child_sid,
                "cap_token": child_tok,
                "uri": "state://missing"
            }),
        )
        .await;
        assert_eq!(missing["error"]["code"], NOT_FOUND);

        let closed = call(
            &state,
            "session.close",
            json!({ "session_id": sid.0, "cap_token": token }),
        )
        .await;
        assert_eq!(closed["result"], json!({ "ok": true }));

        let after_close = call(
            &state,
            "state.list",
            json!({ "session_id": child_sid, "cap_token": child_tok }),
        )
        .await;
        assert_eq!(after_close["error"]["code"], UNAUTHORIZED);
    }

    #[tokio::test]
    async fn job_start_with_wait_ms_returns_inline_completion_or_pending_on_timeout() {
        use std::sync::Arc;

        let provider = axp_core::InProcessProvider::builder("sim")
            .capability(
                "fast_result",
                "Emit artifact and JSON result for synchronous fast-path",
                "fast_result(): object",
                json!({ "type": "object" }),
                |_params, ctx| {
                    Box::pin(async move {
                        let emitter = ctx.emitter.expect("emitter");
                        emitter
                            .emit_artifact(
                                "text/plain",
                                axum::body::Bytes::from_static(b"artifact-body"),
                            )
                            .expect("emit artifact");
                        Ok(axp_core::InProcessOutput::json(&json!({ "sum": 7 }))?
                            .with_revision("rev_sync")
                            .with_undo_token("undo_sync"))
                    })
                },
            )
            .capability(
                "slow_result",
                "Sleep past short wait_ms to exercise pending timeout path",
                "slow_result(): object",
                json!({ "type": "object" }),
                |_params, ctx| {
                    Box::pin(async move {
                        tokio::select! {
                            _ = ctx.cancel_token.cancelled() => Err(axp_core::Error::JobCancelled),
                            _ = tokio::time::sleep(std::time::Duration::from_millis(120)) => {
                                axp_core::InProcessOutput::json(&json!({ "late": true }))
                            }
                        }
                    })
                },
            )
            .build()
            .expect("valid provider");

        let mut registry = axp_core::builtin_registry();
        registry
            .register(Arc::new(provider))
            .expect("register provider");
        let state = AppState::with_registry(registry)
            .with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = state
            .runtime
            .open_session(
                Some(axp_core::Workspace::new(dir.path()).expect("workspace")),
                axp_proto::EnforcementTier::DevNone,
                axp_core::CapabilitySet::new(vec![
                    axp_core::RuntimeCapability::Tool("fast_result".into()),
                    axp_core::RuntimeCapability::Tool("slow_result".into()),
                ]),
                axp_core::SessionOptions {
                    allow_in_process_providers: true,
                    ..axp_core::SessionOptions::default()
                },
            )
            .expect("open session");
        let token_str = token.expose().to_owned();

        let fast = call(
            &state,
            "job.start",
            json!({
                "session_id": sid.0,
                "cap_token": token_str,
                "kind": "capability",
                "name": "fast_result",
                "params": {},
                "wait_ms": 2000
            }),
        )
        .await;
        assert!(fast.get("error").is_none(), "fast job.start error: {fast}");
        assert_eq!(
            fast["result"]["status"],
            json!({ "status": "exited", "code": 0 })
        );
        assert_eq!(fast["result"]["result"], json!({ "sum": 7 }));
        assert_eq!(fast["result"]["revision"], "rev_sync");
        assert_eq!(fast["result"]["undo_token"], "undo_sync");
        assert_eq!(fast["result"]["artifacts"].as_array().unwrap().len(), 1);
        assert_eq!(fast["result"]["artifacts"][0]["media_type"], "text/plain");
        assert_eq!(fast["result"]["artifacts"][0]["byte_len"], 13);

        let slow = call(
            &state,
            "job.start",
            json!({
                "session_id": sid.0,
                "cap_token": token_str,
                "kind": "capability",
                "name": "slow_result",
                "params": {},
                "wait_ms": 10
            }),
        )
        .await;
        assert!(slow.get("error").is_none(), "slow job.start error: {slow}");
        let slow_obj = slow["result"].as_object().expect("result object");
        assert!(slow_obj.contains_key("job_id"));
        assert!(!slow_obj.contains_key("status"));
        assert!(!slow_obj.contains_key("result"));
        assert!(!slow_obj.contains_key("revision"));
        assert!(!slow_obj.contains_key("undo_token"));
        assert!(!slow_obj.contains_key("artifacts"));

        state.runtime.close_session(&sid).expect("close session");
    }

    fn discovery_test_state() -> AppState {
        use std::sync::Arc;

        let descriptor = |name: &str, desc: &str, sig: &str| axp_core::CapabilityDescriptor {
            name: name.to_owned(),
            desc: desc.to_owned(),
            signature: sig.to_owned(),
            schema: json!({
                "type": "object",
                "properties": { "target": { "type": "string" } },
                "additionalProperties": false
            }),
            exec: axp_core::ExecutionSpec {
                program: "true".into(),
                args_template: Vec::new(),
            },
        };
        let provider = axp_core::NativeProvider::new(
            "eng",
            vec![
                descriptor(
                    "fea_mesh",
                    "Generate finite element mesh from CAD geometry",
                    "fea_mesh(target: string): object",
                ),
                descriptor(
                    "fea_solve",
                    "Solve linear structural step on prepared mesh",
                    "fea_solve(target: string): object",
                ),
                descriptor(
                    "stress_eval",
                    "Evaluate stress tensor from FEA displacement field",
                    "stress_eval(target: string): object",
                ),
                descriptor(
                    "material_lookup",
                    "Look up isotropic material stiffness and density values",
                    "material_lookup(target: string): object",
                ),
                descriptor(
                    "thermal_step",
                    "Compute steady heat flux from MATERIAL properties",
                    "thermal_step(target: string): object",
                ),
                descriptor(
                    "hidden_fea",
                    "Hidden FEA tool that must stay invisible to session",
                    "hidden_fea(target: string): object",
                ),
            ],
        )
        .expect("valid provider");
        let mut registry = axp_core::builtin_registry();
        registry
            .register(Arc::new(provider))
            .expect("register provider");
        AppState::with_registry(registry)
            .with_policy(crate::ServerPolicy::default().with_allow_dev_none(true))
    }

    #[tokio::test]
    async fn index_supports_case_insensitive_query_with_pagination() {
        let state = discovery_test_state();
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session_with_capabilities(
            &state,
            &dir,
            &[
                "tool:fea_mesh",
                "tool:fea_solve",
                "tool:stress_eval",
                "tool:material_lookup",
                "tool:thermal_step",
            ],
        )
        .await;

        let p1 = call(
            &state,
            "axp.index",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "query": "fea",
                "limit": 2
            }),
        )
        .await;
        let p1_names: Vec<&str> = p1["result"]["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .filter_map(|e| e["name"].as_str())
            .collect();
        assert_eq!(p1_names, vec!["fea_mesh", "fea_solve"]);
        let cursor = p1["result"]["next_cursor"]
            .as_str()
            .expect("next_cursor")
            .to_owned();

        let p2 = call(
            &state,
            "axp.index",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "query": "fea",
                "limit": 2,
                "cursor": cursor
            }),
        )
        .await;
        let p2_names: Vec<&str> = p2["result"]["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .filter_map(|e| e["name"].as_str())
            .collect();
        assert_eq!(p2_names, vec!["stress_eval"]);
        assert!(p2["result"].get("next_cursor").is_none());

        let mat = call(
            &state,
            "axp.index",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "query": "MATERIAL"
            }),
        )
        .await;
        let mat_names: Vec<&str> = mat["result"]["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .filter_map(|e| e["name"].as_str())
            .collect();
        assert_eq!(mat_names, vec!["material_lookup", "thermal_step"]);
    }

    #[tokio::test]
    async fn describe_batch_returns_multiple_and_preserves_zero_existence_oracle() {
        let state = discovery_test_state();
        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session_with_capabilities(
            &state,
            &dir,
            &["tool:fea_mesh", "tool:material_lookup"],
        )
        .await;

        let ok = call(
            &state,
            "axp.describe_batch",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "names": ["fea_mesh", "material_lookup"]
            }),
        )
        .await;
        assert!(ok.get("error").is_none(), "unexpected error: {ok}");
        assert_eq!(
            ok["result"]["capabilities"]["fea_mesh"]["signature"],
            "fea_mesh(target: string): object"
        );
        assert_eq!(
            ok["result"]["capabilities"]["material_lookup"]["signature"],
            "material_lookup(target: string): object"
        );

        let bad_token = call(
            &state,
            "axp.describe_batch",
            json!({
                "session_id": sid.0,
                "cap_token": "ct_wrong",
                "names": ["fea_mesh"]
            }),
        )
        .await;
        assert_eq!(bad_token["error"]["code"], UNAUTHORIZED);

        let too_many_names = vec!["fea_mesh"; 51];
        let over_cap = call(
            &state,
            "axp.describe_batch",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "names": too_many_names
            }),
        )
        .await;
        assert_eq!(over_cap["error"]["code"], INVALID_PARAMS);

        let ungranted = call(
            &state,
            "axp.describe_batch",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "names": ["fea_mesh", "hidden_fea"]
            }),
        )
        .await;
        let unknown = call(
            &state,
            "axp.describe_batch",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "names": ["fea_mesh", "missing_cap"]
            }),
        )
        .await;
        assert_eq!(ungranted["error"]["code"], NOT_FOUND);
        assert_eq!(unknown["error"]["code"], NOT_FOUND);
        assert_eq!(
            ungranted["error"]["message"]
                .as_str()
                .expect("message")
                .replace("hidden_fea", "<CAP>"),
            unknown["error"]["message"]
                .as_str()
                .expect("message")
                .replace("missing_cap", "<CAP>")
        );
    }

    #[tokio::test]
    async fn state_read_batch_returns_entries_and_rejects_missing_or_oversized() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        state.runtime.state().set(
            "state://project/mesh",
            "application/json",
            json!({"elements": 5000}),
        );
        state.runtime.state().set(
            "state://solver/tol",
            "application/json",
            json!({"tol": 1e-6}),
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let (sid, token) = open_session(&state, &dir).await;

        let ok = call(
            &state,
            "state.read_batch",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "uris": ["state://project/mesh", "state://solver/tol"]
            }),
        )
        .await;
        assert!(ok.get("error").is_none(), "unexpected error: {ok}");
        assert_eq!(
            ok["result"]["entries"]["state://project/mesh"]["value"],
            json!({"elements": 5000})
        );
        assert_eq!(
            ok["result"]["entries"]["state://solver/tol"]["value"],
            json!({"tol": 1e-6})
        );

        let bad_token = call(
            &state,
            "state.read_batch",
            json!({
                "session_id": sid.0,
                "cap_token": "ct_wrong",
                "uris": ["state://project/mesh"]
            }),
        )
        .await;
        assert_eq!(bad_token["error"]["code"], UNAUTHORIZED);

        let too_many_uris = vec!["state://project/mesh"; 51];
        let over_cap = call(
            &state,
            "state.read_batch",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "uris": too_many_uris
            }),
        )
        .await;
        assert_eq!(over_cap["error"]["code"], INVALID_PARAMS);

        let missing = call(
            &state,
            "state.read_batch",
            json!({
                "session_id": sid.0,
                "cap_token": token,
                "uris": ["state://project/mesh", "state://missing"]
            }),
        )
        .await;
        assert_eq!(missing["error"]["code"], NOT_FOUND);
    }

    #[tokio::test]
    async fn durable_host_reports_lifecycle_durable_and_keeps_the_token_across_a_restart() {
        let state_dir = tempfile::tempdir().expect("state dir");
        let ws = tempfile::tempdir().expect("workspace");
        let policy = crate::ServerPolicy::default()
            .with_allow_dev_none(true)
            .with_state_dir(Some(state_dir.path().to_path_buf()));
        let state = AppState::new()
            .try_with_policy(policy.clone())
            .expect("durable state");
        let opened = call(
            &state,
            "session.open",
            json!({
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "resources": [{ "kind": "workspace", "id": ws.path().to_string_lossy() }],
                "capabilities": ["proc.spawn"],
                "profiles": { "axp.state": ["0.2"] }
            }),
        )
        .await;
        assert!(opened.get("error").is_none(), "unexpected error: {opened}");
        let res = &opened["result"];
        assert_eq!(res["lifecycle"]["durable"], true);
        assert_eq!(res["lifecycle"]["reattach_running"], false);
        let sid = res["session_id"].as_str().expect("sid").to_owned();
        let tok = res["cap_token"].as_str().expect("tok").to_owned();
        drop(state);

        let state = AppState::new()
            .try_with_policy(policy)
            .expect("restarted durable state");
        let restored = state.restored_state().expect("restored state");
        assert!(restored.session_ids.contains(&SessionId(sid.clone())));
        let listed = call(
            &state,
            "state.list",
            json!({ "session_id": sid, "cap_token": tok }),
        )
        .await;
        assert!(
            listed.get("error").is_none(),
            "token after restart: {listed}"
        );
        let wrong = call(
            &state,
            "state.list",
            json!({ "session_id": sid, "cap_token": "not-the-token" }),
        )
        .await;
        assert!(
            wrong.get("error").is_some(),
            "a wrong token is refused: {wrong}"
        );
    }

    #[tokio::test]
    async fn session_open_v0_2_negotiates_profiles_resources_grants_and_lifecycle() {
        let policy = crate::ServerPolicy::default()
            .with_allow_dev_none(true)
            .with_host_id("workstation-01");
        let state = AppState::new().with_policy(policy);
        let dir = tempfile::tempdir().expect("tempdir");
        let ws_path = dir.path().to_string_lossy().into_owned();

        let opened = call(
            &state,
            "session.open",
            json!({
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "resources": [{ "kind": "workspace", "id": ws_path }],
                "capabilities": ["fs.read($workspace)", "proc.spawn", "tool:git_diff"],
                "profiles": {
                    "axp.execution": ["0.2"],
                    "axp.state": ["0.1", "0.2"]
                },
                "required_profiles": ["axp.execution", "axp.state"],
                "required_guarantees": ["proc.spawn_gate", "tool.gate"]
            }),
        )
        .await;
        assert!(opened.get("error").is_none(), "unexpected error: {opened}");
        let res = &opened["result"];
        assert_eq!(res["protocol_version"], "0.2.0");
        assert_eq!(res["host_id"], "workstation-01");
        assert!(res.get("features").is_none());
        assert_eq!(
            res["resources"],
            json!([{ "host": "workstation-01", "kind": "workspace", "id": dir.path().to_string_lossy() }])
        );
        assert_eq!(res["profiles"]["axp.core"]["version"], "0.2");
        assert_eq!(res["profiles"]["axp.execution"]["version"], "0.2");
        assert_eq!(res["profiles"]["axp.state"]["version"], "0.2");
        assert!(res["profiles"].get("axp.artifact").is_none());
        assert_eq!(res["lifecycle"]["durable"], false);
        assert_eq!(res["lifecycle"]["reattach_running"], false);
        assert_eq!(res["grants"].as_array().expect("grants").len(), 3);

        let sid = res["session_id"].as_str().expect("sid").to_owned();
        let tok = res["cap_token"].as_str().expect("tok").to_owned();

        // State profile was negotiated; state.list succeeds.
        let state_ok = call(
            &state,
            "state.list",
            json!({ "session_id": sid, "cap_token": tok }),
        )
        .await;
        assert!(state_ok.get("error").is_none(), "state.list: {state_ok}");

        // Artifact profile was NOT negotiated; PUT /artifacts returns 501 with ErrorDetail.
        use axum::body::to_bytes;
        use axum::http::{Method, Request, StatusCode, header};
        use tower::ServiceExt;
        let router = crate::build_router(state.clone());
        let art_resp = router
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/artifacts")
                    .header(header::HOST, "localhost")
                    .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                    .header("x-axp-session-id", &sid)
                    .body(axum::body::Body::from("hello"))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(art_resp.status(), StatusCode::NOT_IMPLEMENTED);
        let art_json: Value = serde_json::from_slice(
            &to_bytes(art_resp.into_body(), usize::MAX)
                .await
                .expect("bytes"),
        )
        .expect("json");
        assert_eq!(art_json["error"]["code"], crate::jsonrpc::NOT_IMPLEMENTED);
        assert_eq!(
            art_json["error"]["data"]["details"]["reason"],
            "not_implemented"
        );

        // Delegate on 0.2.0 returns resources and grants.
        let del = call(
            &state,
            "session.delegate",
            json!({
                "session_id": sid,
                "cap_token": tok,
                "capabilities": ["tool:git_diff"],
                "resources": []
            }),
        )
        .await;
        assert!(del.get("error").is_none(), "delegate: {del}");
        assert_eq!(del["result"]["resources"], json!([]));
        assert_eq!(del["result"]["grants"].as_array().expect("grants").len(), 1);
    }

    #[tokio::test]
    async fn session_open_rejects_mixed_version_fields_and_min_protocol_version() {
        let state = AppState::new().with_policy(
            crate::ServerPolicy::default()
                .with_allow_dev_none(true)
                .with_default_workspace_empty(),
        );

        // Explicit empty features array under 0.2.0 must fail with version_field_mismatch.
        let features_in_v0_2 = call(
            &state,
            "session.open",
            json!({
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "features": []
            }),
        )
        .await;
        assert_eq!(features_in_v0_2["error"]["code"], INVALID_PARAMS);
        assert_eq!(
            features_in_v0_2["error"]["data"]["details"]["reason"],
            "version_field_mismatch"
        );

        // Omitted protocol_version (treated as 0.1.0) must fail with unsupported_protocol_version.
        let resources_in_v0_1 = call(
            &state,
            "session.open",
            json!({
                "sandbox_tier": "dev-none",
                "resources": []
            }),
        )
        .await;
        assert_eq!(resources_in_v0_1["error"]["code"], INVALID_PARAMS);
        assert_eq!(
            resources_in_v0_1["error"]["data"]["details"]["reason"],
            "unsupported_protocol_version"
        );
        assert!(
            resources_in_v0_1["error"]["data"]["details"]["supported_versions"].is_array(),
            "{resources_in_v0_1}"
        );
        let omitted_message = resources_in_v0_1["error"]["message"]
            .as_str()
            .unwrap_or_default();
        assert!(
            omitted_message.contains("protocol_version is missing"),
            "an omitted version must say the field is missing: {resources_in_v0_1}"
        );

        // Explicit 0.1.0 fails with unsupported_protocol_version.
        let empty_in_v0_1 = call(
            &state,
            "session.open",
            json!({
                "protocol_version": "0.1.0",
                "sandbox_tier": "dev-none"
            }),
        )
        .await;
        assert_eq!(empty_in_v0_1["error"]["code"], INVALID_PARAMS);
        assert_eq!(
            empty_in_v0_1["error"]["data"]["details"]["reason"],
            "unsupported_protocol_version"
        );
        let explicit_message = empty_in_v0_1["error"]["message"]
            .as_str()
            .unwrap_or_default();
        assert!(
            explicit_message.contains("`0.1.0`") && !explicit_message.contains("missing"),
            "an explicit 0.1.0 keeps the unsupported-version message: {empty_in_v0_1}"
        );

        // DefaultWorkspace::Empty on 0.2.0 succeeds with empty resources.
        let empty_in_v0_2 = call(
            &state,
            "session.open",
            json!({
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none"
            }),
        )
        .await;
        assert!(empty_in_v0_2.get("error").is_none(), "{empty_in_v0_2}");
        assert_eq!(empty_in_v0_2["result"]["resources"], json!([]));

        // min_protocol_version = "0.2.0" rejects 0.1.0 and omitted protocol_version.
        let strict_state = AppState::new().with_policy(
            crate::ServerPolicy::default()
                .with_allow_dev_none(true)
                .with_min_protocol_version("0.2.0")
                .with_default_workspace_empty(),
        );
        let legacy = call(
            &strict_state,
            "session.open",
            json!({ "sandbox_tier": "dev-none" }),
        )
        .await;
        assert_eq!(legacy["error"]["code"], INVALID_PARAMS);
        assert_eq!(
            legacy["error"]["data"]["details"]["reason"],
            "unsupported_protocol_version"
        );
    }

    #[tokio::test]
    async fn session_open_v0_2_opaque_default_workspace_and_profile_gate() {
        let root = tempfile::tempdir().expect("tempdir");
        let state = AppState::new().with_policy(
            crate::ServerPolicy::default()
                .with_allow_dev_none(true)
                .with_host_id("studio-host")
                .with_default_workspace_shared(root.path())
                .expect("shared workspace"),
        );
        let opened = call(
            &state,
            "session.open",
            json!({
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "capabilities": ["fs.read($workspace)"],
                "profiles": {}
            }),
        )
        .await;
        assert!(opened.get("error").is_none(), "{opened}");
        let res = &opened["result"];
        assert_eq!(
            res["resources"],
            json!([{ "host": "studio-host", "kind": "workspace", "id": "ws_default" }])
        );
        assert_eq!(
            res["grants"][0]["grant"], "fs.read($workspace)",
            "opaque default workspace must never leak physical path in grants"
        );

        let sid = res["session_id"].as_str().expect("sid").to_owned();
        let tok = res["cap_token"].as_str().expect("tok").to_owned();
        let job_blocked = call(
            &state,
            "job.start",
            json!({
                "session_id": sid,
                "cap_token": tok,
                "kind": "command",
                "command": "echo hi"
            }),
        )
        .await;
        assert_eq!(
            job_blocked["error"]["code"],
            crate::jsonrpc::NOT_IMPLEMENTED
        );
        assert_eq!(
            job_blocked["error"]["data"]["details"]["reason"],
            "not_implemented"
        );
    }

    #[tokio::test]
    async fn session_open_invalid_min_protocol_version_fails_closed() {
        let policy = crate::ServerPolicy::default()
            .with_allow_dev_none(true)
            .with_default_sandbox_tier(axp_proto::EnforcementTier::DevNone)
            .with_min_protocol_version("invalid");
        let state = AppState::new().with_policy(policy);
        let resp = call(
            &state,
            "session.open",
            json!({
                "protocol_version": "0.2.0",
                "resources": [],
                "sandbox_tier": "dev-none"
            }),
        )
        .await;
        assert_eq!(resp["error"]["code"], crate::jsonrpc::INTERNAL_ERROR);
    }

    #[tokio::test]
    async fn session_open_core_profile_version_mismatch_fails_with_profile_unavailable() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let resp = call(
            &state,
            "session.open",
            json!({
                "protocol_version": "0.2.0",
                "resources": [],
                "sandbox_tier": "dev-none",
                "profiles": {
                    "axp.core": ["0.1"]
                }
            }),
        )
        .await;
        assert_eq!(resp["error"]["code"], crate::jsonrpc::INVALID_PARAMS);
        assert_eq!(
            resp["error"]["data"]["details"]["reason"],
            "profile_unavailable"
        );
    }

    #[tokio::test]
    async fn session_open_max_capabilities_workspace_allows_resolved_path_and_rejects_outside() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ws_path = dir.path().canonicalize().expect("canonicalize");
        let ws_str = ws_path.to_string_lossy().into_owned();
        let outside_dir = tempfile::tempdir().expect("outside tempdir");
        let outside_path = outside_dir.path().canonicalize().expect("canonicalize");
        let outside_str = outside_path.to_string_lossy().into_owned();

        let policy = crate::ServerPolicy::default()
            .with_allow_dev_none(true)
            .with_max_capabilities_wire([axp_proto::Capability("fs.read($workspace)".to_owned())])
            .expect("parse max_capabilities");
        let state = AppState::new().with_policy(policy);

        // Requesting the resolved workspace path directly must be permitted once
        // max_capabilities resolves `$workspace`.
        let allowed = call(
            &state,
            "session.open",
            json!({
                "protocol_version": "0.2.0",
                "resources": [{ "kind": "workspace", "id": ws_str }],
                "capabilities": [format!("fs.read({ws_str})")],
                "sandbox_tier": "dev-none"
            }),
        )
        .await;
        assert!(
            allowed.get("error").is_none(),
            "expected resolved workspace grant to be allowed: {allowed}"
        );

        // Requesting a path outside the workspace must still be rejected.
        let denied = call(
            &state,
            "session.open",
            json!({
                "protocol_version": "0.2.0",
                "resources": [{ "kind": "workspace", "id": ws_str }],
                "capabilities": [format!("fs.read({outside_str})")],
                "sandbox_tier": "dev-none"
            }),
        )
        .await;
        assert_eq!(
            denied["error"]["code"],
            crate::jsonrpc::DENIED,
            "expected outside-workspace grant to be denied: {denied}"
        );
    }

    #[test]
    fn negotiate_profiles_uses_per_profile_versions_and_terminal_channel_dependency() {
        use std::collections::BTreeMap;

        use axp_proto::{PROFILE_CHANNEL, PROFILE_TERMINAL};

        // 1. Omitted `profiles`: channel/terminal negotiate at 0.1 with snapshot optional;
        //    core/execution/state/artifact negotiate at 0.2.
        let default_policy = crate::ServerPolicy::default();
        let omitted =
            super::negotiate_profiles(&default_policy, "0.2.0", None, None).expect("omitted");
        assert_eq!(omitted["axp.core"].version, "0.2");
        assert_eq!(omitted["axp.execution"].version, "0.2");
        assert_eq!(omitted["axp.state"].version, "0.2");
        assert_eq!(omitted["axp.artifact"].version, "0.2");
        assert_eq!(omitted["axp.channel"].version, "0.1");
        assert_eq!(omitted["axp.terminal"].version, "0.1");
        assert_eq!(omitted["axp.terminal"].optional, vec!["snapshot"]);

        // 2. Omitted `profiles` with only `axp.terminal` enabled still ensures `axp.channel` is added.
        let term_only_policy =
            crate::ServerPolicy::default().with_enabled_profiles(["axp.core", "axp.terminal"]);
        let auto_ch = super::negotiate_profiles(&term_only_policy, "0.2.0", None, None)
            .expect("auto channel");
        assert_eq!(auto_ch["axp.channel"].version, "0.1");
        assert_eq!(auto_ch["axp.terminal"].version, "0.1");

        // 3. Explicit `profiles` requesting `axp.terminal` (optional) without `axp.channel` drops `axp.terminal`.
        let req_term_only = BTreeMap::from([(PROFILE_TERMINAL.to_owned(), vec!["0.1".to_owned()])]);
        let dropped =
            super::negotiate_profiles(&default_policy, "0.2.0", Some(&req_term_only), None)
                .expect("optional drop");
        assert!(!dropped.contains_key(PROFILE_TERMINAL));
        assert!(!dropped.contains_key(PROFILE_CHANNEL));

        // 4. Explicit `profiles` requesting `axp.terminal` as required without `axp.channel` fails with missing axp.channel.
        let required_term = vec![PROFILE_TERMINAL.to_owned()];
        let err = super::negotiate_profiles(
            &default_policy,
            "0.2.0",
            Some(&req_term_only),
            Some(&required_term),
        )
        .expect_err("required terminal without channel must fail");
        let rpc_err = err.to_jsonrpc_error();
        assert_eq!(rpc_err.code, INVALID_PARAMS);
        assert_eq!(
            rpc_err.data.as_ref().expect("data")["details"]["reason"],
            "profile_unavailable"
        );
        assert_eq!(
            rpc_err.data.as_ref().expect("data")["details"]["missing"],
            json!(["axp.channel"])
        );

        // 5. Explicit `profiles` requesting `axp.channel` at wrong version ("0.2") does not negotiate it.
        let wrong_ver = BTreeMap::from([
            (PROFILE_CHANNEL.to_owned(), vec!["0.2".to_owned()]),
            (PROFILE_TERMINAL.to_owned(), vec!["0.1".to_owned()]),
        ]);
        let wrong_res = super::negotiate_profiles(&default_policy, "0.2.0", Some(&wrong_ver), None)
            .expect("wrong version");
        assert!(!wrong_res.contains_key(PROFILE_CHANNEL));
        assert!(!wrong_res.contains_key(PROFILE_TERMINAL));

        // 6. Both `axp.channel` and `axp.terminal` at "0.1" succeed together.
        let both = BTreeMap::from([
            (PROFILE_CHANNEL.to_owned(), vec!["0.1".to_owned()]),
            (PROFILE_TERMINAL.to_owned(), vec!["0.1".to_owned()]),
        ]);
        let ok =
            super::negotiate_profiles(&default_policy, "0.2.0", Some(&both), Some(&required_term))
                .expect("both negotiate");
        assert_eq!(ok["axp.channel"].version, "0.1");
        assert_eq!(ok["axp.terminal"].version, "0.1");
        assert_eq!(ok["axp.terminal"].optional, vec!["snapshot"]);
    }

    #[test]
    fn negotiate_profiles_enforces_lease_depends_on_channel() {
        use std::collections::BTreeMap;

        use axp_proto::{PROFILE_CHANNEL, PROFILE_LEASE};

        let default_policy = crate::ServerPolicy::default();

        // 1. Omitted `profiles` includes `axp.lease` at "0.1".
        let omitted =
            super::negotiate_profiles(&default_policy, "0.2.0", None, None).expect("omitted");
        assert_eq!(omitted[PROFILE_LEASE].version, "0.1");

        // 2. Omitted `profiles` with only `axp.lease` enabled auto-adds `axp.channel`.
        let lease_only_policy =
            crate::ServerPolicy::default().with_enabled_profiles(["axp.core", PROFILE_LEASE]);
        let auto_ch = super::negotiate_profiles(&lease_only_policy, "0.2.0", None, None)
            .expect("auto channel");
        assert_eq!(auto_ch[PROFILE_CHANNEL].version, "0.1");
        assert_eq!(auto_ch[PROFILE_LEASE].version, "0.1");

        // 3. Explicit `profiles` requesting `axp.lease` (optional) without `axp.channel` drops `axp.lease`.
        let req_lease_only = BTreeMap::from([(PROFILE_LEASE.to_owned(), vec!["0.1".to_owned()])]);
        let dropped =
            super::negotiate_profiles(&default_policy, "0.2.0", Some(&req_lease_only), None)
                .expect("optional drop");
        assert!(!dropped.contains_key(PROFILE_LEASE));
        assert!(!dropped.contains_key(PROFILE_CHANNEL));

        // 4. Explicit `profiles` requesting `axp.lease` as required without `axp.channel` fails with missing axp.channel.
        let required_lease = vec![PROFILE_LEASE.to_owned()];
        let err = super::negotiate_profiles(
            &default_policy,
            "0.2.0",
            Some(&req_lease_only),
            Some(&required_lease),
        )
        .expect_err("required lease without channel must fail");
        let rpc_err = err.to_jsonrpc_error();
        assert_eq!(rpc_err.code, INVALID_PARAMS);
        assert_eq!(
            rpc_err.data.as_ref().expect("data")["details"]["reason"],
            "profile_unavailable"
        );
        assert_eq!(
            rpc_err.data.as_ref().expect("data")["details"]["missing"],
            json!(["axp.channel"])
        );

        // 5. Both `axp.channel` and `axp.lease` at "0.1" succeed together.
        let both = BTreeMap::from([
            (PROFILE_CHANNEL.to_owned(), vec!["0.1".to_owned()]),
            (PROFILE_LEASE.to_owned(), vec!["0.1".to_owned()]),
        ]);
        let ok =
            super::negotiate_profiles(&default_policy, "0.2.0", Some(&both), Some(&required_lease))
                .expect("both negotiate");
        assert_eq!(ok[PROFILE_CHANNEL].version, "0.1");
        assert_eq!(ok[PROFILE_LEASE].version, "0.1");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn channel_attach_ticket_mint_redeem_and_mismatch_behavior() {
        use axp_proto::ChannelRole;

        let dir = tempfile::tempdir().expect("tempdir");

        let policy = crate::ServerPolicy::default()
            .with_allow_dev_none(true)
            .with_base_path("/axp")
            .expect("base_path");
        let state = AppState::new().with_policy(policy);
        let ws_path = dir.path().to_string_lossy().into_owned();

        // Open v0.2 session with channel + terminal profiles and terminal capabilities.
        let opened = call(
            &state,
            "session.open",
            json!({
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "resources": [{ "kind": "workspace", "id": ws_path }],
                "capabilities": [
                    "proc.spawn",
                    "channel.open(terminal)",
                    "channel.control(terminal)",
                    "channel.observe(terminal)"
                ],
                "profiles": {
                    "axp.channel": ["0.1"],
                    "axp.terminal": ["0.1"]
                }
            }),
        )
        .await;
        assert!(opened.get("error").is_none(), "session.open: {opened}");
        let sid = opened["result"]["session_id"]
            .as_str()
            .expect("sid")
            .to_owned();
        let tok = opened["result"]["cap_token"]
            .as_str()
            .expect("tok")
            .to_owned();

        // Open terminal channel; verify binding.path honors base_path.
        let ch_open = call(
            &state,
            "channel.open",
            json!({
                "session_id": sid,
                "cap_token": tok,
                "kind": "terminal",
                "params": { "argv": ["/bin/sh", "-c", "sleep 5"] }
            }),
        )
        .await;
        assert!(ch_open.get("error").is_none(), "channel.open: {ch_open}");
        assert_eq!(ch_open["result"]["binding"]["path"], "/axp/channel/attach");
        let channel_id = ch_open["result"]["channel_id"]
            .as_str()
            .expect("channel_id")
            .to_owned();

        // Mint control ticket and redeem with matching target -> succeeds once, replay fails.
        let ctl_ticket_resp = call(
            &state,
            "channel.attach_ticket",
            json!({
                "session_id": sid,
                "cap_token": tok,
                "channel_id": channel_id,
                "role": "control"
            }),
        )
        .await;
        assert!(
            ctl_ticket_resp.get("error").is_none(),
            "attach_ticket: {ctl_ticket_resp}"
        );
        let ctl_ticket = ctl_ticket_resp["result"]["ticket"]
            .as_str()
            .expect("ticket")
            .to_owned();
        let target_ctl = axp_proto::AttachTicketTarget::Channel {
            channel_id: axp_proto::ChannelId(channel_id.clone()),
            role: ChannelRole::Control,
        };
        let redeemed =
            state.redeem_attach_ticket(&ctl_ticket, Some(&SessionId(sid.clone())), &target_ctl);
        assert_eq!(redeemed, Some(SessionId(sid.clone())));
        assert_eq!(
            state.redeem_attach_ticket(&ctl_ticket, Some(&SessionId(sid.clone())), &target_ctl),
            None,
            "ticket must be single-use"
        );

        // Mint observe ticket; redeem with wrong role -> fails AND consumes ticket.
        let obs_ticket_resp = call(
            &state,
            "channel.attach_ticket",
            json!({
                "session_id": sid,
                "cap_token": tok,
                "channel_id": channel_id,
                "role": "observe"
            }),
        )
        .await;
        let obs_ticket = obs_ticket_resp["result"]["ticket"]
            .as_str()
            .expect("obs ticket")
            .to_owned();
        let target_obs = axp_proto::AttachTicketTarget::Channel {
            channel_id: axp_proto::ChannelId(channel_id.clone()),
            role: ChannelRole::Observe,
        };
        assert_eq!(
            state.redeem_attach_ticket(&obs_ticket, Some(&SessionId(sid.clone())), &target_ctl),
            None,
            "role mismatch must fail"
        );
        assert_eq!(
            state.redeem_attach_ticket(&obs_ticket, Some(&SessionId(sid.clone())), &target_obs),
            None,
            "mismatch must consume ticket"
        );

        // Delegate observe-only child session: observe ticket succeeds, control ticket is DENIED.
        let delegated = call(
            &state,
            "session.delegate",
            json!({
                "session_id": sid,
                "cap_token": tok,
                "capabilities": ["channel.observe(terminal)"]
            }),
        )
        .await;
        assert!(delegated.get("error").is_none(), "delegate: {delegated}");
        let child_sid = delegated["result"]["session_id"]
            .as_str()
            .expect("child sid")
            .to_owned();
        let child_tok = delegated["result"]["cap_token"]
            .as_str()
            .expect("child tok")
            .to_owned();

        let child_obs = call(
            &state,
            "channel.attach_ticket",
            json!({
                "session_id": child_sid,
                "cap_token": child_tok,
                "channel_id": channel_id,
                "role": "observe"
            }),
        )
        .await;
        assert!(
            child_obs.get("error").is_none(),
            "child observe ticket should succeed: {child_obs}"
        );

        let child_ctl = call(
            &state,
            "channel.attach_ticket",
            json!({
                "session_id": child_sid,
                "cap_token": child_tok,
                "channel_id": channel_id,
                "role": "control"
            }),
        )
        .await;
        assert_eq!(
            child_ctl["error"]["code"],
            crate::jsonrpc::DENIED,
            "observe-only child must be denied control ticket: {child_ctl}"
        );

        // Cleanup channel.
        let closed = call(
            &state,
            "channel.close",
            json!({
                "session_id": sid,
                "cap_token": tok,
                "channel_id": channel_id
            }),
        )
        .await;
        assert_eq!(closed["result"]["ok"], true);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn max_capabilities_with_pty_open_permits_terminal_session_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        let policy = crate::ServerPolicy::default()
            .with_allow_dev_none(true)
            .with_max_capabilities_wire([
                axp_proto::Capability("pty.open".to_owned()),
                axp_proto::Capability("proc.spawn".to_owned()),
            ])
            .expect("parse ceiling");
        let state = AppState::new().with_policy(policy);

        let opened = call(
            &state,
            "session.open",
            json!({
                "protocol_version": "0.2.0",
                "resources": [{"kind": "workspace", "id": dir.path().to_string_lossy()}],
                "sandbox_tier": "dev-none",
                "capabilities": ["pty.open"],
                "profiles": {
                    "axp.channel": ["0.1"],
                    "axp.terminal": ["0.1"]
                }
            }),
        )
        .await;
        assert!(
            opened.get("error").is_none(),
            "max_capabilities with pty.open must permit session.open with pty.open + axp.terminal: {opened}"
        );
    }

    #[tokio::test]
    async fn max_capabilities_with_pty_open_permits_a_narrower_terminal_grant() {
        let dir = tempfile::tempdir().expect("tempdir");
        let policy = crate::ServerPolicy::default()
            .with_allow_dev_none(true)
            .with_max_capabilities_wire([
                axp_proto::Capability("pty.open".to_owned()),
                axp_proto::Capability("proc.spawn".to_owned()),
            ])
            .expect("parse ceiling");
        let state = AppState::new().with_policy(policy);

        let opened = call(
            &state,
            "session.open",
            json!({
                "protocol_version": "0.2.0",
                "resources": [{"kind": "workspace", "id": dir.path().to_string_lossy()}],
                "sandbox_tier": "dev-none",
                "capabilities": ["channel.observe(terminal)"],
                "profiles": {
                    "axp.channel": ["0.1"],
                    "axp.terminal": ["0.1"]
                }
            }),
        )
        .await;
        assert!(
            opened.get("error").is_none(),
            "pty.open in the ceiling covers channel.observe(terminal): {opened}"
        );
    }

    #[tokio::test]
    async fn session_open_with_empty_allowed_roots_rejects_state_dir_overlap_and_allows_sibling() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state_dir = tmp.path().join("axp-state");
        let inside_state = state_dir.join("sub");
        let sibling = tmp.path().join("workspace");
        std::fs::create_dir_all(&inside_state).expect("create inside_state");
        std::fs::create_dir_all(&sibling).expect("create sibling");

        let policy = crate::ServerPolicy::default()
            .with_allow_dev_none(true)
            .with_state_dir(Some(state_dir.clone()));
        assert!(policy.allowed_workspace_roots.is_empty());
        let state = AppState::new()
            .try_with_policy(policy)
            .expect("valid policy");

        // Equal to state_dir -> rejected
        let equal_resp = call(
            &state,
            "session.open",
            json!({
                "workspace": state_dir.to_string_lossy(),
                "sandbox_tier": "dev-none",
            }),
        )
        .await;
        assert!(
            equal_resp.get("error").is_some(),
            "workspace equal to state_dir must be rejected: {equal_resp}"
        );

        // Inside state_dir -> rejected
        let inside_resp = call(
            &state,
            "session.open",
            json!({
                "workspace": inside_state.to_string_lossy(),
                "sandbox_tier": "dev-none",
            }),
        )
        .await;
        assert!(
            inside_resp.get("error").is_some(),
            "workspace inside state_dir must be rejected: {inside_resp}"
        );

        // Enclosing state_dir -> rejected
        let enclosing_resp = call(
            &state,
            "session.open",
            json!({
                "workspace": tmp.path().to_string_lossy(),
                "sandbox_tier": "dev-none",
            }),
        )
        .await;
        assert!(
            enclosing_resp.get("error").is_some(),
            "workspace enclosing state_dir must be rejected: {enclosing_resp}"
        );

        // Sibling workspace -> allowed
        let sibling_resp = call(
            &state,
            "session.open",
            json!({
                "protocol_version": "1.0.0",
                "resources": [{ "kind": "workspace", "id": sibling.to_string_lossy() }],
                "sandbox_tier": "dev-none",
            }),
        )
        .await;
        assert!(
            sibling_resp.get("error").is_none(),
            "sibling workspace must be allowed: {sibling_resp}"
        );
    }

    #[tokio::test]
    async fn session_open_rejects_grants_overlapping_state_dir_on_v02_and_v01() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state_dir = tmp.path().join("axp-state");
        std::fs::create_dir_all(&state_dir).expect("create state_dir");
        let ws = tmp.path().join("workspace");
        std::fs::create_dir_all(&ws).expect("create ws");

        let mut state = AppState::default();
        state.policy = crate::ServerPolicy::default()
            .with_allow_dev_none(true)
            .with_state_dir(Some(state_dir.clone()));

        let keeper_key = state_dir.join("keepers/j_1/key");
        let parent_dir = tmp.path();

        // v0.2 with dev-none and fs.read(<state_dir>/keepers/j_1/key)
        let v02_child = call(
            &state,
            "session.open",
            json!({
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "resources": [{ "kind": "workspace", "id": ws.to_string_lossy() }],
                "capabilities": [
                    format!("fs.read({})", ws.display()),
                    format!("fs.read({})", keeper_key.display()),
                ],
            }),
        )
        .await;
        assert_eq!(
            v02_child["error"]["data"]["details"]["reason"], "grant_unenforced",
            "v0.2 child grant must fail with grant_unenforced: {v02_child}"
        );
        assert_eq!(
            v02_child["error"]["data"]["details"]["cause"], "reserved_path",
            "v0.2 child grant must fail with reserved_path: {v02_child}"
        );

        // v0.2 with dev-none and fs.read(<parent_of_state_dir>)
        let v02_parent = call(
            &state,
            "session.open",
            json!({
                "protocol_version": "0.2.0",
                "sandbox_tier": "dev-none",
                "resources": [{ "kind": "workspace", "id": ws.to_string_lossy() }],
                "capabilities": [
                    format!("fs.read({})", parent_dir.display()),
                ],
            }),
        )
        .await;
        assert_eq!(
            v02_parent["error"]["data"]["details"]["reason"], "grant_unenforced",
            "v0.2 parent grant must fail with grant_unenforced: {v02_parent}"
        );
        assert_eq!(
            v02_parent["error"]["data"]["details"]["cause"], "reserved_path",
            "v0.2 parent grant must fail with reserved_path: {v02_parent}"
        );

        // 1.0.0 with fs.read(<state_dir>/keepers/j_1/key)
        let v1_child = call(
            &state,
            "session.open",
            json!({
                "protocol_version": "1.0.0",
                "resources": [{ "kind": "workspace", "id": ws.to_string_lossy() }],
                "sandbox_tier": "dev-none",
                "capabilities": [
                    format!("fs.read({})", keeper_key.display()),
                ],
            }),
        )
        .await;
        assert_eq!(
            v1_child["error"]["data"]["details"]["reason"], "grant_unenforced",
            "1.0.0 grant must fail with grant_unenforced: {v1_child}"
        );
        assert_eq!(
            v1_child["error"]["data"]["details"]["cause"], "reserved_path",
            "1.0.0 grant must fail with reserved_path: {v1_child}"
        );
    }

    #[test]
    fn negotiate_profiles_v1_0_omitted_returns_stable_only() {
        let policy = crate::ServerPolicy::default();
        let omitted = super::negotiate_profiles(&policy, "1.0.0", None, None).expect("v1.0.0");
        assert_eq!(omitted.get(PROFILE_CORE).unwrap().version, "1.0");
        assert_eq!(omitted.get(PROFILE_EXECUTION).unwrap().version, "1.0");
        assert_eq!(
            omitted.get(PROFILE_EXECUTION).unwrap().optional,
            vec!["command".to_owned(), "capability".to_owned()]
        );
        assert!(omitted.contains_key(PROFILE_STATE));
        assert!(omitted.contains_key(PROFILE_ARTIFACT));
        assert!(!omitted.contains_key(PROFILE_CHANNEL));
        assert!(!omitted.contains_key(PROFILE_TERMINAL));
        assert!(!omitted.contains_key(PROFILE_LEASE));
        assert!(!omitted.contains_key(axp_proto::PROFILE_CODE));
    }

    #[test]
    fn vendor_profile_takes_the_highest_common_version_that_the_vendor_registered() {
        use std::collections::BTreeMap;

        const VENDOR: &str = "x-acme.cad";
        let policy = crate::ServerPolicy::default()
            .with_enabled_profiles(["axp.core", VENDOR])
            .with_vendor_profile_versions(VENDOR, ["0.1", "0.3", "2.0", "bad"]);
        let ask = |versions: &[&str]| {
            BTreeMap::from([(
                VENDOR.to_owned(),
                versions.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>(),
            )])
        };

        for protocol in ["0.2.0", "1.0.0"] {
            let both =
                super::negotiate_profiles(&policy, protocol, Some(&ask(&["0.1", "0.3"])), None)
                    .expect("negotiate");
            assert_eq!(both[VENDOR].version, "0.3", "{protocol}");

            let lower =
                super::negotiate_profiles(&policy, protocol, Some(&ask(&["0.1", "0.4"])), None)
                    .expect("negotiate");
            assert_eq!(lower[VENDOR].version, "0.1", "{protocol}");

            let numeric =
                super::negotiate_profiles(&policy, protocol, Some(&ask(&["0.3", "2.0"])), None)
                    .expect("negotiate");
            assert_eq!(numeric[VENDOR].version, "2.0", "{protocol}");

            let none_common =
                super::negotiate_profiles(&policy, protocol, Some(&ask(&["1.0"])), None)
                    .expect("negotiate");
            assert!(!none_common.contains_key(VENDOR), "{protocol}");

            let required = vec![VENDOR.to_owned()];
            let err =
                super::negotiate_profiles(&policy, protocol, Some(&ask(&["1.0"])), Some(&required))
                    .expect_err("required vendor profile without a common version must fail");
            assert!(matches!(
                err,
                TransportError::Runtime(axp_core::Error::ProfileUnavailable { .. })
            ));
        }

        let dotless = crate::ServerPolicy::default().with_enabled_profiles(["axp.core", "x-acme"]);
        let old = super::negotiate_profiles(&dotless, "0.2.0", None, None).expect("negotiate");
        assert_eq!(old["x-acme"].version, "0.2");
        let new = super::negotiate_profiles(&dotless, "1.0.0", None, None).expect("negotiate");
        assert!(!new.contains_key("x-acme"));

        // An unregistered vendor profile keeps `0.2` on `0.2.0` and is not offered on `1.x`.
        let unregistered =
            crate::ServerPolicy::default().with_enabled_profiles(["axp.core", VENDOR]);
        let old =
            super::negotiate_profiles(&unregistered, "0.2.0", Some(&ask(&["0.2", "1.0"])), None)
                .expect("negotiate");
        assert_eq!(old[VENDOR].version, "0.2");
        let old_omitted =
            super::negotiate_profiles(&unregistered, "0.2.0", None, None).expect("negotiate");
        assert_eq!(old_omitted[VENDOR].version, "0.2");
        let new =
            super::negotiate_profiles(&unregistered, "1.0.0", Some(&ask(&["0.2", "1.0"])), None)
                .expect("negotiate");
        assert!(!new.contains_key(VENDOR));
        let required = vec![VENDOR.to_owned()];
        let err = super::negotiate_profiles(
            &unregistered,
            "1.0.0",
            Some(&ask(&["0.2", "1.0"])),
            Some(&required),
        )
        .expect_err("required unregistered vendor profile must fail on 1.x");
        assert!(matches!(
            err,
            TransportError::Runtime(axp_core::Error::ProfileUnavailable { .. })
        ));
        let omitted = super::negotiate_profiles(&policy, "0.2.0", None, None).expect("negotiate");
        assert_eq!(omitted[VENDOR].version, "2.0");
    }

    #[test]
    fn negotiate_or_refuse_protocol_version_refuses_0_1_0_with_supported_versions() {
        let err = super::negotiate_or_refuse_protocol_version(Some("0.1.0"), "0.2.0")
            .expect_err("0.1.0 must be refused");
        match err {
            TransportError::StrictValidation {
                field_path,
                reason,
                supported_versions,
                ..
            } => {
                assert_eq!(field_path, "/protocol_version");
                assert_eq!(reason, "unsupported_protocol_version");
                assert_eq!(
                    supported_versions,
                    Some(vec!["0.2.0".to_owned(), "1.0.0".to_owned()])
                );
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn session_open_accepts_alias_symlink_pointing_into_allowed_root() {
        let allowed = tempfile::tempdir().expect("allowed tempdir");
        let alias_dir = tempfile::tempdir().expect("alias tempdir");
        let alias_link = alias_dir.path().join("ws_alias");
        std::os::unix::fs::symlink(allowed.path(), &alias_link).expect("symlink");

        let state = AppState::new().with_policy(
            crate::ServerPolicy::default()
                .with_allow_dev_none(true)
                .with_workspace_roots([allowed.path()])
                .expect("policy"),
        );

        let req = SessionOpenRequest::v1_0()
            .with_sandbox_tier(EnforcementTier::DevNone)
            .with_resources(vec![ResourceRef::new(
                "workspace",
                alias_link.to_string_lossy().into_owned(),
            )]);
        let resp = super::open_session_with_durability(&state, &req, false)
            .await
            .expect("alias symlink resolving inside allowed root must succeed");
        assert!(!resp.session_id.as_str().is_empty());
    }

    #[tokio::test]
    async fn session_open_uniform_workspace_violation_closes_path_oracle() {
        let allowed = tempfile::tempdir().expect("allowed tempdir");
        let outside = tempfile::tempdir().expect("outside tempdir");
        let state = AppState::new().with_policy(
            crate::ServerPolicy::default()
                .with_allow_dev_none(true)
                .with_workspace_roots([allowed.path()])
                .expect("policy"),
        );

        let nonexistent = allowed.path().join("does-not-exist");
        let traversal = allowed.path().join("..").join("etc");

        #[cfg(unix)]
        let symlink_path = allowed.path().join("escape_link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.path(), &symlink_path).expect("symlink");

        #[cfg(unix)]
        let dangling_link = allowed.path().join("dangling_link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.path().join("missing-target"), &dangling_link)
            .expect("dangling symlink");

        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut probes: Vec<String> = vec![
            "/etc".to_owned(),
            "/etc/shadow".to_owned(),
            nonexistent.to_string_lossy().into_owned(),
            traversal.to_string_lossy().into_owned(),
            outside.path().to_string_lossy().into_owned(),
        ];
        #[cfg(unix)]
        {
            probes.push(symlink_path.to_string_lossy().into_owned());
            probes.push(dangling_link.to_string_lossy().into_owned());
        }

        let outside_str = outside.path().to_string_lossy().into_owned();
        for probe in probes {
            let req = SessionOpenRequest::v1_0()
                .with_sandbox_tier(EnforcementTier::DevNone)
                .with_resources(vec![ResourceRef::new("workspace", probe.clone())]);
            let err = super::open_session_with_durability(&state, &req, false)
                .await
                .expect_err("probe must be rejected");
            match err {
                TransportError::Runtime(axp_core::Error::WorkspaceViolation { path }) => {
                    assert_eq!(path, PathBuf::from(&probe), "must report requested path");
                    let msg = path.to_string_lossy();
                    if probe != outside_str {
                        assert!(
                            !msg.contains(&outside_str),
                            "must not leak canonical symlink target: {msg}"
                        );
                    }
                }
                other => panic!("probe `{probe}` returned non-uniform error: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn session_open_state_dir_oracle_closed_with_empty_roots() {
        let state_dir = tempfile::tempdir().expect("state tempdir");
        let missing_inside = state_dir.path().join("nonexistent");
        let outside_missing = tempfile::tempdir()
            .expect("outside tempdir")
            .path()
            .join("nonexistent");
        let state = AppState::new().with_policy(
            crate::ServerPolicy::default()
                .with_allow_dev_none(true)
                .with_state_dir(Some(state_dir.path().to_path_buf())),
        );

        for probe in [
            state_dir.path().to_path_buf(),
            missing_inside,
            outside_missing,
        ] {
            let req = SessionOpenRequest::v1_0()
                .with_sandbox_tier(EnforcementTier::DevNone)
                .with_resources(vec![ResourceRef::new(
                    "workspace",
                    probe.to_string_lossy().into_owned(),
                )]);
            let err = super::open_session_with_durability(&state, &req, false)
                .await
                .expect_err("probe must be rejected");
            match err {
                TransportError::Runtime(axp_core::Error::WorkspaceViolation { path }) => {
                    assert_eq!(path, probe);
                }
                other => panic!("probe `{probe:?}` returned non-uniform error: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn session_open_rejects_workspace_resources_when_policy_disallows_them() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_explicit = AppState::new().with_policy(
            crate::ServerPolicy::default()
                .with_allow_dev_none(true)
                .with_allow_workspace_resources(false),
        );
        let req_explicit = SessionOpenRequest::v1_0()
            .with_sandbox_tier(EnforcementTier::DevNone)
            .with_resources(vec![ResourceRef::new(
                "workspace",
                dir.path().to_string_lossy().into_owned(),
            )]);
        let err = super::open_session_with_durability(&state_explicit, &req_explicit, false)
            .await
            .expect_err("explicit workspace must be rejected");
        assert!(matches!(
            err,
            TransportError::Runtime(axp_core::Error::ResourceKindUnsupported { ref kind }) if kind == "workspace"
        ));

        let state_default = AppState::new().with_policy(
            crate::ServerPolicy::default()
                .with_allow_dev_none(true)
                .with_allow_workspace_resources(false)
                .with_default_workspace_shared(dir.path())
                .expect("default workspace"),
        );
        let req_default = SessionOpenRequest::v1_0().with_sandbox_tier(EnforcementTier::DevNone);
        let err = super::open_session_with_durability(&state_default, &req_default, false)
            .await
            .expect_err("default shared workspace must be rejected");
        assert!(matches!(
            err,
            TransportError::Runtime(axp_core::Error::ResourceKindUnsupported { ref kind }) if kind == "workspace"
        ));
    }

    #[tokio::test]
    async fn session_open_rejects_tool_wildcard_with_invalid_grant() {
        let state =
            AppState::new().with_policy(crate::ServerPolicy::default().with_allow_dev_none(true));
        let resp = call(
            &state,
            "session.open",
            json!({
                "protocol_version": "1.0.0",
                "sandbox_tier": "dev-none",
                "capabilities": ["tool:*"],
                "profiles": {
                    "axp.core": ["1.0"]
                }
            }),
        )
        .await;
        assert_eq!(resp["error"]["code"], crate::jsonrpc::INVALID_PARAMS);
        assert_eq!(resp["error"]["data"]["details"]["reason"], "invalid_grant");
        assert_eq!(state.sessions.len(), 0);
    }

    #[tokio::test]
    async fn session_open_threads_bounded_x_extensions_to_in_process_tools() {
        let provider = axp_core::InProcessProvider::builder("ident")
            .capability(
                "whoami",
                "return caller session/job/extension identity",
                "() -> object",
                json!({ "type": "object" }),
                |_params, ctx| {
                    Box::pin(async move {
                        let emitter = ctx.emitter.as_ref().expect("emitter present");
                        assert_eq!(emitter.session_id(), &ctx.session_id);
                        assert_eq!(emitter.job_id(), &ctx.job_id);
                        axp_core::InProcessOutput::json(&json!({
                            "session_id": ctx.session_id.as_str(),
                            "job_id": ctx.job_id.as_str(),
                            "emitter_session_id": emitter.session_id().as_str(),
                            "emitter_job_id": emitter.job_id().as_str(),
                            "extensions": *ctx.session_extensions,
                        }))
                    })
                },
            )
            .build()
            .expect("build provider");
        let runtime = axp_core::AxpRuntime::new();
        runtime
            .register_provider(std::sync::Arc::new(provider))
            .expect("register provider");
        let state = AppState::with_runtime(runtime).with_policy(
            crate::ServerPolicy::default()
                .with_allow_dev_none(true)
                .with_allow_in_process_providers(true),
        );

        let open_a = call(
            &state,
            "session.open",
            json!({
                "protocol_version": "1.0.0",
                "sandbox_tier": "dev-none",
                "resources": [],
                "capabilities": ["tool:whoami"],
                "x-client-name": "alpha",
                "x-blob": "a".repeat(20 * 1024),
            }),
        )
        .await;
        let sid_a = open_a["result"]["session_id"]
            .as_str()
            .unwrap_or_else(|| panic!("session A open failed: {open_a}"))
            .to_owned();
        let tok_a = open_a["result"]["cap_token"]
            .as_str()
            .expect("cap token A")
            .to_owned();

        let open_b = call(
            &state,
            "session.open",
            json!({
                "protocol_version": "1.0.0",
                "sandbox_tier": "dev-none",
                "resources": [],
                "capabilities": ["tool:whoami"],
                "x-client-name": "beta",
            }),
        )
        .await;
        let sid_b = open_b["result"]["session_id"]
            .as_str()
            .unwrap_or_else(|| panic!("session B open failed: {open_b}"))
            .to_owned();
        let tok_b = open_b["result"]["cap_token"]
            .as_str()
            .expect("cap token B")
            .to_owned();

        // Oversized x-blob (>16 KiB) must be silently dropped without rejecting open.
        let ext_a = state.sessions.session_extensions(&SessionId(sid_a.clone()));
        assert_eq!(ext_a.get("x-client-name"), Some(&json!("alpha")));
        assert!(!ext_a.contains_key("x-blob"));

        let run_a = call(
            &state,
            "job.start",
            json!({
                "session_id": sid_a,
                "cap_token": tok_a,
                "kind": "capability",
                "name": "whoami",
                "params": {},
                "wait_ms": 5000,
            }),
        )
        .await;
        let run_b = call(
            &state,
            "job.start",
            json!({
                "session_id": sid_b,
                "cap_token": tok_b,
                "kind": "capability",
                "name": "whoami",
                "params": {},
                "wait_ms": 5000,
            }),
        )
        .await;

        assert!(run_a.get("error").is_none(), "run_a error: {run_a}");
        assert!(run_b.get("error").is_none(), "run_b error: {run_b}");
        let res_a = &run_a["result"]["result"];
        let res_b = &run_b["result"]["result"];
        assert_eq!(res_a["session_id"], json!(sid_a));
        assert_eq!(res_b["session_id"], json!(sid_b));
        assert_ne!(res_a["session_id"], res_b["session_id"]);
        assert_ne!(res_a["job_id"], res_b["job_id"]);
        assert_eq!(res_a["emitter_session_id"], res_a["session_id"]);
        assert_eq!(res_b["emitter_job_id"], res_b["job_id"]);
        assert_eq!(res_a["extensions"]["x-client-name"], json!("alpha"));
        assert!(res_a["extensions"].get("x-blob").is_none());
        assert_eq!(res_b["extensions"]["x-client-name"], json!("beta"));
    }
}
