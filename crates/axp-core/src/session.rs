//! Runtime session model and in-memory session store.
//!
//! A [`Session`] binds a [`SessionId`] to a [`Workspace`], an enforcement tier,
//! and a set of capability grants.  The [`SessionStore`] manages live sessions
//! in memory using a shared, lock-protected [`HashMap`].
//!
//! # Concurrency model
//!
//! [`SessionStore`] is `Clone` and cheap to share across threads — the interior
//! [`Arc`] means all clones share the same underlying map.  All operations are
//! **synchronous** (no async, no tokio).  Locking uses `std::sync::RwLock`.
//!
//! # Panic policy
//!
//! No method in this module calls `unwrap`, `expect`, or `panic!`.  Poisoned
//! locks are recovered with `unwrap_or_else(|p| p.into_inner())`.  This is
//! safe because every critical section performs only infallible operations
//! (`HashMap` inserts/removes), so a panic inside the lock would represent a
//! bug in the Rust standard library itself rather than a broken data invariant;
//! recovery cannot expose inconsistent state.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant, SystemTime};

use axp_proto::{EnforcementTier, NegotiatedProfile, ResourceRef, SessionId};

use crate::session_audit::SessionAuditLog;
pub use crate::session_audit::{
    AuditEvent, AuditEventKind, DEFAULT_MAX_AUDIT_EVENTS, DEFAULT_MAX_EGRESS_AUDIT_EVENTS,
};

use crate::{
    Error, Result,
    auth::{CapToken, TokenDigest},
    capability::CapabilitySet,
    workspace::Workspace,
};

/// Default maximum number of sessions retained in a [`SessionStore`].
pub const DEFAULT_MAX_SESSIONS: usize = 1_024;

/// Shared empty `x-*` extension map to avoid allocating on the common path.
pub fn empty_session_extensions() -> Arc<BTreeMap<String, serde_json::Value>> {
    static EMPTY: std::sync::LazyLock<Arc<BTreeMap<String, serde_json::Value>>> =
        std::sync::LazyLock::new(|| Arc::new(BTreeMap::new()));
    Arc::clone(&EMPTY)
}

// ── Session ───────────────────────────────────────────────────────────────────

/// A live agent session binding an identity, workspace, enforcement tier, and
/// capability grants into a single auditable unit.
#[derive(Debug)]
pub struct Session {
    /// The opaque session identifier assigned by the caller.
    pub id: SessionId,
    /// The optional filesystem workspace root this session is scoped to.
    pub workspace: Option<Workspace>,
    /// The sandbox enforcement tier under which this session runs.
    pub tier: EnforcementTier,
    /// The set of capability grants held by this session.
    pub capabilities: CapabilitySet,
    /// Whether this session permits invoking `TrustedInProcess` providers.
    pub allow_in_process_providers: bool,
    /// Negotiated AXP protocol version (`"0.2.0"` or a `1.x` version).
    pub protocol_version: String,
    /// Negotiated profiles keyed by profile name.
    pub negotiated_profiles: BTreeMap<String, NegotiatedProfile>,
    /// Bound resource references for this session.
    pub resources: Vec<ResourceRef>,
    /// Whether workspace paths must remain opaque (`$workspace`) on the wire.
    pub opaque_workspace: bool,
    /// Current workspace/project revision updated by mutating capabilities.
    pub current_revision: Option<String>,
    /// Optional parent session identifier when created via `session.delegate`.
    pub parent_session_id: Option<SessionId>,
    /// Optional wall-clock expiration timestamp after which the session is invalid.
    pub expires_at: Option<SystemTime>,
    /// Optional sliding inactivity timeout after which the session expires.
    pub idle_timeout: Option<Duration>,
    /// The SHA-256 digest of the session's capability token. The raw token is
    /// never kept (RFC 0002 §5).
    pub(crate) token_digest: TokenDigest,
    /// The wall-clock time at which this session was created.
    pub created_at: SystemTime,
    /// Monotonic creation instant used to compute elapsed inactivity without write locks.
    created_instant: Instant,
    /// Nanoseconds since `created_instant` of the last authenticated activity.
    last_activity_ns: AtomicU64,
    /// The `last_activity_ns` a durable host last stored.
    persisted_activity_ns: AtomicU64,
    /// Whether this session is in the process of closing (rejects new jobs).
    pub(crate) closing: bool,
    /// Bounded ordered audit log with monotonic sequence numbers, truncation
    /// tracking, and optional durable append-only persistence.
    pub(crate) audit: SessionAuditLog,
    /// Bound execution environment `(environment_id, generation)` stamped at session open/delegate.
    pub bound_environment: Option<(String, u64)>,
    /// A directory the host created for this session alone and removes when it ends.
    pub ephemeral_workspace: Option<std::path::PathBuf>,
    /// Whether a durable host keeps this session across a restart.
    pub durable: bool,
    /// Bounded top-level `x-*` extension fields retained from `session.open`.
    pub extensions: Arc<BTreeMap<String, serde_json::Value>>,
}

impl Session {
    /// Create a new session (visible inside the crate only; the public entry
    /// point is [`SessionStore::open`]).
    pub(crate) fn new(
        id: SessionId,
        workspace: Option<Workspace>,
        tier: EnforcementTier,
        capabilities: CapabilitySet,
        token_digest: TokenDigest,
    ) -> Self {
        Self {
            id,
            workspace,
            tier,
            capabilities,
            allow_in_process_providers: false,
            protocol_version: axp_proto::PROTOCOL_VERSION.to_owned(),
            negotiated_profiles: stable_session_profiles(axp_proto::PROTOCOL_VERSION),
            resources: Vec::new(),
            opaque_workspace: false,
            current_revision: None,
            parent_session_id: None,
            expires_at: None,
            idle_timeout: None,
            token_digest,
            created_at: SystemTime::now(),
            created_instant: Instant::now(),
            last_activity_ns: AtomicU64::new(0),
            persisted_activity_ns: AtomicU64::new(0),
            closing: false,
            audit: SessionAuditLog::default(),
            bound_environment: None,
            ephemeral_workspace: None,
            durable: true,
            extensions: empty_session_extensions(),
        }
    }

    /// The time of the latest authenticated activity.
    fn last_activity_at(&self) -> SystemTime {
        let last_ns = self.last_activity_ns.load(Ordering::Relaxed);
        self.created_at
            .checked_add(Duration::from_nanos(last_ns))
            .unwrap_or(self.created_at)
    }

    /// The record a durable host stores for this session.
    pub(crate) fn to_record(&self) -> crate::durable::SessionRecord {
        use crate::durable::to_millis;
        crate::durable::SessionRecord {
            id: self.id.clone(),
            parent_session_id: self.parent_session_id.clone(),
            token_digest: self.token_digest.as_hex().to_owned(),
            workspace: self.workspace.as_ref().map(|w| w.root().to_path_buf()),
            tier: self.tier,
            capabilities: self
                .capabilities
                .grants()
                .iter()
                .map(|c| c.to_wire().0)
                .collect(),
            allow_in_process_providers: self.allow_in_process_providers,
            protocol_version: self.protocol_version.clone(),
            negotiated_profiles: self.negotiated_profiles.clone(),
            resources: self.resources.clone(),
            opaque_workspace: self.opaque_workspace,
            current_revision: self.current_revision.clone(),
            created_at_ms: to_millis(self.created_at),
            expires_at_ms: self.expires_at.map(to_millis),
            idle_timeout_ms: self
                .idle_timeout
                .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
            last_activity_ms: to_millis(self.last_activity_at()),
            max_egress_audit_events: self.audit.max_egress_audit_events(),
            bound_environment: self.bound_environment.clone(),
            ephemeral_workspace: self.ephemeral_workspace.clone(),
            ended: false,
            audit_truncated: self.audit.is_truncated(),
            next_audit_seq: self.audit.next_seq(),
            extensions: (*self.extensions).clone(),
        }
    }

    /// Rebuild a session from its durable record. The idle clock resumes from
    /// the stored last activity, which is never later than the real one.
    pub(crate) fn from_record(
        record: crate::durable::SessionRecord,
        workspace: Option<Workspace>,
        capabilities: CapabilitySet,
        token_digest: TokenDigest,
    ) -> Self {
        use crate::durable::from_millis;
        let now = SystemTime::now();
        let created_at = from_millis(record.created_at_ms);
        let last_activity = from_millis(record.last_activity_ms.max(record.created_at_ms));
        // Place `created_instant` so that `created_instant + last_activity_ns`
        // is the stored last activity on the monotonic clock.
        let since_activity = now.duration_since(last_activity).unwrap_or_default();
        let active_for = last_activity.duration_since(created_at).unwrap_or_default();
        let mono_now = Instant::now();
        let (created_instant, last_ns) = if let Some(created) =
            mono_now.checked_sub(since_activity.saturating_add(active_for))
        {
            (
                created,
                u64::try_from(active_for.as_nanos()).unwrap_or(u64::MAX),
            )
        } else {
            (mono_now.checked_sub(since_activity).unwrap_or(mono_now), 0)
        };
        let mut session = Session::new(
            record.id,
            workspace,
            record.tier,
            capabilities,
            token_digest,
        );
        session.parent_session_id = record.parent_session_id;
        session.allow_in_process_providers = record.allow_in_process_providers;
        session.protocol_version = record.protocol_version;
        session.negotiated_profiles = record.negotiated_profiles;
        session.resources = record.resources;
        session.opaque_workspace = record.opaque_workspace;
        session.current_revision = record.current_revision;
        session.created_at = created_at;
        session.created_instant = created_instant;
        session.last_activity_ns = AtomicU64::new(last_ns);
        session.persisted_activity_ns = AtomicU64::new(last_ns);
        session.expires_at = record.expires_at_ms.map(from_millis);
        session.idle_timeout = record.idle_timeout_ms.map(Duration::from_millis);
        session
            .audit
            .set_max_egress_audit_events(record.max_egress_audit_events);
        session.bound_environment = record.bound_environment;
        session.ephemeral_workspace = record.ephemeral_workspace;
        session.durable = true;
        session.extensions = if record.extensions.is_empty() {
            empty_session_extensions()
        } else {
            Arc::new(record.extensions)
        };
        session
    }

    /// Whether the activity a durable host stored lags the real activity by
    /// more than an eighth of the idle timeout (at least one second).
    fn activity_write_due(&self) -> bool {
        let Some(idle) = self.idle_timeout else {
            return false;
        };
        let step = (idle / 8).max(Duration::from_secs(1));
        let last = self.last_activity_ns.load(Ordering::Relaxed);
        let stored = self.persisted_activity_ns.load(Ordering::Relaxed);
        Duration::from_nanos(last.saturating_sub(stored)) >= step
    }

    /// Return the bound `(environment_id, generation)` for this session, if any.
    #[must_use]
    pub fn bound_environment(&self) -> Option<(&str, u64)> {
        self.bound_environment
            .as_ref()
            .map(|(id, generation)| (id.as_str(), *generation))
    }

    /// Returns `true` when this session uses protocol version `0.2.0`.
    pub fn is_v0_2(&self) -> bool {
        self.protocol_version == axp_proto::PROTOCOL_VERSION_0_2
    }

    /// Returns `true` when this session uses a `1.x` protocol version.
    pub fn is_v1(&self) -> bool {
        axp_proto::is_v1_version(&self.protocol_version)
    }

    /// Returns the minor version component when this session uses `1.x`.
    pub fn v1_minor(&self) -> Option<u32> {
        axp_proto::parse_v1_minor(&self.protocol_version)
    }

    /// Returns `true` when this session uses `0.2.0` or any `1.x` protocol version.
    pub fn is_v0_2_or_later(&self) -> bool {
        self.is_v0_2() || self.is_v1()
    }

    /// Returns `true` when `profile` is enabled for this session.
    ///
    /// A version that is neither `0.2.0` nor `1.x` has no profiles. It never counts as an older one.
    pub fn has_profile(&self, profile: &str) -> bool {
        self.is_v0_2_or_later() && self.negotiated_profiles.contains_key(profile)
    }

    /// Returns `true` when `member` is advertised under `axp.execution`.
    pub fn supports_execution_member(&self, member: &str) -> bool {
        self.is_v0_2_or_later()
            && self
                .negotiated_profiles
                .get(axp_proto::PROFILE_EXECUTION)
                .is_some_and(|p| p.optional.iter().any(|m| m == member))
    }

    /// Returns `true` when `code` jobs are enabled for this session.
    pub fn supports_code_jobs(&self) -> bool {
        if self.is_v1() {
            self.has_profile(axp_proto::PROFILE_CODE)
        } else {
            self.supports_execution_member("code")
        }
    }

    /// Returns `true` when this session is closing.
    pub fn is_closing(&self) -> bool {
        self.closing
    }

    /// Record authenticated activity on this session, resetting its sliding idle window.
    pub fn touch(&self) {
        let elapsed_ns = self
            .created_instant
            .elapsed()
            .as_nanos()
            .min(u64::MAX as u128) as u64;
        self.last_activity_ns.store(elapsed_ns, Ordering::Relaxed);
    }

    /// Returns `true` when this session has expired by wall-clock TTL or idle timeout.
    pub fn is_expired(&self) -> bool {
        let ttl_expired = self
            .expires_at
            .is_some_and(|expires_at| SystemTime::now() >= expires_at);
        let idle_expired = self.idle_timeout.is_some_and(|idle| {
            let last_ns = self.last_activity_ns.load(Ordering::Relaxed);
            self.created_instant
                .elapsed()
                .saturating_sub(Duration::from_nanos(last_ns))
                >= idle
        });
        ttl_expired || idle_expired
    }

    /// Returns the minimum remaining lifetime across `expires_at` and `idle_timeout`,
    /// or `None` if neither is configured.
    pub fn remaining_lifetime(&self) -> Option<Duration> {
        let ttl_rem = self.expires_at.map(|exp| {
            exp.duration_since(SystemTime::now())
                .unwrap_or(Duration::ZERO)
        });
        let idle_rem = self.idle_timeout.map(|idle| {
            let last_ns = self.last_activity_ns.load(Ordering::Relaxed);
            let elapsed_since_activity = self
                .created_instant
                .elapsed()
                .saturating_sub(Duration::from_nanos(last_ns));
            idle.saturating_sub(elapsed_since_activity)
        });
        match (ttl_rem, idle_rem) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Enable or disable execution of `TrustedInProcess` providers in this session.
    pub fn set_allow_in_process_providers(&mut self, allow: bool) {
        self.allow_in_process_providers = allow;
    }

    /// Override the maximum number of retained audit events on this session,
    /// trimming the oldest entries if the log already exceeds `max`.
    pub fn set_max_audit_events(&self, max: usize) {
        self.audit.set_max_audit_events(max);
    }

    /// Override the approximate maximum retained audit byte budget on this session,
    /// trimming the oldest entries if the log already exceeds `max`.
    pub fn set_max_audit_bytes(&self, max: usize) {
        self.audit.set_max_audit_bytes(max);
    }

    /// Override the maximum number of egress audit events recorded on this session.
    pub fn set_max_egress_audit_events(&self, max: usize) {
        self.audit.set_max_egress_audit_events(max);
    }

    /// Whether older audit entries were evicted because this session's audit
    /// log reached its retention cap.
    pub fn is_audit_truncated(&self) -> bool {
        self.audit.is_truncated()
    }

    /// Attach a durable append-only audit file to this session and flush any
    /// events already recorded in memory.
    pub(crate) fn attach_durable_audit_file(&self, file: crate::durable::SessionAuditFile) {
        self.audit.attach_durable_file(file, true);
    }

    /// Atomically snapshot a cursor-filtered page of audit events along with
    /// `(truncated, has_more)`.
    pub fn audit_snapshot(
        &self,
        after_seq: Option<u64>,
        limit: Option<usize>,
    ) -> (Vec<AuditEvent>, bool, bool) {
        self.audit.snapshot(after_seq, limit)
    }

    /// Restore bounded persisted audit entries and metadata from a durable
    /// session's audit file and record.
    pub(crate) fn restore_durable_audit(
        &self,
        recovered: crate::durable::RecoveredAuditLog,
        persisted_next_seq: u64,
        persisted_truncated: bool,
        file: crate::durable::SessionAuditFile,
    ) {
        self.audit
            .restore_from_durable(recovered, persisted_next_seq, persisted_truncated, file);
    }

    /// Append an audit event to this session's log, enforcing the per-session
    /// egress audit cap (RFC 0005 §9) and dropping the oldest entry when the
    /// overall log has reached `max_audit_events`.
    pub fn record_audit(&self, kind: AuditEventKind) {
        self.audit.record(kind);
    }

    /// A read-only view of all audit events retained for this session.
    pub fn audit_events(&self) -> std::sync::MutexGuard<'_, VecDeque<AuditEvent>> {
        self.audit.events()
    }
}

/// Optional behavioral flags and negotiated v0.2 metadata applied when opening a [`Session`].
#[derive(Debug, Clone)]
pub struct SessionOptions {
    /// Permit invoking [`crate::ExecutionTrust::TrustedInProcess`] providers in this session.
    pub allow_in_process_providers: bool,
    /// Negotiated AXP protocol version (`"0.2.0"` or a `1.x` version).
    pub protocol_version: String,
    /// Negotiated profiles keyed by profile name.
    pub negotiated_profiles: BTreeMap<String, NegotiatedProfile>,
    /// Bound resource references for this session.
    pub resources: Vec<ResourceRef>,
    /// Whether workspace paths must remain opaque (`$workspace`) on the wire.
    pub opaque_workspace: bool,
    /// Optional sliding inactivity timeout after which the session expires.
    pub idle_timeout: Option<Duration>,
    /// Maximum number of egress audit events recorded on this session (RFC 0005 §9).
    pub max_egress_audit_events: usize,
    /// Bound execution environment `(environment_id, generation)` stamped at session open/delegate.
    pub bound_environment: Option<(String, u64)>,
    /// A directory the host created for this session alone and removes when it ends.
    pub ephemeral_workspace: Option<std::path::PathBuf>,
    /// Whether a durable host keeps this session across a restart. A host sets
    /// `false` for sessions that its transport cannot resume, such as sessions
    /// bound to an MCP connection.
    pub durable: bool,
}

/// The stable profiles of a session at `protocol_version`, with the members that
/// `axp.execution` has by default. No preview profile is included.
pub fn stable_session_profiles(protocol_version: &str) -> BTreeMap<String, NegotiatedProfile> {
    axp_proto::STABLE_PROFILES
        .iter()
        .filter_map(|name| {
            let version = axp_proto::profile_version_for_protocol(name, protocol_version)?;
            let mut profile = NegotiatedProfile::new(version);
            if *name == axp_proto::PROFILE_EXECUTION {
                profile =
                    profile.with_optional(vec!["command".to_owned(), "capability".to_owned()]);
            }
            Some(((*name).to_owned(), profile))
        })
        .collect()
}

/// Refuses a protocol version that is neither `0.2.0` nor a supported `1.x`.
///
/// `0.1.0` gave read access to the workspace without a grant, so no session has it.
pub(crate) fn require_supported_protocol_version(version: &str) -> Result<()> {
    if axp_proto::validate_min_protocol_version(version, axp_proto::MAX_V1_MINOR) {
        Ok(())
    } else {
        Err(Error::UnsupportedProtocolVersion {
            version: version.to_owned(),
        })
    }
}

impl SessionOptions {
    /// Options for a session at `protocol_version` with its stable profiles negotiated.
    pub fn for_protocol_version(protocol_version: &str) -> Self {
        Self {
            protocol_version: protocol_version.to_owned(),
            negotiated_profiles: stable_session_profiles(protocol_version),
            ..Self::default()
        }
    }
}

impl Default for SessionOptions {
    /// A current (`1.x`) session with the stable profiles and no preview profile.
    fn default() -> Self {
        Self {
            allow_in_process_providers: false,
            protocol_version: axp_proto::PROTOCOL_VERSION.to_owned(),
            negotiated_profiles: stable_session_profiles(axp_proto::PROTOCOL_VERSION),
            resources: Vec::new(),
            opaque_workspace: false,
            idle_timeout: None,
            max_egress_audit_events: DEFAULT_MAX_EGRESS_AUDIT_EVENTS,
            bound_environment: None,
            ephemeral_workspace: None,
            durable: true,
        }
    }
}

struct SessionInit {
    id: SessionId,
    parent_session_id: Option<SessionId>,
    workspace: Option<Workspace>,
    tier: EnforcementTier,
    capabilities: CapabilitySet,
    cap_token: CapToken,
    options: SessionOptions,
    expires_at: Option<SystemTime>,
    extensions: Arc<BTreeMap<String, serde_json::Value>>,
}

// ── SessionStore ──────────────────────────────────────────────────────────────

/// Thread-safe, in-memory store of live [`Session`]s.
///
/// Cheap to clone — all clones share the same underlying map via an [`Arc`].
#[derive(Debug, Clone)]
pub struct SessionStore {
    inner: Arc<RwLock<HashMap<SessionId, Arc<RwLock<Session>>>>>,
    /// Maximum number of entries allowed in `inner` (live + unreaped expired sessions).
    max_sessions: Arc<AtomicUsize>,
    /// The durable store, once the runtime enables durability (RFC 0002 §5).
    durable: Arc<std::sync::OnceLock<Arc<crate::durable::DurableStore>>>,
    /// Serializes opens on a durable store, so the duplicate check, the
    /// commit and the insert happen as one step without blocking readers.
    open_lock: Arc<std::sync::Mutex<()>>,
    /// Serializes session record writes, so a record built later never
    /// lands before one built earlier. No session lock is held while a
    /// write commits.
    record_lock: Arc<std::sync::Mutex<()>>,
}

impl Default for SessionStore {
    fn default() -> Self {
        Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
            max_sessions: Arc::new(AtomicUsize::new(DEFAULT_MAX_SESSIONS)),
            durable: Arc::new(std::sync::OnceLock::new()),
            open_lock: Arc::new(std::sync::Mutex::new(())),
            record_lock: Arc::new(std::sync::Mutex::new(())),
        }
    }
}

/// The number in a runtime-minted id such as `s_12` or `j_3`, or `0`.
pub(crate) fn id_number(id: &str) -> u64 {
    id.split_once('_')
        .and_then(|(_, n)| n.parse().ok())
        .unwrap_or(0)
}

impl SessionStore {
    /// Create a new, empty `SessionStore`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return a snapshot of all session identifiers currently in this store.
    pub fn ids(&self) -> Vec<SessionId> {
        self.read_map().keys().cloned().collect()
    }

    /// Return the number of entries currently in this store (live + unreaped expired).
    pub fn len(&self) -> usize {
        self.read_map().len()
    }

    /// Return `true` if this store holds no sessions.
    pub fn is_empty(&self) -> bool {
        self.read_map().is_empty()
    }

    /// Override the maximum number of sessions allowed in this store (clamped to `>= 1`).
    ///
    /// Counts all entries currently in the store (live and unreaped expired
    /// sessions); expired entries are not silently dropped because they may own
    /// live jobs, channels, or durable records that require closing through the runtime.
    pub fn set_max_sessions(&self, max: usize) {
        self.max_sessions.store(max.max(1), Ordering::Relaxed);
    }

    /// Return the maximum number of sessions allowed in this store.
    pub fn max_sessions(&self) -> usize {
        self.max_sessions.load(Ordering::Relaxed)
    }

    // ── Poison-recovery helpers ───────────────────────────────────────────────
    //
    // If a thread panics while holding the map lock the lock becomes
    // "poisoned".  We recover the guard instead of propagating the poison
    // because every critical section in this module is infallible (HashMap
    // insert/remove/get, Arc clone) — a panic inside those sections cannot
    // leave the HashMap in a logically broken state.  Recovering avoids both
    // panicking-in-library-code (which would abort callers) and polluting
    // every return type with a poison error.

    fn read_map(&self) -> RwLockReadGuard<'_, HashMap<SessionId, Arc<RwLock<Session>>>> {
        self.inner.read().unwrap_or_else(|p| p.into_inner())
    }

    fn write_map(&self) -> RwLockWriteGuard<'_, HashMap<SessionId, Arc<RwLock<Session>>>> {
        self.inner.write().unwrap_or_else(|p| p.into_inner())
    }

    /// Open a new session and insert it into the store.
    ///
    /// A [`SessionOpened`](AuditEventKind::SessionOpened) event is recorded on
    /// the session before it is returned.  The caller supplies both the `id`
    /// and the [`CapToken`] — the store mints neither, mirroring how identity
    /// and credential are established at the edge.
    ///
    /// Returns [`Error::DuplicateSession`] if a session with `id` already exists.
    /// Returns an `Arc<RwLock<Session>>` handle that the caller can hold
    /// alongside (or instead of) using [`get`](Self::get) later.
    pub fn open(
        &self,
        id: SessionId,
        workspace: Option<Workspace>,
        tier: EnforcementTier,
        capabilities: CapabilitySet,
        cap_token: CapToken,
    ) -> Result<Arc<RwLock<Session>>> {
        self.open_with_options(
            id,
            workspace,
            tier,
            capabilities,
            cap_token,
            SessionOptions::default(),
        )
    }

    /// Enable durable storage. Returns `false` when a store is already set.
    pub(crate) fn set_durable(&self, store: Arc<crate::durable::DurableStore>) -> bool {
        self.durable.set(store).is_ok()
    }

    /// The durable store, when the runtime enabled durability.
    pub(crate) fn durable(&self) -> Option<&Arc<crate::durable::DurableStore>> {
        self.durable.get()
    }

    /// The durable store, when `session_id` names a live session that the
    /// host keeps across a restart.
    pub(crate) fn durable_for(
        &self,
        session_id: &SessionId,
    ) -> Option<Arc<crate::durable::DurableStore>> {
        let store = self.durable.get()?;
        self.get(session_id)
            .is_some_and(|s| s.read().unwrap_or_else(|p| p.into_inner()).durable)
            .then(|| Arc::clone(store))
    }

    /// On a durable host, reserve id number `n` of `kind` before it is
    /// issued, so a restart never issues it again.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DurableState`] when the reservation cannot be
    /// written. The id must then not be issued.
    pub(crate) fn note_issued_id(&self, kind: crate::durable::IdKind, n: u64) -> Result<()> {
        match self.durable.get() {
            Some(store) => store.note_issued(kind, n),
            None => Ok(()),
        }
    }

    /// Whether this store keeps sessions across a restart.
    pub fn is_durable(&self) -> bool {
        self.durable.get().is_some()
    }

    /// Insert a session rebuilt from its durable record.
    pub(crate) fn insert_restored(&self, session: Session) -> Result<Arc<RwLock<Session>>> {
        let mut map = self.write_map();
        if map.contains_key(&session.id) {
            return Err(Error::DuplicateSession(session.id));
        }
        session.record_audit(AuditEventKind::SessionRestored);
        let id = session.id.clone();
        let handle = Arc::new(RwLock::new(session));
        map.insert(id, Arc::clone(&handle));
        Ok(handle)
    }

    /// Store the current fields of the session behind `handle`, when it is
    /// durable. The caller holds `record_lock`, and no session lock: the
    /// record is built under a short read lock, then committed without it.
    fn write_record_locked(&self, handle: &RwLock<Session>, lazy: bool) {
        let Some(store) = self.durable.get() else {
            return;
        };
        let record = {
            let session = handle.read().unwrap_or_else(|p| p.into_inner());
            if !session.durable {
                return;
            }
            session.to_record()
        };
        if let Err(err) = store.update_session(&record, lazy) {
            crate::durable::log_line(&format!(
                "cannot store session `{}`: {err}",
                record.id.as_str()
            ));
        }
    }

    /// Set a session's current workspace revision and store it.
    ///
    /// Returns [`Error::SessionNotFound`] if no session with `id` exists.
    pub fn set_current_revision(&self, id: &SessionId, revision: Option<String>) -> Result<()> {
        let handle = self
            .get(id)
            .ok_or_else(|| Error::SessionNotFound(id.clone()))?;
        let _record = self.record_lock.lock().unwrap_or_else(|p| p.into_inner());
        handle
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .current_revision = revision;
        self.write_record_locked(&handle, false);
        Ok(())
    }

    /// The ids of `root` and every session delegated from it, at any depth.
    fn subtree_ids(&self, root: &SessionId) -> Vec<SessionId> {
        let mut out = vec![root.clone()];
        let mut i = 0;
        while i < out.len() {
            let children = self.child_ids(&out[i]);
            for child in children {
                if !out.contains(&child) {
                    out.push(child);
                }
            }
            i += 1;
        }
        out
    }

    fn open_internal(&self, init: SessionInit) -> Result<Arc<RwLock<Session>>> {
        require_supported_protocol_version(&init.options.protocol_version)?;
        let durable = self
            .durable
            .get()
            .filter(|_| init.options.durable)
            .map(Arc::clone);
        let _open_guard = durable
            .as_ref()
            .map(|_| self.open_lock.lock().unwrap_or_else(|p| p.into_inner()));
        let max_sessions = self.max_sessions();
        if durable.is_some() {
            let map = self.read_map();
            if map.contains_key(&init.id) {
                return Err(Error::DuplicateSession(init.id));
            }
            if map.len() >= max_sessions {
                return Err(Error::resource_limit(
                    "max_sessions",
                    format!("maximum open sessions ({max_sessions}) reached"),
                ));
            }
        }

        let mut session = Session::new(
            init.id.clone(),
            init.workspace,
            init.tier,
            init.capabilities,
            TokenDigest::of(&init.cap_token),
        );
        session.parent_session_id = init.parent_session_id;
        session.expires_at = init.expires_at;
        session.idle_timeout = init.options.idle_timeout;
        session.allow_in_process_providers = init.options.allow_in_process_providers;
        session.protocol_version = init.options.protocol_version;
        session.negotiated_profiles = init.options.negotiated_profiles;
        session.resources = init.options.resources;
        session.opaque_workspace = init.options.opaque_workspace;
        session
            .audit
            .set_max_egress_audit_events(init.options.max_egress_audit_events);
        session.bound_environment = init.options.bound_environment;
        session.ephemeral_workspace = init.options.ephemeral_workspace;
        session.durable = init.options.durable && durable.is_some();
        session.extensions = init.extensions;
        session.record_audit(AuditEventKind::SessionOpened);

        // A durable session is stored before it becomes usable.
        let mut created_audit_path: Option<std::path::PathBuf> = None;
        if let Some(store) = &durable {
            if session.durable {
                let audit_path = store.session_audit_path(&session.id)?;
                let audit_file = crate::durable::SessionAuditFile::create(&audit_path)?;
                session.attach_durable_audit_file(audit_file);
                created_audit_path = Some(audit_path);
            }
            if let Err(err) = store.put_session(&session.to_record()) {
                if let Some(path) = created_audit_path {
                    let _ = std::fs::remove_file(path);
                }
                return Err(err);
            }
        }

        let mut map = self.write_map();
        if map.contains_key(&init.id) {
            drop(map);
            if let Some(path) = created_audit_path {
                let _ = std::fs::remove_file(path);
            }
            return Err(Error::DuplicateSession(init.id));
        }
        if map.len() >= max_sessions {
            drop(map);
            if let Some(path) = created_audit_path {
                let _ = std::fs::remove_file(path);
            }
            if let Some(store) = &durable {
                let _ = store.remove_sessions(std::slice::from_ref(&init.id));
            }
            return Err(Error::resource_limit(
                "max_sessions",
                format!("maximum open sessions ({max_sessions}) reached"),
            ));
        }
        let handle = Arc::new(RwLock::new(session));
        map.insert(init.id, Arc::clone(&handle));
        Ok(handle)
    }

    /// Open a new session with explicit [`SessionOptions`] and insert it into the store.
    ///
    /// A [`SessionOpened`](AuditEventKind::SessionOpened) event is recorded on
    /// the session before it is returned.
    ///
    /// Returns [`Error::DuplicateSession`] if a session with `id` already exists.
    pub fn open_with_options(
        &self,
        id: SessionId,
        workspace: Option<Workspace>,
        tier: EnforcementTier,
        capabilities: CapabilitySet,
        cap_token: CapToken,
        options: SessionOptions,
    ) -> Result<Arc<RwLock<Session>>> {
        self.open_with_options_and_extensions(
            id,
            workspace,
            tier,
            capabilities,
            cap_token,
            options,
            empty_session_extensions(),
        )
    }

    /// Open a new session with explicit [`SessionOptions`] and bounded `x-*` extensions.
    #[allow(clippy::too_many_arguments)]
    pub fn open_with_options_and_extensions(
        &self,
        id: SessionId,
        workspace: Option<Workspace>,
        tier: EnforcementTier,
        capabilities: CapabilitySet,
        cap_token: CapToken,
        options: SessionOptions,
        extensions: Arc<BTreeMap<String, serde_json::Value>>,
    ) -> Result<Arc<RwLock<Session>>> {
        self.open_internal(SessionInit {
            id,
            parent_session_id: None,
            workspace,
            tier,
            capabilities,
            cap_token,
            options,
            expires_at: None,
            extensions,
        })
    }

    /// Open a delegated child session linked to `parent_session_id` with an optional
    /// expiration timestamp and insert it into the store.
    ///
    /// Returns [`Error::DuplicateSession`] if a session with `id` already exists.
    #[allow(clippy::too_many_arguments)]
    pub fn open_delegated(
        &self,
        id: SessionId,
        parent_session_id: SessionId,
        workspace: Option<Workspace>,
        tier: EnforcementTier,
        capabilities: CapabilitySet,
        cap_token: CapToken,
        options: SessionOptions,
        expires_at: Option<SystemTime>,
    ) -> Result<Arc<RwLock<Session>>> {
        self.open_delegated_with_extensions(
            id,
            parent_session_id,
            workspace,
            tier,
            capabilities,
            cap_token,
            options,
            expires_at,
            empty_session_extensions(),
        )
    }

    /// Open a delegated child session with inherited `x-*` extensions.
    #[allow(clippy::too_many_arguments)]
    pub fn open_delegated_with_extensions(
        &self,
        id: SessionId,
        parent_session_id: SessionId,
        workspace: Option<Workspace>,
        tier: EnforcementTier,
        capabilities: CapabilitySet,
        cap_token: CapToken,
        options: SessionOptions,
        expires_at: Option<SystemTime>,
        extensions: Arc<BTreeMap<String, serde_json::Value>>,
    ) -> Result<Arc<RwLock<Session>>> {
        self.open_internal(SessionInit {
            id,
            parent_session_id: Some(parent_session_id),
            workspace,
            tier,
            capabilities,
            cap_token,
            options,
            expires_at,
            extensions,
        })
    }

    /// Return the bounded `x-*` extensions for `session_id`, or the shared empty map.
    pub fn session_extensions(
        &self,
        session_id: &SessionId,
    ) -> Arc<BTreeMap<String, serde_json::Value>> {
        self.get(session_id)
            .map(|handle| {
                let guard = handle.read().unwrap_or_else(|p| p.into_inner());
                Arc::clone(&guard.extensions)
            })
            .unwrap_or_else(empty_session_extensions)
    }

    /// Validate a `presented` capability token against the session identified by
    /// `id`.
    ///
    /// Returns `true` only if the session exists, is neither closing nor expired,
    /// *and* its stored [`CapToken`] matches `presented` in constant time
    /// ([`CapToken::verify`]).  Returns `false` for an unknown, closing, or
    /// expired session id.
    pub fn authorize(&self, id: &SessionId, presented: &str) -> bool {
        self.authorize_and_read(id, presented, |_| ()).is_some()
    }

    /// Authenticate `id`/`presented` and run `f(&Session)` under the same read
    /// lock, avoiding a second `SessionStore::get` + `RwLock::read` round-trip.
    pub fn authorize_and_read<T>(
        &self,
        id: &SessionId,
        presented: &str,
        f: impl FnOnce(&Session) -> T,
    ) -> Option<T> {
        let handle = self.get(id)?;
        let (out, write_due) = {
            let session = handle.read().unwrap_or_else(|p| p.into_inner());
            if session.closing || session.is_expired() || !session.token_digest.verify(presented) {
                return None;
            }
            session.touch();
            let write_due = session.durable && session.activity_write_due();
            let out = f(&session);
            (out, write_due)
        };
        // A busy writer skips this activity write. A later call
        // writes it, and a lost one only makes the stored activity
        // older.
        if write_due && let Ok(_record) = self.record_lock.try_lock() {
            {
                let session = handle.read().unwrap_or_else(|p| p.into_inner());
                let last = session.last_activity_ns.load(Ordering::Relaxed);
                session.persisted_activity_ns.store(last, Ordering::Relaxed);
            }
            self.write_record_locked(&handle, true);
        }
        Some(out)
    }

    /// Return the identifiers of all direct child sessions delegated from `parent_id`.
    pub fn child_ids(&self, parent_id: &SessionId) -> Vec<SessionId> {
        let snapshot: Vec<(SessionId, Arc<RwLock<Session>>)> = {
            let map = self.read_map();
            map.iter()
                .map(|(id, handle)| (id.clone(), Arc::clone(handle)))
                .collect()
        };
        snapshot
            .into_iter()
            .filter_map(|(id, handle)| {
                let session = handle.read().unwrap_or_else(|p| p.into_inner());
                (session.parent_session_id.as_ref() == Some(parent_id)).then_some(id)
            })
            .collect()
    }

    /// Look up a live session by id, returning a shared handle or `None`.
    pub fn get(&self, id: &SessionId) -> Option<Arc<RwLock<Session>>> {
        self.read_map().get(id).map(Arc::clone)
    }

    /// Mark the session with `id` as closing so new jobs are rejected.
    ///
    /// Returns [`Error::SessionNotFound`] if the session is missing or already
    /// closing.
    pub fn mark_closing(&self, id: &SessionId) -> Result<()> {
        let handle = self
            .get(id)
            .ok_or_else(|| Error::SessionNotFound(id.clone()))?;
        let stored = {
            let session = handle.read().unwrap_or_else(|p| p.into_inner());
            if session.closing {
                return Err(Error::SessionNotFound(id.clone()));
            }
            session.durable
        };
        // A closing session and its delegated children are marked closing in
        // the durable store first, so a restart never revives them. Their
        // jobs and channels stay stored until `close`, after their processes
        // were killed. When the write fails, the session stays open and the
        // caller can retry.
        if let (Some(store), true) = (self.durable.get(), stored) {
            store.end_sessions(&self.subtree_ids(id))?;
        }
        let mut session = handle.write().unwrap_or_else(|p| p.into_inner());
        if session.closing {
            return Err(Error::SessionNotFound(id.clone()));
        }
        session.closing = true;
        Ok(())
    }

    /// Remove the session with `id` from the store and record a
    /// [`SessionClosed`](AuditEventKind::SessionClosed) event.
    ///
    /// Returns [`Error::SessionNotFound`] if no session with that id exists.
    pub fn close(&self, id: &SessionId) -> Result<()> {
        let handle = self
            .write_map()
            .remove(id)
            .ok_or_else(|| Error::SessionNotFound(id.clone()))?;
        // Record the close event on the session in memory before removing its
        // durable state (avoiding a wasted disk append right before unlink).
        let stored = {
            let guard = handle.read().unwrap_or_else(|p| p.into_inner());
            guard
                .audit
                .record_memory_only(AuditEventKind::SessionClosed);
            guard.durable
        };
        if let (Some(store), true) = (self.durable.get(), stored)
            && let Err(err) = store.remove_sessions(std::slice::from_ref(id))
        {
            crate::durable::log_line(&format!(
                "cannot remove session `{}` from the store: {err}",
                id.as_str()
            ));
        }

        Ok(())
    }

    /// Return the IDs of all live sessions that have passed their `expires_at` deadline.
    pub(crate) fn expired_session_ids(&self) -> Vec<SessionId> {
        let map = self.read_map();
        map.iter()
            .filter_map(|(id, handle)| {
                let expired = handle
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .is_expired();
                expired.then(|| id.clone())
            })
            .collect()
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use axp_proto::EnforcementTier;
    use axp_proto::JobId;

    fn make_workspace() -> Workspace {
        // The temp dir only needs to exist while `Workspace::new` canonicalizes
        // it; afterwards the `Workspace` holds the resolved path and `contains`
        // is pure path logic that never touches disk. So we let the `TempDir`
        // guard drop here (auto-cleanup) rather than leaking it on disk.
        let dir = tempfile::tempdir().expect("tempdir");
        Workspace::new(dir.path()).expect("workspace")
    }

    fn make_store() -> SessionStore {
        SessionStore::new()
    }

    fn sid(s: &str) -> SessionId {
        SessionId(s.to_owned())
    }

    fn token() -> CapToken {
        CapToken::generate().expect("entropy")
    }

    #[test]
    fn open_and_get_returns_matching_session() {
        let store = make_store();
        let id = sid("s_1");
        let ws = make_workspace();
        store
            .open(
                id.clone(),
                Some(ws),
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                token(),
            )
            .expect("open session");

        let handle = store.get(&id).expect("session should be present");
        let session = handle.read().unwrap();
        assert_eq!(session.id, id);
    }

    #[test]
    fn open_duplicate_session_id_returns_duplicate_session() {
        let store = make_store();
        let id = sid("s_dup");
        let first_token = token();
        let first_raw = first_token.expose().to_owned();
        store
            .open(
                id.clone(),
                Some(make_workspace()),
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                first_token,
            )
            .expect("first open succeeds");

        let second_token = token();
        let err = store
            .open(
                id.clone(),
                Some(make_workspace()),
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                second_token,
            )
            .expect_err("duplicate open must fail");
        assert!(
            matches!(err, Error::DuplicateSession(ref dup) if dup == &id),
            "expected DuplicateSession, got {err:?}"
        );
        assert!(
            store.authorize(&id, &first_raw),
            "original session must remain intact after rejected duplicate open"
        );
    }

    #[test]
    fn get_unknown_id_returns_none() {
        let store = make_store();
        assert!(store.get(&sid("s_unknown")).is_none());
    }

    #[test]
    fn close_removes_session() {
        let store = make_store();
        let id = sid("s_2");
        store
            .open(
                id.clone(),
                Some(make_workspace()),
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                token(),
            )
            .expect("open session");

        store.close(&id).expect("close should succeed");
        assert!(
            store.get(&id).is_none(),
            "session should be absent after close"
        );
    }

    #[test]
    fn close_unknown_session_returns_session_not_found() {
        let store = make_store();
        let result = store.close(&sid("s_ghost"));
        match result {
            Err(Error::SessionNotFound(id)) => {
                assert_eq!(id.as_str(), "s_ghost");
            }
            other => panic!("expected SessionNotFound, got {other:?}"),
        }
    }

    #[test]
    fn opened_session_has_session_opened_audit_event() {
        let store = make_store();
        let id = sid("s_3");
        let handle = store
            .open(
                id.clone(),
                Some(make_workspace()),
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                token(),
            )
            .expect("open session");

        let session = handle.read().unwrap();
        let events = session.audit_events();
        assert_eq!(events.len(), 1);
        assert!(
            matches!(events[0].kind, AuditEventKind::SessionOpened),
            "first audit event should be SessionOpened"
        );
    }

    #[test]
    fn closed_session_has_session_closed_audit_event() {
        let store = make_store();
        let id = sid("s_4");
        let handle = store
            .open(
                id.clone(),
                Some(make_workspace()),
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                token(),
            )
            .expect("open session");

        store.close(&id).unwrap();

        // The handle we kept before removal should reflect the closed event.
        let session = handle.read().unwrap();
        let events = session.audit_events();
        assert_eq!(events.len(), 2);
        assert!(matches!(events[0].kind, AuditEventKind::SessionOpened));
        assert!(matches!(events[1].kind, AuditEventKind::SessionClosed));
    }

    #[test]
    fn store_clone_shares_state() {
        let store1 = make_store();
        let store2 = store1.clone();
        let id = sid("s_shared");
        store1
            .open(
                id.clone(),
                Some(make_workspace()),
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                token(),
            )
            .expect("open session");

        assert!(
            store2.get(&id).is_some(),
            "cloned store should see sessions opened via original"
        );
    }

    #[test]
    fn session_created_at_is_set() {
        let before = SystemTime::now();
        let store = make_store();
        let handle = store
            .open(
                sid("s_time"),
                Some(make_workspace()),
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                token(),
            )
            .expect("open session");
        let after = SystemTime::now();
        let session = handle.read().unwrap();
        assert!(session.created_at >= before);
        assert!(session.created_at <= after);
    }

    #[test]
    fn authorize_accepts_correct_token() {
        let store = make_store();
        let id = sid("s_auth_ok");
        let minted = token();
        let raw = minted.expose().to_owned();
        let handle = store
            .open(
                id.clone(),
                Some(make_workspace()),
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                minted,
            )
            .expect("open session");
        assert!(store.authorize(&id, &raw));
        assert_ne!(
            handle.read().unwrap().token_digest.as_hex(),
            raw,
            "the session keeps only the token's digest"
        );
    }

    #[test]
    fn authorize_rejects_wrong_token() {
        let store = make_store();
        let id = sid("s_auth_wrong");
        store
            .open(
                id.clone(),
                Some(make_workspace()),
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                token(),
            )
            .expect("open session");
        assert!(!store.authorize(&id, "ct_not_the_real_token"));
    }

    #[test]
    fn authorize_rejects_unknown_session() {
        let store = make_store();
        assert!(!store.authorize(&sid("s_ghost"), "ct_anything"));
    }

    #[test]
    fn mark_closing_sets_flag_and_rejects_second_call() {
        let store = make_store();
        let id = sid("s_closing");
        let handle = store
            .open(
                id.clone(),
                Some(make_workspace()),
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                token(),
            )
            .expect("open session");

        store.mark_closing(&id).expect("first mark_closing");
        assert!(handle.read().unwrap().closing);

        let err = store
            .mark_closing(&id)
            .expect_err("second mark_closing must fail");
        assert!(matches!(err, Error::SessionNotFound(ref got) if got == &id));
    }

    #[test]
    fn record_audit_caps_at_max_and_drops_oldest() {
        let store = make_store();
        let id = sid("s_cap_audit");
        let handle = store
            .open(
                id,
                Some(make_workspace()),
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                token(),
            )
            .expect("open session");

        let session = handle.write().unwrap();
        session.set_max_audit_events(3);
        session.record_audit(AuditEventKind::JobStarted {
            job_id: JobId("j_1".into()),
        });
        session.record_audit(AuditEventKind::JobStarted {
            job_id: JobId("j_2".into()),
        });
        session.record_audit(AuditEventKind::JobStarted {
            job_id: JobId("j_3".into()),
        });

        {
            assert!(session.is_audit_truncated());
            let events = session.audit_events();
            assert_eq!(events.len(), 3);
            assert!(matches!(
                &events[0].kind,
                AuditEventKind::JobStarted { job_id } if job_id.0 == "j_2"
            ));
            assert!(matches!(&events[1].kind, AuditEventKind::AuditTruncated));
            assert!(matches!(
                &events[2].kind,
                AuditEventKind::JobStarted { job_id } if job_id.0 == "j_3"
            ));
            assert!(events[0].seq < events[1].seq && events[1].seq < events[2].seq);
        }

        session.set_max_audit_events(0);
        assert!(session.audit_events().is_empty());
        session.record_audit(AuditEventKind::SessionClosed);
        assert!(session.audit_events().is_empty());
    }

    #[test]
    fn allow_in_process_providers_defaults_false_and_respects_options_and_setter() {
        let store = make_store();
        let default_id = sid("s_default_inproc");
        let default_handle = store
            .open(
                default_id,
                Some(make_workspace()),
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                token(),
            )
            .expect("open default session");
        assert!(!default_handle.read().unwrap().allow_in_process_providers);

        default_handle
            .write()
            .unwrap()
            .set_allow_in_process_providers(true);
        assert!(default_handle.read().unwrap().allow_in_process_providers);

        let opted_in_id = sid("s_opted_inproc");
        let opted_in_handle = store
            .open_with_options(
                opted_in_id,
                Some(make_workspace()),
                EnforcementTier::KernelLsm,
                CapabilitySet::default(),
                token(),
                SessionOptions {
                    allow_in_process_providers: true,
                    ..SessionOptions::default()
                },
            )
            .expect("open opted-in session");
        assert!(opted_in_handle.read().unwrap().allow_in_process_providers);
    }

    #[test]
    fn authorize_rejects_closing_and_expired_sessions_and_child_ids_filters_direct_children() {
        use std::time::Duration;

        let store = make_store();
        let parent_id = sid("s_parent");
        let parent_tok = token();
        let parent_raw = parent_tok.expose().to_owned();
        store
            .open(
                parent_id.clone(),
                Some(make_workspace()),
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                parent_tok,
            )
            .expect("open parent");
        assert!(store.authorize(&parent_id, &parent_raw));

        let child_id = sid("s_child");
        let child_tok = token();
        let child_raw = child_tok.expose().to_owned();
        store
            .open_delegated(
                child_id.clone(),
                parent_id.clone(),
                Some(make_workspace()),
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                child_tok,
                SessionOptions::default(),
                Some(SystemTime::now() + Duration::from_secs(60)),
            )
            .expect("open child");
        assert!(store.authorize(&child_id, &child_raw));

        let grandchild_id = sid("s_grandchild");
        let grandchild_tok = token();
        let grandchild_raw = grandchild_tok.expose().to_owned();
        store
            .open_delegated(
                grandchild_id.clone(),
                child_id.clone(),
                Some(make_workspace()),
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                grandchild_tok,
                SessionOptions::default(),
                Some(SystemTime::now() - Duration::from_secs(1)),
            )
            .expect("open expired grandchild");

        assert_eq!(store.child_ids(&parent_id), vec![child_id.clone()]);
        assert_eq!(store.child_ids(&child_id), vec![grandchild_id.clone()]);
        assert!(
            !store.authorize(&grandchild_id, &grandchild_raw),
            "expired delegated session must fail authorize"
        );

        store.mark_closing(&child_id).expect("mark child closing");
        assert!(
            !store.authorize(&child_id, &child_raw),
            "closing session must fail authorize"
        );
    }

    #[test]
    fn v0_2_session_supports_none_workspace_and_profile_helpers() {
        let store = make_store();
        let id = sid("s_v02_none");
        let mut profiles = BTreeMap::new();
        profiles.insert(
            axp_proto::PROFILE_CORE.to_owned(),
            NegotiatedProfile::new("0.2"),
        );
        profiles.insert(
            axp_proto::PROFILE_EXECUTION.to_owned(),
            NegotiatedProfile::new("0.2").with_optional(vec!["capability".to_owned()]),
        );
        let handle = store
            .open_with_options(
                id,
                None,
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                token(),
                SessionOptions {
                    allow_in_process_providers: false,
                    protocol_version: axp_proto::PROTOCOL_VERSION_0_2.to_owned(),
                    negotiated_profiles: profiles,
                    resources: Vec::new(),
                    opaque_workspace: true,
                    idle_timeout: None,
                    max_egress_audit_events: DEFAULT_MAX_EGRESS_AUDIT_EVENTS,
                    bound_environment: None,
                    ..SessionOptions::default()
                },
            )
            .expect("open v0.2 session without workspace");

        let session = handle.read().unwrap();
        assert!(session.workspace.is_none());
        assert!(session.is_v0_2());
        assert!(session.opaque_workspace);
        assert!(session.has_profile(axp_proto::PROFILE_CORE));
        assert!(session.has_profile(axp_proto::PROFILE_EXECUTION));
        assert!(!session.has_profile(axp_proto::PROFILE_STATE));
        assert!(session.supports_execution_member("capability"));
        assert!(!session.supports_execution_member("command"));
    }

    #[test]
    fn unknown_protocol_version_has_no_profiles_or_members() {
        let profiles = stable_session_profiles(axp_proto::PROTOCOL_VERSION);
        for version in [axp_proto::PROTOCOL_VERSION_0_1, "2.0.0", "1.01.0", ""] {
            let mut session = Session::new(
                sid("s_unknown"),
                None,
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                TokenDigest::of(&token()),
            );
            session.protocol_version = version.to_owned();
            session.negotiated_profiles = profiles.clone();
            assert!(
                !session.has_profile(axp_proto::PROFILE_EXECUTION),
                "version {version:?} must have no profiles"
            );
            assert!(
                !session.supports_execution_member("command"),
                "version {version:?} must have no execution members"
            );
        }
    }

    #[test]
    fn default_options_open_a_current_session_with_exactly_the_stable_profiles() {
        let options = SessionOptions::default();
        assert_eq!(options.protocol_version, axp_proto::PROTOCOL_VERSION);
        assert_eq!(options.protocol_version, "1.0.0");
        let names: Vec<&str> = options
            .negotiated_profiles
            .keys()
            .map(String::as_str)
            .collect();
        let mut expected = axp_proto::STABLE_PROFILES.to_vec();
        expected.sort_unstable();
        assert_eq!(names, expected);
        for profile in options.negotiated_profiles.values() {
            assert_eq!(profile.version, "1.0");
        }
        assert_eq!(
            options.negotiated_profiles[axp_proto::PROFILE_EXECUTION].optional,
            vec!["command".to_owned(), "capability".to_owned()]
        );

        let store = make_store();
        let handle = store
            .open_with_options(
                sid("s_default"),
                None,
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                token(),
                options,
            )
            .expect("open default session");
        let session = handle.read().unwrap();
        assert!(session.is_v1());
        assert!(session.has_profile(axp_proto::PROFILE_EXECUTION));
        assert!(session.supports_execution_member("command"));
        assert!(!session.has_profile(axp_proto::PROFILE_CHANNEL));
        assert!(!session.has_profile(axp_proto::PROFILE_TERMINAL));
        assert!(!session.has_profile(axp_proto::PROFILE_ENVIRONMENT));
    }

    #[test]
    fn store_refuses_an_unsupported_protocol_version() {
        let store = make_store();
        for version in [
            axp_proto::PROTOCOL_VERSION_0_1,
            "2.0.0",
            "1.01.0",
            "1.1.0",
            "",
        ] {
            let err = store
                .open_with_options(
                    sid("s_refused"),
                    None,
                    EnforcementTier::DevNone,
                    CapabilitySet::default(),
                    token(),
                    SessionOptions {
                        protocol_version: version.to_owned(),
                        ..SessionOptions::default()
                    },
                )
                .expect_err("unsupported version must be refused");
            assert!(
                matches!(err, Error::UnsupportedProtocolVersion { .. }),
                "{version:?}: {err:?}"
            );
        }
        store
            .open_with_options(
                sid("s_v02"),
                None,
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                token(),
                SessionOptions::for_protocol_version(axp_proto::PROTOCOL_VERSION_0_2),
            )
            .expect("0.2.0 is supported");
    }

    #[test]
    fn idle_timeout_sliding_window_and_invalid_token_behavior() {
        let store = SessionStore::new();
        let id = SessionId("s_idle_slide".into());
        let cap = CapToken::generate().unwrap();
        let presented = cap.expose().to_owned();

        store
            .open_with_options(
                id.clone(),
                None,
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                cap,
                SessionOptions {
                    idle_timeout: Some(Duration::from_millis(80)),
                    ..Default::default()
                },
            )
            .unwrap();

        // Sleep 50ms, then authenticate -> resets idle window.
        std::thread::sleep(Duration::from_millis(50));
        assert!(store.authorize(&id, &presented));

        // Sleep another 50ms (100ms total, 50ms since touch) -> still alive.
        std::thread::sleep(Duration::from_millis(50));
        // Invalid token must NOT reset the idle timer.
        assert!(!store.authorize(&id, "cap_wrong_token"));
        assert!(store.authorize(&id, &presented));

        // Wait past idle timeout without activity -> authorize rejects.
        std::thread::sleep(Duration::from_millis(95));
        assert!(!store.authorize(&id, &presented));
    }

    #[test]
    fn idle_timeout_zero_fails_closed() {
        let store = SessionStore::new();
        let id = SessionId("s_idle_zero".into());
        let cap = CapToken::generate().unwrap();
        let presented = cap.expose().to_owned();

        let handle = store
            .open_with_options(
                id.clone(),
                None,
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                cap,
                SessionOptions {
                    idle_timeout: Some(Duration::ZERO),
                    ..Default::default()
                },
            )
            .unwrap();

        assert!(handle.read().unwrap().is_expired());
        assert_eq!(
            handle.read().unwrap().remaining_lifetime(),
            Some(Duration::ZERO)
        );
        assert!(!store.authorize(&id, &presented));
    }

    #[test]
    fn egress_audit_cap_emits_single_truncation_marker_and_preserves_lifecycle() {
        let store = SessionStore::new();
        let id = SessionId("s_egress_cap".into());
        let cap = CapToken::generate().unwrap();

        let handle = store
            .open_with_options(
                id.clone(),
                None,
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                cap,
                SessionOptions {
                    max_egress_audit_events: 2,
                    ..Default::default()
                },
            )
            .unwrap();

        {
            let s = handle.write().unwrap();
            s.record_audit(AuditEventKind::EgressDenied {
                job_id: Some(JobId("j_1".into())),
                channel_id: None,
                host: "a.example.com".into(),
                port: 443,
                reason: "not_granted".into(),
            });
            s.record_audit(AuditEventKind::EgressSummary {
                job_id: None,
                channel_id: None,
                destinations: vec![],
                truncated: false,
            });
            // 3rd egress event exceeds cap of 2 -> emits single EgressAuditTruncated.
            s.record_audit(AuditEventKind::EgressDenied {
                job_id: None,
                channel_id: None,
                host: "b.example.com".into(),
                port: 443,
                reason: "not_granted".into(),
            });
            // 4th egress event is dropped silently.
            s.record_audit(AuditEventKind::EgressDenied {
                job_id: None,
                channel_id: None,
                host: "c.example.com".into(),
                port: 443,
                reason: "not_granted".into(),
            });
            // Lifecycle event is still recorded after egress truncation.
            s.record_audit(AuditEventKind::JobStarted {
                job_id: JobId("j_2".into()),
            });
        }

        let s = handle.read().unwrap();
        let audit = s.audit_events();
        let events: Vec<_> = audit.iter().map(|e| &e.kind).collect();
        // SessionOpened + 2 egress + 1 EgressAuditTruncated + 1 JobStarted = 5 events.
        assert_eq!(events.len(), 5);
        assert!(matches!(events[0], AuditEventKind::SessionOpened));
        assert!(matches!(
            events[1],
            AuditEventKind::EgressDenied { host, .. } if host == "a.example.com"
        ));
        assert!(matches!(events[2], AuditEventKind::EgressSummary { .. }));
        assert!(matches!(events[3], AuditEventKind::EgressAuditTruncated));
        assert!(matches!(events[4], AuditEventKind::JobStarted { .. }));
    }

    #[test]
    fn egress_audit_never_evicts_lifecycle_events_when_max_audit_events_is_small() {
        let store = SessionStore::new();
        let cap = CapToken::generate().unwrap();

        // Case 1: log is full of lifecycle events only -> egress event is skipped.
        let handle = store
            .open_with_options(
                SessionId("s_egress_no_evict_1".into()),
                None,
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                cap.clone(),
                SessionOptions {
                    max_egress_audit_events: 10,
                    ..Default::default()
                },
            )
            .unwrap();
        {
            let s = handle.write().unwrap();
            s.set_max_audit_events(2);
            s.record_audit(AuditEventKind::JobStarted {
                job_id: JobId("j_1".into()),
            });
            s.record_audit(AuditEventKind::EgressDenied {
                job_id: Some(JobId("j_1".into())),
                channel_id: None,
                host: "a.example.com".into(),
                port: 443,
                reason: "not_granted".into(),
            });
        }
        {
            let s = handle.read().unwrap();
            let audit = s.audit_events();
            let events: Vec<_> = audit.iter().map(|e| &e.kind).collect();
            assert_eq!(events.len(), 2);
            assert!(matches!(events[0], AuditEventKind::SessionOpened));
            assert!(matches!(events[1], AuditEventKind::JobStarted { .. }));
        }

        // Case 2: room for 1 egress event -> subsequent egress evicts earliest egress, not lifecycle.
        let handle2 = store
            .open_with_options(
                SessionId("s_egress_no_evict_2".into()),
                None,
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                cap,
                SessionOptions {
                    max_egress_audit_events: 10,
                    ..Default::default()
                },
            )
            .unwrap();
        {
            let s = handle2.write().unwrap();
            s.set_max_audit_events(3);
            s.record_audit(AuditEventKind::JobStarted {
                job_id: JobId("j_1".into()),
            });
            s.record_audit(AuditEventKind::EgressDenied {
                job_id: Some(JobId("j_1".into())),
                channel_id: None,
                host: "a.example.com".into(),
                port: 443,
                reason: "not_granted".into(),
            });
            s.record_audit(AuditEventKind::EgressDenied {
                job_id: Some(JobId("j_1".into())),
                channel_id: None,
                host: "b.example.com".into(),
                port: 443,
                reason: "not_granted".into(),
            });
        }
        {
            let s = handle2.read().unwrap();
            let audit = s.audit_events();
            let events: Vec<_> = audit.iter().map(|e| &e.kind).collect();
            assert_eq!(events.len(), 3);
            assert!(matches!(events[0], AuditEventKind::SessionOpened));
            assert!(matches!(events[1], AuditEventKind::JobStarted { .. }));
            assert!(matches!(
                events[2],
                AuditEventKind::EgressDenied { host, .. } if host == "b.example.com"
            ));
        }
    }

    #[test]
    fn from_record_never_shifts_last_activity_into_future() {
        let now_ms = crate::durable::to_millis(SystemTime::now());
        let token = CapToken::generate().expect("generate token");
        let digest = TokenDigest::of(&token);
        // Simulate a session created 365 days ago with activity 10s ago:
        // `since_activity + active_for` (~365 days) exceeds host uptime on most
        // test machines, so `Instant::now().checked_sub(...)` returns `None`.
        let record = crate::durable::SessionRecord {
            id: SessionId("sess_reboot".into()),
            parent_session_id: None,
            token_digest: digest.as_hex().to_string(),
            workspace: None,
            tier: EnforcementTier::DevNone,
            capabilities: Vec::new(),
            allow_in_process_providers: false,
            protocol_version: axp_proto::PROTOCOL_VERSION.to_string(),
            negotiated_profiles: std::collections::BTreeMap::new(),
            resources: Vec::new(),
            opaque_workspace: false,
            current_revision: None,
            created_at_ms: now_ms.saturating_sub(365 * 24 * 60 * 60 * 1000),
            last_activity_ms: now_ms.saturating_sub(10_000),
            expires_at_ms: None,
            idle_timeout_ms: Some(30_000),
            max_egress_audit_events: 16,
            bound_environment: Default::default(),
            ephemeral_workspace: None,
            ended: false,
            audit_truncated: false,
            next_audit_seq: 0,
            extensions: BTreeMap::new(),
        };
        let session = Session::from_record(record, None, CapabilitySet::default(), digest);
        // `last_activity` must not be in the future, so `remaining_lifetime`
        // (driven by idle_timeout=30s with 10s elapsed) must be <= 25s.
        let remaining = session.remaining_lifetime().expect("idle_timeout is set");
        assert!(
            remaining <= Duration::from_secs(25),
            "remaining_lifetime ({remaining:?}) shifted into the future"
        );
    }

    #[test]
    fn ids_len_is_empty_track_open_and_close() {
        let store = SessionStore::new();
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
        assert!(store.ids().is_empty());

        let s1 = SessionId("s1".into());
        let s2 = SessionId("s2".into());
        store
            .open(
                s1.clone(),
                None,
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                CapToken::generate().expect("token"),
            )
            .expect("open s1");
        store
            .open(
                s2.clone(),
                None,
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                CapToken::generate().expect("token"),
            )
            .expect("open s2");

        assert!(!store.is_empty());
        assert_eq!(store.len(), 2);
        let mut ids = store.ids();
        ids.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        assert_eq!(ids, vec![s1.clone(), s2.clone()]);

        store.close(&s1).expect("close s1");
        assert_eq!(store.len(), 1);
        assert_eq!(store.ids(), vec![s2.clone()]);

        store.close(&s2).expect("close s2");
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
        assert!(store.ids().is_empty());
    }

    #[test]
    fn max_sessions_enforced_and_insert_restored_bypasses_cap() {
        let store = SessionStore::new();
        assert_eq!(store.max_sessions(), DEFAULT_MAX_SESSIONS);
        store.set_max_sessions(0);
        assert_eq!(store.max_sessions(), 1, "max_sessions must clamp to >= 1");

        store.set_max_sessions(2);
        assert_eq!(store.max_sessions(), 2);

        for name in ["s1", "s2"] {
            store
                .open(
                    SessionId(name.into()),
                    None,
                    EnforcementTier::DevNone,
                    CapabilitySet::default(),
                    CapToken::generate().expect("token"),
                )
                .expect("open within cap");
        }

        let err = store
            .open(
                SessionId("s3".into()),
                None,
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                CapToken::generate().expect("token"),
            )
            .expect_err("cap+1 must fail");
        assert!(
            matches!(err, Error::ResourceLimit { ref limit, .. } if limit == "max_sessions"),
            "unexpected error: {err:?}"
        );
        assert_eq!(store.len(), 2);

        // Closing frees a slot.
        store.close(&SessionId("s1".into())).expect("close s1");
        store
            .open(
                SessionId("s3".into()),
                None,
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                CapToken::generate().expect("token"),
            )
            .expect("open after close");
        assert_eq!(store.len(), 2);

        // `insert_restored` bypasses `max_sessions`.
        let restored = Session::new(
            SessionId("s_restored".into()),
            None,
            EnforcementTier::DevNone,
            CapabilitySet::default(),
            TokenDigest::of(&CapToken::generate().expect("token")),
        );
        store
            .insert_restored(restored)
            .expect("insert_restored bypasses cap");
        assert_eq!(store.len(), 3);
    }

    #[test]
    fn durable_max_sessions_rejection_leaves_no_audit_file_or_row() {
        let dir = tempfile::tempdir().expect("tempdir");
        let durable = Arc::new(
            crate::durable::DurableStore::open(dir.path(), "test-host")
                .expect("open durable store"),
        );
        let store = SessionStore::new();
        assert!(store.set_durable(Arc::clone(&durable)));
        store.set_max_sessions(1);

        let s1 = SessionId("durable_1".into());
        let s2 = SessionId("durable_2".into());
        store
            .open_with_options(
                s1.clone(),
                None,
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                CapToken::generate().expect("token"),
                SessionOptions {
                    durable: true,
                    ..SessionOptions::default()
                },
            )
            .expect("open durable_1");

        let err = store
            .open_with_options(
                s2.clone(),
                None,
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                CapToken::generate().expect("token"),
                SessionOptions {
                    durable: true,
                    ..SessionOptions::default()
                },
            )
            .expect_err("open durable_2 must fail");
        assert!(matches!(err, Error::ResourceLimit { ref limit, .. } if limit == "max_sessions"));

        let s2_audit = durable.session_audit_path(&s2).expect("audit path");
        assert!(!s2_audit.exists(), "rejected durable open left audit file");
        let state = durable.load().expect("load durable state");
        assert_eq!(state.sessions.len(), 1);
        assert_eq!(state.sessions[0].id, s1);
    }
}
