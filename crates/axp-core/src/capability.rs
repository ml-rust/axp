//! Runtime capability model.
//!
//! # Security contract
//!
//! **Verbs are orthogonal** — a `fs.write` grant does NOT imply a `fs.read`
//! grant.  Agents that need both must hold both grants explicitly.
//!
//! **Attenuation only narrows, never broadens.**  A child capability derived
//! from a parent grant can only cover an equal or smaller scope: a
//! sub-path (component-boundary containment via [`Path::starts_with`]) or a
//! sub-domain (dot-suffix matching).  It can never cross verb boundaries.
//!
//! **Tool namespacing** is currently exact-match only.  Future revisions may
//! introduce hierarchical tool namespaces (e.g. `tool:git/*`), but no such
//! semantics are inferred today; `Tool("git")` does NOT permit `Tool("gitx")`.

use std::path::{Component, PathBuf};

use crate::{Error, Result, Workspace};

// ── Known verb prefixes ───────────────────────────────────────────────────────
// Any string that starts with one of these prefixes MUST conform to the full
// grammar for that verb.  If it starts with the prefix but is malformed, we
// return `CapabilityParse` rather than silently falling through to the
// bare-name `Tool` branch.
const PREFIX_FS_READ: &str = "fs.read(";
const PREFIX_FS_WRITE: &str = "fs.write(";
const PREFIX_NET_CONNECT: &str = "net.connect(";
const PREFIX_ARTIFACT_READ: &str = "artifact.read(";
const PREFIX_CHANNEL_OPEN: &str = "channel.open(";
const PREFIX_CHANNEL_TAKEOVER: &str = "channel.takeover(";
const PREFIX_CHANNEL_CONTROL: &str = "channel.control(";
const PREFIX_CHANNEL_OBSERVE: &str = "channel.observe(";

/// A structured, runtime representation of a single capability grant.
///
/// Parsed from the wire-format string defined by the AXP spec grammar:
/// `fs.read(<abs-path>)`, `fs.write(<abs-path>)`, `net.connect(<domain>)`,
/// `proc.spawn`, `pty.open`, `tool:<name>`, or a bare tool name.
///
/// After parsing, the canonical string form can be recovered via [`Display`].
/// The canonical form for a bare-name input is `tool:<name>` — that is
/// intentional and ensures idempotence: `parse(display(x)) == x`.
///
/// [`Display`]: std::fmt::Display
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RuntimeCapability {
    /// Read access to a filesystem subtree.
    FsRead(PathBuf),
    /// Workspace-relative read access (`$workspace` or `$workspace/<relpath>`).
    FsReadWorkspace(PathBuf),
    /// Write access to a filesystem subtree.
    FsWrite(PathBuf),
    /// Workspace-relative write access (`$workspace` or `$workspace/<relpath>`).
    FsWriteWorkspace(PathBuf),
    /// Outbound TCP/UDP to a domain (and its sub-domains via attenuation).
    NetConnect(String),
    /// Permission to spawn child processes.
    ProcSpawn,
    /// Permission to open a pseudo-terminal.
    PtyOpen,
    /// Permission to invoke a named tool.
    Tool(String),
    /// Permission to read content-addressed artifacts (`None` = wildcard `*`, `Some(hex)` = single digest).
    ArtifactRead(Option<String>),
    /// Permission to open a channel of a specific kind (e.g. `channel.open(terminal)`).
    ChannelOpen {
        /// Channel kind name.
        kind: String,
    },
    /// Permission to control (and implicitly observe) channels of a kind, optionally scoped to one channel.
    ChannelControl {
        /// Channel kind name.
        kind: String,
        /// Optional channel id narrowing this grant to a single channel.
        channel_id: Option<axp_proto::ChannelId>,
    },
    /// Permission to observe channels of a kind, optionally scoped to one channel.
    ChannelObserve {
        /// Channel kind name.
        kind: String,
        /// Optional channel id narrowing this grant to a single channel.
        channel_id: Option<axp_proto::ChannelId>,
    },
    /// Permission to take over control of channels of a kind, optionally scoped to one channel.
    ChannelTakeover {
        /// Channel kind name.
        kind: String,
        /// Optional channel id narrowing this grant to a single channel.
        channel_id: Option<axp_proto::ChannelId>,
    },
}

impl RuntimeCapability {
    /// Parse a [`axp_proto::Capability`] wire value into a [`RuntimeCapability`].
    ///
    /// Delegates to [`parse_str`][Self::parse_str] after borrowing the inner string.
    pub fn parse(wire: &axp_proto::Capability) -> Result<Self> {
        Self::parse_str(wire.as_str())
    }

    /// Parse the AXP capability grammar string `s` into a [`RuntimeCapability`].
    ///
    /// # Strict verb-prefix rule
    ///
    /// If `s` begins with a known verb prefix (`fs.read(`, `fs.write(`, or
    /// `net.connect(`) the string MUST be fully well-formed for that verb.  A
    /// malformed match (e.g. `fs.read(/proj` with a missing closing paren)
    /// returns [`Error::CapabilityParse`] and does NOT fall through to the
    /// bare-name `Tool` branch.  This prevents silent misclassification of
    /// typos as tool names.
    pub fn parse_str(s: &str) -> Result<Self> {
        // Helper closure so we can return a consistent error.
        let err = |reason: &str| Error::CapabilityParse {
            raw: s.to_owned(),
            reason: reason.to_owned(),
        };

        if s.starts_with(PREFIX_FS_READ) {
            let inner = extract_paren_inner(s, PREFIX_FS_READ)
                .ok_or_else(|| err("expected closing `)` for fs.read(...)"))?;
            return match parse_fs_path(inner, s)? {
                FsPath::Abs(path) => Ok(RuntimeCapability::FsRead(path)),
                FsPath::WorkspaceRel(rel) => Ok(RuntimeCapability::FsReadWorkspace(rel)),
            };
        }

        if s.starts_with(PREFIX_FS_WRITE) {
            let inner = extract_paren_inner(s, PREFIX_FS_WRITE)
                .ok_or_else(|| err("expected closing `)` for fs.write(...)"))?;
            return match parse_fs_path(inner, s)? {
                FsPath::Abs(path) => Ok(RuntimeCapability::FsWrite(path)),
                FsPath::WorkspaceRel(rel) => Ok(RuntimeCapability::FsWriteWorkspace(rel)),
            };
        }

        if s.starts_with(PREFIX_NET_CONNECT) {
            let inner = extract_paren_inner(s, PREFIX_NET_CONNECT)
                .ok_or_else(|| err("expected closing `)` for net.connect(...)"))?;
            let domain = parse_domain(inner, s)?;
            return Ok(RuntimeCapability::NetConnect(domain));
        }

        if s.starts_with(PREFIX_ARTIFACT_READ) {
            let inner = extract_paren_inner(s, PREFIX_ARTIFACT_READ)
                .ok_or_else(|| err("expected closing `)` for artifact.read(...)"))?;
            if inner == "*" {
                return Ok(RuntimeCapability::ArtifactRead(None));
            }
            let hex = inner.strip_prefix("sha256:").unwrap_or(inner);
            if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return Err(err(
                    "artifact.read(...) requires `*` or a 64-character lowercase SHA-256 hex digest",
                ));
            }
            return Ok(RuntimeCapability::ArtifactRead(Some(hex.to_owned())));
        }

        if s == "proc.spawn" {
            return Ok(RuntimeCapability::ProcSpawn);
        }

        if s == "pty.open" {
            return Ok(RuntimeCapability::PtyOpen);
        }

        if s.starts_with(PREFIX_CHANNEL_OPEN) {
            let inner = extract_paren_inner(s, PREFIX_CHANNEL_OPEN).ok_or_else(|| {
                Error::InvalidParams {
                    reason: format!("expected closing `)` for channel.open(...) in `{s}`"),
                }
            })?;
            let kind = parse_channel_open_arg(inner, s)?;
            return Ok(RuntimeCapability::ChannelOpen { kind });
        }

        if s.starts_with(PREFIX_CHANNEL_CONTROL) {
            let inner = extract_paren_inner(s, PREFIX_CHANNEL_CONTROL).ok_or_else(|| {
                Error::InvalidParams {
                    reason: format!("expected closing `)` for channel.control(...) in `{s}`"),
                }
            })?;
            let (kind, channel_id) = parse_channel_scope_args(inner, s, "channel.control")?;
            return Ok(RuntimeCapability::ChannelControl { kind, channel_id });
        }

        if s.starts_with(PREFIX_CHANNEL_OBSERVE) {
            let inner = extract_paren_inner(s, PREFIX_CHANNEL_OBSERVE).ok_or_else(|| {
                Error::InvalidParams {
                    reason: format!("expected closing `)` for channel.observe(...) in `{s}`"),
                }
            })?;
            let (kind, channel_id) = parse_channel_scope_args(inner, s, "channel.observe")?;
            return Ok(RuntimeCapability::ChannelObserve { kind, channel_id });
        }

        if s.starts_with(PREFIX_CHANNEL_TAKEOVER) {
            let inner = extract_paren_inner(s, PREFIX_CHANNEL_TAKEOVER).ok_or_else(|| {
                Error::InvalidParams {
                    reason: format!("expected closing `)` for channel.takeover(...) in `{s}`"),
                }
            })?;
            let (kind, channel_id) = parse_channel_scope_args(inner, s, "channel.takeover")?;
            return Ok(RuntimeCapability::ChannelTakeover { kind, channel_id });
        }

        if let Some(name) = s.strip_prefix("tool:") {
            if name.is_empty() {
                return Err(err("tool name must not be empty after `tool:`"));
            }
            if name.chars().any(char::is_whitespace) {
                return Err(err("tool name must not contain whitespace"));
            }
            return Ok(RuntimeCapability::Tool(name.to_owned()));
        }

        // Bare-name fallback: ONLY if the string does not start with a known
        // verb prefix (already handled above), is non-empty, and contains no
        // whitespace.
        if s.is_empty() {
            return Err(err("empty capability string"));
        }
        if s.chars().any(char::is_whitespace) {
            return Err(err("bare tool name must not contain whitespace"));
        }
        Ok(RuntimeCapability::Tool(s.to_owned()))
    }

    /// Return the wire-format [`axp_proto::Capability`] for this capability.
    ///
    /// The result is the canonical string form as defined by `Display`.
    pub fn to_wire(&self) -> axp_proto::Capability {
        axp_proto::Capability(self.to_string())
    }

    /// Returns `true` if `self` (a parent grant) authorises minting `child`.
    ///
    /// The child holds **no more** authority than the parent; this method
    /// checks that invariant.
    ///
    /// # Rules
    ///
    /// - `FsRead(pp)` permits `FsRead(cp)` iff `cp` is under `pp`
    ///   (component-boundary containment).
    /// - `FsWrite(pp)` permits `FsWrite(cp)` iff `cp` is under `pp`.
    ///   A write grant does **not** permit a read grant (verbs are orthogonal).
    /// - `NetConnect(pd)` permits `NetConnect(cd)` iff `cd == pd` **or**
    ///   `cd` ends with `".<pd>"` (dot-suffix sub-domain check).
    /// - `ProcSpawn` permits only `ProcSpawn`.
    /// - `PtyOpen` permits only `PtyOpen`.
    /// - `Tool(pn)` permits `Tool(cn)` iff `pn == cn` (exact match).
    /// - All other combinations return `false`.
    pub fn permits(&self, child: &RuntimeCapability) -> bool {
        match (self, child) {
            (RuntimeCapability::FsRead(pp), RuntimeCapability::FsRead(cp)) => cp.starts_with(pp),
            (RuntimeCapability::FsReadWorkspace(pp), RuntimeCapability::FsReadWorkspace(cp)) => {
                cp.starts_with(pp)
            }
            (RuntimeCapability::FsWrite(pp), RuntimeCapability::FsWrite(cp)) => cp.starts_with(pp),
            (RuntimeCapability::FsWriteWorkspace(pp), RuntimeCapability::FsWriteWorkspace(cp)) => {
                cp.starts_with(pp)
            }
            (RuntimeCapability::NetConnect(pd), RuntimeCapability::NetConnect(cd)) => {
                cd == pd
                    || cd
                        .strip_suffix(pd.as_str())
                        .is_some_and(|p| p.ends_with('.'))
            }
            (RuntimeCapability::ProcSpawn, RuntimeCapability::ProcSpawn) => true,
            (RuntimeCapability::PtyOpen, RuntimeCapability::PtyOpen) => true,
            (RuntimeCapability::Tool(pn), RuntimeCapability::Tool(cn)) => pn == cn,
            (RuntimeCapability::ArtifactRead(None), RuntimeCapability::ArtifactRead(_)) => true,
            (
                RuntimeCapability::ArtifactRead(Some(pa)),
                RuntimeCapability::ArtifactRead(Some(ca)),
            ) => pa == ca,
            (
                RuntimeCapability::ChannelOpen { kind: pk },
                RuntimeCapability::ChannelOpen { kind: ck },
            ) => pk == ck,
            (
                RuntimeCapability::ChannelControl {
                    kind: pk,
                    channel_id: pid,
                },
                RuntimeCapability::ChannelControl {
                    kind: ck,
                    channel_id: cid,
                }
                | RuntimeCapability::ChannelObserve {
                    kind: ck,
                    channel_id: cid,
                },
            ) => pk == ck && (pid.is_none() || pid == cid),
            (
                RuntimeCapability::ChannelObserve {
                    kind: pk,
                    channel_id: pid,
                },
                RuntimeCapability::ChannelObserve {
                    kind: ck,
                    channel_id: cid,
                },
            ) => pk == ck && (pid.is_none() || pid == cid),
            (
                RuntimeCapability::ChannelTakeover {
                    kind: pk,
                    channel_id: pid,
                },
                RuntimeCapability::ChannelTakeover {
                    kind: ck,
                    channel_id: cid,
                },
            ) => pk == ck && (pid.is_none() || pid == cid),
            _ => false,
        }
    }
}

impl std::fmt::Display for RuntimeCapability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuntimeCapability::FsRead(p) => write!(f, "fs.read({})", p.display()),
            RuntimeCapability::FsReadWorkspace(rel) => {
                if rel.as_os_str().is_empty() {
                    write!(f, "fs.read($workspace)")
                } else {
                    write!(f, "fs.read($workspace/{})", rel.display())
                }
            }
            RuntimeCapability::FsWrite(p) => write!(f, "fs.write({})", p.display()),
            RuntimeCapability::FsWriteWorkspace(rel) => {
                if rel.as_os_str().is_empty() {
                    write!(f, "fs.write($workspace)")
                } else {
                    write!(f, "fs.write($workspace/{})", rel.display())
                }
            }
            RuntimeCapability::NetConnect(d) => write!(f, "net.connect({d})"),
            RuntimeCapability::ProcSpawn => write!(f, "proc.spawn"),
            RuntimeCapability::PtyOpen => write!(f, "pty.open"),
            RuntimeCapability::Tool(n) => write!(f, "tool:{n}"),
            RuntimeCapability::ArtifactRead(None) => write!(f, "artifact.read(*)"),
            RuntimeCapability::ArtifactRead(Some(id)) => write!(f, "artifact.read({id})"),
            RuntimeCapability::ChannelOpen { kind } => write!(f, "channel.open({kind})"),
            RuntimeCapability::ChannelControl {
                kind,
                channel_id: None,
            } => write!(f, "channel.control({kind})"),
            RuntimeCapability::ChannelControl {
                kind,
                channel_id: Some(id),
            } => write!(f, "channel.control({kind},{id})"),
            RuntimeCapability::ChannelObserve {
                kind,
                channel_id: None,
            } => write!(f, "channel.observe({kind})"),
            RuntimeCapability::ChannelObserve {
                kind,
                channel_id: Some(id),
            } => write!(f, "channel.observe({kind},{id})"),
            RuntimeCapability::ChannelTakeover {
                kind,
                channel_id: None,
            } => write!(f, "channel.takeover({kind})"),
            RuntimeCapability::ChannelTakeover {
                kind,
                channel_id: Some(id),
            } => write!(f, "channel.takeover({kind},{id})"),
        }
    }
}

// ── A set of capability grants ────────────────────────────────────────────────

/// An ordered collection of [`RuntimeCapability`] grants held by a session.
///
/// A request is permitted if ANY grant in the set [`permits`](RuntimeCapability::permits)
/// the requested capability.
#[derive(Debug, Clone, Default)]
pub struct CapabilitySet {
    grants: Vec<RuntimeCapability>,
}

impl CapabilitySet {
    /// Create a `CapabilitySet` from a pre-parsed list of grants.
    pub fn new(grants: Vec<RuntimeCapability>) -> Self {
        Self { grants }
    }

    /// Parse a slice of wire-format [`axp_proto::Capability`] values.
    ///
    /// Returns an error at the first malformed entry.
    pub fn from_wire(wire: &[axp_proto::Capability]) -> Result<Self> {
        let grants = wire
            .iter()
            .map(RuntimeCapability::parse)
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { grants })
    }

    /// The ordered list of grants held by this set.
    pub fn grants(&self) -> &[RuntimeCapability] {
        &self.grants
    }

    /// Returns `true` if any grant in this set permits `requested`.
    pub fn permits(&self, requested: &RuntimeCapability) -> bool {
        self.grants.iter().any(|g| g.permits(requested))
    }

    /// Resolve any workspace-relative (`$workspace`) grants against `workspace`.
    ///
    /// Returns [`Error::WorkspaceRequired`] if any `$workspace` grant is present
    /// while `workspace` is `None`.
    pub fn resolve_workspace(&self, workspace: Option<&Workspace>) -> Result<Self> {
        let mut resolved = Vec::with_capacity(self.grants.len());
        for grant in &self.grants {
            match grant {
                RuntimeCapability::FsReadWorkspace(rel) => {
                    let ws = workspace.ok_or(Error::WorkspaceRequired)?;
                    let abs = if rel.as_os_str().is_empty() {
                        ws.root().to_path_buf()
                    } else {
                        ws.root().join(rel)
                    };
                    resolved.push(RuntimeCapability::FsRead(abs));
                }
                RuntimeCapability::FsWriteWorkspace(rel) => {
                    let ws = workspace.ok_or(Error::WorkspaceRequired)?;
                    let abs = if rel.as_os_str().is_empty() {
                        ws.root().to_path_buf()
                    } else {
                        ws.root().join(rel)
                    };
                    resolved.push(RuntimeCapability::FsWrite(abs));
                }
                other => resolved.push(other.clone()),
            }
        }
        Ok(Self { grants: resolved })
    }
}

/// Format a grant for wire reporting, rewriting `fs.read` / `fs.write` paths
/// inside `workspace` to `$workspace` form when `opaque_workspace` is `true`.
pub fn wire_capability_for(
    grant: &RuntimeCapability,
    workspace: Option<&Workspace>,
    opaque_workspace: bool,
) -> axp_proto::Capability {
    if opaque_workspace {
        if let Some(ws) = workspace {
            match grant {
                RuntimeCapability::FsRead(path) if ws.contains(path) => {
                    if let Ok(rel) = path.strip_prefix(ws.root()) {
                        return RuntimeCapability::FsReadWorkspace(rel.to_path_buf()).to_wire();
                    }
                }
                RuntimeCapability::FsWrite(path) if ws.contains(path) => {
                    if let Ok(rel) = path.strip_prefix(ws.root()) {
                        return RuntimeCapability::FsWriteWorkspace(rel.to_path_buf()).to_wire();
                    }
                }
                _ => {}
            }
        }
    }
    grant.to_wire()
}

/// Expand legacy `pty.open` grants into terminal channel grants when
/// `has_terminal_profile && cfg!(unix)` (RFC 0003 §4.2).
///
/// Deduplicates grants when any of the expanded terminal channel capabilities
/// are already present in `caps`. Otherwise leaves `pty.open` intact so
/// [`evaluate_grants`] rejects it with [`Error::GrantUnimplemented`].
pub fn expand_channel_capabilities(
    caps: &CapabilitySet,
    has_terminal_profile: bool,
) -> CapabilitySet {
    if !(has_terminal_profile && cfg!(unix)) || !caps.grants().contains(&RuntimeCapability::PtyOpen)
    {
        return caps.clone();
    }

    let mut expanded = Vec::with_capacity(caps.grants().len() + 2);
    for grant in caps.grants() {
        if matches!(grant, RuntimeCapability::PtyOpen) {
            let terminal_grants = [
                RuntimeCapability::ChannelOpen {
                    kind: "terminal".to_owned(),
                },
                RuntimeCapability::ChannelControl {
                    kind: "terminal".to_owned(),
                    channel_id: None,
                },
                RuntimeCapability::ChannelObserve {
                    kind: "terminal".to_owned(),
                    channel_id: None,
                },
            ];
            for tg in terminal_grants {
                if !expanded.contains(&tg) {
                    expanded.push(tg);
                }
            }
        } else if !expanded.contains(grant) {
            expanded.push(grant.clone());
        }
    }
    CapabilitySet::new(expanded)
}

/// Evaluate granted capabilities against the session's enforcement tier and
/// client-required security guarantees (RFC 0002 §4, RFC 0003 §4).
pub fn evaluate_grants(
    caps: &CapabilitySet,
    tier: axp_proto::EnforcementTier,
    workspace: Option<&Workspace>,
    opaque_workspace: bool,
    enforce_artifact_read_grant: bool,
    has_terminal_profile: bool,
    required_guarantees: &[String],
) -> Result<Vec<axp_proto::GrantReport>> {
    let mut os_enforced: Option<bool> = None;

    let mut reports = Vec::with_capacity(caps.grants().len());
    for grant in caps.grants() {
        let wire = wire_capability_for(grant, workspace, opaque_workspace);
        let (enforced_by, guarantees) = match grant {
            RuntimeCapability::PtyOpen => {
                return Err(Error::GrantUnimplemented { grant: wire.0 });
            }
            RuntimeCapability::ChannelOpen { kind } => {
                let tier_unsupported = tier != axp_proto::EnforcementTier::DevNone
                    && !*os_enforced
                        .get_or_insert_with(|| axp_sandbox::probe_capabilities().supports(tier));
                if kind == "terminal" && (!has_terminal_profile || !cfg!(unix) || tier_unsupported)
                {
                    return Err(Error::GrantUnimplemented { grant: wire.0 });
                }
                let mut g = vec!["channel.open_gate".to_owned()];
                if kind == "terminal" {
                    g.push("terminal.group_teardown".to_owned());
                }
                (axp_proto::EnforcedBy::Runtime, g)
            }
            RuntimeCapability::ChannelControl { kind, .. } => {
                let tier_unsupported = tier != axp_proto::EnforcementTier::DevNone
                    && !*os_enforced
                        .get_or_insert_with(|| axp_sandbox::probe_capabilities().supports(tier));
                if kind == "terminal" && (!has_terminal_profile || !cfg!(unix) || tier_unsupported)
                {
                    return Err(Error::GrantUnimplemented { grant: wire.0 });
                }
                (
                    axp_proto::EnforcedBy::Runtime,
                    vec!["channel.control_gate".to_owned()],
                )
            }
            RuntimeCapability::ChannelObserve { kind, .. } => {
                let tier_unsupported = tier != axp_proto::EnforcementTier::DevNone
                    && !*os_enforced
                        .get_or_insert_with(|| axp_sandbox::probe_capabilities().supports(tier));
                if kind == "terminal" && (!has_terminal_profile || !cfg!(unix) || tier_unsupported)
                {
                    return Err(Error::GrantUnimplemented { grant: wire.0 });
                }
                (
                    axp_proto::EnforcedBy::Runtime,
                    vec!["channel.observe_gate".to_owned()],
                )
            }
            RuntimeCapability::ChannelTakeover { kind, .. } => {
                let tier_unsupported = tier != axp_proto::EnforcementTier::DevNone
                    && !*os_enforced
                        .get_or_insert_with(|| axp_sandbox::probe_capabilities().supports(tier));
                if kind == "terminal" && (!has_terminal_profile || !cfg!(unix) || tier_unsupported)
                {
                    return Err(Error::GrantUnimplemented { grant: wire.0 });
                }
                (
                    axp_proto::EnforcedBy::Runtime,
                    vec!["channel.takeover_gate".to_owned()],
                )
            }
            RuntimeCapability::NetConnect(_) => {
                if tier == axp_proto::EnforcementTier::DevNone {
                    (axp_proto::EnforcedBy::None, Vec::new())
                } else {
                    return Err(Error::GrantUnenforced { grant: wire.0 });
                }
            }
            RuntimeCapability::FsRead(_) | RuntimeCapability::FsReadWorkspace(_) => {
                if tier == axp_proto::EnforcementTier::DevNone {
                    (axp_proto::EnforcedBy::None, Vec::new())
                } else if *os_enforced
                    .get_or_insert_with(|| axp_sandbox::probe_capabilities().supports(tier))
                {
                    (axp_proto::EnforcedBy::Os, vec!["fs.read_scope".to_owned()])
                } else {
                    return Err(Error::GrantUnenforced { grant: wire.0 });
                }
            }
            RuntimeCapability::FsWrite(_) | RuntimeCapability::FsWriteWorkspace(_) => {
                if tier == axp_proto::EnforcementTier::DevNone {
                    (axp_proto::EnforcedBy::None, Vec::new())
                } else if *os_enforced
                    .get_or_insert_with(|| axp_sandbox::probe_capabilities().supports(tier))
                {
                    (axp_proto::EnforcedBy::Os, vec!["fs.write_scope".to_owned()])
                } else {
                    return Err(Error::GrantUnenforced { grant: wire.0 });
                }
            }
            RuntimeCapability::ProcSpawn => (
                axp_proto::EnforcedBy::Runtime,
                vec!["proc.spawn_gate".to_owned()],
            ),
            RuntimeCapability::Tool(_) => {
                (axp_proto::EnforcedBy::Runtime, vec!["tool.gate".to_owned()])
            }
            RuntimeCapability::ArtifactRead(_) => {
                if enforce_artifact_read_grant {
                    (
                        axp_proto::EnforcedBy::Runtime,
                        vec!["artifact.read_gate".to_owned()],
                    )
                } else if tier == axp_proto::EnforcementTier::DevNone {
                    (axp_proto::EnforcedBy::None, Vec::new())
                } else {
                    return Err(Error::GrantUnenforced { grant: wire.0 });
                }
            }
        };
        reports.push(axp_proto::GrantReport {
            grant: wire,
            enforced_by,
            guarantees,
        });
    }

    if !required_guarantees.is_empty() {
        let mut missing = Vec::new();
        for req in required_guarantees {
            let mut saw_matching = false;
            let mut all_satisfied = true;
            for (grant, report) in caps.grants().iter().zip(&reports) {
                if grant_matches_guarantee(grant, req) {
                    saw_matching = true;
                    if !report.guarantees.iter().any(|g| g == req) {
                        all_satisfied = false;
                        break;
                    }
                }
            }
            if !(saw_matching && all_satisfied) && !missing.iter().any(|m| m == req) {
                missing.push(req.clone());
            }
        }
        if !missing.is_empty() {
            return Err(Error::GuaranteeUnavailable { missing });
        }
    }

    Ok(reports)
}

fn grant_matches_guarantee(grant: &RuntimeCapability, guarantee: &str) -> bool {
    match guarantee {
        "fs.read_scope" => matches!(
            grant,
            RuntimeCapability::FsRead(_) | RuntimeCapability::FsReadWorkspace(_)
        ),
        "fs.write_scope" => matches!(
            grant,
            RuntimeCapability::FsWrite(_) | RuntimeCapability::FsWriteWorkspace(_)
        ),
        "proc.spawn_gate" => matches!(grant, RuntimeCapability::ProcSpawn),
        "tool.gate" => matches!(grant, RuntimeCapability::Tool(_)),
        "artifact.read_gate" => matches!(grant, RuntimeCapability::ArtifactRead(_)),
        "net.egress_scope" => matches!(grant, RuntimeCapability::NetConnect(_)),
        "channel.open_gate" => matches!(grant, RuntimeCapability::ChannelOpen { .. }),
        "terminal.group_teardown" | "proc.tree_teardown" => matches!(
            grant,
            RuntimeCapability::ChannelOpen { kind } if kind == "terminal"
        ),
        "channel.control_gate" => matches!(grant, RuntimeCapability::ChannelControl { .. }),
        "channel.observe_gate" => matches!(grant, RuntimeCapability::ChannelObserve { .. }),
        "channel.takeover_gate" => matches!(grant, RuntimeCapability::ChannelTakeover { .. }),
        _ => false,
    }
}

// ── Internal helpers ──────────────────────────────────────────────────────────

fn parse_channel_open_arg(inner: &str, raw: &str) -> Result<String> {
    if inner.chars().any(char::is_whitespace) {
        return Err(Error::InvalidParams {
            reason: format!("channel.open(...) must not contain whitespace in `{raw}`"),
        });
    }
    if inner.is_empty() || inner.contains(',') {
        return Err(Error::InvalidParams {
            reason: format!("channel.open(...) requires exactly one non-empty kind in `{raw}`"),
        });
    }
    Ok(inner.to_owned())
}

fn parse_channel_scope_args(
    inner: &str,
    raw: &str,
    verb: &str,
) -> Result<(String, Option<axp_proto::ChannelId>)> {
    if inner.chars().any(char::is_whitespace) {
        return Err(Error::InvalidParams {
            reason: format!("{verb}(...) must not contain whitespace in `{raw}`"),
        });
    }
    let mut parts = inner.split(',');
    let kind = parts.next().unwrap_or("");
    if kind.is_empty() {
        return Err(Error::InvalidParams {
            reason: format!("{verb}(...) requires a non-empty kind in `{raw}`"),
        });
    }
    let channel_id = match parts.next() {
        None => None,
        Some(id) => {
            if id.is_empty() || parts.next().is_some() {
                return Err(Error::InvalidParams {
                    reason: format!("{verb}(...) accepts 1 or 2 non-empty arguments in `{raw}`"),
                });
            }
            Some(axp_proto::ChannelId(id.to_owned()))
        }
    };
    Ok((kind.to_owned(), channel_id))
}

/// Given that `s` starts with `prefix` and should end with `)`, extract the
/// inner content.  Returns `None` if the string does not end with `)`.
fn extract_paren_inner<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let after_prefix = s.strip_prefix(prefix)?;
    after_prefix.strip_suffix(')')
}

enum FsPath {
    Abs(PathBuf),
    WorkspaceRel(PathBuf),
}

/// Parse an `fs.read(...)` / `fs.write(...)` path expression (`$workspace`,
/// `$workspace/<relpath>`, or an absolute path).
fn parse_fs_path(raw: &str, original: &str) -> Result<FsPath> {
    let err = |reason: &str| Error::CapabilityParse {
        raw: original.to_owned(),
        reason: reason.to_owned(),
    };

    if raw == "$workspace" {
        return Ok(FsPath::WorkspaceRel(PathBuf::new()));
    }
    if let Some(rel) = raw.strip_prefix("$workspace/") {
        if rel.is_empty() {
            return Err(err("workspace-relative path must not end with `/`"));
        }
        if rel.starts_with('/') {
            return Err(err(
                "workspace-relative path must not start with `/` after `$workspace/`",
            ));
        }
        if rel.ends_with('/') {
            return Err(err("workspace-relative path must not have a trailing `/`"));
        }
        if rel.split('/').any(str::is_empty) {
            return Err(err(
                "workspace-relative path must not contain empty segments",
            ));
        }
        let path = PathBuf::from(rel);
        for component in path.components() {
            match component {
                Component::Normal(_) => {}
                Component::ParentDir => {
                    return Err(err("path must not contain `..` components"));
                }
                Component::CurDir => {
                    return Err(err(
                        "workspace-relative path must not contain `.` components",
                    ));
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(err(
                        "workspace-relative path must not contain root or prefix components",
                    ));
                }
            }
        }
        return Ok(FsPath::WorkspaceRel(path));
    }

    parse_abs_path(raw, original).map(FsPath::Abs)
}

/// Parse and validate an absolute path component from a capability string.
fn parse_abs_path(raw: &str, original: &str) -> Result<PathBuf> {
    let err = |reason: &str| Error::CapabilityParse {
        raw: original.to_owned(),
        reason: reason.to_owned(),
    };

    if !raw.starts_with('/') {
        return Err(err("path must be absolute (start with `/`)"));
    }

    let path = PathBuf::from(raw);

    // Reject any `..` (ParentDir) components — they break containment logic.
    for component in path.components() {
        if component == Component::ParentDir {
            return Err(err("path must not contain `..` components"));
        }
    }

    Ok(path)
}

/// Validate a domain string from a `net.connect(...)` capability.
fn parse_domain(raw: &str, original: &str) -> Result<String> {
    let err = |reason: &str| Error::CapabilityParse {
        raw: original.to_owned(),
        reason: reason.to_owned(),
    };

    if raw.is_empty() {
        return Err(err("domain must not be empty"));
    }
    if raw.contains('/') {
        return Err(err("domain must not contain `/`"));
    }
    if raw.chars().any(char::is_whitespace) {
        return Err(err("domain must not contain whitespace"));
    }
    if raw.contains("://") {
        return Err(err(
            "domain must not contain `://` (bare domain expected, not a URL)",
        ));
    }
    if raw.contains(':') {
        return Err(err(
            "port notation not supported (use bare domain without `:port`)",
        ));
    }
    if raw.starts_with('.') || raw.ends_with('.') {
        return Err(err("domain must not start or end with `.`"));
    }
    if raw.contains("..") {
        return Err(err("domain must not contain consecutive dots `..`"));
    }

    Ok(raw.to_lowercase())
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── Parsing round-trip ────────────────────────────────────────────────────

    #[test]
    fn parse_fs_read() {
        let cap = RuntimeCapability::parse_str("fs.read(/proj)").unwrap();
        assert_eq!(cap, RuntimeCapability::FsRead(PathBuf::from("/proj")));
    }

    #[test]
    fn parse_fs_write() {
        let cap = RuntimeCapability::parse_str("fs.write(/var/data)").unwrap();
        assert_eq!(cap, RuntimeCapability::FsWrite(PathBuf::from("/var/data")));
    }

    #[test]
    fn parse_net_connect() {
        let cap = RuntimeCapability::parse_str("net.connect(example.com)").unwrap();
        assert_eq!(cap, RuntimeCapability::NetConnect("example.com".to_owned()));
    }

    #[test]
    fn parse_proc_spawn() {
        let cap = RuntimeCapability::parse_str("proc.spawn").unwrap();
        assert_eq!(cap, RuntimeCapability::ProcSpawn);
    }

    #[test]
    fn parse_pty_open() {
        let cap = RuntimeCapability::parse_str("pty.open").unwrap();
        assert_eq!(cap, RuntimeCapability::PtyOpen);
    }

    #[test]
    fn parse_tool_with_prefix() {
        let cap = RuntimeCapability::parse_str("tool:git").unwrap();
        assert_eq!(cap, RuntimeCapability::Tool("git".to_owned()));
    }

    #[test]
    fn parse_bare_name_becomes_tool() {
        let cap = RuntimeCapability::parse_str("myeditor").unwrap();
        assert_eq!(cap, RuntimeCapability::Tool("myeditor".to_owned()));
    }

    #[test]
    fn display_fs_read() {
        let cap = RuntimeCapability::FsRead(PathBuf::from("/proj"));
        assert_eq!(cap.to_string(), "fs.read(/proj)");
    }

    #[test]
    fn display_fs_write() {
        let cap = RuntimeCapability::FsWrite(PathBuf::from("/var"));
        assert_eq!(cap.to_string(), "fs.write(/var)");
    }

    #[test]
    fn display_net_connect() {
        let cap = RuntimeCapability::NetConnect("example.com".to_owned());
        assert_eq!(cap.to_string(), "net.connect(example.com)");
    }

    #[test]
    fn display_proc_spawn() {
        assert_eq!(RuntimeCapability::ProcSpawn.to_string(), "proc.spawn");
    }

    #[test]
    fn display_pty_open() {
        assert_eq!(RuntimeCapability::PtyOpen.to_string(), "pty.open");
    }

    #[test]
    fn display_tool() {
        let cap = RuntimeCapability::Tool("git".to_owned());
        assert_eq!(cap.to_string(), "tool:git");
    }

    /// Bare-name input canonicalizes to `tool:<name>` so that
    /// `parse(display(x)) == x` (canonical idempotence).
    #[test]
    fn bare_name_canonical_idempotence() {
        let original = RuntimeCapability::parse_str("myeditor").unwrap();
        let wire = original.to_wire();
        let reparsed = RuntimeCapability::parse(&wire).unwrap();
        assert_eq!(original, reparsed);
    }

    #[test]
    fn round_trip_all_variants() {
        let caps = vec![
            RuntimeCapability::FsRead(PathBuf::from("/proj/src")),
            RuntimeCapability::FsWrite(PathBuf::from("/tmp")),
            RuntimeCapability::NetConnect("api.example.com".to_owned()),
            RuntimeCapability::ProcSpawn,
            RuntimeCapability::PtyOpen,
            RuntimeCapability::Tool("cargo".to_owned()),
        ];
        for cap in caps {
            let reparsed = RuntimeCapability::parse(&cap.to_wire()).unwrap();
            assert_eq!(cap, reparsed, "round-trip failed for {cap}");
        }
    }

    // ── Parse errors ─────────────────────────────────────────────────────────

    #[test]
    fn parse_err_relative_path() {
        assert!(
            RuntimeCapability::parse_str("fs.read(relative/path)").is_err(),
            "relative path must be rejected"
        );
    }

    #[test]
    fn parse_err_dotdot_path() {
        assert!(
            RuntimeCapability::parse_str("fs.read(/a/../b)").is_err(),
            "`..` components must be rejected"
        );
    }

    /// Malformed verb prefix (missing closing paren) must NOT fall through to
    /// the bare-name `Tool` branch — it must be an error.
    #[test]
    fn parse_err_malformed_fs_read_not_tool() {
        let input = "fs.read(/proj";
        let result = RuntimeCapability::parse_str(input);
        assert!(
            result.is_err(),
            "malformed fs.read (missing `)`) must be Err, not Tool"
        );
        match result {
            Err(Error::CapabilityParse { raw, .. }) => {
                // The raw field must echo back the input string verbatim.
                assert_eq!(raw, input);
            }
            other => panic!("expected CapabilityParse error for malformed fs.read, got {other:?}"),
        }
    }

    #[test]
    fn parse_err_net_connect_url_scheme() {
        assert!(
            RuntimeCapability::parse_str("net.connect(http://x)").is_err(),
            "URL with scheme must be rejected"
        );
    }

    #[test]
    fn parse_err_net_connect_port_notation() {
        assert!(
            RuntimeCapability::parse_str("net.connect(host:443)").is_err(),
            "port notation must be rejected"
        );
    }

    #[test]
    fn parse_err_net_connect_empty_domain() {
        assert!(
            RuntimeCapability::parse_str("net.connect()").is_err(),
            "empty domain must be rejected"
        );
    }

    #[test]
    fn parse_err_tool_empty_name() {
        assert!(
            RuntimeCapability::parse_str("tool:").is_err(),
            "empty tool name must be rejected"
        );
    }

    #[test]
    fn parse_tool_allows_qualified_colon_and_rejects_whitespace() {
        let cap = RuntimeCapability::parse_str("tool:docs:search").unwrap();
        assert_eq!(cap, RuntimeCapability::Tool("docs:search".to_owned()));
        for invalid in ["tool:my tool", "tool: search", "tool:search\t"] {
            assert!(
                matches!(
                    RuntimeCapability::parse_str(invalid),
                    Err(Error::CapabilityParse { .. })
                ),
                "expected CapabilityParse for {invalid:?}"
            );
        }
    }

    #[test]
    fn parse_domain_normalizes_to_lowercase_and_attenuates() {
        let parent = RuntimeCapability::parse_str("net.connect(Example.COM)").unwrap();
        assert_eq!(
            parent,
            RuntimeCapability::NetConnect("example.com".to_owned())
        );
        let child = RuntimeCapability::parse_str("net.connect(API.EXAMPLE.com)").unwrap();
        assert_eq!(
            child,
            RuntimeCapability::NetConnect("api.example.com".to_owned())
        );
        assert!(parent.permits(&child));
    }

    #[test]
    fn parse_err_net_connect_invalid_dots_and_whitespace() {
        for invalid in [
            "net.connect(.)",
            "net.connect(.example.com)",
            "net.connect(..example.com)",
            "net.connect(example.com.)",
            "net.connect(a..b.com)",
            "net.connect(example.com )",
        ] {
            assert!(
                matches!(
                    RuntimeCapability::parse_str(invalid),
                    Err(Error::CapabilityParse { .. })
                ),
                "expected CapabilityParse for {invalid:?}"
            );
        }
    }

    #[test]
    fn parse_err_empty_string() {
        assert!(
            RuntimeCapability::parse_str("").is_err(),
            "empty string must be rejected"
        );
    }

    #[test]
    fn parse_err_whitespace_only() {
        assert!(
            RuntimeCapability::parse_str("  ").is_err(),
            "whitespace-only string must be rejected"
        );
    }

    // ── Attenuation — path containment ───────────────────────────────────────

    #[test]
    fn fs_read_permits_subdirectory() {
        let parent = RuntimeCapability::FsRead(PathBuf::from("/proj"));
        let child = RuntimeCapability::FsRead(PathBuf::from("/proj/sub"));
        assert!(parent.permits(&child));
    }

    #[test]
    fn fs_read_permits_equal_path() {
        let cap = RuntimeCapability::FsRead(PathBuf::from("/proj"));
        assert!(cap.permits(&cap));
    }

    #[test]
    fn fs_read_does_not_permit_broader_path() {
        let parent = RuntimeCapability::FsRead(PathBuf::from("/proj"));
        let child = RuntimeCapability::FsRead(PathBuf::from("/"));
        assert!(
            !parent.permits(&child),
            "child broader than parent must be denied"
        );
    }

    /// Critical prefix-string trap: `/proj-extra` must NOT be contained in `/proj`.
    #[test]
    fn fs_read_does_not_permit_sibling_with_shared_string_prefix() {
        let parent = RuntimeCapability::FsRead(PathBuf::from("/proj"));
        let trap = RuntimeCapability::FsRead(PathBuf::from("/proj-extra"));
        assert!(
            !parent.permits(&trap),
            "/proj-extra must NOT be permitted by /proj (prefix-string trap)"
        );
    }

    /// Verbs are orthogonal: an `fs.write` grant must NOT permit an `fs.read`.
    #[test]
    fn fs_write_does_not_permit_fs_read() {
        let write_grant = RuntimeCapability::FsWrite(PathBuf::from("/proj"));
        let read_request = RuntimeCapability::FsRead(PathBuf::from("/proj/sub"));
        assert!(
            !write_grant.permits(&read_request),
            "write grant must not permit read (verbs are orthogonal)"
        );
    }

    /// Verbs are orthogonal: an `fs.read` grant must NOT permit an `fs.write`.
    #[test]
    fn fs_read_does_not_permit_fs_write() {
        let read_grant = RuntimeCapability::FsRead(PathBuf::from("/proj"));
        let write_request = RuntimeCapability::FsWrite(PathBuf::from("/proj/sub"));
        assert!(
            !read_grant.permits(&write_request),
            "read grant must not permit write (verbs are orthogonal)"
        );
    }

    // ── Attenuation — domain sub-domain matching ──────────────────────────────

    #[test]
    fn net_connect_permits_subdomain() {
        let parent = RuntimeCapability::NetConnect("example.com".to_owned());
        let child = RuntimeCapability::NetConnect("api.example.com".to_owned());
        assert!(parent.permits(&child));
    }

    #[test]
    fn net_connect_permits_equal_domain() {
        let cap = RuntimeCapability::NetConnect("example.com".to_owned());
        assert!(cap.permits(&cap));
    }

    /// Critical suffix trap: `evil-example.com` must NOT match `example.com`.
    #[test]
    fn net_connect_does_not_permit_suffix_trap() {
        let parent = RuntimeCapability::NetConnect("example.com".to_owned());
        let trap = RuntimeCapability::NetConnect("evil-example.com".to_owned());
        assert!(
            !parent.permits(&trap),
            "evil-example.com must NOT be permitted by example.com (suffix trap)"
        );
    }

    #[test]
    fn net_connect_does_not_permit_tld_only() {
        let parent = RuntimeCapability::NetConnect("example.com".to_owned());
        let tld = RuntimeCapability::NetConnect("com".to_owned());
        assert!(
            !parent.permits(&tld),
            "bare TLD must not be permitted by example.com"
        );
    }

    // ── Attenuation — other verbs ─────────────────────────────────────────────

    #[test]
    fn proc_spawn_permits_proc_spawn() {
        assert!(RuntimeCapability::ProcSpawn.permits(&RuntimeCapability::ProcSpawn));
    }

    #[test]
    fn proc_spawn_does_not_permit_pty_open() {
        assert!(
            !RuntimeCapability::ProcSpawn.permits(&RuntimeCapability::PtyOpen),
            "ProcSpawn must not permit PtyOpen"
        );
    }

    #[test]
    fn pty_open_permits_pty_open() {
        assert!(RuntimeCapability::PtyOpen.permits(&RuntimeCapability::PtyOpen));
    }

    #[test]
    fn tool_git_permits_tool_git() {
        let cap = RuntimeCapability::Tool("git".to_owned());
        assert!(cap.permits(&cap));
    }

    #[test]
    fn tool_git_does_not_permit_tool_gitx() {
        let parent = RuntimeCapability::Tool("git".to_owned());
        let other = RuntimeCapability::Tool("gitx".to_owned());
        assert!(
            !parent.permits(&other),
            "Tool(\"git\") must not permit Tool(\"gitx\")"
        );
    }

    // ── CapabilitySet ─────────────────────────────────────────────────────────

    #[test]
    fn capability_set_permits_via_any_grant() {
        let set = CapabilitySet::new(vec![
            RuntimeCapability::FsRead(PathBuf::from("/proj")),
            RuntimeCapability::ProcSpawn,
        ]);

        // Permitted by FsRead grant
        assert!(set.permits(&RuntimeCapability::FsRead(PathBuf::from("/proj/a"))));
        // Permitted by ProcSpawn grant
        assert!(set.permits(&RuntimeCapability::ProcSpawn));
        // Not permitted by either grant
        assert!(
            !set.permits(&RuntimeCapability::FsWrite(PathBuf::from("/proj"))),
            "FsWrite not in set"
        );
    }

    #[test]
    fn capability_set_from_wire_parses_all() {
        let wire = vec![
            axp_proto::Capability("fs.read(/proj)".to_owned()),
            axp_proto::Capability("proc.spawn".to_owned()),
        ];
        let set = CapabilitySet::from_wire(&wire).unwrap();
        assert_eq!(set.grants().len(), 2);
    }

    #[test]
    fn capability_set_from_wire_errors_on_malformed() {
        let wire = vec![
            axp_proto::Capability("fs.read(/proj)".to_owned()),
            axp_proto::Capability("".to_owned()), // malformed
        ];
        assert!(
            CapabilitySet::from_wire(&wire).is_err(),
            "malformed entry must cause from_wire to fail"
        );
    }

    #[test]
    fn capability_set_empty_denies_all() {
        let set = CapabilitySet::default();
        assert!(!set.permits(&RuntimeCapability::ProcSpawn));
        assert!(!set.permits(&RuntimeCapability::FsRead(PathBuf::from("/"))));
    }

    // ── Workspace-relative ($workspace) capabilities ─────────────────────────

    #[test]
    fn parse_and_display_workspace_relative_capabilities() {
        let read_root = RuntimeCapability::parse_str("fs.read($workspace)").unwrap();
        assert_eq!(
            read_root,
            RuntimeCapability::FsReadWorkspace(PathBuf::new())
        );
        assert_eq!(read_root.to_string(), "fs.read($workspace)");
        assert_eq!(
            RuntimeCapability::parse(&read_root.to_wire()).unwrap(),
            read_root
        );

        let write_sub = RuntimeCapability::parse_str("fs.write($workspace/out/logs)").unwrap();
        assert_eq!(
            write_sub,
            RuntimeCapability::FsWriteWorkspace(PathBuf::from("out/logs"))
        );
        assert_eq!(write_sub.to_string(), "fs.write($workspace/out/logs)");
        assert_eq!(
            RuntimeCapability::parse(&write_sub.to_wire()).unwrap(),
            write_sub
        );
    }

    #[test]
    fn parse_err_invalid_workspace_relative_paths() {
        for invalid in [
            "fs.read($workspace/)",
            "fs.read($workspace//a)",
            "fs.read($workspace/a/)",
            "fs.read($workspace/a//b)",
            "fs.read($workspace/..)",
            "fs.read($workspace/../a)",
            "fs.read($workspace/a/../b)",
            "fs.read($workspace/.)",
            "fs.read($workspace_extra)",
            "fs.write($workspace/)",
            "fs.write($workspace//out)",
            "fs.write($workspace/out/..)",
        ] {
            assert!(
                matches!(
                    RuntimeCapability::parse_str(invalid),
                    Err(Error::CapabilityParse { .. })
                ),
                "expected CapabilityParse for {invalid:?}"
            );
        }
    }

    #[test]
    fn workspace_relative_permits_and_resolution_and_wire_rewriting() {
        let root_read = RuntimeCapability::parse_str("fs.read($workspace)").unwrap();
        let sub_read = RuntimeCapability::parse_str("fs.read($workspace/src)").unwrap();
        let sib_read = RuntimeCapability::parse_str("fs.read($workspace/src-extra)").unwrap();
        assert!(root_read.permits(&sub_read));
        assert!(!sub_read.permits(&root_read));
        assert!(!sub_read.permits(&sib_read));

        let set = CapabilitySet::new(vec![
            root_read,
            RuntimeCapability::parse_str("fs.write($workspace/out)").unwrap(),
            RuntimeCapability::ProcSpawn,
        ]);

        // Resolving without a workspace fails closed with WorkspaceRequired.
        assert!(matches!(
            set.resolve_workspace(None),
            Err(Error::WorkspaceRequired)
        ));

        // Set without $workspace grants succeeds when workspace is None.
        let non_ws_set = CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]);
        assert_eq!(
            non_ws_set.resolve_workspace(None).unwrap().grants().len(),
            1
        );

        let dir = tempfile::tempdir().unwrap();
        let ws = Workspace::new(dir.path()).unwrap();
        let resolved = set.resolve_workspace(Some(&ws)).unwrap();
        assert_eq!(
            resolved.grants(),
            &[
                RuntimeCapability::FsRead(ws.root().to_path_buf()),
                RuntimeCapability::FsWrite(ws.root().join("out")),
                RuntimeCapability::ProcSpawn,
            ]
        );

        // wire_capability_for rewrites inside-workspace paths only when opaque_workspace is true.
        let outside = RuntimeCapability::FsRead(PathBuf::from("/etc/hosts"));
        assert_eq!(
            wire_capability_for(&resolved.grants()[0], Some(&ws), true).as_str(),
            "fs.read($workspace)"
        );
        assert_eq!(
            wire_capability_for(&resolved.grants()[1], Some(&ws), true).as_str(),
            "fs.write($workspace/out)"
        );
        assert_eq!(
            wire_capability_for(&outside, Some(&ws), true).as_str(),
            "fs.read(/etc/hosts)"
        );
        assert_eq!(
            wire_capability_for(&resolved.grants()[0], Some(&ws), false).as_str(),
            format!("fs.read({})", ws.root().display())
        );
    }

    // ── evaluate_grants ──────────────────────────────────────────────────────

    #[test]
    fn evaluate_grants_rejects_pty_open_even_under_dev_none() {
        let set = CapabilitySet::new(vec![RuntimeCapability::PtyOpen]);
        assert!(matches!(
            evaluate_grants(
                &set,
                axp_proto::EnforcementTier::DevNone,
                None,
                false,
                false,
                false,
                &[]
            ),
            Err(Error::GrantUnimplemented { ref grant }) if grant == "pty.open"
        ));
        assert!(matches!(
            evaluate_grants(
                &set,
                axp_proto::EnforcementTier::KernelLsm,
                None,
                false,
                false,
                false,
                &[]
            ),
            Err(Error::GrantUnimplemented { ref grant }) if grant == "pty.open"
        ));
    }

    #[test]
    fn evaluate_grants_net_connect_allowed_only_under_dev_none() {
        let set = CapabilitySet::new(vec![RuntimeCapability::NetConnect("example.com".into())]);
        let reports = evaluate_grants(
            &set,
            axp_proto::EnforcementTier::DevNone,
            None,
            false,
            false,
            false,
            &[],
        )
        .unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].enforced_by, axp_proto::EnforcedBy::None);
        assert!(reports[0].guarantees.is_empty());

        assert!(matches!(
            evaluate_grants(
                &set,
                axp_proto::EnforcementTier::KernelLsm,
                None,
                false,
                false,
                false,
                &[]
            ),
            Err(Error::GrantUnenforced { ref grant }) if grant == "net.connect(example.com)"
        ));
    }

    #[test]
    fn evaluate_grants_artifact_read_unenforced_rejected_outside_dev_none() {
        let set = CapabilitySet::new(vec![RuntimeCapability::ArtifactRead(None)]);
        let reports = evaluate_grants(
            &set,
            axp_proto::EnforcementTier::DevNone,
            None,
            false,
            false,
            false,
            &[],
        )
        .unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].enforced_by, axp_proto::EnforcedBy::None);
        assert!(reports[0].guarantees.is_empty());

        assert!(matches!(
            evaluate_grants(
                &set,
                axp_proto::EnforcementTier::KernelLsm,
                None,
                false,
                false,
                false,
                &[]
            ),
            Err(Error::GrantUnenforced { ref grant }) if grant == "artifact.read(*)"
        ));
    }

    #[test]
    fn evaluate_grants_required_guarantees_and_artifact_read_gate() {
        let set = CapabilitySet::new(vec![
            RuntimeCapability::FsRead(PathBuf::from("/proj")),
            RuntimeCapability::ProcSpawn,
            RuntimeCapability::Tool("solve".into()),
            RuntimeCapability::ArtifactRead(None),
        ]);

        // Under dev-none, fs.read_scope is unavailable.
        let err = evaluate_grants(
            &set,
            axp_proto::EnforcementTier::DevNone,
            None,
            false,
            false,
            false,
            &["fs.read_scope".to_owned(), "proc.spawn_gate".to_owned()],
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::GuaranteeUnavailable { ref missing } if missing == &vec!["fs.read_scope".to_owned()]
        ));

        // artifact.read_gate requires enforce_artifact_read_grant == true.
        let err = evaluate_grants(
            &set,
            axp_proto::EnforcementTier::DevNone,
            None,
            false,
            false,
            false,
            &["artifact.read_gate".to_owned()],
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::GuaranteeUnavailable { ref missing } if missing == &vec!["artifact.read_gate".to_owned()]
        ));

        let ok_reports = evaluate_grants(
            &set,
            axp_proto::EnforcementTier::DevNone,
            None,
            false,
            true,
            false,
            &[
                "proc.spawn_gate".to_owned(),
                "tool.gate".to_owned(),
                "artifact.read_gate".to_owned(),
            ],
        )
        .unwrap();
        assert_eq!(ok_reports[0].enforced_by, axp_proto::EnforcedBy::None);
        assert_eq!(ok_reports[1].enforced_by, axp_proto::EnforcedBy::Runtime);
        assert_eq!(ok_reports[1].guarantees, vec!["proc.spawn_gate"]);
        assert_eq!(ok_reports[2].enforced_by, axp_proto::EnforcedBy::Runtime);
        assert_eq!(ok_reports[2].guarantees, vec!["tool.gate"]);
        assert_eq!(ok_reports[3].enforced_by, axp_proto::EnforcedBy::Runtime);
        assert_eq!(ok_reports[3].guarantees, vec!["artifact.read_gate"]);

        // Requiring a guarantee with no matching grant fails even when other grants pass.
        let no_write = evaluate_grants(
            &set,
            axp_proto::EnforcementTier::DevNone,
            None,
            false,
            true,
            false,
            &["fs.write_scope".to_owned()],
        )
        .unwrap_err();
        assert!(matches!(
            no_write,
            Error::GuaranteeUnavailable { ref missing } if missing == &vec!["fs.write_scope".to_owned()]
        ));

        // Unsupported tier (Container is unsupported across platforms) fails closed on fs.read.
        let fs_only = CapabilitySet::new(vec![RuntimeCapability::FsRead(PathBuf::from("/proj"))]);
        assert!(matches!(
            evaluate_grants(
                &fs_only,
                axp_proto::EnforcementTier::Container,
                None,
                false,
                false,
                false,
                &[]
            ),
            Err(Error::GrantUnenforced { ref grant }) if grant == "fs.read(/proj)"
        ));
    }

    // ── channel capabilities (RFC 0003) ──────────────────────────────────────

    #[test]
    fn channel_capability_parse_and_display_round_trip() {
        let cases = [
            (
                "channel.open(terminal)",
                RuntimeCapability::ChannelOpen {
                    kind: "terminal".into(),
                },
            ),
            (
                "channel.control(terminal)",
                RuntimeCapability::ChannelControl {
                    kind: "terminal".into(),
                    channel_id: None,
                },
            ),
            (
                "channel.control(terminal,c_1)",
                RuntimeCapability::ChannelControl {
                    kind: "terminal".into(),
                    channel_id: Some(axp_proto::ChannelId("c_1".into())),
                },
            ),
            (
                "channel.observe(terminal)",
                RuntimeCapability::ChannelObserve {
                    kind: "terminal".into(),
                    channel_id: None,
                },
            ),
            (
                "channel.observe(terminal,c_2)",
                RuntimeCapability::ChannelObserve {
                    kind: "terminal".into(),
                    channel_id: Some(axp_proto::ChannelId("c_2".into())),
                },
            ),
        ];

        for (raw, expected) in cases {
            let parsed = RuntimeCapability::parse_str(raw).unwrap();
            assert_eq!(parsed, expected);
            assert_eq!(parsed.to_string(), raw);
        }
    }

    #[test]
    fn channel_capability_parse_rejects_malformed_and_whitespace() {
        let invalid = [
            "channel.open()",
            "channel.open(terminal,c_1)",
            "channel.open( terminal)",
            "channel.open(terminal )",
            "channel.open(terminal",
            "channel.control()",
            "channel.control(,c_1)",
            "channel.control(terminal,)",
            "channel.control(terminal,c_1,extra)",
            "channel.control(terminal, c_1)",
            "channel.control( terminal)",
            "channel.observe()",
            "channel.observe(terminal,)",
            "channel.observe(terminal, c_1)",
            "channel.observe(terminal,c_1,extra)",
            "channel.observe(terminal",
        ];

        for raw in invalid {
            assert!(
                matches!(
                    RuntimeCapability::parse_str(raw),
                    Err(Error::InvalidParams { .. })
                ),
                "expected InvalidParams for `{raw}`"
            );
        }
    }

    #[test]
    fn channel_capability_permits_narrowing_and_rejects_widening() {
        let open_term = RuntimeCapability::parse_str("channel.open(terminal)").unwrap();
        let open_other = RuntimeCapability::parse_str("channel.open(serial)").unwrap();
        let ctrl_any = RuntimeCapability::parse_str("channel.control(terminal)").unwrap();
        let ctrl_c1 = RuntimeCapability::parse_str("channel.control(terminal,c_1)").unwrap();
        let ctrl_c2 = RuntimeCapability::parse_str("channel.control(terminal,c_2)").unwrap();
        let obs_any = RuntimeCapability::parse_str("channel.observe(terminal)").unwrap();
        let obs_c1 = RuntimeCapability::parse_str("channel.observe(terminal,c_1)").unwrap();
        let obs_c2 = RuntimeCapability::parse_str("channel.observe(terminal,c_2)").unwrap();
        let obs_other = RuntimeCapability::parse_str("channel.observe(serial)").unwrap();

        // Open
        assert!(open_term.permits(&open_term));
        assert!(!open_term.permits(&open_other));
        assert!(!open_term.permits(&ctrl_any));
        assert!(!open_term.permits(&obs_any));

        // Control -> Control & Observe (same kind, wildcard or matching channel_id)
        assert!(ctrl_any.permits(&ctrl_any));
        assert!(ctrl_any.permits(&ctrl_c1));
        assert!(ctrl_any.permits(&obs_any));
        assert!(ctrl_any.permits(&obs_c1));
        assert!(!ctrl_any.permits(&open_term));
        assert!(!ctrl_any.permits(&obs_other));

        assert!(ctrl_c1.permits(&ctrl_c1));
        assert!(ctrl_c1.permits(&obs_c1));
        assert!(!ctrl_c1.permits(&ctrl_any));
        assert!(!ctrl_c1.permits(&ctrl_c2));
        assert!(!ctrl_c1.permits(&obs_any));
        assert!(!ctrl_c1.permits(&obs_c2));

        // Observe -> Observe only
        assert!(obs_any.permits(&obs_any));
        assert!(obs_any.permits(&obs_c1));
        assert!(!obs_any.permits(&ctrl_any));
        assert!(!obs_any.permits(&ctrl_c1));
        assert!(!obs_any.permits(&open_term));

        assert!(obs_c1.permits(&obs_c1));
        assert!(!obs_c1.permits(&obs_any));
        assert!(!obs_c1.permits(&obs_c2));
        assert!(!obs_c1.permits(&ctrl_c1));
    }

    #[test]
    fn expand_channel_capabilities_handles_pty_open_with_and_without_terminal_profile() {
        let caps = CapabilitySet::new(vec![
            RuntimeCapability::ChannelOpen {
                kind: "terminal".into(),
            },
            RuntimeCapability::PtyOpen,
        ]);

        // Without terminal profile, pty.open stays unexpanded.
        let unexpanded = expand_channel_capabilities(&caps, false);
        assert_eq!(unexpanded.grants(), caps.grants());

        // With terminal profile on unix, pty.open expands and deduplicates.
        let expanded = expand_channel_capabilities(&caps, true);
        if cfg!(unix) {
            assert_eq!(
                expanded.grants(),
                &[
                    RuntimeCapability::ChannelOpen {
                        kind: "terminal".into(),
                    },
                    RuntimeCapability::ChannelControl {
                        kind: "terminal".into(),
                        channel_id: None,
                    },
                    RuntimeCapability::ChannelObserve {
                        kind: "terminal".into(),
                        channel_id: None,
                    },
                ]
            );
        } else {
            assert_eq!(expanded.grants(), caps.grants());
        }
    }

    #[test]
    fn evaluate_grants_channel_guarantees_and_proc_tree_teardown_rejection() {
        let set = CapabilitySet::new(vec![
            RuntimeCapability::ChannelOpen {
                kind: "terminal".into(),
            },
            RuntimeCapability::ChannelControl {
                kind: "terminal".into(),
                channel_id: None,
            },
            RuntimeCapability::ChannelObserve {
                kind: "terminal".into(),
                channel_id: Some(axp_proto::ChannelId("c_1".into())),
            },
        ]);

        // Without terminal profile, terminal channel grants fail with GrantUnimplemented.
        assert!(matches!(
            evaluate_grants(
                &set,
                axp_proto::EnforcementTier::DevNone,
                None,
                false,
                false,
                false,
                &[]
            ),
            Err(Error::GrantUnimplemented { ref grant }) if grant == "channel.open(terminal)"
        ));

        if cfg!(unix) {
            let reports = evaluate_grants(
                &set,
                axp_proto::EnforcementTier::DevNone,
                None,
                false,
                false,
                true,
                &[
                    "channel.open_gate".to_owned(),
                    "terminal.group_teardown".to_owned(),
                    "channel.control_gate".to_owned(),
                    "channel.observe_gate".to_owned(),
                ],
            )
            .unwrap();
            assert_eq!(reports.len(), 3);
            assert_eq!(reports[0].enforced_by, axp_proto::EnforcedBy::Runtime);
            assert_eq!(
                reports[0].guarantees,
                vec!["channel.open_gate", "terminal.group_teardown"]
            );
            assert_eq!(reports[1].guarantees, vec!["channel.control_gate"]);
            assert_eq!(reports[2].guarantees, vec!["channel.observe_gate"]);

            // Requiring proc.tree_teardown must fail with GuaranteeUnavailable.
            let err = evaluate_grants(
                &set,
                axp_proto::EnforcementTier::DevNone,
                None,
                false,
                false,
                true,
                &["proc.tree_teardown".to_owned()],
            )
            .unwrap_err();
            assert!(matches!(
                err,
                Error::GuaranteeUnavailable { ref missing } if missing == &vec!["proc.tree_teardown".to_owned()]
            ));
        }
    }

    #[test]
    fn evaluate_grants_rejects_terminal_channel_on_unsupported_sandbox_tier() {
        let caps_open =
            CapabilitySet::from_wire(&[axp_proto::Capability("channel.open(terminal)".to_owned())])
                .unwrap();
        let err = evaluate_grants(
            &caps_open,
            axp_proto::EnforcementTier::Container,
            None,
            false,
            false,
            true,
            &[],
        )
        .unwrap_err();
        assert!(
            matches!(err, Error::GrantUnimplemented { ref grant } if grant == "channel.open(terminal)"),
            "expected GrantUnimplemented for channel.open(terminal) on Container tier, got {err:?}"
        );

        let caps_pty = expand_channel_capabilities(
            &CapabilitySet::from_wire(&[axp_proto::Capability("pty.open".to_owned())]).unwrap(),
            true,
        );
        let err_pty = evaluate_grants(
            &caps_pty,
            axp_proto::EnforcementTier::Container,
            None,
            false,
            false,
            true,
            &[],
        )
        .unwrap_err();
        assert!(
            matches!(err_pty, Error::GrantUnimplemented { .. }),
            "expected GrantUnimplemented for expanded pty.open on Container tier, got {err_pty:?}"
        );
    }

    #[test]
    fn channel_takeover_parse_and_display() {
        let wildcard = RuntimeCapability::parse_str("channel.takeover(terminal)").unwrap();
        assert_eq!(
            wildcard,
            RuntimeCapability::ChannelTakeover {
                kind: "terminal".to_owned(),
                channel_id: None,
            }
        );
        assert_eq!(wildcard.to_string(), "channel.takeover(terminal)");

        let scoped = RuntimeCapability::parse_str("channel.takeover(terminal,ch_123)").unwrap();
        assert_eq!(
            scoped,
            RuntimeCapability::ChannelTakeover {
                kind: "terminal".to_owned(),
                channel_id: Some(axp_proto::ChannelId("ch_123".to_owned())),
            }
        );
        assert_eq!(scoped.to_string(), "channel.takeover(terminal,ch_123)");

        for bad in [
            "channel.takeover(",
            "channel.takeover()",
            "channel.takeover(terminal,)",
            "channel.takeover(,ch_1)",
            "channel.takeover(terminal,ch_1,extra)",
            "channel.takeover(terminal, ch_1)",
        ] {
            assert!(
                RuntimeCapability::parse_str(bad).is_err(),
                "expected parse error for `{bad}`"
            );
        }
    }

    #[test]
    fn channel_takeover_permits_and_non_implication() {
        let takeover_all = RuntimeCapability::parse_str("channel.takeover(terminal)").unwrap();
        let takeover_ch1 = RuntimeCapability::parse_str("channel.takeover(terminal,ch_1)").unwrap();
        let takeover_ch2 = RuntimeCapability::parse_str("channel.takeover(terminal,ch_2)").unwrap();
        let control_all = RuntimeCapability::parse_str("channel.control(terminal)").unwrap();
        let observe_all = RuntimeCapability::parse_str("channel.observe(terminal)").unwrap();

        assert!(takeover_all.permits(&takeover_all));
        assert!(takeover_all.permits(&takeover_ch1));
        assert!(takeover_ch1.permits(&takeover_ch1));
        assert!(!takeover_ch1.permits(&takeover_all));
        assert!(!takeover_ch1.permits(&takeover_ch2));

        // Orthogonal to channel.control and channel.observe.
        assert!(!takeover_all.permits(&control_all));
        assert!(!takeover_all.permits(&observe_all));
        assert!(!control_all.permits(&takeover_all));
        assert!(!observe_all.permits(&takeover_all));
    }

    #[test]
    fn pty_open_does_not_expand_to_channel_takeover() {
        let expanded = expand_channel_capabilities(
            &CapabilitySet::from_wire(&[axp_proto::Capability("pty.open".to_owned())]).unwrap(),
            true,
        );
        assert!(
            !expanded
                .grants()
                .iter()
                .any(|c| matches!(c, RuntimeCapability::ChannelTakeover { .. })),
            "pty.open must never expand to ChannelTakeover"
        );
    }

    #[test]
    fn channel_takeover_evaluate_grants() {
        let caps = CapabilitySet::from_wire(&[axp_proto::Capability(
            "channel.takeover(terminal)".to_owned(),
        )])
        .unwrap();
        let eval = evaluate_grants(
            &caps,
            axp_proto::EnforcementTier::DevNone,
            None,
            false,
            false,
            true,
            &[],
        )
        .unwrap();
        assert_eq!(eval.len(), 1);
        assert_eq!(eval[0].enforced_by, axp_proto::EnforcedBy::Runtime);
        assert_eq!(eval[0].guarantees, vec!["channel.takeover_gate".to_owned()]);

        let err = evaluate_grants(
            &caps,
            axp_proto::EnforcementTier::DevNone,
            None,
            false,
            false,
            false,
            &[],
        )
        .unwrap_err();
        assert!(
            matches!(err, Error::GrantUnimplemented { ref grant } if grant == "channel.takeover(terminal)"),
            "expected GrantUnimplemented when has_terminal_profile=false, got {err:?}"
        );
    }
}
