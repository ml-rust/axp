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

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path, PathBuf};

use crate::{Error, Result, Workspace};

/// Host component of a parsed `net.connect(...)` capability grant.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum NetConnectHost {
    /// DNS subtree grant (`example.com` -> matches `example.com` and `*.example.com`).
    Subtree(String),
    /// DNS exact-host grant (`=registry.npmjs.org` -> matches only that host).
    Exact(String),
    /// IP literal grant (`10.0.4.20` or `[fd00::14]`).
    Ip(IpAddr),
    /// Legacy grant accepted only under `dev-none` (e.g. `localhost`, `*`, non-ASCII, `10.0.0`).
    Legacy(String),
}

/// Parsed target of a `net.connect(...)` capability grant.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NetConnectTarget {
    /// Host matcher.
    pub host: NetConnectHost,
    /// Optional port (`1..=65535`); `None` means any port.
    pub port: Option<u16>,
}

impl NetConnectTarget {
    /// Parse a `net.connect(...)` target expression (host, `=host`, IP, or `host:port`).
    pub fn parse(raw: &str) -> Result<Self> {
        parse_net_connect(raw.trim(), raw)
    }

    /// Return a descriptive error if this grant uses [`NetConnectHost::Legacy`]
    /// and is therefore rejected on sandboxed tiers.
    pub fn strict_net_connect_error(&self) -> Option<String> {
        let NetConnectHost::Legacy(text) = &self.host else {
            return None;
        };
        let reason = if !text.is_ascii() {
            format!(
                "net.connect({text}) contains non-ASCII characters; use the A-label (punycode) form"
            )
        } else if is_public_suffix(text) {
            format!(
                "net.connect({text}) targets a public suffix; use a specific subdomain or exact form `={text}`"
            )
        } else if !text.contains('.') || text.contains('*') {
            format!(
                "net.connect({text}) uses a single-label name or wildcard, which is not allowed on sandboxed tiers"
            )
        } else {
            format!("net.connect({text}) is not a valid strict DNS name or IP literal")
        };
        Some(reason)
    }

    /// Returns `true` if `self` (a parent grant) permits `child`.
    pub fn permits(&self, child: &Self) -> bool {
        if self.port.is_some() && self.port != child.port {
            return false;
        }
        match (&self.host, &child.host) {
            (NetConnectHost::Subtree(p), NetConnectHost::Subtree(c) | NetConnectHost::Exact(c)) => {
                ends_with_dot_label(c, p)
            }
            (NetConnectHost::Exact(p), NetConnectHost::Exact(c)) => c == p,
            (NetConnectHost::Ip(p), NetConnectHost::Ip(c)) => c == p,
            (
                NetConnectHost::Legacy(p),
                NetConnectHost::Subtree(c) | NetConnectHost::Exact(c) | NetConnectHost::Legacy(c),
            ) => ends_with_dot_label(c, p),
            _ => false,
        }
    }

    /// Returns `true` if this grant covers a request to `(host, ip, port)`.
    ///
    /// Used by the egress proxy and follows the same host/port matching rules
    /// as [`Self::permits`].
    pub fn matches_destination(&self, host: &str, ip: Option<IpAddr>, port: u16) -> bool {
        if let Some(allowed_port) = self.port
            && allowed_port != port
        {
            return false;
        }

        if let Some(addr) = ip {
            let norm_ip = normalize_ip(addr);
            return matches!(self.host, NetConnectHost::Ip(allowed) if allowed == norm_ip);
        }

        let trimmed = host.strip_suffix('.').unwrap_or(host);
        if trimmed.is_empty()
            || !trimmed.is_ascii()
            || trimmed.contains('@')
            || trimmed.contains('%')
        {
            return false;
        }

        // Check if `host` is an IP literal passed in string form.
        let unbracketed = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(trimmed);
        if let Ok(parsed_ip) = unbracketed.parse::<IpAddr>() {
            let norm_ip = normalize_ip(parsed_ip);
            return matches!(self.host, NetConnectHost::Ip(allowed) if allowed == norm_ip);
        }

        let lower = trimmed.to_ascii_lowercase();
        match &self.host {
            NetConnectHost::Subtree(p) | NetConnectHost::Legacy(p) => {
                ends_with_dot_label(&lower, p)
            }
            NetConnectHost::Exact(p) => lower == *p,
            NetConnectHost::Ip(_) => false,
        }
    }
}

impl std::fmt::Display for NetConnectTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.host {
            NetConnectHost::Subtree(name) | NetConnectHost::Legacy(name) => write!(f, "{name}")?,
            NetConnectHost::Exact(name) => write!(f, "={name}")?,
            NetConnectHost::Ip(IpAddr::V4(v4)) => write!(f, "{v4}")?,
            NetConnectHost::Ip(IpAddr::V6(v6)) => write!(f, "[{v6}]")?,
        }
        if let Some(port) = self.port {
            write!(f, ":{port}")?;
        }
        Ok(())
    }
}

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
    /// Outbound TCP/UDP to a target host (and optional port).
    NetConnect(NetConnectTarget),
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
    /// Permission to create an environment from a template.
    EnvironmentCreate(String),
    /// Permission to observe an environment.
    EnvironmentObserve(String),
    /// Permission to bind a session to an environment.
    EnvironmentBind(String),
    /// Permission to remove an environment.
    EnvironmentRemove(String),
}

/// Returns `true` iff `token` matches `^[a-z0-9][a-z0-9._-]{0,62}$`.
pub fn is_valid_environment_token(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes[1..].iter().all(|&b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_' || b == b'-'
    })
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
            let target = parse_net_connect(inner, s)?;
            return Ok(RuntimeCapability::NetConnect(target));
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
            if name.contains('*') {
                return Err(err(
                    "tool grant does not support `*` wildcards; name one exact capability",
                ));
            }
            return Ok(RuntimeCapability::Tool(name.to_owned()));
        }

        for (prefix, ctor) in [
            (
                "environment.create(",
                RuntimeCapability::EnvironmentCreate as fn(String) -> RuntimeCapability,
            ),
            (
                "environment.observe(",
                RuntimeCapability::EnvironmentObserve as fn(String) -> RuntimeCapability,
            ),
            (
                "environment.bind(",
                RuntimeCapability::EnvironmentBind as fn(String) -> RuntimeCapability,
            ),
            (
                "environment.remove(",
                RuntimeCapability::EnvironmentRemove as fn(String) -> RuntimeCapability,
            ),
        ] {
            if let Some(rest) = s.strip_prefix(prefix) {
                let inner = rest.strip_suffix(')').ok_or_else(|| Error::InvalidParams {
                    reason: format!("missing closing `)` in `{s}`"),
                })?;
                if !is_valid_environment_token(inner) {
                    return Err(Error::InvalidParams {
                        reason: format!("invalid environment token `{inner}` in `{s}`"),
                    });
                }
                return Ok(ctor(inner.to_owned()));
            }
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
        if s.contains('*') {
            return Err(err(
                "tool grant does not support `*` wildcards; name one exact capability",
            ));
        }
        Ok(RuntimeCapability::Tool(s.to_owned()))
    }

    /// Parse a wire-format capability string under strict `1.x` / config rules.
    ///
    /// - Known verbs with invalid/missing/extra arguments return [`Error::InvalidGrant`].
    /// - Unknown verbs or bare tool words (without `tool:`) return [`Error::UnknownGrant`].
    pub fn parse_str_strict(s: &str) -> Result<Self> {
        let invalid = |reason: String| Error::InvalidGrant {
            grant: s.to_owned(),
            reason,
            field_path: None,
        };

        if s.is_empty() {
            return Err(invalid("empty capability string".to_owned()));
        }
        if s.chars().any(char::is_whitespace) {
            return Err(invalid(
                "capability grant must not contain whitespace".to_owned(),
            ));
        }

        const PARAM_VERBS: &[&str] = &[
            "fs.read",
            "fs.write",
            "net.connect",
            "artifact.read",
            "channel.open",
            "channel.control",
            "channel.observe",
            "channel.takeover",
            "environment.create",
            "environment.observe",
            "environment.bind",
            "environment.remove",
        ];
        for verb in PARAM_VERBS {
            if s == *verb {
                return Err(invalid(format!("`{verb}` requires parenthesized argument")));
            }
            if s.starts_with(verb) && s.as_bytes().get(verb.len()) == Some(&b'(') {
                return Self::parse_str(s).map_err(|e| match e {
                    Error::CapabilityParse { reason, .. } | Error::InvalidParams { reason } => {
                        invalid(reason)
                    }
                    other => other,
                });
            }
        }

        const BARE_VERBS: &[&str] = &["proc.spawn", "pty.open"];
        for verb in BARE_VERBS {
            if s == *verb {
                return Self::parse_str(s);
            }
            if s.starts_with(verb) && s.as_bytes().get(verb.len()) == Some(&b'(') {
                return Err(invalid(format!("`{verb}` does not take arguments")));
            }
        }

        if s.starts_with("tool:") {
            return Self::parse_str(s).map_err(|e| match e {
                Error::CapabilityParse { reason, .. } => invalid(reason),
                other => other,
            });
        }

        Err(Error::UnknownGrant {
            grant: s.to_owned(),
            field_path: None,
        })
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
    /// - `NetConnect(pt)` permits `NetConnect(ct)` per RFC 0005 §2 (port and
    ///   host form rules).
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
            (RuntimeCapability::NetConnect(pt), RuntimeCapability::NetConnect(ct)) => {
                pt.permits(ct)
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
            (RuntimeCapability::EnvironmentCreate(p), RuntimeCapability::EnvironmentCreate(c)) => {
                p == c
            }
            (
                RuntimeCapability::EnvironmentObserve(p),
                RuntimeCapability::EnvironmentObserve(c),
            ) => p == c,
            (
                RuntimeCapability::EnvironmentBind(p),
                RuntimeCapability::EnvironmentBind(c) | RuntimeCapability::EnvironmentObserve(c),
            ) => p == c,
            (
                RuntimeCapability::EnvironmentRemove(p),
                RuntimeCapability::EnvironmentRemove(c) | RuntimeCapability::EnvironmentObserve(c),
            ) => p == c,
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
            RuntimeCapability::EnvironmentCreate(t) => write!(f, "environment.create({t})"),
            RuntimeCapability::EnvironmentObserve(id) => write!(f, "environment.observe({id})"),
            RuntimeCapability::EnvironmentBind(id) => write!(f, "environment.bind({id})"),
            RuntimeCapability::EnvironmentRemove(id) => write!(f, "environment.remove({id})"),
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

    /// Parse wire-format [`axp_proto::Capability`] values under the lenient `0.2.0` rules.
    ///
    /// A bare word becomes `tool:<word>`. Only `0.2.0` client requests use this form.
    /// Never use it for operator input (policy, config, templates): those follow
    /// [`from_wire_strict_indexed`](Self::from_wire_strict_indexed).
    /// Returns an error at the first malformed entry.
    pub fn from_wire_lenient(wire: &[axp_proto::Capability]) -> Result<Self> {
        let grants = wire
            .iter()
            .map(RuntimeCapability::parse)
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { grants })
    }

    /// Parse a slice of wire-format [`axp_proto::Capability`] values under
    /// strict `1.x` rules, attaching `"{base_path}/{i}"` as `field_path` on error.
    pub fn from_wire_strict_indexed(
        wire: &[axp_proto::Capability],
        base_path: &str,
    ) -> Result<Self> {
        let mut grants = Vec::with_capacity(wire.len());
        for (i, cap) in wire.iter().enumerate() {
            match RuntimeCapability::parse_str_strict(&cap.0) {
                Ok(g) => grants.push(g),
                Err(Error::UnknownGrant { grant, .. }) => {
                    return Err(Error::UnknownGrant {
                        grant,
                        field_path: Some(format!("{base_path}/{i}")),
                    });
                }
                Err(Error::InvalidGrant { grant, reason, .. }) => {
                    return Err(Error::InvalidGrant {
                        grant,
                        reason,
                        field_path: Some(format!("{base_path}/{i}")),
                    });
                }
                Err(e) => return Err(e),
            }
        }
        Ok(Self { grants })
    }

    /// The ordered list of grants held by this set.
    pub fn grants(&self) -> &[RuntimeCapability] {
        &self.grants
    }

    /// The targets of every `net.connect` grant in this set.
    pub(crate) fn net_connect_targets(&self) -> Vec<NetConnectTarget> {
        self.grants
            .iter()
            .filter_map(|g| match g {
                RuntimeCapability::NetConnect(t) => Some(t.clone()),
                _ => None,
            })
            .collect()
    }

    /// Returns `true` if any grant in this set permits `requested`.
    pub fn permits(&self, requested: &RuntimeCapability) -> bool {
        self.grants.iter().any(|g| g.permits(requested))
    }

    /// Validate that no `net.connect` grant in this set is a [`NetConnectHost::Legacy`]
    /// grant. Sandboxed tiers reject legacy grants with [`Error::InvalidParams`].
    pub fn validate_strict_net_connect(&self) -> Result<()> {
        for grant in &self.grants {
            if let RuntimeCapability::NetConnect(target) = grant
                && let Some(reason) = target.strict_net_connect_error()
            {
                return Err(Error::InvalidParams { reason });
            }
        }
        Ok(())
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
    if opaque_workspace && let Some(ws) = workspace {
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
    grant.to_wire()
}

fn resolve_existing_prefix_for_overlap(path: &Path) -> PathBuf {
    resolve_existing_prefix_bounded(path, 40)
}

fn resolve_existing_prefix_bounded(path: &Path, remaining_hops: usize) -> PathBuf {
    let mut existing = path;
    let mut rest = Vec::new();
    loop {
        if let Ok(resolved) = std::fs::canonicalize(existing) {
            let mut out = resolved;
            for part in rest.iter().rev() {
                out.push(part);
            }
            return out;
        }
        if remaining_hops > 0
            && let Ok(target) = std::fs::read_link(existing)
        {
            let mut joined = if target.is_absolute() {
                target
            } else {
                existing
                    .parent()
                    .unwrap_or_else(|| Path::new(""))
                    .join(target)
            };
            for part in rest.iter().rev() {
                joined.push(part);
            }
            return resolve_existing_prefix_bounded(&joined, remaining_hops - 1);
        }
        match (existing.parent(), existing.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_owned());
                existing = parent;
            }
            _ => return path.to_path_buf(),
        }
    }
}

fn normalize_for_overlap(resolved: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = resolved.to_string_lossy();
        let stripped = if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            format!(r"\\{rest}")
        } else if let Some(rest) = s.strip_prefix(r"\\?\") {
            rest.to_owned()
        } else {
            s.into_owned()
        };
        PathBuf::from(stripped.to_ascii_lowercase())
    }
    #[cfg(not(windows))]
    {
        resolved.to_path_buf()
    }
}

#[cfg(unix)]
fn unix_object_ids(path: &Path) -> Vec<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let mut ids = Vec::new();
    if let Ok(m) = std::fs::metadata(path) {
        ids.push((m.dev(), m.ino()));
    }
    if let Ok(m) = std::fs::symlink_metadata(path) {
        let id = (m.dev(), m.ino());
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    ids
}

/// Return `true` when `candidate` equals `reserved`, lies inside it, or contains it.
///
/// Resolves symlinks in existing prefixes and compares OS object identity
/// (`(dev, ino)` on Unix, `file_object_id` on Windows) across ancestors so
/// symlinks and bind mounts are detected even when leaves do not exist yet.
pub fn path_overlaps_reserved(candidate: &Path, reserved: &Path) -> bool {
    let resolved_cand = resolve_existing_prefix_for_overlap(candidate);
    let resolved_res = resolve_existing_prefix_for_overlap(reserved);
    let norm_cand = normalize_for_overlap(&resolved_cand);
    let norm_res = normalize_for_overlap(&resolved_res);
    if norm_cand.starts_with(&norm_res) || norm_res.starts_with(&norm_cand) {
        return true;
    }

    #[cfg(unix)]
    {
        let res_ids = unix_object_ids(&resolved_res);
        if !res_ids.is_empty()
            && resolved_cand
                .ancestors()
                .chain(candidate.ancestors())
                .flat_map(unix_object_ids)
                .any(|id| res_ids.contains(&id))
        {
            return true;
        }
        let cand_ids = unix_object_ids(&resolved_cand);
        if !cand_ids.is_empty()
            && resolved_res
                .ancestors()
                .chain(reserved.ancestors())
                .flat_map(unix_object_ids)
                .any(|id| cand_ids.contains(&id))
        {
            return true;
        }
    }

    #[cfg(windows)]
    {
        if let Ok(res_id) = axp_sandbox::windows::file_object_id(&resolved_res)
            && resolved_cand
                .ancestors()
                .chain(candidate.ancestors())
                .filter_map(|p| axp_sandbox::windows::file_object_id(p).ok())
                .any(|id| id == res_id)
        {
            return true;
        }
        if let Ok(cand_id) = axp_sandbox::windows::file_object_id(&resolved_cand)
            && resolved_res
                .ancestors()
                .chain(reserved.ancestors())
                .filter_map(|p| axp_sandbox::windows::file_object_id(p).ok())
                .any(|id| id == cand_id)
        {
            return true;
        }
    }

    false
}

fn format_reserved_grant_path(
    grant: &RuntimeCapability,
    workspace: Option<&Workspace>,
    opaque_workspace: bool,
) -> Option<(PathBuf, String)> {
    match grant {
        RuntimeCapability::FsRead(p) | RuntimeCapability::FsWrite(p) => {
            let redacted = if opaque_workspace
                && let Some(ws) = workspace
                && ws.contains(p)
                && let Ok(rel) = p.strip_prefix(ws.root())
            {
                if rel.as_os_str().is_empty() {
                    "$workspace".to_owned()
                } else {
                    format!("$workspace/{}", rel.display())
                }
            } else {
                p.display().to_string()
            };
            Some((p.clone(), redacted))
        }
        RuntimeCapability::FsReadWorkspace(rel) | RuntimeCapability::FsWriteWorkspace(rel) => {
            let ws = workspace?;
            let resolved = ws.root().join(rel);
            let redacted = if opaque_workspace {
                if rel.as_os_str().is_empty() {
                    "$workspace".to_owned()
                } else {
                    format!("$workspace/{}", rel.display())
                }
            } else {
                resolved.display().to_string()
            };
            Some((resolved, redacted))
        }
        _ => None,
    }
}

/// Reject any `fs.read*` or `fs.write*` grant in `caps` whose path overlaps `state_dir`.
///
/// Enforced on every tier (including `dev-none`) and every platform (RFC 0009 §2).
pub fn check_grants_against_state_dir(
    caps: &CapabilitySet,
    workspace: Option<&Workspace>,
    opaque_workspace: bool,
    state_dir: &Path,
) -> Result<()> {
    for grant in caps.grants() {
        let Some((candidate, path_str)) =
            format_reserved_grant_path(grant, workspace, opaque_workspace)
        else {
            continue;
        };
        if path_overlaps_reserved(&candidate, state_dir) {
            let wire = wire_capability_for(grant, workspace, opaque_workspace);
            return Err(Error::grant_unenforced_with_path(
                wire.0,
                "reserved_path",
                path_str,
            ));
        }
    }
    Ok(())
}

/// Expand legacy `pty.open` grants into terminal channel grants when
/// `has_terminal_profile && cfg!(any(unix, windows))` (RFC 0003 §4.2, RFC 0007 §7).
///
/// Deduplicates grants when any of the expanded terminal channel capabilities
/// are already present in `caps`. Otherwise leaves `pty.open` intact so
/// [`evaluate_grants`] rejects it with [`Error::GrantUnimplemented`].
pub fn expand_channel_capabilities(
    caps: &CapabilitySet,
    has_terminal_profile: bool,
) -> CapabilitySet {
    if !(has_terminal_profile && cfg!(any(unix, windows)))
        || !caps.grants().contains(&RuntimeCapability::PtyOpen)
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

/// Runtime availability of outbound network egress enforcement (RFC 0005 §§1, 7, 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressAvailability {
    /// Both OS confinement and the runtime descriptor budget are available.
    Available,
    /// The OS sandbox backend cannot enforce egress confinement at this tier.
    BackendUnavailable,
    /// The process descriptor budget is exhausted or too small for egress proxying.
    DescriptorLimit,
}

/// Evaluate granted capabilities against the session's enforcement tier and
/// client-required security guarantees (RFC 0002 §4, RFC 0003 §4).
///
/// Defaults `egress` to [`EgressAvailability::BackendUnavailable`]; callers with
/// an [`EgressRuntimeState`](crate::EgressRuntimeState) and async probe result
/// should use [`evaluate_grants_with_egress`].
pub fn evaluate_grants(
    caps: &CapabilitySet,
    tier: axp_proto::EnforcementTier,
    workspace: Option<&Workspace>,
    opaque_workspace: bool,
    enforce_artifact_read_grant: bool,
    has_terminal_profile: bool,
    required_guarantees: &[String],
) -> Result<Vec<axp_proto::GrantReport>> {
    evaluate_grants_with_egress(
        caps,
        tier,
        workspace,
        opaque_workspace,
        enforce_artifact_read_grant,
        has_terminal_profile,
        required_guarantees,
        EgressAvailability::BackendUnavailable,
    )
}

/// Context for a session bound to a container environment.
#[derive(Debug, Clone, Copy)]
pub struct BoundEnvironmentContext<'a> {
    /// Guarantees provided by the bound environment.
    pub guarantees: &'a [String],
    /// Whether the bound environment enforces session grants.
    pub grants_enforced: bool,
}

/// Evaluate granted capabilities against the session's enforcement tier,
/// client-required security guarantees, and egress availability (RFC 0005).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_grants_with_egress(
    caps: &CapabilitySet,
    tier: axp_proto::EnforcementTier,
    workspace: Option<&Workspace>,
    opaque_workspace: bool,
    enforce_artifact_read_grant: bool,
    has_terminal_profile: bool,
    required_guarantees: &[String],
    egress: EgressAvailability,
) -> Result<Vec<axp_proto::GrantReport>> {
    evaluate_grants_with_context(
        caps,
        tier,
        workspace,
        opaque_workspace,
        enforce_artifact_read_grant,
        has_terminal_profile,
        required_guarantees,
        egress,
        None,
    )
}

fn windows_fs_guarantees(probe_mode: axp_sandbox::WindowsProbeMode, scope: &str) -> Vec<String> {
    if probe_mode == axp_sandbox::WindowsProbeMode::Lpac {
        vec![scope.to_owned()]
    } else {
        Vec::new()
    }
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_grants_with_context(
    caps: &CapabilitySet,
    tier: axp_proto::EnforcementTier,
    workspace: Option<&Workspace>,
    opaque_workspace: bool,
    enforce_artifact_read_grant: bool,
    has_terminal_profile: bool,
    required_guarantees: &[String],
    egress: EgressAvailability,
    bound_env: Option<BoundEnvironmentContext<'_>>,
) -> Result<Vec<axp_proto::GrantReport>> {
    let mut os_enforced: Option<bool> = None;
    let is_bound_container = tier == axp_proto::EnforcementTier::Container && bound_env.is_some();

    let mut reports = Vec::with_capacity(caps.grants().len());
    for grant in caps.grants() {
        let wire = wire_capability_for(grant, workspace, opaque_workspace);
        let (enforced_by, guarantees) = match grant {
            RuntimeCapability::PtyOpen => {
                if is_bound_container && has_terminal_profile {
                    (
                        axp_proto::EnforcedBy::Runtime,
                        vec![
                            "terminal.group_teardown".to_owned(),
                            "proc.tree_teardown".to_owned(),
                        ],
                    )
                } else {
                    return Err(Error::GrantUnimplemented { grant: wire.0 });
                }
            }
            RuntimeCapability::ChannelOpen { kind } => {
                let tier_unsupported = if is_bound_container && kind == "terminal" {
                    false
                } else {
                    tier != axp_proto::EnforcementTier::DevNone
                        && !*os_enforced
                            .get_or_insert_with(|| axp_sandbox::probe_capabilities().supports(tier))
                };
                if kind == "terminal"
                    && (!has_terminal_profile
                        || (!is_bound_container && !cfg!(any(unix, windows)))
                        || tier_unsupported)
                {
                    return Err(Error::GrantUnimplemented { grant: wire.0 });
                }
                let mut g = vec!["channel.open_gate".to_owned()];
                if kind == "terminal" {
                    g.push("terminal.group_teardown".to_owned());
                    if is_bound_container || cfg!(target_os = "windows") {
                        g.push("proc.tree_teardown".to_owned());
                    }
                }
                (axp_proto::EnforcedBy::Runtime, g)
            }
            RuntimeCapability::ChannelControl { kind, .. } => {
                let tier_unsupported = if is_bound_container && kind == "terminal" {
                    false
                } else {
                    tier != axp_proto::EnforcementTier::DevNone
                        && !*os_enforced
                            .get_or_insert_with(|| axp_sandbox::probe_capabilities().supports(tier))
                };
                if kind == "terminal"
                    && (!has_terminal_profile
                        || (!is_bound_container && !cfg!(any(unix, windows)))
                        || tier_unsupported)
                {
                    return Err(Error::GrantUnimplemented { grant: wire.0 });
                }
                (
                    axp_proto::EnforcedBy::Runtime,
                    vec!["channel.control_gate".to_owned()],
                )
            }
            RuntimeCapability::ChannelObserve { kind, .. } => {
                let tier_unsupported = if is_bound_container && kind == "terminal" {
                    false
                } else {
                    tier != axp_proto::EnforcementTier::DevNone
                        && !*os_enforced
                            .get_or_insert_with(|| axp_sandbox::probe_capabilities().supports(tier))
                };
                if kind == "terminal"
                    && (!has_terminal_profile
                        || (!is_bound_container && !cfg!(any(unix, windows)))
                        || tier_unsupported)
                {
                    return Err(Error::GrantUnimplemented { grant: wire.0 });
                }
                (
                    axp_proto::EnforcedBy::Runtime,
                    vec!["channel.observe_gate".to_owned()],
                )
            }
            RuntimeCapability::ChannelTakeover { kind, .. } => {
                let tier_unsupported = if is_bound_container && kind == "terminal" {
                    false
                } else {
                    tier != axp_proto::EnforcementTier::DevNone
                        && !*os_enforced
                            .get_or_insert_with(|| axp_sandbox::probe_capabilities().supports(tier))
                };
                if kind == "terminal"
                    && (!has_terminal_profile
                        || (!is_bound_container && !cfg!(any(unix, windows)))
                        || tier_unsupported)
                {
                    return Err(Error::GrantUnimplemented { grant: wire.0 });
                }
                (
                    axp_proto::EnforcedBy::Runtime,
                    vec!["channel.takeover_gate".to_owned()],
                )
            }
            RuntimeCapability::NetConnect(target) => {
                if tier == axp_proto::EnforcementTier::DevNone {
                    (axp_proto::EnforcedBy::None, Vec::new())
                } else if let Some(reason) = target.strict_net_connect_error() {
                    return Err(Error::InvalidParams { reason });
                } else {
                    match egress {
                        EgressAvailability::Available => {
                            let g = if let Some(env) = bound_env {
                                if is_bound_container && !env.grants_enforced {
                                    Vec::new()
                                } else {
                                    vec!["net.egress_scope".to_owned()]
                                }
                            } else {
                                vec!["net.egress_scope".to_owned()]
                            };
                            (axp_proto::EnforcedBy::Runtime, g)
                        }
                        EgressAvailability::BackendUnavailable => {
                            return Err(Error::grant_unenforced_with_cause(
                                wire.0,
                                "egress_backend_unavailable",
                            ));
                        }
                        EgressAvailability::DescriptorLimit => {
                            return Err(Error::grant_unenforced_with_cause(wire.0, "egress_limit"));
                        }
                    }
                }
            }
            RuntimeCapability::FsRead(_) | RuntimeCapability::FsReadWorkspace(_) => {
                if tier == axp_proto::EnforcementTier::DevNone {
                    (axp_proto::EnforcedBy::None, Vec::new())
                } else if let (true, Some(env)) = (is_bound_container, bound_env) {
                    let g = if env.grants_enforced {
                        vec!["fs.read_scope".to_owned()]
                    } else {
                        Vec::new()
                    };
                    (axp_proto::EnforcedBy::Provider, g)
                } else if *os_enforced
                    .get_or_insert_with(|| axp_sandbox::probe_capabilities().supports(tier))
                {
                    let g = if cfg!(target_os = "windows")
                        && tier == axp_proto::EnforcementTier::ProcessToken
                    {
                        windows_fs_guarantees(axp_sandbox::windows_probe_mode(), "fs.read_scope")
                    } else {
                        vec!["fs.read_scope".to_owned()]
                    };
                    (axp_proto::EnforcedBy::Os, g)
                } else {
                    return Err(Error::grant_unenforced(wire.0));
                }
            }
            RuntimeCapability::FsWrite(_) | RuntimeCapability::FsWriteWorkspace(_) => {
                if tier == axp_proto::EnforcementTier::DevNone {
                    (axp_proto::EnforcedBy::None, Vec::new())
                } else if let (true, Some(env)) = (is_bound_container, bound_env) {
                    let g = if env.grants_enforced {
                        vec!["fs.write_scope".to_owned()]
                    } else {
                        Vec::new()
                    };
                    (axp_proto::EnforcedBy::Provider, g)
                } else if *os_enforced
                    .get_or_insert_with(|| axp_sandbox::probe_capabilities().supports(tier))
                {
                    let g = if cfg!(target_os = "windows")
                        && tier == axp_proto::EnforcementTier::ProcessToken
                    {
                        windows_fs_guarantees(axp_sandbox::windows_probe_mode(), "fs.write_scope")
                    } else {
                        vec!["fs.write_scope".to_owned()]
                    };
                    (axp_proto::EnforcedBy::Os, g)
                } else {
                    return Err(Error::grant_unenforced(wire.0));
                }
            }
            RuntimeCapability::ProcSpawn => {
                let mut g = vec!["proc.spawn_gate".to_owned()];
                if is_bound_container || cfg!(target_os = "windows") {
                    g.push("proc.tree_teardown".to_owned());
                }
                (axp_proto::EnforcedBy::Runtime, g)
            }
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
                    return Err(Error::grant_unenforced(wire.0));
                }
            }
            RuntimeCapability::EnvironmentCreate(_) => (
                axp_proto::EnforcedBy::Runtime,
                vec!["environment.create_gate".to_owned()],
            ),
            RuntimeCapability::EnvironmentObserve(_) => (
                axp_proto::EnforcedBy::Runtime,
                vec!["environment.observe_gate".to_owned()],
            ),
            RuntimeCapability::EnvironmentBind(_) => (
                axp_proto::EnforcedBy::Runtime,
                vec!["environment.bind_gate".to_owned()],
            ),
            RuntimeCapability::EnvironmentRemove(_) => (
                axp_proto::EnforcedBy::Runtime,
                vec!["environment.remove_gate".to_owned()],
            ),
        };
        reports.push(axp_proto::GrantReport::new(wire, enforced_by).with_guarantees(guarantees));
    }

    if !required_guarantees.is_empty() {
        let mut missing = Vec::new();
        for req in required_guarantees {
            if req.starts_with("env.") {
                let satisfied =
                    bound_env.is_some_and(|env| env.guarantees.iter().any(|g| g == req));
                if !satisfied && !missing.iter().any(|m| m == req) {
                    missing.push(req.clone());
                }
                continue;
            }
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
        "terminal.group_teardown" => {
            matches!(grant, RuntimeCapability::PtyOpen)
                || matches!(
                    grant,
                    RuntimeCapability::ChannelOpen { kind } if kind == "terminal"
                )
        }
        "proc.tree_teardown" => {
            matches!(
                grant,
                RuntimeCapability::ProcSpawn | RuntimeCapability::PtyOpen
            ) || matches!(
                grant,
                RuntimeCapability::ChannelOpen { kind } if kind == "terminal"
            )
        }
        "channel.control_gate" => matches!(grant, RuntimeCapability::ChannelControl { .. }),
        "channel.observe_gate" => matches!(grant, RuntimeCapability::ChannelObserve { .. }),
        "channel.takeover_gate" => matches!(grant, RuntimeCapability::ChannelTakeover { .. }),
        "environment.create_gate" => matches!(grant, RuntimeCapability::EnvironmentCreate(_)),
        "environment.observe_gate" => matches!(grant, RuntimeCapability::EnvironmentObserve(_)),
        "environment.bind_gate" => matches!(grant, RuntimeCapability::EnvironmentBind(_)),
        "environment.remove_gate" => matches!(grant, RuntimeCapability::EnvironmentRemove(_)),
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

#[cfg(not(windows))]
const ABS_PATH_REASON: &str = "path must be absolute (start with `/`)";
#[cfg(windows)]
const ABS_PATH_REASON: &str = "path must be absolute (start with a drive letter such as `C:\\`)";

/// Whether `raw` has the shape of an absolute path on this host.
///
/// On Windows, drive-letter, rooted, UNC, verbatim and device forms all pass
/// here. The grant check (`axp_sandbox::windows::validate_grant_path_syntax`)
/// then refuses every form RFC 0007 §4 does not support, with
/// `acl_unsupported`.
fn is_abs_capability_path(raw: &str) -> bool {
    #[cfg(windows)]
    {
        let b = raw.as_bytes();
        raw.starts_with(['/', '\\']) || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
    }
    #[cfg(not(windows))]
    {
        raw.starts_with('/')
    }
}

/// Parse and validate an absolute path component from a capability string.
fn parse_abs_path(raw: &str, original: &str) -> Result<PathBuf> {
    let err = |reason: &str| Error::CapabilityParse {
        raw: original.to_owned(),
        reason: reason.to_owned(),
    };

    if !is_abs_capability_path(raw) {
        return Err(err(ABS_PATH_REASON));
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

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

fn ends_with_dot_label(child: &str, parent: &str) -> bool {
    child == parent
        || child
            .strip_suffix(parent)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn is_public_suffix(name: &str) -> bool {
    psl::suffix(name.as_bytes())
        .is_some_and(|suffix| suffix.typ().is_some() && suffix.as_bytes() == name.as_bytes())
}

fn parse_port(port_str: &str, original: &str) -> Result<u16> {
    let err = |reason: &str| Error::CapabilityParse {
        raw: original.to_owned(),
        reason: reason.to_owned(),
    };
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(err("port must be an integer in 1..=65535"));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| err("port must be in range 1..=65535"))?;
    if port == 0 {
        return Err(err("port 0 is not allowed (must be 1..=65535)"));
    }
    Ok(port)
}

fn validate_strict_dns_name(host: &str, original: &str) -> Result<String> {
    let err = |reason: &str| Error::CapabilityParse {
        raw: original.to_owned(),
        reason: reason.to_owned(),
    };
    if host.is_empty() {
        return Err(err("host must not be empty"));
    }
    if !host.is_ascii() {
        return Err(err(
            "DNS name must be ASCII; use the A-label (punycode) form for internationalized names",
        ));
    }
    if host.len() > 253 {
        return Err(err("DNS name must not exceed 253 bytes"));
    }
    let lower = host.to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return Err(err(
            "DNS name must have at least two labels (single-label names and wildcards are not allowed)",
        ));
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(err("each DNS label must be 1 to 63 bytes"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(err("DNS labels must not start or end with `-`"));
        }
        if !label
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        {
            return Err(err(
                "DNS labels may only contain ASCII letters, digits, and `-`",
            ));
        }
    }
    if let Some(last) = labels.last()
        && (last.bytes().all(|b| b.is_ascii_digit()) || last.starts_with("0x"))
    {
        return Err(err(
            "final DNS label must not be all digits or start with `0x`",
        ));
    }
    Ok(lower)
}

/// Parse a `net.connect(...)` target per RFC 0005 §2.
fn parse_net_connect(inner: &str, original: &str) -> Result<NetConnectTarget> {
    let err = |reason: &str| Error::CapabilityParse {
        raw: original.to_owned(),
        reason: reason.to_owned(),
    };

    if inner.is_empty() {
        return Err(err("target must not be empty"));
    }
    if inner.chars().any(char::is_whitespace) {
        return Err(err("target must not contain whitespace"));
    }
    if inner.contains("://") {
        return Err(err(
            "target must not contain `://` (host expected, not a URL)",
        ));
    }
    if inner.contains('/') {
        return Err(err("target must not contain `/`"));
    }
    if inner.contains('@') {
        return Err(err("target must not contain `@` (userinfo is not allowed)"));
    }

    // Bracketed IPv6 literal: `[addr]` or `[addr]:port`
    if inner.starts_with('[') {
        let close_idx = inner
            .find(']')
            .ok_or_else(|| err("unclosed `[` in IPv6 literal"))?;
        let addr_str = &inner[1..close_idx];
        let rest = &inner[close_idx + 1..];
        if addr_str.contains('%') {
            return Err(err("IPv6 literal must not contain a zone id (`%`)"));
        }
        let v6: Ipv6Addr = addr_str.parse().map_err(|_| err("invalid IPv6 literal"))?;
        let ip = normalize_ip(IpAddr::V6(v6));
        let port = if rest.is_empty() {
            None
        } else if let Some(port_str) = rest.strip_prefix(':') {
            Some(parse_port(port_str, original)?)
        } else {
            return Err(err("unexpected characters after `]` in IPv6 literal"));
        };
        return Ok(NetConnectTarget {
            host: NetConnectHost::Ip(ip),
            port,
        });
    }

    if inner.contains('[') || inner.contains(']') {
        return Err(err("invalid bracket placement in net.connect target"));
    }

    // Exact DNS name: `=name` or `=name:port`
    if let Some(after_eq) = inner.strip_prefix('=') {
        let (host_part, port) = if let Some((h, p)) = after_eq.split_once(':') {
            if p.contains(':') {
                return Err(err("invalid `:port` syntax"));
            }
            (h, Some(parse_port(p, original)?))
        } else {
            (after_eq, None)
        };
        let lower = validate_strict_dns_name(host_part, original)?;
        return Ok(NetConnectTarget {
            host: NetConnectHost::Exact(lower),
            port,
        });
    }

    // Subtree DNS, IPv4 literal, or Legacy (no port)
    let (host_part, port) = if let Some((h, p)) = inner.split_once(':') {
        if p.contains(':') {
            return Err(err(
                "unbracketed IPv6 literals are not supported; wrap IPv6 addresses in `[...]`",
            ));
        }
        (h, Some(parse_port(p, original)?))
    } else {
        (inner, None)
    };

    if let Ok(v4) = host_part.parse::<Ipv4Addr>() {
        return Ok(NetConnectTarget {
            host: NetConnectHost::Ip(IpAddr::V4(v4)),
            port,
        });
    }

    match validate_strict_dns_name(host_part, original) {
        Ok(lower) if !is_public_suffix(&lower) => Ok(NetConnectTarget {
            host: NetConnectHost::Subtree(lower),
            port,
        }),
        strict_res => {
            let legacy_ok = port.is_none()
                && !host_part.is_empty()
                && !host_part.starts_with('.')
                && !host_part.ends_with('.')
                && !host_part.contains("..");
            if legacy_ok {
                return Ok(NetConnectTarget {
                    host: NetConnectHost::Legacy(host_part.to_lowercase()),
                    port: None,
                });
            }
            match strict_res {
                Ok(lower) => Err(Error::CapabilityParse {
                    raw: original.to_owned(),
                    reason: format!(
                        "public suffix `{lower}` is not allowed as a subtree grant; use `={lower}` for an exact host"
                    ),
                }),
                Err(e) => Err(e),
            }
        }
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

/// Check whether the host OS/sandbox can enforce `tier`.
///
/// `Container` and `DevNone` are always accepted here (`Container` is
/// enforced via an environment container, `DevNone` is unconfined).
pub fn host_can_run_tier(tier: axp_proto::EnforcementTier) -> std::result::Result<(), String> {
    match tier {
        axp_proto::EnforcementTier::Container | axp_proto::EnforcementTier::DevNone => Ok(()),
        axp_proto::EnforcementTier::Unknown => Err("unknown enforcement tier".to_owned()),
        other => {
            let caps = axp_sandbox::probe_capabilities();
            if caps.supports(other) {
                Ok(())
            } else {
                Err("this host does not support it".to_owned())
            }
        }
    }
}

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
    fn parse_net_connect_subtree() {
        let cap = RuntimeCapability::parse_str("net.connect(example.com)").unwrap();
        assert_eq!(
            cap,
            RuntimeCapability::NetConnect(NetConnectTarget {
                host: NetConnectHost::Subtree("example.com".to_owned()),
                port: None,
            })
        );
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
        let cap = RuntimeCapability::NetConnect(NetConnectTarget {
            host: NetConnectHost::Subtree("example.com".to_owned()),
            port: None,
        });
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
            RuntimeCapability::parse_str("net.connect(api.example.com)").unwrap(),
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
    fn parse_err_net_connect_single_label_with_port() {
        assert!(
            RuntimeCapability::parse_str("net.connect(host:443)").is_err(),
            "single-label host with port must be rejected"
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
    fn parse_err_tool_wildcard() {
        for raw in ["tool:*", "tool:read_*", "*", "read_*"] {
            assert!(
                matches!(
                    &RuntimeCapability::parse_str(raw),
                    Err(Error::CapabilityParse { reason, .. })
                        if reason.contains("does not support `*` wildcards")
                ),
                "expected wildcard CapabilityParse for {raw:?}"
            );
        }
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
            RuntimeCapability::NetConnect(NetConnectTarget {
                host: NetConnectHost::Subtree("example.com".to_owned()),
                port: None,
            })
        );
        let child = RuntimeCapability::parse_str("net.connect(API.EXAMPLE.com)").unwrap();
        assert_eq!(
            child,
            RuntimeCapability::NetConnect(NetConnectTarget {
                host: NetConnectHost::Subtree("api.example.com".to_owned()),
                port: None,
            })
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
        let parent = RuntimeCapability::parse_str("net.connect(example.com)").unwrap();
        let child = RuntimeCapability::parse_str("net.connect(api.example.com)").unwrap();
        assert!(parent.permits(&child));
    }

    #[test]
    fn net_connect_permits_equal_domain() {
        let cap = RuntimeCapability::parse_str("net.connect(example.com)").unwrap();
        assert!(cap.permits(&cap));
    }

    /// Critical suffix trap: `evil-example.com` must NOT match `example.com`.
    #[test]
    fn net_connect_does_not_permit_suffix_trap() {
        let parent = RuntimeCapability::parse_str("net.connect(example.com)").unwrap();
        let trap = RuntimeCapability::parse_str("net.connect(evil-example.com)").unwrap();
        assert!(
            !parent.permits(&trap),
            "evil-example.com must NOT be permitted by example.com (suffix trap)"
        );
    }

    #[test]
    fn net_connect_does_not_permit_tld_only() {
        let parent = RuntimeCapability::parse_str("net.connect(example.com)").unwrap();
        let tld = RuntimeCapability::parse_str("net.connect(com)").unwrap();
        assert!(
            !parent.permits(&tld),
            "bare TLD must not be permitted by example.com"
        );
    }

    #[test]
    fn rfc0005_net_connect_parsing_and_strict_validation() {
        // Legacy grants parse on all tiers, accepted under dev-none, rejected under strict validation.
        for legacy in [
            "net.connect(localhost)",
            "net.connect(*)",
            "net.connect(bücher.de)",
            "net.connect(github.io)",
            "net.connect(co.uk)",
            "net.connect(s3.amazonaws.com)",
            "net.connect(10.0.0)",
        ] {
            let cap = RuntimeCapability::parse_str(legacy).expect(legacy);
            let RuntimeCapability::NetConnect(target) = &cap else {
                panic!("expected NetConnect for {legacy}");
            };
            assert!(
                matches!(target.host, NetConnectHost::Legacy(_)),
                "expected Legacy for {legacy}, got {target:?}"
            );
            assert!(target.strict_net_connect_error().is_some());

            let set = CapabilitySet::new(vec![cap.clone()]);
            assert!(matches!(
                set.validate_strict_net_connect(),
                Err(Error::InvalidParams { .. })
            ));
            assert!(
                evaluate_grants(
                    &set,
                    axp_proto::EnforcementTier::DevNone,
                    None,
                    false,
                    false,
                    false,
                    &[]
                )
                .is_ok()
            );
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
                Err(Error::InvalidParams { .. })
            ));
        }

        // Non-ASCII with port fails at parse time with punycode guidance.
        let non_ascii_port = RuntimeCapability::parse_str("net.connect(bücher.de:443)");
        assert!(matches!(
            &non_ascii_port,
            Err(Error::CapabilityParse { reason, .. }) if reason.contains("punycode")
        ));

        // Port 0 rejected everywhere.
        for zero_port in [
            "net.connect(example.com:0)",
            "net.connect(=github.io:0)",
            "net.connect([::1]:0)",
            "net.connect(10.0.4.20:0)",
        ] {
            assert!(
                RuntimeCapability::parse_str(zero_port).is_err(),
                "expected port 0 rejection for {zero_port}"
            );
        }

        // Userinfo and zone id rejected.
        assert!(RuntimeCapability::parse_str("net.connect(user@example.com)").is_err());
        assert!(RuntimeCapability::parse_str("net.connect([fe80::1%eth0])").is_err());

        // Exact form allowed on public suffixes and with port.
        let exact_psl = RuntimeCapability::parse_str("net.connect(=github.io)").unwrap();
        assert_eq!(exact_psl.to_string(), "net.connect(=github.io)");
        assert!(
            CapabilitySet::new(vec![exact_psl])
                .validate_strict_net_connect()
                .is_ok()
        );

        let exact_port = RuntimeCapability::parse_str("net.connect(=index.crates.io:443)").unwrap();
        assert_eq!(exact_port.to_string(), "net.connect(=index.crates.io:443)");
        let reports = evaluate_grants(
            &CapabilitySet::new(vec![exact_port]),
            axp_proto::EnforcementTier::DevNone,
            None,
            false,
            false,
            false,
            &[],
        )
        .unwrap();
        assert_eq!(reports[0].enforced_by, axp_proto::EnforcedBy::None);

        // IPv4-mapped IPv6 canonicalizes to IPv4.
        let mapped = RuntimeCapability::parse_str("net.connect([::ffff:10.0.4.20])").unwrap();
        assert_eq!(mapped.to_string(), "net.connect(10.0.4.20)");
        assert_eq!(
            mapped,
            RuntimeCapability::NetConnect(NetConnectTarget {
                host: NetConnectHost::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 4, 20))),
                port: None,
            })
        );

        // IPv6 canonicalizes per RFC 5952.
        let v6 = RuntimeCapability::parse_str("net.connect([2001:DB8::0:1])").unwrap();
        assert_eq!(v6.to_string(), "net.connect([2001:db8::1])");
    }

    #[test]
    fn rfc0005_net_connect_permits_and_destination_matching() {
        let p = |s: &str| RuntimeCapability::parse_str(s).unwrap();

        // Legacy localhost over a.localhost
        assert!(p("net.connect(localhost)").permits(&p("net.connect(a.localhost)")));
        // Strict parent never permits Legacy child
        assert!(!p("net.connect(example.com)").permits(&p("net.connect(*)")));
        // Legacy 0.0.5 never permits IP 10.0.0.5
        assert!(!p("net.connect(0.0.5)").permits(&p("net.connect(10.0.0.5)")));
        // Port narrowing
        assert!(p("net.connect(example.com:443)").permits(&p("net.connect(api.example.com:443)")));
        assert!(!p("net.connect(example.com:443)").permits(&p("net.connect(example.com)")));
        // Subtree vs Exact
        assert!(p("net.connect(npmjs.org)").permits(&p("net.connect(=registry.npmjs.org)")));
        assert!(!p("net.connect(=npmjs.org)").permits(&p("net.connect(registry.npmjs.org)")));
        assert!(p("net.connect(=npmjs.org)").permits(&p("net.connect(=npmjs.org)")));
        // IP port narrowing
        assert!(p("net.connect(10.0.4.20)").permits(&p("net.connect(10.0.4.20:443)")));
        assert!(!p("net.connect(10.0.4.20:443)").permits(&p("net.connect(10.0.4.20)")));

        // Destination matching
        let RuntimeCapability::NetConnect(github) = p("net.connect(github.com)") else {
            panic!("expected NetConnect");
        };
        assert!(github.matches_destination("GITHUB.COM.", None, 443));
        assert!(github.matches_destination("api.github.com", None, 80));
        assert!(!github.matches_destination("evil-github.com", None, 443));

        let RuntimeCapability::NetConnect(exact) = p("net.connect(=registry.npmjs.org:443)") else {
            panic!("expected NetConnect");
        };
        assert!(exact.matches_destination("registry.npmjs.org", None, 443));
        assert!(!exact.matches_destination("registry.npmjs.org", None, 80));
        assert!(!exact.matches_destination("cdn.registry.npmjs.org", None, 443));

        let RuntimeCapability::NetConnect(ip_grant) = p("net.connect(10.0.4.20)") else {
            panic!("expected NetConnect");
        };
        let mapped_v6: IpAddr = "::ffff:10.0.4.20".parse().unwrap();
        assert!(ip_grant.matches_destination("", Some(mapped_v6), 443));
        assert!(ip_grant.matches_destination("[::ffff:10.0.4.20]", None, 443));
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
    fn capability_set_from_wire_lenient_parses_all() {
        let wire = vec![
            axp_proto::Capability("fs.read(/proj)".to_owned()),
            axp_proto::Capability("proc.spawn".to_owned()),
        ];
        let set = CapabilitySet::from_wire_lenient(&wire).unwrap();
        assert_eq!(set.grants().len(), 2);
    }

    #[test]
    fn capability_set_from_wire_lenient_errors_on_malformed() {
        let wire = vec![
            axp_proto::Capability("fs.read(/proj)".to_owned()),
            axp_proto::Capability("".to_owned()), // malformed
        ];
        assert!(
            CapabilitySet::from_wire_lenient(&wire).is_err(),
            "malformed entry must cause from_wire_lenient to fail"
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
        let set = CapabilitySet::new(vec![
            RuntimeCapability::parse_str("net.connect(example.com)").unwrap(),
        ]);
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
            &evaluate_grants_with_egress(
                &set,
                axp_proto::EnforcementTier::KernelLsm,
                None,
                false,
                false,
                false,
                &[],
                EgressAvailability::BackendUnavailable,
            ),
            Err(Error::GrantUnenforced {
                grant,
                cause: Some(cause),
                ..
            }) if grant == "net.connect(example.com)" && cause == "egress_backend_unavailable"
        ));

        assert!(matches!(
            &evaluate_grants_with_egress(
                &set,
                axp_proto::EnforcementTier::KernelLsm,
                None,
                false,
                false,
                false,
                &[],
                EgressAvailability::DescriptorLimit,
            ),
            Err(Error::GrantUnenforced {
                grant,
                cause: Some(cause),
                ..
            }) if grant == "net.connect(example.com)" && cause == "egress_limit"
        ));

        let ok_reports = evaluate_grants_with_egress(
            &set,
            axp_proto::EnforcementTier::KernelLsm,
            None,
            false,
            false,
            false,
            &["net.egress_scope".to_owned()],
            EgressAvailability::Available,
        )
        .unwrap();
        assert_eq!(ok_reports.len(), 1);
        assert_eq!(ok_reports[0].enforced_by, axp_proto::EnforcedBy::Runtime);
        assert_eq!(ok_reports[0].guarantees, vec!["net.egress_scope"]);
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
            Err(Error::GrantUnenforced { ref grant, .. }) if grant == "artifact.read(*)"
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
        let spawn_guarantees: &[&str] = if cfg!(windows) {
            // A Job Object ends the tree on every Windows tier.
            &["proc.spawn_gate", "proc.tree_teardown"]
        } else {
            &["proc.spawn_gate"]
        };
        assert_eq!(ok_reports[1].guarantees, spawn_guarantees);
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
            Err(Error::GrantUnenforced { ref grant, .. }) if grant == "fs.read(/proj)"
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

        // With terminal profile, pty.open expands and deduplicates.
        let expanded = expand_channel_capabilities(&caps, true);
        if cfg!(any(unix, windows)) {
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
        let caps_open = CapabilitySet::from_wire_lenient(&[axp_proto::Capability(
            "channel.open(terminal)".to_owned(),
        )])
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
            &CapabilitySet::from_wire_lenient(&[axp_proto::Capability("pty.open".to_owned())])
                .unwrap(),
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
            &CapabilitySet::from_wire_lenient(&[axp_proto::Capability("pty.open".to_owned())])
                .unwrap(),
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
        let caps = CapabilitySet::from_wire_lenient(&[axp_proto::Capability(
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

    #[test]
    fn environment_token_validation_and_parsing() {
        assert!(is_valid_environment_token("a"));
        assert!(is_valid_environment_token("dev-env_1.0"));
        assert!(is_valid_environment_token(&"a".repeat(63)));

        assert!(!is_valid_environment_token(""));
        assert!(!is_valid_environment_token(&"a".repeat(64)));
        assert!(!is_valid_environment_token("*"));
        assert!(!is_valid_environment_token("Dev"));
        assert!(!is_valid_environment_token(".leading-dot"));
        assert!(!is_valid_environment_token("-leading-dash"));
        assert!(!is_valid_environment_token("_leading-underscore"));
        assert!(!is_valid_environment_token("has space"));

        for (raw, expected) in [
            (
                "environment.create(default)",
                RuntimeCapability::EnvironmentCreate("default".into()),
            ),
            (
                "environment.observe(env-1)",
                RuntimeCapability::EnvironmentObserve("env-1".into()),
            ),
            (
                "environment.bind(env_2)",
                RuntimeCapability::EnvironmentBind("env_2".into()),
            ),
            (
                "environment.remove(env.3)",
                RuntimeCapability::EnvironmentRemove("env.3".into()),
            ),
        ] {
            let parsed = RuntimeCapability::parse_str(raw).unwrap();
            assert_eq!(parsed, expected);
            assert_eq!(parsed.to_string(), raw);
        }

        for bad in [
            "environment.create(default",
            "environment.create(*)",
            "environment.observe()",
            "environment.bind(BAD)",
            "environment.remove(a b)",
            &format!("environment.create({})", "a".repeat(64)),
        ] {
            assert!(
                matches!(
                    RuntimeCapability::parse_str(bad),
                    Err(Error::InvalidParams { .. })
                ),
                "expected InvalidParams for `{bad}`"
            );
        }
    }

    #[test]
    fn environment_capability_attenuation() {
        let create_a = RuntimeCapability::EnvironmentCreate("a".into());
        let create_b = RuntimeCapability::EnvironmentCreate("b".into());
        let obs_a = RuntimeCapability::EnvironmentObserve("a".into());
        let obs_b = RuntimeCapability::EnvironmentObserve("b".into());
        let bind_a = RuntimeCapability::EnvironmentBind("a".into());
        let rem_a = RuntimeCapability::EnvironmentRemove("a".into());

        assert!(create_a.permits(&create_a));
        assert!(!create_a.permits(&create_b));
        assert!(!create_a.permits(&obs_a));

        assert!(obs_a.permits(&obs_a));
        assert!(!obs_a.permits(&obs_b));
        assert!(!obs_a.permits(&bind_a));

        assert!(bind_a.permits(&bind_a));
        assert!(bind_a.permits(&obs_a));
        assert!(!bind_a.permits(&obs_b));
        assert!(!bind_a.permits(&rem_a));

        assert!(rem_a.permits(&rem_a));
        assert!(rem_a.permits(&obs_a));
        assert!(!rem_a.permits(&obs_b));
        assert!(!rem_a.permits(&bind_a));
    }

    #[test]
    fn bound_container_evaluates_grants_and_env_guarantees() {
        let caps = CapabilitySet::new(vec![
            RuntimeCapability::FsReadWorkspace(std::path::PathBuf::new()),
            RuntimeCapability::FsWriteWorkspace(std::path::PathBuf::new()),
            RuntimeCapability::ProcSpawn,
            RuntimeCapability::PtyOpen,
            RuntimeCapability::ChannelOpen {
                kind: "terminal".into(),
            },
            RuntimeCapability::EnvironmentCreate("dev".into()),
        ]);

        let env_guarantees = vec!["env.rootfs_isolated".to_owned()];
        let reports = evaluate_grants_with_context(
            &caps,
            axp_proto::EnforcementTier::Container,
            None,
            false,
            false,
            true,
            &[
                "fs.read_scope".to_owned(),
                "proc.tree_teardown".to_owned(),
                "env.rootfs_isolated".to_owned(),
            ],
            EgressAvailability::Available,
            Some(BoundEnvironmentContext {
                guarantees: &env_guarantees,
                grants_enforced: true,
            }),
        )
        .unwrap();

        assert_eq!(reports[0].enforced_by, axp_proto::EnforcedBy::Provider);
        assert_eq!(reports[0].guarantees, vec!["fs.read_scope"]);
        assert_eq!(reports[1].enforced_by, axp_proto::EnforcedBy::Provider);
        assert_eq!(reports[1].guarantees, vec!["fs.write_scope"]);
        assert!(
            reports[2]
                .guarantees
                .contains(&"proc.tree_teardown".to_owned())
        );
        assert!(
            reports[3]
                .guarantees
                .contains(&"proc.tree_teardown".to_owned())
        );
        assert!(
            reports[4]
                .guarantees
                .contains(&"proc.tree_teardown".to_owned())
        );
        assert_eq!(reports[5].guarantees, vec!["environment.create_gate"]);

        // Missing env.* guarantee -> GuaranteeUnavailable
        let err = evaluate_grants_with_context(
            &caps,
            axp_proto::EnforcementTier::Container,
            None,
            false,
            false,
            true,
            &["env.missing".to_owned()],
            EgressAvailability::Available,
            Some(BoundEnvironmentContext {
                guarantees: &env_guarantees,
                grants_enforced: true,
            }),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::GuaranteeUnavailable { ref missing } if missing == &vec!["env.missing".to_owned()]
        ));

        // Unbound Container still rejects PtyOpen
        let err = evaluate_grants_with_context(
            &CapabilitySet::new(vec![RuntimeCapability::PtyOpen]),
            axp_proto::EnforcementTier::Container,
            None,
            false,
            false,
            true,
            &[],
            EgressAvailability::Available,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, Error::GrantUnimplemented { .. }));
    }

    #[test]
    fn windows_fs_guarantees_reports_scope_only_for_lpac() {
        assert_eq!(
            windows_fs_guarantees(axp_sandbox::WindowsProbeMode::Lpac, "fs.read_scope"),
            vec!["fs.read_scope".to_owned()]
        );
        assert_eq!(
            windows_fs_guarantees(axp_sandbox::WindowsProbeMode::Lpac, "fs.write_scope"),
            vec!["fs.write_scope".to_owned()]
        );
        assert!(
            windows_fs_guarantees(axp_sandbox::WindowsProbeMode::Standard, "fs.read_scope")
                .is_empty()
        );
        assert!(
            windows_fs_guarantees(
                axp_sandbox::WindowsProbeMode::Unavailable {
                    dev_none_available: true
                },
                "fs.write_scope"
            )
            .is_empty()
        );
    }

    // ── RFC 0009 §2: reserved state directory ────────────────────────────────

    #[test]
    fn path_overlaps_reserved_detects_exact_parent_child_nonexistent_and_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let inside_existing = state_dir.join("keepers");
        std::fs::create_dir_all(&inside_existing).unwrap();
        let sibling = tmp.path().join("workspace");
        std::fs::create_dir_all(&sibling).unwrap();

        // Exact match
        assert!(path_overlaps_reserved(&state_dir, &state_dir));
        // Parent of state_dir
        assert!(path_overlaps_reserved(tmp.path(), &state_dir));
        // Existing child
        assert!(path_overlaps_reserved(&inside_existing, &state_dir));
        // Non-existent child inside state_dir
        assert!(path_overlaps_reserved(
            &state_dir.join("keepers/j_1/key"),
            &state_dir
        ));
        // Sibling allowed
        assert!(!path_overlaps_reserved(&sibling, &state_dir));
        assert!(!path_overlaps_reserved(
            &sibling.join("nonexistent"),
            &state_dir
        ));

        #[cfg(unix)]
        {
            let link_to_state = tmp.path().join("link-to-state");
            std::os::unix::fs::symlink(&state_dir, &link_to_state).unwrap();
            assert!(path_overlaps_reserved(&link_to_state, &state_dir));

            let link_inside_state = tmp.path().join("link-inside-state");
            std::os::unix::fs::symlink(state_dir.join("keepers/j_1/key"), &link_inside_state)
                .unwrap();
            assert!(path_overlaps_reserved(&link_inside_state, &state_dir));
        }
    }

    #[test]
    fn check_grants_against_state_dir_rejects_fs_read_write_and_workspace_grants() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let ws_dir = tmp.path().join("ws");
        std::fs::create_dir_all(&ws_dir).unwrap();
        let ws = Workspace::new(&ws_dir).unwrap();

        let cases = [
            CapabilitySet::new(vec![RuntimeCapability::FsRead(
                state_dir.join("keepers/j_1/key"),
            )]),
            CapabilitySet::new(vec![RuntimeCapability::FsWrite(tmp.path().to_path_buf())]),
            CapabilitySet::new(vec![RuntimeCapability::FsReadWorkspace(PathBuf::from(
                "../state/keepers/j_1/key",
            ))]),
            CapabilitySet::new(vec![RuntimeCapability::FsWriteWorkspace(PathBuf::from(
                "../state",
            ))]),
        ];

        for caps in &cases {
            let err = check_grants_against_state_dir(caps, Some(&ws), false, &state_dir)
                .expect_err("overlapping grant must fail");
            assert!(
                matches!(
                    &err,
                    Error::GrantUnenforced {
                        cause: Some(c),
                        ..
                    } if c == "reserved_path"
                ),
                "expected reserved_path GrantUnenforced, got {err:?}"
            );
        }

        let safe = CapabilitySet::new(vec![
            RuntimeCapability::FsRead(ws.root().to_path_buf()),
            RuntimeCapability::FsWriteWorkspace(PathBuf::from("out")),
        ]);
        check_grants_against_state_dir(&safe, Some(&ws), false, &state_dir)
            .expect("sibling workspace grants must succeed");
    }

    #[cfg(unix)]
    #[test]
    fn path_overlaps_reserved_respects_case_sensitive_unix_volumes() {
        use std::os::unix::fs::MetadataExt;

        let tmp = tempfile::tempdir().unwrap();
        let lower = tmp.path().join("state");
        let upper = tmp.path().join("STATE");
        std::fs::create_dir_all(&lower).unwrap();
        // On case-sensitive filesystems (Linux, case-sensitive APFS), creating
        // `STATE` creates a distinct directory inode and must not overlap `state`.
        if std::fs::create_dir(&upper).is_ok()
            && std::fs::metadata(&lower).unwrap().ino() != std::fs::metadata(&upper).unwrap().ino()
        {
            assert!(!path_overlaps_reserved(&upper, &lower));
            assert!(!path_overlaps_reserved(&upper.join("child"), &lower));
        }
    }

    #[test]
    fn parse_str_strict_accepts_valid_stable_and_preview_grants() {
        assert!(RuntimeCapability::parse_str_strict("fs.read($workspace)").is_ok());
        assert!(RuntimeCapability::parse_str_strict("fs.write($workspace/out)").is_ok());
        assert!(RuntimeCapability::parse_str_strict("proc.spawn").is_ok());
        assert!(RuntimeCapability::parse_str_strict("net.connect(example.com:443)").is_ok());
        assert!(RuntimeCapability::parse_str_strict("tool:read_file").is_ok());
        assert!(RuntimeCapability::parse_str_strict("artifact.read(*)").is_ok());
        let sha = "0123456789abcdef".repeat(4);
        assert!(RuntimeCapability::parse_str_strict(&format!("artifact.read({sha})")).is_ok());
        assert!(
            RuntimeCapability::parse_str_strict(&format!("artifact.read(sha256:{sha})")).is_ok()
        );
        assert!(RuntimeCapability::parse_str_strict("pty.open").is_ok());
        assert!(RuntimeCapability::parse_str_strict("channel.open(*)").is_ok());
        assert!(RuntimeCapability::parse_str_strict("environment.create(alpine)").is_ok());
        assert!(RuntimeCapability::parse_str_strict("environment.observe(env_1)").is_ok());
        assert!(RuntimeCapability::parse_str_strict("environment.bind(env_1)").is_ok());
        assert!(RuntimeCapability::parse_str_strict("environment.remove(env_1)").is_ok());
    }

    #[test]
    fn parse_str_strict_rejects_unknown_and_bare_words_with_unknown_grant() {
        for bad in [
            "read_file",
            "fs.red($workspace)",
            "net.listen(80)",
            "proc.kill",
        ] {
            assert!(
                matches!(
                    RuntimeCapability::parse_str_strict(bad),
                    Err(Error::UnknownGrant { ref grant, field_path: None }) if grant == bad
                ),
                "expected UnknownGrant for {bad}"
            );
        }
    }

    #[test]
    fn parse_str_strict_rejects_malformed_known_verbs_with_invalid_grant() {
        for bad in [
            "fs.read(/a",
            "fs.read",
            "proc.spawn(x)",
            "pty.open(x)",
            "tool:",
            "tool:*",
            "tool:read_*",
            "artifact.read(UPPER)",
            "artifact.read(0123abcdef)",
            "fs.read($workspace/../etc)",
            "fs.read(relative/path)",
            "net.connect(https://example.com)",
            "net.connect(example.com:99999)",
            "environment.create",
            "environment.create()",
            "environment.observe()",
            "environment.bind()",
            "environment.remove()",
            "channel.open()",
            "channel.control()",
            "channel.observe()",
            "channel.takeover()",
        ] {
            assert!(
                matches!(
                    RuntimeCapability::parse_str_strict(bad),
                    Err(Error::InvalidGrant { ref grant, field_path: None, .. }) if grant == bad
                ),
                "expected InvalidGrant for {bad}"
            );
        }
    }

    #[test]
    fn from_wire_strict_indexed_attaches_field_path() {
        let wire = vec![
            axp_proto::Capability("proc.spawn".to_owned()),
            axp_proto::Capability("read_file".to_owned()),
        ];
        let err = CapabilitySet::from_wire_strict_indexed(&wire, "/capabilities").unwrap_err();
        assert!(matches!(
            err,
            Error::UnknownGrant {
                ref grant,
                field_path: Some(ref fp),
            } if grant == "read_file" && fp == "/capabilities/1"
        ));

        let wire2 = vec![axp_proto::Capability("fs.read".to_owned())];
        let err2 = CapabilitySet::from_wire_strict_indexed(&wire2, "/grants").unwrap_err();
        assert!(matches!(
            err2,
            Error::InvalidGrant {
                ref grant,
                field_path: Some(ref fp),
                ..
            } if grant == "fs.read" && fp == "/grants/0"
        ));
    }
}
