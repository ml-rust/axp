//! Share path resolution, symlink-free pinning, and binding grant coverage checks
//! (RFC 0006 §§2, 5).

use std::collections::BTreeMap;
use std::path::PathBuf;

use axp_proto::Capability;
use axp_sandbox::resolve_share_dir;

use crate::{CapabilitySet, Error, NetConnectTarget, Result, RuntimeCapability, Workspace};

use super::config::{
    EnvironmentPolicy, check_reserved_path_by_identity, validate_environment_share_path,
};
use super::guest::guest_join_host;
use super::provider::ShareSpec;

/// Resolved host-side grant fixed on an environment at creation time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedEnvGrant {
    /// Read-only host directory share.
    FsRead {
        /// Resolved host directory path (never a `$workspace` token).
        host_path: PathBuf,
        /// Mount path inside the environment (`/workspace...` for opaque workspaces, else `host_path`).
        container_path: PathBuf,
        /// Canonical wire representation reported to clients (uses `$workspace` when opaque).
        wire_grant: Capability,
    },
    /// Read-write host directory share.
    FsWrite {
        /// Resolved host directory path (never a `$workspace` token).
        host_path: PathBuf,
        /// Mount path inside the environment (`/workspace...` for opaque workspaces, else `host_path`).
        container_path: PathBuf,
        /// Canonical wire representation reported to clients (uses `$workspace` when opaque).
        wire_grant: Capability,
    },
    /// Outbound network destination permitted through the environment's egress proxy.
    NetConnect {
        /// Parsed destination target.
        target: NetConnectTarget,
        /// Canonical wire representation reported to clients.
        wire_grant: Capability,
    },
}

impl ResolvedEnvGrant {
    /// Return the canonical wire-format capability string for this grant.
    pub fn wire_grant(&self) -> &Capability {
        match self {
            Self::FsRead { wire_grant, .. }
            | Self::FsWrite { wire_grant, .. }
            | Self::NetConnect { wire_grant, .. } => wire_grant,
        }
    }

    /// Convert to the resolved [`RuntimeCapability`] for host-path `permits` checks.
    pub fn as_runtime_capability(&self) -> RuntimeCapability {
        match self {
            Self::FsRead { host_path, .. } => RuntimeCapability::FsRead(host_path.clone()),
            Self::FsWrite { host_path, .. } => RuntimeCapability::FsWrite(host_path.clone()),
            Self::NetConnect { target, .. } => RuntimeCapability::NetConnect(target.clone()),
        }
    }
}

/// Output of [`resolve_and_pin_shares`]: resolved grants plus deduplicated share specs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedShares {
    /// All resolved grants (filesystem and network) in request order.
    pub resolved_grants: Vec<ResolvedEnvGrant>,
    /// Deduplicated, parent-first sorted directory mounts with pinned identities.
    pub shares: Vec<ShareSpec>,
}

/// Resolve `$workspace` grants against `creator_workspace`, validate reserved paths,
/// ensure every `fs.write` has a covering `fs.read`, and pin directory identities
/// without following symlinks (`axp_sandbox::resolve_share_dir`).
pub fn resolve_and_pin_shares(
    capabilities: &[RuntimeCapability],
    creator_workspace: Option<&Workspace>,
    creator_opaque_workspace: bool,
) -> Result<PinnedShares> {
    resolve_and_pin_shares_with_policy(
        capabilities,
        creator_workspace,
        creator_opaque_workspace,
        "",
        &EnvironmentPolicy::default(),
    )
}

/// Resolve `$workspace` grants against `creator_workspace`, validate reserved paths
/// (both syntactically and by object identity against `policy`), ensure every `fs.write`
/// has a covering `fs.read`, and pin directory identities without following symlinks.
pub fn resolve_and_pin_shares_with_policy(
    capabilities: &[RuntimeCapability],
    creator_workspace: Option<&Workspace>,
    creator_opaque_workspace: bool,
    provider: &str,
    policy: &EnvironmentPolicy,
) -> Result<PinnedShares> {
    let mut resolved_grants = Vec::with_capacity(capabilities.len());
    let mut fs_entries: Vec<(PathBuf, PathBuf, PathBuf, bool)> = Vec::new();

    for cap in capabilities {
        match cap {
            RuntimeCapability::FsRead(path) => {
                let (host_path, container_path, wire_grant, err_path) = resolve_abs_share(
                    path,
                    false,
                    creator_workspace,
                    creator_opaque_workspace,
                    provider,
                    policy,
                )?;
                fs_entries.push((host_path.clone(), container_path.clone(), err_path, false));
                resolved_grants.push(ResolvedEnvGrant::FsRead {
                    host_path,
                    container_path,
                    wire_grant,
                });
            }
            RuntimeCapability::FsReadWorkspace(rel) => {
                let (host_path, container_path, wire_grant, err_path) = resolve_ws_share(
                    rel,
                    false,
                    creator_workspace,
                    creator_opaque_workspace,
                    provider,
                    policy,
                )?;
                fs_entries.push((host_path.clone(), container_path.clone(), err_path, false));
                resolved_grants.push(ResolvedEnvGrant::FsRead {
                    host_path,
                    container_path,
                    wire_grant,
                });
            }
            RuntimeCapability::FsWrite(path) => {
                let (host_path, container_path, wire_grant, err_path) = resolve_abs_share(
                    path,
                    true,
                    creator_workspace,
                    creator_opaque_workspace,
                    provider,
                    policy,
                )?;
                fs_entries.push((host_path.clone(), container_path.clone(), err_path, true));
                resolved_grants.push(ResolvedEnvGrant::FsWrite {
                    host_path,
                    container_path,
                    wire_grant,
                });
            }
            RuntimeCapability::FsWriteWorkspace(rel) => {
                let (host_path, container_path, wire_grant, err_path) = resolve_ws_share(
                    rel,
                    true,
                    creator_workspace,
                    creator_opaque_workspace,
                    provider,
                    policy,
                )?;
                fs_entries.push((host_path.clone(), container_path.clone(), err_path, true));
                resolved_grants.push(ResolvedEnvGrant::FsWrite {
                    host_path,
                    container_path,
                    wire_grant,
                });
            }
            RuntimeCapability::NetConnect(target) => {
                if let Some(reason) = target.strict_net_connect_error() {
                    return Err(Error::InvalidParams { reason });
                }
                resolved_grants.push(ResolvedEnvGrant::NetConnect {
                    target: target.clone(),
                    wire_grant: cap.to_wire(),
                });
            }
            other => {
                return Err(Error::EnvironmentGrantClass {
                    grant: other.to_wire().0,
                });
            }
        }
    }

    // Verify every resolved `fs.write` is covered by a resolved `fs.read`.
    for (wp, _, err_path, is_write) in &fs_entries {
        if !*is_write {
            continue;
        }
        let covered = fs_entries
            .iter()
            .any(|(rp, _, _, w)| !*w && wp.starts_with(rp));
        if !covered {
            return Err(Error::EnvironmentWriteWithoutRead {
                path: err_path.clone(),
            });
        }
    }

    // Pin each share directory without following symlinks and merge overlapping
    // (host_path, container_path) pairs (write beats read).
    let mut merged: BTreeMap<PathBuf, ShareSpec> = BTreeMap::new();
    for (host_path, container_path, err_path, is_write) in fs_entries {
        let ident =
            resolve_share_dir(&host_path).map_err(|err| Error::EnvironmentShareInvalid {
                path: err_path.clone(),
                cause: err.cause(),
            })?;
        let token = ident.token();
        match merged.get_mut(&container_path) {
            Some(existing) => {
                if existing.host_path != host_path {
                    return Err(Error::InvalidParams {
                        reason: format!(
                            "conflicting host sources for container mount `{}`",
                            container_path.display()
                        ),
                    });
                }
                existing.writable |= is_write;
            }
            None => {
                merged.insert(
                    container_path.clone(),
                    ShareSpec {
                        host_path,
                        container_path,
                        writable: is_write,
                        identity_token: token,
                    },
                );
            }
        }
    }

    let mut shares: Vec<ShareSpec> = merged.into_values().collect();
    shares.sort_by(|a, b| {
        a.container_path
            .components()
            .count()
            .cmp(&b.container_path.components().count())
            .then_with(|| a.container_path.cmp(&b.container_path))
    });

    Ok(PinnedShares {
        resolved_grants,
        shares,
    })
}

fn resolve_abs_share(
    path: &std::path::Path,
    is_write: bool,
    creator_workspace: Option<&Workspace>,
    creator_opaque_workspace: bool,
    provider: &str,
    policy: &EnvironmentPolicy,
) -> Result<(PathBuf, PathBuf, Capability, PathBuf)> {
    let host_path = path.to_path_buf();
    validate_environment_share_path(&host_path)?;
    check_reserved_path_by_identity(&host_path, is_write, provider, policy)?;

    if creator_opaque_workspace
        && let Some(ws) = creator_workspace
        && ws.contains(&host_path)
        && let Ok(rel) = host_path.strip_prefix(ws.root())
    {
        let container_path = if rel.as_os_str().is_empty() {
            PathBuf::from("/workspace")
        } else {
            guest_join_host(std::path::Path::new("/workspace"), rel)
        };
        let wire_grant = if is_write {
            RuntimeCapability::FsWriteWorkspace(rel.to_path_buf()).to_wire()
        } else {
            RuntimeCapability::FsReadWorkspace(rel.to_path_buf()).to_wire()
        };
        return Ok((
            host_path,
            container_path.clone(),
            wire_grant,
            container_path,
        ));
    }

    let wire_grant = if is_write {
        RuntimeCapability::FsWrite(host_path.clone()).to_wire()
    } else {
        RuntimeCapability::FsRead(host_path.clone()).to_wire()
    };
    Ok((host_path.clone(), host_path.clone(), wire_grant, host_path))
}

fn resolve_ws_share(
    rel: &std::path::Path,
    is_write: bool,
    creator_workspace: Option<&Workspace>,
    creator_opaque_workspace: bool,
    provider: &str,
    policy: &EnvironmentPolicy,
) -> Result<(PathBuf, PathBuf, Capability, PathBuf)> {
    let ws = creator_workspace.ok_or(Error::WorkspaceRequired)?;
    let host_path = if rel.as_os_str().is_empty() {
        ws.root().to_path_buf()
    } else {
        ws.root().join(rel)
    };
    if let Err(Error::EnvironmentPathReserved { .. }) = validate_environment_share_path(&host_path)
        .and_then(|()| check_reserved_path_by_identity(&host_path, is_write, provider, policy))
    {
        let err_path = if creator_opaque_workspace {
            if rel.as_os_str().is_empty() {
                PathBuf::from("$workspace")
            } else {
                PathBuf::from("$workspace").join(rel)
            }
        } else {
            host_path
        };
        return Err(Error::EnvironmentPathReserved { path: err_path });
    }

    if creator_opaque_workspace {
        let container_path = if rel.as_os_str().is_empty() {
            PathBuf::from("/workspace")
        } else {
            guest_join_host(std::path::Path::new("/workspace"), rel)
        };
        let wire_grant = if is_write {
            RuntimeCapability::FsWriteWorkspace(rel.to_path_buf()).to_wire()
        } else {
            RuntimeCapability::FsReadWorkspace(rel.to_path_buf()).to_wire()
        };
        let err_path = if rel.as_os_str().is_empty() {
            PathBuf::from("$workspace")
        } else {
            PathBuf::from("$workspace").join(rel)
        };
        Ok((host_path, container_path, wire_grant, err_path))
    } else {
        let wire_grant = if is_write {
            RuntimeCapability::FsWrite(host_path.clone()).to_wire()
        } else {
            RuntimeCapability::FsRead(host_path.clone()).to_wire()
        };
        Ok((host_path.clone(), host_path.clone(), wire_grant, host_path))
    }
}

/// Compare a caller's resolved [`CapabilitySet`] (resolved against `caller_workspace`)
/// against the environment's `resolved_grants` using [`RuntimeCapability::permits`]
/// on resolved host paths (never raw `$workspace` tokens).
///
/// Returns the wire strings of all environment grants not covered by `caller_caps`.
pub fn check_grants_cover_environment(
    caller_caps: &CapabilitySet,
    caller_workspace: Option<&Workspace>,
    resolved_grants: &[ResolvedEnvGrant],
) -> Vec<String> {
    let resolved_caller = CapabilitySet::new(
        caller_caps
            .grants()
            .iter()
            .filter_map(|g| match g {
                RuntimeCapability::FsReadWorkspace(rel) => caller_workspace.map(|ws| {
                    let abs = if rel.as_os_str().is_empty() {
                        ws.root().to_path_buf()
                    } else {
                        ws.root().join(rel)
                    };
                    RuntimeCapability::FsRead(abs)
                }),
                RuntimeCapability::FsWriteWorkspace(rel) => caller_workspace.map(|ws| {
                    let abs = if rel.as_os_str().is_empty() {
                        ws.root().to_path_buf()
                    } else {
                        ws.root().join(rel)
                    };
                    RuntimeCapability::FsWrite(abs)
                }),
                other => Some(other.clone()),
            })
            .collect(),
    );

    let mut uncovered = Vec::new();
    for env_grant in resolved_grants {
        let needed = env_grant.as_runtime_capability();
        if !resolved_caller.permits(&needed) {
            let wire = env_grant.wire_grant().0.clone();
            if !uncovered.contains(&wire) {
                uncovered.push(wire);
            }
        }
    }
    uncovered
}
