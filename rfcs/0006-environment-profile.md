# RFC 0006 — Execution Environments

|                    |                                          |
| ------------------ | ---------------------------------------- |
| **Status**         | Accepted                                 |
| **Author(s)**      | AXP Maintainers                          |
| **Created**        | 2026-12-13                               |
| **Tracking issue** | https://github.com/ml-rust/axp/issues/11 |
| **Supersedes**     | —                                        |

## Summary

This RFC adds **execution environments**: isolated machines, such as containers, where a session's processes run instead of on the host. An environment joins AXP through an **environment provider**. The protocol stays the same for every provider.

One new profile carries the design:

- **`axp.environment` `0.1`:** the `environment` resource kind, the `environment.create`, `environment.status`, `environment.list` and `environment.remove` methods, four environment grants with one gate guarantee each, four `env.*` environment guarantees, a state entry, and audit events.

The common case is an orchestrator that creates a container for a sub-agent, shares one project directory into it, and hands the sub-agent a session bound to that container. The sub-agent's commands and terminals run inside the container. The host's other files, processes and network stay out of reach.

This RFC also gives the `container` sandbox tier its meaning, and defines a reference provider, `oci`, that runs environments on rootless Podman on Linux. AXP defines the environment contract. Providers own the infrastructure: images, VMs, storage and scheduling. The profile is optional and additive. The protocol version stays `0.2.0`.

## Motivation

- **`container` is declared but empty:** `EnforcementTier::Container` exists on the wire. Every `command` job under it fails, because `SandboxPolicy::apply` returns `Unavailable` ("container/microVM isolation is not yet implemented on this backend").
- **Kernel sandboxes share the host:** `kernel-lsm` and `process-token` confine one process tree on the host. The tree still sees the host's process list, its loopback services, and every file its grants name at their real paths. Many workloads need their own machine: installing packages, running a database, or running untrusted builds.
- **No contract for environments:** the charter lists VMs, containers and remote hosts as execution environments. AXP has no way to create one, bind a session to one, or learn what isolation one gives.
- **Agent computers:** a product that gives each agent its own computer needs that computer to outlive one connection and to be shared by an agent and a human. RFC 0003 channels and RFC 0004 leases give the shared terminal. Nothing gives the computer.
- **No-network guarantee:** RFC 0005 leaves open a guarantee that a tree without `net.connect` has no network path. A container with its own empty network namespace and no host socket gives that guarantee.

Later profiles can target an environment, but none requires one:

| Later work | Use of this RFC |
| --- | --- |
| Desktop profile | Optional target: a provisioned computer. A desktop profile also serves an existing physical desktop with no environment. |
| Browser profile | Optional target: a browser away from the host's cookies and files. A native browser on the host needs no environment. |
| MicroVM, cloud and remote providers | The provider contract and the binding rules |

## Guide-level explanation

### Creating an environment

An orchestrator session was opened with these grants:

```text
environment.create(dev)  fs.read(/projects/app)  fs.write(/projects/app)  net.connect(=index.crates.io:443)
proc.spawn  channel.open(terminal)  channel.control(terminal)
```

It lists the templates it can use, then creates an environment:

```jsonc
// POST <base>/ environment.list
{ "session_id": "s_orch" }
// result
{ "environments": [],
  "templates": [{ "name": "dev", "description": "Debian 13 with build tools",
                  "tier": "container",
                  "guarantees": ["env.process_isolation", "env.host_fs_scope",
                                 "env.host_ipc_none", "env.network_none"],
                  "max_capabilities": ["fs.read(/projects)", "fs.write(/projects)", "net.connect(crates.io:443)"] }] }
```

```jsonc
// POST <base>/ environment.create
{ "session_id": "s_orch", "template": "dev",
  "capabilities": ["fs.read(/projects/app)", "fs.write(/projects/app)", "net.connect(=index.crates.io:443)"],
  "idempotency_key": "build-env-1" }
// result
{ "environment_id": "env_7f3a", "generation": 1, "template": "dev", "state": "creating",
  "owner_session_id": "s_orch", "host_managed": false, "tier": "container",
  "grants": [
    { "grant": "fs.read(/projects/app)", "enforced_by": "provider", "guarantees": [] },
    { "grant": "fs.write(/projects/app)", "enforced_by": "provider", "guarantees": [] },
    { "grant": "net.connect(=index.crates.io:443)", "enforced_by": "runtime", "guarantees": [] }
  ],
  "guarantees": [],
  "runs_inside": ["command", "terminal"],
  "limits": { "cpus": 2, "memory_bytes": 4294967296, "pids": 1024, "disk_bytes": null } }
```

`capabilities` is the environment's access to the host. It is fixed for the environment's life. `/projects/app` appears inside the environment at `/projects/app`. Nothing else from the host does. Every guarantee list stays empty until the instance passes validation (§6).

The orchestrator waits for `running`:

```jsonc
// POST <base>/ environment.status
{ "session_id": "s_orch", "environment_id": "env_7f3a", "wait_ms": 60000 }
// result: the same shape, with "state": "running", the grant guarantees
// "fs.read_scope", "fs.write_scope" and "net.egress_scope", and
// "guarantees": ["env.process_isolation", "env.host_fs_scope", "env.host_ipc_none"]
```

`env.network_none` is missing because the environment has a `net.connect` grant.

### Handing it to a sub-agent

`s_orch` owns `env_7f3a`, so it can delegate instance grants for it. It delegates a child session bound to the environment:

```jsonc
// POST <base>/ session.delegate
{ "session_id": "s_orch",
  "capabilities": ["environment.bind(env_7f3a)", "proc.spawn",
                   "fs.read(/projects/app)", "fs.write(/projects/app)", "net.connect(=index.crates.io:443)",
                   "channel.open(terminal)", "channel.control(terminal)"],
  "resources": [{ "kind": "environment", "id": "env_7f3a" }] }
// result
{ "session_id": "s_worker", "cap_token": "ct_…", "granted_tier": "container",
  "resources": [{ "host": "ws-01", "kind": "environment", "id": "env_7f3a" }], "grants": [ … ] }
```

The sub-agent uses `s_worker` like any session. `job.start` with a `command` payload runs inside the container. `channel.open(terminal)` opens a shell inside it. The orchestrator's own jobs still run on the host.

The child's grants must cover the environment's access. A child without `fs.read(/projects/app)` and `fs.write(/projects/app)` cannot bind `env_7f3a`, because every process in the environment can read and write there.

### Ending it

`environment.remove` stops every process in the environment and deletes it. Closing `s_orch` removes it too, because `s_orch` owns it.

### Host-managed environments

An operator can define long-lived environments in the server config, for example one computer per agent. A session binds one at `session.open` when it holds `environment.bind(<id>)` and the server policy allows that grant. These environments survive sessions and AXP restarts. The protocol cannot remove them.

## Reference-level explanation

### 1. Profile and versioning

| Profile | Version | Contents |
| --- | --- | --- |
| `axp.environment` | `0.1` | The `environment` resource kind, the `environment.*` methods, the §3 grants, the `env.*` guarantees, the §10 state entry and audit events, and the optional member `create` |

- **Optional profile:** a conforming AXP host needs no environment provider, container engine or hypervisor. `axp-core` holds only the provider traits. The `oci` provider is a separate crate.
- **Advertising:** a host advertises `axp.environment` only when it has at least one template or host-managed environment.
- **Optional member `create`:** covers `environment.create` and `environment.remove`. A host that offers only host-managed environments leaves it out. Those methods then fail with `not_implemented`.
- **Resource kind:** `environment` exists only in sessions that negotiate `axp.environment`. Elsewhere, binding one fails with `resource_kind_unsupported`, as for any unknown kind (RFC 0002 §2).
- **Protocol version:** stays `0.2.0`. Every change here is additive under RFC 0002 §1. Earlier rules gain exceptions inside environment-bound sessions only:
  - RFC 0002 §2: delegated resources (§3), `workspace_required` and workspace-relative `cwd` (§5).
  - RFC 0002 §4: the child tier (§4), and the scope of `fs.read_scope` and `fs.write_scope` (§6).
  - RFC 0003 §7: terminal `cwd` and `workspace_required` at terminal open (§5). `proc.tree_teardown` becomes offered, and applies to `proc.spawn` as well as terminal grants (§5).
  - RFC 0003 §3 and §5, RFC 0004 §3 and §4: control attach, `lease.acquire` and takeover gain the `environment_grant_mismatch` failure (§2).
  - RFC 0005 §3: one proxy per environment instead of one per tree, with per-tree passwords (§7).
  - RFC 0005 §5 and §8: `net.connect` is granted under `container` in bound sessions, where RFC 0005 gives `container` no egress backend and `probe_egress(container)` returns `false`. The environment's provider takes the place of the OS confinement (§7).

  None applies to a client that does not bind an environment.
- **`0.1.0` sessions:** cannot negotiate profiles, so they cannot use environments.

### 2. Environment model

An environment is an isolated machine that a provider runs on behalf of the host. It has its own root filesystem, process list and network.

| Field | Meaning |
| --- | --- |
| `environment_id` | Opaque id. A session-created id starts `env_` and is never reused on the host. A host-managed id comes from the config and keeps its value across generations. |
| `generation` | Starts at `1`. A host-managed environment gets a new generation each time it is recreated. |
| `template` | The template it was created from |
| `state` | `creating`, `running`, `failed`, `removing` or `removed` (§9) |
| `owner_session_id` | The session that created it. Absent for a host-managed environment. |
| `host_managed` | `true` for an environment from the server config |
| `tier` | The isolation tier its provider gives. `container` for every provider in this RFC. |
| `grants` | Its access to the host, as `GrantReport` values (RFC 0002 §4) |
| `guarantees` | The `env.*` guarantees that hold for this instance (§6). Empty until instance validation passes. |
| `runs_inside` | The work that runs inside it: `command` and `terminal` in `0.1` (§5) |
| `limits` | `cpus`, `memory_bytes`, `pids`, and `disk_bytes` or `null` when the provider enforces no disk limit |
| `created_at_millis` | Creation time |
| `error` | On `failed` only: an `ErrorDetail` with `details.cause` (§10) |

**Identity:** an environment is identified by (`host_id`, `environment_id`, `generation`). A binding names one generation. RFC 0002 §2 forbids rebinding, so a binding never moves to a new generation.

**Templates:** the host defines what an environment is made of: image, user, limits and provider config (§9). A client names a template and never sees or writes provider config. This is the rule of architecture §7.2: the agent never writes OS-specific policy.

**Access fixed at creation:** an environment's `grants` are set at creation and never change. They hold only these classes:

| Class | Effect inside the environment |
| --- | --- |
| `fs.read(<path>)`, `fs.read($workspace…)` | The host path appears read-only (§5) |
| `fs.write(<path>)`, `fs.write($workspace…)` | The host path appears read-write (§5) |
| `net.connect(…)` | The environment reaches those destinations through the RFC 0005 proxy (§7) |

**Write shares are readable:** a read-write mount is also readable. In AXP, `fs.write` never implies `fs.read`. So each `fs.write(p)` in `environment.create` `capabilities` needs an `fs.read` grant in the same list that covers `p`. Otherwise it fails with `invalid_params`, reason `environment_write_without_read`. Every coverage check then sees the read access explicitly.

Any other class in `environment.create` `capabilities` fails with `invalid_params`, reason `environment_grant_class`.

**The binding invariant:** every process in an environment can use all of the environment's access. So the access of whoever starts a process there must cover the environment's `grants`, using the `permits` rules of the grant grammar. Coverage compares resolved host paths, never `$workspace` tokens. The runtime stores each environment grant with the host path it resolved to at creation. A session's `$workspace…` grants resolve against the session's own bound workspace. A session whose workspace is a different directory from the one the environment shares does not cover it. The invariant is checked at every point where a session gains the power to run or drive a process there:

| Point | Set that must cover the environment's `grants` |
| --- | --- |
| Binding at `session.open` or `session.delegate` | The resulting session's grants |
| `job.start` with a `command` payload | The job's effective grants after `job.start` `capabilities` attenuation |
| `channel.open(terminal)` | The session's grants. A channel has no attenuation. |
| `role=control` attach to a channel whose source runs in the environment | The attaching session's grants |
| `lease.acquire`, in any mode, on such a channel (RFC 0004) | The acquiring session's grants |
| Takeover or hand-off of such a channel's control (RFC 0004 §4) | The grants of the session that gains control |

A miss fails with `forbidden`, reason `environment_grant_mismatch`. `details.uncovered` lists the grants not covered only when the session can observe the environment. Otherwise the error carries no list, so a session never learns the host paths or destinations of an environment it cannot observe. A takeover or hand-off that misses leaves control where it was. `role=observe` attaches are not checked. An observer reads the terminal's output, as RFC 0003 allows, and cannot send input. Without this rule, a session or job reaches host paths and destinations it was never granted. A job cannot narrow its `fs.*` or `net.connect` access below the environment's. A narrower job needs a narrower environment.

**One environment per session:** a session binds at most one `environment`. A second fails with `resource_limit`. A session can also bind a `workspace` together with its environment.

### 3. Grants and authority

Knowing an environment id gives no access. Every operation on an existing environment needs an instance grant or owner authority.

| Grant | Allows | Guarantee | Enforced by |
| --- | --- | --- | --- |
| `environment.create(<template>)` | Creating an environment from that template | `environment.create_gate` | `runtime` |
| `environment.observe(<id>)` | `environment.status`, its `environment.list` entry and its state entry | `environment.observe_gate` | `runtime` |
| `environment.bind(<id>)` | Binding it at `session.open` or `session.delegate`. Includes observe. | `environment.bind_gate` | `runtime` |
| `environment.remove(<id>)` | `environment.remove`. Includes observe. | `environment.remove_gate` | `runtime` |

- **Owner authority:** the session that creates an environment holds observe, bind and remove authority over it for the session's life. It never appears in the session's `grants`. The owner passes it on as instance grants through `session.delegate`.
- **Delegation:** a parent can delegate `environment.observe`, `environment.bind` or `environment.remove` for an id when it holds that grant, a grant that includes it, or owner authority over the id. Anything else fails with `delegation_widens`. `bind` narrows to `observe`, and `remove` narrows to `observe`. No grant implies `create`.
- **No implication between operations:** `create` grants no authority over other environments of the same template. `bind` does not imply `remove`, and `remove` does not imply `bind`.
- **No wildcards:** `<template>` and `<id>` are single tokens `[a-z0-9][a-z0-9._-]{0,62}`. `*` and whitespace fail with `invalid_params`.
- **Host-managed environments:** their grants arrive at `session.open` and are checked against the server's `max_capabilities` ceiling like every grant. The operator limits who binds which computer through that ceiling and through who holds the bootstrap token.
- **Unknown or unobservable ids:** `environment.status`, `environment.remove` and binding fail with `not_found` for an id the session cannot observe, so ids of other trees never leak. An id the session can observe, used for an operation it lacks authority for, fails with `forbidden`.

**Ways to bind:**

| Path | Rule |
| --- | --- |
| `session.open` `resources` | Host-managed environments only. The session's grants include `environment.bind(<id>)`. A session-created id fails with `not_found`. |
| `session.delegate` `resources` | The child's grants include `environment.bind(<id>)`, which the parent can delegate (above). The parent need not be bound to it. This is an **exception to RFC 0002 §2**, which allows only resources bound to the parent. |
| `environment.create` | Creating never binds the new environment to the creating session. A session's resources and tier stay fixed from `session.open`. |

- **State at binding:** the environment must be `running`. A `creating` environment fails with `conflict`, reason `environment_not_ready`. A `failed`, `removing` or `removed` one fails with `resource_unavailable`.
- **Binding invariant:** checked at every binding (§2). On delegation it uses the child's grants after attenuation.
- **Omitted delegation `resources`:** the child inherits the parent's environment binding, as for any resource. The child's grants then include the bind grant or the binding fails, and the invariant is checked again.

### 4. Tier and what runs where

- **Tier of a bound session:** `granted_tier` becomes the environment's `tier`. This is an **exception to RFC 0002 §4**, where a child inherits its parent's tier. It widens nothing: the child's grants stay a subset of the parent's, and the environment's access is a subset of its creator's (§9).
- **Requested tier:** a `session.open` that binds an environment and names a `sandbox_tier` other than the environment's `tier` fails with `invalid_params`, reason `environment_tier_mismatch`. An omitted `sandbox_tier` takes the environment's. `session.delegate` has no tier field. A child bound to an environment gets the environment's tier.

### 5. Work and files inside an environment

**What runs where in a bound session:**

| Work | Runs | Notes |
| --- | --- | --- |
| `command` job | Inside the environment | `proc.spawn` is still required. The binding invariant applies to the job's effective grants (§2). No workspace is required. |
| Terminal channel | Inside the environment | The PTY belongs to the environment. No workspace is required. |
| `code` job | On the host, in WebAssembly | Unchanged. It has no network and no OS process. |
| In-process `capability` job (`tool:*`) | On the host, in the AXP process | Unchanged. It is trusted code and is not confined. |
| Subprocess `capability` job (`tool:*`) | Not run | Fails with `invalid_params`, reason `environment_job_unsupported`. The tool's program is on the host, not in the environment. |

`runs_inside` in the environment report lists exactly the work that runs inside, so a client never mistakes host work for confined work.

**Grant evaluation in a bound session:** `fs.*`, `net.connect`, `proc.spawn`, and, when `axp.terminal` is negotiated, `channel.open(terminal)` and `pty.open` are granted under `container`. `fs.*` reports `enforced_by: provider`, and the others keep their existing enforcer (§6). Today `evaluate_grants` refuses `fs.*` and `net.connect` under `container` with `grant_unenforced`, and terminal grants with `grant_unimplemented`. A bound session changes that. A session with no environment keeps today's refusals.

**`container` without an environment:** `session.open` with `container` and no environment succeeds only when no grant needs an enforcer, as today. A `command` job in such a session fails with `invalid_params`, reason `environment_required`. Terminal grants are refused at `session.open`, as today.

**Workspaces:** RFC 0002 §2 makes `command` jobs fail with `workspace_required` in a session with no workspace, and RFC 0003 does the same for terminals. In a bound session this is an **exception**: the environment is the place the work runs, so neither needs a workspace.

**Filesystem:**

- **Root filesystem:** comes from the template's image. It belongs to the environment. Writes to it never reach a host path outside the provider's storage for that environment.
- **Share resolution:** the runtime opens each share path at `environment.create` without following any symlink (on Linux, `openat2` with `RESOLVE_NO_SYMLINKS` from `/`). A path with a symlink in any component, a missing path, or a path that is not a directory fails with `invalid_params`, reason `environment_share_invalid`, and `details.cause` set to `symlink`, `missing` or `not_directory`. The opened directory pins the identity that instance validation checks (§6). The reserved-path check and creation rule 4 run on this resolved path. Grant matching is lexical, so without this rule a symlink under a granted directory reaches a host path no grant covers.
- **Shared paths:** each `fs.*` grant of the environment appears at the same absolute path inside it. `fs.read` grants are read-only. `fs.write` grants are read-write. Where an `fs.read` and an `fs.write` grant overlap, the write grant decides for its subtree.
- **Share properties:** every share is non-recursive, `nodev` and `nosuid`. A host mount below a shared path is not visible. Its mount point shows the parent filesystem's own directory, never the mounted content. A device node in a share cannot be opened as a device.
- **Shares are data paths:** a host process that reads a shared path receives what the environment writes there. No guarantee covers that channel. Clients share only what the task needs.
- **Server-chosen workspace:** when the creator's workspace is a server-chosen default (RFC 0002 §2), `$workspace…` grants appear under `/workspace`. AXP never puts the host path on the wire. A process inside can read the mount source from `/proc/self/mountinfo`, so the path is not secret from the environment. An explicit workspace appears at its own path, like any other grant.
- **Reserved paths:** a grant whose path is, or contains, one of `/`, `/axp`, `/bin`, `/dev`, `/etc`, `/lib`, `/lib32`, `/lib64`, `/proc`, `/run`, `/sbin`, `/sys`, `/tmp`, `/usr`, `/var` or `/workspace` fails with `invalid_params`, reason `environment_path_reserved`. Paths below them, such as `/var/data`, are allowed, except anywhere below `/axp`, `/dev`, `/proc` or `/sys`, which fail the same way. The one exception is the provider's own `/workspace` mapping of a server-chosen workspace above. It is not a grant path.
- **Working directory:** in a bound session, the `cwd` of a `command` job and of `channel.open(terminal)` is not workspace-relative, unlike RFC 0002 and RFC 0003 §7. An absolute `cwd` names a path inside the environment. A relative `cwd` resolves against the default working directory. The default is the bound workspace's path inside the environment when the environment shares that workspace, or else the template's `workdir`. The tree's first process changes to the directory after it switches to the tree's UID, before `exec` (§8.2). When that fails, the job or channel open fails with `invalid_params`, reason `environment_cwd_invalid`. A terminal `cwd` of `$workspace` or `$workspace/<rel>` still works when a workspace is bound and shared. The host filesystem is never consulted.

**Process trees:**

- **One tree per job or terminal:** the provider starts each `command` job and each terminal as its own process tree.
- **Tree end:** a tree ends when its first process exits. The provider reports that process's exit code or signal as the job's or channel's exit status, then kills the rest of the tree.
- **Complete cleanup:** when a tree ends, is cancelled, or its session ends, the provider kills every process in it. That includes processes that left the tree's process group, started a new session, or were orphaned by a double fork. The provider uses a containment boundary the tree cannot leave, such as a PID namespace, a cgroup or a VM. No process survives its tree.
- **Teardown guarantee:** in a bound session, terminal grants report `proc.tree_teardown` as well as `terminal.group_teardown` (RFC 0003 §7), and `proc.spawn` reports `proc.tree_teardown` for `command` jobs. Each needs the provider's cleanup to pass its conformance cases.
- **Session end:** when a bound session ends, the provider kills that session's trees. Other sessions' trees in the environment keep running.

### 6. Guarantees and validation

**Grant guarantees** in a bound session amend RFC 0002 §4. `fs.read_scope` and `fs.write_scope` cover **host paths** only: processes read and write no host path outside the environment's grants. The environment's own root filesystem is not a host path, and processes read and write it freely. A client that needs every write confined to granted paths does not bind an environment. The provider enforces `fs.*`. The runtime's proxy makes every egress decision, so `net.connect` stays `enforced_by: runtime` as in RFC 0005 §6. The provider's confinement is its precondition.

| Grant | `enforced_by` | Guarantee | Meaning inside an environment |
| --- | --- | --- | --- |
| `fs.read(…)` | `provider` | `fs.read_scope` | Processes in the environment read no host path outside the environment's `fs.*` grants and the provider's own directory |
| `fs.write(…)` | `provider` | `fs.write_scope` | Processes in the environment write no host path outside its `fs.write` grants |
| `net.connect(…)` | `runtime` | `net.egress_scope` | As RFC 0005 §6, for the environment as a whole (§7) |

A session grant wider than the environment's access, such as `fs.read(/data)` when the environment shares only `/data/in`, keeps its guarantee. Processes in the environment reach less.

**Environment guarantees** describe an environment instance, not a grant:

| Guarantee | Property | Precondition |
| --- | --- | --- |
| `env.process_isolation` | Processes in the environment cannot see, signal or trace host processes or processes of other environments. | — |
| `env.host_fs_scope` | Processes in the environment see no host file other than its shares (§5) and the provider's own directory. Shares hold their §5 properties. | — |
| `env.host_ipc_none` | Processes in the environment cannot connect to any host socket, Unix or abstract, in shares or elsewhere. FIFOs and files in shares are data paths, not covered (§5). Two provider endpoints are excepted, because each enforces its own access: the control channel accepts only the authenticated agent, and the egress proxy applies the environment's `net.connect` grants with per-tree passwords (§7, §8). | The provider blocks every other host socket reachable through shares. |
| `env.network_none` | The environment has no network interface other than loopback, and no proxy. | No `net.connect` grant, and `env.host_ipc_none` holds. A host socket in a share can broker connections, so the interface check alone is never enough. |

**Validation stages:** a guarantee is reported only when every stage that applies to it passes.

| Stage | When | Checks |
| --- | --- | --- |
| Provider qualification | Before release, in CI | The provider passes every conformance case for the guarantee (RFC 0002 §4). |
| Template probe | First use of a template, cached | Engine, image and template config. A failed probe hides the template. |
| Instance validation | Every creation and every adoption, before `running` | The instance's real shares, share properties, interfaces, process view and process privileges. |
| Runtime enforcement | While `running` | The provider's own checks, defined per provider (§8.2). Loss of the provider's control, or a failed check, moves the environment to `failed` (§9). |

- **No workload before validation:** an environment is bindable only in `running`, and it reaches `running` only after instance validation passes. No client process runs in an environment that has not passed it.
- **Grant guarantees too:** the `guarantees` of each entry in the environment's `grants` also stay empty until instance validation passes. A host socket reachable through a share defeats `fs.*_scope` and `net.egress_scope` as well, so a provider that cannot block such sockets reports none of these for an environment with shares.
- **Instance guarantees:** `guarantees` in the report is the set the template offers, minus every guarantee whose precondition does not hold. A failed instance check never drops a guarantee quietly: it moves the environment to `failed` with `details.cause: environment_validation_failed` and `details.check` naming the check. An environment that runs always holds every property its provider's checks test.
- **Path identity:** the runtime records each shared path's identity when it accepts `environment.create`. Instance validation compares it with what the provider sees at the mount point. A path swapped for a symlink between the check and the mount fails here. How identity is compared is provider-defined (§8).
- **Report:** `environment.create`, `environment.status` and `environment.list` carry the instance `guarantees`. Templates report what an environment of that template gets with no `fs.*` and no `net.connect` grant.
- **`required_guarantees` on `session.open`:** an `env.*` name holds when the session binds an environment that reports it. `session.delegate` has no `required_guarantees` field. A client that delegates reads the environment's report from `environment.status` first. With no bound environment it fails with `guarantee_unavailable`. RFC 0002's "every grant in the class" rule applies to grant guarantees only.
- **`required_guarantees` on `environment.create`:** checked against the template and the requested `capabilities` before anything starts. A miss fails with `guarantee_unavailable`. When instance validation later drops a required guarantee, the environment moves to `failed` with `details.cause: environment_validation_failed`.

### 7. Network inside an environment

- **No grant:** the environment has only loopback. With `env.host_ipc_none` it reports `env.network_none`.
- **With `net.connect` grants:** the runtime runs one RFC 0005 proxy for the environment, with the environment's `net.connect` grants. Its decision order, address-class checks, limits and denials are those of RFC 0005 §3 and §7, with "tree" read as "environment".
- **How processes reach the proxy:** each provider gives processes in the environment a proxy endpoint at `127.0.0.1:3128` that leads only to the runtime's proxy. The proxy parses every request itself. A provider's relay never makes a decision. §8 gives the `oci` relay.
- **Environment variables:** every process tree the runtime starts in the environment gets the RFC 0005 §4 variables, with port `3128`.
- **Per-tree credentials:** each tree gets its own proxy password. The proxy records each tree's `egress_denied` and `egress_summary` events (RFC 0005 §9) in the audit log of the session that started the tree. Each tree has its own PID namespace, so no tree reads another's variables through `/proc`. A tree can still hand its password to another through a shared file, so attribution is best effort. The security boundary is the environment's `net.connect` grants, never the password.
- **DNS:** the environment has no resolver config, as in RFC 0005 §5. Names resolve in the proxy only.

### 8. Providers

#### 8.1 Provider contract

The contract in `axp-core` uses streams and handles, never host descriptors or inode numbers. A local container, a microVM over vsock, a remote VM over the network and a cloud API implement the same traits.

```rust
#[async_trait]
pub trait EnvironmentProvider: Send + Sync + 'static {
    /// Provider id used by templates, for example `oci`.
    fn id(&self) -> &str;
    /// Template probe (§6). The runtime caches the result.
    async fn probe(&self, template: &EnvironmentTemplate) -> ProbeReport;
    /// Create and start an environment, then run instance validation.
    /// No client process runs in it before this returns `Ok`.
    async fn create(&self, spec: EnvironmentSpec) -> Result<Box<dyn EnvironmentHandle>>;
    /// After a restart: this host's environments that still exist.
    async fn existing(&self, host_id: &str) -> Result<Vec<EnvironmentRecord>>;
    /// Take exclusive control of an existing environment and run instance validation again.
    async fn adopt(&self, record: &EnvironmentRecord) -> Result<Box<dyn EnvironmentHandle>>;
}

#[async_trait]
pub trait EnvironmentHandle: Send + Sync + 'static {
    /// Instance validation result: checks run and guarantees that hold.
    fn validation(&self) -> &InstanceValidation;
    /// Start one process tree.
    async fn spawn(&self, spec: EnvironmentExec) -> Result<Box<dyn EnvironmentProcess>>;
    /// Resolves when the provider loses the environment.
    async fn lost(&self) -> EnvironmentLoss;
    /// Stop every process and delete the environment. Idempotent.
    async fn remove(&self) -> Result<()>;
}

#[async_trait]
pub trait EnvironmentProcess: Send + 'static {
    /// Input stream. `None` when the job has no stdin.
    fn input(&mut self) -> Option<Pin<Box<dyn AsyncWrite + Send>>>;
    /// Separate stdout and stderr streams, or one terminal stream.
    fn output(&mut self) -> ProcessOutput;
    async fn resize(&self, size: TerminalSize) -> Result<()>;
    /// Portable signals: interrupt, terminate, hangup, quit, kill.
    async fn signal(&self, signal: ProcessSignal) -> Result<()>;
    /// Kill every process of the tree (§5). Idempotent.
    async fn kill_tree(&self) -> Result<()>;
    async fn wait(&mut self) -> Result<ExitStatus>;
}
```

- **Shares:** `EnvironmentSpec` carries each share as a host path plus an opaque identity token from the runtime. `InstanceValidation` reports, per share, whether the provider confirmed the identity. Each provider defines how: device and inode for `oci`, a file-handle check for a virtiofs microVM, a content root id for a remote provider.
- **Reuse:** the job log, cancellation and terminal code consume these streams. A provider can carry them over descriptors, vsock or network connections.

#### 8.2 The `oci` reference provider (Linux)

`oci` runs each environment as a container through rootless Podman 4.3 or later.

| Setting | Value |
| --- | --- |
| Engine | Rootless `podman`. The probe fails for a rootful engine. A rootful engine gives root on the host to anyone who escapes a container or reaches the engine socket, and makes the agent's capabilities below host capabilities. |
| User mapping | `--userns=keep-id:uid=<uid>,gid=<gid>` with the template `user`. The AXP user maps to the tree UID, so `fs.write` shares are writable by trees. Container root maps to a subordinate UID that owns no host file. |
| Root filesystem | `rootfs: read-only` maps to `--read-only` with Podman's default writable tmpfs on `/tmp`, `/run`, `/var/tmp` and `/dev/shm`. `rootfs: writable` adds no flag. |
| Pull | `--pull=never` or `--pull=missing`, from the template |
| Image | Pinned by digest (`…@sha256:<digest>`) unless the template sets `allow_mutable_image: true` |
| Network | `--network none` |
| Privileges | `--cap-drop ALL --cap-add SYS_ADMIN,SETUID,SETGID,KILL,SETPCAP`, `--security-opt no-new-privileges`. Only the agent and the spawner hold these capabilities, inside the container's user namespace. Each per-tree init keeps `CAP_KILL` alone. Trees hold none (below). |
| Container seccomp | Podman's default profile, plus three rules: `socket(AF_VSOCK)` fails with `EPERM`, `clone` and `unshare` with `CLONE_NEWUSER` in their flags fail with `EPERM`, and every `clone3` fails with `ENOSYS`. seccomp cannot read `clone3` flags, which sit in a struct, so `ENOSYS` makes the C library fall back to `clone`. The agent creates per-tree inits with `clone`. A VM host, WSL2 included, can reach its hypervisor over vsock even with `--network none`. |
| Namespaces | Private PID, IPC, UTS and network namespaces, and the rootless user namespace |
| `/proc` masks | `--security-opt unmask=/proc/*`. Each per-tree init masks the same paths again in its own `/proc` (below). |
| Devices | Only the engine defaults: `/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/tty`, `/dev/pts` |
| Limits | `--pids-limit`, `--memory`, `--cpus`, which need the `pids`, `memory` and `cpu` cgroup v2 controllers delegated to the AXP user. `disk_bytes` through the storage driver's size option. The probe fails when a limit the template sets cannot be enforced. |
| Shares | One non-recursive bind mount per shared path, `nodev,nosuid`, `ro` for read grants |
| Provider directory | `/axp`, read-only. Its host source is a directory used for nothing else, holding only the agent binary, `control.sock`, and `egress.sock` when the environment has a proxy. The runtime's state directory, the agent key and the lock live elsewhere, under a parent with mode `0700`, never mounted. Under `keep-id`, host files of the AXP user appear as the tree UID's, so no file mode inside `/axp` protects a secret. Both sockets have mode `0666`. The agent runs as a UID that owns neither, and access to each comes from its own authentication: the HMAC handshake for `control.sock`, the per-tree proxy password for `egress.sock`. |
| Entrypoint | `/axp/bin/axp-env-agent`, with `--user 0:0`. `keep-id` otherwise starts the container as the tree UID. Container UID 0 maps to a subordinate host UID. |
| Labels | `axp.host_id`, `axp.environment_id`, `axp.generation`, `axp.config_hash` (template and grants), `axp.owner` (`session` or `host`) |

**Environment agent (`axp-env-agent`):** a static binary that runs as PID 1 in the container. It is trusted provider code, never a client process.

- **First connection:** the runtime listens on `control.sock` before the container starts. The agent connects as the first process in the container. At that moment no other process exists in it. The runtime also checks the peer's PID with `SO_PEERCRED` against the container's PID 1 that the engine reports, and drops any other peer. Over this connection the runtime sends a fresh 32-byte agent key. The agent keeps the key in memory only. The runtime stores it in its state directory with mode `0600`.
- **Direction:** the runtime always listens on `control.sock`. The agent always connects. The agent holds at most one authenticated connection, and connects again only after it closes.
- **Later connections:** the listener stays open for reconnection after a restart. Every later connection authenticates both sides with HMAC-SHA256 keyed by the agent key:
  1. The runtime sends a 32-byte random `nonce_r`.
  2. The agent sends a 32-byte random `nonce_a` and `HMAC(key, "axp-env agent" ‖ environment_id ‖ generation ‖ nonce_r ‖ nonce_a)`.
  3. The runtime checks it in constant time, then sends `HMAC(key, "axp-env runtime" ‖ environment_id ‖ generation ‖ nonce_a ‖ nonce_r)`.
  4. The agent checks it in constant time. Each side drops the connection on a mismatch.

  A connection that fails, or sends nothing for 5 seconds, is closed. The runtime keeps at most 4 unauthenticated connections per environment and closes any more at once. It accepts one authenticated connection per environment and closes later ones.
- **Exclusive control:** the runtime holds an exclusive lock on the environment's state directory while it controls the environment. A second runtime fails to adopt it.
- **Persisted state:** the state directory holds the agent key, the generation counter, the resolved grants and each share's identity record. Adoption compares against these records, never against a fresh resolution. A host-managed environment's generation counter only increases, across lost containers and restarts.
- **Spawner:** at start the agent forks one spawner process. On Linux 7.1 or later the spawner applies a Landlock ruleset that handles only `LANDLOCK_ACCESS_FS_RESOLVE_UNIX` and grants nothing. Filesystem access needs no Landlock rule, because the mounts already define it. Every tree descends from the spawner, so all trees share one Landlock domain: Unix sockets between trees of one environment work, and sockets created outside the domain do not. The agent stays outside the domain, so it reaches both `/axp` sockets. The agent asks the spawner for each tree over a socketpair.
- **Spawning:** for each tree the spawner creates a per-tree init with `clone(CLONE_NEWPID | CLONE_NEWNS)`. Every process of the tree lives in that PID namespace. A process cannot leave a PID namespace. The steps, in order:
  1. The init mounts a fresh `/proc` in its new mount namespace, then masks the same `/proc` paths Podman masks by default, by bind-mounting `/dev/null` or an empty read-only directory over each. The kernel refuses a new `/proc` mount while masks cover the container's `/proc`, so the container runs with `--security-opt unmask=/proc/*`. Only the agent and the spawner see the unmasked `/proc`.
  2. The init mounts a private `devpts` instance (`newinstance,ptmxmode=0666,mode=0620`) on `/dev/pts` and bind-mounts its `ptmx` over `/dev/ptmx`. No tree can open another tree's terminal.
  3. The init forks the tree's first process. That child still holds the init's capabilities. It calls `setsid`, then drops every capability from its bounding set.
  4. The child calls `setgroups`, `setgid` and `setuid` with the template's `user`. `setuid` from UID 0 clears its effective, permitted and ambient sets. The child then clears its inheritable set with `capset`.
  5. For a terminal tree, the child opens `/dev/ptmx`, so the PTY belongs to the tree's UID. It makes the slave its controlling terminal with `TIOCSCTTY` and sends the master to the agent over an inherited socketpair.
  6. The child changes to the working directory (§5). When that fails, it reports `environment_cwd_invalid` to the agent and exits without `exec`.
  7. The child closes every descriptor except its stdio, including the PTY master after sending it and the socketpair end after its last report. On Linux it uses `close_range(3, ~0U, 0)`. No descriptor of the agent, the spawner or the init reaches the tree.
  8. The child sets `no_new_privs`, applies the tree seccomp filter (below), and calls `exec`.
  9. The init drops every capability except `CAP_KILL` and stays UID 0 inside the container. It needs `CAP_KILL` to signal the tree, which runs as another UID. The tree cannot signal the init for the same reason. It reaps every process of the tree. When the first process exits, the init reports its exit code or signal to the agent over its socketpair, then exits. Its exit makes the kernel kill every remaining process of the tree (§5).
- **Descriptors at fork:** the spawner and each init create children with `clone` and no `exec`, so each child closes every descriptor it does not need right after the fork. The agent marks its own descriptors close-on-exec. The agent's control connection, the relay sockets and other trees' socketpairs never reach a spawner child.
- **Signals:** a terminal `signal` frame (RFC 0003 §7) or a job cancel reaches the agent, which asks the tree's init over its socketpair. The init sends the signal to the first process's process group, which it knows in its own PID namespace.
- **Killing a tree:** the agent sends `SIGKILL` to the tree's init. The spawner reports each init's PID in the agent's PID namespace. The kernel then kills every process in the namespace at once. The tree cannot block this: its processes run as a different UID with no capabilities, so they cannot signal the init or the agent. If the init dies for any other reason, the kernel kills the namespace the same way.
- **Tree seccomp filter:** an environment variant of the RFC 0005 §5 filter. The environment's own network namespace carries the network policy, so the filter does not block TCP. Loopback works for every tree, so a database or test server inside the environment works with or without `net.connect`.

  | Rule | Every tree |
  | --- | --- |
  | `AF_INET`, `AF_INET6` | Allowed |
  | `AF_NETLINK` | Allowed for `NETLINK_ROUTE` only. Other protocols fail with `EPERM`. |
  | `AF_UNIX` | See the table below |
  | Every other family, `AF_VSOCK` and `AF_PACKET` included | `EPERM` |
  | `clone` and `unshare` with any `CLONE_NEW*` flag | `EPERM` |
  | `clone3` | `ENOSYS` |

- **Unix sockets and host sockets in shares:** the spawner's Landlock domain (above) stops a tree from connecting to a Unix socket created outside it. That covers host sockets in shares and both `/axp` sockets. Sockets created by any tree of the environment stay reachable from every other tree.

  | Kernel | Environment with `fs.*` shares | Environment without shares |
  | --- | --- | --- |
  | Linux 7.1 or later | Landlock applied. `AF_UNIX` allowed between trees. Host and `/axp` sockets fail with `EACCES`. | Landlock applied. `AF_UNIX` allowed between trees. `/axp` sockets fail with `EACCES`. |
  | Older | `socket(AF_UNIX)` and `socketpair(AF_UNIX)` fail with `EPERM` | `AF_UNIX` allowed. A tree can reach only the two `/axp` sockets, which enforce their own access. |

  The `net.connect` grants do not change either table. Every `env.*` and grant guarantee holds in every cell.
- **Proxy relay:** the agent listens on `127.0.0.1:3128` and relays each TCP connection byte for byte to `/axp/egress.sock`, where the runtime's proxy listens.
- **Descriptors:** for each tree the agent creates the pipes, or receives the PTY master from the tree's first process (step 5), and passes the host-side ends to the runtime with `SCM_RIGHTS`. Output never passes through the agent. The `oci` provider wraps the descriptors as §8.1 streams.
- **Control frames:** length-prefixed JSON with a request id and a version check in the first frame. The runtime accepts descriptors only in the reply to a spawn it requested, exactly the count it expects, of the type it expects (pipe or PTY master). Anything else, or any malformed frame, closes the descriptors and moves the environment to `failed` with `details.cause: environment_agent_protocol`. The format is internal to `oci` and not part of the AXP protocol.
- **Control loss:** when the authenticated connection drops, the agent kills every tree and waits for an authenticated reconnection. The sessions that owned the trees cannot outlive the runtime on a non-durable host, so the trees cannot either.
- **Instance validation:** before the runtime marks the environment `running`, the agent reports and the runtime checks:
  1. The device and inode at each share's mount point match the runtime's record.
  2. Each share's mount flags: `ro` where required, `nodev` and `nosuid`. No mount sits below a share except the environment's own nested shares.
  3. `lo` is the only interface, and a TCP connect to `192.0.2.1:9` fails with `ENETUNREACH`.
  4. The agent is PID 1 in its `/proc`, and its PID namespace (`/proc/1/ns/pid`) differs from the runtime's.
  5. A marker file that the runtime creates on the host, outside every share, is absent at the same path inside.
  6. A test tree holds no capabilities, has `no_new_privs` set, runs in its own PID namespace, and cannot read the masked `/proc` paths.
  7. A test tree cannot create `AF_VSOCK`, `AF_PACKET` or `NETLINK_AUDIT` sockets, and `unshare(CLONE_NEWUSER)` fails.
  8. With shares: a test tree cannot connect to a Unix socket that the runtime binds inside a share, by Landlock on Linux 7.1 or later and by the `AF_UNIX` block before it.
  9. A test tree that starts a `setsid` daemon leaves no process behind when the tree is killed.
  10. A test tree holds no open descriptor other than 0, 1 and 2, apart from the one it opens to list `/proc/self/fd`.

  Runtime enforcement for `oci`: the agent sends a heartbeat every 10 seconds, and three missed heartbeats mean `environment_lost`. The runtime repeats checks 1 and 2 every 60 seconds.

**Adoption after a restart:** `adopt` runs for each host-managed environment whose labels match its id and `axp.config_hash`:

1. Take the state-directory lock.
2. Read the stored agent key, listen on `control.sock`, and wait up to 30 seconds for the agent to reconnect and authenticate.
3. Have the agent kill every remaining tree.
4. Run instance validation again.
5. Start a new proxy and `egress.sock` when the environment has `net.connect` grants. Trees started later get new credentials.

On success the environment is `running` with the same generation. The outcomes otherwise:

| Case | Host-managed environment | Session-created environment (durable host only) |
| --- | --- | --- |
| Step 1 fails: another runtime holds the lock | The container is untouched. The environment is `failed`, `details.cause: environment_adopt_failed`. The runtime retries adoption with the §9 backoff and never recreates it while the lock is held. Sessions cannot bind it meanwhile. | The container is untouched. The environment is `failed` and never recreated. |
| A later step fails | The container is removed and the environment recreated with a new generation. An old binding fails closed. | The container is removed. The environment ends `failed`, then is released. It is never recreated. |
| `axp.config_hash` does not match | Removed and recreated with a new generation | Removed. The environment ends `failed` and is never adopted, so it never runs under a ceiling the operator changed. |

**Other platforms:** in `0.1`, the `oci` probe fails on macOS and Windows. Podman runs containers there inside a VM, and the share identity check does not hold across the VM's file sharing. A later provider covers them.

### 9. Templates, policy, lifecycle and limits

**Template fields** (server config):

| Field | Default | Meaning |
| --- | --- | --- |
| `name` | — | Token `[a-z0-9][a-z0-9._-]{0,62}` |
| `description` | `""` | Shown in `environment.list` |
| `provider` | — | Provider id, such as `oci` |
| `image` | — | Provider-specific image reference. The image's architecture must match the host. |
| `allow_mutable_image` | `false` | `oci` only |
| `pull` | `never` | `never` or `missing`. `never` needs the image present at probe time. |
| `user` | `1000:1000` | UID and GID that process trees run as inside the environment. UID `0` fails, because trees must not share the agent's UID. |
| `workdir` | `/` | Default working directory with no workspace |
| `rootfs` | `writable` | `writable` or `read-only` |
| `cpus` | `2` | CPU limit |
| `memory_bytes` | `4294967296` | Memory limit |
| `pids` | `1024` | Process limit |
| `disk_bytes` | `null` | Root filesystem limit. When set and the provider cannot enforce it, the probe fails. |
| `max_capabilities` | `[]` | Ceiling on environment `grants`. A grant outside it fails with `forbidden`, reason `environment_policy_denied`. |
| `create_timeout_ms` | `120000` | Longest time in `creating` |

**Host-managed environments** come from the same config as `{ id, template, capabilities }`. The runtime creates them at startup and keeps them across sessions. Their `capabilities` use absolute paths only, never `$workspace`. The same checks as `environment.create` apply: allowed classes, reserved paths, share resolution, and `fs.read` with every `fs.write`. A host-managed environment that fails one is not started, and the runtime logs the reason. An `id` cannot start with `env_`.

**Creation rules for `environment.create`:**

1. The session holds `environment.create(<template>)`.
2. The template exists and its probe passed. Otherwise `environment_template_unknown` or `environment_backend_unavailable`.
3. Each requested grant is in an allowed class (§2) and has no reserved path (§5).
4. The session's own grants cover each requested grant (`permits`). Otherwise `delegation_widens`, with `details.uncovered`. Creating an environment is attenuation, like delegation.
5. The template's `max_capabilities` covers each requested grant.
6. `required_guarantees` hold for the template and the request (§6).
7. The limits below have room.

- **Idempotency:** `idempotency_key` follows the `job.start` rules (RFC 0002 §5), scoped to the session. The fingerprint covers `template`, `capabilities` and `required_guarantees`.
- **Template listing:** `environment.list` returns `name`, `description`, `tier`, `guarantees` and `max_capabilities` for each template whose probe passed and for which the session holds `environment.create(<name>)`. Without the optional member `create`, the list is empty. `environments` holds every environment the session owns or holds an instance grant for.

**Lifecycle:** each environment changes state through one atomic transition at a time.

| From | Event | To |
| --- | --- | --- |
| — | `environment.create` accepted | `creating` |
| `creating` | Start and instance validation pass | `running` |
| `creating` | Start or validation fails, or `create_timeout_ms` passes | `failed` |
| `creating` | `environment.remove`, or the owner session ends | `removing`. Creation stops. |
| `running` | `environment.remove`, or the owner session ends | `removing` |
| `running` | Provider loses the environment, or runtime enforcement fails | `failed`, `details.cause: environment_lost`, or `environment_validation_failed` with `details.check` |
| `removing` | Provider finished removal | `removed` |
| `removing` | Provider removal fails | Stays `removing`. The runtime retries every 30 seconds and logs each error. |
| `failed` | Host-managed only, cause other than `environment_adopt_failed`: 30 seconds pass, doubling after each failure up to 10 minutes | `creating`, with a new generation |
| `failed` | Host-managed, cause `environment_adopt_failed`: the same backoff passes and adoption succeeds | `running`, same generation |

- **Effects of `removing`:** running jobs in the environment end `killed`. Its terminal channels close with `revoked`. Sessions bound to it stay open. Their later jobs and terminals fail with `resource_unavailable`.
- **Effects of `failed`:** running jobs end `interrupted`, because their outcome is unknown. Terminal channels close with `error`. Sessions bound to it stay open. Their later jobs and terminals fail with `resource_unavailable`. The runtime releases whatever the provider started in the background, retrying every 30 seconds until done.
- **Quota:** an environment counts against every §9 limit until the provider has released it, whatever its state.
- **`environment.remove` idempotency:** on `removing`, `removed` or `failed`, it returns the current report and changes nothing. A retry after a lost response is safe.
- **`environment.status` `wait_ms`:** waits up to `wait_ms`, at most 60000, for the state to leave `creating` or `removing`, like `job.status`.
- **Ended environments:** `environment.status` answers for a `removed` or `failed` environment for 10 minutes after it ends. Later it fails with `not_found`.
- **Restart, `lifecycle.durable: false`:** owner sessions are gone, so at startup the runtime removes every session-created environment with its `host_id` label. It first takes each environment's state-directory lock. It skips a container whose lock another runtime holds, because two AXP processes of one user can share a `host_id`. Host-managed environments are adopted or recreated (§8.2).
- **Restart, `lifecycle.durable: true`:** a session-created environment whose owner session is restored is adopted like a host-managed one, with the same generation. Its running trees are killed, as RFC 0002 §5 makes their jobs `interrupted`. An environment whose owner session is not restored is removed.

**`ServerPolicy` fields:**

| Field | Default | Meaning |
| --- | --- | --- |
| `environment_templates` | `[]` | Templates as above |
| `host_environments` | `[]` | Host-managed environments |
| `max_environments` | `16` | Session-created environments on the host that the provider has not released |
| `max_environments_per_root_session` | `4` | The same, owned anywhere in one delegation tree |
| `max_environment_cpus_total` | `16` | Sum of `cpus` over every counted environment, host-managed ones included |
| `max_environment_memory_bytes_total` | `34359738368` | Sum of `memory_bytes`, the same way |
| `max_environment_disk_bytes_total` | `null` | Sum of `disk_bytes`, the same way. `null` means no host-wide disk limit. |
| `environment_create_rate_per_minute` | `10` | Accepted `environment.create` calls per root session tree, as a token bucket with a burst of the same size |

Over any of them, `environment.create` fails with `resource_limit`, and `details.limit` names the field. A host-managed environment that does not fit at startup fails to start and is logged.

### 10. State, audit and errors

**State entry:** when the session also negotiates `axp.state`, the host publishes each environment the session can observe at:

```text
state://environment/<environment_id>
```

The value is the `environment.status` report. Every state transition writes a new revision, and `state.subscribe` reports it. Every state method hides entries the session cannot observe.

**Audit events:**

| `event` | Log | Extra fields |
| --- | --- | --- |
| `environment_created` | Owner session | `environment_id`, `generation`, `template` |
| `environment_failed` | Owner session | `environment_id`, `generation`, `cause` |
| `environment_removed` | Owner session, and the removing session when it differs | `environment_id`, `generation`, `reason` (`client`, `owner_ended` or `host`), `by_session_id` when `client` |
| `environment_denied` | Requesting session | `operation` (`create`, `bind`, `observe` or `remove`), `template` or `environment_id`, `reason` |

- **Host-managed environments:** their lifecycle events go to the host log. Denials of operations on them still go to the requesting session's log.
- **`cause` values:** `environment_start_failed`, `environment_create_timeout`, `environment_validation_failed`, `environment_agent_protocol`, `environment_lost`, `environment_adopt_failed`.
- **Older clients:** parse these events as `Unknown` (RFC 0005 §9).

**Error reasons:**

| Reason | JSON-RPC code | Kind |
| --- | --- | --- |
| `environment_template_unknown` | `-32602` (`INVALID_PARAMS`) | `invalid_params` |
| `environment_grant_class` | `-32602` (`INVALID_PARAMS`) | `invalid_params` |
| `environment_path_reserved` | `-32602` (`INVALID_PARAMS`) | `invalid_params` |
| `environment_share_invalid` | `-32602` (`INVALID_PARAMS`) | `invalid_params` |
| `environment_write_without_read` | `-32602` (`INVALID_PARAMS`) | `invalid_params` |
| `environment_cwd_invalid` | `-32602` (`INVALID_PARAMS`) | `invalid_params` |
| `environment_tier_mismatch` | `-32602` (`INVALID_PARAMS`) | `invalid_params` |
| `environment_required` | `-32602` (`INVALID_PARAMS`) | `invalid_params` |
| `environment_job_unsupported` | `-32602` (`INVALID_PARAMS`) | `invalid_params` |
| `environment_grant_mismatch` | `-32002` (`DENIED`) | `forbidden` |
| `environment_policy_denied` | `-32002` (`DENIED`) | `forbidden` |
| `environment_host_managed` | `-32002` (`DENIED`) | `forbidden` |
| `environment_backend_unavailable` | `-32002` (`DENIED`) | `forbidden` |
| `environment_not_ready` | `-32005` (`CONFLICT`) | `conflict` |

- **`environment_host_managed`:** `environment.remove` on a host-managed environment, whatever the session's grants.
- **Reused reasons:** `not_implemented`, `not_found`, `resource_unavailable`, `resource_limit`, `delegation_widens`, `guarantee_unavailable`, `idempotency_conflict`.

### 11. Rust crate impact

| Crate | Change |
| --- | --- |
| `axp-proto` | `PROFILE_ENVIRONMENT`. `environment.*` request and response types, `EnvironmentState`, `EnvironmentTemplateInfo`, `EnvironmentLimits`. Four `SessionAuditEventKind` variants. `rkyv` derives as for other session types. |
| `axp-core` | New `environment/` module: the §8.1 traits, the registry, owner authority, the binding invariant at every §2 point (including channel attach, lease and takeover), templates, lifecycle and limits, the restart sweep, the state entry. Four `RuntimeCapability` variants. The `command` and terminal spawn paths consume `EnvironmentProcess` streams. The egress proxy gains a Unix-socket listener and per-tree credentials on one shared proxy. `grant_matches_guarantee` offers `proc.tree_teardown` in bound sessions. `evaluate_grants` takes the bound environment and grants `fs.*` (`enforced_by: provider`), `net.connect`, `proc.spawn` and terminal grants under `container`. The `command` path skips `workspace_required` and host `cwd` resolution in bound sessions. No engine dependency. |
| `axp-env-oci` | New crate: the `oci` provider. Engine CLI, mounts, labels, agent key, lock, probe, instance validation, adoption. |
| `axp-env-agent` | New crate: the static agent binary. Linux only. |
| `axp-transport` | `ServerPolicy` fields, `environment.*` handlers, binding checks in `session.open` and `session.delegate`, the error mappings. |
| `axp-cli` | `axp serve --env-config <path>` reads templates and host-managed environments from a JSON file. The `oci` provider is behind the cargo feature `env-oci`. A host without templates runs no engine command. |
| `axp-sandbox` | Exports the Landlock and seccomp builders the agent uses, with the environment tree filter of §8.2 as a new variant. `SandboxPolicy::apply` for `Container` keeps returning `Unavailable`. Environment sessions never reach it. |

## Conformance

Each isolation case runs for every template whose probe passes, on the `oci` provider with rootless Podman in CI. A provider qualifies for a guarantee only when it passes every case for that guarantee.

**Authorization:**

| Case | Expected |
| --- | --- |
| `session.open` without `axp.environment`, binding an environment | `resource_kind_unsupported` |
| `session.open` binding a host-managed environment without `environment.bind(<id>)` | `not_found` |
| `session.open` binding a host-managed environment with the bind grant, grants cover it | Granted, `granted_tier: container` |
| `session.open` with `environment.bind(<id>)` outside `max_capabilities` | Refused by the policy ceiling |
| `session.open` binding a session-created environment | `not_found` |
| `environment.status` on an id the session holds no authority over | `not_found` |
| Owner delegates `environment.bind(<id>)` for its own environment | Granted |
| Session holding only `environment.observe(<id>)` delegates `environment.bind(<id>)` | `delegation_widens` |
| Session holding `environment.create(dev)` removes another tree's `dev` environment | `not_found` |
| Child holding `environment.bind(<id>)` calls `environment.remove` | `forbidden`. The environment is unchanged. |
| `environment.remove(*)` or `environment.bind(*)` | `invalid_params` |
| `environment.remove` on a host-managed environment with `environment.remove(<id>)` | `environment_host_managed` |

**Binding invariant and grants:**

| Case | Expected |
| --- | --- |
| Binding with grants that miss one share | `environment_grant_mismatch`, `details.uncovered` names it |
| Binding two environments | `resource_limit` |
| Binding a `creating` environment | `environment_not_ready` |
| `session.delegate` that narrows `fs.write` below the environment's access | `environment_grant_mismatch` |
| `command` job whose `capabilities` narrow `fs.write(/projects/app)` to `fs.read(/projects/app)` | `environment_grant_mismatch` |
| Bound session with `sandbox_tier: kernel-lsm` | `environment_tier_mismatch` |
| `container` session with no environment, `command` job | `environment_required` |
| `container` session with no environment, in-process `capability` job | Runs |
| `environment.create` with `proc.spawn` in `capabilities` | `environment_grant_class` |
| `environment.create` with `fs.read(/etc)` or `fs.read(/)` | `environment_path_reserved` |
| `environment.create` with a grant the session lacks | `delegation_widens` |
| `environment.create` with a grant outside `max_capabilities` | `environment_policy_denied` |
| `environment.create` retried with the same key and fingerprint | The same environment. Nothing new starts. |
| `environment.create` past `environment_create_rate_per_minute` | `resource_limit`, `details.limit` names the field |
| Subprocess `tool:*` job in a bound session | `environment_job_unsupported` |
| Session with `channel.control(terminal,<id>)` and no `fs.*` grants attaches `role=control` to a terminal in the environment | `environment_grant_mismatch` |
| The same session attaches `role=observe` | Attached |
| The same session calls `lease.acquire` with `mode: takeover` on that terminal | `environment_grant_mismatch`. Control stays with the holder. |
| `environment.create` with `fs.write(/projects/link)` where `link` is a symlink | `environment_share_invalid`, `details.cause: symlink` |
| `environment.create` with a missing or non-directory share path | `environment_share_invalid` |
| Bound session without a workspace, `command` job with no `cwd` | Runs in the template's `workdir` |
| Bound session, `command` job with `cwd` naming a missing directory | `environment_cwd_invalid` |
| Bound session with `fs.write` and a terminal grant under `container` | Granted. `fs.write` reports `enforced_by: provider`. |
| Bound session with `net.connect` | Granted, `enforced_by: runtime` |

**Isolation:**

| Case | Expected |
| --- | --- |
| Job lists `/proc` | Only its own tree. The tree's init is PID 1. No host PID, no agent, no other tree. |
| Job reads a host file outside every share, at its host path | Not found |
| Job writes through a read-only share | `EROFS` |
| Job creates a symlink in a write share to `/etc/passwd`, then writes through it | The link resolves inside the environment. The host file is unchanged. |
| Host mount below a shared path | Its content is absent inside |
| Device node in a write share, opened by a job | `EACCES` |
| Share path replaced by a symlink between check and mount | `failed`, `environment_validation_failed` |
| Job on Linux 7.1+ connects to a host Unix socket in a share | `EACCES`. `env.host_ipc_none` reported. |
| Job on an older kernel, environment with shares, creates a Unix socket | `EPERM`. `env.host_ipc_none` reported. |
| Job on an older kernel, environment without shares, uses a Unix socket inside the environment | Works |
| Job creates an `AF_VSOCK`, `AF_PACKET` or `NETLINK_AUDIT` socket | Fails |
| Job sends `SIGKILL` to its tree's init | Fails. The tree keeps running. |
| Job lists `/proc/self/fd` | Only 0, 1, 2 and the descriptor of the listing itself |
| Job's first process exits 3 while a background child runs | Job status `exited` with code 3. The child is killed. |
| Sibling session with its own default workspace and a delegated `environment.bind` binds an environment that shares the owner's workspace | `environment_grant_mismatch` |
| Terminal `signal` `INT` | Delivered to the shell's process group, which runs as the tree UID |
| Control attach to an environment terminal by a session without observe authority, grants not covering | `environment_grant_mismatch` with no `details.uncovered` |
| Job on Linux 7.1+ connects to a Unix socket that another tree of the environment created | Works |
| Job opens a `/dev/pts` device of another tree's terminal | Not present in its `devpts` instance |
| Job with a `cwd` in a share directory of mode `0700` owned by the tree UID | Runs |
| Host-managed config with `fs.write` and no covering `fs.read` | The environment is not started. The reason is logged. |
| `environment.create` with `fs.read(/dev/shm/x)` or `fs.read(/proc/1)` | `environment_path_reserved` |
| Agent kills a tree's init | Every process of the tree ends |
| Job without `net.connect` runs a TCP server and client on `127.0.0.1` | Works |
| Environment with `net.connect` and no shares, older kernel, job uses a Unix socket | Works |
| Too many unauthenticated connections to `control.sock` | Connections past 4 close at once |
| `environment.create` with `fs.write(/projects/app)` and no covering `fs.read` | `environment_write_without_read` |
| Session with only `fs.write(/drop)` binds an environment that shares `/drop` | `environment_grant_mismatch` |
| Job on Linux 7.1+ connects to `/axp/control.sock` | `EACCES` |
| Job on an older kernel, environment without shares, connects to `/axp/control.sock` and sends frames | Authentication fails. The connection closes. The agent's connection is unchanged. |
| Second process connects to `control.sock` before the agent | Dropped by the `SO_PEERCRED` check |
| Job without `net.connect` connects to `192.0.2.1:9` | `ENETUNREACH`. `env.network_none` reported when `env.host_ipc_none` holds. |
| Job with `net.connect(=example.com:443)` through `HTTPS_PROXY` | Allowed |
| The same job to a host no grant covers | Denied with the RFC 0005 reason. `egress_denied` in the starting session's audit log. |
| Job connects directly to `93.184.215.14:443` | `ENETUNREACH` |
| Job calls `unshare(CLONE_NEWUSER)` and `mount` | Fails |
| Job reads `/proc/self/status` | `CapInh`, `CapPrm`, `CapEff`, `CapBnd`, `CapAmb` zero, `NoNewPrivs: 1` |
| Job forks past `pids` | `EAGAIN` |

**Lifecycle and recovery:**

| Case | Expected |
| --- | --- |
| Job double-forks a daemon with `setsid`, then the job is cancelled | The daemon is killed |
| Bound child session closes while its daemon runs | Its trees and the daemon are killed. The environment stays `running`. |
| Owner session closes | `removed`, `environment_removed` with `owner_ended`, container gone |
| `environment.remove` during `creating` | `removing`, then `removed`. No `running` in between. |
| `environment.remove` twice | The second returns the current report |
| `environment.remove` with a running job and an open terminal | Job `killed`. Terminal closes `revoked`. |
| Agent killed from the host | `failed`, `environment_lost`. Running jobs `interrupted`. |
| Agent sends an extra descriptor | `failed`, `environment_agent_protocol`. The descriptor is closed. |
| AXP restart | Session-created containers removed. Host-managed container adopted with the same generation, old trees killed, guarantees validated again. |
| Second runtime tries to adopt while the first holds the lock | `environment_adopt_failed` in the second runtime's log. The container is untouched. The first keeps control. |
| Host-managed template or grants changed, then restart | New generation. An old binding fails with `resource_unavailable`. |
| Failed environment, after the provider releases it | Does not count against `max_environments` |
| Provider removal fails once | Stays `removing`. Removed on a later retry. |
| Host-managed environment fails | Recreated as `creating` with a new generation after 30 seconds |
| Terminal channel in a bound session | The shell runs inside the environment. Resize and all five RFC 0003 signals work. Grants report `proc.tree_teardown`. |
| `state.subscribe` on `state://environment/<id>` during creation | Revisions for `creating` and `running` |

## Security implications

- **Capability model:** four new grants. Creation is attenuation: an environment's access is a subset of the creator's grants and of the template's ceiling. Authority over an existing environment comes only from ownership or an instance grant, never from knowing its id or holding `create`.
- **Binding never widens:** the binding invariant, checked at binding, job start, terminal open, control attach, lease acquisition and takeover, means no process in an environment holds host access its starter lacks.
- **Shared environments:** sessions bound to one environment share its root filesystem, loopback and Unix sockets. Their trees run as one UID. They cannot see or signal each other's processes, because each tree has its own PID namespace, and each tree has its own `devpts` instance, so no tree opens another tree's terminal. The boundary is the environment, never the session. An agent and a human that share an environment share its files, loopback and Unix sockets. Clients that need separation use separate environments.
- **Multi-tenant hosts:** one bootstrap token opens every session. The `max_capabilities` ceiling applies to all of them. Separating tenants on one host needs per-principal authority, which this RFC does not add.
- **Container escape:** the isolation is the container runtime plus the host kernel. A kernel or runtime bug can break it. The rootless engine limits an escape to the AXP user. `oci` refuses rootful engines. The agent's capabilities apply only inside the container's user namespace. Hostile code that must not share a kernel needs a microVM provider.
- **The agent:** it runs as PID 1 in the container, as root in the user namespace, with no host privilege. The runtime treats every control frame as untrusted: size limits, request ids, a version check, strict descriptor counts and types, and no path or command from the agent ever runs on the host. A process that compromises the agent controls its environment. It gains nothing on the host beyond the environment's own access.
- **Agent key:** it never touches the environment's filesystem. Trees run as a different UID from the agent, with no capabilities, so they cannot read the agent's memory.
- **Unix sockets in shares:** a host socket in a shared path, such as an engine socket or an SSH agent, bypasses every other control. On Linux 7.1 or later Landlock blocks it. Before 7.1, trees of an environment with shares cannot create Unix sockets at all. Tools inside such environments that need Unix sockets fail on older kernels.
- **Symlinks in shares:** share paths resolve without following symlinks, so a symlink planted under a granted directory cannot widen an environment's access.
- **Shares as data paths:** a host process that reads a shared path receives what the environment writes. No guarantee covers this.
- **Engine access:** the runtime talks to the engine as the AXP user. Any process with access to that engine can start containers. That was true before this RFC, which adds no access.
- **Network:** unchanged from RFC 0005, with the environment as the unit. The environment has no route except through the proxy.
- **Information leaks:** unknown and unauthorized ids both return `not_found`. AXP never puts a server-chosen workspace path on the wire. A process inside the environment can read it from `/proc/self/mountinfo`. Templates show the paths in `max_capabilities` only to sessions that hold the matching create grant.
- **Resource exhaustion:** per-template CPU, memory, PID and disk limits, host-wide totals, environment counts, and a create rate per tree. Failed environments release their resources.
- **Image changes:** templates pin images by digest unless they opt out, so a pushed tag cannot change what a template runs.
- **Honest limits:** trusted in-process callbacks and `code` jobs still run on the host, and `runs_inside` says so. Environments do not confine them.

## Backward compatibility

| Surface | Before | After |
| --- | --- | --- |
| `command` job in a `container` session with no environment | Fails with a sandbox-unavailable error | Fails with `environment_required` |
| RFC 0002 `workspace_required` and workspace-relative `cwd` | Every `command` job and terminal | Not in environment-bound sessions |
| RFC 0003 §3 and §5 control attach, RFC 0004 §3 and §4 `lease.acquire` and takeover | Fail only for their own reasons | Also fail with `environment_grant_mismatch` on a channel inside an environment |
| `evaluate_grants` under `container` | Refuses `fs.*`, `net.connect` and terminal grants | Grants them in environment-bound sessions only |
| `SessionAuditEventKind` | — | Four new variants. Older clients parse them as `Unknown`. |
| RFC 0002 delegation `resources` | Only resources bound to the parent | Also environments the child holds `environment.bind(<id>)` for. Applies only with `axp.environment`. |
| RFC 0002 child tier | Always the parent's | The environment's tier for an environment-bound child |
| `axp-core` `RuntimeCapability` | — | Four new variants. An exhaustive `match` in an embedder needs new arms. |

Clients that do not negotiate `axp.environment` see no change except the `environment_required` reason. Hosts without templates or host-managed environments do not advertise the profile and need no engine.

## Alternatives considered

- **Bind on create:** `environment.create` binds the new environment to the creating session. Rejected. It changes a live session's tier and resources, and the creator usually wants its own jobs on the host.
- **Reach as authority:** a session reaches every environment of its delegation tree and every host-managed one, as channels do. Rejected. Knowing an id then grants access, ancestors and siblings gain power over each other's machines, and holding `create` implies `remove`. Explicit instance grants keep each operation separate.
- **Per-session access inside a shared environment:** give each tree only its own session's mounts and proxy, through per-tree namespaces inside the environment. Rejected for `0.1`. VMs cannot add mounts per process, and the contract has to hold for every provider. The environment shares its root filesystem anyway. The binding invariant gives a correct rule for every provider.
- **Allowing narrower job attenuation inside an environment:** the runtime cannot enforce it, because the environment's access is shared. Rejected. Such a job fails, and the client creates a narrower environment.
- **Descriptor-based provider traits:** simpler for `oci`. They do not fit vsock, network or cloud providers. Rejected in favour of streams, with `oci` wrapping descriptors.
- **Mount shares under `/host/<path>`:** avoids reserved paths. Rejected. Agents read paths from tool output and logs. Matching paths on both sides prevent mistakes.
- **A new `vm` tier:** RFC 0002 made guarantees, not tier names, the basis of client decisions. `container` names isolation by a separate machine. Rejected.
- **Docker as a second engine:** rootless Docker maps the host user to container root only. Trees then share the agent's UID and can signal it and the per-tree init. Rootful Docker gives host root on escape. Deferred until a mapping exists that keeps trees on a separate UID.
- **A per-tree subreaper:** the agent tracks a tree's orphans through `PR_SET_CHILD_SUBREAPER`. A tree that kills its subreaper escapes, and a fork between listing and killing survives. Rejected for PID namespaces, which the kernel tears down as a unit.
- **`podman exec` per job, with no agent:** simpler. It gives no control over capabilities, Landlock or complete tree cleanup. PTYs pass through the engine, and Docker and Podman differ. Rejected.
- **A runtime built into AXP from namespaces:** removes the engine dependency. It also takes on image handling and a security-critical runtime that Podman already maintains. Rejected for the reference provider. The provider traits allow one later.
- **Do nothing:** keeps `container` as a tier that always fails, and leaves environments to every product's own protocol.

## Unresolved questions

- **Per-principal authority:** tenant separation on one host needs principals other than sessions and one bootstrap token. That needs an identity RFC.
- **Persistent session-created environments:** an environment that outlives its owner tree needs the same principal model.
- **Running trees across a restart:** with `lifecycle.reattach_running`, trees can survive a runtime restart. That needs durable sessions first.
- **Stop, start and snapshot:** pausing an environment without removing it, and snapshotting its root filesystem.
- **Several environments per session:** needs a target field on `job.start` and `channel.open`.
- **Tools inside environments:** running subprocess `tool:*` programs inside the bound environment.
- **MicroVM provider:** Firecracker or Cloud Hypervisor with the agent over vsock. Its guarantees do not depend on the host kernel's namespace code.
- **macOS and Windows:** a provider for the engines' VMs, with a share identity check that works across their file sharing.
- **Remote and cloud providers:** an environment on another host or a hosted sandbox service, which ties into `host_id` federation (RFC 0002).
