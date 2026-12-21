# RFC 0010 — v1 Scope and Compatibility Policy

|                    |                 |
| ------------------ | --------------- |
| **Status**         | Accepted        |
| **Author(s)**      | AXP Maintainers |
| **Created**        | 2026-12-16      |
| **Tracking issue** | https://github.com/ml-rust/axp/issues/25 |
| **Supersedes**     | For protocol `1.x`: RFC 0002 §1 (compatibility policy, version of internal bridges) and §3 (profile versions, omitted `profiles`, the `code` member, check order), RFC 0003 §1 (omitted `profiles`), and RFC 0000 (meaning of `protocol_version` in discovery) |

## Summary

This RFC decides what AXP `1.0` contains and what stays compatible after it.

Protocol `1.0.0` freezes four profiles: `axp.core`, `axp.execution`, `axp.state` and `axp.artifact`. They cover discovery, sessions, grants, delegation, jobs, state and artifacts. Every other profile stays a **preview** at `0.x`: channels, terminals, leases, environments and WebAssembly `code` jobs. A preview can change in any minor release, and a client must ask for it by name.

A `1.x` client works with every `1.x` server that accepts its version, with the features of the lower version of the two. Both sides negotiate the version. A server rejects a request field that it does not know, so a safety field is never dropped silently. A client ignores a response field or value that it does not know.

Every text of an older RFC about a `0.1.0` session is history for a `1.x` server, because it refuses that version.

The RFC also covers the Rust crates, the `axp` program, stored data, and how long each version gets security fixes.

## Motivation

- **No promise exists today:** RFC 0002 §1 lets each minor version break the previous one. A product cannot build on that.
- **Version matching is exact:** a server accepts only `0.1.0` and `0.2.0`. It answers `1.0.0` with `unsupported_protocol_version` and does not say which versions it accepts. With exact matching, a `1.1` client fails on every `1.0` server.
- **A spelling error removes protection:** release `0.10.2` ignores unknown request fields. `"dryrun": true` in place of `"dry_run": true` runs the command. `"required_guarantee"` in place of `"required_guarantees"` opens a session without the guarantee. A new safety field has the same effect on an older server. A misspelled grant such as `fs.red($workspace)` is accepted as a tool name.
- **A new value breaks a client:** the Rust client fails on a job status, an event kind or an error kind that it does not know. The server then can never add one.
- **The profiles are not equally mature:** sessions and jobs are in use since protocol `0.1.0`. The live VM tests for macOS and Windows run only on request. Release `0.10.2` shipped without them. One version number for both promises too much.
- **Patch releases change the Rust API:** `0.10.1` and `0.10.2` both did.

## Guide-level explanation

### What `1.0` contains

| Area | `1.0` | Profile |
| --- | --- | --- |
| Endpoint discovery, `session.*`, `axp.index`, `axp.describe`, `axp.describe_batch`, grants, guarantees, audit, errors | Stable | `axp.core` `1.0` |
| `job.*`, job events, approvals, `command` and `capability` jobs | Stable | `axp.execution` `1.0` |
| `state.*` and the change stream | Stable | `axp.state` `1.0` |
| Artifact upload and download | Stable | `axp.artifact` `1.0` |
| WebAssembly `code` jobs | Preview | `axp.code` `0.1` (new) |
| Channels, terminals, control leases | Preview | `axp.channel`, `axp.terminal`, `axp.lease` `0.1` |
| Environments: `oci`, `vz`, `hcs` | Preview | `axp.environment` `0.1` |
| MCP edge at `<base>/mcp` | Section 8 | — |

A TypeScript client and a desktop profile are not part of `1.0`. Both can come later without a change to the stable profiles.

### Open a session

```jsonc
{
  "protocol_version": "1.0.0",
  "resources": [{ "kind": "workspace", "id": "/projects/app" }],
  "sandbox_tier": "kernel-lsm",
  "capabilities": ["fs.read($workspace)", "proc.spawn"],
  "required_guarantees": ["fs.read_scope"]
}
```

The session gets the stable profiles. A client that also wants terminals names every profile it uses:

```jsonc
"profiles": {
  "axp.execution": ["1.0"], // the session's protocol version decides
  "axp.channel": ["0.1"],
  "axp.terminal": ["0.1"]
}
```

### A newer client and an older server

A `1.2` client sends `"protocol_version": "1.2.0"` to a `1.0` server. The server answers `"protocol_version": "1.0.0"`. The client then uses only what `1.0` has.

If `session.open` itself carries a field from `1.2`, the server refuses it:

```jsonc
{
  "code": -32602,
  "message": "unknown field `required_region` in session.open",
  "data": {
    "kind": "invalid_params",
    "retryable": false,
    "field_path": "/required_region",
    "details": { "reason": "unknown_field", "supported_versions": ["0.2.0", "1.0.0"] }
  }
}
```

The caller decides: open the session without the field, or stop. The client library never drops the field on its own.

### A `1.x` client and a `0.x` server

Releases up to `0.10.2` answer `1.0.0` with `unsupported_protocol_version` and no list. A client that also speaks `0.2.0` then reads `protocol_version` from endpoint discovery and opens again with `"0.2.0"`. The rules in section 1 say when it can do that.

## Reference-level explanation

Keywords follow RFC 2119.

### 1. Protocol version

- **Form:** a `1.x` version is `1.<minor>.0`, with no leading zeros. Any other string that a server does not list is unsupported.
- **Required:** `session.open` MUST carry `protocol_version`. An omitted value means `0.1.0`, as before. A `1.x` server refuses it with `unsupported_protocol_version`, before it looks at any other field.
- **Every minor:** a server that supports `1.n` supports every version from `1.0` to `1.n`. The operator can set a higher minimum. `supported_versions` then lists only what is left, and a request below the minimum finds no match.
- **Negotiation:** for a requested `1.m.0`, the server picks the lower of `1.m.0` and its own highest `1.x`. The response carries the result. The session keeps it for its whole life.
- **No match:** the server fails with `invalid_params` (`-32602`), reason `unsupported_protocol_version`. `details.supported_versions` lists every version it accepts.
- **Before a session:** the discovery document and the local endpoint manifest gain `supported_versions`. Their `protocol_version`, and the `AXP-Protocol-Version` header, hold the highest one. They inform only.
- **Dispatch:** a server decides from the version stored in the session, and matches each version it supports by name. It never treats an unrecognised version as an older one. Such a request fails, and such a stored session ends.

**Rules for a client:**

- **Choice:** a client can skip discovery and request the highest version it implements. The server then lowers it or refuses it.
- **With discovery:** when the document has `supported_versions`, a client picks the highest one that it implements. When it has none, the server is older than `1.0`. The client can then open with `0.2.0`, only if `protocol_version` is `0.2.0`. It never copies `protocol_version` without that check. The local endpoint manifest follows the same rule.
- **Without discovery:** when `1.x` fails with `unsupported_protocol_version` and no `details.supported_versions`, the server is older than `1.0`. The client can try once more with `0.2.0`, and with nothing else.
- **Result:** the client reads `protocol_version` from the `session.open` response. That is the version of the session.
- **Nothing extra:** a client MUST NOT send a field, value or grant form that the session's version does not define. In `session.open`, the version it requests counts.
- **No silent loss:** if the caller asked for something that the lower version does not have, the client MUST fail. It MUST NOT drop it, also not after `unknown_field`, `unknown_value` or `unknown_grant`.
- **On `0.2.0`:** the server does not check fields and grants strictly. The client MUST check the caller's input itself. It refuses a field that is not in the published `0.2.0` field list (section 12). It refuses every grant that the strict rules of section 4 refuse, so also a bare word. `tool:<name>` works on `0.2.0`.
- **Profiles on `0.2.0`:** the stable profiles have the version `0.2` there. The client sends `0.2` for each stable profile that the caller asked for.
- **Check the result:** the client compares `profiles` in the response with what the caller asked for. If one is missing, it MUST fail, unless the caller marked that profile as optional.

**Older versions on a `1.x` server:**

| Version | On a `1.x` server |
| --- | --- |
| `0.1.0` | Refused. It gives read access to the workspace without a grant. |
| `0.2.0` | Accepted, with the shapes and rules of release `0.10.2`. Two things differ: `code` jobs need the operator's switch (section 2), and the grants that the operator configures are checked strictly (section 4). |

`0.2.0` is deprecated from `1.0.0`. A `1.x` release can remove it 6 months after `1.0.0` at the earliest. The changelog announces it one minor release before. An operator can refuse it earlier with `axp serve --min-protocol-version 1.0.0`, or in `ServerPolicy`. The default is `0.2.0`, and no value brings `0.1.0` back.

### 2. Profile versions

**Stable profiles** have no version number of their own. Their version is the `major.minor` of the session's protocol version. In a `1.2.0` session, all of them are `1.2`.

- **Request:** in `profiles`, any `1.x` string selects a stable profile. The number after the point has no effect, and the response shows the real one. A list with no `1.x` string does not match.
- **`axp.core`:** every session has it, so `profiles` can leave it out. If `profiles` lists it without a `1.x` string, the request always fails with `profile_unavailable`, also when `required_profiles` does not name it.
- **From preview to stable:** an RFC makes the profile stable from one protocol minor version on, for example `1.3`. The session's version decides:
  - A session at `1.3` or above sees a stable profile. Only a `1.x` string selects it, and an omitted `profiles` includes it.
  - A session below `1.3` sees the preview, if the server still offers that version. Only its exact `0.x` string selects it.
  - A client that speaks both lists both, for example `["0.1", "1.3"]`.

**Preview profiles** have a version `0.x`.

- **Matching is exact.** The server picks the highest version that is in both lists.
- **Every wire change raises the version**, also a compatible one. A server can offer several versions at once.
- **A minor release can drop a version** or the whole profile. The changelog says so.

**In both cases:**

- **`profiles` omitted:** a `1.x` session gets the stable profiles that the server offers, and no preview. A `0.2.0` session gets every profile the server offers, as today.
- **`profiles` present:** the session gets `axp.core` and each listed profile that matches. Any other listed profile that does not match is left out. If it is in `required_profiles`, the request fails with `profile_unavailable`. A name in `required_profiles` that is not in `profiles` fails with `invalid_params`, as in RFC 0002 §3.
- **`required_profiles` without `profiles`:** on a `1.x` session, every name must be a stable profile that the server offers. A preview fails with `profile_unavailable`, because only `profiles` can select one.
- **Vendor profiles:** `x-<vendor>.<name>` follows the preview rules for matching, with versions that the vendor defines.
- **New in a later minor:** a method, route or profile that came in `1.n` does not exist for a session below `1.n`. A call fails with `-32003`, reason `not_implemented`, and the session's `profiles` never shows it. An older server answers `-32601`, because it does not know the method. A client treats both the same way.
- **Delegation:** a child session has the protocol version and the profiles of its parent.
- **Grants of a preview:** `pty.open`, `channel.*` and `environment.*` need their profile in the session. Without it, they fail with `grant_unimplemented`.
- **`container` tier:** it runs processes only in an environment, so it is part of that preview.
  - The rules of RFC 0006 §5 apply to every session. Without a bound environment, `session.open` succeeds when no grant needs an enforcer. In-process capabilities run. A `command` job fails with `environment_required`.
  - Only a session with `axp.environment` can bind an environment.

**`axp.code`:** `code` jobs leave `axp.execution` and get their own preview profile, `axp.code` `0.1`.

- **Reason:** the code runs inside the server process. Two sandbox escapes in `wasmtime` affected every release before `0.10.2`.
- **Off by default:** a server offers `code` jobs only when the operator allows them: `axp serve --allow-code-jobs`, or `ServerPolicy` for an embedder. The switch covers every session, also a `0.2.0` one.
- **Needs `axp.execution`:** `job.start` belongs to that profile. Without it, `axp.code` is left out, or fails with `profile_unavailable` when it is required.
- **Switch off:** a `1.x` session cannot get `axp.code`. A `0.2.0` session has no `code` member in `axp.execution`.
- **Switch on:** a `1.x` session selects `axp.code` in `profiles`. A `0.2.0` session has the `code` member, as today. Its `profiles` never shows `axp.code`.
- **Not in the session:** a `code` job fails with `-32003`, reason `not_implemented`.
- **`axp.execution` from `1.0`:** has the optional members `command` and `capability`.
- **Condition for a stable `axp.code`:** the code runs in a separate, sandboxed process, as keepers already run apart from the server. A hole in the engine then does not reach the server.

### 3. What can change in `1.x`

**Compatible, allowed in a minor version:**

- A new method, HTTP route, profile, grant form, guarantee name, resource kind or sandbox tier.
- A new optional request field. Leaving it out keeps the old behaviour.
- A new response field.
- A new value in an open set of responses (section 5).
- A new value of a request field. A session on an older minor version refuses it with `unknown_value`.
- A higher default limit.
- A new `details.reason` for a case that had no reason before.

**Breaking, needs protocol `2.0` and an RFC:**

- Removing or renaming a method, field, route, grant form, guarantee, error code or reason.
- Changing the type, unit or meaning of a field.
- Making an optional field required, or no longer sending a field that was always sent.
- Weakening what a guarantee promises.
- Lowering a default limit of section 8.
- Turning a successful request into an error.

**Outside these rules:**

- A security fix (section 9). It can also lower a default limit or make a default stricter.
- A fix that makes a server follow this RFC or the published schemas where it did not.
- An update of the Public Suffix List, which RFC 0005 §1 uses to refuse grants such as `net.connect(github.io)`.
- The removal of protocol `0.2.0` (section 1).
- Preview profiles, and everything that belongs to one (section 2).
- MCP revisions (section 8).
- The minimum Rust version (section 10).

**Deprecation:** a minor version can mark something deprecated. Apart from the list above, it keeps working until `2.0`.

### 4. Requests: unknown fields and values

On a `1.x` session, a server MUST refuse a request that contains something the session does not define, or a field name twice in one object. A client MUST NOT send a repeated name.

**What defines a request:**

- **`session.open`:** the version that the server negotiated for this request, not the one that the client asked for.
- **Methods of stable profiles:** the version of the session.
- **Methods of a preview:** the version of that preview in the session.

| Case | Error | Reason |
| --- | --- | --- |
| Field name that is not defined | `-32602`, `invalid_params` | `unknown_field` |
| Field name that appears twice in one object | `-32602`, `invalid_params` | `duplicate_field` |
| Unknown value of a field with a fixed set of values, such as `sandbox_tier`, `decision`, or the `kind` of a job or an attach ticket | `-32602`, `invalid_params` | `unknown_value` |
| Grant with a verb that AXP does not define | `-32602`, `invalid_params` | `unknown_grant` |
| Grant with a known verb and a wrong argument, such as `fs.read(/a` | `-32602`, `invalid_params` | `invalid_grant` |
| Integer above `2^53 - 1` in a field that AXP defines | `-32602`, `invalid_params` | `integer_out_of_range` |

- **Details:** `field_path` is a JSON Pointer (RFC 6901) into `params`, or into the body. For a query parameter, it is `/<name>`. For a repeated name, it points to the repeated name. On `session.open`, `details.supported_versions` is present.
- **Other sets keep their reason:** an unknown resource `kind` fails with `resource_kind_unsupported`, an unknown channel `kind` with `channel_kind_unsupported`, an unknown guarantee with `guarantee_unavailable`.
- **Known, but not in the session:** a preview's grant gives `grant_unimplemented`. A `code` job without `axp.code` and a `channel` ticket without `axp.channel` give `not_implemented` (`-32003`). The `channel` ticket belongs to the preview.
- **Scope:** the `params` of every method, every object inside them that AXP defines, the JSON bodies of `job/attach` and `state/subscribe`, and the query parameters of those two routes. HTTP headers are not checked. A repeated query parameter is a repeated name.
- **Selected by `kind`:** fields are checked for the chosen `kind`. A `command` job with a `code` field fails.
- **Grants:** every place that takes grants: `session.open`, `session.delegate` and `job.start`. A tool grant needs its prefix: `tool:read_file`. A bare `read_file` fails.
- **Grants from the operator:** `--default-capability`, the capability ceiling of `ServerPolicy` and the environment config follow the same strict rules. The server checks them when it starts. It refuses to start on a bad one, and the error names the setting, the value and the `tool:<name>` form. Every session then gets only strict grants from the server, also an MCP session and one that omits `capabilities`.
- **No effect:** the server checks all of this before it does anything. A refused `job.start` starts nothing.
- **Repeated credentials and version:** when `session_id`, `cap_token`, `kind` or `protocol_version` repeats, the server authenticates and negotiates with the last value, then refuses the request. A `session.open` whose negotiated version is `0.2.0` keeps the `0.2.0` rules.
- **Order:** authentication, then the profile of the method, then whether the session has the requested job or ticket `kind`, then these checks (repeated names included), then the tier check of section 6, then grants and the remaining checks. An unauthenticated caller learns nothing new.
- **Vendor fields:** a field name that starts with `x-` is accepted in every one of these objects, once. A server that does not know it ignores it. A vendor MUST NOT put a safety requirement there.
- **Not covered:** the `params` of a `capability` job, the `input` of an approval and the value of an `x-` field. The schema of the capability covers the first two.
- **A field of the other version** keeps its reason `version_field_mismatch`: `workspace` and `features` on `1.x`.
- **`0.2.0` sessions** keep today's behaviour: unknown fields are ignored, and an unknown bare word is a tool name.

### 5. Responses: unknown fields and values

On every version, a client MUST ignore a response field that it does not know. A server can send a newer field on an older `1.x` session. It sends a value only when the session's version defines it, so no client misses an event that matters to it. On a `0.2.0` session, it sends only the fields and values of `0.2.0`.

A client meets an unknown value only from a faulty server or a vendor extension. The table says what it does then.

Each set of values is open or closed. An open set can grow in a minor version. A closed set cannot grow before `2.0`.

| Set | Kind | A client that meets an unknown value |
| --- | --- | --- |
| Job event `kind` | Open | Skips the event and keeps its `seq` |
| Audit `event` | Open | Keeps the entry as unknown |
| `ErrorDetail.kind` and `details.reason` | Open | Uses the JSON-RPC `code` and `retryable` |
| `enforced_by`, guarantee names | Open | Treats the guarantee as absent |
| State change `kind` | Open | Reads the URI again |
| `granted_tier` | Open | Treats it as not the tier it asked for |
| Profile names and their `optional` members | Open | Ignores them |
| Resource `kind`, grant strings in `grants` | Open | Ignores the entry |
| `actor` in `state://host/presence` | Open | Treats the actor as unknown, and `busy` still holds |
| Job `status` | Closed | — |
| Log `stream` | Closed | — |
| AXP's JSON-RPC error codes | Closed | — |

Job `status` is closed because a client decides from it whether a job ended. `exited`, `killed`, `failed` and `interrupted` are final. A new reason to end uses `failed` with a `detail`.

### 6. Changes from `0.2.0` to `1.0.0`

`1.0.0` keeps the methods and shapes of `0.2.0` for the stable profiles, except:

| Topic | `0.2.0` | `1.0.0` |
| --- | --- | --- |
| Omitted `profiles` | Every profile the server offers | Stable profiles only |
| Unknown field or value | Ignored, or an error with no reason | Section 4 |
| Bare tool name as a grant | Accepted | `unknown_grant` |
| `code` jobs | Member of `axp.execution` | Profile `axp.code` `0.1` |
| Job stream format | `log` (default, bytes as a JSON number array) or `structured` | `structured` only. `format` is not defined. |
| Tier that the host cannot run | `session.open` can succeed. The job then fails with no reason. | `tier_unavailable`, see below |
| Integers that AXP defines | Any `u64` | At most `2^53 - 1`, so JavaScript reads them exactly |

**Tier check, on `1.x` sessions:** `session.open` checks that the host can run a process in the tier.

- **When:** the request names `sandbox_tier`, or the session gets `proc.spawn`.
- **Error:** `-32002`, kind `forbidden`, reason `tier_unavailable`. `details.tier` names the tier. A tier that the operator does not allow, such as `dev-none` by default, fails the same way.
- **Not for `container`:** section 2 covers that tier. `tier_unavailable` never applies to it.
- **Otherwise:** the session opens. This keeps hosts working that run only in-process capabilities. If a capability has to start a process, `job.start` answers with the same error and creates no job.

**Integers in responses, on `1.x` sessions:** a server never sends a larger one in a field that AXP defines. A host that publishes a larger state revision gets an error from the runtime. Free-form JSON, such as a state `value` or a job result, has no such rule.

### 7. Security model that `1.0` freezes

- **One trust domain per server:** every session of one server runs as the same operating system user. The tokens keep sessions apart, and a hole in that is a vulnerability. They do not replace an operating system boundary. Run one server per party when the parties do not trust each other.
- **Fail closed:** a request for a tier, grant or guarantee that the host cannot enforce fails. Under `dev-none`, grants are accepted and reported with `enforced_by: "none"`, as RFC 0002 §4 says.
- **Stable guarantees:** `fs.read_scope`, `fs.write_scope`, `proc.spawn_gate`, `proc.tree_teardown`, `net.egress_scope`, `tool.gate` and `artifact.read_gate`. RFC 0002 §4 and RFC 0005 define them. Their meaning cannot get weaker in `1.x`.
- **`proc.tree_teardown` on `proc.spawn`:** when a `command` job ends, is cancelled, or its session ends, no process that it started still runs, also one that left its process group. Work that it asked an operating system service to do is outside this promise (RFC 0007 §3). Today, Windows hosts and sessions in an environment report it. Linux and macOS hosts do not. Its meaning for terminals belongs to the preview.
- **Not the same everywhere:** which guarantees hold depends on the platform and the tier. `session.open` reports them per grant. A client that needs one lists it in `required_guarantees`.

**Stable grant forms:**

| Grant | Forms |
| --- | --- |
| `fs.read(..)`, `fs.write(..)` | An absolute path, `$workspace`, or `$workspace/<path>` without `..` |
| `proc.spawn` | No argument |
| `net.connect(..)` | `<host>[:<port>]` with the rules of RFC 0005 |
| `tool:<name>` | A capability name |
| `artifact.read(..)` | `*`, or a lowercase SHA-256 in hex, with or without `sha256:` |

**Tiers:** a tier name says where jobs run. It promises no guarantee by itself.

| Tier | Meaning | In `1.0` |
| --- | --- | --- |
| `kernel-lsm` | The Linux kernel confines each job | Stable |
| `process-token` | The operating system confines each job through its own process sandbox: Seatbelt on macOS, AppContainer on Windows | Stable |
| `container` | Processes run only in an environment | The tier is known to every session. Running a process in it is preview. |
| `dev-none` | Nothing confines a job. The operator must allow it. | Stable |

### 8. Other stable surface

[`docs/RUNTIME-API.md`](../docs/RUNTIME-API.md) describes each item. At `1.0.0`, its text for the stable profiles becomes part of the contract. It gains what it lacks today, such as `state://host/presence` and its fields `actor`, `busy`, `updated_at_millis` and `reason`.

| Item | Promise in `1.x` |
| --- | --- |
| Routes | `<base>`, `job/attach`, `state/subscribe`, `artifacts` and `artifacts/{id}` keep their paths and HTTP methods (`artifacts` and `artifacts/{id}` are omitted from discovery and not mounted when the host disables `axp.artifact`) |
| Authentication | The bootstrap token as `Authorization: Bearer` on `session.open`. After that, the session token as `Authorization: Bearer`, `x-axp-session-id`, `session_id` and `cap_token` in `params`, and single-use tickets. A `cap_token` in a URL stays refused. |
| HTTP status | `POST <base>` answers `200` with the error in the body. The other stable routes map the error code to a status and send the same error object: `-32602` is `400`, `-32004` is `401`, `-32002` is `403`, `-32001` is `404`, `-32005` is `409`, `-32003` is `501`, and any other code is `500`. For artifacts, an upload answers `201`, a range `206`, and a range outside the artifact `416` with no body. An artifact that does not fit in the store answers `413` with the error object. The checks before a route answer with a status only: `403` for `Host` and `Origin`, `415` for `Content-Type`, `413` for a body that is too large. |
| Streams | The SSE `id` is the `seq`. `Last-Event-ID` wins over `from_offset` and `from_seq`. A lost range fails with `replay_gap`. |
| Ids and tokens that the server issues | ASCII text of at most 256 bytes. A client compares them and never reads meaning from them. The one exception is an artifact id: the SHA-256 of the content, in lowercase hex. |
| State URIs | `state://host/presence`. Other names under `state://host/` are reserved and not promised. The `state://channel/` and `state://environment/` URIs belong to their previews. An application defines the rest. |
| Restart | `lifecycle.durable`, `lifecycle.reattach_running` and `reattachable` on a job keep their meaning from RFC 0002 §5 and RFC 0009. Terminals across a restart belong to the preview. |
| Endpoint discovery | The fields of the discovery document and of the local endpoint manifest. The manifest stays at `<run_dir>/<app>/<pid>.json` and `latest.json`, readable only by its owner. |
| Listening address | On Unix, `axp serve` listens by default on a socket that only its owner can open. TCP needs a bootstrap token and `--workspace-root`. These defaults can get stricter only under section 9. |
| Default limits | Request body 8 MiB, which also limits an artifact upload. Log of one job 64 MiB. Finished jobs with a log 128 per session. An operator can set others. Every other limit can change in a minor release. |
| Built-in capabilities | `read_file`, `git_diff` and `git_log` keep their names and parameters in the `axp` program. Another server does not need them. |

**MCP edge:** `<base>/mcp` speaks the MCP revisions `2025-03-26` and `2025-06-18`. An operator can turn the edge off. It has these modes:

| Mode | Session | Stable |
| --- | --- | --- |
| Session token and `x-axp-session-id` | The one that the client opened, with its version and profiles | Yes |
| Bootstrap token and `Mcp-Session-Id` | The edge opens one | Yes |
| No token, when an embedder allows it and the connection comes from the same machine | The edge opens one | No |

- A new revision is a compatible change.
- A minor release can drop a revision that it marked deprecated one minor release before.
- A session that the edge opens has the server's highest `1.x` version. It gets the stable profiles and no preview, and no setting changes that. As a compatibility bridge for MCP-only clients, `/mcp` trades away native AXP's on-demand schema loading (`tools/list` returns full schemas upfront), live streaming (`tools/call` buffers output), interactive `job.respond` approvals (jobs hitting `awaiting_approval` are cancelled with `is_error: true`), and durable auto-sessions.
- Tool arguments follow the schema of the capability.

### 9. Security exception

A security fix can break a promise of this RFC when no compatible fix exists. A lower default limit or a stricter default needs no such reason, because the operator can set it back. The fix refuses the unsafe case with an error, never silently. An advisory and the changelog describe what stops working and what to do.

### 10. Crates, the program and stored data

**Crates.** The workspace has two version numbers in place of one.

| Crates | At `1.0` | Promise |
| --- | --- | --- |
| `axp-proto`, `axp-client` | `1.0.0` | Cargo SemVer |
| `axp-cli` | `1.0.0` | The program, not a Rust API |
| `axp-core`, `axp-transport`, `axp-sandbox`, `axp-codemode`, `axp-studio`, `axp-env-*` | `0.x` | A breaking change raises the minor version, never only the patch version |

- **Releases:** the first three share one version. The tag `vX.Y.Z` and the changelog name it. The others share a second version, and the changelog section lists it.
- **Check:** CI compares the public API of each crate with its last release, with `cargo-semver-checks`, and blocks a release whose version number is too low.
- **New protocol versions:** a new protocol minor version ships only in a minor release, never in a patch release. The changelog names it.
- **Room to grow:** the public structs of `axp-proto` and `axp-client` become `#[non_exhaustive]` and get constructors. Without this, each new optional field breaks Rust callers. The enums of the open sets in section 5 become `#[non_exhaustive]` too, and get a case for an unknown value. The enums of the closed sets stay exhaustive.
- **No foreign types:** `axp-client` stops showing types of `reqwest` and `tungstenite` in its public API. A new major version of one of them then does not force `2.0`. `serde_json::Value` stays.
- **Outside the promise:** the Cargo features `preview` and `rkyv`. The first holds the types of preview profiles. The second is a memory layout, not a wire format.
- **Embedding stays `0.x`:** a product that embeds `axp-core` gets the stable protocol, but not a stable Rust API. A later RFC can change that.
- **Minimum Rust version:** a minor release can raise it. A patch release can do it only when a security fix needs it, as `0.10.2` did.

**Program.** `docs/RUNTIME-API.md` gains a table of exit codes and JSON output. With that table, commands, flags, exit codes and JSON output of `axp serve`, `connect`, `index`, `describe`, `run`, `artifact`, `disconnect` and `state` are stable. Human-readable text, the file that `connect` saves, `axp env` and `axp demo` are not. `--min-protocol-version`, `--state-dir`, `--reattach-window-secs`, `--max-keepers` and `axp state stop` are stable. Flags that belong to a preview are marked `[preview]` in `--help`.

**Stored data.**

- **Schema version:** `1.0.0` raises the schema version of the state directory. Every later change to a stored record raises it again, also a new field and a change to a wire type inside a record. Releases from `0.9.0` on refuse a schema version that they do not know, so none of them can drop a restriction it does not understand.
- **Upgrade:** a `1.x` server opens and migrates the state directory of every earlier `1.x` release and of the last `0.x` release.
- **Downgrade:** not supported. The older server refuses to start and changes nothing in the directory. An operator who wants to go back keeps a copy.
- **Sessions:** a restored session keeps its version, profiles, tier and grants. Server policy still applies to it. If the switch for `code` jobs is off, the session stays, but it loses `axp.code` or the `code` member, and a `code` job fails with `not_implemented`.
- **Refused versions:** a restored session ends when the server no longer accepts its version: `0.1.0` always, `0.2.0` when `min_protocol_version` excludes it. The same applies when it uses a preview version that the new release no longer contains. A preview that only the operator turned off does not end it. Its jobs and channels end too, also those with a live keeper, as if the session had expired. The server log names the session and the reason.
- **Idempotency:** a request sent again after the upgrade matches the one before it. The fingerprint covers every request field except the credentials, `idempotency_key` and `wait_ms`. The fields of `0.10.2` keep their form in it. A later field is left out when the request does not set it. Old requests then keep their fingerprint, and two requests that differ in the new field never match.
- **Running jobs of a session that stays:** a server takes over the keepers of the previous minor release, and `1.0` those of the last `0.x`. A keeper from an older one ends at its reattach window.

### 11. Support

| Release line | Security fixes |
| --- | --- |
| Latest `1.x` minor, with the crates that it uses, such as `axp-core` `0.x` | Yes |
| Older `1.x` minors | No. Upgrading inside `1.x` is compatible. |
| Last `1.x` after `2.0` | 12 months after `2.0.0` |
| `0.10.x` and older, after `1.0` | No |

A `2.x` server accepts protocol `1.x` for at least those 12 months.

### 12. Specification and conformance

- **Source of truth for `1.x`:** the accepted RFCs first, then the published JSON Schemas, then `docs/RUNTIME-API.md`. When the Rust server differs, the server has the bug.
- **`0.2.0`:** the behaviour of release `0.10.2` is the reference. It gets no conformance suite. `1.0` publishes one frozen list of its request fields, per method, so that clients can check their input.
- **Error reasons:** the schemas include a list of every stable `details.reason`, with the methods that use it and when. Only a listed reason is a promise. The text of `message`, and `reason` on a failed job, are for people. A client decides from `code`, `details.reason` and `detail`.
- **Schemas:** each protocol minor version publishes its own full set: one JSON Schema per request, response and event of the stable profiles. A server checks a request against the set of the session's version. Request schemas refuse unknown fields, except names that start with `x-`. Response schemas allow them.
- **Claim:** a server in any language can claim "AXP `1.0`" when it implements `axp.core` and passes the conformance suite of that version for every stable profile it offers.

### 13. Conditions for `1.0.0`

`1.0.0` ships when each of these is true.

**Security:**

- A threat model lists every guarantee per platform and tier, and links each one to a CI test.
- For each guarantee, a CI test tries the forbidden action and checks that it fails. These tests run on every platform and tier that reports the guarantee.
- A CI test connects to the MCP mode without a token from another address, with `Host: localhost`. The server refuses it.
- Attack tests run in CI: macOS egress, proxy crash and long fuzzing.
- Someone outside the project reviews the sandbox and the session tokens. Every critical and high finding is fixed.
- No known critical or high vulnerability is open in AXP or its dependencies.

**Reliability:**

- Crash tests cover the server and the keeper, also while a lease changes hands and while a terminal reconnects. No process is left over.
- Tests cover a full disk and a damaged state directory. The server starts or refuses with a clear error. It never restores a wrong grant.
- CI upgrades a state directory from the last `0.x` release, with live jobs and with `0.1.0` and `0.2.0` sessions. It also checks that the older release refuses the new directory.

**Interoperability:**

- The conformance suite runs against any server by URL.
- A client in another language, written only from the RFCs and the schemas, passes the suite's client scenarios.
- One product outside this repository uses a `1.0.0` release candidate, and its blocking problems are fixed.

**Release:**

- The changes in sections 1 to 12 are in a release.
- The Release workflow refuses a tag whose CI or dependency audit did not pass. It checks each program's signed build record before it creates the release.
- A deployment guide and one complete agent integration are published.
- A benchmark compares AXP with MCP on the same tasks. It reports latency, concurrent sessions, restart time and memory per keeper, with the method to repeat it.

### 14. Implementation

| Part | Change |
| --- | --- |
| `axp-proto` | Version and profile rules, `supported_versions`, unknown values in open sets, `#[non_exhaustive]`, `preview` feature, JSON Schemas |
| `axp-transport` | The checks of section 4, a check of the connection's address for the MCP mode without a token (today only the `Host` header counts), `1.0.0` shapes, `0.1.0` removed, `axp.code` policy |
| `axp-core` | Dispatch on the stored version, strict grant parser for `1.x`, tier check, integer limit, store migration |
| `axp-client` | Sends `1.0.0`, follows the client rules of section 1, checks input for `0.2.0` servers, skips unknown events, `preview` feature |
| `axp-cli` | `--allow-code-jobs`, `--min-protocol-version`, strict `--default-capability`, `[preview]` marks, stable JSON output |
| Documents | `docs/RUNTIME-API.md` and its split into contract and Rust server notes, the architecture document, `SECURITY.md`, the README, and the quickstart in endpoint discovery |
| RFC 0000, 0002, 0003 | Each replaced section has a note that links here. It stays in force for `0.2.0`. |
| Release workflows | Two version numbers. Today the tag check wants the same version in every crate. |

## Security implications

- **Stronger by default:** a spelling error in a safety field or a grant is now an error on a `1.x` session. `code` jobs and previews are off until someone asks for them. `0.1.0` and its implicit read access are gone.
- **No silent downgrade:** a client can get an older `1.x` version than it asked for. The response says so. A field, value or grant that the older `1.x` server does not know fails the request, so a safety requirement never disappears. A `0.x` server still ignores it, so the client rules in section 1 forbid to send it there.
- **More information before login:** discovery lists the supported versions. It already shows the highest one. It lists no profiles, tools or policy.
- **`0.2.0` stays weaker:** its sessions still ignore unknown fields and accept a misspelled grant as a tool name. This is why it has an end date, and why an operator can refuse it.
- **MCP without a token:** today this mode trusts the `Host` header, which a remote caller can fake. Only an embedder can turn the mode on. The check of the connection's address ships before `1.0.0`.
- **Honest limit:** this RFC makes promises about an interface. It does not prove that a sandbox holds. The threat model and the tests in section 13 cover that part.

## Backward compatibility

| Who | What happens at `1.0.0` | What to do |
| --- | --- | --- |
| `0.2.0` client | Keeps working, except `code` jobs | Move to `1.0.0` before `0.2.0` is removed |
| `0.1.0` client, or one that sends no version | Refused | Send `1.0.0`, replace `workspace` with `resources`, add `fs.read($workspace)` |
| Client of terminals, leases or environments | Works on `0.2.0` | On `1.0.0`, list the profiles |
| User of `code` jobs | `not_implemented` | Start the server with `--allow-code-jobs`. On `1.0.0`, also list `axp.code`. |
| Reader of `format=log` | Works on `0.2.0` | On `1.0.0`, read `log` events with base64 `data` |
| Rust user of `axp-proto` | Struct literals stop compiling | Use the constructors |
| User of bare tool names as grants | Works on `0.2.0` | On `1.0.0`, write `tool:<name>` |
| MCP client | Keeps working. Its session has no preview profiles. | Nothing |
| Operator | The state directory of the last `0.x` release is migrated. `0.1.0` sessions end. The server does not start with a bare tool name in `--default-capability`. | Keep a copy to go back. Write `tool:<name>`. |

## Alternatives considered

- **All eight profiles in `1.0`:** rejected. Terminals, leases and environments are new, and the live tests of two VM providers run only on request. A mistake there stays until `2.0`.
- **Release `1.0` with no freeze:** rejected. The number then says nothing.
- **Ignore unknown request fields:** rejected. It is the usual rule, and it lets an older server drop a safety requirement without a word.
- **A `critical` list of fields that the server must know:** rejected. A client must remember to mark a field, and a misspelled field is never marked.
- **Keep exact version matching:** rejected. Each new minor version then breaks every older server.
- **A version number per stable profile:** rejected. Each request then depends on two numbers, and a client has to handle every pair.
- **Client sends a list of versions:** rejected. Inside one major version, the highest one is enough. A client that also speaks `0.2.0` can open again with it.
- **Keep `code` jobs in `axp.execution`:** rejected. A stable profile must not depend on an engine that runs client code inside the server.
- **Refuse the `container` tier without `axp.environment`:** rejected. A server with that default tier then loses every MCP session, and RFC 0006 already refuses each process.
- **`1.0` for all crates:** rejected. The embedding API changed in both of the last two patch releases.
- **Drop `0.2.0` at `1.0`:** rejected. Clients and servers then must upgrade on the same day.

## Unresolved questions

- **Embedding API:** whether a product that embeds `axp-core` needs a stable Rust API at `1.0`. The pilot in section 13 answers it.
- **Outside security review:** who does it, and whether it is paid. It blocks `1.0.0`, so it needs a name before the release candidate.
