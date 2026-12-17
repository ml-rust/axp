# Conformance suite

`axp-conformance` checks an AXP server over HTTP and SSE. The server can use any language. A server can claim "AXP `1.0`" when it implements `axp.core` and the suite passes for every stable profile that the server offers (RFC 0010 section 12).

## What the server needs

- It serves the AXP paths of RFC 0010 section 8 under one base URL. The paths are fixed: `<base>`, `<base>/job/attach`, `<base>/state/subscribe`, `<base>/artifacts`, `<base>/artifacts/{id}`.
- It runs on a host where the suite can name a workspace directory. The directory must exist on the host of the server and lie under the workspace root of the server.
- It offers at least one sandbox tier that the suite can open (`kernel-lsm`, `process-token` or `dev-none`).
- It accepts `session.open` with the bootstrap token, when the server has one.

## Run it

```bash
cargo build -p axp-conformance
./target/debug/axp-conformance \
  --url http://127.0.0.1:7300 \
  --token-file ./token \
  --workspace /srv/axp/root/ws \
  --sandbox-tier kernel-lsm \
  --builtin-tools
```

Exit codes:

| Code | Meaning |
|---|---|
| 0 | The evidence supports the claim. The report prints `AXP 1.0 conformant`. |
| 1 | A case failed, a stable profile did not run, or a required case was not exercised. |
| 2 | The run did not start: a bad flag, an unreachable server, or a refused baseline session. |

`--json` prints the same facts as JSON.

## Flags

| Flag | Purpose |
|---|---|
| `--url` | Base URL of the server. Required. |
| `--token`, `--token-file` | Bootstrap bearer token. Without it, the bootstrap token case is not exercised. |
| `--workspace` | Workspace on the host of the server. Required. |
| `--sandbox-tier` | Tier of the suite sessions. Default: try `kernel-lsm`, `process-token`, then `dev-none`. |
| `--profiles` | Stable profiles to run, comma separated. Default: all four. `axp.core` always runs. An unknown or preview name is an error. |
| `--builtin-tools` | The server has the built-in `read_file(path)` of the `axp` program. |
| `--tool`, `--tool-params` | A capability that ends with exit code 0 and no side effect, with its JSON params. |
| `--read-tool`, `--read-tool-path-param` | A capability that reads the file at one path param (default param `path`). |
| `--no-tools` | The server has no capability. The capability cases are then not exercised and do not block the claim. |
| `--long-command` | Shell command that runs long, for the cancel case. Default `sleep 30`. |
| `--max-body-bytes` | Body limit of the server. Default 8388608. |
| `--slow` | Also run the ticket expiry case (31 seconds). |
| `--state-change-hook` | Shell command that makes the host change its state. Needed for the `change_event_and_resume` case. |
| `--timeout-secs` | Timeout of one HTTP request. Default 15. |

## What the suite writes

When the run has command jobs, the suite writes `.axp-conformance-probe.txt` into the workspace through a command job. It reads that file back through the read capability. The suite does not remove it. Without command jobs, the cases that read the file are not exercised.

## The report

The report lists the profiles that ran, the profiles that the server offers and the run skipped, and every case that was not exercised with its reason. The text `AXP 1.0 conformant` appears only when all of these hold:

- `axp.core` and every stable profile that the server offers ran.
- No case failed.
- No required case was left out.

A case is not exercised when the run lacks what it needs, for example no `--state-change-hook`. A case that the claim needs blocks the claim. A case that depends on the server alone (for example `tier_unavailable` when every tier opens) does not.

## Cases

| RFC section | Cases |
|---|---|
| 1 Versions | discovery document, missing and malformed versions, `supported_versions` in the error, higher minor |
| 2 Profiles | default selection, wrong `axp.core` version, required names, preview profiles, core-only sessions |
| 4 Strict requests | unknown fields (top level and nested), `x-` fields, unknown values, wrong types, missing fields, integers above 2^53-1, grant strings, check order, refused `job.start` starts nothing, repeated fields (top level, nested, `job/attach` and `state/subscribe` body and query, `x-` names, check order, starts nothing), repeated names inside `capability` params, approval `input` and `x-` values accepted |
| 5 Execution | command job, exit code, `Last-Event-ID` resume, POST attach, cancel, `wait_ms`, idempotency, unknown job, capability job |
| 6 and 7 Guarantees and grants | unmet guarantee, granted tier, `tier_unavailable`, preview grants |
| 5, 7 and 8 Authorization | missing `proc.spawn`, missing tool grant, `fs.read` outside the workspace, delegation widening, closed session, wrong, missing and foreign tokens, bootstrap token, routes without credentials, `cap_token` in a URL, single-use and bound tickets, ticket expiry |
| 8 State | list, read, batch, subscribe routes, `replay_gap`, change event and resume |
| 8 Artifact | upload, read, byte ranges, 416, read grant |
| 8 HTTP | 415, Host and Origin 403, 413, JSON-RPC envelope errors, bad attach queries |

Sections without a case:

- Approvals (`job.respond` positive path), `dry_run`, `expected_revision`: the RFC gives no way to make a server ask for approval.
- `fs.write_scope`, `net.egress_scope`, `proc.tree_teardown` and escape attacks: these test the sandbox of the host and belong to the sandbox tests of the server.
- Preview profiles and `0.2.0` behavior: outside the stable claim.
- Host-driven state changes without a hook: no wire method changes host state.

The suite checks every response against `schemas/v1.0` and every `details.reason` against `error-reasons.json`. Both are embedded in the binary.

## Errors and fixes

| Message | Fix |
|---|---|
| `the server refused a baseline session` | Check `--token`, that `--workspace` exists on the server host under its workspace root, and that the server offers `--sandbox-tier`. |
| `granted path overlaps a reserved directory` | Windows only: keep the workspace outside the directory that holds the token file or a config file of the server. |
| `no capability to call` | Pass `--builtin-tools`, `--tool` with `--tool-params`, or `--no-tools`. |
| `unknown profile` | Use `axp.core`, `axp.execution`, `axp.state` or `axp.artifact`. |

## Self-check

`cargo nextest run -p axp-conformance` runs the suite against the real router. It also runs the suite against copies of the router that are made wrong on purpose (grants everything, ignores unknown fields, ignores repeated fields, no replay, wrong status codes, reusable tickets, no Host check). The suite must fail on each.

## Check a client

RFC 0010 section 13 asks that a client written only from the RFCs and the schemas passes the client scenarios. The runner checks a client in any language.

The scenarios assume a client that implements protocol `1.0.0` and `0.2.0` and no other version.

### Run it

```bash
axp-conformance client [--scenario <id>]... [--json] [--timeout-secs N] -- <client command> [args]
axp-conformance client --list
```

| Flag | Purpose |
|---|---|
| `--scenario` | Run only this scenario. Repeat it for more. Default: all. |
| `--timeout-secs` | Time that the client gets for one step, at least 1. Default 30. The runner kills the client after that. |
| `--json` | Print the report as JSON. |
| `--list` | Print the scenarios and their RFC sections. |

Exit codes: 0 when every step passed, 1 when a step failed, 2 when the run did not start.

The server flags above keep working. `client` is a separate mode with its own flags.

### What the runner does

For each step the runner:

1. Starts a scripted HTTP server on `127.0.0.1` with a free port. The base URL has a path, for example `http://127.0.0.1:41234/axp`.
2. Runs the client command once. The command gets the task.
3. Reads the one JSON result from stdout.
4. Judges the requests that the server received and the result.

A step fails when the client sends nothing that it must send, sends a request that no scenario expects, crashes, prints no JSON, or does not end in time.

### The task

The task is one JSON document. The client reads it from the environment variable `AXP_SCENARIO`. The same document is on stdin. `AXP_URL` holds the base URL. The runner sets `NO_PROXY` for `127.0.0.1`.

| Member | Meaning |
|---|---|
| `task_format` | Always `1`. |
| `url` | The base URL, the same as `AXP_URL`. |
| `discovery` | `"use"`: read the discovery document first and pick the version from it. `"skip"`: do not use discovery. |
| `open.params` | The `session.open` input of the caller. Send what these params need. Do not add or drop a member. |
| `open.optional_profiles` | Optional. Profiles that the caller accepts to miss in the response. |
| `attach.job_id` | Optional. After the open, attach to this job and read its events. |
| `attach.resume` | Optional. When `true`, attach a second time after the stream ends, to read what comes after. |

`open.params` can have a `protocol_version`. The caller then asks for that version. Without it, the client requests the highest version it implements, or the version from discovery.

The task never says what the answer is. The client decides by RFC 0010 sections 1, 2, 4 and 5.

### The result

The client prints one JSON object to stdout, then exits with code 0. It exits with 0 also when the outcome is `error`. Anything else on stdout fails the step. Logs go to stderr.

```json
{
  "outcome": "success",
  "session": {
    "protocol_version": "1.0.0",
    "tier_as_requested": true,
    "profiles": ["axp.core", "axp.execution"]
  },
  "events": [{ "kind": "progress", "seq": 2 }],
  "last_seq": 3
}
```

| Member | Meaning |
|---|---|
| `outcome` | `"success"` or `"error"`. |
| `session` | Required for `success`. Optional for `error`. |
| `session.protocol_version` | The version from the `session.open` response. |
| `session.tier_as_requested` | `true` only when the caller named a `sandbox_tier` and the response has the same, known tier. An unknown tier is `false`. |
| `session.profiles` | The profile names of the response. |
| `events` | Always present. The events that the client gave to the caller, in order, with `kind` and `seq`. An event with an unknown kind is skipped and not listed. Empty when there is none. |
| `last_seq` | Always present. The last `seq` that the client saw, also of a skipped event. `null` when there was none. After a resume it is the last of the second stream. |
| `error` | Required for `error`. |

The `error` object:

| Member | Meaning |
|---|---|
| `class` | One of the classes below. |
| `code`, `retryable` | Required for class `rpc`. They come from the JSON-RPC error. `retryable` is `false` when the error has none. |
| `missing_profiles` | Required for class `profile`. The names that the response lacks. |
| `reason`, `message` | Optional. For people. The runner does not judge them. |

| Class | Use it when |
|---|---|
| `rpc` | The server answered with a JSON-RPC error. |
| `refused` | The client refused the input of the caller and sent nothing for it. |
| `version` | No version can be agreed, or the response has a version that the request cannot get. |
| `profile` | The response lacks a profile that the caller needs. |
| `response` | The answer of the server cannot be read. |
| `transport` | The network or HTTP failed. |

### What the runner judges in the requests

- **Count and order:** each request must match the next scripted exchange. Any other request fails. Free requests: the discovery `GET`, and `session.close`.
- **`session.open`:** `protocol_version` is `1.0.0` or `0.2.0`. A `1.0.0` request must match `schemas/v1.0/session.open.request.json`, so it has no `workspace`, no `features`, no unknown field and no bare tool word. A `0.2.0` request has only the fields of `schemas/v0.2/request-fields.json`, and every grant follows section 4.
- **Params:** the params must equal the facts of the scenario. The comparison ignores members that are `null` and the order of object members. The profile versions of a `0.2.0` request are `0.2`.
- **`job/attach`:** the credentials of the session as `Authorization: Bearer` or in the body, never in the URL. The session id. The job id. `format` is absent on `1.x` and `structured` on `0.2.0`. `Last-Event-ID` is the last `seq` that the client saw. A `1.0.0` body must match `schemas/v1.0/job.attach.request.json`.
- **Envelope:** `jsonrpc` is `"2.0"`, and the request has an `id` and an object `params`.

### Scenarios

| Scenario | RFC 0010 | What the client must do |
|---|---|---|
| `version_discovery` | s1 | Pick the highest listed version that it implements. Use `0.2.0` for a document without `supported_versions` only when `protocol_version` is `0.2.0`. Open nothing when no version fits. |
| `version_fallback` | s1, s2 | Retry once with `0.2.0` after `unsupported_protocol_version` without `details.supported_versions`. Not when versions are listed. Not twice. Not when the input needs more than `0.2.0` has. Send `0.2` for the stable profiles. |
| `version_in_response` | s1, s6 | Refuse a session version above the request, an unknown version, and `0.2.0` for a `1.0.0` request. |
| `profile_check` | s1, s2 | Fail when the response lacks a required or asked profile. Accept it when the caller marked the profile optional. |
| `tolerant_response` | s5 | Ignore unknown response fields, names and values. Report an unknown `granted_tier` as not the requested tier. Use `code` and `retryable` for an unknown error reason or kind. |
| `strict_input` | s1, s4 | Send no bare tool word on `1.0.0`. Refuse a bare word, a broken grant and an unknown field on `0.2.0`. Refuse `workspace` on `1.0.0`. Accept `tool:<name>` on `0.2.0`. |
| `job_events` | s5, s8 | Skip unknown event kinds and keep their `seq`. Resume with `Last-Event-ID` set to the last `seq` seen. Ask for `format=structured` on `0.2.0` and for no `format` on `1.x`. |

`axp-conformance client --list` prints the steps of each scenario. The text report names the rule of each failed step.

### Start from this example

The example `crates/axp-conformance/examples/client_adapter.rs` is the adapter for the Rust client. It reads the task, calls `axp-client`, and prints the result. Write the same small program on top of your own client library.

```bash
cargo build -p axp-conformance --example client_adapter
./target/debug/axp-conformance client -- ./target/debug/examples/client_adapter
```

The shape of an adapter, in pseudocode:

```text
task = parse(env AXP_SCENARIO)
if task.discovery == "use": version = pick_version(GET task.url)
result = open_session(task.url, task.open.params, version, task.open.optional_profiles)
if open failed: print {"outcome": "error", "error": {...}}; exit 0
if task.attach: read events; resume when task.attach.resume
print {"outcome": "success", "session": {...}, "events": [...], "last_seq": ...}
exit 0
```

Run the adapter with one flaw to see how the runner fails it. The first argument selects the flaw, for example `client_adapter silent-downgrade`. The tests in `tests/client_check.rs` do this for each flaw.

`tests/client_check.rs` runs every client scenario against `axp-client` through the adapter. It also runs wrong clients that must fail: a silent downgrade, a bare tool word on `0.2.0`, a missing profile that nobody notices, a stream that stops at an unknown event kind, a resume from the wrong id, a client that prints nothing, prints nonsense, crashes or hangs.
