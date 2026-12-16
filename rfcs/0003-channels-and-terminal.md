# RFC 0003 — Channels and the Terminal Profile

|                    |                                                    |
| ------------------ | -------------------------------------------------- |
| **Status**         | Accepted                                           |
| **Author(s)**      | AXP Maintainers                                    |
| **Created**        | 2026-12-12                                         |
| **Tracking issue** | https://github.com/ml-rust/axp/discussions/5       |
| **Supersedes**     | —                                                  |

## Summary

This RFC adds **channels**: session-scoped, two-way, ordered streams between a client and a host. A channel separates control from data. JSON-RPC opens, inspects and closes a channel (control plane). A negotiated data-plane binding carries its frames. Every host that offers channels supports one baseline binding, WebSocket. Other bindings, such as WebRTC, are defined by later profiles.

Two profiles carry the design:

- **`axp.channel` `0.1`:** the generic contract: identity, grants, attachments, delivery classes, flow control, replay, lifecycle and bindings.
- **`axp.terminal` `0.1`:** the first channel kind, an interactive PTY. It makes `pty.open` an implemented grant, and it tests the generic contract against a real workload. An optional screen snapshot lets an agent read what the terminal shows through `state.read`, without replaying escape codes.

Both profiles are additive. The protocol version stays `0.2.0`.

## Motivation

AXP has two stream types today. Both flow one way, from host to client:

- **Job logs** (`<base>/job/attach`): output of a finished or running job.
- **State events** (`<base>/state/subscribe`): changes to read-only host state.

Several workloads in the AXP charter need a stream in both directions that stays open:

| Workload | Host to client | Client to host |
| --- | --- | --- |
| Interactive terminal | PTY output | Keystrokes, resize, signals |
| Remote desktop | Screen frames | Pointer and keyboard input |
| Browser agent | Page events, screenshots | Navigation and input |
| Industrial telemetry | Sensor readings | Setpoints under a control grant |
| Simulation | Continuous results | Steering parameters |

Without a common contract, each profile invents its own stream, its own authorization and its own reconnect rules. RFC 0002 deferred `channel.*` and the control/data-plane split to this RFC, together with a working PTY provider. `pty.open` has failed with `grant_unimplemented` since release `0.3.0`.

The charter (`docs/AXP-ARCHITECTURE.md` §1.6) requires high-throughput and real-time data to use a negotiated data-plane transport instead of JSON-RPC. This RFC defines that negotiation once, for every kind.

## Guide-level explanation

### Opening a terminal

A client negotiates `axp.terminal` and asks for terminal grants:

```jsonc
// POST <base>/ session.open
{
  "protocol_version": "0.2.0",
  "resources": [{ "kind": "workspace", "id": "/home/dev/project" }],
  "sandbox_tier": "kernel-lsm",
  "profiles": { "axp.channel": ["0.1"], "axp.terminal": ["0.1"] },
  "required_profiles": ["axp.terminal"],
  "capabilities": ["fs.read($workspace)", "fs.write($workspace)", "proc.spawn", "pty.open"]
}
```

The response reports `pty.open` as three runtime-enforced channel grants:

```jsonc
"profiles": {
  "axp.core":     { "version": "0.2" },
  "axp.channel":  { "version": "0.1" },
  "axp.terminal": { "version": "0.1" }
},
"grants": [
  { "grant": "channel.open(terminal)",    "enforced_by": "runtime", "guarantees": ["channel.open_gate"] },
  { "grant": "channel.control(terminal)", "enforced_by": "runtime", "guarantees": ["channel.control_gate"] },
  { "grant": "channel.observe(terminal)", "enforced_by": "runtime", "guarantees": ["channel.observe_gate"] }
  // fs.* and proc.spawn grants as in RFC 0002
]
```

The client opens a channel. The shell starts under the session's sandbox tier, exactly like a `command` job:

```jsonc
// POST <base>/ channel.open
{ "session_id": "s_1", "kind": "terminal",
  "params": { "argv": ["/bin/bash", "-l"], "cwd": "$workspace", "cols": 120, "rows": 40 } }
// result
{ "channel_id": "c_1", "kind": "terminal", "state": "open",
  "directions": { "down": { "delivery": "reliable" }, "up": { "delivery": "reliable" } },
  "binding": { "binding": "ws", "path": "<base>/channel/attach" },
  "limits": { "max_frame_bytes": 65536, "window_bytes": 1048576, "replay_bytes": 1048576 } }
```

The client attaches over WebSocket as the controller:

```text
GET <base>/channel/attach?session_id=s_1&channel_id=c_1&role=control
Authorization: Bearer <cap_token>
Upgrade: websocket
```

On the socket:

- **Binary messages** carry data: an 8-byte sequence number, then the payload. Host-to-client payloads are PTY output. Client-to-host payloads are keystrokes.
- **Text messages** carry JSON control frames. `resize` and `signal` carry a sequence number in the same sequence as keystrokes, so they keep their order across a reconnect. `hello`, `ack`, `end` and `error` manage the connection and carry none.

If the connection drops, the shell keeps running. The client reattaches with `from_seq` and receives what it missed, as long as the gap is inside the replay window. It resends any keystroke the host did not acknowledge. The host writes each one to the PTY at most once.

### Watching without control

A reviewer agent gets a delegated session that can watch one terminal but not type:

```jsonc
// POST <base>/ session.delegate
{ "session_id": "s_1", "capabilities": ["channel.observe(terminal,c_1)"] }
```

The child session attaches to `c_1` with `role=observe`. It receives the same output. It cannot reach the parent's other terminals. Any data it sends closes its socket with a policy error. One controller and many observers can attach at once. Each attachment has its own window, so a slow observer is detached instead of stalling the terminal.

### Reading the screen

An agent that only needs the current screen reads it as host state:

```jsonc
// POST <base>/ state.read
{ "session_id": "s_1", "uri": "state://channel/c_1/screen" }
// result value
{ "cols": 120, "rows": 40, "cursor": { "row": 4, "col": 2, "visible": true },
  "alternate_screen": false, "down_seq": 812,
  "lines": ["$ cargo build --release", "   Compiling axp-core v0.3.0", "    Finished `release` profile", "", "$"] }
```

### Closing

`channel.close` hangs up the terminal: the host sends `SIGHUP` to the process group, then `SIGKILL` after a grace period. The grant report says whether that also reaches processes that left the group (§7). If the shell exits first, the host sends an `end` frame with the exit status and closes the channel. A closed channel stays readable until the session ends, so a late client still sees the final output.

## Reference-level explanation

### 1. Profiles and versioning

> **Protocol `1.x`:** [RFC 0010](0010-v1-scope-and-compatibility.md) replaces the meaning of an omitted `profiles`. This section stays in force for `0.2.0`.

| Profile | Version | Contents |
| --- | --- | --- |
| `axp.channel` | `0.1` | `channel.open`, `channel.status`, `channel.list`, `channel.close`, `channel.attach_ticket`, `<base>/channel/attach`, the `ws` binding, channel grants and guarantees |
| `axp.terminal` | `0.1` | The `terminal` channel kind, the `pty.open` grant alias, teardown guarantees, and the optional member `snapshot` |

- **Dependency:** a channel kind profile depends on `axp.channel`. The server negotiates a kind profile only together with `axp.channel`. When the request's `profiles` map lists a kind profile without `axp.channel`, a required kind profile fails with `profile_unavailable` and `details.missing: ["axp.channel"]`, and an optional one is left out. When `profiles` is omitted, the server adds `axp.channel` whenever it adds a kind profile.
- **Per-profile versions:** each profile negotiates its own version. `axp.channel` and `axp.terminal` start at `0.1`, while `axp.core` stays at `0.2`.
- **Optional members:** `axp.channel` lists optional data-plane bindings beyond `ws` in `optional`, for example `["webrtc"]`. `ws` is required and never listed.
- **Kinds are profiles:** each channel kind comes from exactly one profile. Core defines no kind. Vendor kinds use `x-<vendor>.<kind>` inside a vendor profile.
- **Protocol version:** unchanged at `0.2.0`. Every addition here is additive under RFC 0002 §1.

### 2. Channel model

A channel connects a client to a **source**: the thing on the host that produces and consumes the channel's data. The kind defines the source. For `terminal`, the source is a PTY and its process group.

| Field | Meaning |
| --- | --- |
| `channel_id` | Opaque id, unique on the host for the host's lifetime. Never reused. |
| `session_id` | The session that opened the channel (the owner). |
| `kind` | Channel kind, from a negotiated kind profile. |
| `resource` | Optional `ResourceRef` the channel acts on. It must be bound to the owner session. The kind defines whether it is required. |
| `state` | `open` or `closed`. |
| `directions` | `down` (host to client) and `up` (client to host). The kind defines which directions exist and their delivery class. |
| `close_reason` | On `closed` only: `client`, `source_ended`, `session_ended`, `revoked`, `interrupted` or `error`. |
| `detail` | On `closed` only: kind-defined detail, such as an exit status. |

**Frame categories:**

| Category | Examples | Sequenced | Replayed | Acknowledged |
| --- | --- | --- | --- | --- |
| Transport control | `hello`, `ack`, `end`, `error` | No | No | No |
| Source control | Terminal `resize` and `signal` | Yes, in the same sequence as source data | With source data | Yes |
| Source data | PTY bytes | Yes | In `reliable` directions | Yes |

Source control and source data share one sequence per direction. A `resize` between two keystrokes keeps its place on resend and replay.

**Delivery classes:**

| Class | Order | Loss | Replay | Use |
| --- | --- | --- | --- | --- |
| `reliable` | Ordered | Never silent. An attachment receives every frame from its start, or it receives an explicit error (§5). | Yes, within retention | Terminal I/O, commands, transactions |
| `latest` | Ordered | The host drops older unsent frames for an attachment whose window is full. Every frame stands alone. | No | Independent screenshots, sensor snapshots |

- **Extensible registry:** core defines `reliable` and `latest`. Kind profiles and bindings can define more, such as codec-aware video or deadline-bound audio. Vendor classes use `x-<vendor>.<name>`. A binding that carries media in its own format, such as WebRTC media tracks, defines its own semantics and does not imitate the `ws` frame contract.
- **Sequence numbers:** each direction numbers its sequenced frames from `0` upwards, with no reuse. A `latest` direction can skip numbers. A `reliable` direction never does.

**Retention and live delivery are separate:**

- **Retention** is history. The host keeps the most recent `replay_bytes` of `down` frames in one buffer per channel. The oldest frames leave first. Retention is never a delivery promise.
- **Live delivery** is per attachment. Each attachment has its own cursor into the buffer and its own window (§5).
- **Source reading:** while a controller is attached, the host reads the source only when the controller's window has room. A slow controller therefore pauses the source. For a terminal, the process blocks on its next write. With no controller attached, the host keeps reading, and retention drops the oldest frames.
- **Observers never pause the source** and never slow any other attachment.

### 3. Methods

All methods take `session_id` and authenticate with `Authorization: Bearer <cap_token>` (or `cap_token` in params, as for other methods).

| Method | Params | Result |
| --- | --- | --- |
| `channel.open` | `kind`, `resource` (optional `ResourceRef`), `params` (kind-defined object), `bindings` (optional preference list, default `[{"binding":"ws"}]`), `idempotency_key` (optional) | `channel_id`, `kind`, `state`, `directions`, `binding`, `limits` |
| `channel.status` | `channel_id` | `channel_id`, `kind`, `state`, `owner_session_id`, `attachments` (`role`, `attached_at_millis`), `down_seq`, `up_seq`, `close_reason`, `detail` |
| `channel.list` | `kind` (optional) | `entries`: the `channel.status` result for each channel this session can reach (§4) |
| `channel.close` | `channel_id` | `ok` |
| `channel.attach_ticket` | `channel_id`, `role` (`observe` or `control`) | `ticket`, `expires_at_millis` |

- **Idempotent open:** `idempotency_key` follows the `job.start` rules (RFC 0002 §5). The key is scoped to the session. The request fingerprint covers `kind`, `resource`, `params` and `bindings`. A retry with the same fingerprint returns the recorded channel, even when it has closed, and starts nothing new. A different fingerprint fails with `idempotency_conflict`. The host keeps the entry for the session's lifetime.
- **`channel.attach_ticket`:** same rules as RFC 0001 attach tickets: 30 seconds, single use, bound to one session, one channel and one role, dead when the session ends, redacted from logs.

**Limits:**

The `limits` object in the `channel.open` result and in `hello` carries the per-channel values:

| Limit | Meaning |
| --- | --- |
| `max_frame_bytes` | Largest payload of one sequenced frame. |
| `window_bytes` | Unacknowledged bytes in flight, per attachment and direction. |
| `max_up_frames` | Unacknowledged `up` frames in flight, data and source control together. Bounds a client that sends many small frames, such as single keystrokes. |
| `replay_bytes` | Retained `down` bytes. |
| `max_observers` | Observer attachments at once. |
| `controller_stall_ms` | Longest time a controller's window can stay full before the host detaches it (§5). |
| `ping_interval_ms` | Interval of host WebSocket pings (§5). |

Host policy also bounds these. Each limit fails as shown:

| Host-wide or per-session limit | Error |
| --- | --- |
| Open channels per session | `channel.open` fails with `resource_limit`. |
| Total buffered bytes per session | `channel.open` fails with `resource_limit`. |
| Outstanding attach tickets per session | `channel.attach_ticket` fails with `resource_limit`. |
| Observers per channel | The attach fails with `resource_limit`. |
| Sequenced frames per second per attachment | The host sends `error` with kind `rate_limited`, then closes with `1008`. |
| Retention of closed channels | The host frees the buffer. A later attach fails with `replay_gap`. |

### 4. Grants and guarantees

| Grant | Allows | Guarantee | Enforced by |
| --- | --- | --- | --- |
| `channel.open(<kind>)` | Opening a channel of that kind | `channel.open_gate` | `runtime` |
| `channel.control(<kind>)` | Attaching as controller to any reachable channel of that kind | `channel.control_gate` | `runtime` |
| `channel.control(<kind>,<channel_id>)` | Attaching as controller to that one channel | `channel.control_gate` | `runtime` |
| `channel.observe(<kind>)` | Attaching as observer to any reachable channel of that kind | `channel.observe_gate` | `runtime` |
| `channel.observe(<kind>,<channel_id>)` | Attaching as observer to that one channel | `channel.observe_gate` | `runtime` |

- **Grant syntax:** arguments are separated by a comma with no space, like every other capability string. The host rejects whitespace inside the parentheses with `invalid_params`.
- **Reach:** a session reaches the channels owned by itself, by its ancestor sessions and by its descendant sessions. It never reaches channels in unrelated sessions. `channel.list` returns exactly the reachable channels that some grant of the session covers. Jobs stay owner-only. Channels reach across the delegation tree because delegation is how a reviewer gets access to its parent's terminal.
- **Instance grants:** a grant with a `channel_id` covers that channel only. A harness with ten terminals can hand a reviewer one of them. The named channel must be reachable when the grant is issued, or the call fails with `not_found`. In practice, instance grants arrive through `session.delegate`.
- **No implication between grants:** `channel.control` does not imply `channel.open`, and neither implies the other. A delegated controller can type into an existing terminal without the right to start new ones.
- **Control includes observation:** a controller receives `down`. A session that holds a `channel.control` grant needs no matching `channel.observe` grant to read.
- **Kind-defined grants:** a kind can require more grants at open time. `terminal` requires `proc.spawn` (§7).
- **Closing:** `channel.close` requires a `channel.control` grant that covers the channel.
- **Delegation:** a kind-wide grant narrows to an instance grant, and `control` narrows to `observe`. Any widening fails with `delegation_widens`: an instance grant to a kind-wide grant, one instance to another, or `observe` to `control`.
- **Guarantee scope:** the three gates promise that the runtime checks the grant before it opens, attaches or closes. They say nothing about what the source can do. That depends on the kind and the sandbox tier.

### 5. Attachments

One replay buffer, one window per attachment:

```mermaid
flowchart LR
    pty["PTY<br/>source"] --> buf["Replay buffer"]
    buf --> ctl["Controller<br/>drives backpressure"]
    buf --> oa["Observer A<br/>keeps up"]
    buf --> ob["Observer B<br/>too slow: detached"]
    ctl -. "window full: pause source" .-> pty
    classDef ok stroke:#16a34a,stroke-width:2px
    classDef bad stroke:#dc2626,stroke-width:2px,stroke-dasharray:4 3
    class ctl,oa ok
    class ob bad
```

- **Roles:** `control` or `observe`, fixed for the life of the attachment.
- **One controller:** at most one `control` attachment per channel at a time. A second fails with kind `conflict`, reason `channel_controller_busy`, and `details.attached_at_millis`. Taking control away from a current controller belongs to a later leases RFC.
- **Many observers:** up to `max_observers`. An extra one fails with reason `resource_limit`.
- **Own window and cursor:** each attachment acknowledges `down` frames on its own. One attachment's acknowledgements never open another's window.
- **Slow observer:** when an observer's cursor falls behind the oldest retained frame, the host sends `error` with reason `slow_consumer`, `details.earliest_seq` and `details.latest_seq`, then closes with `1013`. The observer can reattach from the live edge or re-read state.
- **Slow controller:** when a controller's window stays full for longer than `controller_stall_ms`, the host detaches it the same way. The source resumes, and the control slot frees.
- **Liveness:** the host sends a WebSocket ping every `ping_interval_ms`. An attachment that misses two pongs is detached. A dead connection never holds the control slot.
- **Connection loss:** detaches, nothing more. The channel and its source keep running. The `control` slot frees immediately.
- **Closed channels:** an `observe` attachment to a closed channel replays the retained `down` frames, then the `end` frame, then the host closes the socket. A `control` attachment to a closed channel fails with kind `conflict`, reason `channel_closed`.

### 6. The `ws` binding

Every `axp.channel` host implements `ws`. It runs on the same listener as the JSON-RPC endpoint, over a Unix socket or TCP.

**Upgrade request:**

```text
GET <base>/channel/attach?session_id=<id>&channel_id=<id>&role=<observe|control>[&from_seq=<n>]
Authorization: Bearer <cap_token>          (non-browser clients)
GET <base>/channel/attach?channel_id=<id>&role=<observe|control>&ticket=<ticket>[&from_seq=<n>]   (browsers)
```

- **Checks:** the upgrade runs the same transport checks as other routes: `Host`, `Origin`, authentication, then profile availability, then grant, then parameters (RFC 0002 §3 order).
- **`Origin`:** every other route rejects any request that carries `Origin` with `403`, and this route keeps that default. Browsers always send `Origin` on a WebSocket upgrade. A host that serves a browser client lists that client's origins in the host policy `channel_allowed_origins`, which applies to `<base>/channel/attach` only. An upgrade whose `Origin` is not on the list fails with `403` before the upgrade. This blocks cross-site WebSocket hijacking.
- **Ticket target:** a ticket is redeemed only when the query's `channel_id` and `role` match the ticket. A mismatch fails with `401` and consumes the ticket, as on `job/attach`.
- **Failures before the upgrade** return the usual HTTP status with an `ErrorDetail` body: `400` (`resource_limit`), `401`, `403`, `404`, `409` (`replay_gap`, `channel_controller_busy`, `channel_closed`) or `501`.
- **`cap_token` in the query** is rejected with `401`, as on `job/attach` since release `0.3.0`.

**Messages after the upgrade:**

| WebSocket message | Content |
| --- | --- |
| Binary | One source data frame: 8-byte big-endian unsigned `seq`, then the payload. Payload length is at most `max_frame_bytes`. |
| Text | One control frame: a JSON object with a `type` field. A source control frame also carries `seq`. A transport control frame carries none. |

**Transport control frames:**

| `type` | Sender | Fields | Meaning |
| --- | --- | --- | --- |
| `hello` | Host, first message | `channel_id`, `role`, `down_next_seq`, `up_next_seq`, `limits` | Attachment accepted. `up_next_seq` is the next `up` seq the host expects. |
| `ack` | Both | `dir`, `seq` | Cumulative: every sequenced frame up to `seq` in direction `dir` arrived (`down`) or was applied (`up`). Opens the window. |
| `end` | Host | `close_reason`, `detail` | The channel closed. The host closes the socket after it. |
| `error` | Host | `ErrorDetail` | A protocol error. The host closes the socket after it. |

Kind profiles define source control frame types. A host closes, with `1008`, an `observe` attachment that sends anything other than `ack`. A receiver ignores unknown transport control types.

**Applying `up` frames:**

- **Order:** the host applies `up` frames in `seq` order.
- **Received frames always apply:** once a frame arrives, the host applies it even if the connection then drops.
- **Applied, not executed:** the host sends `ack` for an `up` seq only after it applied that frame completely to the source. Each kind defines "applied". For a terminal, it means every byte reached the PTY. It never means the shell ran a command.
- **No partial acknowledgement:** if applying a frame fails part way, the host closes the channel with `close_reason: "error"` and `detail.last_applied_seq`. It never acknowledges a partly applied frame.
- **Resend after reconnect:** the client keeps every unacknowledged `up` frame. After reattach, it resends from `hello.up_next_seq`, which is one past the highest seq the host received. The host discards any frame below `up_next_seq`. Each `up` seq therefore reaches the source at most once, and a resend fills every gap.
- **Input window:** a client keeps its unacknowledged `up` frames within both `window_bytes` and `max_up_frames`. A frame that exceeds either limit is not accepted and does not advance `up_next_seq`. The host sends `error` with reason `up_window_full` and `details.up_next_seq`, then closes with `1013`. Frames accepted before it still apply. The client reattaches and resends from `up_next_seq`. A client that respects both limits never receives this error.
- **Stronger semantics** belong to the kind. A kind that needs application-level confirmation, such as an accepted industrial command, sends it as a `down` source control frame.

**Replay and reconnect:**

- **`down`:** a reattaching client passes `from_seq`, the first frame it lacks. Inside retention, the host replays from there, source control frames included. Outside it, the upgrade fails with `409`, reason `replay_gap`, `details.earliest_seq` and `details.latest_seq`. Omitted `from_seq` starts at the live edge.
- **`latest` directions** ignore `from_seq` and start at the live edge.

**WebSocket close codes:** `1000` after `end`, `1002` for a malformed frame (a binary frame shorter than 8 bytes, a `seq` that skips ahead in a `reliable` direction, or an `ack` beyond the last sent `seq`), `1008` for a policy error (an observer sent data, a grant was revoked, or a rate limit was hit), `1009` for a frame over `max_frame_bytes`, `1011` for a host error, `1013` for `slow_consumer` and `up_window_full`.

### 7. The `terminal` kind (`axp.terminal` `0.1`)

**Open params:**

| Param | Default | Meaning |
| --- | --- | --- |
| `argv` | Host policy default shell | Program and arguments. A host can refuse argv it does not allow, with reason `invalid_params`. |
| `cwd` | `$workspace` | Working directory. Accepts `$workspace` and `$workspace/<relpath>`. |
| `env` | Host policy | Extra environment variables. The host filters them by policy. |
| `cols`, `rows` | `80`, `24` | Initial window size. |
| `term` | `xterm-256color` | Value of `TERM`. |

- **Grants at open:** `channel.open(terminal)` and `proc.spawn`. A session without a `workspace` fails with `workspace_required`, as for `command` jobs.
- **Sandbox:** the process runs under the session's sandbox tier with the same enforcement as a `command` job. The grant report for `fs.*` applies unchanged.
- **Terminal device:** the host opens the PTY's terminal side before the sandbox applies, and the process inherits it as stdin, stdout and stderr. Interactive programs such as `sudo`, `ssh`, `less` and editors also open `/dev/tty`. The sandbox therefore adds `/dev/tty` with read, write and device-ioctl rights. `/dev/tty` opens only the caller's own controlling terminal, so it reaches no other device. The sandbox grants no other `/dev` path for a terminal.
- **Process group:** the process leads a new session and process group, with the PTY as its controlling terminal.
- **Directions:** `down` is `reliable` PTY output. `up` is `reliable` input, written to the PTY in `seq` order.
- **Source control frames, `up` only:**

  | `type` | Fields | Applied when |
  | --- | --- | --- |
  | `resize` | `seq`, `cols`, `rows` | The window size is set and `SIGWINCH` is sent. |
  | `signal` | `seq`, `name` (`INT`, `TERM`, `HUP`, `QUIT`, `KILL`) | The signal is sent to the process group. |

- **Close:** `channel.close` sends `SIGHUP` to the process group, then `SIGKILL` after a host-defined grace period (default 2 seconds). `close_reason` is `client`.
- **Source end:** when the process group leader exits, the host drains remaining output, sends `end` with `close_reason: "source_ended"` and `detail: { "exit_code": <n> }` or `{ "signal": "<name>" }`.
- **`pty.open` alias:** in a session that negotiates `axp.terminal`, `pty.open` expands to `channel.open(terminal)`, `channel.control(terminal)` and `channel.observe(terminal)`. The response reports the three expanded grants. Without `axp.terminal`, `pty.open` keeps failing with `grant_unimplemented`.
- **Platforms:** Linux and macOS. When a host cannot provide a PTY under the requested tier, `session.open` refuses the `channel.open(terminal)` grant (and `pty.open`) with `grant_unimplemented`. The error comes at `session.open`, never later at `channel.open`.

**Teardown guarantees** on the `channel.open(terminal)` grant:

A process that starts a new session or process group leaves the terminal's group. Signals to the group no longer reach it. Closing the PTY, signalling the group, killing every descendant and destroying the environment are four different results, so the host names the one it delivers:

| Guarantee | Promise | Does not promise | Current runtime |
| --- | --- | --- | --- |
| `terminal.group_teardown` | Close and session end signal the terminal's process group, then close the PTY. | Descendants that left the group keep running. | Offered |
| `proc.tree_teardown` | Close and session end kill every descendant, through a containment boundary such as cgroup v2 `cgroup.kill`, a container or a VM. | Effects outside the host, such as remote API calls. | Not offered |

A client that needs full cleanup sends `required_guarantees: ["proc.tree_teardown"]`. A host that cannot deliver it fails `session.open` with `guarantee_unavailable` (RFC 0002 §4).

**Screen snapshot (optional member `snapshot`):**

An agent often needs what the terminal shows now, not the escape-code history. When `axp.terminal` lists `snapshot` in `optional` and the session also negotiates `axp.state`, the host publishes each terminal's screen as host state:

```text
state://channel/<channel_id>/screen
```

`state.read` returns:

| Field | Meaning |
| --- | --- |
| `cols`, `rows` | Current window size. |
| `cursor` | `row`, `col`, `visible`. |
| `alternate_screen` | `true` while a full-screen program, such as an editor, uses the alternate screen. |
| `lines` | The visible rows as plain text, trailing spaces removed. No colour or style in `0.1`. |
| `title` | Window title, when the program set one. |
| `down_seq` | The last `down` seq the snapshot includes. |

The state entry keeps its own `revision`, which the state store assigns as for any entry. `down_seq` ties the snapshot to the channel stream.

- **Access:** entries under `state://channel/` are the first grant-gated host state. Reading a screen requires a `channel.observe` or `channel.control` grant that covers the channel. The rule applies to `state.read`, `state.read_batch`, `state.list` and `state.subscribe`. A read of an uncovered screen fails with `not_found`, a list leaves it out, and a subscription receives no events for it. Other state entries keep their current access rule.
- **Changes:** `state.subscribe` with prefix `state://channel/<channel_id>/` reports new revisions. The host can merge rapid changes into one event.
- **Rendering:** the host keeps a terminal emulator per channel and renders from it. The snapshot follows the `down` stream, so `down_seq` matches a point in it exactly.

### 8. Lifecycle

- **Owner session ends** (`session.close`, expiry, idle timeout, parent revocation): every channel it owns closes with `session_ended`. Attachments close with `end`. A terminal gets the `channel.close` treatment.
- **Attaching session ends:** its attachments close. The channel stays open.
- **Revocation:** when a grant stops holding for an attachment (for example its delegated session is revoked), the host closes that attachment with code `1008` at once.
- **Idle timeout:** a live attachment counts as activity for the attaching session and for the channel's owner session. Data, `ack` frames and pongs all count. A channel with no attachment keeps no session alive. Source output alone is not activity. A workload that must run unattended needs a host with no idle timeout, or an attached client.
- **Retention:** a closed channel keeps its `down` replay buffer until its owner session ends, within the host limits of §3. A later `observe` attach to a freed buffer fails with `replay_gap`.
- **Host restart:** on a non-durable host, every channel ends with its session. A durable host (RFC 0002 §5) marks open channels `closed` with `close_reason: "interrupted"`, unless the kind can reattach its source and `lifecycle.reattach_running` is `true`. A retried `channel.open` with a known `idempotency_key` returns the interrupted channel and starts nothing. `axp.terminal` `0.1` never reattaches a terminal after restart.

### 9. Other bindings

A binding moves the data plane off the WebSocket. The control plane stays in JSON-RPC.

- **Naming:** profile-defined names (for example `webrtc`) or `x-<vendor>.<name>`.
- **Negotiation:** the client lists preferences in `channel.open` `bindings`, each with binding-defined `params` (for example an SDP offer). The host picks the first it supports and returns `binding` with its own `params` (for example an SDP answer). A request that lists no supported binding fails with reason `binding_unsupported`.
- **Governance stays with AXP:** grants, roles, `channel.status`, `channel.close`, session end and revocation apply unchanged. When a channel closes or an attachment loses its grant, the host tears down the external transport within the same bounds as a WebSocket close.
- **Frame rules:** a binding defines how it carries `seq`, `ack` and control frames, or it states which delivery classes it does not support.

### 10. Audit events

`session.audit` gains four events. They record no data frame contents.

| `event` | Extra fields |
| --- | --- |
| `channel_opened` | `channel_id`, `kind` |
| `channel_attached` | `channel_id`, `role`, `attaching_session_id` |
| `channel_detached` | `channel_id`, `role`, `attaching_session_id` |
| `channel_closed` | `channel_id`, `close_reason` |

### 11. Error reasons

New reasons use existing kinds and codes (RFC 0002 §6). Limits reuse `resource_limit`, with `details.limit` naming the limit. An unknown channel reuses `not_found`, as for unknown jobs and sessions.

| Reason | JSON-RPC code / HTTP | Kind |
| --- | --- | --- |
| `channel_kind_unsupported` | `-32602` / `400` | `invalid_params` |
| `binding_unsupported` | `-32602` / `400` | `invalid_params` |
| `resource_limit` (existing) | `-32602` / `400` | `invalid_params` |
| `not_found` (existing) | `-32001` (`NOT_FOUND`) / `404` | `invalid_params` |
| `channel_controller_busy` | `-32005` / `409` | `conflict` |
| `channel_closed` | `-32005` / `409` | `conflict` |
| `slow_consumer` | WebSocket `error` frame, then close `1013` | `conflict` |
| `up_window_full` | WebSocket `error` frame, then close `1013` | `conflict` |
| `rate_limited` | WebSocket `error` frame, then close `1008` | `rate_limited` |

`channel_kind_unsupported` covers a kind whose profile the session did not negotiate. A `channel_id` outside the session's reach returns `not_found`, so a session cannot learn which channels exist elsewhere.

### 12. Rust crate impact

| Crate | Change |
| --- | --- |
| `axp-proto` | `channel.*` request and response types, frame types, `AttachTicketTarget::Channel { channel_id, role }`, four audit event variants, `PROFILE_CHANNEL` and `PROFILE_TERMINAL`. |
| `axp-core` | Channel registry and replay buffers, `channel.*` variants in `RuntimeCapability` with two-argument parsing, delegation narrowing for instance grants, `pty.open` expansion, grant-gated `state://channel/` entries. |
| `axp-sandbox` | PTY spawn with `setsid` and a controlling terminal, `/dev/tty` in the Linux and macOS terminal baseline. |
| `axp-transport` | Per-profile version negotiation (today every profile negotiates `0.2`), the `<base>/channel/attach` WebSocket route, `channel_allowed_origins` for that route only. |
| `axp-client` | `channel.*` methods and a WebSocket attach client. |

## Conformance

The conformance suite tests each rule below against a running host, through a WebSocket client written without the Rust crates:

- **Slow observer:** an observer that stops acknowledging is detached with `slow_consumer`. The controller's throughput does not change.
- **Stalled controller:** a controller whose window stays full past `controller_stall_ms` is detached, and the source resumes.
- **Reconnect without duplicates:** a controller that drops mid-stream and resends from `up_next_seq` produces each input byte on the PTY exactly once.
- **Input window:** a controller that exceeds `window_bytes` or `max_up_frames` gets `up_window_full` and close `1013`. Frames accepted before it still apply, and output to other attachments continues.
- **Order across reconnect:** keystrokes, `resize` and `signal` apply in `seq` order across a reconnect.
- **Idempotent open:** a repeated `channel.open` with the same key starts one process. A changed fingerprint fails with `idempotency_conflict`.
- **Instance scope:** a session holding `channel.observe(terminal,c_1)` cannot attach to, list or read the screen of `c_2`.
- **Delegation:** every widening listed in §4 fails with `delegation_widens`.
- **Revocation:** revoking a delegated session closes its live attachments with `1008`.
- **Malformed frames:** a short binary frame, a `seq` that skips ahead and an `ack` beyond the sent `seq` each close the socket with `1002`. An oversized frame closes it with `1009`.
- **Replay gaps:** a `from_seq` outside retention fails with `replay_gap` and correct bounds.
- **Session end:** closing, expiring or idling out the owner session closes its channels and tears down their sources.
- **Limits:** a client that exceeds each limit in §3 gets the listed error, and host memory stays bounded.
- **Sandbox parity:** a terminal process passes the same `fs.read_scope` and `fs.write_scope` tests as a `command` job. It can open `/dev/tty` and no other `/dev` path outside the baseline.
- **Origin:** an upgrade with an `Origin` outside `channel_allowed_origins` fails with `403`. A ticket used with a different `channel_id` or `role` fails with `401`.
- **Gated state:** a session without a covering grant gets `not_found` from `state.read` and `state.read_batch` for a screen, and never sees it in `state.list` or `state.subscribe`.
- **Teardown:** a host that reports `proc.tree_teardown` leaves no descendant running after close, including one that called `setsid`.

## Security implications

- **New authority, explicit grants:** a session gains no channel access without `channel.*` grants. Existing sessions see no change.
- **Observe versus control:** watching never implies typing. Delegation can hand a reviewer output without input.
- **Sandbox unchanged:** a terminal process gets exactly the sandbox and grant report of a `command` job. A terminal adds interactivity, not authority. `proc.spawn_gate` and the `fs.*` guarantees still apply.
- **Controlling terminal injection:** `TIOCSTI` lets a process push input into its own controlling terminal. The process controls only its own PTY, so this reaches no other session. Hosts on Linux 6.2 or later can disable `TIOCSTI` with `dev.tty.legacy_tiocsti=0`.
- **Cross-site WebSocket hijacking:** browsers do not apply CORS to WebSocket upgrades. The default rejects every `Origin`. `channel_allowed_origins` admits named origins on `<base>/channel/attach` only. With the ban on query-string `cap_token`, this blocks hijacking.
- **`/dev/tty`:** the terminal sandbox adds this one path. It resolves to the process's own controlling terminal and grants no other device.
- **Revocation reaches the data plane:** closing a session or revoking a grant closes live sockets and external transports. A binding that cannot meet this rule cannot be offered.
- **Instance scoping:** a reviewer can watch one terminal without reaching the others, so secrets in one terminal stay out of a delegate's reach.
- **Teardown honesty:** the host names its teardown guarantee. A client that needs every descendant gone requires `proc.tree_teardown`, and a host without containment cannot claim it.
- **Resource exhaustion:** per-attachment windows, slow-consumer detachment, rate limits and session buffer caps keep one client from exhausting host memory or stalling other clients.
- **Snapshots:** a screen read needs the same grant as attaching. Every state method hides screens a session cannot cover.
- **Audit gap:** the audit log records who attached and when, not what they typed or saw. A host that needs keystroke records keeps them outside AXP.
- **Honest limit:** the channel gates are runtime checks inside the host. They do not stop a compromised host from leaking channel data.

## Backward compatibility

- **Wire:** additive. Protocol stays `0.2.0`. Clients that do not request `axp.channel` or `axp.terminal` see no change, except that an omitted `profiles` map can now include both profiles in the response. RFC 0002 requires clients to ignore unknown profiles.
- **`pty.open`:** fails with `grant_unimplemented` unless the session negotiates `axp.terminal`. A client that requested `pty.open` and failed before now succeeds when it also negotiates the profile.
- **Job and state streams:** unchanged. `job/attach` and `state/subscribe` keep their SSE contract.

## Alternatives considered

- **PTY as a job option (`job.start` with `pty: true`):** rejected. Jobs carry one-way output, approvals and finite results. Adding input, resize and multiple attachments turns jobs into channels under a second name. Desktop and telemetry then need the same additions again.
- **Channels inside `axp.core`:** rejected. A CAD or API host needs no two-way stream. The charter keeps the core minimal.
- **SSE for `down` plus one `POST` per `up` frame as the baseline:** rejected. One HTTP request per keystroke adds latency and breaks `up` ordering under concurrency. It stays possible as a later binding for environments that block WebSocket.
- **Payloads in JSON-RPC notifications:** rejected. Base64 inflates binary data by a third. The control plane also ends up carrying the data plane, which the charter forbids.
- **Sequence numbers in JSON control frames only:** rejected. A binary frame without its `seq` cannot be acknowledged or deduplicated on its own.
- **A `channel.describe` method:** rejected for `0.1`. Kind profiles define parameters, and profile negotiation already tells the client which kinds exist.
- **WebTransport or QUIC as the baseline:** rejected for now. Neither works on Unix sockets, and support in clients and proxies is uneven. A profile can add either as a binding.
- **The SSH connection protocol (RFC 4254) as the channel layer:** rejected. SSH needs its own transport and authentication, and its channel requests assume a shell. This RFC borrows SSH's ideas: a window per channel, window-adjust acknowledgements, and PTY requests, window changes and signals as channel requests.
- **Observers sharing the controller's window:** rejected. One idle observer then stalls the terminal for everyone. Each attachment has its own window instead.
- **Snapshots through a terminal-only method:** rejected. `axp.state` already has reads, revisions and subscriptions, so snapshots reuse it.
- **Permission verbs (`observe`, `control`, `administer`) for all resources:** narrowed. This RFC defines `observe` and `control` for channels only. A general verb list stays with the desktop profile RFC (RFC 0002, alternatives).

## Unresolved questions

- **Leases and takeover:** how a human takes control from an agent's controller attachment, and how control returns. A leases RFC owns this.
- **Snapshot scope:** whether snapshots add scrollback, colour and style, or changed-row diffs.
- **Tree teardown for jobs:** whether `proc.tree_teardown` also applies to `command` jobs under `proc.spawn`.
- **Multi-round binding negotiation:** WebRTC needs trickled ICE candidates after the first offer and answer. Whether `axp.channel` adds a generic `channel.signal` method, or each binding profile defines its own.
- **Channels attached to jobs:** whether a `command` job can expose its stdin and stdout as a channel, so a long job takes input without a PTY.
- **Recording:** whether a kind can offer an opt-in recording that the host stores as an artifact.
- **Windows:** ConPTY support for `terminal`, together with the Windows sandbox tier.
