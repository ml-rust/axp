# RFC 0004 — Control Leases and Takeover

|                    |                                            |
| ------------------ | ------------------------------------------ |
| **Status**         | Draft                                      |
| **Author(s)**      | AXP Maintainers                            |
| **Created**        | 2026-12-12                                 |
| **Tracking issue** | https://github.com/ml-rust/axp/issues/7    |
| **Supersedes**     | —                                          |

## Summary

This RFC adds **control leases**: an explicit, revocable right to drive a channel. RFC 0003 gives a channel one controller at a time, first come first served. Nobody can take that slot from its holder. This RFC defines how a session acquires control, asks for it, takes it over, and hands it back.

One new profile carries the design:

- **`axp.lease` `0.1`:** the `lease.*` methods, the `channel.takeover` grant, the `role`, `lease_request` and `lease_granted` frames on the `ws` binding, and a grant-gated lease state entry.

The common case is a human who takes a terminal from an agent, fixes something, and decides whether the agent gets it back. The profile is additive. The protocol version stays `0.2.0`.

## Motivation

RFC 0003 left one question open: how a human takes control from an agent's controller attachment, and how control returns. Today the answer is "they cannot":

- **No preemption:** a second `control` attachment fails with `channel_controller_busy`. The only way to free the slot is to close the agent's session or revoke its grant. Both destroy the agent's work.
- **No hand-back:** after a human finishes, the agent has no defined way to learn it can resume.
- **No polite request:** an agent that needs a terminal another agent holds can only poll and retry.
- **Connection-bound control:** the control slot frees the moment a connection drops. A flaky network hands control to whoever attaches next.

Every interactive workload in the charter hits the same gap:

| Workload | Who holds control | Who takes it |
| --- | --- | --- |
| Agent terminal | Coding agent | Developer who sees it stuck on a prompt |
| Remote desktop | Agent driving an app | Support engineer |
| Browser agent | Agent filling a form | User who must enter a one-time code |
| Industrial control | Supervisory agent | Operator during an alarm |

The desktop and browser profiles cannot start without this contract. This RFC defines it once, on channels, so those profiles reuse it.

## Guide-level explanation

### An agent holds a terminal

An agent session negotiates `axp.lease` together with `axp.terminal`, opens a terminal, and acquires its lease:

```jsonc
// POST <base>/ lease.acquire
{ "session_id": "s_agent", "channel_id": "c_1", "mode": "if_free",
  "ttl_ms": 60000, "actor": "agent", "note": "running migrations" }
// result
{ "lease_id": "l_1", "state": "held", "channel_id": "c_1",
  "expires_at_millis": 1765540860000 }
```

The agent attaches with `role=control` as in RFC 0003. While its control attachment is live, the lease renews on its own. If the connection drops, the agent keeps the lease until it expires, so it can reconnect without losing control.

An agent written for RFC 0003 skips `lease.acquire`. Its `role=control` attach takes the lease implicitly, and the lease ends with the attachment. Nothing changes for that client.

### A human takes over

The developer's UI runs in a session that holds `channel.takeover(terminal,c_1)`. It takes the lease:

```jsonc
// POST <base>/ lease.acquire
{ "session_id": "s_human", "channel_id": "c_1", "mode": "takeover",
  "actor": "human", "note": "answering the sudo prompt" }
// result
{ "lease_id": "l_2", "state": "held", "channel_id": "c_1", "depth": 2,
  "expires_at_millis": 1765540920000 }
```

The agent's attachment stays open and becomes an observer. The host tells it on the socket:

```jsonc
{ "type": "role", "role": "observe", "reason": "takeover",
  "control_epoch": 3, "up_next_seq": 418, "actor": "human", "note": "answering the sudo prompt" }
```

Input the host received before the takeover still applies. Input from `418` on is not the agent's to send. The agent keeps watching the output, and its session keeps every other grant.

### Control returns

The human finishes. They choose whether the agent resumes:

```jsonc
// POST <base>/ lease.release
{ "session_id": "s_human", "lease_id": "l_2", "restore": true }
```

With `restore: true`, the lease returns to the agent. Its attachment becomes a controller again, with a `role` frame whose `reason` is `restored`. With the default `restore: false`, the agent's lease ends. A human who took over because the agent misbehaved leaves it that way.

### Asking politely

A second agent without `channel.takeover` asks instead:

```jsonc
// POST <base>/ lease.acquire
{ "session_id": "s_reviewer", "channel_id": "c_1", "mode": "request",
  "actor": "agent", "note": "need to run the test suite" }
// result
{ "lease_id": "l_3", "state": "pending", "channel_id": "c_1",
  "expires_at_millis": 1765540890000 }
```

The holder's control attachment receives a `lease_request` frame. The holder decides when to call `lease.release`. The lease then passes to the oldest pending request. Anyone with a covering grant watches the lease through `state://channel/c_1/lease`.

## Reference-level explanation

### 1. Profile and versioning

| Profile | Version | Contents |
| --- | --- | --- |
| `axp.lease` | `0.1` | `lease.acquire`, `lease.renew`, `lease.release`, the `channel.takeover` grant, the `role`, `lease_request` and `lease_granted` frames, `control_epoch`, `state://channel/<id>/lease`, four lease limits, the host policy `lease_managed_kinds` |

- **Dependency:** `axp.lease` depends on `axp.channel`. Negotiation follows RFC 0003 §1. A required `axp.lease` without `axp.channel` fails with `profile_unavailable` and `details.missing: ["axp.channel"]`.
- **Target:** in `0.1`, a lease targets one channel. A later profile that adds resource leases, such as a desktop profile, reuses these methods with a `resource` target.
- **Protocol version:** unchanged at `0.2.0`. Every addition is additive under RFC 0002 §1.

### 2. Lease model

A lease is the right to hold a channel's control slot. Exactly one session holds a channel's lease at a time, or none does.

| Field | Meaning |
| --- | --- |
| `lease_id` | Opaque id, unique on the host for the host's lifetime. Never reused. Not a credential: every lease method also authenticates the session. |
| `channel_id` | The channel the lease covers. |
| `holder_session_id` | The session that holds the lease. |
| `state` | `held`, `pending` or `ended`. |
| `origin` | How it started: `explicit` (`lease.acquire`) or `implicit` (a `role=control` attach). |
| `actor` | Self-declared `human` or `agent`, or absent. Informational only (§7). |
| `note` | Optional free text, at most 256 bytes. |
| `acquired_at_millis` | When the lease became `held`. |
| `expires_at_millis` | When an unrenewed lease ends. |
| `end_reason` | On `ended` only: `released`, `expired`, `taken`, `session_ended`, `revoked`, `channel_closed` or `cancelled`. |

**Lease-managed channels:** a channel is lease-managed in either case:

- **Owner opt-in:** its owner session negotiated `axp.lease` at `channel.open`.
- **Host policy:** its kind is listed in the host policy `lease_managed_kinds`. The owner's profiles do not matter. A client cannot open a channel of a listed kind that escapes takeover by leaving out `axp.lease`.

Every rule below applies to lease-managed channels only. Any other channel keeps the RFC 0003 rules exactly.

**Control epoch:** each lease-managed channel keeps a `control_epoch`, an unsigned integer that starts at `0`. Every change of holder increases it by one, including a change to free. `hello`, `role` and the lease state carry it. A client uses it to discard stale lease information. The host uses it as the fence in §4.

**Control slot and lease:**

- **Holding before attaching:** on a lease-managed channel, a `role=control` attachment is accepted only from the session that holds the lease. Another session's control attach fails with `channel_controller_busy` (§10).
- **Implicit lease:** a `role=control` attach while no lease is held acquires an `implicit` lease for the attaching session. An implicit lease ends when that attachment ends. This keeps RFC 0003 clients working unchanged.
- **Explicit lease:** an `explicit` lease outlives its attachments. It ends on release, expiry, takeover, session end, revocation or channel close.
- **One control attachment:** the holder still has at most one control attachment per channel (RFC 0003 §5).
- **Role change:** on a lease-managed channel, the host changes an attachment's role from `control` to `observe` and back with a `role` frame (§5). This amends RFC 0003 §5, "fixed for the life of the attachment", for lease-managed channels only. The client never changes its own role.

**Expiry and renewal:**

- **TTL:** `lease.acquire` takes `ttl_ms`. The host caps it at `max_lease_ttl_ms`. The default is `max_lease_ttl_ms`.
- **Renewal:** `lease.renew` sets `expires_at_millis` of a `held` lease to now plus the TTL. It never applies to a `pending` lease: a request keeps the timeout it got at `lease.acquire` (§3). A live control attachment of the holder renews the lease with every pong it answers. An `explicit` lease therefore expires only after its holder has had no control attachment for one TTL.
- **Expiry:** an expired lease ends with `end_reason: "expired"`. Control then passes as on release with `restore: false` (§4).

### 3. Methods

All methods take `session_id` and authenticate as in RFC 0003 §3.

| Method | Params | Result |
| --- | --- | --- |
| `lease.acquire` | `channel_id`, `mode` (`if_free`, `request` or `takeover`), `ttl_ms` (optional), `actor` (optional), `note` (optional) | `lease_id`, `state`, `channel_id`, `expires_at_millis`, `depth` |
| `lease.renew` | `lease_id`, `ttl_ms` (optional) | `lease_id`, `expires_at_millis` |
| `lease.release` | `lease_id`, `restore` (optional, default `false`) | `ok`, `next_holder_session_id` (or absent) |

**Modes:**

| `mode` | Lease free | Lease held by another session | Lease held by the caller |
| --- | --- | --- | --- |
| `if_free` | `held` | Fails with `channel_controller_busy` | Returns the caller's lease |
| `request` | `held` | `pending`, queued, and the holder gets `lease_request` | Returns the caller's lease |
| `takeover` | `held` | `held`, and the previous holder moves onto the return stack | Returns the caller's lease |

- **Grants:** every mode requires a `channel.control` grant that covers the channel (RFC 0003 §4). `takeover` also requires a covering `channel.takeover` grant (§7). A missing grant fails with kind `forbidden` and `details.required` (§10).
- **Pending requests:** a `pending` lease waits in a FIFO queue of at most `max_lease_requests`. It ends with `end_reason: "expired"` after `lease_request_timeout_ms`. `lease.release` on a pending lease cancels it, with `end_reason: "cancelled"`. `lease.renew` on a pending lease fails with `lease_not_held`. A requester that wants more time cancels and requests again, which puts it at the back of the queue.
- **One per session:** a session has at most one non-ended lease per channel. A second `lease.acquire` returns the existing one. A `takeover` call while the caller holds a `pending` lease upgrades that lease to `held`.
- **Implicit to explicit:** `lease.acquire` from a session that holds an `implicit` lease turns it `explicit`. The lease keeps its `lease_id`.
- **Release by the holder only:** `lease.release` of another session's lease fails with `lease_not_held`. So does `lease.renew`.

### 4. Takeover, return and hand-off

**Return stack:**

- **Push:** a `takeover` pushes the previous holder's lease onto the channel's return stack and marks it `ended` with `end_reason: "taken"`. `depth` is the stack size plus one.
- **Bound:** the stack holds at most `max_lease_depth - 1` entries. A takeover that exceeds it fails with `resource_limit` and `details.limit: "max_lease_depth"`.
- **Entry content:** an entry keeps the previous holder's session, `origin`, `actor`, `note`, TTL, and the attachment that the takeover downgraded, if any. An `implicit` entry stays tied to that attachment: if the attachment ends, the entry drops.

**Release passes control in this order:**

1. **`restore: true`:** the host pops the return stack until it finds an entry whose session is alive and still holds a covering `channel.control` grant. That session gets a new `held` lease with the entry's `origin`, `actor` and TTL. Dead entries drop.
2. **Pending requests:** otherwise, or when the stack held no live entry, the oldest live pending request becomes `held`.
3. **Free:** otherwise the lease is free.

- **`restore: false` clears the stack.** No stacked holder regains control without a new `lease.acquire`.
- **Expiry, session end and revocation** of the holder act as `restore: false`.
- **Channel close** ends every lease, entry and request of the channel with `end_reason: "channel_closed"`.
**Which attachment gains control:** the host never picks an attachment by guessing.

- **Restore:** the host upgrades the one attachment recorded in the stack entry, if it is still live, with a `role` frame. Other attachments of that session stay observers. With no live recorded attachment, the session attaches with `role=control`.
- **Granted request:** the host upgrades no attachment. Every observer attachment of the new holder's session receives a `lease_granted` frame. The session then attaches with `role=control`. A `lease_granted` frame grants no input by itself.

**Input at the change of control:**

- **Atomic change:** the change of holder, the `control_epoch` increase and the `up` cut-off happen as one step on the host. No `up` frame is applied under two epochs. The fence holds whether or not the previous holder has received its `role` frame.
- **Received frames apply:** RFC 0003 §6 still holds. Every `up` frame the host accepted before the change applies, and the host acknowledges it to the previous holder.
- **Cut-off:** `up_next_seq` in the `role` frame is the first seq the previous holder no longer owns. From the change on, the host applies no `up` frame from that attachment.
- **Frames in flight:** a frame the previous holder sent before it read the `role` frame arrives after the change. The host discards it, without applying or acknowledging it, and keeps the attachment open. This lasts until the attachment acknowledges a `down` frame that the host sent after the `role` frame. That acknowledgement proves the client received `role`, since WebSocket delivers in order. After it, any `up` data closes the attachment with `1008`, as for any observer.
- **One sequence:** `up` keeps one sequence per channel. The new controller's `hello` or `role` frame carries the same `up_next_seq`. No seq is reused.
- **Unacknowledged input is lost to the old holder:** a client that receives `role` with `role: "observe"` drops its unacknowledged `up` frames. It never resends them.

### 5. Frames on the `ws` binding

Three new transport control frames. All are host to client, unsequenced and never replayed.

| `type` | Sent to | Fields | Meaning |
| --- | --- | --- | --- |
| `role` | An attachment whose role changes | `role`, `reason`, `control_epoch`, `up_next_seq`, `lease_id` (on upgrade only), `actor`, `note` | The attachment is now `control` or `observe`. |
| `lease_request` | The holder's control attachment | `request_lease_id`, `requester_session_id`, `actor`, `note`, `expires_at_millis` | Another session asks for control. |
| `lease_granted` | Every observer attachment of a session whose pending request became `held` | `lease_id`, `control_epoch`, `up_next_seq` | The session holds the lease. It attaches with `role=control` to send input. |

`role.reason` values:

| `reason` | Direction |
| --- | --- |
| `takeover` | `control` to `observe` |
| `expired` | `control` to `observe` |
| `restored` | `observe` to `control`, from the return stack |
| `released` | `control` to `observe`, after the holder's own `lease.release` |

- **Old clients:** RFC 0003 requires receivers to ignore unknown transport control types. An RFC 0003 client that misses a `role` downgrade gets its in-flight input discarded (§4). Its next input after that closes it with `1008`. None of it reaches the source.
- **`hello`:** on a lease-managed channel, `hello` adds `control_epoch`, and `lease_id` for a `control` attachment.
- **Close codes:** unchanged from RFC 0003 §6.

### 6. Lease state

When the session also negotiates `axp.state`, the host publishes each lease-managed channel's lease at:

```text
state://channel/<channel_id>/lease
```

| Field | Meaning |
| --- | --- |
| `state` | `free` or `held`. |
| `control_epoch` | The channel's current control epoch (§2). |
| `holder_session_id`, `actor`, `note`, `origin`, `acquired_at_millis`, `expires_at_millis` | The current holder, when `held`. |
| `depth` | Return stack size plus one, or `0` when free. |
| `pending` | Each pending request: `requester_session_id`, `actor`, `note`, `expires_at_millis`. |

- **Access:** the same rule as `state://channel/<id>/screen` (RFC 0003 §7). A covering `channel.observe` or `channel.control` grant is required. Every state method hides uncovered entries.
- **No lease ids:** the entry never carries a `lease_id`.
- **Changes:** every transition writes a new revision. `state.subscribe` reports it.

`channel.status` adds a `lease` field with the same content on lease-managed channels.

### 7. Grants, actors and limits

| Grant | Allows | Guarantee | Enforced by |
| --- | --- | --- | --- |
| `channel.takeover(<kind>)` | `takeover` on any reachable channel of that kind | `channel.takeover_gate` | `runtime` |
| `channel.takeover(<kind>,<channel_id>)` | `takeover` on that one channel | `channel.takeover_gate` | `runtime` |

- **No implication:** `channel.takeover` does not imply `channel.control`. A takeover needs both.
- **Delegation:** a kind-wide grant narrows to an instance grant, as in RFC 0003 §4. `channel.control` never widens to `channel.takeover`. Such a widening fails with `delegation_widens`.
- **`pty.open` alias:** unchanged. It never expands to `channel.takeover`. A host grants takeover only when the session asks for it.
- **Actor is a label:** `actor` is what the client says it is. The host stores it and reports it. The host never grants or refuses anything because of it. Who can preempt whom comes from which sessions hold `channel.takeover`.

**Limits:**

The `limits` object of a lease-managed channel adds:

| Limit | Meaning | Default |
| --- | --- | --- |
| `max_lease_ttl_ms` | Longest lease TTL. | Host policy |
| `max_lease_depth` | Current holder plus return stack entries. | `4` |
| `max_lease_requests` | Pending requests per channel. | `8` |
| `lease_request_timeout_ms` | Life of a pending request. | Host policy |

### 8. Lifecycle

- **Holder session ends:** its leases end with `session_ended`. Control passes as on `restore: false`. Its stack entries and pending requests drop.
- **Revocation:** when the holder loses its covering `channel.control` grant, its lease ends with `revoked` and its control attachment closes with `1008`, as in RFC 0003 §8. Losing `channel.takeover` alone ends nothing already held.
- **Idle timeout:** an `explicit` lease with no attachment is not activity. A held lease keeps no session alive.
- **Host restart:** leases are never durable. A durable host that marks a channel `interrupted` ends its leases with it.

### 9. Audit events

`session.audit` gains five events. They carry no `note` text.

| `event` | Extra fields |
| --- | --- |
| `lease_acquired` | `channel_id`, `lease_id`, `mode`, `origin`, `actor` |
| `lease_requested` | `channel_id`, `lease_id`, `actor` |
| `lease_taken` | `channel_id`, `lease_id`, `previous_holder_session_id`, `actor` |
| `lease_passed` | `channel_id`, `from_session_id`, `to_session_id`, `reason` (`restored` or `granted`) |
| `lease_ended` | `channel_id`, `lease_id`, `end_reason` |

### 10. Error reasons

New reasons use existing kinds and codes (RFC 0002 §6).

| Case | Reason | JSON-RPC code / HTTP | Kind |
| --- | --- | --- | --- |
| Missing `channel.control` or `channel.takeover` grant | Existing capability denial, with `details.required` | `-32002` / `403` | `forbidden` |
| Control attach or `if_free` while another session holds the lease | `channel_controller_busy` (existing), with `details.lease` | `-32005` / `409` | `conflict` |
| Renew or release a lease the caller does not hold | `lease_not_held` | `-32005` / `409` | `conflict` |
| Unknown or ended `lease_id` | `not_found` (existing) | `-32001` / `404` | `invalid_params` |
| Return stack or request queue full | `resource_limit` (existing), with `details.limit` | `-32602` / `400` | `invalid_params` |
| Lease method on a channel that is not lease-managed | `lease_unsupported` | `-32602` / `400` | `invalid_params` |

`details.lease` carries the lease state fields of §6. A session that reaches the channel already sees them through `channel.status`.

### 11. Rust crate impact

| Crate | Change |
| --- | --- |
| `axp-proto` | `lease.*` request and response types, `role`, `lease_request` and `lease_granted` frames, `lease` and `control_epoch` on `ChannelStatus` and `hello`, five audit event variants, `PROFILE_LEASE`, the new error reasons. |
| `axp-core` | A lease table per channel with return stack and request queue, `control_epoch` and the atomic input fence, `lease_managed_kinds` in host policy, implicit leases bound to attachments, role changes on live attachments, `channel.takeover` in `RuntimeCapability`, delegation narrowing, grant-gated `state://channel/<id>/lease`. |
| `axp-transport` | `lease.*` dispatch, `role`, `lease_request` and `lease_granted` frames on `<base>/channel/attach`, the in-flight discard window after a downgrade. |
| `axp-client` | `lease.*` methods and role-change events on `ChannelConnection`. |

## Conformance

The conformance suite tests each rule below against a running host:

- **Old clients:** an RFC 0003 client controls a lease-managed channel through an implicit lease. The lease ends when its attachment ends.
- **Busy:** a control attach or `if_free` against a held lease fails with `channel_controller_busy` and `details.lease`.
- **Takeover:** a takeover downgrades the holder's attachment with `role`. Every `up` frame received before it applies exactly once. A later `up` frame from the old holder closes it with `1008` and never reaches the source.
- **Grant gate:** `takeover` without a covering `channel.takeover` grant fails with kind `forbidden`. A `channel.control` grant never delegates into `channel.takeover`.
- **Restore:** `restore: true` upgrades the previous holder's live attachment with `role` and `reason: "restored"`. `restore: false` leaves it an observer.
- **Dead entries:** restore skips a stacked holder whose session ended or lost its control grant.
- **Requests:** a release passes the lease to the oldest live pending request. A request past `lease_request_timeout_ms` ends with `expired`.
- **Reconnect:** an `explicit` holder that drops and reattaches within its TTL keeps control. No other session can attach as controller in the gap.
- **Expiry:** an `explicit` lease with no attachment ends after its TTL.
- **Fence:** the old holder sends input continuously while a takeover happens. Each `up` seq applies under exactly one `control_epoch`. No frame from the old holder at or above the cut-off reaches the source.
- **In-flight input:** a frame the old holder sent before it read `role` is discarded without a close. Input sent after it acknowledged a later `down` frame closes it with `1008`.
- **One upgrade:** a session with several observer attachments regains control on restore only through the recorded attachment. A granted request upgrades none of them.
- **Pending renewal:** `lease.renew` on a pending lease fails with `lease_not_held`, and the request still expires on time.
- **Host policy:** a channel of a kind in `lease_managed_kinds`, opened by a session without `axp.lease`, can be taken over.
- **Limits:** exceeding `max_lease_depth` or `max_lease_requests` fails with `resource_limit` and the right `details.limit`.
- **Gated state:** a session without a covering grant cannot read, list or subscribe to `state://channel/<id>/lease`.
- **Unmanaged channels:** a channel that is not lease-managed (§2) follows RFC 0003 exactly, and `lease.*` on it fails with `lease_unsupported`.

## Security implications

- **New authority, explicit grant:** preemption needs `channel.takeover`, which no alias grants. Existing sessions gain nothing.
- **Actor labels carry no authority:** any client can claim `actor: "human"`. Hosts that want "only humans take over" give `channel.takeover` only to the human's session.
- **Restore defaults to off:** a human who stops a misbehaving agent does not hand control back by accident.
- **No input bleed:** the `up_next_seq` cut-off stops the old holder's queued keystrokes from landing after the new holder starts typing.
- **Lease ids are not credentials:** every lease method authenticates the session and checks it is the holder. A leaked `lease_id` grants nothing.
- **Request spam:** the request queue is bounded and requests expire. A `lease_request` frame reaches only the holder's control attachment.
- **Revocation still wins:** losing a control grant ends the lease and the attachment at once, whatever the lease's TTL.
- **Audit:** every acquire, takeover, hand-off and end is recorded. `note` text is not, since it is free text.
- **Takeover is not a stop:** a takeover moves input authority. It does not cancel a job, pause a process or close a channel. Those stay `job.cancel`, `channel.close` and revocation. A safety-critical stop, such as an industrial emergency stop, runs through its own independently enforced mechanism. It never depends on an AXP lease.
- **Policy-forced leases:** `lease_managed_kinds` stops a client from opening a channel that no one can take over by leaving out `axp.lease`.
- **Honest limit:** a lease decides who can send input through AXP. It does not stop a process inside the terminal from acting on its own, and it does not stop a compromised host.

## Backward compatibility

- **Wire:** additive. Protocol stays `0.2.0`. A client that does not negotiate `axp.lease` sees no change on channels it owns, unless host policy lists the channel's kind in `lease_managed_kinds`. Then it behaves as an RFC 0003 client on a lease-managed channel.
- **RFC 0003 clients on lease-managed channels:** control works through implicit leases. A takeover downgrades them with a frame they ignore. Their in-flight input is discarded. Their first input after they acknowledge later output closes their socket with `1008`, the same result as an observer sending data.
- **`channel_controller_busy`:** unchanged reason and code. It gains `details.lease` on lease-managed channels.

## Alternatives considered

- **Takeover by closing the old controller's socket:** rejected. The old holder loses its view of the output and must reattach as observer. Queued input races the new holder's first keystrokes.
- **Leases inside `axp.channel` `0.2`:** rejected. Desktop, window and VM control need the same contract without a channel. A separate profile keeps one lease model for all of them.
- **Protocol-level priority (`human` beats `agent`):** rejected. The actor is self-declared, so a priority on it is no security. Grants already express who can preempt.
- **Queue only, no takeover:** rejected. An operator must be able to stop a runaway agent without its consent.
- **Automatic return after takeover:** rejected as the default. It stays available as `restore: true`.
- **Lease bound to the connection:** rejected. A dropped connection then hands control to whoever attaches next. Implicit leases keep that behavior only for RFC 0003 clients.
- **Unbounded return stack:** rejected. `max_lease_depth` keeps memory and reasoning bounded.

## Unresolved questions

- **Resource leases:** how a desktop or VM profile leases a `ResourceRef` rather than a channel, and whether one lease covers several channels of one resource.
- **Partial control:** whether a lease can split input, for example keyboard to one holder and pointer to another.
- **Private intervention:** whether a holder can suspend other attachments' view while it enters secrets, such as a password. Moving control and hiding output are separate security decisions, so this needs its own grant and is not part of takeover.
- **Yield on request:** whether the holder can answer a `lease_request` with a refusal, rather than ignoring it until it expires.
- **Lease-aware approvals:** whether `job.respond` approvals route to the current lease holder of a related channel.
