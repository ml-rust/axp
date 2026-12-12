# RFC 0004 — Control Leases and Takeover

|                    |                                            |
| ------------------ | ------------------------------------------ |
| **Status**         | Accepted                                   |
| **Author(s)**      | AXP Maintainers                            |
| **Created**        | 2026-12-12                                 |
| **Tracking issue** | https://github.com/ml-rust/axp/issues/7    |
| **Supersedes**     | —                                          |

## Summary

This RFC adds **control leases**: an explicit, revocable right to drive a channel. RFC 0003 gives a channel one controller at a time, first come first served. Nobody can take that slot from its holder. This RFC defines how a session acquires control, asks for it, takes it over, and hands it back.

One new profile carries the design:

- **`axp.lease` `0.1`:** the `lease.*` methods, the `channel.takeover` grant, the `role`, `lease_request` and `lease_granted` frames and the `role_ack` frame on the `ws` binding, a per-channel `control_epoch`, and a grant-gated lease state entry.

The common case is a human who takes a terminal from an agent, fixes something, and decides whether the agent gets it back. The profile is additive. The protocol version stays `0.2.0`.

## Motivation

RFC 0003 left one question open: how a human takes control from an agent's controller attachment, and how control returns. Today the answer is "they cannot":

- **No preemption:** a second `control` attachment fails with `channel_controller_busy`. The slot frees only when the controller detaches, stalls past `controller_stall_ms`, or loses its session, or when the channel closes. Each of these is either out of the human's hands or destroys the agent's work.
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
{ "lease_id": "l_1", "state": "held", "channel_id": "c_1", "control_epoch": 1,
  "depth": 1, "expires_at_millis": 1765540860000 }
```

The agent attaches with `role=control` as in RFC 0003. While it stays attached, the lease never expires. If the connection drops, the agent keeps the lease until the TTL runs out, so it can reconnect without losing control.

An agent written for RFC 0003 skips `lease.acquire`. Its `role=control` attach takes the lease implicitly, and the lease ends with the attachment. That client sees no change until another session gains control. A takeover closes its socket (§4). A pending request that takes control after the client's connection drops discards the client's queued input.

### A human takes over

The developer's UI runs in a session that holds `channel.takeover(terminal,c_1)`. It takes the lease:

```jsonc
// POST <base>/ lease.acquire
{ "session_id": "s_human", "channel_id": "c_1", "mode": "takeover",
  "ttl_ms": 120000, "actor": "human", "note": "answering the sudo prompt" }
// result
{ "lease_id": "l_2", "state": "held", "channel_id": "c_1", "control_epoch": 2,
  "depth": 2, "expires_at_millis": 1765540925000 }
```

The agent's attachment stays open and becomes an observer. The host tells it on the socket:

```jsonc
{ "type": "role", "role": "observe", "reason": "takeover",
  "control_epoch": 2, "epoch_end_seq": 418, "up_next_seq": 426, "actor": "human" }
```

The agent answers with `{ "type": "role_ack", "control_epoch": 2 }`. Input up to seq `417` was applied and stays applied. Seqs `418` to `425` were queued but not yet applied, such as a `y` meant for the sudo prompt. The host discarded them, and the agent drops them. The human's input starts at seq `426`. The agent keeps watching the output, and its session keeps every other grant. The human attaches with `role=control` and types.

### Control returns

The human finishes. They choose whether the agent resumes:

```jsonc
// POST <base>/ lease.release
{ "session_id": "s_human", "lease_id": "l_2", "restore": true }
```

With `restore: true`, the lease returns to the agent. Its demoted attachment becomes a controller again with a `role` frame whose `reason` is `restored`. It sends `role_ack`, then continues input from the `up_next_seq` in that frame. With the default `restore: false`, the agent's lease ends. A human who took over because the agent misbehaved leaves it that way.

### Asking politely

A second agent without `channel.takeover` asks instead:

```jsonc
// POST <base>/ lease.acquire
{ "session_id": "s_reviewer", "channel_id": "c_1", "mode": "request",
  "actor": "agent", "note": "need to run the test suite" }
// result
{ "lease_id": "l_3", "state": "pending", "channel_id": "c_1", "control_epoch": 2,
  "expires_at_millis": 1765540890000 }
```

The holder's control attachment receives a `lease_request` frame. The holder decides when to call `lease.release`. The lease then passes to the oldest pending request. The requester learns it from a `lease_granted` frame on its observer attachments, from `channel.status`, or from `state://channel/c_1/lease`.

## Reference-level explanation

### 1. Profile and versioning

| Profile | Version | Contents |
| --- | --- | --- |
| `axp.lease` | `0.1` | `lease.acquire`, `lease.renew`, `lease.release`, the `channel.takeover` grant, the `role`, `role_ack`, `lease_request` and `lease_granted` frames, `control_epoch`, `state://channel/<id>/lease`, the lease limits of §7, the host policy `lease_managed_kinds` |

- **Dependency:** `axp.lease` depends on `axp.channel`. Negotiation follows RFC 0003 §1. A required `axp.lease` without `axp.channel` fails with `profile_unavailable` and `details.missing: ["axp.channel"]`.
- **Target:** in `0.1`, a lease targets one channel. A later profile that adds resource leases, such as a desktop profile, reuses these methods with a `resource` target.
- **Protocol version:** unchanged at `0.2.0`. Every addition is additive under RFC 0002 §1.

### 2. Lease model

A lease is the right to hold a channel's control slot. Exactly one session holds a channel's lease at a time, or none does.

| Field | Meaning |
| --- | --- |
| `lease_id` | Opaque id, unique on the host for the host's lifetime. Never reused. Not a credential: every lease method also authenticates the session. |
| `channel_id` | The channel the lease covers. |
| `state` | `held`, `pending` or `ended`. |
| `origin` | How it started: `explicit` (`lease.acquire`) or `implicit` (a `role=control` attach). |
| `actor` | Self-declared `human` or `agent`, or absent. Informational only (§7). |
| `note` | Optional free text, at most 256 bytes of UTF-8. |
| `acquired_at_millis` | When the lease became `held`. |
| `expires_at_millis` | When an unrenewed lease ends. |
| `end_reason` | On `ended` only: `released`, `expired`, `taken`, `session_ended`, `channel_closed` or `cancelled`. |

**Lease-managed channels:** a channel is lease-managed in either case:

- **Owner opt-in:** its owner session negotiated `axp.lease` at `session.open`.
- **Host policy:** its kind is listed in the host policy `lease_managed_kinds`. A host that offers `axp.lease` defaults this list to `["terminal"]`. The owner's profiles do not matter. A client cannot escape takeover by leaving out `axp.lease`.

Every rule below applies to lease-managed channels only. Any other channel keeps the RFC 0003 rules exactly.

**Lease-aware attachments:** an attachment is lease-aware when its session negotiated `axp.lease`. The host records this at attach. Only a lease-aware attachment changes role in place. Any other control attachment is closed on a change of holder (§4).

**Control epoch:** each lease-managed channel keeps a `control_epoch`, an unsigned integer that starts at `0`. Every change of holder increases it by one, including a change to free. `lease.acquire`, `hello`, `role`, `role_ack`, `lease_granted` and the lease state carry it. The host uses it as the input fence in §4.

**Control slot and lease:**

- **Holding before attaching:** on a lease-managed channel, a `role=control` attachment is accepted only from the session that holds the lease. Another session's control attach fails with `channel_controller_busy` (§10).
- **Implicit lease:** a `role=control` attach while no lease is held acquires an `implicit` lease for the attaching session. An implicit lease has no `expires_at_millis`. It ends when that attachment ends, or when its session calls `lease.release` on it. Either end acts as `restore: false` (§4). When control then passes to no one, the queued input applies, as RFC 0003 §6 requires, and nothing is lost. When a pending request takes control, the queued input is discarded (§4). RFC 0003 already frees the slot on a drop, so the hand-off itself is not new.
- **Explicit lease:** an `explicit` lease outlives its attachments. It ends on release, expiry, takeover, session end or channel close.
- **Slot held across a detach:** RFC 0003 §5 frees the control slot when a controller stalls past `controller_stall_ms`, misses two pongs, or loses its connection. Under an `explicit` lease, these detach the attachment, and the lease stays held until it ends. Other sessions can then only request or take over. This amends RFC 0003 §5 for explicit leases.
- **One control attachment:** the holder still has at most one control attachment per channel (RFC 0003 §5).
- **Role change:** on a lease-managed channel, the host changes a lease-aware attachment's role from `control` to `observe` and back with a `role` frame (§5). This amends RFC 0003 §5, "fixed for the life of the attachment", for lease-aware attachments only. The client never changes its own role.
- **Demoted attachments and `max_observers`:** a demotion never fails. A demoted attachment does not count against `max_observers` while its return stack entry exists, so a channel holds at most `max_observers + max_lease_depth - 1` observers. A demotion with no stack entry, such as after `released`, counts at once. When an entry drops, its attachment counts too. Whenever counted observers exceed `max_observers`, the host sends `error` with reason `resource_limit` and `details.limit: "max_observers"` to the demoted attachment that started counting earliest, then closes it with `1008`. It repeats until the count fits. Observers that attached as observers are never closed by this rule.

**Expiry and renewal:**

- **TTL:** `lease.acquire` takes `ttl_ms`. The host raises it to at least `3 × ping_interval_ms` and caps it at `max_lease_ttl_ms`. A host refuses to start with a `max_lease_ttl_ms` below `3 × ping_interval_ms`. The default is `max_lease_ttl_ms`. A `ttl_ms` of `0` fails with `invalid_params`.
- **Attached holder:** a lease never expires while its holder has a live control attachment to the channel. RFC 0003 liveness detaches a dead connection after two missed pongs. A frozen client that still answers pongs keeps control, as in RFC 0003. Takeover is the remedy.
- **Unattached holder:** `expires_at_millis` is the later of the last detach and the last `lease.renew`, plus the TTL.
- **Renewal:** `lease.renew` applies to held `explicit` leases only. Calling it on an `implicit` lease fails with `invalid_params` (call `lease.acquire` to upgrade it to `explicit`). A request keeps the timeout it got at `lease.acquire`.
- **Promotion:** an `explicit` lease that becomes `held` through restore or a granted request gets `expires_at_millis` set to now plus its TTL. A restored `implicit` lease has no expiry. It stays tied to its recorded attachment.
- **Expiry:** an expired lease ends with `end_reason: "expired"`. Control then passes as on release with `restore: false` (§4).

### 3. Methods

All methods take `session_id` and authenticate as in RFC 0003 §3.

| Method | Params | Result |
| --- | --- | --- |
| `lease.acquire` | `channel_id`, `mode` (`if_free`, `request` or `takeover`), `ttl_ms` (optional), `actor` (optional), `note` (optional) | `lease_id`, `state`, `channel_id`, `control_epoch`, `expires_at_millis`, and `depth` when `held` |
| `lease.renew` | `lease_id`, `ttl_ms` (optional) | `lease_id`, `expires_at_millis` |
| `lease.release` | `lease_id`, `restore` (optional, default `false`) | `ok`, `control_epoch` |

**Modes:**

| `mode` | Lease free | Lease held by another session | Lease held by the caller |
| --- | --- | --- | --- |
| `if_free` | `held` | Fails with `channel_controller_busy` | Returns the caller's lease |
| `request` | `held` | `pending`, queued, and the holder gets `lease_request` | Returns the caller's lease |
| `takeover` | `held` | `held`, and the previous holder moves onto the return stack | Returns the caller's lease |

- **Grants:** every mode requires a `channel.control` grant that covers the channel (RFC 0003 §4). `takeover` also requires a covering `channel.takeover` grant (§7). A missing grant fails with kind `forbidden` and `details.required` (§10).
- **Params:** an `actor` other than `human` or `agent`, or a `note` over 256 bytes, fails with `invalid_params`.
- **Channel state:** a channel outside the caller's reach fails with `not_found`. A closed channel fails with `channel_closed`. A channel that is not lease-managed fails with `lease_unsupported`.
- **Pending requests:** a `pending` lease waits in a FIFO queue of at most `max_lease_requests`. A full queue fails `request` with `resource_limit`. It never blocks `takeover`. A request ends with `end_reason: "expired"` after `lease_request_timeout_ms`. `lease.release` on a pending lease cancels it, with `end_reason: "cancelled"`. `lease.renew` on a pending lease fails with `lease_not_held`. A requester that wants more time cancels and requests again, at the back of the queue.
- **Queue across holders:** a takeover, release or expiry leaves the queue intact. Every new holder's `hello` lists the queue (§5).
- **One per session:** a session has at most one non-ended lease per channel. A second `lease.acquire` returns the existing one. A `takeover` call while the caller holds a `pending` lease removes it from the queue and makes it `held`.
- **Implicit to explicit:** `lease.acquire` from a session that holds an `implicit` lease turns it `explicit`. The lease keeps its `lease_id`.
- **Another session's lease:** `lease.renew` or `lease.release` with a `lease_id` the caller does not own fails with `not_found`. An unknown and a foreign id look the same.
- **Takeover rate:** a session can run at most `max_takeovers_per_minute` takeovers. More fail with `resource_limit`.

### 4. Takeover, return and hand-off

**Return stack:**

- **Push:** a `takeover` pushes the previous holder's lease onto the channel's return stack and marks it `ended` with `end_reason: "taken"`. `depth` is the stack size plus one.
- **No duplicates:** before the push, the host removes any entry of the taking session. A session is never on the stack twice, and never below itself.
- **Bound:** the stack holds at most `max_lease_depth - 1` entries. When a push exceeds that, the host drops the oldest entry. A takeover never fails on depth.
- **Entry content:** an entry keeps the previous holder's session, `origin`, `actor`, `note`, TTL, and the attachment that the takeover demoted, if any. An `implicit` entry stays tied to that attachment: if the attachment ends, the entry drops.

**Release passes control in this order:**

1. **`restore: true`:** the host pops the return stack until it finds an entry whose session is alive and still holds a covering `channel.control` grant. That session gets a new `held` lease with the entry's `origin`, `actor` and TTL. Dead entries drop.
2. **Pending requests:** otherwise, or when the stack held no live entry, the oldest live pending request becomes `held`.
3. **Free:** otherwise the lease is free.

- **`restore: false` clears the stack.** No stacked holder regains control without a new `lease.acquire`.
- **Expiry, session end and the end of an implicit lease** act as `restore: false`.
- **One lease per session holds:** when restore or a granted request makes a session the holder, the host cancels any other non-ended lease of that session on the channel, such as its own pending request. The cancelled lease ends with `end_reason: "cancelled"`.
- **Channel close** ends every lease, entry and request of the channel with `end_reason: "channel_closed"`, and removes the lease state entry.

**Which attachment gains control:** the host never picks an attachment by guessing.

- **Takeover:** the host upgrades none of the taker's attachments. The taker attaches with `role=control`.
- **Restore:** the host upgrades the one attachment recorded in the stack entry, if it is still live, with a `role` frame. Other attachments of that session stay observers.
- **Granted request, or restore with no live recorded attachment:** the host upgrades no attachment. Every observer attachment of the new holder's session receives a `lease_granted` frame with the new `lease_id`. The session then attaches with `role=control`. A `lease_granted` frame grants no input by itself.
- **No attachment:** a new holder with no attachment learns of the change through `channel.status` or the lease state (§6). `lease.acquire` with mode `if_free` returns its `lease_id`. Its lease expires after its TTL if it never attaches.

**Input at a change of holder:**

These rules apply to every change of holder: takeover, release, expiry, restore, granted request, session end and the end of an implicit lease. The host reads the return stack and the request queue at the moment the holder changes. A request that arrives later waits for the next change.

- **Discard only on a hand-over:** when another session gains control, the previous holder's queued input is discarded. When control passes to no one, the queued input applies first, as RFC 0003 §6 requires, and only then does the epoch end. Discarding exists to keep one session's queued input from landing under another session's control.
- **Atomic step:** the host changes the holder, increases `control_epoch`, stops applying input from the previous holder and, on a hand-over, discards its queued input in one step. No `up` frame is applied under two epochs.
- **Applied input stays:** every `up` frame the host already applied stays applied. The host sends the previous holder its final `ack` before the `role` frame, if that attachment is still open.
- **Queued input is discarded on a hand-over:** `up` frames the host accepted but did not yet apply are dropped. This amends RFC 0003 §6, "received frames always apply", for a hand-over to another session only. It keeps an agent's queued keystrokes from landing after a human takes control.
- **Two boundaries:** each epoch that ends records `epoch_end_seq`, one past the highest seq applied on the channel when it ends. An epoch that applied nothing therefore records the previous epoch's value. Every seq of that epoch below it applied. Every seq at or above it was discarded.
- **`up_next_seq` never goes back:** it stays one past the highest seq the host accepted from an unfenced control attachment. RFC 0003 §6 defines it as one past the highest seq received. This amends that rule: a frame discarded at the fence does not advance `up_next_seq`. A seq discarded as queued input stays used. The next controller numbers its input from `up_next_seq`.
- **No seq applies twice:** a fenced frame's seq can be sent again by the next controller, and only that frame applies. The fence, not the seq, decides which attachment's frame counts.
- **Acknowledgement scope:** an `up` `ack` covers only seqs the acknowledged attachment sent since its latest `role_ack`, or since `hello` when it has sent none. It never confirms seqs from an earlier epoch, even below its value.
- **Seq checks:** for an unfenced control attachment, "a `seq` that skips ahead" in RFC 0003 §6 means a seq above the channel's `up_next_seq`, not above the attachment's last seq. A restored attachment that last sent `427` resumes at the channel's `up_next_seq`, such as `430`, without error. A fenced frame is discarded before the seq, window and `max_up_frames` checks, and never closes the socket with `1002` or `1013`. The `max_frame_bytes` (`1009`) and short-frame (`1002`) checks still apply to it. This amends RFC 0003 §6. This amends the cumulative meaning of `ack` in RFC 0003 §6 for `up` on lease-managed channels.
- **Previous holder's frames:** on learning an `epoch_end_seq` for its epoch, the previous holder treats every unacknowledged frame below it as applied and drops every frame at or above it. It never resends them.
- **Epoch history:** the host keeps `epoch_end_seq` for the channel's last 16 epochs.
- **Lease-aware previous holder:** its attachment becomes an observer with a `role` frame that carries `epoch_end_seq`. Until the host receives `role_ack` with the new `control_epoch`, the host discards that attachment's `up` frames without applying or acknowledging them. After `role_ack`, any `up` data closes the attachment with `1008`, as for any observer.
- **Other previous holder:** an attachment that is not lease-aware cannot read `role`. The host sends `error` with reason `control_taken`, `details.control_epoch` and `details.epoch_end_seq`, then closes it with `1008`. The client can reattach as an observer.
- **Upgraded attachment:** after a `role` frame with `role: "control"`, the host discards that attachment's `up` frames until it receives `role_ack` with that `control_epoch`. The client sends `role_ack` first, then numbers new input from the frame's `up_next_seq`. The fence is the attachment and the epoch, never the seq. A stale frame from an earlier epoch can therefore never apply or receive an acknowledgement.
- **`role_ack` timeout:** every `role` frame starts a timer of `2 × ping_interval_ms` when the host writes it. A newer `role` frame to the same attachment replaces the timer. Without a matching `role_ack` in time, the host closes the attachment with `1008`. When the closed attachment was an upgraded controller, its session keeps an explicit lease until the TTL runs out, as for any detach.

**Reattach after a change of holder:**

- **Attach parameter:** a client that sent input reattaches with the query parameter `control_epoch=<n>`, the epoch under which it last sent input. A value that is not an unsigned integer, or is above the current epoch, fails with `invalid_params` (`400`) before the upgrade. On a channel that is not lease-managed, the host ignores the parameter.
- **`hello` answer:** when `n` is older than the current epoch and the host still keeps it, `hello` carries `prior_epoch_end_seq`, the `epoch_end_seq` of epoch `n`. The client applies the previous holder's frame rule above with it, whatever role `hello` grants.
- **Lost history:** when the host no longer keeps epoch `n`, `hello` carries `prior_epoch_unknown: true`. The client drops every unacknowledged frame of epoch `n` and reports their outcome as unknown. It never resends them.
- **Same epoch:** when `n` is the current epoch, the RFC 0003 resend rule applies unchanged.

### 5. Frames on the `ws` binding

New transport control frames. All are unsequenced and never replayed.

| `type` | Sender | Fields | Meaning |
| --- | --- | --- | --- |
| `role` | Host, to an attachment whose role changes | `role`, `reason`, `control_epoch`, `up_next_seq`, `epoch_end_seq` (on downgrade only), `lease_id` (on upgrade only), `actor` | The attachment is now `control` or `observe`. |
| `role_ack` | Client | `control_epoch` | The client processed the `role` frame, or the changed `hello`, for that epoch. |
| `lease_request` | Host, to the holder's control attachment | `actor`, `note`, `expires_at_millis` | Another session asks for control. |
| `lease_granted` | Host, to every observer attachment of a session that became holder without an upgraded attachment (§4) | `lease_id`, `control_epoch`, `up_next_seq` | The session holds the lease. It attaches with `role=control` to send input. |

`role.reason` values:

| `reason` | Direction |
| --- | --- |
| `takeover` | `control` to `observe` |
| `released` | `control` to `observe`, after the holder's own `lease.release` |
| `restored` | `observe` to `control`, from the return stack |

An attached holder's lease never expires (§2), so expiry never changes an attachment's role.

- **Order:** the host writes `hello` first. It builds `hello` from the channel's state at the moment it writes it, never from state captured at attach. Every later `role`, `lease_request` and `lease_granted` frame follows it.
- **Changed `hello`:** a change between attach and `hello` is folded into `hello`. When `hello.role` differs from the role in the attach request, the `hello` counts as a `role` frame: the fence and the `role_ack` timeout of §4 apply, and the client sends `role_ack`. The return stack entry records this attachment as the demoted one, so a restore can upgrade it. A restore that also lands before `hello` folds into it too: `hello` then shows `control`, which matches the attach request, so no fence and no `role_ack` apply. The epoch has still advanced twice, and `hello.control_epoch` shows the current value.
- **`hello`:** on a lease-managed channel, `hello` adds `control_epoch`, `prior_epoch_end_seq` or `prior_epoch_unknown` (§4), `lease_id` for a `control` attachment, and `pending` (the queued requests, as in §6) for a `control` attachment.
- **Observers may send `role_ack`:** RFC 0003 §6 closes an observer that sends anything other than `ack`. On a lease-managed channel, an observer may also send `role_ack`. This amends that rule. A `role_ack` with no pending role change, or with a stale `control_epoch`, is ignored.
- **Close code `1008`:** RFC 0003 §6 lists observer data, a revoked grant and a rate limit. On a lease-managed channel, `1008` also covers `control_taken`, a missing `role_ack`, `up` data after `role_ack` on a demoted attachment, and the `max_observers` close of §2. This amends that list. The `1002` and `1013` changes are in §4 under seq checks. Other close codes are unchanged.
- **`lease_request` to an RFC 0003 client:** an implicit holder that is not lease-aware ignores the frame. A request to it ends only by timeout, by the holder's detach, or by a takeover.

### 6. Lease state

When the session also negotiates `axp.state`, the host publishes each lease-managed channel's lease at:

```text
state://channel/<channel_id>/lease
```

| Field | Meaning |
| --- | --- |
| `status` | `free` or `held`. |
| `control_epoch` | The channel's current control epoch (§2). |
| `holder` | `self` when the reading session holds the lease, `other` when another session does. Absent when free. |
| `actor`, `note`, `origin`, `acquired_at_millis`, `expires_at_millis` | The current holder's lease, when `held`. |
| `depth` | Return stack size plus one, or `0` when free. |
| `pending` | Each pending request in queue order: `self` or `other`, `actor`, `note`, `expires_at_millis`. |

- **Access:** the same rule as `state://channel/<id>/screen` (RFC 0003 §7). A covering `channel.observe` or `channel.control` grant is required. Every state method hides uncovered entries.
- **No identities:** the entry never carries a `lease_id` or a session id. Sibling sessions in one delegation tree learn only that "another session" holds or asks.
- **Untrusted text:** `note` is free text from another session. A client that feeds it to a model treats it as untrusted input.
- **Changes:** every transition writes a new revision. `state.subscribe` reports it.

`channel.status` adds a `lease` field with the same content on lease-managed channels. `details.lease` in errors (§10) carries it too.

### 7. Grants, actors and limits

| Grant | Allows | Guarantee | Enforced by |
| --- | --- | --- | --- |
| `channel.takeover(<kind>)` | `takeover` on any reachable channel of that kind | `channel.takeover_gate` | `runtime` |
| `channel.takeover(<kind>,<channel_id>)` | `takeover` on that one channel | `channel.takeover_gate` | `runtime` |

- **No implication:** `channel.takeover` does not imply `channel.control`, and neither implies the other. A takeover needs both.
- **Delegation:** `channel.takeover(<kind>)` narrows to `channel.takeover(<kind>,<channel_id>)` only. It never narrows into `channel.control` or `channel.observe`. Any widening, including `channel.control` to `channel.takeover`, fails with `delegation_widens`.
- **`pty.open` alias:** unchanged. It never expands to `channel.takeover`. A host grants takeover only when the session asks for it.
- **Actor is a label:** `actor` is what the client says it is. The host stores it and reports it. The host never grants or refuses anything because of it. Who can preempt whom comes from which sessions hold `channel.takeover`.

**Limits:**

The `limits` object of a lease-managed channel, in `channel.open` and `hello`, adds:

| Limit | Meaning | Default |
| --- | --- | --- |
| `max_lease_ttl_ms` | Longest lease TTL. | `300000` |
| `max_lease_depth` | Current holder plus return stack entries. | `4` |
| `max_lease_requests` | Pending requests per channel. | `8` |
| `lease_request_timeout_ms` | Life of a pending request. | `60000` |
| `max_takeovers_per_minute` | Takeovers per session per minute. | `10` |

### 8. Lifecycle

- **Holder session ends:** this covers `session.close`, expiry, idle timeout and parent revocation (RFC 0002). Its leases end with `session_ended`. Control passes as on `restore: false`. Its stack entries and pending requests drop.
- **Grants:** AXP grants do not change during a session's life. A grant is lost only when the session ends, so `session_ended` covers revocation. A later RFC that adds mid-session revocation ends the lease the same way.
- **Idle timeout:** an `explicit` lease with no attachment is not activity. A held lease keeps no session alive.
- **Host restart:** leases are never durable. A durable host that marks a channel `interrupted` ends its leases with it.

### 9. Audit events

`session.audit` gains five events. They carry no `note` text.

| `event` | Recorded in | Extra fields |
| --- | --- | --- |
| `lease_acquired` | The acquiring session | `channel_id`, `lease_id`, `mode` (absent for an implicit lease), `origin`, `actor` |
| `lease_requested` | The requesting session and the holder | `channel_id`, `lease_id`, `actor` |
| `lease_taken` | The taker and the previous holder | `channel_id`, `lease_id`, `taker_session_id`, `previous_holder_session_id`, `actor` |
| `lease_passed` | The previous and the new holder | `channel_id`, `from_session_id`, `to_session_id`, `reason` (`restored` or `granted`) |
| `lease_ended` | The lease's own session. A `taken` end is recorded as `lease_taken` instead. | `channel_id`, `lease_id`, `end_reason` |

- **Session ids in audit:** each recorded event names only sessions involved in it. A session's own audit log never reveals uninvolved siblings.
- **Session end:** a `lease_ended` caused by `session_ended` is written before the session's audit log closes.
- **Retention:** the per-session audit log is bounded and drops its oldest events first (RFC 0002). `max_takeovers_per_minute` bounds how fast takeovers fill it.

### 10. Error reasons

New reasons use existing kinds and codes (RFC 0002 §6).

| Case | Reason | JSON-RPC code / HTTP | Kind |
| --- | --- | --- | --- |
| Missing `channel.control` or `channel.takeover` grant | Existing capability denial, with `details.required` | `-32002` / `403` | `forbidden` |
| Control attach or `if_free` while another session holds the lease | `channel_controller_busy` (existing), with `details.lease` | `-32005` / `409` | `conflict` |
| `lease.acquire` on a closed channel | `channel_closed` (existing) | `-32005` / `409` | `conflict` |
| `lease.renew` on the caller's own pending lease | `lease_not_held` | `-32005` / `409` | `conflict` |
| `lease.renew` on an `implicit` lease | `invalid_params` (existing) | `-32602` / `400` | `invalid_params` |
| Unknown, ended or foreign `lease_id`, or a channel outside reach | `not_found` (existing) | `-32001` / `404` | `invalid_params` |
| Request queue full or takeover rate exceeded | `resource_limit` (existing), with `details.limit` | `-32602` / `400` | `invalid_params` |
| Bad `mode`, `actor`, `note` or `ttl_ms` | `invalid_params` (existing) | `-32602` / `400` | `invalid_params` |
| Bad `control_epoch` attach parameter | `invalid_params` (existing), before the upgrade | HTTP `400` | `invalid_params` |
| Lease method on a channel that is not lease-managed | `lease_unsupported` | `-32602` / `400` | `invalid_params` |
| Non-lease-aware controller closed by a change of holder | `control_taken`, WebSocket `error` frame, then close `1008` | — | `conflict` |

### 11. Rust crate impact

| Crate | Change |
| --- | --- |
| `axp-proto` | `lease.*` request and response types, the `role`, `role_ack`, `lease_request` and `lease_granted` frames, `lease`, `control_epoch` and `pending` on `ChannelStatus` and `hello`, the new `ChannelLimits` fields, five audit event variants, `PROFILE_LEASE`, the new error reasons. |
| `axp-core` (leases) | A lease table per channel with return stack, request queue, `control_epoch`, and `epoch_end_seq` for the last 16 epochs. Timers for lease expiry and request timeout, since today only sessions have a reaper. Lease teardown in `on_session_closed` and on channel close. `lease_managed_kinds` in host policy. Grant-gated `state://channel/<id>/lease` with per-reader `holder` and `pending` relations. |
| `axp-core` (attachments) | A mutable role on `ChannelAttachment` and `ChannelUpWriter`, moving an attachment between the controller slot and the observer map. `ack_down`, `next_down_frame` and `detach` look up the current role, not the role at attach. Discarding the queued `up` frames on a change of holder. Re-arming controller backpressure for the new controller. The observer bound with demoted attachments. A lease-aware flag per attachment. |
| `axp-core` (grants) | `channel.takeover` in `RuntimeCapability` with two-argument parsing, the `channel.takeover_gate` guarantee in the grant report, and delegation narrowing. |
| `axp-transport` | `lease.*` dispatch. A command channel into each WebSocket task for `role`, `lease_request` and `lease_granted`, as a new `select!` arm. `hello` built at write time, with `prior_epoch_end_seq` from the `control_epoch` attach parameter. The `role_ack` fence and its timeout on every `role` frame and changed `hello`. The up-ack forwarder started on upgrade as well as at connect. `control_taken` closes for attachments that are not lease-aware. |
| `axp-client` | `lease.*` methods, role-change events and automatic `role_ack` on `ChannelConnection`. The `control_epoch` attach parameter on reattach. Settling unacknowledged `up` frames by `epoch_end_seq` or `prior_epoch_end_seq`. |

## Conformance

The conformance suite tests each rule below against a running host:

- **RFC 0003 clients:** an RFC 0003 client controls a lease-managed channel through an implicit lease. A takeover closes it with `control_taken` and `1008`. Restore never upgrades it.
- **Busy:** a control attach or `if_free` against a held lease fails with `channel_controller_busy` and `details.lease`.
- **Takeover:** a takeover demotes a lease-aware holder with `role`. Frames applied before it stay applied. Queued frames are discarded. `epoch_end_seq` is one past the last applied seq, and `up_next_seq` never decreases.
- **Reattach after demotion:** a demoted holder that drops, then reattaches with its old `control_epoch` after the new holder sent input, gets `prior_epoch_end_seq` equal to the `epoch_end_seq` of its epoch. It drops exactly the discarded frames and resends nothing.
- **Reattach after restore:** a holder that was restored while disconnected reattaches as controller with its old `control_epoch`. `hello` grants `control` and carries `prior_epoch_end_seq`. No discarded frame of its old epoch applies.
- **Lost history:** a reattach with an epoch older than the last 16 gets `prior_epoch_unknown: true`. A `control_epoch` above the current epoch fails with `invalid_params`.
- **Fenced frames:** the old holder sends seqs `426` and `427` after a takeover and before `role_ack`. The new holder's `hello` says `426`, and its own `426` and `427` apply. `up_next_seq` never counts fenced frames.
- **Two takeovers in a row:** each ended epoch reports its own `epoch_end_seq`. An epoch that applied nothing reports the previous value. Two restores then pop the stack in order.
- **Implicit drop:** an implicit holder disconnects with queued input and no pending request. The queued input applies. With a pending request, it is discarded and the request takes control.
- **Release:** the `role` frame for a `released` demotion carries `epoch_end_seq`, and its attachment counts against `max_observers` at once.
- **Final `ack`:** the previous holder receives its final `ack` before the `role` frame.
- **Upgrade timeout:** a restored attachment that never sends `role_ack` is closed with `1008` after `2 × ping_interval_ms`. None of its input applies before that.
- **Changed `hello`:** a takeover between a control attach and its `hello` yields `hello` with `role: "observe"`. The attachment is fenced until `role_ack` and closed without it.
- **Fence:** the old holder sends input continuously during a takeover. Each `up` seq applies under at most one `control_epoch`. No frame from the old holder after the change reaches the source.
- **Seq walk:** the agent applied through `417` with `418` to `425` queued. A takeover gives `epoch_end_seq` `418` and `up_next_seq` `426`. The agent's fenced `426` and `427` are discarded. The human's `426` to `429` apply, so epoch 2 ends at `430`. The agent reattaches with `control_epoch=1`, gets `prior_epoch_end_seq` `418`, and drops `418` to `427`. After a restore it numbers from `430`.
- **Release to free:** an explicit holder with queued input releases with no stack and no request. The queued input applies before the epoch ends.
- **`ack` scope:** after a restore, the restored attachment's `ack` covers only seqs it sent since its latest `role_ack`.
- **Restore before `hello`:** a takeover and a restore both land between a control attach and its `hello`. `hello` shows `control` with the current epoch, and no fence applies.
- **Seq checks:** a restored attachment resumes at the channel's `up_next_seq` without a `1002` close. A fenced frame never triggers `1002` for its seq or `1013`.
- **Bad epoch parameter:** a non-integer `control_epoch` fails with `400`.
- **`role_ack`:** before `role_ack`, the demoted attachment's input is discarded and the socket stays open. After it, input closes the socket with `1008`. Without it, the host closes the socket after `2 × ping_interval_ms`, even when the source produces no output.
- **Restore in the window:** a takeover followed at once by a restore applies no stale frame from the first epoch and acknowledges none.
- **Grant gate:** `takeover` without a covering `channel.takeover` grant fails with kind `forbidden`. A `channel.control` grant never delegates into `channel.takeover`.
- **Restore:** `restore: true` upgrades the recorded attachment with `role` and `reason: "restored"`. Other attachments of that session stay observers. `restore: false` leaves the previous holder an observer.
- **Dead entries:** restore skips a stacked holder whose session ended.
- **Restore with a pending request:** a stacked session that also holds a pending request is restored. The request ends with `cancelled`, and the session holds one lease.
- **Restore without an attachment:** a restored session whose recorded attachment ended gets `lease_granted` on its other observer attachments.
- **Implicit end:** an implicit holder that disconnects while requests are pending passes the lease to the oldest request and clears the return stack.
- **Explicit holder stalls:** an explicit holder detached by `controller_stall_ms` keeps its lease. Another session's control attach fails with `channel_controller_busy`.
- **Observer bound:** when a demoted attachment's stack entry drops and the channel is over `max_observers`, the oldest such attachment is closed with `resource_limit` and `1008`.
- **Depth:** a takeover at the depth bound succeeds and drops the oldest entry. A session that takes over twice appears on the stack once.
- **Requests:** a release passes the lease to the oldest live pending request, and its observer attachments receive `lease_granted`. A request past `lease_request_timeout_ms` ends with `expired`. A cancelled request leaves the queue. A full queue fails `request` and never blocks `takeover`.
- **Request notice:** the holder receives `lease_request`. A new holder's `hello` lists the queue.
- **Pending renewal:** `lease.renew` on a pending lease fails with `lease_not_held`, and the request still expires on time.
- **Implicit renewal:** `lease.renew` on an `implicit` lease fails with `invalid_params`.
- **Foreign leases:** `lease.renew` and `lease.release` on another session's `lease_id` fail with `not_found`.
- **Implicit to explicit:** `lease.acquire` while holding an implicit lease keeps the `lease_id` and makes the lease outlive its attachment.
- **Reconnect:** an `explicit` holder that drops and reattaches within its TTL keeps control. No other session can attach as controller in the gap.
- **Expiry:** an `explicit` lease with no attachment ends after its TTL. An attached holder's lease never expires.
- **Epoch:** `control_epoch` increases by exactly one on every change of holder. `hello`, `role` and the lease state agree on it.
- **`hello` order:** a takeover between attach and the first frame yields a `hello` that already shows the new role, never a stale one.
- **Endings:** session end and channel close end the channel's leases, stack entries and requests with the stated `end_reason`.
- **Host policy:** a `terminal` channel opened by a session without `axp.lease` is lease-managed by default and can be taken over.
- **Limits:** a full request queue and an exceeded `max_takeovers_per_minute` each fail with `resource_limit` and the right `details.limit`.
- **Gated state:** a session without a covering grant cannot read, list or subscribe to `state://channel/<id>/lease`. The entry never carries a session id or a `lease_id`.
- **Audit:** each event appears in the logs of the sessions §9 names, and in no other.
- **Host restart:** a durable host ends every lease of an `interrupted` channel.
- **Unmanaged channels:** a channel that is not lease-managed (§2) follows RFC 0003 exactly, and `lease.*` on it fails with `lease_unsupported`.

## Security implications

- **New authority, explicit grant:** preemption needs `channel.takeover`, which no alias grants. Existing sessions gain nothing.
- **Actor labels carry no authority:** any client can claim `actor: "human"`. Hosts that want "only humans take over" give `channel.takeover` only to the human's session.
- **Restore defaults to off:** a human who stops a misbehaving agent does not hand control back by accident.
- **No input bleed:** a change of holder discards the previous holder's queued input, and the epoch fence stops its in-flight input. Only input the host applied before the change reaches the source.
- **No escape by opting out:** `lease_managed_kinds` defaults to `["terminal"]`, so leaving out `axp.lease` does not create a terminal no one can take over.
- **Takeover always works:** depth never blocks it, and a full request queue never blocks it. Only `max_takeovers_per_minute` does, and a single operator stays under it.
- **Lease ids are not credentials:** every lease method authenticates the session and checks it is the holder. A foreign `lease_id` returns `not_found`, so ids reveal nothing.
- **No identity leak:** lease state, errors and frames carry `self` or `other`, never another session's id. Only the audit logs of involved sessions name them.
- **Untrusted notes:** `note` is capped at 256 bytes and is untrusted text. A model-driven holder treats a `lease_request` note as possible prompt injection.
- **Request spam:** the request queue is bounded, requests expire, and a session holds one request per channel. A `lease_request` frame reaches only the holder's control attachment.
- **Session end still wins:** ending a session ends its leases and attachments at once, whatever the lease's TTL.
- **Takeover is not a stop:** a takeover moves input authority. It does not cancel a job, pause a process or close a channel. Those stay `job.cancel`, `channel.close` and session end. A safety-critical stop, such as an industrial emergency stop, runs through its own independently enforced mechanism. It never depends on an AXP lease.
- **Audit:** every acquire, request, takeover, hand-off and end is recorded in the involved sessions' logs, within the bounded per-session retention. `note` text is not recorded.
- **Honest limit:** a lease decides who can send input through AXP. It does not stop a process inside the terminal from acting on its own, and it does not stop a compromised host.

## Backward compatibility

- **Wire:** additive. Protocol stays `0.2.0`.
- **Channels outside `lease_managed_kinds`** whose owner did not negotiate `axp.lease` follow RFC 0003 exactly.
- **RFC 0003 clients on lease-managed channels:** control works through implicit leases. A dropped connection with no pending request loses no input, as in RFC 0003. When a pending request takes control after the drop, queued input that had not applied is discarded. A takeover closes their control socket with `control_taken` and `1008`. They can reattach as observers. Such a client cannot read `epoch_end_seq`, so it cannot learn which of its queued input the host discarded. Under RFC 0003 it treats every frame below `hello.up_next_seq` as received. No frame applies twice, but the client can wrongly believe discarded input applied. The default `lease_managed_kinds` makes every terminal lease-managed on a host that offers `axp.lease`.
- **`channel_controller_busy`:** unchanged reason and code. It gains `details.lease` on lease-managed channels.

## Alternatives considered

- **Takeover by closing every old controller's socket:** rejected for lease-aware clients. The old holder loses its view of the output and must reattach as observer. Clients that cannot read `role` are still closed, since they cannot follow a role change.
- **Proof of `role` receipt through a later `down` ack:** rejected. A source with no output after the takeover never produces that ack, and the window stays open. An explicit `role_ack` closes it in bounded time.
- **Fencing by seq alone:** rejected. A stale frame whose seq matches after a restore would apply as fresh input. The fence uses the attachment and the epoch.
- **Applying queued input after a takeover:** rejected. Up to `max_up_frames` agent keystrokes could land after the human takes control.
- **Leases inside `axp.channel` `0.2`:** rejected. Desktop, window and VM control need the same contract without a channel. A separate profile keeps one lease model for all of them.
- **Protocol-level priority (`human` beats `agent`):** rejected. The actor is self-declared, so a priority on it is no security. Grants already express who can preempt.
- **Queue only, no takeover:** rejected. An operator must be able to stop a runaway agent without its consent.
- **Failing takeover at the depth bound:** rejected. Two takeover holders could fill the stack and lock out the operator.
- **Automatic return after takeover:** rejected as the default. It stays available as `restore: true`.
- **Lease bound to the connection:** rejected. A dropped connection then hands control to whoever attaches next. Implicit leases keep that behavior only for RFC 0003 clients.
- **Session ids in lease state:** rejected. Sibling sessions in one delegation tree would learn each other's ids. `self` and `other` are enough to decide what to do.

## Unresolved questions

- **Resource leases:** how a desktop or VM profile leases a `ResourceRef` rather than a channel, and whether one lease covers several channels of one resource.
- **Partial control:** whether a lease can split input, for example keyboard to one holder and pointer to another.
- **Private intervention:** whether a holder can suspend other attachments' view while it enters secrets, such as a password. Moving control and hiding output are separate security decisions, so this needs its own grant and is not part of takeover.
- **Yield on request:** whether the holder can answer a `lease_request` with a refusal, rather than ignoring it until it expires.
- **Lease-aware approvals:** whether `job.respond` approvals route to the current lease holder of a related channel.
- **Mid-session revocation:** if a later RFC lets a grant be withdrawn without ending the session, how leases held under it end.
