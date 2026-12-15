# RFC 0009 — Running Process Trees Across a Host Restart

|                    |                 |
| ------------------ | --------------- |
| **Status**         | Accepted        |
| **Author(s)**      | AXP Maintainers |
| **Created**        | 2026-12-15      |
| **Tracking issue** | https://github.com/ml-rust/axp/issues/20 |
| **Supersedes**     | —               |

## Summary

A durable host (RFC 0002 §5) keeps sessions across a restart. Every running job still ends as `interrupted`, and every open terminal closes. This RFC lets command jobs, subprocess capability jobs and terminals keep running while the server restarts.

Each such process tree gets a **keeper**: a small process that the server starts from its own executable. The keeper is the parent of the tree. It owns the tree's output, its terminal input and output, and its exit status. It outlives the server. A restarted server connects to every keeper again and continues where the old server stopped.

To a client, a restart looks like every connection dropping at once. Job logs keep their `seq`. Terminals keep their replay window, their input sequence and their screen. Explicit leases keep their holders.

The host reports this with `lifecycle.reattach_running: true`. The feature is off unless the operator sets a reattach window. The protocol version stays `0.2.0`. One field is added: `reattachable` on job status.

## Motivation

- **Upgrades kill work:** replacing the `axp` binary needs a restart. Today the restart ends every build, test run and shell. An agent loses an hour-long job to a two-second upgrade.
- **Crashes kill work:** a server panic ends every process tree, although the trees themselves were healthy.
- **Terminals lose their state:** a restart ends the shell a human watches. The screen, the scrollback and typed input are gone.
- **The contract already has the slot:** RFC 0002 §5 defines `lifecycle.reattach_running` and the recovery row "Job running, process survived". RFC 0003 and RFC 0006 defer reattach to this RFC. Release `0.9.0` reports `false` everywhere.

## Guide-level explanation

The operator turns the feature on with a window:

```sh
axp serve --state-dir /var/lib/axp --reattach-window-secs 600
```

`session.open` then reports:

```jsonc
"lifecycle": { "durable": true, "reattach_running": true }
```

An agent starts a build and attaches to its log:

```jsonc
{ "method": "job.start", "params": { "payload": { "kind": "command", "command": "cargo build" } } }
// → { "job_id": "j_7" }
```

The operator upgrades the server. The attach stream drops. The build keeps running. Its output goes to the job's log while no server runs.

The new server starts and connects to the build's keeper. The agent reconnects with `Last-Event-ID` and reads every chunk it missed. `job.status` reports `running`, and later `exited` with the real exit code.

A terminal behaves the same way. The client reattaches with `from_seq` and receives the frames it missed. It resends unacknowledged input from `hello.up_next_seq`, as after any dropped connection. The screen snapshot is intact.

Some work cannot survive a restart, because it runs inside the server process:

- **Code-mode jobs:** they end as `interrupted`.
- **In-process capability jobs:** they end as `interrupted`.
- **Trees in a VM environment:** the VM ends with its runtime (RFC 0008 §9). Sessions bound to `vz`, `hcs` or another VM provider report `reattach_running: false`.

`job.status` tells a client which kind it holds:

```jsonc
{ "job_id": "j_7", "status": { "state": "running" }, "seq": 412, "reattachable": true }
```

If no server returns within the window, each keeper kills its tree. The next start reports those jobs as `interrupted` and those terminals as closed with `interrupted`.

`axp state stop --state-dir /var/lib/axp` ends every kept tree while no server runs.

## Reference-level explanation

### 1. Scope and versioning

- **Protocol:** stays `0.2.0`. No method is added. No profile version changes.
- **Wire changes:** `JobStatusResponse` gains `reattachable` (§7). `lifecycle.reattach_running` can be `true`.
- **Process trees covered:** command jobs, subprocess capability jobs and terminal channels, on the host tiers and in `oci` environments.
- **Platforms:** Linux, macOS and Windows.
- **Not covered:** code-mode jobs, in-process capability jobs and VM environments. Unresolved questions lists each one.

### 2. Reserved state directory

This section applies to every durable host, with or without a reattach window. Release `0.9.0` refuses a grant over `--state-dir` only in Windows grants and environment shares. A Linux or macOS job with `fs.read(/var/lib)` can read every session's job logs and the store.

- **Rule:** on every tier and platform, a grant fails when its path overlaps the state directory. Overlap means the path is the state directory, lies inside it, or contains it. `session.open` and `job.start` fail with `grant_unenforced`, `details.cause: reserved_path`.
- **Check:** the server compares canonical paths and, on Unix, the device and inode of each ancestor. A symlink or a bind mount to the state directory is therefore refused too.
- **Restored sessions:** a session restored from an older store can hold an overlapping grant. The restart ends it as a session end does, with audit cause `reserved_path`, and kills its trees.
- **`dev-none`:** the tier has no sandbox. A `dev-none` tree can read the state directory, as it can read anything the server's user can. This RFC adds no exposure to that tier.

The keeper's security (§6) rests on this rule.

### 3. Host config

- **`axp serve --reattach-window-secs <N>`:** the longest time a keeper keeps its tree running with no server. `0` turns the feature off. The default is `0`. The maximum is `86400`.
- **`--max-keepers <N>`:** the most keepers that run at once. The default is `256`. A tree started beyond the limit runs without a keeper and reports `reattachable: false`.
- **`axp state stop --state-dir <PATH>`:** the administrative stop. It takes the store lock, so it fails while a server runs. It kills every keeper's tree, applies the exit records and exits.
- **`ServerPolicy::with_reattach_window(Duration)` and `with_max_keepers(usize)`:** the same settings for embedders.
- **Requires `--state-dir`:** a window above `0` without a state directory fails startup. The error names both flags.

**Startup checks:** with a window above `0`, each check that fails stops startup with an error that names it:

- **Keeper mode:** the server runs its keeper copy (§4) with `--axp-keeper-probe`, with a 5-second limit. The error names `run_helper_if_requested`, because an embedder that never calls it has no keeper mode.
- **Socket path, macOS:** the keeper socket path (§6) is at most 103 bytes. The error gives the length and asks for a shorter `--state-dir`.
- **Job Object, Windows:** when the server runs inside a Job Object, that job allows breakaway (`JOB_OBJECT_LIMIT_BREAKAWAY_OK` or `JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK`). Without it, every keeper dies with the server's job.

`lifecycle.reattach_running` is `true` for a session when every condition holds:

- The host is durable.
- The window is above `0`.
- The session is not bound to an environment whose provider never adopts (RFC 0008 §9).

### 4. Keeper

A keeper is one process per reattachable process tree.

**Executable:** the server copies its own executable to `<state_dir>/bin/axp-<sha256>` once per binary. The directory is mode `0700` on Unix. On Windows it uses the RFC 0007 §7 helper copy and its DACL. Every keeper runs from that copy. Replacing the server binary therefore never changes the code of a running keeper. All keepers of one binary map the same file, so its code pages are shared.

**Entry:** `run_helper_if_requested()` runs keeper mode when the arguments name it. Today it exists on Windows only. This RFC makes it a cross-platform function in `axp-core`. The `axp` binary calls it first in `main`. An embedder calls it first in its own `main`.

**Owner:** each keeper serves one job (`j_N`) or one channel (`c_N`). Its directory is `<state_dir>/keepers/<owner>/`, mode `0700`.

**Process properties:**

- **Session:** on Unix a keeper calls `setsid`. On Windows the server starts it with `DETACHED_PROCESS`, `CREATE_NEW_PROCESS_GROUP` and `CREATE_BREAKAWAY_FROM_JOB`. A signal to the server's terminal or group never reaches it, and the server's Job Object does not hold it.
- **Standard streams:** `stdin`, `stdout` and `stderr` point at the null device. Keeper errors go to `keeper.log` in the keeper directory, capped at 64 KiB.
- **Descriptors:** a keeper closes every inherited descriptor at start, except the ones it needs:
  - its control link and its listen socket
  - its tree's streams and its log file
  - its egress listeners
- **Linux:** `PR_SET_CHILD_SUBREAPER` and `PR_SET_DUMPABLE` `0`. The tree's first process sets `PR_SET_PDEATHSIG` `SIGKILL`, then checks `getppid()`. If the keeper already died, it exits.
- **No `PR_SET_NO_NEW_PRIVS` on the keeper:** a child inherits it. Setuid programs then stop working in `dev-none` trees, where they work today. Sandboxed tiers set it in the tree, as today.
- **Threads:** one thread with one event loop. A `pdeathsig` therefore follows the keeper's own exit, never a thread's.
- **Clocks:** the window and the job timeout run on the monotonic clock. Session expiry runs on the wall clock, because the protocol defines it in wall-clock time.
- **Children:** as a subreaper on Linux, the keeper reaps every reparented process with `waitpid(-1)`. No zombie outlives a reap cycle.

**Memory:** a keeper holds:

- **Job:** a fixed read buffer. It keeps no copy of the log in memory (§7).
- **Terminal:** the retention ring of `down` frames, the terminal parser with its screen, and the input queue within `window_bytes`.

**Identity:** at start, before anything else, the keeper writes `identity` in its directory. It writes a temporary file, syncs it and renames it.

- **Unix:** process id, start time and boot id, the fields of the release `0.9.0` spawn log.
- **Windows:** process id and process creation time, the fields of the RFC 0007 journal.

The server reads `identity` on every platform to check whether a keeper is alive (§12). On Unix the keeper then writes its line to the owner's spawn log. The release `0.9.0` kill path therefore covers it. A crash between the two writes leaves a keeper with no tree and no listen socket. It exits when its 10-second wait for a spec ends. A crash between keeper start and tree start therefore leaves a recorded process, never an unknown one.

**Listen:** the keeper opens its listen socket or pipe only after the tree spawned. Before that, only its inherited first link exists.

**Teardown:** the keeper runs teardown at a stop (§13), a `kill` and `axp state stop`:

| Backend | Keeper alive | Keeper killed with `SIGKILL` |
|---|---|---|
| Linux host | Kills the process group. Then walks `/proc/*/stat` for every process whose parent chain reaches the keeper. It stops each one with `SIGSTOP` and walks again until no new process appears. Then it sends `SIGKILL` to all of them and reaps them. Orphans reparent to the keeper as subreaper, so a descendant that left the group is still reached. | The first process dies by `pdeathsig`. A running server kills the rest of the group at once, through the spawn log. With no server, the rest dies at the next server start or `axp state stop`. A descendant that left the group survives. |
| macOS host | Kills the process group. | A running server kills the group at once, through the spawn log. With no server, the group dies at the next server start or `axp state stop`. A descendant that left the group survives. |
| Windows | `TerminateJobObject`. | `KILL_ON_JOB_CLOSE` ends every process in the Job Object. |
| `oci` | The per-tree init kills the tree. | The agent applies the stop deadlines (§11). |

The keeper never adds a teardown guarantee. `proc.tree_teardown` stays where RFC 0006 and RFC 0007 offer it: Windows and `oci`. Linux and macOS hosts keep `terminal.group_teardown` only.

**Normal exit:** a job's tree ends when its first process exits and every output stream ends, as today. The keeper does not kill descendants that closed their streams and kept running. They are children of the keeper on Linux. When the keeper ends, they reparent as they do today. From then on no deadline of §13 bounds them. They are outside this RFC's guarantees, as they are outside today's.

### 5. Spawn

The server keeps every policy decision. The keeper only executes them.

1. **Record:** the server generates a 32-byte keeper key. It creates the keeper directory and writes the key to `key` there, mode `0600`. It then commits the job or channel record with a `keeper` entry: owner, directory and the SHA-256 of the key. The key never enters the database.
2. **Start:** the server starts the keeper with one end of a socket pair (Unix) or an anonymous pipe pair (Windows). That inherited link is the first control link.
3. **Spec:** the server sends the spawn spec on that link:
   - argv, environment and working directory
   - the resolved sandbox policy
   - `tty`, `cols` and `rows`
   - the job log path and its byte cap, or the terminal retention bytes and limits
   - the stop deadlines of §13
   - the egress setup of §10
4. **Spawn:** the keeper applies the policy and spawns the tree as the server does today. The child records its process group before the sandbox hooks, as today.
5. **Reply:** the keeper replies `spawned` with the process id. A refused spawn returns the sandbox error, and the server maps it to the same `error` it returns today.

**Crash points:**

| Crash | Outcome |
|---|---|
| Server, after step 2 and before the spec arrives | The keeper waits 10 seconds for a spec, then exits. It spawned nothing. Next start: no exit record, keeper identity dead, no tree group recorded. The job is `interrupted`. |
| Server, after step 5 and before the `job.start` response | The record exists. The next start reattaches the job. A retry with the same `idempotency_key` returns it. |
| Keeper, after the tree spawned and before `spawned` | The server sees the link close. It kills the tree's recorded group and fails `job.start` with `job_spawn_failed`. The job is `interrupted`. |
| Keeper, before the tree spawned | The server fails `job.start` with `job_spawn_failed`. The job is `interrupted`. |

**Windows:** the sandbox is an AppContainer, started through `CreateProcessW` with `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` (RFC 0007 §3). The server creates the profile and the file grants as today. It journals the job profile with the keeper as owner (§14). The spec carries the profile SID and the capability set. The keeper calls `CreateProcessW` and creates the Job Object and, for a terminal, the ConPTY. The Job Object keeps `KILL_ON_JOB_CLOSE`, and the keeper holds its only handle. The tree therefore ends when the keeper ends, never when the server ends. A tree without an AppContainer gets a `TEMP` directory that its keeper creates and removes.

### 6. Keeper link

**Rendezvous:**

- **Linux:** a Unix socket at `<state_dir>/keepers/<owner>/sock`. The server connects through `/proc/self/fd/<dirfd>/sock`, so the length of the state directory path never matters.
- **macOS:** the same socket path, checked at startup (§3).
- **Windows:** a named pipe `\\.\pipe\axp-keeper-<random>`, created with `FILE_FLAG_FIRST_PIPE_INSTANCE` and `PIPE_REJECT_REMOTE_CLIENTS`. Its DACL grants the server user's SID only. Its name is in the keeper record.

**Who can reach it:**

| Platform | Sandboxed tree of the same user |
|---|---|
| Linux, Landlock ABI 9 or later | Cannot connect: `ResolveUnix` is denied. |
| Linux, older kernel, tree with a proxy | Cannot create an `AF_UNIX` socket (RFC 0005 §5). |
| Linux, older kernel, tree without a proxy | Can connect. Frame 1 fails, and the keeper sends it nothing. |
| macOS | Cannot connect: the Seatbelt profile denies it. |
| Windows | Cannot open the pipe: the DACL does not name the AppContainer SID. |

**Authentication:** every connection after the first authenticates both sides with HMAC-SHA256 under the keeper key. The server reads the key from the keeper directory and checks it against the SHA-256 in the record. The connecting side proves itself in its first frame. The keeper therefore holds no state for a peer without the key.

- **Challenge:** the keeper keeps a 32-byte random `challenge` file in its directory. It is mode `0600` on Unix. On Windows its DACL grants the server user's SID only, like the pipe. Only a reader of the keeper directory knows it.
- **Frame 1, server to keeper:** a fresh server nonce and `HMAC(key, "axp-keeper runtime" ‖ challenge ‖ server_nonce)`. The keeper checks it in the same loop step that reads it. A wrong or missing proof closes the connection.
- **Frame 2, keeper to server:** a fresh keeper nonce and `HMAC(key, "axp-keeper keeper" ‖ server_nonce ‖ keeper_nonce)`. The server checks it before it trusts the keeper.
- **Rotation:** after each authenticated connection, the keeper replaces `challenge` before it serves the link. It writes a temporary file and renames it, with no sync: a challenge matters only while its keeper lives. A recorded frame 1 therefore never authenticates twice.
- **Rotation error:** if the write or the rename fails, the keeper closes that connection. It keeps the old challenge, in memory and on disk. The server retries. A keeper never serves a link whose frame 1 stays valid.

**Before authentication:**

- **Peer user:** the keeper checks it first. Unix uses `SO_PEERCRED` or `LOCAL_PEERCRED`. Windows uses the client process token. A peer of another user is closed at once.
- **Peer in the tree, Windows:** the keeper calls `IsProcessInJob` with the peer from `GetNamedPipeClientProcessId` and its tree's Job Object. A peer in the job, or any error, closes the connection.
- **Pending:** a connection that sent no complete frame 1 is pending. The keeper holds at most 64 pending connections, each for at most 1 second.
- **Order:** in each loop step, the keeper first reads every pending connection. It then accepts at most `64 - pending` new ones. When the limit is full, it closes the oldest pending connection that it already read at least once. It never closes a connection it has not read yet.
- **Backlog:** the listen backlog is at least 128. The server retries a refused connection or `EAGAIN` with backoff (§12).
- **Effect of a flood:** the server writes frame 1 right after it connects. A flood of empty connections delays it, but never displaces it. A flooding tree only takes keeper time from its own log writes and input.
- **Frame size:** frame 1 is at most 4 KiB.
- **No stall:** the listen socket is nonblocking and handled by the same event loop. An unauthenticated peer never delays log writes, input, deadlines or teardown.

**One controller:** a keeper serves one authenticated connection at a time. A new authenticated connection closes the old one. The store lock (RFC 0002 §5) already allows one server per state directory.

**Framing:** a 4-byte length, a 1-byte type, then the payload. Control payloads are JSON. Data payloads are raw bytes. A frame is at most 1 MiB.

**Flow:** the keeper never waits for the server. Notifications such as `appended` and `written` are coalesced: the keeper keeps only the latest value while the link is busy. A stalled server never blocks the keeper's log writer or terminal reader.

**Version:** the keeper's `hello` carries the range of keeper protocol versions it speaks. The server picks the highest version both sides speak. A server keeps every keeper protocol version from `0.10.0` until `1.0`.

### 7. Jobs

**Log file:** the server creates the job log, with its header, at admission, as today. The keeper opens it for append and is its only writer for the job's whole life.

- **Writer:** the keeper reads `stdout` and `stderr` and appends chunks in the release `0.9.0` format. It keeps no copy of the events in memory. A failed append rolls back to the previous length. Only the keeper ever rolls the file back.
- **Reader:** the server reads with a tail reader. The reader decodes frames from its last offset and stops at the first incomplete frame. It never truncates. It reads again after each `appended`.
- **Recovery:** the server runs the release `0.9.0` torn-tail recovery only when the keeper identity is dead (§12).
- **`seq`:** the keeper continues the log's `seq`. Output never stops while no server runs, and `seq` never restarts.

**Byte cap:** the keeper enforces the log byte cap. On overflow it kills the tree and records `log_overflow`.

**Cancel:** `job.cancel` makes the server send `kill`. The keeper runs teardown and records `killed`.

**Exit record:** when the tree ends, the keeper syncs the log and writes `exit` in the keeper directory.

- **Atomic:** it writes a temporary file, syncs it, renames it and syncs the directory.
- **Content:** the owner id, the exit code or signal, and the reason: `exited`, `killed`, `timed_out`, `session_expired`, `log_overflow` or `interrupted`.
- **Integrity:** an HMAC-SHA256 under the keeper key, with domain `axp-keeper exit`, covers the content. The server applies a record only when the HMAC and the owner id match. Otherwise it treats the keeper as dead with no exit record (§12).

Then the keeper sends `exited` and ends.

**Status mapping:**

| Exit record reason | Job status |
|---|---|
| `exited` with a code | `exited` with that code |
| `exited` with a signal, or `killed` | `killed` |
| `timed_out` | `failed`, reason `job timed out`, kind `timeout` |
| `log_overflow` | `failed`, reason `log buffer overflow` |
| `session_expired` | `killed`, as a session end kills today |
| `interrupted` | `interrupted` |

**`reattachable`:** `JobStatusResponse` gains `reattachable: bool`. It is `true` when a keeper runs the job. The field is absent on a host that never reports `reattach_running: true`. A client reads `false` and absent the same way.

### 8. Terminals

The keeper owns the terminal's data path. The server relays frames between attachments and the keeper.

**Down frames:**

- **Numbering:** the keeper assigns every `down` frame its `seq`, source control frames included.
- **Retention:** the keeper keeps the channel's retention bytes of frames. While no server runs, it keeps reading the terminal. The oldest frames leave retention as they do today.
- **Delivery:** the server keeps its own ring as a copy. After a reconnect it fetches every frame from its own next `seq`, or from the keeper's earliest frame.

**Up frames:** RFC 0003 §6 defines the `ack` of an `up` frame. The host sends it only after the frame applied completely to the source. This RFC keeps that definition.

| Point | Meaning |
|---|---|
| Queued | The keeper appended the frame to its input queue. `up_next_seq` advances. |
| Started | The keeper wrote the frame's first byte to the terminal. A fence no longer discards it. |
| Written | The terminal took every byte of the frame. This is "applied" in RFC 0003 and RFC 0004. |
| Processed | The program read and acted on the bytes. AXP cannot see this point and promises nothing about it. |

- **`ack`:** the keeper sends `written` with the highest written `seq`. The server forwards it to the client as the cumulative `ack`. A client therefore never holds an `ack` for a frame that did not reach the terminal.
- **Pipelining:** the server sends `up` frames to the keeper without waiting for a reply. A keystroke costs one local message to the keeper and one coalesced `written` back.
- **`up_next_seq`:** the keeper owns it. `hello.up_next_seq` after a restart comes from the keeper, together with the highest written `seq`. Every queued frame stays queued across a server restart, so the client never resends it.
- **Partial writes:** a terminal that takes part of a frame keeps the rest at the head of the queue. The keeper writes the rest before any later frame.
- **Epochs:** each `up` frame carries its `control_epoch`. A hand-over to another session discards every queued frame of an older epoch that has not started. A started frame completes. The numbers of discarded frames stay used, also those the keeper never received. A new epoch that gives control to no other session discards nothing (RFC 0004 §4). The keeper returns `epoch_end_seq` as RFC 0004 defines it: one past the highest frame of the old epoch that applied. It keeps `epoch_end_seq` for the last 16 epochs.
- **Keeper loss:** a killed keeper loses its queue. Those frames were never acknowledged, and the channel ends (§12).

**Screen:** when the channel offers `snapshot`, the keeper holds the only screen model. That model is the full terminal parser state: modes, the alternate screen, the cursor and any partial escape sequence. The server reads `state://channel/<id>/screen` from the keeper on each request. No parser state crosses a restart, so none is lost.

**Resize and signals:** `resize` and `signal` go to the keeper with their `seq` and `control_epoch`. They share one sequence with the input around them, so the keeper counts them in `up_next_seq` and drops one of a stale epoch. On Windows the keeper does the ConPTY resize and the console signals. In `oci` the keeper does the resize, and the agent delivers the signal.

**Exit:** when the tree ends, the keeper reads the terminal until it ends. It then waits until a server confirms receipt of every `down` frame, or until the window ends.

- **Exit record:** it holds the retained frames that no server confirmed, at most the retention bytes. The server loads them on restart.
- **Bound:** a frame that left retention before any server read it is gone. A reattach from its `seq` fails with `replay_gap`, as RFC 0003 defines.
- **Closed channels:** after the channel closes and the keeper ends, the frames live only in the server's in-memory ring. A later restart restores a closed channel with an empty ring, as release `0.9.0` does.

### 9. Leases

A channel whose keeper reattaches keeps its explicit leases. This replaces "leases are never durable" in RFC 0004 for such channels.

**One owner:** the keeper stores the lease table, never the database. A reattachable channel lives exactly as long as its keeper, so its leases need no other store. The server keeps the lease logic. The keeper stores the server's table as an opaque value, next to the epoch it fences.

**Transition:** every lease change is one `lease_commit` message: the new table, the new `control_epoch` when the holder changes, and the input fence. The fence is the oldest epoch whose input still applies and its first `seq`. Only a hand-over to another session moves it.

1. The server sends `lease_commit`. It grants nothing yet.
2. The keeper applies the fence, if any, and stores the table. Both happen in one step of its single-thread loop.
3. The keeper replies with the stored epoch and `epoch_end_seq`.
4. Only then does the server send `role` frames and grant control.

A server crash before step 2 leaves the old table and the old epoch. A crash after step 2 leaves the new table and the new epoch. The keeper never holds an epoch that disagrees with its table. A restarted server reads both from the keeper. No client receives control until the keeper confirmed the transition.

**At restart:**

- **Deadlines:** lease and request deadlines are wall-clock times. Time passes during the downtime as it does during any disconnect.
- **Expired leases:** a lease whose deadline passed ends with `expired`. The server applies it as a normal `lease_commit`, with a fence when the holder changes. A lease whose session ended during the downtime ends with `session_ended`.
- **Implicit leases:** an implicit lease belongs to a control attachment. Every attachment drops at a restart, so implicit leases end as they do on any disconnect. The server commits that change before it accepts a `control` attachment or a `lease` request. The input queued in the keeper still applies.
- **Interrupted channels:** a channel that ends as `interrupted` ends its leases, as today.

### 10. Egress

The keeper holds a tree's proxy listeners. The proxy itself stays in the server, so host-wide egress limits and the resolver stay in one place.

| Platform | Listener |
|---|---|
| Linux | The tree's `pre_exec` hook creates it inside the tree's network namespace and hands it to the spawner over `SCM_RIGHTS` (RFC 0005 §5). The keeper is the spawner, so it holds it. |
| macOS | The keeper binds the host loopback listener before it spawns the tree. It writes the port into the Seatbelt profile and the proxy variables, and returns it in `spawned`. While no server runs, the keeper still holds the port, so no other local process can take it. |
| Windows `process-token` | No proxy (RFC 0007 §6). |
| `oci` | One proxy socket per environment, owned by the server (§11). |

- **Handoff:** the keeper passes duplicates of its listeners to each authenticated server with `SCM_RIGHTS`.
- **Credentials:** the keeper returns the tree's proxy credential after authentication. The server never stores it.
- **Grants:** the job record stores the `net.connect` grants that the job started with. The restored proxy uses them, so a job that narrowed its session's grants stays narrow. A record from release `0.10.0` has none, and its job gets the session's grants.
- **During downtime:** no proxy accepts connections. A new connection from the tree waits in the listener's backlog, or fails when the backlog is full. No traffic leaves the tree.
- **Open tunnels:** they close at the restart. This is the one effect of a restart that a process inside the tree can see.
- **Accounting:** connection counts restart at zero, which matches, because every tunnel closed. Connection-rate buckets restart full. A tree can therefore open one extra burst after a restart.

### 11. Environments

**`oci`:** the agent keeps a tree that the runtime marks `reattach: true`.

- **Spawn:** `Spawn` gains `reattach: bool`, `window_secs` and the stop deadlines of §13. A `deadlines` request updates them. The control protocol version becomes `2`.
- **Control loss:** the agent keeps marked trees. It kills every other tree, as today. It stops a marked tree at its first stop deadline, with the window counted from the control loss.
- **Exit records:** the agent keeps the exit of a marked tree until the runtime acknowledges it. It keeps each one for its window or 300 seconds, whichever is longer, and at most 1024 of them. An exit names the stop deadline that the agent enforced, if any.
- **Streams:** the runtime passes the stream descriptors it receives from the agent to the tree's keeper. The keeper owns the data path as in §7 and §8. It spawns nothing and stops nothing in the environment. The agent owns the exit status, and the runtime forwards it to the keeper.
- **Adoption:** RFC 0006 §8.2 adoption gains a `trees` request. The agent returns each kept tree, with its exit if it ended, and passes the pipe descriptors of a job again. The keeper still holds the originals, so the runtime closes them. The runtime keeps a tree only when its keeper record and its owner session were restored. It kills every other tree.
- **Agent lost, keeper alive:** the keeper sees its streams end. It waits for an exit from the runtime. If none comes before its window ends, it records `interrupted`.
- **Keeper lost or not reattached:** the runtime kills the tree through the agent.
- **`axp state stop`:** it stops the keeper and cannot reach the agent. The agent stops the tree at its first deadline.
- **Proxy socket:** the environment's proxy socket belongs to the server, as RFC 0006 defines. At startup the server removes the old socket file and binds the same path again. A tree that connects during the downtime gets a refused connection. No traffic leaves. After adoption the server registers the credential that the keeper held, so the tree's egress works again.

**VM providers:** they never adopt (RFC 0008 §9). A session bound to one reports `reattach_running: false`, and its trees use no keeper.

### 12. Restart

A durable server with a window above `0` runs these steps at startup. They run after it opens the store and before it accepts requests:

1. **Read:** it reads every job and channel record that has a `keeper` entry and no outcome.
2. **Liveness:** it reads each keeper's `identity` (§4). A keeper whose identity no longer matches a running process is **dead**. Every other keeper is **alive**.
3. **Restore:** it handles dead keepers. A live keeper whose owner session did not survive gets a stop by identity. Its record follows the session-end rules of today. Every other record of a live keeper is restored as `running` or open at once. The server then accepts requests.
4. **Connect:** in the background, it connects to every live keeper, at most 64 at once. A refused connection or a timeout is retried with backoff, starting at 250 ms and doubling up to 5 seconds.
5. **Decide:** for each record, as its outcome becomes known:

| Case | Action |
|---|---|
| Alive and authenticated. Owner session restored and live. | Restore the job as `running` or the channel as open. Fetch the log position, the frames, the epoch and the lease table. Take the egress listeners. |
| Alive and authenticated. Owner session ended, expired or was closing. | Send `kill`. Apply the session-end rules of today. |
| Alive, not answered yet | Keep retrying. The job log stays readable through the tail reader. A terminal attach, a lease operation and a read of the lease state wait up to 5 seconds. Then they fail with `resource_unavailable`, `retryable: true`. `channel.status` waits as long and then answers without `lease`. `job.cancel` stops the keeper and its tree by identity, and the job ends `killed`. |
| Alive, not answered when the window passes, counted from this start | Stop the keeper and its tree by identity. The job is `interrupted`. The channel closes with `interrupted`. This covers a keeper that a tree stopped with `SIGSTOP`. |
| Alive, keeper closes the connection after frame 1 | Treat it as not answered and retry. The challenge can rotate between the read and the connect. |
| Alive, frame 2 fails the server's check | Stop the keeper and its tree by identity. The job is `interrupted`. The channel closes with `interrupted`. The log line names the owner. |
| Alive, no common keeper protocol version | Treat it as not answered, and log the owner and both version ranges once. Running the previous binary within the window reattaches it. |
| Dead, valid exit record | Apply the exit record. |
| Dead, no valid exit record | Kill the owner's recorded groups by identity. Run torn-tail recovery on the log. The job is `interrupted`. The channel closes with `interrupted`. |

6. **Sweep:** it kills every recorded group whose owner is not alive, as release `0.9.0` does. It never kills a group whose keeper is alive. On Windows the RFC 0007 sweep removes the profile of a dead keeper's job.
7. **Executables:** it removes every `<state_dir>/bin/axp-<sha256>` copy that neither it nor a live keeper runs from.

The server never kills, truncates or recovers anything that belongs to a live keeper, except after a failed authentication.

**Window `0`:** a server started with window `0` sends `kill` to every live keeper. A keeper that does not answer within 30 seconds of retries gets a stop by identity. The server then applies the exit records.

**Stop by identity:** the server checks the identity immediately before each signal. On Linux it holds a pidfd, so a reused process id never receives a signal. The server sends `SIGTERM` to the keeper, then `SIGCONT`. The keeper treats `SIGTERM` as `kill`, with the full teardown of §4. After 5 seconds, the server sends `SIGKILL` to the keeper and the tree's recorded group. On Windows the server calls `TerminateProcess` on the keeper, which ends the tree through `KILL_ON_JOB_CLOSE`. A keeper that ignores `SIGTERM` gets the weaker teardown of the "keeper killed" column in §4.

**Outcome of a stop:** the server records the cause of each stop it issued. That cause wins over the exit record.

- **`killed`:** `job.cancel` and session end.
- **`interrupted`:** a failed frame 2 and a silent keeper.
 A `SIGTERM` the server did not issue, such as a service manager's stop, makes the keeper record `interrupted`.

**Bound for a silent keeper:** a keeper that never answers runs at most the downtime plus one window. The window counts from this start, because the server cannot read when the keeper lost its link.

Steps 1 to 3 do no network I/O, so startup time does not grow with the number of keepers.

**Clean shutdown:** with a window above `0`, `SIGINT`, `SIGTERM` and Ctrl-C detach. The server sends `detach` to each keeper and exits. Running jobs stay `running`. With window `0`, clean shutdown keeps the release `0.9.0` behavior. `axp state stop` (§3) is the stop that ends trees.

### 13. Stop deadlines

A keeper stops its tree at the earliest of these deadlines:

| Deadline | Source | Exit reason |
|---|---|---|
| Reattach window | Starts when the keeper loses its server, on the monotonic clock. A new authenticated connection clears it. | `interrupted` |
| Session expiry | The session's absolute expiry, on the wall clock. The server sends it at spawn and on every change. | `session_expired` |
| Session idle timeout | The server sends `last_activity + idle_timeout + 30 s` at spawn. It sends it again at most every 30 seconds while activity continues. | `session_expired` |
| Job timeout | The remaining duration at spawn, on the monotonic clock. Jobs only. A restart never extends it. | `timed_out` |

The idle deadline the keeper holds is never earlier than the true one. The keeper therefore never stops a live session's tree. It stops an idle session's tree at most 60 seconds late.

The keeper runs teardown (§4), writes the exit record and ends. In `oci`, the agent applies the same deadlines to its own trees.

During the downtime, the kernel keeps every sandbox rule in force. No egress leaves the tree (§10). Deadlines known in advance still apply. A revocation or cancel waits for the next server, because no server runs to receive it.

The deadlines bound a tree only while its keeper lives and runs. §4 lists what survives a killed keeper on each backend. §12 bounds a stopped keeper.

### 14. Amendments to earlier RFCs

- **RFC 0002 §5:** in the `0.2.0` runtime row, `lifecycle.reattach_running` is `true` when the operator sets a reattach window. "Job running, process survived" applies to jobs with `reattachable: true`. A grant over the state directory fails on every tier (§2).
- **RFC 0003, host restart:** a terminal reattaches its source when its session reports `reattach_running: true`. "`axp.terminal` `0.1` never reattaches a terminal" is withdrawn.
- **RFC 0004 §8:** "leases are never durable" applies to channels that end as `interrupted`. A reattached channel keeps its explicit leases in its keeper (§9).
- **RFC 0006 §8.2:** control loss keeps trees marked `reattach` (§11). The unresolved item "Running trees across a restart" is settled for `oci`.
- **RFC 0007 §5:** the job profile record of a reattachable job names the keeper as its owner. The startup sweep then classifies it `KeepLiveOwner` while the keeper lives, and removes it after the keeper ends. A durable host's sweep no longer removes a job profile whose owner is alive.
- **RFC 0007:** "`reattach_running` is `false` on Windows `process-token`" is withdrawn. The keeper holds the Job Object handle.

### 15. Rust crate impact

| Crate | Change |
|---|---|
| `axp-proto` | `JobStatusResponse.reattachable`. |
| `axp-sandbox` | `SandboxPolicy` becomes serializable. Spawn entry points that a keeper calls with a spec. Linux subreaper, `pdeathsig`, the `/proc` teardown walk. macOS loopback listener bound before spawn. Windows `CreateProcessW` from a profile SID and capability set in another process. Journal records owned by a keeper. |
| `axp-core` | Reserved state directory on every tier (§2). New `keeper/` module: keeper mode, the link protocol, the job writer and the server's tail reader, the terminal data path, teardown, deadlines and the exit record. Cross-platform `run_helper_if_requested`. Job engine and channel registry run reattachable trees through a keeper. Restart steps of §12. Lease tables committed to the keeper. Screen reads from the keeper. `reattachable` in job status. `ServerPolicy::with_reattach_window` and `with_max_keepers`. |
| `axp-env-agent` | Control protocol `2`: `reattach` and deadlines on `Spawn`, the `deadlines` and `trees` requests, kept trees. |
| `axp-env-oci` | Adoption keeps reattached trees. Stream descriptors go to keepers. |
| `axp-cli` | `--reattach-window-secs`, `--max-keepers`, `axp state stop`. Startup checks of §3. |
| `axp-transport` | `reattach_running` in `session.open`. Detach on clean shutdown. |

## Conformance

**Config and startup:**

| Case | Expected |
|---|---|
| Window `0` | `reattach_running: false`. Restart behavior of release `0.9.0`. |
| Window above `0` without `--state-dir` | Startup fails. The error names both flags. |
| Embedder that never calls `run_helper_if_requested` | Startup fails. The error names the function. |
| macOS keeper socket path over 103 bytes | Startup fails. The error gives the length. |
| Windows server inside a Job Object without breakaway | Startup fails. The error names the Job Object. |
| `--max-keepers` reached | The next job runs without a keeper. `reattachable: false`. |
| `axp state stop` while a server runs | Fails. The error names the store lock. |
| `axp state stop` with no server | Every tree ends. Every job has its outcome. |

**Reserved state directory, on every platform and tier but `dev-none`:**

| Case | Expected |
|---|---|
| Grant on a parent of `--state-dir` | `grant_unenforced`, `details.cause: reserved_path` |
| Grant inside `--state-dir`, including a keeper's `key` or `challenge` | Same |
| Grant on a symlink or bind mount to `--state-dir` | Same |
| Session restored from a `0.9.0` store with a grant over `--state-dir` | The restart ends it. Its trees are killed. |

**Jobs:**

| Case | Expected |
|---|---|
| Server killed with `SIGKILL` during a command job, restarted within the window | Job stays `running`. A resume with `Last-Event-ID` gets every chunk with no gap. The final status carries the real exit code. |
| Job writes output while no server runs | All of it is in the log after restart, with contiguous `seq`. |
| Server reads the log while the keeper appends a large chunk | The reader stops at the incomplete frame and never truncates the file. |
| Job timeout passes while no server runs | `failed`, kind `timeout`. |
| No server within the window | Job `interrupted`. No process of the tree remains, on every backend. |
| Session expiry passes while no server runs | The keeper kills the tree at expiry. Job `killed`. |
| Session expired during the downtime, keeper alive but not answering at restart | The server stops it by identity at startup. Job `killed`. |
| `job.cancel` on a keeper that has not answered | The keeper runs its teardown on `SIGTERM`. Job `killed`. |
| Stale `identity` whose process id now belongs to another process | Start time or boot id differs. The keeper is dead. |
| Session idle timeout passes while no server runs | The keeper kills the tree within 60 seconds after the true idle deadline. |
| Code-mode job during a restart | `interrupted`. `reattachable: false`. |
| Exit record with a wrong HMAC | Ignored. Job `interrupted`. |

**Teardown:**

| Case | Expected |
|---|---|
| Linux: a descendant double-forks and calls `setsid`, then the window ends | The keeper kills it. |
| Linux: a descendant forks in a loop during teardown | The keeper kills every process. |
| Linux: the group leader exits while descendants run, then the window ends | Every descendant is killed. |
| Keeper killed with `SIGKILL`, Linux | The first process dies at once. The group dies at the next start. Job `interrupted`. |
| Keeper killed with `SIGKILL`, macOS | The group dies at the next start. Job `interrupted`. |
| Keeper killed with `SIGKILL`, Windows | Every process of the Job Object dies at once. Job `interrupted`. |
| Keeper killed with `SIGKILL`, `oci` | The agent stops the tree at its first deadline. Job `interrupted`. |
| `oci` agent lost, keeper alive, no restart | The keeper records `interrupted` when its window ends. |
| A tree kills its own keeper | The tree ends as above. Job `interrupted`. |

**Crash points:**

| Case | Expected |
|---|---|
| Server crashes after the keeper starts and before the spec | The keeper exits after 10 seconds. Job `interrupted`. |
| Keeper crashes after the tree spawned and before `spawned` | `job.start` fails. No process of the tree remains. |
| Server crashes after `spawned` and before the `job.start` response | A retry with the same `idempotency_key` returns the running job. |
| Keeper alive but slow to answer at restart | Never killed. The job stays `running`. The keeper reattaches when it answers. |
| Keeper alive with no common protocol version | Startup continues. The job stays `running` until the window passes, then ends `interrupted`. |
| Server restarts while a keeper waits for its spec | The keeper has no listen socket. It exits after 10 seconds. Job `interrupted`. |
| Tree stops its keeper with `SIGSTOP` | The server stops both by identity when the window passes. Job `interrupted`. |
| 256 live keepers at restart | The server accepts requests before it connects to any keeper. |

**Terminals and leases:**

| Case | Expected |
|---|---|
| Restart while a program draws | Reattach with `from_seq` replays every missed frame inside retention. |
| Alternate screen and a partial escape sequence across a restart | The snapshot after restart matches a snapshot from a host that never restarted. |
| `ack` received, then the server crashes | The frame reached the terminal before the `ack`. It is written once. |
| Unacknowledged input resent after restart | Written once. Frames below `hello.up_next_seq` are discarded. |
| Frame larger than the terminal buffer, then a takeover fence | The started frame completes. Later frames of the old epoch are discarded. |
| Terminal exits while no server runs | Restart closes the channel with the exit, and its retained frames are replayable. |
| Explicit lease held across a restart | Same `lease_id` and `control_epoch` after restart. |
| Lease expires during the downtime | Ended with `expired` at restart. |
| Server crash between `lease_commit` and its reply | The restarted server reads one consistent table and epoch. No `role` frame grants control from the lost reply. |

**Security and platforms:**

| Case | Expected |
|---|---|
| Process of another user connects to a keeper | Closed before the handshake. |
| Sandboxed tree on Linux below Landlock ABI 9, no proxy, connects to its keeper | Fails the handshake. The keeper keeps serving. |
| A tree holds an unauthenticated connection open | Closed after 1 second, or earlier when 64 others wait. Log writes and input continue. |
| A tree floods its keeper with connections, then the server restarts | The server's frame 1 authenticates. The server reattaches. |
| A tree passes a connected socket to a sibling and sends a forged frame 1 | Closed at frame 1. |
| A recorded frame 1 sent again | Closed: the challenge rotated. |
| Windows keeper killed, then restart | The server reads `identity` and finds the keeper dead. The sweep removes the job profile. Job `interrupted`. |
| Sandboxed tree on Landlock ABI 9, macOS or Windows connects to a keeper | The connection fails. |
| Upgrade: server binary replaced, restart | New server reattaches every keeper started by the old binary. |
| Egress tree across a restart | New connections after the restart pass the proxy. No connection leaves during the downtime. |
| macOS egress tree while no server runs | The keeper still holds the proxy port. |
| Windows `process-token` job across a restart | Stays `running`. The startup sweep keeps its profile and file grants until it ends. |
| systemd unit with `KillMode=control-group` or `mixed`, restart | Keepers die. Jobs `interrupted`. |
| systemd unit with `KillMode=process`, restart | Jobs stay `running`. |

## Security implications

- **Unsupervised processes:** a tree runs with no server for up to the window. The sandbox stays in force, because the kernel enforces it. No egress passes. Session expiry, idle timeout and job timeout still apply (§13). Revocation and cancel wait for the next server. The operator bounds this time, and the default is `0`.
- **Killed keeper:** the deadlines bound a tree only while its keeper lives. On Linux and macOS hosts, a descendant that left its process group can outlive a killed keeper. It can outlive the server the same way today (§4).
- **Keeper outside the sandbox:** the keeper runs as the server's user with no sandbox. It reads only authenticated server frames and the tree's output, as the server does today. It sets `PR_SET_DUMPABLE` `0` on Linux.
- **Keeper key:** each key is a `0600` file in its own `0700` keeper directory. The database holds only its SHA-256. The key never enters a tree's environment. Under §2, no sandboxed tree can read the state directory. A tree that connects without the key fails at its first frame, and it cannot displace the server's connection (§6).
- **Flooding:** a tree that can reach its keeper's socket can flood it with connections. It slows only its own keeper, and never blocks the server's frame 1 (§6).
- **Same-user signals:** a tree of the same user can kill its own keeper on kernels without signal scoping. The tree then ends as `interrupted`. That is no new power: the same tree can signal the server today.
- **Pinned keeper code:** keepers run from a hash-named private copy. Replacing the server binary never changes a running keeper.
- **No new authority:** a keeper executes a policy the server resolved. A reconnecting server can control existing trees. It cannot spawn through a keeper, because the keeper accepts `spawn` only on its inherited first link.
- **Service managers:** `setsid` never moves a process out of a systemd control group. Keepers stay in the service's control group.
  - `KillMode=control-group` (the default) and `KillMode=mixed` kill keepers on every stop and restart.
  - `KillMode=process` signals only the server, so keepers survive. Then `systemctl stop` also leaves trees running until their deadlines. Run `axp state stop` after it to end them.
  - The documentation for `--reattach-window-secs` states these rules.

## Backward compatibility

- **Wire:** additive. `reattachable` is a new optional field. A client that ignores it sees the release `0.9.0` contract. The one difference: jobs and terminals can stay running across a restart.
- **Reserved state directory:** a grant over `--state-dir` that release `0.9.0` accepted on Linux or macOS now fails. This closes an exposure. The operator moves the state directory or narrows the grant.
- **Default:** window `0`. An operator who changes nothing else sees no other change.
- **Store:** job and channel records gain an optional `keeper` entry. A `0.9.0` state directory opens unchanged.
- **Downgrade:** release `0.9.0` ignores the `keeper` entry. It marks those jobs `interrupted` and kills every recorded group, keepers included, through the spawn log.
- **Keeper from a newer server:** an older server can share no keeper protocol version with it. That server treats the keeper as not answering (§12). The newer binary reattaches it within the window.
- **Agent:** an `oci` environment created by an older agent speaks control protocol `1`. The runtime marks no tree `reattach` in it. Sessions bound to it report `reattach_running: false` until the environment is recreated.
- **Embedders:** a host that enables the window must call `run_helper_if_requested()` first in `main`. Windows hosts already must.

## Alternatives considered

- **One supervisor daemon per host:** one crash ends every tree. The daemon also needs its own lifecycle and upgrade path. Rejected for one keeper per tree.
- **Keeper holds descriptors only, server reads them:** output stops while no server runs, because pipes fill. Terminal `seq` and screen state are lost. Rejected.
- **Checkpoint and restore (CRIU):** Linux only, needs privileges, and fails on many programs. Rejected.
- **systemd scopes or `launchd` jobs:** one platform each, and no help with exit status or terminal state. Rejected.
- **cgroup v2 for teardown:** `cgroup.kill` ends a tree in one step, but rootless hosts often have no delegated cgroup. The `/proc` walk works everywhere. A later revision can use a delegated cgroup when one exists.
- **Store every terminal frame and `up_next_seq` in the database:** one sync per keystroke. Rejected.
- **Lease table in the database with a pending-transition record:** two owners need a recovery protocol. The keeper as the one owner needs none. Rejected.
- **Server listens, keepers dial back:** a keeper must poll until a server exists, which delays reattach. Rejected for keeper-side listen sockets.
- **Egress proxy inside the keeper:** host-wide egress limits and the resolver then split across processes. Rejected. Open tunnels close at restart instead.
- **A separate keeper binary:** smaller per process, but every embedder then ships two binaries. Shared code pages of one hash-named copy keep most of the saving. Rejected.

## Unresolved questions

- **Code-mode and in-process jobs:** they run inside the server. Reattach needs them to run in another process first.
- **VM environments:** `hcs` ends its compute system with the runtime, and `vz` VMs belong to the runtime process. Reattach needs a VM host process that outlives the runtime.
- **Open egress tunnels:** keeping them needs a proxy outside the server that still shares host-wide limits.
- **Keeper resource use:** the `--max-keepers` default of `256` is an estimate. The implementation measures keeper memory and sets the default from it.
