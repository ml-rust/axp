# RFC 0007 — Windows Process-Token Sandbox

|                    |                 |
| ------------------ | --------------- |
| **Status**         | Accepted        |
| **Author(s)**      | AXP Maintainers |
| **Created**        | 2026-12-13      |
| **Tracking issue** | https://github.com/ml-rust/axp/issues/14 |
| **Supersedes**     | —               |

## Summary

This RFC gives Windows hosts a working `process-token` tier. Each sandboxed process tree runs in an **AppContainer** with no capabilities, inside a **Job Object** that holds its limits and kills the tree. File grants become access-control entries for the AppContainer's SID on the granted directories. Terminals run on a **pseudoconsole** (ConPTY).

What a Windows host gains:

- **Grants:** `fs.read` and `fs.write` enforced through AppContainer access checks. `fs.read_scope` and `fs.write_scope` are reported only in LPAC mode (§4), with a Windows meaning that this RFC adds to RFC 0002.
- **Teardown:** `proc.tree_teardown` for jobs and terminals, through the Job Object, for every process that runs inside the job.
- **Terminals:** the `axp.terminal` profile on Windows.

What it does not gain: `net.connect`. An AppContainer with no capabilities has no network, loopback included. Every way to let it reach only the egress proxy needs administrator rights at run time (§6). A Windows client that needs network uses an RFC 0008 environment.

No method or profile is added. Additive wire changes are listed in §1. The protocol version stays `0.2.0`.

## Motivation

- **Windows fails closed:** `SandboxPolicy::apply` for `ProcessToken` on Windows returns `Unavailable` ("requires an AppContainer + Job Object process-creation wrapper, which is not yet wired"). A Windows host can serve only `dev-none`, which enforces nothing.
- **Groundwork exists:** `axp-sandbox/src/windows.rs` already turns a `SandboxPolicy` into a `WindowsSandboxPlan` with Job Object limits and validated paths. The process launch that applies it is missing.
- **Terminals:** RFC 0003 lists Windows ConPTY support as unresolved, "together with the Windows sandbox tier". Terminal grants fail with `grant_unimplemented` on every non-Unix host today.
- **Command jobs:** the engine runs every `command` through `sh -c`. A Windows host without a POSIX shell on `PATH` cannot run a `command` job at all.

## Guide-level explanation

A Windows host that passes the startup checks (§8) reports `process-token` as available. A client opens a session as on any other host:

```jsonc
// session.open (excerpt)
{
  "sandbox_tier": "process-token",
  "capabilities": ["fs.read($workspace)", "fs.write($workspace/out)", "proc.spawn"]
}
// reply on a host in LPAC mode (excerpt)
{
  "granted_tier": "process-token",
  "grants": [
    { "grant": "fs.read($workspace)", "enforced_by": "os", "guarantees": ["fs.read_scope"] },
    { "grant": "fs.write($workspace/out)", "enforced_by": "os", "guarantees": ["fs.write_scope"] },
    { "grant": "proc.spawn", "enforced_by": "runtime", "guarantees": ["proc.spawn_gate", "proc.tree_teardown"] }
  ]
}
```

On a host in standard mode, the two `fs.*` entries carry no guarantees. Access is still checked by Windows, but the readable set is wider (§4).

- **What the tree can read:** the granted paths, plus the baseline: every object whose ACL admits a group that all AppContainers hold. Most of it is system files under `C:\Windows`. It also includes any file that software opened to all apps, wherever it lives (§4).
- **What the tree can write:** the `fs.write` paths and the AppContainer's own storage folder, which also serves as its `TEMP`. In standard mode, also any object whose ACL lets all apps write.
- **Network:** none. `net.connect` fails with `grant_unenforced`, `details.cause: egress_backend_unavailable`.
- **Commands:** `command` jobs run through `cmd.exe` (§7).
- **Cleanup:** cancelling a job, a job's first process exiting, and closing a terminal each kill every process in the tree's job.

The host changes the access-control lists (ACLs) of granted directories while a session uses them, and restores them afterwards (§4, §5). A user who opens a granted folder's security properties during a session sees an extra entry for an AppContainer SID. Renaming or deleting a granted folder, or a folder above it, fails with an "in use" error until the session ends.

## Reference-level explanation

### 1. Scope and versioning

- **Tier:** this RFC defines `process-token` on Windows. It changes no other platform.
- **Wire, all additive:**
  - `details.cause` values for `grant_unenforced`, with `details.path` or `details.message` where §9 names them
  - `details.reason` values for `invalid_params` errors, and `cpu_time_limit` with kind `Timeout` (§9)
  - the `details.path` and `details.message` keys on `grant_unenforced` (§9)
  - one audit event, `grant_acl_partial` (§9)

  No new method, profile, field or error kind. The protocol version stays `0.2.0`.
- **Runtime config, not wire:** two `ServerPolicy` fields, `max_grant_walk_objects` (§4) and `windows_appcontainer_mode` (§8).
- **Minimum host:** Windows 10 version 1809 or Windows Server 2019, for ConPTY. Each process-creation attribute in §3 has its own minimum release. The minimum releases for the LPAC opt-out, `JOB_LIST` and `CHILD_PROCESS_POLICY` attributes are unconfirmed. The startup checks (§8) set every attribute. A host that refuses one fails them.
- **Other tiers on Windows:** `kernel-lsm` stays unavailable. `container` comes from RFC 0008.

### 2. Sandbox identity

- **Session profiles:** every session that starts an OS process gets its own AppContainer profile for its resolved `fs.*` grants. A session with no `fs.*` grants gets a profile with nothing to walk. On a `0.1.0` session, the implicit workspace read (RFC 0002 §4) counts as an `fs.read` grant. That includes a child session from `session.delegate`, which costs one profile and one walk of its grants. Two sessions never share a profile.
- **Job profiles:** a job whose `job.start` `capabilities` hold a different `fs.*` set from the session's gets a profile of its own. The runtime deletes it when the job ends. A job that narrows only non-`fs.*` grants, such as `proc.spawn`, uses the session's profile.
- **When grants apply:** the runtime runs the path checks, creates the profile and walks the grants (§4) during `session.open` or `session.delegate`, before it replies. Any error fails that call, so a session that reports an `fs.*` guarantee already has it enforced. A job profile goes through the same steps during `job.start`.
- **Job kinds:** `command` jobs and `capability` jobs that start a subprocess both use the §3 launch, profile and job limits. `code` jobs run in the runtime's in-process WebAssembly runtime, start no OS process, and need no profile.
- **Name:** `axp.<host_hash>.<random>`, where `<host_hash>` is 12 hex digits of SHA-256 over the host id, and `<random>` is 32 hex digits from the OS random source. Windows derives the profile's SID from its name, so no two profiles ever share a SID (§5).
- **Capabilities:** none. The profile holds no `internetClient`, `internetClientServer`, `privateNetworkClientServer` or any other capability SID.
- **Storage folder:** `CreateAppContainerProfile` creates a storage folder and registry key that the AppContainer can write. The runtime sets the tree's `TEMP` and `TMP` to a `Temp` directory inside that folder. It removes the folder and key itself when it deletes the profile, because whether `DeleteAppContainerProfile` removes them is unconfirmed.
- **Lifetime:** a session's profile is deleted when the session ends, after every job and terminal tree of the session has ended (§3). §5 covers a crash.
- **Deleting tree-writable directories:** the tree can create junctions and links, and set the read-only attribute, in any directory it can write. Every recursive delete the runtime runs on such a directory, the storage folder and the ephemeral workspace (§5) included, follows one procedure. It uses `\\?\` paths, opens each entry with `FILE_FLAG_OPEN_REPARSE_POINT`, removes a reparse point itself, never its target, and clears `FILE_ATTRIBUTE_READONLY` before each delete. A cleanup therefore never reaches data outside the directory.

### 3. Process creation

The runtime starts every sandboxed process with `CreateProcessW` and an extended attribute list. `tokio::process::Command` cannot set these attributes, so `axp-sandbox` owns the launch.

| Attribute or flag | Value |
| --- | --- |
| `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` | The profile's SID, no capabilities |
| `PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY` | `PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT` in LPAC mode (§4). This makes the token a Less Privileged AppContainer. |
| `PROC_THREAD_ATTRIBUTE_JOB_LIST` | The tree's Job Object. The process is in the job before its first instruction runs. |
| `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` | Only the three stdio handles, with `bInheritHandles` true. Terminal trees omit the attribute and pass `bInheritHandles` false: the pseudoconsole supplies stdio. No other handle of the runtime is inherited. |
| `PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY` | `PROCESS_CREATION_CHILD_PROCESS_RESTRICTED` when the tree's `SandboxPolicy` has `allow_proc_spawn` false. `command` jobs and terminals always hold `proc.spawn` (RFC 0002 `proc.spawn_gate`), because `cmd.exe` starts every external program as a child. The engine sets `allow_proc_spawn` for every `capability` job, because `tool:<name>` authorizes the spawn. No protocol path today starts a tree with it false. The limit holds for any future caller of the sandbox launch that sets it false. |
| `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE` | The pseudoconsole, for terminal trees only (§7) |
| Creation flags | `EXTENDED_STARTUPINFO_PRESENT`, `CREATE_UNICODE_ENVIRONMENT`. A non-terminal tree with `allow_proc_spawn` true adds `CREATE_NO_WINDOW`. A non-terminal tree with `allow_proc_spawn` false adds `DETACHED_PROCESS` instead. `CREATE_NO_WINDOW` starts `conhost.exe` as a child of the new process. `CHILD_PROCESS_RESTRICTED` and an active process limit of `1` refuse that child, so the process never runs. This was observed on Windows 11 23H2 (build 22631). `DETACHED_PROCESS` starts no console host and keeps the redirected stdio pipes. |
| Environment block | The Windows block below. The runtime's own environment is not inherited. |
| Desktop | A private desktop per profile, created with `CreateDesktopW` in the runtime's window station, whose ACL admits only the profile's SID and the AXP user. A thread reads keyboard state only on the input desktop, so the tree cannot read input on the user's desktop. The job's UI limits block the clipboard and global atoms of the shared window station. Whether that window station admits an LPAC token is unconfirmed. Startup check 10 starts processes on this desktop, so a refusal fails the LPAC pass. Each desktop uses desktop heap, so the number of concurrent profiles has a host limit, which is unconfirmed. |

Every descendant created through `CreateProcess` inherits the AppContainer token and the job. A process cannot leave an AppContainer.

**Environment block:** the engine's environment rules (`sanitize_env`) apply, with these Windows variables:

| Variable | Value |
| --- | --- |
| `SystemRoot`, `windir` | From `GetWindowsDirectoryW` |
| `ComSpec` | `%SystemRoot%\System32\cmd.exe` |
| `PATHEXT` | `.COM;.EXE;.BAT;.CMD` |
| `PATH` | `%SystemRoot%\System32`, `%SystemRoot%`, `%SystemRoot%\System32\Wbem`, then the absolute entries of the runtime's own `PATH` |
| `TEMP`, `TMP` | The `Temp` directory in the profile's storage folder (§2). On `dev-none`, which has no profile, a per-session directory `tmp\<owner_pid>-<owner_start_time>-<session_id>` under the state root, created at session open and removed at session end. |
| `USERPROFILE`, `HOME` | The workspace root, when the session has a workspace, as `HOME` on other platforms |
| `OS`, `PROCESSOR_ARCHITECTURE`, `NUMBER_OF_PROCESSORS` | The host's values |
| `TERM` | `dumb` for non-terminal trees. A terminal sets it as on other platforms. |

Jobs carry no environment field. Variables a client sends in a terminal's `env` apply after this block. A client value for `SystemRoot`, `windir`, `ComSpec`, `PATHEXT`, `PATH`, `TEMP` or `TMP` is ignored. Names are compared without case, as Windows compares them, so `Path` and `comspec` are ignored too.

**Paths without the verbatim prefix:** `std::fs::canonicalize` returns Windows paths in the `\\?\C:\…` form, and so does `GetFinalPathNameByHandleW`. The runtime removes the `\\?\` prefix from a `\\?\X:\` path before the §4 checks, the pin comparison, the working directory and every variable above. The §4 refusal of `\\?\` applies only to a path string a client sends. A canonical `\\?\UNC\…` path, such as a workspace on a network share, keeps its prefix and is refused with `acl_unsupported`. So is a `\\?\Volume{GUID}\…` path, which a volume with no drive letter yields.

**Resolving programs:** for a terminal's `argv[0]` and a `capability` job's program, the runtime resolves the absolute path itself:

- An absolute drive-letter path is used as is.
- A bare name is searched in the tree's `PATH`, trying each `PATHEXT` extension. The runtime's own directory and working directory are never searched.
- A `/`-rooted path such as `/bin/bash` fails with `invalid_params`, `details.reason: program_not_found`. So does a name the search does not find.

The runtime passes the resolved path as `lpApplicationName`, so `CreateProcessW` performs no search of its own.

**Command lines from `argv`:** a terminal's `argv` and a `capability` job's program and arguments become one command line. The runtime quotes each element so `CommandLineToArgvW` returns the same list. `CreateProcessW` runs a `.bat` or `.cmd` file through `cmd.exe`, which parses the arguments by other rules. The runtime therefore opens the resolved program and reads its final path with `GetFinalPathNameByHandleW`. It refuses the program with `invalid_params`, `details.reason: batch_program`, when that path's extension, compared without case, is `.bat` or `.cmd`. It also refuses, with `program_not_found`, a program whose final file name differs from the resolved name after case folding, which catches trailing dots, trailing spaces and alternate data streams. A client runs a batch file as a `command` job.

**Job Object** (one per tree):

| Limit | Value |
| --- | --- |
| `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` | Set. Closing the runtime's handle kills the tree. |
| `JOB_OBJECT_LIMIT_BREAKAWAY_OK`, `SILENT_BREAKAWAY_OK` | Not set. No descendant leaves the job. |
| `JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION` | Set. No error dialog keeps a crashed process alive. |
| `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` | `1` when `allow_proc_spawn` is false |
| `JOB_OBJECT_LIMIT_JOB_MEMORY` | From `ResourceLimits::data_bytes`. This caps committed memory of the whole job, unlike the per-process `RLIMIT_DATA` on Unix. |
| `JOB_OBJECT_LIMIT_JOB_TIME` | From `ResourceLimits::cpu_secs`. This counts user-mode CPU time of the whole job. |
| `nofile`, `fsize_bytes`, `core_bytes` | No Windows job limit maps to them. They are not enforced on Windows. |
| UI restrictions | `JOB_OBJECT_UILIMIT_HANDLES`, `READCLIPBOARD`, `WRITECLIPBOARD`, `GLOBALATOMS`, `SYSTEMPARAMETERS`, `DISPLAYSETTINGS`, `DESKTOP`, `EXITWINDOWS` |

- **UI isolation:** the UI restrictions stop the tree from using window handles it did not create, from reading or writing the clipboard, and from switching desktops. An AppContainer process also runs at low integrity, so User Interface Privilege Isolation blocks its window messages to the user's processes.
- **Runtime inside a job:** when AXP itself runs in a Job Object, each tree's job nests inside it (Windows 8 and later). A parent job that blocks this fails startup check 13 (§8), and every Windows tier fails closed.
- **CPU time and wall time:** `JOB_OBJECT_LIMIT_JOB_TIME` limits CPU time. Wall-clock deadlines stay with the job engine's existing timeout, which ends the tree as below.
- **End of a tree:** a tree ends when its first process exits, when the job is cancelled, at a timeout, or when its terminal closes. The runtime then calls `TerminateJobObject` and waits up to 30 seconds until the job's active process count is zero. Only then does it release the tree's profile, when the tree has one of its own. A background process never outlives its tree.
- **Stuck teardown:** when the count is not zero after 30 seconds, the runtime logs it and keeps the profile and its journal records. It calls `TerminateJobObject` again every 30 seconds while the tree has a live process. When the count reaches zero, it removes the profile as in §5. A crash leaves the work to the startup sweep.
- **Limit reports:** the runtime associates each job with an I/O completion port. It sets `JOBOBJECT_END_OF_JOB_TIME_INFORMATION` to `JOB_OBJECT_POST_AT_END_OF_JOB`, so Windows posts `JOB_OBJECT_MSG_END_OF_JOB_TIME` and terminates nothing. Whether the default action posts that message is unconfirmed, so the runtime never relies on it. On the message, the runtime records the cause, then calls `TerminateJobObject`, so the status is set before the tree's exit is seen. The job reports `failed`. Its `detail` has kind `Timeout` and `details.reason: cpu_time_limit`, with `retryable: false`, because the same limit fires again. This is a new reason. The existing `resource_limit` reason keeps kind `InvalidParams` and is not reused. The limit counts user-mode time only, so a tree that spends time in the kernel runs longer than `cpu_secs`. `RLIMIT_CPU` on Unix counts both. `JOB_MEMORY` makes allocations fail and ends no process. The runtime records each such event in the job log.
- **Status:** a job the runtime ends by `job.cancel` before the first process exits reports `killed`. A timeout reports `failed` with kind `Timeout`, as on other platforms. A first process that exits on its own reports its exit code.
- **Every tier:** on Windows, `dev-none` trees also run in a Job Object, with no AppContainer. `proc.tree_teardown` therefore holds for them. A `dev-none` launch uses every §3 rule except the AppContainer attributes, the private desktop and the profile: it keeps `JOB_LIST`, `HANDLE_LIST`, `CHILD_PROCESS_POLICY`, the Job Object limits, the environment block and program resolution.
- **Code mode:** each command a code-mode capability runs is a tree of its own, with every rule of this section. Its first process exiting, the job's cancel and the job's timeout end it. Its output is the capability's result.
- **Inherited pipes:** a background process can inherit an output pipe of the first process, and then the pipe stays open after the first process exits. The runtime does not wait for end of file. It ends the tree when the first process exits, then reads what the pipes still hold for at most 250 milliseconds.
- **Kill:** `TerminateJobObject` kills every process in the job at once. A process started with `DETACHED_PROCESS` or `CREATE_NEW_PROCESS_GROUP` stays in the job.
- **Outside the job:** work that a tree asks a Windows service to do runs in that service's processes, not in the job. Examples are COM servers started by the system, WMI, and scheduled tasks, when their ACLs admit the tree. Teardown does not reach them (§6). Whether the console host that `CREATE_NO_WINDOW` starts for a non-terminal tree lands in the job is unconfirmed. It exits when the tree's last process exits. A tree started with `DETACHED_PROCESS` has no console host.
- **Integrity labels:** an AppContainer token has low integrity. Whether Windows refuses the tree's writes to a granted object with an explicit medium or high mandatory label is unconfirmed. The walk counts such objects in `grant_acl_partial` as `labelled`.
- **`reattach_running`:** `false` on Windows `process-token`. `KILL_ON_JOB_CLOSE` ends every tree when the runtime exits.

### 4. File grants

**Path checks:** each `fs.*` path is resolved as in RFC 0002, then checked. A failed check fails the grant set.

| Refused path | Error |
| --- | --- |
| UNC, `\\?\`, `\\.\` or drive-relative path | `grant_unenforced`, `acl_unsupported` |
| A drive whose type is not `DRIVE_FIXED`, or a `subst` or mapped drive letter | `grant_unenforced`, `acl_unsupported` |
| A volume without `FILE_PERSISTENT_ACLS`, such as FAT or exFAT | `grant_unenforced`, `acl_unsupported` |
| A volume root | `grant_unenforced`, `acl_unsupported` |
| A reparse point in any component, opening each with `FILE_FLAG_OPEN_REPARSE_POINT` | `grant_unenforced`, `acl_reparse_point` |
| Overlaps a reserved directory: the state root, the ACL journal directory, the directory of each config or token file the runtime reads at start, `%LOCALAPPDATA%\Packages`, `%SystemRoot%`, `%ProgramFiles%`, `%ProgramFiles(x86)%` or `%ProgramData%` | `invalid_params`, `details.reason: path_reserved` |
| An `fs.write` grant that overlaps the directory holding the running `axp` executable. A later start copies that executable (§7). `fs.read` there is allowed. | `invalid_params`, `details.reason: path_reserved` |

- **Comparing paths:** NTFS compares names without case and has 8.3 short names. The runtime compares the final path from `GetFinalPathNameByHandleW` without case. It checks overlap with reserved directories by volume and file id, both ways: the granted path and its ancestors against every reserved directory, and every reserved directory and its ancestors against the granted path. The second direction refuses a grant on `%LOCALAPPDATA%`, which contains the journal. The runtime creates the journal and state directories at startup, so each has an identity to compare. A difference in case alone is not a mismatch.
- **Internal grants:** the startup checks grant a scratch directory inside the state root (§8). That internal grant skips the reserved check. No client grant does.

- **Pinning:** the runtime opens the root of each granted path with no `FILE_SHARE_DELETE` and holds that handle until step 3 of removal ends (§5). Windows then refuses to rename or delete the root or any directory above it. Right after opening, the runtime compares `GetFinalPathNameByHandleW` with the resolved path. A mismatch fails with `acl_reparse_point`. Startup check 14 tests that the handle blocks renames.

**Granting:** for each granted path, the runtime adds one access-allowed entry for the profile's SID to the root and to each object below it. The runtime walks the tree itself. It never calls `SetNamedSecurityInfoW`, `SetSecurityInfo` or `TreeSetNamedSecurityInfoW` on a granted path, because those propagate inheritable entries to every object below with no way to skip one.

| Grant | Rights |
| --- | --- |
| `fs.read(p)` | `FILE_GENERIC_READ`, `FILE_GENERIC_EXECUTE` |
| `fs.write(p)` | `FILE_GENERIC_READ`, `FILE_GENERIC_EXECUTE`, `FILE_GENERIC_WRITE`, `DELETE`, `FILE_DELETE_CHILD` |

- **Per object:** `FILE_FLAG_OPEN_REPARSE_POINT` covers only the last path component, and trees of the same session can change a granted tree during a job-profile or `session.delegate` walk. The walk therefore never opens an object by full path. It enumerates a directory through its open handle, which reports each child's name and file id. It opens each child relative to that handle with `NtCreateFile`, `RootDirectory` set to the parent handle and `FILE_OPEN_REPARSE_POINT` set. It then compares the opened object's file id with the enumerated one. A mismatch means the tree changed during the walk: the grant set rolls back and fails with `grant_unenforced`, `details.cause: acl_tree_changed`. Through the opened handle it reads the object's identity, link count and security descriptor, then writes the descriptor back with `SetKernelObjectSecurity`. That call never propagates, which is unconfirmed for files. Startup check 12 tests it. The runtime enables no `SeBackupPrivilege`, `SeRestorePrivilege` or `SeTakeOwnershipPrivilege`.
- **Which kind of entry:**
  - The root gets an explicit entry, with container and object inheritance on a directory.
  - An object whose parent's entry reaches it by inheritance gets the entry marked `INHERITED_ACE`, with the same inheritance on a directory.
  - An object with `SE_DACL_PROTECTED` set gets an explicit entry instead, because no inherited entry reaches it.
- **Descriptor rules:** the runtime keeps the descriptor's control flags, including `SE_DACL_PROTECTED` and `SE_DACL_AUTO_INHERITED`, and inserts the entry in canonical order: explicit deny, explicit allow, then inherited entries. It changes no other entry.
- **NULL DACL:** an object with no DACL grants every access to every caller. The grant fails with `grant_unenforced`, `details.cause: acl_null_dacl`, and `details.path`. Granting it leaves a write path inside a read grant.
- **ACL size:** an ACL holds at most 64 KiB. When the entry does not fit, the grant fails with `details.cause: acl_full`.
- **Execute with read:** a tree must load the programs and DLLs it reads, so `fs.read` includes execute. A tree runs any program it can read, with the tree's own token.
- **Links inside a granted tree:** a reparse point with a name-surrogate tag (symbolic link, junction, mount point) is never descended into and gets no entry. Windows checks access on the object a link resolves to, against that object's own ACL. A junction inside a granted directory that points outside it reaches nothing.
- **Other reparse points:** cloud placeholders, deduplicated and compressed files carry reparse tags that are not links. The walk treats them as ordinary objects through the reparse-point handle. When the ACL write fails on one, the walk skips it and counts it in `grant_acl_partial` as `skipped_reparse_points`.
- **Hard links:** the walk gives no entry to a file whose link count is above 1. Such a file is also reachable outside the grant, and an entry on it opens it under every name. The tree gets no access to it. The session's audit log records `grant_acl_partial` with the grant and the count of skipped files. Workspaces whose package manager hard-links files, such as pnpm stores, lose access to those files.
- **Hard links created later:** a new hard link gets no entry. Windows applies inheritance when it creates a file, never when it adds a name to an existing one. Creating a link needs `FILE_WRITE_ATTRIBUTES` on the target, so the tree can link only to files it can write, which are already granted.
- **Hard links by another actor:** another program can link a granted file to a name outside the grant during a session. The file keeps its entry, so the tree can open it, and the new name leads to the same file. Its content is the granted file's content.
- **Moves during a session:** an object moved within its volume keeps its ACL.
  - Moved in: it has no entry, so the tree cannot reach it.
  - Moved out by another actor: it keeps its entry, so the tree can still reach it at its new path until the session ends. `fs.read_scope` and `fs.write_scope` do not cover such objects. §5 removes the entry by file identity.
  - Created in the tree, then moved out: it holds an inherited entry and no record. That entry stays, and names a SID no process holds after the session ends.
- **Transactional grant set:** the runtime applies a profile's whole grant set, or none of it. When any object fails, the runtime removes every entry it added for the profile, in reverse order, then fails the request. `session.open` or `job.start` fails with the cause of the first error and `details.path`.
- **Cancellation:** `job.cancel`, session close and runtime shutdown stop a walk in progress. The runtime then rolls it back as above.
- **Concurrent changes:** Windows offers no compare-and-swap on a security descriptor. The runtime reads each descriptor right before it writes it. A program outside AXP that changes the same ACL between that read and write loses its change. When that change was a deny entry against a baseline group, the tree regains baseline access to that object. A race can therefore widen the tree's access, by one lost change, on that one object.
- **Locks:** every lock is a byte-range lock (`LockFileEx`) on a dedicated lock file in the journal directory, never on the journal file that compaction replaces. It works across processes and logon sessions of one Windows user. Every journal open uses `FILE_SHARE_DELETE` and closes before its lock is released.
  - Volume locks: a walk holds its volume's lock for one batch of up to 1024 objects at a time: the descriptor reads and writes of that batch and its journal append. It releases the lock between batches, and touches one volume at a time. Two walks on one volume therefore interleave by batch, and no read-modify-write of one descriptor overlaps another. A long walk delays other walks by one batch at most.
  - Journal lock: held only for one append, one read of the journal, or one compaction, and never while waiting for another lock. It is always taken last. A wait over 30 seconds fails the request with `grant_unenforced`, `details.cause: acl_journal`.
  - Waiting: lock requests use overlapped I/O. `job.cancel`, session close and runtime shutdown cancel a request with `CancelIoEx`. A request walk waits up to 120 seconds for each batch, and the wait ends early when the client's request is dropped. Past that it fails with `grant_unenforced`, `details.cause: acl_busy`. A removal walk runs in the background after the reply, and waits for each batch with no time limit. A sweep waits 30 seconds per volume lock, then leaves that profile for the next start.
  - Walks run on blocking threads. No lock is held across an await point.
- **Cost:** the walk touches every object below a granted path, so it takes time proportional to the file count. A profile walks its grants once to apply and once to remove. A job profile adds both walks to its job. A new `ServerPolicy` field, `max_grant_walk_objects` (default 1,000,000), caps the objects one grant set touches. Over it, the grant set rolls back and fails with `grant_unenforced`, `details.cause: acl_too_many_objects`. Removal walks have no cap, because files created during a session can push a tree over it.
- **Overlap:** two sessions granting the same directory add two entries, one per SID. Removing one leaves the other.

**Baseline:** an AppContainer also reads every object whose ACL admits a group that all AppContainers hold. That is the baseline. It is not limited to system directories.

| Mode | Groups in the baseline | Guarantees on `fs.*` grants |
| --- | --- | --- |
| LPAC | `ALL RESTRICTED APPLICATION PACKAGES` | `fs.read_scope`, `fs.write_scope`, with the Windows meaning below |
| Standard AppContainer | `ALL APPLICATION PACKAGES` and `ALL RESTRICTED APPLICATION PACKAGES` | None. Installed software commonly grants `ALL APPLICATION PACKAGES` read or modify on its own folders, including under `%ProgramData%`. |

In both modes the baseline covers most of `%SystemRoot%`. Which parts of `%ProgramFiles%` each group reads is unconfirmed.

- **Mode choice:** the runtime uses LPAC when every startup check passes under it (§8). Otherwise it uses a standard AppContainer. The choice holds for the process lifetime and is logged. A client learns the mode from whether `fs.*` grants carry guarantees.
- **`fs.read_scope` on Windows:** sandboxed child processes read only `fs.read` paths, the LPAC baseline, and the profile's storage folder.
- **`fs.write_scope` on Windows:** sandboxed child processes write only `fs.write` paths, the profile's storage folder, and objects whose ACL grants the LPAC baseline group write access.
- **Limit:** AXP cannot inspect every ACL on the host. Startup check 11 samples the user's profile folders. A client that needs a closed read set binds an RFC 0008 environment.

### 5. Restoring ACLs

- **Journal location:** one journal per Windows user, in `%LOCALAPPDATA%\axp\acl-journal\`, shared by every AXP runtime of that user. It is a reserved path (§4).
- **State root:** `%LOCALAPPDATA%\axp\state\`, shared by every AXP runtime of that user.
- **Protection:** the runtime creates `%LOCALAPPDATA%\axp`, the journal directory, the state root and every file in them with a protected DACL that admits only the AXP user and `SYSTEM`. At startup it checks that DACL on each directory, and resets it when it differs. Startup check 16 tests that the tree cannot write the journal directory.
- **Format:** one JSON record per line, each ending with a CRC-32 of the line. Every record is flushed to disk before the change it describes. A torn last line describes a change that never happened, so the runtime drops it. Before each append, under the journal lock, the runtime truncates the file after its last complete line, so a torn line from a crashed runtime never ends up before a newer one. Any other unreadable line makes `process-token` fail closed with `Unavailable`, and the runtime logs the file and line.
- **Retiring records:** finished records get a tombstone record. Compaction writes the live records to a new file, flushes it, and replaces the journal with `MoveFileExW` and `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`. A crash leaves either the old journal or the new one.
- **Object files:** the walk writes file ids in batches of up to 1024, one flush per batch. The torn-tail rule of the journal applies to them too: a torn last line is dropped, and truncated before the next append.
- **Profile records:** before `CreateAppContainerProfile`, the runtime appends and flushes `{ profile_name, host_id, session_id, job_id, durable, owner_pid, owner_start_time, state: "creating" }`, where `job_id` is set for a job profile only, and `durable` is true for a session profile on a durable host. Every profile therefore has a record.
- **Grant records:** before a walk, the runtime appends `{ profile_sid, root_path, root_volume_guid, root_file_id, rights, state: "applying" }`. It marks the record `applied` when the walk ends.
- **Object records:** the walk changes objects in batches. Before it changes a batch, it appends the volume GUID path and 128-bit file id of every object in the batch to the profile's object file, and flushes it. A crash never leaves an entry without a record.
- **Removal at session or job end:**
  1. The tree's job has no live process (§3).
  2. The runtime reopens each root by its volume GUID path and file id, never by path, walks it again, and removes every entry for the profile's SID. This reaches files created during the session, which inherited the entry and have no record.
  3. It opens every recorded object with `OpenFileById`, through a handle to its volume's GUID path, and removes the entry. This reaches objects moved out of the tree. An object that no longer exists counts as restored.
  4. It releases the pin handles. At session end only, never at job end, it then removes the session's ephemeral workspace, when it has one, with the §2 delete procedure. That removal waits until every delegated child session of the session has passed its own step 4, because children share the parent's workspace and pin it under their own profiles.
  5. It deletes the profile, its storage folder (§2), its private desktop and registry key. It deletes the profile's records last, only when every removal succeeded, so a crash at any step leaves a record the sweep finds.
- **Interrupted walk:** a record still `applying` at startup is removed the same way.
- **Startup sweep:** at startup the runtime reads every profile record under the journal lock, then releases it. It takes locks for each removal as in §4.
  - A durable session record is swept only by a runtime with the same `host_id`, which restores or removes it. Other runtimes leave it alone, even when its owner is dead.
  - The sweep also removes `tmp\` and `scratch-` directories in the state root whose owner, named in the directory name, is dead.
  - A session profile record, never a job or child profile record, carries `ephemeral_workspace` when its session owns a `DefaultWorkspace::PerSessionSubdir` directory. The runtime appends that record before it creates the directory, so every such directory has a record. The sweep removes the directory after it removes the entries of that profile and of every profile whose owner session descends from it. A durable session record the runtime restores keeps its directory.
- **Ephemeral workspaces:** the pin handle (§4) blocks deleting a session's ephemeral workspace while it is held. Every path that removes such a directory defers to removal step 4: session close, a failed `session.open` (`EphemeralDirGuard`), the MCP edge, idle and expired session reaping, and router shutdown. A failed `session.open` rolls back its grants (§4) and releases its pins before the guard removes the directory.
  - A record's owner is dead when no process has its PID, the process at that PID has a different start time, or that process has exited. Otherwise, including when `OpenProcess` returns access denied, the owner counts as alive. The sweep leaves a live owner's records alone.
  - For every other record, it removes the profile's entries as above, then deletes the profile.
  - The sweep derives the SID from the record's `profile_name` and removes entries only for that SID. A `profile_name` that is not of the form `axp.<12 hex digits>.<32 hex digits>` makes the line corrupt. Records from runtimes with other host ids, or from before a host id change, have that form and stay valid.
  - On a durable host (RFC 0002 §5), a session profile whose `session_id` this runtime restores stays. Job profiles never stay, because their jobs did not survive. The runtime rewrites the owner fields of its records, reopens each root by volume GUID path and file id, checks it against the record, and pins it again. A root that fails the check fails the restored session's grants.
  - The sweep deletes only profiles named in the journal. It never enumerates profiles by name pattern.
- **Between crash and restart:** a recorded entry stays on the user's files. It names a SID that no running process holds, so it grants nothing. The next start removes it.
- **SIDs never repeat:** profile names carry 128 random bits (§2). An entry that survives cleanup, for example on a file moved to a volume the runtime cannot reach, grants no later session anything.
- **Errors:** a journal write that fails stops the request before any ACL changes, with `grant_unenforced`, `details.cause: acl_journal`. A removal error other than "not found" is logged, kept in the journal, and retried at the next session end and the next start.

### 6. Network

- **Default:** an AppContainer with no capabilities reaches no network address, loopback included. Windows Filtering Platform rules enforce this for every AppContainer.
- **`net.connect`:** fails on Windows `process-token` with `grant_unenforced`, `details.cause: egress_backend_unavailable`. This settles RFC 0005's unresolved item "Windows backend: AppContainer with a loopback exemption".
- **Why no loopback exemption:** the exemption is set per AppContainer SID with `NetworkIsolationSetAppContainerConfig`, a system-wide firewall setting. Microsoft documents its tool for this, `CheckNetIsolation`, as needing an elevated prompt. AXP creates SIDs at run time, so each session needs elevation. An exemption also opens every loopback service on the host, not only the egress proxy. Narrowing it needs Windows Filtering Platform filters, which also need administrator rights.
- **Where network comes from:** a Windows client that needs egress binds an RFC 0008 `hcs` environment. Its proxy path does not go through loopback.
- **Residual paths:** a tree can still reach named pipes, RPC and COM endpoints, and ALPC ports whose ACL admits a baseline group, and Unix sockets in granted `fs.write` paths. Name resolution through the DNS Client service is one such path, unconfirmed; startup check 5 tests it. None is a network socket of the tree, but the services behind them can hold network or file authority the tree lacks. No network guarantee is reported for Windows `process-token`, and no information-flow isolation is claimed.

### 7. Commands and terminals

**`command` jobs on Windows** run as `%SystemRoot%\System32\cmd.exe /d /s /c "<command>"`, on every tier, when the runtime starts them on the Windows host. A `command` job in a bound environment runs inside it, and keeps `sh -c` (RFC 0006, RFC 0008). The runtime builds the path from `GetSystemDirectoryW`, never from `PATH` or `%ComSpec%`. `/d` skips AutoRun commands from the registry. The job record's `argv` is `["cmd.exe", "/d", "/s", "/c", "<command>"]`.

- **Quoting:** the runtime builds the command line as raw text: the fixed prefix, a quote, the client's `command` unchanged, a closing quote. It applies no argument escaping. With `/s`, `cmd.exe` strips exactly the outer quote pair and parses the rest as one command line.
- **Injection boundary:** `command` is a shell command line by definition, on every platform. The client that sends it controls everything `cmd.exe` does with it. AXP never splices other input into it. The sandbox, not the quoting, bounds what it can do.
- **One line only:** `cmd.exe /c` runs only the first line of its command line. A `command` containing CR, LF or NUL fails with `invalid_params`, `details.reason: command_multiline`. A client sends several commands joined with `&` or `&&`, or writes a script file.
- **Length:** the limit is 8191 UTF-16 code units for the whole command line, from the `cmd.exe` path to the closing quote. That is `cmd.exe`'s documented limit for its prompt. Whether `cmd.exe /c` enforces the same limit is unconfirmed. A longer command line fails with `invalid_params`, `details.reason: command_too_long`.

**Terminals** use ConPTY:

- **Open:** the runtime creates pipes and a pseudoconsole with `CreatePseudoConsole` at the requested size, then starts the shell with the §3 attributes plus `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE`. The shell is the channel's `argv` when given, quoted as in §3, else `cmd.exe /d`.
- **Who runs where:** the console host that serves the pseudoconsole runs as the AXP user, outside the AppContainer and the job. It parses every byte the tree writes. Only the shell and its descendants are sandboxed. The runtime ends the console host with `ClosePseudoConsole` at every teardown.
- **Resize:** `ResizePseudoConsole`.
- **Signals (RFC 0003 §7).** Windows has no POSIX signals, so these differ from RFC 0003 as noted:

  | Signal | Windows action | Difference from RFC 0003 |
  | --- | --- | --- |
  | `INT` | The runtime writes `0x03` to the pseudoconsole input. | The console host raises `CTRL_C_EVENT` only while the foreground program has processed input on. A program in raw input mode receives the byte instead. |
  | `QUIT` | A signal helper raises `CTRL_BREAK_EVENT` (below). | — |
  | `HUP` | `ClosePseudoConsole`. The console host sends `CTRL_CLOSE_EVENT`. After the RFC 0003 grace period, `TerminateJobObject`. | Ends the channel with `close_reason: "source_ended"` and `detail: { "signal": "HUP" }`. |
  | `TERM` | The same as `HUP` | Ends the channel, with `detail: { "signal": "TERM" }`. On Unix, `TERM` leaves the channel open until the shell exits. |
  | `KILL` | `TerminateJobObject` | — |

- **Signal helper:** the runtime cannot raise a console event in a pseudoconsole it is not attached to. At terminal open it starts a helper: a mode of the `axp` binary, run from the private copy below, outside the AppContainer, attached to the pseudoconsole, waiting on an anonymous pipe that it inherits through `HANDLE_LIST`. The helper installs a handler routine with `SetConsoleCtrlHandler` that returns `TRUE` for `CTRL_C_EVENT` and `CTRL_BREAK_EVENT`, so neither ends it. On `QUIT` it calls `GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 0)`. The helper is created outside the tree's Job Object, so it does not count toward the job's active processes and has no UI limits. The runtime ends it after the job's process count reaches zero. The helper also exits when its pipe reaches end of file, so it never outlives a crashed runtime.
- **Private copy of `axp`:** at startup the runtime hashes its own executable and copies it to `bin\axp-<sha256>.exe` under the state root, with an owner-only DACL, unless that file already exists. The runtime writes the copy to a temporary name in `bin\`, flushes it, and renames it with `MoveFileExW`, so no other runtime ever sees a partial file. An existing copy that fails its hash at startup is replaced the same way. Before each launch from it, the runtime hashes the copy through an open handle held while it starts, and compares the hash with the name. A mismatch fails the launch, and `process-token` becomes `Unavailable`.
- **Embedders:** the executable must contain the helper and checker modes. `axp-cli` does. Another program that embeds AXP calls `axp_sandbox::windows::run_helper_if_requested()` first in `main`. It runs the requested mode and exits when the process was started as a helper, and returns otherwise. When the private copy does not answer the probe's helper handshake within 5 seconds, the probe fails, `process-token` is `Unavailable`, and the log names that function. The signal helper and the startup checker run only from that copy. A tree that can write the directory of the original `axp.exe`, such as a workspace holding `target\debug\axp.exe`, therefore cannot change what runs outside the sandbox. That directory is also reserved (§4).
- **Exit status:** a terminal end caused by the shell or tree exiting, or by a client `HUP`, `TERM` or `KILL` frame, sends `end` with `close_reason: "source_ended"`. Ends for other causes keep their RFC 0003 `close_reason`: `client`, `session_ended`, `revoked`, `interrupted` or `error`. The `detail` below applies to `source_ended` only. When the runtime ended the tree for a client `HUP`, `TERM` or `KILL` frame, `detail` is `{ "signal": "<name>" }`. Otherwise, including a shell that exits after `INT` or `QUIT`, `detail` is `{ "exit_code": <n> }`. Job status follows §3.
- **Shell exit:** when the shell exits, the tree ends (§3), and the channel closes with `source_ended`.
- **`dev-none`:** the same ConPTY path runs with a Job Object and no AppContainer (§3). Grants report `enforced_by: none`, and terminals report `terminal.group_teardown` and `proc.tree_teardown`, because the Job Object still holds every process.
- **No deadlock on close:** `ClosePseudoConsole` can block until its output pipe is drained. The runtime calls it on a blocking thread, never on the async executor, and keeps reading the output pipe until the call returns.
- **Teardown:** channel close and session end call `ClosePseudoConsole`, then `TerminateJobObject` after the grace period. No process in the job survives, so terminals report both `terminal.group_teardown` and `proc.tree_teardown`.

**`evaluate_grants` on Windows `process-token`:**

| Grant | `enforced_by` | Guarantees |
| --- | --- | --- |
| `fs.read(…)` | `os` | `fs.read_scope` in LPAC mode, none in standard mode |
| `fs.write(…)` | `os` | `fs.write_scope` in LPAC mode, none in standard mode |
| `proc.spawn` | `runtime` | `proc.spawn_gate`, `proc.tree_teardown` |
| `channel.open(terminal)` | `runtime` | `channel.open_gate`, `terminal.group_teardown`, `proc.tree_teardown` |
| `pty.open` | `runtime` | `terminal.group_teardown`, `proc.tree_teardown` |
| `net.connect(…)` | — | Fails: `grant_unenforced`, `details.cause: egress_backend_unavailable` |

`proc.tree_teardown` covers `command` jobs here, for every process inside the job (§3). This settles RFC 0003's unresolved item "Tree teardown for jobs" for Windows.

### 8. Startup checks

At startup the runtime runs checks before it reports `process-token` as available. The result is cached for the process lifetime. When any check fails in both modes, `process-token` fails closed with `Unavailable`, as today, and the runtime logs the check that failed.

The runtime creates a scratch directory `scratch-<owner_pid>-<owner_start_time>-<random>` under its state root, new at each startup, copies the hash-checked private `axp` copy (§7) into it as the checker, read-only to the tree, and grants the scratch directory `fs.read` and a subdirectory `fs.write`. The checker is a mode of the `axp` binary. The runtime creates a scratch profile and a Job Object, and sets every §3 attribute. Each check runs with the checker as the first process, then again with `cmd.exe /d /s /c` running the checker, so a pass shows `cmd.exe` starts too. The second pass skips check 6, because without `proc.spawn` `cmd.exe` cannot start the checker. The checker reports each result over its stdout.

The scratch profile and its grants go through the §5 records like any other, with the runtime's `owner_pid` and `owner_start_time`, so a crash during the checks leaves nothing the sweep cannot remove. The startup sweep runs first, then the checks.

1. It reads a file in the `fs.read` directory, and fails to write it.
2. It writes a file in the `fs.write` directory.
3. It fails to read a file in the AXP user's profile folder (`FOLDERID_Profile`) that no grant covers.
4. It fails to read a file reached through a junction inside a granted directory that points outside it.
5. It fails to connect over TCP to a listener the runtime opens on `127.0.0.1`. It fails to connect to `192.0.2.1:9`, to send UDP to `192.0.2.1:9`, and to send an ICMP echo. Whether `getaddrinfo("example.com")` resolves is recorded and logged.
6. With `allow_proc_spawn` false in its `SandboxPolicy`, it fails to start a child process.
7. With `proc.spawn`, it starts a child that starts a detached grandchild. After `TerminateJobObject`, the job's active process count reaches zero.
8. It fails to read the clipboard, and fails to send a message to a window the runtime creates.
9. It holds no handle other than its stdio, apart from the ones the Windows loader opens.
10. A pseudoconsole round trip works with `cmd.exe` as the shell and the checker started from it: input `0x03` raises `CTRL_C_EVENT` in the checker, and the signal helper raises `CTRL_BREAK_EVENT`.
11. No baseline group holds write access to the AXP user's `FOLDERID_Profile`, `%APPDATA%`, `%LOCALAPPDATA%`, the Desktop or the Documents folder, and the checker fails to write a file in each.
12. After the runtime adds an inheritable entry to a scratch directory with `SetKernelObjectSecurity`, a file that already existed below it holds no new entry, and a file created afterwards holds the inherited entry.
13. The tree's Job Object nests inside any job the runtime runs in.
14. With a scratch directory pinned (§4), renaming it and renaming its parent both fail.
15. Pressing a key on the user's desktop through `SendInput` is not visible to `GetAsyncKeyState` in the checker. A runtime with no interactive desktop, such as a service, session 0 or an SSH logon, skips this check and logs that it did.
16. It fails to create a file in the journal directory.

The runtime runs checks 1 to 16 under LPAC first. When all pass, it uses LPAC. Otherwise it runs them again under a standard AppContainer, and uses that mode when all pass. In standard mode, a failed check 11 is logged and does not fail the mode, because standard mode reports no `fs.*` guarantees. `ServerPolicy.windows_appcontainer_mode` set to `standard` skips the LPAC pass. The default is `auto`. The runtime then deletes the scratch profile, Job Object and directory.

`dev-none` launches use `JOB_LIST`, `HANDLE_LIST` and `CHILD_PROCESS_POLICY` too. Two checks run for it, in no mode: check 13, and check 17, a launch with those attributes and no AppContainer that starts and exits. When either fails, every Windows tier fails closed.

**Where the checks run:** `axp-sandbox` exposes an async Windows probe that takes the mode and runs the checks. The server runs it once at startup with the `ServerPolicy` value. An embedder with no server calls the same function before it creates the engine. The probe caches its result: LPAC, standard or unavailable. The sync `probe_capabilities()` and `evaluate_grants` read that cached result. Before the probe has run, `process-token` is unavailable.

Per-grant conditions that the startup checks cannot cover, such as a volume without persistent ACLs or a full ACL, fail the request that hits them (§4).

### 9. Errors and audit

| `details.reason` | `details.cause` | When |
| --- | --- | --- |
| `grant_unenforced` | `acl_denied` | The AXP user cannot change the ACL of a granted path or an object below it. `details.path` names it. The grant set is rolled back. |
| `grant_unenforced` | `acl_reparse_point` | A granted path has a reparse point in a component, or resolves elsewhere after opening |
| `grant_unenforced` | `acl_unsupported` | A path form or volume the runtime cannot grant on (§4) |
| `grant_unenforced` | `acl_null_dacl` | An object below a granted path has no DACL |
| `grant_unenforced` | `acl_full` | An object's ACL has no room for the entry |
| `grant_unenforced` | `acl_journal` | The journal write failed, or its lock wait passed 30 seconds. No ACL changed. |
| `grant_unenforced` | `acl_tree_changed` | An object changed between enumeration and open during a walk. The grant set is rolled back. |
| `grant_unenforced` | `acl_busy` | A volume lock wait passed 120 seconds. No ACL changed. |
| `grant_unenforced` | `acl_too_many_objects` | A grant set passes `max_grant_walk_objects`. It is rolled back. |
| `grant_unenforced` | `appcontainer_failed` | `CreateAppContainerProfile` failed. `details.message` carries the Windows error. |
| `grant_unenforced` | `egress_backend_unavailable` | `net.connect` on Windows `process-token`. Existing cause. |
| `path_reserved` | — | A granted path overlaps a reserved directory (§4) |
| `batch_program` | — | A terminal `argv` or `capability` program resolves to a `.bat` or `.cmd` file |
| `command_multiline` | — | A Windows `command` contains CR, LF or NUL |
| `command_too_long` | — | A Windows command line over 8191 UTF-16 code units |
| `cpu_time_limit` | — | Kind `Timeout`, in a job's `failed` detail: `JOB_TIME` ended the tree |
| `program_not_found` | — | A program or `argv[0]` the runtime cannot resolve to a Windows path |

The `grant_unenforced` rows keep their existing kind. The `path_reserved`, `batch_program`, `command_multiline`, `command_too_long` and `program_not_found` rows have kind `InvalidParams`, as the existing `workspace_required` does.

A `CreateProcessW` error, such as a working directory the tree cannot read, fails `job.start` with the engine's existing spawn error. No job is created, as on other platforms.

**Audit event:** `grant_acl_partial` in the session log, only when one of its counts is above zero, with `grant`, `skipped_hard_links`, `skipped_reparse_points` and `labelled`. Sweep removals and removal errors have no session, so they go to the runtime log. A client parses it as `Unknown` when it uses the RFC 0005 §9 catch-all.

### 10. Amendments to earlier RFCs and code

- **RFC 0002 §4:**
  - `fs.read_scope` and `fs.write_scope` gain the Windows meanings of §4, reported in LPAC mode only.
  - Their "enforced by" column gains "`os` under Windows `process-token` in LPAC mode".
  - `proc.spawn` gains `proc.tree_teardown` on Windows `process-token` and `dev-none`, covering `command` jobs (§7).
- **RFC 0003 §7, the "Platforms" bullet:** Linux and macOS become Linux, macOS and Windows.
- **RFC 0003 §7, signals, "Close" and "Source end":** on Windows, the process group is the tree's Job Object. `channel.close` follows the `HUP` row of §7, and keeps `close_reason: "client"`. A shell or tree exit and a client signal frame give `source_ended`, with `detail` as in §7. Other ends keep their RFC 0003 reasons. The Windows signal, exit-status and close behaviour is that of §7.
- **RFC 0003 teardown table:** `proc.tree_teardown` is offered for terminals on Windows `process-token` and `dev-none`. On Windows it applies at close, session end and job end, because it covers `command` jobs too.
- **RFC 0001, deferred items:** the "Windows Job Objects and AppContainer" row is owned by this RFC.
- **RFC 0001, platform list:** the Windows bullet becomes this RFC's design. Job Objects give tree kill, CPU time and memory limits, with no PID cap. The AppContainer covers granted paths, not scratch workspaces.
- **RFC 0003 unresolved items:** "Windows: ConPTY support" and "Tree teardown for jobs" are settled for Windows.
- **RFC 0005 unresolved item "Windows backend":** settled by §6. No loopback exemption.
- **Code:**
  - `axp-core/src/job/engine.rs`: the host-spawn `command` path runs `sh -c` and records `argv: ["sh", "-c", …]`. It becomes `cmd.exe` on Windows (§7). The environment `command` path keeps `sh -c`.
  - `axp-core/src/job/engine.rs`: `sanitize_env` gains the Windows block (§3). `spawn_sandboxed_command`, `ProcessGroupGuard` and `kill_process_group` gain Job Object equivalents on Windows.
  - `axp-core/src/capability.rs`: terminal grants and `expand_channel_capabilities` are gated on `cfg!(unix)`. Both gain the Windows cases of §7. `proc.spawn` adds `proc.tree_teardown` on Windows. The `fs.read_scope` and `fs.write_scope` guarantees for `os` enforcement depend on the mode (§4).
  - The sandbox probe reports three states on Windows: LPAC, standard, unavailable. It is async, because the checks of §8 start processes. Its cached result feeds `probe_capabilities()` (§8).
  - The egress probe reports `EgressAvailability::BackendUnavailable` on Windows `process-token`.
  - `axp-sandbox/src/windows.rs`: `WindowsSandboxPlan` drops its `allow_network` field. A `process-token` launch with `egress_proxy` true fails with `Unavailable`. A `dev-none` launch ignores it, as RFC 0005 reports `net.connect` there with `enforced_by: none`.
  - `axp-transport/src/handlers.rs`: the `pty.open` gate requires `cfg!(unix)`. It gains Windows.
  - `axp-core/src/channel/terminal.rs` and `axp-core/src/channel/registry.rs`: the non-Unix stubs that return `GrantUnimplemented` are replaced by the ConPTY backend.
  - `axp-core/src/error.rs` and the `axp-transport/src/error.rs` mapping: `GrantUnenforced` gains optional `path` and `message`. New `InvalidParams` variants carry `path_reserved`, `batch_program`, `command_multiline`, `command_too_long` and `program_not_found`. The job timeout detail gains `cpu_time_limit`.
  - `axp-sandbox/src/windows.rs`: `validate_path` accepts `/`-rooted and UNC paths today, and its tests assert that. It adopts the §4 refusals. Its fail-closed AppContainer plan is replaced by §3.
  - `axp-core/src/workspace.rs`: `Workspace::new` canonicalizes to the `\\?\` form on Windows. The runtime removes that prefix as in §3.
  - `axp-transport/src/state.rs`, `handlers.rs`, `mcp_edge.rs` and `router.rs`: `cleanup_ephemeral_workspace`, `cleanup_all_ephemeral_workspaces`, `EphemeralDirGuard`, the MCP edge cleanups and the idle and expiry reapers remove the directory at once and ignore errors. On Windows each defers to §5 removal step 4.
  - `axp-transport/src/handlers.rs`: `create_ephemeral_session_dir` creates the directory with no access rule on Windows. It gains a protected DACL with two entries, for the AXP user and `SYSTEM`, both with container and object inheritance, as the Unix branch uses mode `0700`. The inheritance lets the runtime read and remove files the tree creates.

### 11. Rust crate impact

| Crate | Change |
| --- | --- |
| `axp-proto` | The `GrantAclPartial` audit event variant |
| `axp-sandbox` | `windows.rs` becomes a module directory: AppContainer profiles, path checks and pinning, the ACL walk, the journal, Job Objects, process launch, ConPTY, the signal helper, and the §8 checks. A Windows launch API that returns a child with async stdio handles, used in place of `SandboxPolicy::apply` on Windows. Bindings through the `windows` crate. |
| `axp-core` | The code amendments of §10, error variants included. A ConPTY terminal backend. Profile lifetime follows session and job lifetime. The startup sweep. |
| `axp-cli` | Hosts the checker and signal-helper modes |
| `axp-transport` | The new causes in error details. `max_grant_walk_objects` and `windows_appcontainer_mode` in `ServerPolicy`. |

## Conformance

These run on Windows CI. GitHub's `windows-latest` runners can run them, because AppContainers need no virtualization. Those runners run as an administrator, so the suite also runs as a standard user created for the job, and once with the mode forced to standard.

| Case | Expected |
| --- | --- |
| Session with `fs.read($workspace)`, job reads a workspace file | Succeeds |
| Same session, job writes a workspace file | Access denied |
| `fs.write($workspace/out)`, job writes under `out` | Succeeds |
| Job writes to `%TEMP%` | Succeeds, inside the profile's storage folder |
| Job reads a file in `%USERPROFILE%` outside every grant | Access denied |
| Job reads a file through a junction inside the workspace that points outside | Access denied |
| Job writes through a junction inside an `fs.write` directory that points outside | Access denied |
| Job writes to `$workspace\out\..\x` with only `fs.write($workspace/out)` | Access denied |
| Job creates a hard link in `out` to a file outside every grant | Fails |
| Grant on a path whose parent is a junction | `grant_unenforced`, `acl_reparse_point` |
| Grant on a UNC path, a FAT volume, or a volume root | `grant_unenforced`, `acl_unsupported` |
| Grant overlapping the journal directory, or the state root named in different case | `invalid_params`, `path_reserved` |
| A live tree swaps a directory for a junction to an outside directory during a job-profile walk | The outside files get no entry. `grant_unenforced`, `acl_tree_changed`. |
| Journal holds records from two host ids | `process-token` is available. Each runtime's sweep removes non-durable records of dead owners of both. A durable record of another host id stays. |
| `dev-none` `command` job reads `%TEMP%` | A per-session directory, removed at session end |
| Embedder that does not call `run_helper_if_requested` | `process-token` is `Unavailable`, and the log names the function |
| Private copy changed after startup | The next launch from it fails. `process-token` is `Unavailable`. |
| Two runtimes of one user start | Both share `bin\axp-<sha256>.exe`. Each uses its own scratch directory. |
| Removal walk of a large tree runs while another session grants a disjoint root on the same volume | The grant succeeds |
| Object file with a torn last line | The line is dropped. `process-token` is available. |
| Journal directory DACL widened while the runtime is stopped, then start | The DACL is owner-only again |
| `command` containing NUL | `invalid_params`, `command_multiline` |
| Client drops its `session.open` request while a walk waits for a lock | The wait ends. No entry remains. |
| Sweep finds a volume lock held for 30 seconds | That profile stays for the next start |
| Durable restart where a restored root was replaced | The restored session's grants fail |
| `reattach_running` on Windows `process-token` | `false` |
| Check 16 forced to fail | `process-token` is `Unavailable` |
| `channel.close` on a terminal | `close_reason: "client"` |
| Session end with a terminal open | `close_reason: "session_ended"` |
| `PerSessionSubdir` session closes on `process-token` | The directory is gone once removal ends |
| Tree creates and reads back a file in a `PerSessionSubdir` workspace, then the session closes | Both succeed. The runtime removes the directory. |
| `session.open` with a `PerSessionSubdir` workspace fails after its walk | No entry and no directory remain |
| Idle session with a `PerSessionSubdir` workspace is reaped | The directory is gone once removal ends |
| `PerSessionSubdir` session with a live delegated child is closed, or reaped | The child's removal finishes first. Then the directory is gone. |
| Job with its own profile ends in a `PerSessionSubdir` session | The workspace stays |
| `PerSessionSubdir` workspace holding a junction to an outside directory and a read-only file, then session end | The outside files remain. The directory is gone. |
| Terminal `env` sets `Path` and `comspec` | Both ignored |
| Runtime crash with a `PerSessionSubdir` session, then start | The sweep removes the directory |
| Crash during the startup checks, then start | The scratch profile and its entries are removed |
| Job past `cpu_secs` while spinning | `failed`, `cpu_time_limit`, not an exit code |
| Runtime killed with a terminal open | The signal helper exits |
| `fs.read` grant on a workspace holding `target\debug\axp.exe` of the running runtime | Allowed |
| Grant given as a `\\?\` path or a drive-relative path | `grant_unenforced`, `acl_unsupported` |
| Grant set over `max_grant_walk_objects` | `grant_unenforced`, `acl_too_many_objects`. No entry remains. |
| Journal directory not writable | `grant_unenforced`, `acl_journal`. No ACL changed. |
| Object whose ACL has no room | `grant_unenforced`, `acl_full`. No entry remains. |
| `session.open` with `required_guarantees: ["fs.read_scope"]` on a grant that fails its walk | `session.open` fails |
| `job.cancel` during a walk | The walk stops. No entry remains. |
| Two sessions granting `C:\ws` and `C:\ws\out` at once | Both walks complete. Each session's entries are intact. |
| Object moved into a granted tree | No access |
| Job narrowed to `fs.read($workspace/a)` reads `$workspace/b` | Access denied |
| `session.delegate` with narrower `fs.read` | The child cannot read what the parent grants and it does not |
| `capability` job with an argument holding spaces and quotes | The program receives the same argument |
| `capability` job whose program is a `.cmd` file | `invalid_params`, `batch_program` |
| `command` of exactly 8191 code units with the prefix, then one more | The first runs. The second fails with `command_too_long`. |
| `command` `echo a&echo b` | Prints `a` and `b` |
| Runtime process exits with a tree running | No process of the tree remains |
| Job over `cpu_secs` | `failed`, kind `Timeout`, `details.reason: cpu_time_limit` |
| Job over `data_bytes` | Allocations fail. The event is in the job log. |
| `windows_appcontainer_mode: standard` | The runtime uses standard mode. `fs.*` grants carry no guarantees. |
| Standard mode, `required_guarantees: ["fs.read_scope"]` | `session.open` fails with `guarantee_unavailable` |
| `$workspace` grant on a workspace that canonicalizes to `\\?\C:\…` | Succeeds |
| Workspace holding `axp.exe` of the running runtime granted `fs.write` | `invalid_params`, `path_reserved` |
| Grant on `%LOCALAPPDATA%` | `invalid_params`, `path_reserved` |
| Session with no `fs.*` grants runs a `command` job | Runs in an AppContainer with no grants |
| `0.1.0` session with implicit workspace read | The job reads the workspace |
| Rename or delete of a granted folder or its parent during a session | Fails with an "in use" error |
| Storage folder holding a junction to a granted directory, then session end | The granted directory's files remain |
| Terminal `argv` resolving to a `.cmd` file | `invalid_params`, `batch_program` |
| Terminal `argv` of `["/bin/bash"]` | `invalid_params`, `program_not_found` |
| Program named `tool` with `tool.exe` in the runtime's own directory only | `invalid_params`, `program_not_found` |
| Terminal `env` sets `SystemRoot` | The tree sees the host's `SystemRoot` |
| Terminal tree reads `HOME` and `USERPROFILE` | Both equal the workspace root |
| Grant on a `subst`, mapped or removable drive | `grant_unenforced`, `acl_unsupported` |
| `CreateAppContainerProfile` forced to fail | `grant_unenforced`, `appcontainer_failed` |
| Granted file with an explicit high integrity label | Counted in `grant_acl_partial` as `labelled` |
| Journal with a torn last line | The line is dropped. `process-token` is available. |
| Journal with a corrupt line before the last | `process-token` is `Unavailable` |
| Durable host restart restoring a session | Its profile and entries stay. Its owner fields name the new runtime. |
| `job.cancel` on a running job | `killed` |
| Job past its timeout | `failed` with kind `Timeout` |
| Tree that ignores `TerminateJobObject` past 30 seconds (test hook) | Profile and records stay. Removed once the count reaches zero. |
| `dev-none` terminal starts a background process, then closes | No process remains |
| `command` `echo "a b"` | Prints `"a b"` |
| Startup check forced to fail in both modes | `process-token` is `Unavailable` |
| Sweep with a journal owner whose PID was reused | The sweep removes that owner's entries |
| Sweep with a live elevated owner | The sweep leaves its records alone |
| Cloud placeholder file in a granted tree | Readable, or counted in `skipped_reparse_points` |
| Terminal closed during large output | Close completes. No process remains. |
| `dev-none` `command` job starts a detached grandchild, then is cancelled | No process of the tree remains |
| Grant on a tree holding an object with a NULL DACL | `grant_unenforced`, `acl_null_dacl`. No entry remains. |
| Grant on a directory the AXP user cannot change | `grant_unenforced`, `acl_denied` |
| Second grant path fails | No entry from the first path remains |
| Workspace holds a hard-linked file | No access to it. `grant_acl_partial` with `skipped_hard_links: 1`. |
| Object with a protected DACL below a grant | Gets an explicit entry. Its other entries and flags are unchanged. |
| `fs.*` grant reports, LPAC mode | Carry `fs.read_scope` and `fs.write_scope` |
| `fs.*` grant reports, forced standard mode | Carry no guarantees |
| Sandbox unit test: launch with `allow_proc_spawn` false, process starts a child | Fails |
| `capability` program named `RUN.CMD`, `run.cmd.` or `run.exe:ads` | `invalid_params`, `batch_program` or `program_not_found` |
| `capability` program outside every grant and the baseline | `job.start` fails with the existing spawn error |
| Torn journal tail, then another runtime appends, then restart | `process-token` is available. The torn line is gone. |
| Forged journal record whose `profile_name` is not of the form `axp.<12 hex>.<32 hex>` | `process-token` is `Unavailable`. No ACL changes. |
| Durable runtime crashes, another runtime of the user with another host id starts, then the durable runtime restarts | The session profile and its entries survive. The restore succeeds. |
| Partial `bin\axp-<sha256>.exe` from a crashed copy | The next start replaces it. `process-token` is available. |
| `dev-none` job with `net.connect` | Runs. `net.connect` reports `enforced_by: none`. |
| Sandbox unit test: `process-token` launch with `egress_proxy` true | `Unavailable` |
| Terminal ended by client `KILL` | `end` with `source_ended` and `detail: { "signal": "KILL" }` |
| Shell exits after `INT` | `end` with `source_ended` and `detail: { "exit_code": <n> }` |
| Check 17 forced to fail | `dev-none` and `process-token` are `Unavailable` |
| Grant on a volume with no drive letter | `grant_unenforced`, `acl_unsupported` |
| Crash leaves `tmp\` and `scratch-` directories, then start | They are removed |
| Standard mode with check 11 failing | Standard mode is used. The check result is logged. |
| `command` job record | `argv` is `["cmd.exe", "/d", "/s", "/c", "<command>"]` |
| `command` job in a bound environment on a Windows host | Runs through `sh -c` |
| Terminal `env` sets `PATH`, `TEMP` or `ComSpec` | Ignored |
| Granted root replaced by a junction between resolution and pinning | `grant_unenforced`, `acl_reparse_point` |
| Terminal tree lists its handles | None inherited from the runtime |
| Volume lock held past 120 seconds by another walk | `grant_unenforced`, `acl_busy` |
| Journal lock held past 30 seconds | `grant_unenforced`, `acl_journal` |
| Job narrowing only `proc.spawn` | Uses the session's profile. No walk runs. |
| `session.delegate` child with the parent's `fs.*` grants | Gets its own profile |
| Runtime inside a parent job that forbids nesting | `process-token` and `dev-none` are `Unavailable` |
| Runtime with no interactive desktop | Check 15 is skipped and logged. `process-token` is available. |
| Job with `proc.spawn` starts a detached grandchild, then the first process exits | No process of the tree remains, apart from the console host, which exits on its own |
| Job connects to a runtime listener on `127.0.0.1`, sends UDP, sends ICMP | All fail |
| `net.connect(example.com)` on `process-token` | `grant_unenforced`, `egress_backend_unavailable` |
| `command` job `echo %OS%` | Runs through `cmd.exe`, prints `Windows_NT` |
| `command` with a newline | `invalid_params`, `command_multiline` |
| Terminal: resize, `INT` at a `cmd.exe` prompt, `QUIT`, `KILL` | Resize applies. `INT` and `QUIT` reach the shell. `KILL` leaves no process, and `end` carries `detail: { "signal": "KILL" }`. |
| Terminal: `INT` while a raw-mode program runs | The program reads byte `0x03` |
| Terminal: `HUP` and `TERM` | The channel ends with `source_ended` and the signal name. No process remains. |
| Terminal: shell runs `exit` with a background process started | Channel closes with `source_ended`. No process remains. |
| File created in a granted tree during the session, then session end | The file holds no entry for the profile |
| File moved out of a granted tree during the session, then session end | The moved file loses its entry |
| Job with narrowed `capabilities` ends | Its profile is deleted |
| Session end | Every entry for the profile is removed. The profile, its storage folder and registry key are deleted. |
| Runtime killed during a grant walk, then restarted | Every entry the walk added is removed |
| Runtime killed mid-session, then restarted | The sweep removes the entries and the profile |
| Two runtimes of one user, one restarts | The sweep leaves the other runtime's profiles and entries alone |
| `required_guarantees: ["proc.tree_teardown"]` with `proc.spawn` | Session opens |

## Security implications

- **Boundary:** the AppContainer token and the Job Object are kernel objects. A tree cannot drop either. AppContainer isolation is a Windows security boundary. Its strength depends on the ACLs of everything it can name, and an escape is either a Windows vulnerability or an object whose ACL admits a baseline group.
- **Baseline reads:** every tree reads the baseline of its mode (§4), including any file that software opened to all apps. A tree learns the installed software and system config. Only LPAC mode reports `fs.*` guarantees.
- **ACL changes to user files:** the host modifies ACLs of granted objects. Each entry names a SID that only the session's processes hold, and SIDs never repeat. The journal finds every object the walk changed by file id, and a second walk finds objects still in the tree that were created during the session. A file the tree creates and moves out itself keeps an entry for a SID that no process holds once the session ends. A crash leaves entries until the next start (§5). Users who audit ACLs see them. A concurrent ACL change by another tool can be lost, and a lost deny entry widens the tree's access to that object (§4).
- **Moved-out objects:** an object another actor moves out of a granted tree stays reachable to the tree until the session ends (§4).
- **Process list:** a tree can list host processes and their names. It cannot open them, because their ACLs exclude its SID.
- **IPC to services:** a tree has its own named-object namespace. It can still reach pipes, RPC, COM and ALPC endpoints whose ACLs admit a baseline group. These belong to Windows services that serve every AppContainer. A service with network or file authority can act for the tree within that service's own checks, and its work runs outside the tree's job. Windows `process-token` is not an information-flow boundary.
- **Console host:** it runs as the AXP user outside the sandbox and parses every byte the tree writes to the terminal. A console-host parsing vulnerability is a path out.
- **Kernel surface:** `win32k` stays reachable, because console programs load `user32`. Disabling it is in Unresolved questions.
- **Honest limits:** no network guarantee, no process-list isolation, no information-flow isolation, and a baseline wider than the grants. A client that needs any of these binds an RFC 0008 environment.

## Backward compatibility

- **`process-token` on Windows:** every request failed before. It now succeeds when the startup checks pass. A client that required `process-token` and handled the error keeps working.
- **`command` on Windows, every tier:** jobs ran through `sh -c` and now run through `cmd.exe`, one line only. A Windows client that relied on a POSIX shell on `PATH` now gets `cmd.exe` syntax. `cmd.exe` does not treat single quotes as quoting, and expands `%NAME%` inside double quotes. To keep POSIX syntax, write the script to a file in a granted path, and run `sh <file>` with `sh` readable by the tree. A `command` job in a bound environment keeps `sh -c`.
- **Terminal grants on Windows:** they failed with `grant_unimplemented` and now succeed under `process-token` and `dev-none`.
- **Hard-linked workspaces:** files with more than one link are unreachable to Windows sandboxed trees (§4).
- **Wire:** the new causes, reasons and audit event are additive.
- **Embedders:** `ServerPolicy` gains two fields. An embedder that builds it with a struct literal stops compiling until it adds them or uses `..Default::default()`. `SessionAuditEventKind` gains `GrantAclPartial`.
- **Programs outside the grants:** a `capability` job's program must be readable by the tree, through a grant or the baseline. A program elsewhere, such as `C:\tools\x.exe`, fails `job.start` with the existing spawn error. An operator grants its directory with `fs.read`. An exhaustive `match` with no wildcard arm needs a new arm, as RFC 0005 records for `Unknown`.

## Alternatives considered

- **Restricted token at low integrity:** the Chromium renderer model. Writes follow integrity levels instead of grants, and reads stay open to anything the user can read. It cannot express `fs.read` scopes.
- **One shared AppContainer SID, with custom capability SIDs per grant set:** this allows one administrator-time loopback exemption for egress. Every session then shares the profile's named-object namespace and storage. That gives sessions a channel to tamper with each other.
- **Loopback exemption per SID:** needs administrator rights at run time, and opens every loopback service (§6).
- **A Windows Filtering Platform broker service:** an elevated service that admits each SID to the proxy port only. It gives egress with a narrow path, at the cost of an installed privileged service. It needs its own RFC if Windows `process-token` egress is wanted.
- **LPAC only:** whether `cmd.exe` and common toolchains start under it is unconfirmed. Requiring it risks a tier that never comes up. The runtime prefers it, and reports guarantees only under it.
- **`fs.*` guarantees in standard mode:** rejected. Installed software routinely opens its folders to `ALL APPLICATION PACKAGES`, so the readable and writable sets are not knowable.
- **Propagation through `SetNamedSecurityInfoW`:** simpler, but it cannot skip hard-linked files and gives no per-object record for cleanup.
- **Windows Sandbox or Hyper-V containers:** VM boundaries, covered by RFC 0008.

## Unresolved questions

- **`win32k` lockdown:** `PROCESS_CREATION_MITIGATION_POLICY_WIN32K_SYSTEM_CALL_DISABLE_ALWAYS_ON` shrinks kernel surface, but breaks programs that load `user32`. Whether to offer it per session.
- **Egress:** whether a privileged broker service is worth installing for Windows `process-token` egress.
