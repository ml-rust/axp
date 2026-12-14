# RFC 0008 — VM Environments on macOS and Windows

|                    |                 |
| ------------------ | --------------- |
| **Status**         | Accepted        |
| **Author(s)**      | AXP Maintainers |
| **Created**        | 2026-12-13      |
| **Tracking issue** | https://github.com/ml-rust/axp/issues/15 |
| **Supersedes**     | —               |

## Summary

This RFC adds two RFC 0006 environment providers that run each environment as its own Linux virtual machine:

- **`vz`:** macOS, through Apple's Virtualization.framework.
- **`hcs`:** Windows, through the Host Compute Service that backs Hyper-V.

Both give the `container` tier on hosts where the `oci` provider fails its probe. Both reuse the RFC 0006 environment agent, its process-tree model and its binding rules. What changes is the link between host and guest: a vsock control channel instead of a host Unix socket, virtiofs or Plan 9 shares instead of bind mounts, and an egress relay over vsock.

A VM gives one property a container cannot: the environment runs on a kernel separate from the host's. This RFC adds the guarantee `env.kernel_isolation` for it.

AXP also ships a **guest kit**: a Linux kernel and an initramfs holding the agent, built reproducibly in CI. Operators supply root filesystem images.

No method is added. The `axp.environment` profile stays `0.1`. The protocol version stays `0.2.0`.

## Motivation

- **`container` fails on two platforms:** RFC 0006 §8.2 says the `oci` probe fails on macOS and Windows, because Podman runs containers there inside a VM, and the share identity check does not hold across the VM's file sharing. Every `container` request on those hosts fails.
- **Windows has no network for sandboxed work:** RFC 0007 gives Windows `process-token` no `net.connect`. An environment's egress path needs no loopback, so an `hcs` environment is how a Windows client gets scoped network.
- **Kernel isolation:** `oci` environments share the host kernel. A kernel exploit inside one reaches the host. Untrusted builds and agent-installed software are the workloads that need a stronger boundary.
- **Same contract:** RFC 0006 §8.1 already defines a provider contract that "a microVM over vsock" implements. This RFC is that provider, twice.

## Guide-level explanation

An operator on a Mac adds a template for the `vz` provider:

```jsonc
// --env-config (excerpt)
{
  "environment_templates": [
    {
      "name": "dev",
      "provider": "vz",
      "image": "sha256:9f2c…",
      "user": "1000:1000",
      "cpus": 4,
      "memory_bytes": 8589934592,
      "disk_bytes": 21474836480
    }
  ]
}
```

A client creates, binds and removes environments exactly as in RFC 0006. Only the report differs:

```jsonc
// environment.status (excerpt)
{
  "environment_id": "env_7f3a…",
  "state": "running",
  "tier": "container",
  "guarantees": ["env.process_isolation", "env.host_fs_scope", "env.host_ipc_none", "env.network_none", "env.kernel_isolation"]
}
```

- **Commands and terminals** run inside the VM, as with `oci`.
- **Shares** appear at the same path inside, as with `oci`. `$workspace` appears at `/workspace`.
- **Network:** the VM has no network device. With `net.connect` grants, processes reach the RFC 0005 proxy at `127.0.0.1:3128`, relayed over vsock.
- **After a host restart:** the VM is gone. A host-managed environment starts again with a new generation. A session-created one is removed (§9).

## Reference-level explanation

### 1. Scope and versioning

- **Providers:** `vz` and `hcs`. Each is behind a cargo feature of `axp-cli`: `env-vz` and `env-hcs`.
- **Profile:** `axp.environment` stays `0.1`. All wire changes are additive (§12). A client reads what an environment reports, and an older client ignores names it does not know.
- **Linux:** out of scope. `oci` serves Linux. A Linux KVM provider is in Unresolved questions.
- **Reference providers:** `vz`, `hcs`, the guest kit and the agent are reference implementations. The contract is RFC 0006 plus §10 of this RFC. A conforming host can implement `axp.environment` on its own infrastructure, with no AXP provider, kit or agent.

### 2. Host requirements

| Provider | Host | Rights |
| --- | --- | --- |
| `vz` | macOS 13 or later, Apple silicon or Intel | The `axp` binary carries the `com.apple.security.virtualization` entitlement. Release builds are signed with it by a Developer ID. Whether an ad-hoc signature (`codesign --entitlements <file> -s - <binary>`) is enough for a locally built binary is unconfirmed. The probe creates a test VM, so a binary without a working entitlement fails the probe. |
| `hcs` | Windows 11 22H2 or later Pro, Enterprise or Education, or Windows Server 2022, with the Virtual Machine Platform feature. The Hyper-V role is not needed (§14). Windows 11 Home is untested, and the probe decides. | AXP runs as an elevated administrator process, or as a member of `Hyper-V Administrators` (see Security implications). A non-administrator member can call every HCS function this RFC uses (§14). A UAC-filtered administrator token is not enough, and the probe reason names elevation. |

- **Probe:** each provider's probe checks its row by booting a test VM. A failed check fails the probe with `environment_backend_unavailable`, and the reason names the missing requirement and the step that fixes it.
- **No setup on Windows:** compute systems need neither a registration under `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization\GuestCommunicationServices` nor a socket service table (§14). Each compute system config carries an `HvSocket` section whose `DefaultBindSecurityDescriptor` is `D:P(A;;FA;;;SY)(A;;FA;;;<SID of the AXP user>)`. Without that section, binding a listener fails with `WSAEACCES`, even for an administrator. The descriptor also stops every other account from binding the VM's services.

### 3. Guest kit

AXP releases ship a guest kit for each architecture (`x86_64`, `aarch64`): `axp-env-guest-<version>-<arch>.tar`.

| File | Content |
| --- | --- |
| `kernel` | A Linux kernel built from a pinned kernel.org release with a config checked into the repository, in the image format each provider's loader accepts. Which format each loader accepts per architecture is unconfirmed. The probe boots it. |
| `initramfs` | `axp-env-agent` as `/init`, and a static `mke2fs` |
| `manifest.json` | Kit version, architecture, kernel image format, the exact `/proc/version` string the kernel reports, and the agent's version |
| `SHA256SUMS` | Hashes of the other three files |

- **Kernel config, built in:**

  | Area | Options |
  | --- | --- |
  | Both providers | initramfs (`BLK_DEV_INITRD`), ELF binaries and scripts (`BINFMT_SCRIPT`), procfs, sysfs, ext4, erofs, overlayfs, tmpfs, devtmpfs, Unix98 PTYs and `devpts`, cgroup v2 with the `pids`, `memory` and `cpu` controllers, seccomp with filters, Landlock (`CONFIG_LSM` includes `landlock`), PID and mount namespaces, the TCP/IP stack with loopback, `AF_UNIX`, netlink, `VSOCKETS` |
  | `vz` | `ARM_PSCI_FW` on aarch64, `ACPI` on x86_64, virtio PCI, virtio-blk, virtiofs, virtio vsock (`VIRTIO_VSOCKETS`), virtio console, virtio entropy (`HW_RANDOM_VIRTIO`) |
  | `hcs` | `ACPI` on x86_64, `ARM_PSCI_FW` on aarch64, `HYPERV`, `HYPERV_STORAGE` with the SCSI disk driver (`BLK_DEV_SD`), `HYPERV_VSOCKETS`, the 8250 serial driver and its console, `NET_9P` and `9P_FS` with the `fd` transport, `KALLSYMS` |

- **Two vsock transports in one kernel:** each kit kernel builds both `VIRTIO_VSOCKETS` and `HYPERV_VSOCKETS`, because `vz` runs on Intel and `hcs` on aarch64. Linux registers one guest-to-host vsock transport only. The virtio transport registers at boot whether or not a virtio device exists, and the Hyper-V transport then fails to register, so the guest has no vsock on `hcs`. The `hcs` kernel command line therefore skips the virtio initcall with `initcall_blacklist=virtio_vsock_init` (§5). The Hyper-V transport registers nothing on a host without VMBus, so `vz` needs no such argument. `initcall_blacklist` matches initcalls by symbol name and needs `KALLSYMS`.

- **Kernel config, left out:** every network device driver (the network stack itself stays, for loopback), loadable modules, magic SysRq, `/dev/mem` and `/dev/kmem`, `kexec`, the BPF syscall and its JIT, `io_uring`, `userfaultfd`, user namespaces, and every Hyper-V integration service driver (KVP, VSS, file copy, time sync, heartbeat). No module loading and no BPF syscall leaves no supported way to add code to the kernel after boot. A kernel vulnerability is still a way.
- **Kernel version:** Linux 7.1 or later, so Landlock's `LANDLOCK_ACCESS_FS_RESOLVE_UNIX` is always present (RFC 0006 §8.2). The older-kernel row of RFC 0006's Unix-socket table never applies to a VM. That 7.1 is the first release with this access right comes from RFC 0006 and is unconfirmed here.
- **Kernel series:** the kit tracks the newest kernel.org longterm series at 7.1 or later. Until one exists, it tracks the newest stable series. A stable series gets fixes for a few months only, so until then each series change forces a kit and an AXP release. Each release of the tracked series that fixes a security bug in code the kit's config builds produces a new kit and an AXP patch release.
- **Installing the kit:** release CI publishes the kit beside each AXP release. `axp env kit add <file>` reads the tar. It accepts exactly four regular-file entries, named `kernel`, `initramfs`, `manifest.json` and `SHA256SUMS`. It refuses links, duplicates, any other name and any name with a path separator. It hashes each file as it copies it into the image store (§4), and checks them against `SHA256SUMS`, and `SHA256SUMS` against the hash compiled into `axp`, or the override hash when one is set. A kit that matches neither fails the command and stores nothing. The hypervisor only ever opens the store copies.
- **Probe:** the probe fails with `environment_backend_unavailable` when the store holds no kit with the active hash, and the reason names `axp env kit add`. The active hash is the override hash when one is set, else the compiled hash. The store holds one kit per architecture, and `kit add` replaces it.
- **At every creation:** the provider opens the store's `SHA256SUMS` and checks that it hashes to the active hash. It then opens the store's `kernel`, `initramfs` and `manifest.json`, hashes them through those handles, and compares each with that `SHA256SUMS`, as it does for images (§4). A mismatch fails creation with `environment_start_failed`.
- **Reproducible build:** CI builds the kit in a container from pinned sources, and checks that two builds produce identical bytes.
- **Agent and dependencies:** the agent is built from the same AXP release, with the release's locked dependencies. `cargo audit` runs on it in CI. An advisory against the agent's dependencies blocks the release.
- **Signing and provenance:** release CI signs `SHA256SUMS` and publishes a build provenance attestation for every kit file. The hash compiled into `axp` pins the kit for the default path.
- **SBOM and licences:** each kit ships an SPDX SBOM: kernel version, kernel config, the agent's crates, and the `mke2fs` version. The kernel and `mke2fs` are GPL-2.0, so the release publishes their exact source and the kernel config beside the kit.
- **Version match:** `axp` accepts only the kit whose hash it carries, or the override hash when one is set. The agent's first control frame carries its version, and the runtime drops a mismatch with `environment_agent_protocol`.
- **Emergency replacement:** an operator can name a different kit's `SHA256SUMS` hash as `vm_kit_override_sha256`, a top-level field of the `--env-config` file, and install that kit with `axp env kit add --env-config <path> <file>`. The override kit must carry the agent version of the running `axp`. Otherwise every environment fails with `environment_agent_protocol`. An example is a kit rebuilt with an urgent kernel fix before the next AXP release. The runtime logs a warning at every start while the override is set.

### 4. Templates and images

RFC 0006 §9 template fields apply, with these changes for `vz` and `hcs`:

| Field | Meaning for VM providers |
| --- | --- |
| `image` | `sha256:<hex>`: an image in the image store, named by the SHA-256 of its content |
| `allow_mutable_image`, `pull` | Not accepted. A template that sets either, to any value, fails to load. |
| `cpus` | Number of virtual CPUs, an integer from 1 to the host's logical CPU count. Any other value fails to load. |
| `memory_bytes` | Guest memory size, a whole number of MiB, at least 512 MiB. Any other value fails to load. |
| `pids` | `pids.max` on the cgroup that holds every tree |
| `disk_bytes` | Size of the writable disk. Required with `rootfs: writable`. Refused with `rootfs: read-only`, which attaches no writable disk. A template that breaks either rule fails to load. |
| `rootfs` | `writable`: an overlay of the image and the writable disk. `read-only`: the image alone, read-only, with tmpfs on `/tmp`, `/run` and `/var/tmp`, each capped at 10% of `memory_bytes`. |

**Image store:** a directory under the runtime's state root, with owner-only access. It holds images and kit files. On Windows, owner-only means a protected DACL with entries for the AXP user and `SYSTEM` only. `HcsCreateComputeSystem` opens the kernel, the initramfs and the VHD from the Hyper-V compute service, which runs as `SYSTEM`, before any `HcsGrantVmAccess` entry exists (§14).

- **Adding:** `axp env image add <file>` copies an erofs or ext4 image into the store, hashing it while it copies, and names the copy by its hash. The command prints the `sha256:<hex>` reference. For `hcs`, it also writes a fixed-size VHD of the image: the raw bytes, zero-padded to a multiple of 512, plus the VHD footer, and records that file's own hash. A fixed VHD has no parent locator. The store files are read-only: `chflags uchg` on macOS, the read-only attribute and a DACL with no write entry on Windows.
- **At creation:** the provider opens the store file, the raw image on `vz` and the fixed VHD on `hcs`, hashes it through that handle, and compares the result with the recorded hash. On `hcs` the hypervisor attaches that store file. On `vz` the provider clones it with `fclonefileat` from the same handle, and the hypervisor attaches the clone (§5). No hash is cached between creations. A mismatch fails creation with `environment_start_failed`. Hashing costs one read of the image per creation, about one second per gigabyte.
- **What this protects against:** nothing in an environment or a sandboxed tree can reach the store. RFC 0006 §5 reserved paths gain the runtime's state root, so no share and no host-managed grant can name it.
- **Other reserved host paths:** a guest that can write a host directory holding the running `axp` executable can replace it, and the next start runs that code outside every sandbox. The reserved paths therefore also gain, for every provider, `oci` included:
  - the directory holding the running `axp` executable, for `fs.write` shares only. A read share there is harmless.
  - the directory of each config or token file the runtime reads at start, such as the `--env-config` file, since a guest that rewrites one changes templates, ceilings and host-managed environments at the next start
  - on `vz`: `/System`, `/Library` and `/Applications`, besides the RFC 0006 list
  - on `hcs`: the RFC 0007 §4 reserved set, which includes the ACL journal directory and the system directories
- **Reserved paths by identity:** APFS and NTFS compare names without case by default, APFS compares names without regard to Unicode normalization form, and NTFS has 8.3 short names. A text comparison of paths therefore misses aliases such as `/USERS/x/.axp/state`. For every provider, `oci` included, the runtime checks every reserved path by object identity. On Linux a bind mount is such an alias. A bind mount of a directory inside a reserved directory has that inner directory's identity, which neither direction of the check matches. Creating one needs host root, which is outside this RFC's threat model, so this case stays open. It compares volume and file identity (device and inode on macOS, volume serial and file id on Windows) both ways. The share root and each of its ancestors are compared with every reserved directory, which finds a share equal to or inside one. Each reserved directory and each of its ancestors are compared with the share root, which finds a share that contains one, such as a share of the home directory. A share whose root is a reserved directory, lies inside one, or contains one fails with `invalid_params`, reason `environment_path_reserved`, as in RFC 0006. Between the hash and the hypervisor's open, only an unsandboxed process of the AXP user can change the file. Such a process already holds the AXP user's full authority, so it is outside this RFC's threat model.
- **Building images:** AXP does not convert container images in this RFC. An operator exports a container image's filesystem and builds an erofs image from it, for example with `mkfs.erofs --tar`, then adds it to the store. The image's architecture must match the host's.

### 5. Virtual machine

| Part | `vz` | `hcs` |
| --- | --- | --- |
| Boot | `VZLinuxBootLoader` with the kit's kernel and the per-boot initramfs (§6) | `LinuxKernelDirect` boot with the kit's kernel and the per-boot initramfs |
| Root image | virtio-blk, read-only, a per-environment APFS clone of the raw store file in the environment's state directory. The runtime makes it with `fclonefileat` from the handle it hashed. The clone shares blocks with the store file until written, so it costs no space. The store file is never attached, so no guest write can reach it. A state root that is not on APFS fails the probe. Whether the clone copies the store file's `uchg` flag is unconfirmed, so every removal of a clone, the sweep's included, clears its flags with `fchflags` first. | SCSI, read-only, the fixed VHD store file. Several compute systems attach one store file at once, and the host refuses guest writes to it (§14). |
| Writable disk | virtio-blk, a sparse file of `disk_bytes` created per environment | SCSI, a dynamic VHDX of `disk_bytes` with no parent, created per environment |
| Shares | One virtiofs device per share, `VZSharedDirectory` with `readOnly` for read grants | One Plan 9 share per share, read-only flag for read grants |
| Control, streams and egress | `VZVirtioSocketDevice` | Hyper-V sockets bound to the VM's id |
| Network devices | None | None |
| Integration services | — | Left in the compute system config, because schema 2.1 has no field that disables them (§14). Their guest drivers are not built (§3). V1 allows the classes the probe records for them (§10). |
| Other devices | Serial console, entropy device | Serial console |
| Console | Attached to a pipe the runtime reads. The runtime writes it to a log file in the environment's state directory, capped at 1 MiB with one rotated file kept. Virtualization.framework never writes the log file itself, so the filtering below always applies. | A COM port on a named pipe with a random name. `HcsCreateComputeSystem` creates the pipe with one instance, and its DACL gives Everyone read access (§14). The runtime opens it as the only client right after creation, before it grants or starts anything. Every later client then gets `ERROR_PIPE_BUSY`. When the runtime's own open fails with `ERROR_PIPE_BUSY`, another process holds the pipe: the runtime terminates the compute system, and creation fails with `environment_start_failed`. The guest has written nothing before start, so nothing leaks. The runtime reads the pipe into a log file with the same cap. |
| Power-off and reset | PSCI (`ARM_PSCI_FW`) on aarch64, ACPI on x86_64 | ACPI on x86_64, PSCI on aarch64 |
| Kernel command line | `console=hvc0 quiet panic=-1 oops=panic`, the environment id and the generation. Never a secret. | The same, with `console=ttyS0` and `initcall_blacklist=virtio_vsock_init` (§3) |
| VM worker access | — | The order is: create the state directory, create the compute system, open the console pipe, read the runtime id, record the grants, grant, bind the listeners, start. `HcsGrantVmAccess` takes the id given at creation. It adds full-access entries for the VM's SID, `S-1-5-83-1-` followed by the runtime id, and for a VM worker capability SID (§14). The runtime grants access to every file and directory the VM opens: the kit's kernel, the per-boot initramfs, the image VHD, the writable disk and each share directory. The entries give full access even for a read share, and on the store VHD and kit files. The Plan 9 server's read-only flag refuses share writes (§14). The store files keep the read-only attribute, which refuses every write open whatever the DACL says, so the runtime never clears it. On a directory the entries are inheritable, and HCS writes them into every existing descendant. A grant therefore writes one descriptor per object below the share, and a revoke the same. HCS writes no entry through a junction, symlink or volume mount point. The entry lands on the reparse point itself. A hard-linked file gets the entry, because it is the same file under every name (§14). Before granting, the runtime counts the objects below every share of the environment by the same rule: it never descends into a reparse point and counts each object once. A total over `max_grant_walk_objects` (RFC 0007 §4) fails creation with `grant_unenforced`, `details.cause: acl_too_many_objects`, before any grant. A revoke is never capped, as in RFC 0007. The runtime records each grant in the state directory before making it, and revokes each with `HcsRevokeVmAccess` at removal and in the startup sweep. |

- **No network device:** the guest has `lo` only. No hypervisor network path exists to block.
- **Console output:** the console is output only. The guest runs no login on it, and the kernel has no magic SysRq, so console input does nothing. Before writing the log, the runtime replaces control bytes other than newline and tab, and reads at most 64 KiB per second. Excess output is dropped and counted in the log.
- **Panic:** `panic=-1 oops=panic` makes the guest reset at once on a kernel panic or oops. On `hcs`, `StopOnReset: true` turns a reset into a stop with an exit notification (§14). Elsewhere a reset guest cannot resume as trusted: its per-boot initramfs is gone, and a reconnect with a new `boot_id` fails the environment (§6). The heartbeat detects a guest that never comes back.
- **Compute system flags (`hcs`):** every compute system config sets `StopOnReset: true` and `ShouldTerminateOnLastHandleClosed: true`, and carries the `HvSocket` bind descriptor of §2. With the second flag, the compute system ends the moment the runtime's handle closes, including when the runtime process dies (§14).
- **State directory:** per environment, under the state root with owner-only access, the same DACL as the image store on Windows (§4). Its name is a random token. An `owner.json` inside it records `host_id`, `environment_id`, `generation` and `owner` (`session` or `host`). The sweep and the lock retry read `owner.json` to match a directory to an environment. The state directory holds the writable disk, the `vz` root-image clone, the per-boot initramfs, the console log, the resolved grants, the share identity records and the VM access records. It is never shared into the guest. The agent key is on disk only inside the per-boot initramfs, until the first authenticated connection (§6). The directory exists before any VM or compute system of the environment does.
- **Host-managed id locks:** for each host-managed `environment_id`, a lock file `host-managed/<SHA-256 of environment_id>.lock` under the state root. The hash keeps names such as `con` and `nul`, which Windows treats as devices, out of file names. The runtime that runs that id holds the lock for as long as it runs it. A runtime that cannot get the lock never creates that id. It treats the id as in §9, "Lock held by another runtime".
- **Creating a state directory:** a host-level `sweep.lock` file under the state root orders creation against the sweep. A creating runtime holds it shared while it creates the directory and its `lock` file, locks that file and writes `owner.json`, then releases it. The sweep removes a directory with no readable `owner.json` once it holds that directory's lock. A directory cannot be locked with `LockFileEx`, so every state-directory lock is a lock on the `lock` file inside it. The startup sweep holds it exclusive while it lists directories and tries their locks. A sweep therefore never sees a directory whose creator does not yet hold its lock. The locks are `flock` on macOS and `LockFileEx` on Windows, both with shared and exclusive modes.
- **Generation counters:** one counter per host-managed `environment_id`, all in one host-level file under the state root, outside every per-environment directory. A new id's counter starts at `1`, as RFC 0006 §2 requires. Session-created environments always have generation `1`, because their ids are never reused. Several runtimes can share the file. To take a generation, a runtime locks the file, reads the counter, writes the incremented value, flushes the file to stable storage (`F_FULLFSYNC` on macOS, `FlushFileBuffers` on Windows), then unlocks it, and only then uses the value. A crash at any point leaves a counter at or above every value used. A counter only increases. The runtime never removes the file, so a host-managed environment never reuses a generation (RFC 0006 §8.2).
- **Disk space:** the writable disk is sparse on `vz` and dynamic on `hcs`, so it uses host space as the guest writes. Several environments can together promise more than the host volume holds. `max_environment_disk_bytes_total` (RFC 0006 §9) caps the promise. Operators of VM providers set it. A dynamic VHDX also holds metadata, so the host file can exceed `disk_bytes` by that amount.

### 6. Control channel

**Ports:**

| Port | Use | Who connects |
| --- | --- | --- |
| `0x41585001` | Control | The agent, once per environment |
| `0x41585002` | Egress relay, only when the environment has `net.connect` grants | The agent, once per proxied TCP connection |
| `0x41585003` | Tree streams | The agent, once per stream of a tree |

The runtime listens on the control and stream ports for every environment, and on the egress port only for an environment with `net.connect` grants. The agent opens no vsock listener. On `hcs`, port `p` maps to the service GUID `<p as 8 hex digits>-facb-11e6-bd58-64006a7986d3`, the form the Linux Hyper-V socket driver uses. Plan 9 share `n` uses port `0x41586000 + n` in the same form. HCS needs neither a registry entry nor a socket service table for these listeners, only the bind descriptor of §2.

**Plan 9 shares on `hcs`:** the Plan 9 server is part of the compute system, in the VM worker process. It listens on a Hyper-V socket port per share, which the compute system config names. The agent connects to each port and passes the socket to the 9p mount with `trans=fd,rfdno=<fd>,wfdno=<fd>,aname=<AccessName>`. The boot config carries each share's port and the `AccessName` the compute system config gives it, and the server refuses an attach without that name (§14). The Linux 9p client parses `rfdno` and `wfdno`, while `/proc/mounts` shows them as `rfd` and `wfd`. The runtime does not listen on these ports, and the peer check does not apply to them. These are the only listeners for the environment that the runtime does not control. Which shares one compute system's server serves is fixed by its config. No host process reached it in the §14 measurement, through any `VmId` and from any account, and the probe repeats that check on each host.

**Peer identity:** the runtime accepts a connection only from the environment's own VM.

- **`vz`:** the listener is a `VZVirtioSocketListener` on that VM's `VZVirtioSocketDevice`, an in-process object. No host socket exists, so no host process and no other VM can connect to it.
- **`hcs`:** the Hyper-V socket `VmId` of a compute system is its runtime id from the compute system properties, not the id passed at creation. The runtime creates the compute system, reads that id, binds the listeners, then starts it. It binds each Hyper-V socket listener to the VM's own `VmId`, never to `HV_GUID_WILDCARD`. On every accept it reads the peer's `SOCKADDR_HV` and drops the connection unless the peer `VmId` equals the VM's. `HV_GUID_LOOPBACK`, `HV_GUID_PARENT` and every other id are dropped before any byte is read. §14 records the measurement, and the probe repeats it on each host.

**Agent key:** the peer check alone never earns a secret.

1. Before boot, the runtime draws a fresh 32-byte agent key and a 32-byte random seed. It writes a per-boot initramfs into the environment's state directory: the kit's initramfs with a second cpio segment appended that holds `/axp-boot/key`, `/axp-boot/seed` and `/axp-boot/config`. Linux unpacks both segments. The file has owner-only access, set on Windows by an explicit DACL for the AXP user and `SYSTEM`, as for the image store (§4).
2. The agent reads the three files into memory and removes them before it starts any process. Once `/dev` is mounted, it adds the seed to the kernel's random pool with `RNDADDENTROPY`, so `getrandom` does not wait at boot on a host with no entropy device (§7). It keeps the key in memory only.
3. Every control connection, the first included, runs the RFC 0006 §8.2 mutual HMAC-SHA256 handshake with that key, with the same labels, limits and timeouts. The runtime never sends the key over vsock.
4. The runtime removes the per-boot initramfs after the first authenticated connection. A guest that resets after that either fails to boot or boots the old key. Either way the `boot_id` rule below fails the environment. On `hcs` the VM worker can hold it open, so on a removal error the runtime retries every 10 seconds, and the startup sweep removes any that remain. The key then exists only in the runtime's memory and the agent's.

VM providers never adopt (§9), so neither side ever needs the key after a restart.

**Boot config:** `/axp-boot/config` is a JSON file with no secret in it. It holds what the agent needs before it connects:

| Field | Content |
| --- | --- |
| `environment_id`, `generation` | As on the command line |
| `rootfs`, `pids`, `memory_bytes` | From the template |
| `root_disk`, `writable_disk` | The disk's virtio-blk serial on `vz`, its SCSI LUN on `hcs`. The agent finds each disk by this value in sysfs, never by device name order. |
| `shares` | Per share: the guest path, `read_only`, and the virtiofs tag on `vz` or the Plan 9 port on `hcs` |

The agent removes it with the other two files.

**Unauthenticated connections:** on the control port, the runtime keeps at most 4 unauthenticated connections per environment, closes any more at once, and closes a connection that sends nothing for 5 seconds, as RFC 0006 does for `control.sock`. On the stream port, it keeps at most as many unauthenticated connections as there are unclaimed streams of pending spawns, and closes any more at once. With no pending spawn, it closes every new stream connection at once. On the egress port, the runtime closes a connection at accept only for the RFC 0005 at-accept limits: `max_egress_handshakes`, `max_egress_connections_total` and the descriptor budget. The proxy answers the other limits with `egress_limit`, as RFC 0005 does. The proxy then authenticates each request with its per-tree password (RFC 0006 §7).

**Control frames:** RFC 0006 §8.2 frames, without descriptor passing. This RFC makes their format part of the provider design, shared by `oci`, `vz` and `hcs`: a 4-byte big-endian length, then a JSON object with `id`, `type` and a body. The first frame from each side carries `version`. The agent's first frame also carries `boot_id`, 16 random bytes it draws once at start. Before a connection authenticates, a frame over 4 KiB closes it. After, a frame over 1 MiB closes it.

**Heartbeat and time:** the agent sends a heartbeat every 10 seconds, as in RFC 0006. The runtime answers each with a `heartbeat_ack` frame that carries its UTC time, and sends its time in its first control frame too. The guest has no time sync service. The agent sets the guest clock when it differs by more than one second. Time is not a secret.

**Timer clocks:** the runtime's missed-heartbeat timer uses a monotonic clock that stops while the host sleeps: `mach_absolute_time` on macOS, `QueryUnbiasedInterruptTime` on Windows. The agent's only timer is its power-off timer, which runs only while it has no control connection. Nothing in the agent times out on silence over a live connection. A guest clock that jumps across a host sleep therefore fires no timer on resume. After resume, the next `heartbeat_ack` corrects the guest's wall clock.

**Dropped control connection:** the agent kills every tree at once, as in RFC 0006, and tries to connect again every second. The same runtime accepts a new authenticated connection from it only when it carries the `boot_id` of the environment's first authenticated connection. A different `boot_id` means the guest reset: the environment moves to `failed` with `environment_lost` at once, and the runtime releases the VM. A reset guest therefore never resumes as a trusted boot. The environment stays `running` for 30 seconds, three heartbeat intervals, then moves to `failed` with `environment_lost`. At the drop the runtime, at once:

- ends every running job of the environment `interrupted`
- closes every terminal channel with `close_reason: "error"`
- closes every tree stream
- fails every pending spawn with `resource_unavailable`

Until the agent reconnects, `job.start` and `channel.open` in the environment fail with `resource_unavailable`.

**Lost runtime:** VM providers never adopt, so a new runtime never reconnects to an old VM. When the agent has had no authenticated control connection for 60 seconds, it syncs the writable disk and powers off. This replaces RFC 0006's "waits for reconnection" for VM providers. A guest power-off ends the VM: `vz` reports it through the `guestDidStop(_:)` delegate method, and `hcs` ends the compute system with an exit notification (§14). On `hcs`, `ShouldTerminateOnLastHandleClosed` already ends the compute system when the runtime process exits, so the power-off is a backstop there.

**Tree streams:** each stream of a tree (stdin, stdout, stderr, or one PTY stream) is its own connection on the stream port. The agent copies bytes between that connection and a pipe or PTY that the tree holds. A tree never holds a vsock socket, so `/dev/stdout` and the other stdio links open normally.

- **Spawn reply:** when the runtime asks for a tree, the agent's reply carries the tree id and one fresh 16-byte stream nonce per stream.
- **First frame:** the agent sends `{ tree_id, kind, nonce, mac }`, where `kind` is `stdin`, `stdout`, `stderr` or `pty`, and `mac` is `HMAC(key, "axp-env stream" ‖ environment_id ‖ generation ‖ tree_id ‖ kind ‖ nonce)`.
- **Acceptance:** the runtime checks the MAC in constant time, and accepts each (tree, kind) once, only for a tree it asked to spawn. A stream not claimed within 5 seconds of the spawn reply fails the spawn and kills the tree. Any other stream is closed.

**Trees cannot reach vsock:** the tree seccomp filter blocks `AF_VSOCK` (RFC 0006 §8.2), and trees have no `/dev/vsock` (§7). Only the agent and the spawner use vsock.

### 7. Agent in VM mode

`axp-env-agent` runs as the guest's `/init` with `--platform vm`. Before it connects to the host it:

1. Reads `/axp-boot/key`, `/axp-boot/seed` and `/axp-boot/config` into memory and removes them (§6).
2. Mounts `/proc`, `/sys`, `/dev` (devtmpfs) and cgroup v2 for itself. Adds the seed with `RNDADDENTROPY`. Brings `lo` up.
3. With `rootfs: writable`, formats the writable disk with `mke2fs` on first boot of the environment, when the disk holds no ext4 superblock.
4. Finds the root and writable disks by the identifiers in the boot config. Mounts the root image read-only, with `ro,noload` for an ext4 image so no journal replay writes it, the writable disk, and an overlay of the two at `/newroot`. With `rootfs: read-only`, an overlay of the image and an empty tmpfs upper layer, capped at 1 MiB, which only holds mount points.
5. Creates the mount point of each share and, with `rootfs: read-only`, of each tmpfs mount of §4. It mounts each share at its path under `/newroot`, `nodev,nosuid`, `ro` for read grants: virtiofs on `vz`, 9p with `trans=fd` on `hcs` (§6). With `rootfs: read-only`, it mounts the capped tmpfs mounts, then remounts the overlay read-only.
6. Switches root to `/newroot`, frees the initramfs contents, and keeps its own binary open, so the agent never needs a path into the image.
7. Creates the cgroup that holds every tree, and sets `pids.max`, and `memory.max` at `memory_bytes` minus 256 MiB. The VM has `cpus` virtual CPUs, so `cpu.max` stays unset. `environment.status` still reports `memory_bytes` as the guest size. The agent sets its own `oom_score_adj` to `-1000`, so the guest kernel never kills it to free memory for trees. Each per-tree init sets its own `oom_score_adj` back to `0` before it forks the tree's first process, so every tree process starts at `0` and can be killed.

From there, the agent follows RFC 0006 §8.2: the spawner with its Landlock domain, per-tree PID and mount namespaces, the masked `/proc`, the private `devpts`, the numbered spawning steps, the init that keeps only `CAP_KILL`, the tree seccomp filter, the descriptor rules and the signal paths. The agent is real root in the guest kernel. The guest is the environment, so this grants no host authority.

**What trees see:** each per-tree init, in its own mount namespace, before it forks the first process:

- **`/dev`:** a fresh tmpfs holding only `null`, `zero`, `full`, `random`, `urandom`, `tty`, the private `devpts` at `/dev/pts` and its `ptmx`, the links `fd` to `/proc/self/fd` and `stdin`, `stdout` and `stderr` to its entries, and `shm`, a tmpfs of the tree's own capped at 10% of `memory_bytes`. No block device, no `vsock`, no console, no `kmsg`.
- **`/sys`:** unmounted. Trees see no device list and no kernel tunables.
- **`/proc`:** fresh and masked. The VM mask set is RFC 0006 §8.2's set plus `/proc/cmdline`.

**Proxy relay:** only when the environment has `net.connect` grants, the agent listens on `127.0.0.1:3128` and relays each TCP connection to the host on the egress port. The host relay hands each stream to the environment's RFC 0005 proxy inside the runtime process, with no socket in between. The proxy parses every request.

**Shutdown:** when the host removes the environment, the agent kills every tree, syncs the writable disk and powers off. The host stops the VM after 10 seconds if it has not stopped.

### 8. Shares and identity

RFC 0006 §5 share rules apply unchanged: allowed classes, `fs.read` with every `fs.write`, reserved paths, same path inside, non-recursive mounts.

**Host path resolution:** each share path is opened component by component without following links. On macOS that is `O_NOFOLLOW_ANY`. On Windows it is `FILE_FLAG_OPEN_REPARSE_POINT` on every component, and a reparse point in any component fails with `environment_share_invalid`, `details.cause: symlink`.

**Share count:** at most 16 shares per environment. More fail with `environment_share_invalid`, `details.cause: too_many`. The probe checks that a test VM boots with 16.

**`vz` share volumes:** a share must be on a local volume where the probe checked that `/.vol` pinning and the inode check work, for example APFS. A share on another volume, such as SMB, NFS, a FUSE mount or exFAT, fails with `environment_share_invalid`, `details.cause: filesystem_unsupported`.

**Overlapping grants that differ in case or normalization:** on `hcs`, and on `vz` when the share volume compares names without case, grants are compared without case for overlap. On APFS, grants are also compared in Unicode NFD form. Grants such as `/Users/x/é` in NFC and `/Users/x/é/app` in NFD overlap. When two overlapping grants spell their shared prefix differently, such as `C:\Work` and `C:\work\app`, creation fails with `environment_share_invalid`, `details.cause: path_form`, because their guest paths do not nest.

**Windows share paths:** the RFC 0007 §4 path-form rules apply. A share path must be a drive-letter path on a local fixed volume, and never a volume root. UNC, `\\?\`, `\\.\` and drive-relative paths fail with `environment_share_invalid`, `details.cause: path_form`. Inside the guest, `C:\work\app` appears at `/c/work/app`: the lowercase drive letter, then the grant's components as the client wrote them, with `/` separators. The client can therefore predict every guest path. A share whose environment path is not its host path, such as `$workspace` at `/workspace`, appears at that path. Such a path must be absolute, use `/` separators and hold no `.` or `..` component, or creation fails with `environment_share_invalid`, `details.cause: path_form`. The reserved-path identity check (§4) runs first. The runtime then compares the grant string with the final path from `GetFinalPathNameByHandleW` without case. A mismatch, such as an 8.3 short name component, fails with `environment_share_invalid`, `details.cause: path_form`. A directory with NTFS per-directory case sensitivity enabled fails the same way. RFC 0006's guest reserved paths apply to the guest path.

**Host path pinning:** the provider makes the hypervisor share the object the runtime checked. A share with no pinning and no identity check never runs.

| Provider | Pinning | Identity check after boot |
| --- | --- | --- |
| `vz` | The runtime records the share root's device and inode, and passes the hypervisor the path `/.vol/<device>/<inode>`, which names the object, not the path. | The agent reports each share root's inode number as the guest sees it. It must equal the recorded inode. |
| `hcs` | The runtime opens each share directory with no `FILE_SHARE_DELETE` and holds the handle until the environment ends. Windows then refuses to rename or delete the directory or any directory above it. Shares must be on NTFS, where a file id is a 64-bit file reference number. A share on another file system fails with `environment_share_invalid`, `details.cause: filesystem_unsupported`. | The agent reports the Plan 9 `qid.path` of each share root. It must equal the 64-bit NTFS file reference number of the held handle. |

- **Who compares:** the agent reports each share root's inode, and the runtime compares it as above. A guest device number never equals a host device or volume id, so the agent itself compares no share identity on a VM.
- **When pinning or the check cannot run:** on both providers the probe pins a scratch share and runs its identity check on each host (§14). When the probe says a host cannot pin a share or cannot run its identity check, the provider still runs environments, without shares. Templates report `shares_supported: false`. `environment.create` with any `fs.*` grant on such a template fails with `environment_backend_unavailable`, `details.cause: share_identity_unsupported`. The template report makes this predictable before the call.
- **Mounts below a share:** RFC 0006 §5 makes a host mount below a share invisible inside.
  - On `hcs`, the Plan 9 server does not cross a volume mount point. The guest sees it as a link that fails with `EIO` (§14).
  - On `vz`, the runtime refuses a share whose subtree holds a mount point. At creation it lists mounts with `getfsstat` and compares each mount point's parent chain with the share root by device and inode. Such a share fails with `environment_share_invalid`, `details.cause: mount_below`. A mount made below a share after creation needs an unsandboxed process of the AXP user, which is outside this RFC's threat model.
  - macOS firmlinks join the system and data volumes at fixed paths. An object reached through a firmlink below a share also has a path below the share root, so it is inside the grant.
- **Ownership:** files in shares appear inside owned by the tree UID, or readable and writable by it as the grant allows. How each file server maps host ownership is provider-defined. A conformance case checks that a tree reads a read share, writes a write share, and gets `EROFS` writing a read share.
- **Symlinks inside shares:** the guest kernel resolves every path, so an absolute link in a share resolves to a guest path, never to a host path. The host file server must resolve each lookup within the shared directory. On `hcs`, §14 found every host link and mount point below a share unreadable from the guest. On both providers the probe and a conformance case check that a link inside a share that points outside it reaches no host file. A hard link inside a share names the same file as its other names, so its content is served. Only a host process can create one, because the guest sees no file outside its shares.
- **Host sockets in shares:** a Unix socket file on the host appears in the guest as a socket inode with no listener behind it. Guest `connect` never reaches a host process. `env.host_ipc_none` therefore holds for VM providers without help from Landlock. Landlock still applies, as in RFC 0006.

### 9. Lifecycle

RFC 0006 §9 applies, with one difference: **VM providers never adopt.** Their `adopt` always returns an error.

- **`vz`:** a VM ends with the process that runs it. After an AXP restart, every VM of the old process is gone, and `existing` returns nothing.
- **`hcs`:** `ShouldTerminateOnLastHandleClosed` ends a compute system when the runtime process exits (§5). A compute system survives its creator only while another process holds a handle to it, such as a duplicated handle. At startup, as a backstop, `existing` lists every compute system whose owner tag carries this host id. The sweep terminates every listed compute system that has no state directory, because the state directory always exists first (§5).
- **Startup sweep, both providers:** the runtime lists every per-environment state directory under the state root that carries this host id. For each one it tries the lock on the directory's `lock` file. When it gets the lock, it terminates any compute system of that environment. When termination fails, it keeps the directory, its grant records and its `lock` file, and retries every 30 seconds while the runtime runs, as RFC 0006 §9 does for failed releases. Otherwise it revokes every recorded VM access grant, and removes the writable disk, the console log, the per-boot initramfs and every other file but `lock`. It then closes the `lock` file handle, removes the `lock` file and removes the directory. An open handle on Windows blocks removing the directory, so the handle closes first. When another runtime holds the lock, it leaves everything untouched.
- **Lock held by another runtime:** RFC 0006's adoption-table row "Step 1 fails" applies. A host-managed environment is `failed` with `environment_adopt_failed`, and the runtime retries with the RFC 0006 §9 backoff. Once it gets the lock, it sweeps the old state and creates the environment again with a new generation, because adoption is not possible. A session-created environment is `failed` and never recreated.
- **Lock free:** host-managed environments start again with a new generation, as in the RFC 0006 row "a later step fails". Session-created environments are removed, also on a durable host, and end `failed`. An old binding fails closed.
- **Creation error:** when creation errors at any step, the runtime releases, in order: the VM or compute system, VM access grants, share handles, the writable disk, the `vz` root-image clone, the per-boot initramfs, the console log and the state directory. The environment counts against every RFC 0006 §9 limit until this ends, as RFC 0006 requires.
- **Report:** templates report `"survives_restart": false` in `environment.list`. `oci` templates report `true`. `survives_restart` describes host-managed environments only: whether one keeps running, with the same generation, across a runtime restart. Session-created environments follow RFC 0006 §9 on every provider.
- **Writable disk:** deleted at removal and by the startup sweep. Nothing inside a VM environment outlives it.

### 10. Guarantees and validation

**`env.kernel_isolation`:**

| Guarantee | Property | Precondition |
| --- | --- | --- |
| `env.kernel_isolation` | The environment runs on a kernel separate from the host kernel. Guest-to-host isolation is enforced by the virtualization boundary and its configured device interfaces. It does not claim immunity from hypervisor or device-emulation flaws. | — |

`oci` never reports it. `vz` and `hcs` report it from every template. The other four `env.*` guarantees keep their RFC 0006 §6 definitions and preconditions.

**Instance validation** against RFC 0006 §8.2's numbered checks:

| RFC 0006 check | VM providers |
| --- | --- |
| 1. Share device and inode | Replaced by the §8 identity check |
| 2. Share mount flags, no mounts below | Kept, for virtiofs and 9p mounts |
| 3. `lo` only, `192.0.2.1:9` unreachable | Kept |
| 4. Agent PID namespace differs from the runtime's | Replaced by V3 |
| 5. Host marker file absent | Dropped. The guest has no view of host paths outside shares. |
| 6 to 10. Tree privileges, sockets, Landlock, daemon cleanup, descriptors | Kept |

New checks:

- **V1, devices:** the guest reports the class of each device on its bus: the virtio device id from `/sys/bus/virtio/devices/*/device` (`vz`), or the VMBus interface type from `/sys/bus/vmbus/devices/*/class_id` (`hcs`). A device directory name is a per-boot instance id and is never compared. A device whose class the guest cannot read is reported as unreadable and fails the check. The runtime compares the classes with the device config it gave the hypervisor. On `vz` the allow-list holds block, socket, console and entropy, plus virtiofs when the environment has shares. On `hcs` it holds the synthetic SCSI class and the Hyper-V socket class of each port the VM uses: control, streams, egress when granted, and each Plan 9 share. Every Hyper-V socket connection is its own VMBus device of its port's class. The `hcs` allow-list also holds each class the probe records on its test VM as one HCS adds and AXP cannot remove, never a Hyper-V socket class. Those devices have no guest driver (§3). Creation before any probe has recorded them fails with `environment_backend_unavailable`.
- **V2, kernel:** `/proc/version` matches the kit's kernel version string, and `/proc/modules` is absent.
- **V3, PID 1:** the agent is PID 1 of the guest.
- **V4, tree view:** a test tree sees no `/sys`, and its `/dev` holds only the §7 nodes.

**What the checks prove:** the guest reports V1, V2 and the RFC 0006 checks. Before any tree has run, the guest runs only the pinned kit and the agent, so its reports are trusted then. They detect boot-time misconfiguration. Once a tree has run, the runtime treats every report and every frame from the guest as untrusted input. The host's own device config and the kit hash are the real controls.

A failed check moves the environment to `failed` with `details.cause: environment_validation_failed`, as in RFC 0006.

**Runtime enforcement:** the RFC 0006 heartbeat (10 seconds, three missed means `environment_lost`) and the 60-second repeat of checks 1 and 2. The repeat reads guest reports, which are untrusted once a tree has run, so it detects faults and proves nothing against a hostile guest. A hypervisor stop callback (`VZVirtualMachineDelegate` on `vz`, compute system exit notification on `hcs`) moves the environment to `failed` with `environment_lost` at once. On `hcs`, `StopOnReset` makes a guest reset after a panic such a stop. On `vz`, the `boot_id` rule (§6) and the heartbeat catch it.

### 11. Resource accounting

- **RFC 0006 §9 limits apply:** each VM counts its `cpus`, `memory_bytes` and `disk_bytes` against the host-wide totals, like any environment.
- **Host overhead:** each VM also costs host memory for the hypervisor process and device emulation. For VM providers, `max_environment_memory_bytes_total` counts `memory_bytes` plus 256 MiB per VM.
- **Concurrent creation:** a new `ServerPolicy` field, `max_environments_creating` (default `4`), caps environments in `creating` at once, for every provider, `oci` included. Over it, `environment.create` fails with `resource_limit`, `details.limit: max_environments_creating`. The cap counts environments whose provider creation call is running. Host-managed environments never fail on it, at startup or when recreated later. They wait in a queue, report `creating`, and start as slots free. `create_timeout_ms` counts from the start of the provider call, not from the queue entry.
- **Console logs:** capped per §5.
- **Shares:** writes through an `fs.write` share land on the host file system, outside `disk_bytes`. No limit applies to them except the host volume's free space.
- **Egress:** RFC 0005 limits apply per environment, as in RFC 0006 §7.

### 12. Amendments to earlier RFCs

- **RFC 0006 §8.2, "Other platforms":** replaced by this RFC. `oci` still fails its probe on macOS and Windows.
- **RFC 0006 §8.2, control frames:** the frame format is specified in §6 and shared by every AXP provider.
- **RFC 0006 §8.2, persisted state:** for VM providers the agent key is never persisted and never crosses vsock. It travels in the per-boot initramfs (§6). The peer check replaces `SO_PEERCRED`. Generation counters live in one host-level file (§5), not in each state directory.
- **RFC 0006 §8.2, masked paths:** VM providers also mask `/proc/cmdline` (§7).
- **RFC 0006 §8.2, adoption table:** for providers that never adopt, row "Step 1 fails" leads to recreation with a new generation once the lock is free (§9).
- **RFC 0006 §6:** adds `env.kernel_isolation`.
- **RFC 0006 §5:** for every provider, the reserved paths gain the runtime's state root, image store included, the directory of each config or token file the runtime reads at start, and, for `fs.write` shares, the directory holding the running `axp` executable. `vz` and `hcs` add the system paths of §4. For every provider, every reserved path is checked by object identity (§4). `environment_share_invalid` gains `details.cause` values `path_form`, `too_many` and `mount_below`.
- **RFC 0006 §2 and §5, same path inside:** on `hcs`, a share appears at the mapped guest path of §8, not at its host path.
- **RFC 0006 §9, durable hosts:** VM providers never adopt, also when `lifecycle.durable` is `true` (§9).
- **RFC 0006 §9, `create_timeout_ms`:** counts from the start of the provider creation call, not from entry to `creating`. Time in the `max_environments_creating` queue does not count.
- **RFC 0006 §9, lifecycle table:** for VM providers, a host-managed environment `failed` with `environment_adopt_failed` moves to `creating` with a new generation once its id lock is free, never to `running` with the same generation.
- **RFC 0006 §8.2, agent on control loss:** for VM providers, the agent powers off after 60 seconds without an authenticated control connection (§6).
- **RFC 0006 §8.1:** the "file-handle check for a virtiofs microVM" becomes the identity checks of §8.
- **RFC 0006 Unresolved questions:** the microVM and "macOS and Windows" items are settled by this RFC.
- **RFC 0006 §9:**
  - template fields per §4
  - `survives_restart` and `shares_supported` in each template entry of `environment.list`
  - `max_environments_creating`, which applies to `oci` too
  - `vm_kit_override_sha256`, a top-level `--env-config` field
  - `max_environment_memory_bytes_total` counts 256 MiB of overhead per VM
- **RFC 0006 §10:** `environment_share_invalid` gains `details.cause: filesystem_unsupported`. `environment_backend_unavailable` gains `details.cause: share_identity_unsupported`.
- **RFC 0006 §8.1, `EnvironmentHandle`:** unchanged. VM providers implement it.
- **RFC 0006 §9, startup:** a host-managed environment waits for a `max_environments_creating` slot at startup and never fails on it.
- **RFC 0007 §6:** an `hcs` environment is the egress path for Windows clients.
- **RFC 0007 §4 and §10:** `max_grant_walk_objects` also caps the total objects below the shares of one `hcs` environment, and `acl_too_many_objects` also reports that limit. The `axp-transport` row of §13 carries the field for both RFCs.

### 13. Rust crate impact

| Crate | Change |
| --- | --- |
| `axp-proto` | `env.kernel_isolation`. `survives_restart` and `shares_supported` in template types. |
| `axp-transport` | `max_environments_creating` in `ServerPolicy`. The new `details.cause` values. |
| `axp-env-oci` | Uses the shared frame module. Templates report `survives_restart: true` and `shares_supported: true`. |
| `axp-core` | Template field validation per provider. The restart path for providers that never adopt. The creation limit. The proxy accepts in-process streams from a provider relay. |
| `axp-env-agent` | `--platform vm`: guest init (§7), the per-tree `/dev` and `/sys` rules, vsock control and stream connections, the relay to vsock. The frame format moves to a module shared with the host side. Shares the spawner and tree code with container mode. |
| `axp-env-vm` | New crate: what `vz` and `hcs` share. Image and kit store, state directories, generation counters, per-boot initramfs, the host side of the vsock protocol, stream acceptance, instance validation, the startup sweep. |
| `axp-env-vz` | New crate, macOS only: Virtualization.framework through `objc2-virtualization`. |
| `axp-env-hcs` | New crate, Windows only: Host Compute Service, `HcsGrantVmAccess` and `HcsRevokeVmAccess` through `computecore.dll`, Hyper-V sockets, Plan 9 shares, VHD and VHDX creation, VM access grants. |
| `axp-cli` | Features `env-vz` and `env-hcs`. `axp env image add`. `axp env kit add`, with `--env-config` for the override hash. |
| Release | The guest kit build and its artifacts. The `vz` binary signed with the entitlement. |

### 14. Platform results and host checks

Each platform question this design depends on is settled in one of three ways: a measurement, a design rule that makes the answer irrelevant, or a host check the probe runs before the provider serves the feature.

**`hcs` measurements:** taken on Windows 11 23H2 (build 22631) with the Virtual Machine Platform feature and without the Hyper-V role. The guest was a Linux 6.18 kernel booted with `LinuxKernelDirect`, with a test agent as `/init`. The guest-side rows, the `st_ino` offset and the `EIO` and `EROFS` results among them, depend on the guest kernel. They are retaken when the kit kernel changes, and the host checks below fail closed meanwhile.

| Question | Result | Design consequence |
| --- | --- | --- |
| Host reach to a runtime listener | A listener bound to the VM's runtime id received nothing from an elevated administrator process or from a second, non-administrator account. Through `HV_GUID_LOOPBACK` the connect was refused. Through the VM's id it reached no listener. `HV_GUID_PARENT`, `HV_GUID_CHILDREN` and `HV_GUID_WILDCARD` were rejected as addresses. A second VM's connection never reached it. | The peer check (§6) stays as a second barrier. |
| Peer address | `accept` and `getpeername` both report the VM's runtime id. | The peer check uses it. |
| Registration | Neither a registry entry nor a socket service table is needed. Without an `HvSocket` section, `bind` fails with `WSAEACCES`, even for an administrator. | The bind descriptor of §2. No setup command. |
| Non-administrator | A non-administrator member of `Hyper-V Administrators` created, granted, started and terminated a compute system, and bound its listener once the bind descriptor named its SID. | Both account options of §2 stand. |
| Runtime id | `RuntimeId` is in the properties right after creation, before start. | The order of §5. |
| Console pipe | `HcsCreateComputeSystem` creates the pipe server with one instance. Its DACL gives full access to `SYSTEM`, Administrators, `Hyper-V Administrators`, the VM's SID and a VM worker capability SID, and read access to Everyone. While one client holds it, every other client of any account gets `ERROR_PIPE_BUSY`. | The runtime opens it first (§5). |
| Guest reset | Without `StopOnReset`, the guest reboots inside the same compute system with no exit notification, and its agent reconnects with a new boot id. With `StopOnReset: true`, the compute system exits and HCS raises the exit notification. | `StopOnReset: true`. The `boot_id` rule stays. |
| Guest power-off | Ends the compute system with an exit notification. | — |
| Last handle | With `ShouldTerminateOnLastHandleClosed: true`, closing the runtime's handle ends the compute system. | The flag is set (§5). |
| Shared read-only attach | Two compute systems ran at once from one VHD, one kernel and one initramfs. | The store VHD is attached directly. |
| Read-only disk | The guest saw the disk write-protected. Opening it read-write failed with `EROFS` after `BLKROSET` cleared the guest's flag. A raw SCSI `WRITE(10)` through `SG_IO` returned `CHECK CONDITION`. The VHD's SHA-256 was unchanged. | The host enforces it. |
| `HcsGrantVmAccess` | Takes the id given at creation. It adds full-access entries for `S-1-5-83-1-<runtime id>` and a VM worker capability SID. On a directory the entries are inheritable, and HCS writes them into every existing descendant. It writes no entry through a junction or a volume mount point: the junction object gets the entry, while the junction's target, the target's files and the files of the mounted volume get none. A file hard-linked from outside the share gets the entry. A revoke removed every entry the grant wrote, the hard-linked file's included. | The grant cap of §5. |
| Plan 9 `qid.path` | Equals the 64-bit NTFS file reference number. The Linux 9p client reports `st_ino` as `qid.path + 2`. | The identity check compares `st_ino - 2`. |
| Links and mount points below a share | NTFS file and directory symlinks, junctions and volume mount points appear as symlinks. `readlink` and every read through them fail with `EIO`. A relative NTFS symlink reports its relative target, which the guest resolves inside its own mount. No content outside the share was reached. A hard link to a file outside is served, as a name of that file. | No mount rule on `hcs`. |
| Plan 9 server account | Files the guest creates in a write share are owned by the VM's SID. | — |
| Plan 9 reach | No host process of either account reached a share port, through any `VmId`. | — |
| Read-only share | With the guest's mount read-write, write, create, `mkdir` and `symlink` in a read-only share failed with `EROFS` from the server. The host files were unchanged. | — |
| Guest links in a write share | A symlink the guest creates becomes an NTFS reparse point with tag `IO_REPARSE_TAG_LX_SYMLINK` that holds the Linux target text. | — |
| Store file access at creation | Measured on Windows 11 23H2 (build 22631.6199) with a Linux 6.12 kit kernel, as are the three rows below. With a protected DACL that names only the AXP user on the kernel, initramfs and VHD, `HcsCreateComputeSystem` fails with `E_ACCESSDENIED` (`0x80070005`). Granting the VM before creation does not change it. Adding `SYSTEM` to the DACL fixes it. | The store and state DACLs name `SYSTEM` (§4). |
| Integration services | Schema 2.1 rejects `VirtualMachine.IntegrationServices` with `0x8037010d`, `Unknown object field`. With no such field the guest's VMBus shows dynamic memory (`525074dc-…`), time sync (`9527e630-…`) and IMC (`c376c1c3-…`) besides SCSI and the Hyper-V socket channels. | The probe records them for V1 (§10). |
| Plan 9 attach name | An attach without `aname` fails with `ENOENT`. With `aname=<AccessName>` from the share's config entry it mounts. | The boot config carries the name (§5). |
| Two vsock transports | With virtio and Hyper-V vsock both built in, the kernel logs `hv_vmbus: registering driver hv_sock` then `unregistering driver hv_sock`, and the guest cannot reach the host. With `initcall_blacklist=virtio_vsock_init`, `hv_sock` stays registered. | The `hcs` command line (§3). |

**Design rules that replace measurements:**

- **Guest clock during host sleep:** no agent timer runs over a live connection (§6), so a clock jump fires nothing.
- **Guest reset on `vz`:** the `boot_id` rule and the removed per-boot initramfs (§6) stop a reset guest from resuming as trusted.
- **Read-only root disk on `vz`:** each environment attaches its own APFS clone (§5), so no guest write can reach the store image.
- **Mounts below a `vz` share:** refused at creation (§8).
- **Guest power-off on `vz`:** `guestDidStop(_:)` is Apple's documented delegate method for a guest-initiated stop.

**Host checks:** Windows builds and macOS releases change these servers, so the probe repeats the security-relevant checks on each host at every start. It boots a test VM with a scratch read share and a scratch write share. A failed check turns the feature off. It never relaxes a rule.

| Check | `vz` | `hcs` | When it fails |
| --- | --- | --- | --- |
| Pinned share path | Hypervisor accepts `/.vol/<device>/<inode>` and still serves the original object after the original path is swapped | — | No shares |
| Share identity | Guest inode of the share root equals the recorded inode | Guest `st_ino - 2` equals the file reference number | No shares |
| Link containment | A symlink in the share to an outside file reads nothing from it | A symlink, a junction and a volume mount point in the share read nothing outside it | No shares |
| Read-only share | The agent, as root with a read-write mount, cannot change a read-share file | The same | No shares |
| Read-only root disk | — | The agent, as root, clears `BLKROSET` and writes the root disk through `SG_IO`. The write fails, and the VHD hash is unchanged. | Provider unavailable |
| Grant reach | — | After the grant, the target of a junction in the scratch share carries no entry for the VM | No shares |
| Listener reach | — | The probe connects to the test VM's listener and a share port through `HV_GUID_LOOPBACK` and the VM's id, and both fail | Provider unavailable |
| Peer address | — | The accepted peer `VmId` equals the runtime id | Provider unavailable |

## Conformance

**Shared guest logic, on Linux CI:** GitHub's Linux runners expose KVM. A test harness, not a shipped provider, boots the kit under QEMU with virtio block, virtiofs and vsock devices. It runs the parts of the agent both providers share: guest init, the per-boot key, the handshake, stream acceptance, the tree view, every RFC 0006 tree case, and the relay. It does not test Hyper-V storage, Hyper-V sockets, Plan 9 over `fd`, or the `vz` console and entropy devices.

**Providers, live:** GitHub-hosted macOS runners offer no nested virtualization. Hyper-V on GitHub-hosted Windows runners is unconfirmed. Live `vz` and `hcs` tests therefore run on self-hosted runners labelled `axp-vz` and `axp-hcs`. Each live job runs the full instance validation of its provider and every case below. A release that ships a provider requires its live job to pass.

| Case | Expected |
| --- | --- |
| Create from a template, bind, `command` job `uname -r` | Prints the kit's kernel version |
| `environment.status` | Reports `env.kernel_isolation` and the other four `env.*` guarantees |
| Template without `disk_bytes`, or with an `image` that is not a store reference | Fails to load |
| Store image or kit file changed after it was stored | Next creation fails with `environment_start_failed` |
| Kit hash compiled into `axp` does not match the kit | Probe fails |
| Agent version differs from the runtime's | `failed`, `environment_agent_protocol` |
| Share with a link inside it pointing to a host file outside | The guest reads no host file through it |
| `vz`: share path swapped for a link after the runtime records its identity | The guest sees the original object. No host file is reached through the new link. |
| `hcs`: rename of a share directory or a directory above it during the environment | Windows refuses the rename |
| Share named by a case or short-name alias of the state root | `environment_path_reserved`. The identity check runs before the final-path comparison. |
| `vz`: overlapping grants whose shared prefix differs in Unicode normalization form | `environment_share_invalid`, `path_form` |
| Guest resets, and its agent reconnects within 30 seconds | `failed`, `environment_lost`. The VM is released. |
| Windows share given as a UNC path | `environment_share_invalid`, `path_form` |
| Share on a non-NTFS volume (`hcs`) | `environment_share_invalid`, `filesystem_unsupported` |
| Template with `shares_supported: false`, `fs.read` grant | `environment_backend_unavailable`, `share_identity_unsupported` |
| Tree reads a read share and writes a write share | Both succeed |
| Tree writes into a read share | `EROFS` |
| Agent remounts a read share read-write, then writes | The host refuses. The host file is unchanged. |
| Agent writes to the root disk device, after clearing the guest's read-only flag | `hcs`: the open fails with `EROFS`, a raw SCSI write through `SG_IO` fails, and the VHD is unchanged. `vz`: the write lands in the environment's clone. The store image is unchanged on both. |
| Two environments from one image at once | Both run |
| Host Unix socket in a share, tree connects | Fails |
| Tree opens an `AF_VSOCK` socket | `EPERM` |
| Tree lists `/dev` and `/sys` | `/dev` holds only the §7 nodes. `/sys` is empty. |
| Tree reads `/proc/cmdline` | Empty |
| Extra device configured in the hypervisor | `failed`, `environment_validation_failed`, `details.check: V1` |
| Tree writes past `disk_bytes` | `ENOSPC`. The host file does not grow past `disk_bytes` plus disk format metadata. |
| `rootfs: read-only` with an `fs.write` share | The share is writable. The root is read-only. `/tmp` writes succeed up to its cap. |
| Tree fills `/dev/shm`, or `/tmp` with `rootfs: read-only` | `ENOSPC` at the cap |
| Agent's `oom_score_adj` | `-1000`. A tree reads `0` in `/proc/self/oom_score_adj`. |
| Tree reads `/proc/version` and `/proc/modules` | The kit manifest's string. `/proc/modules` is absent. |
| V3 report | The agent is PID 1 of the guest |
| Tree runs `echo x > /dev/stdout` | Prints `x` |
| `hcs`: share granted as `C:\work\app` on a directory NTFS stores as `C:\Work\App` | Appears at `/c/work/app`, the case the client wrote |
| Share of a directory that contains the state root | `environment_path_reserved` |
| Seventeen shares | `environment_share_invalid`, `too_many` |
| Template with fractional `cpus`, `memory_bytes` under 512 MiB, `rootfs: read-only` with `disk_bytes`, or `allow_mutable_image` | Fails to load |
| Host-managed environment with an `fs.*` grant on a `shares_supported: false` template | Not started. The runtime logs the cause. |
| Guest console writes control bytes and floods output | The log holds no control bytes other than newline and tab. It grows at most 64 KiB per second. |
| Hypervisor stops the VM with no guest panic | `failed`, `environment_lost` at once |
| `adopt` called on a VM provider | Returns an error |
| Durable host restarts with a session-created VM environment | The environment ends `failed`. It is not adopted. |
| `getrandom` at boot | Returns within one second |
| Host sleeps, then resumes | The guest clock is within one second of the host's after the next heartbeat |
| Host sleeps for more than 60 seconds | The VM stays up. The environment stays `running`. |
| Tree forks past `pids` | `fork` fails with `EAGAIN` |
| Tree allocates past `memory.max` | The tree is killed. The agent survives. The environment stays `running`. |
| `net.connect(example.com)`, tree fetches through the proxy | Succeeds. A host the grants do not cover is denied by the proxy. |
| No `net.connect`, tree connects to `192.0.2.1:9` | `ENETUNREACH`. Reports `env.network_none`. |
| No `net.connect`, tree connects to `127.0.0.1:3128` | `ECONNREFUSED` |
| Control connection dropped with a job and a terminal running | The job ends `interrupted`. The terminal closes with `error`. A `job.start` before reconnect fails with `resource_unavailable`. |
| Two runtimes with one host id share a host-managed id | Only one runs it. The other reports it `failed` with `environment_adopt_failed`. |
| Kit whose `SHA256SUMS` matches `vm_kit_override_sha256` | `kit add --env-config` installs it. The probe passes. Every start logs a warning. |
| `axp env kit add` with a file that does not match `SHA256SUMS`, or a `SHA256SUMS` that matches neither the compiled nor the override hash | Fails. The store holds nothing new. |
| `hcs`: share given as an 8.3 short name | `environment_share_invalid`, `path_form` |
| Host process connects to the control port through `HV_GUID_LOOPBACK` (`hcs`) | Dropped before any byte |
| Control connection with a wrong MAC | Closed. The key never crosses vsock. |
| Stream with a forged MAC, a reused nonce, or for an unknown tree | Closed |
| Spawn whose stream never arrives | Spawn fails after 5 seconds. The tree is killed. |
| Fifth unauthenticated connection on the control port | Closed at once |
| Control connection that sends nothing for 5 seconds | Closed |
| Control connection dropped during a spawn with open streams | The spawn fails with `resource_unavailable`. The streams close. |
| No `net.connect`, guest connects to the egress port | Refused. No listener exists. |
| `vz` and `hcs` template reports | `survives_restart: false`. `shares_supported` as the probe found. |
| Host-managed id lock held by another runtime, then freed | The environment is recreated with a new generation |
| Share of the directory holding the `--env-config` file | `environment_path_reserved` |
| `vz`: share on an SMB or exFAT volume | `environment_share_invalid`, `filesystem_unsupported` |
| `hcs`: `fs.read(C:\Work)` with `fs.write(C:\work\app)` | `environment_share_invalid`, `path_form` |
| Host-managed id named `con` | Its lock file is created. It runs. |
| Console output past 1 MiB | The log rotates. At most two files exist. |
| Per-boot initramfs after the first authenticated connection | Removed |
| Unauthenticated control frame over 4 KiB | Closed |
| Stream connection with no pending spawn | Closed at once |
| Egress handshakes past `max_egress_handshakes` | Closed at accept. Past `max_egress_connections`, the proxy answers `egress_limit`. |
| Fifth environment in `creating` (default cap) | `resource_limit`, `max_environments_creating` |
| Six host-managed environments at startup, default cap | All start. At most four provider creation calls run at once. |
| Runtime crashes during creation, restarts | The next generation is higher than every earlier one |
| `hcs`: VM access entries after removal | None remain |
| AXP killed and not restarted | `hcs`: the compute system is gone at once. `vz`: the VM powers off within 90 seconds. |
| `hcs`: another process opens the console pipe before the runtime | Creation fails with `environment_start_failed`. The compute system is gone. |
| `hcs`: a second client opens a running environment's console pipe | `ERROR_PIPE_BUSY` |
| `hcs`: guest resets | Exit notification. `failed`, `environment_lost`. |
| `vz`: share whose subtree holds a mount point | `environment_share_invalid`, `mount_below` |
| `hcs`: shares of one environment over `max_grant_walk_objects` objects in total | `grant_unenforced`, `acl_too_many_objects`. No grant was made. |
| `hcs`: share holding a junction to an outside directory | The outside directory and its files carry no VM entry. |
| Control connection dropped, agent reconnects within 30 seconds | The environment stays `running`. Running trees were killed. |
| Write share of a directory holding the running `axp` executable | `environment_path_reserved` |
| Read share of that directory | Allowed |
| `oci`: share reaching the state root through a bind mount | `environment_path_reserved` |
| Share path with a symlink (`vz`) or reparse point (`hcs`) in a component | `environment_share_invalid`, `symlink` |
| `hcs`: share of a volume root | `environment_share_invalid`, `path_form` |
| Authenticated control frame over 1 MiB | Closed |
| Two VMs of 1 GiB each against `max_environment_memory_bytes_total` of 2.25 GiB | The second fails with `resource_limit` |
| First environment of a new id | Generation `1` |
| `hcs`: host process of any account connects to a Plan 9 share port, through any `VmId` | Refused |
| Emergency kit override set | Every start logs a warning |
| Writable disk attached at a different SCSI LUN order (`hcs`) | The agent formats and mounts the right disk |
| `oci` template report | `survives_restart: true`, `shares_supported: true` |
| AXP killed and restarted, host-managed environment | Recreated with a new generation. The old binding fails closed. |
| AXP killed and restarted | No VM, compute system, writable disk or state directory of the old process remains |
| Second runtime holds an environment's lock at startup | Its VM and state stay untouched |
| Guest kernel panics | `failed`, `environment_lost`, within the heartbeat window at most |

## Security implications

- **Boundary:** the hypervisor. An escape needs a vulnerability in Virtualization.framework or Hyper-V and its device emulation. The device set is small: block disks, file sharing, sockets, a console, and entropy on `vz`.
- **Host attack surface beyond the hypervisor:** a guest with root, after a kernel exploit, can also reach the runtime's control frame parser, the stream acceptance code, the egress relay and the RFC 0005 proxy, and the host file servers through shares. The runtime treats every guest byte as untrusted, caps frame sizes and connection counts (§6), and fuzzes the frame parser in CI.
- **Guest kernel:** AXP ships and pins it. The hypervisor opens only store files, or on `vz` a clone made from a store file's hashed handle, hashed at every creation, so swapping the kit's files changes nothing. No modules load after boot.
- **File servers:** virtiofs on macOS and Plan 9 on Windows run in host processes that Apple and Microsoft own. Their path handling is the share boundary. §14, the probe and conformance cases check link, swap and mount behaviour, and AXP refuses shares where pinning or the identity check cannot run.
- **Agent key:** delivered in the per-boot initramfs, never over vsock. A connection that reaches a port without the key cannot complete the handshake, so the peer check (§6) is a second line, not the only one. The key is on disk, owner-only, inside the per-boot initramfs until the first authenticated connection, then in memory only.
- **Entitlement:** the `vz` entitlement lets the `axp` binary create VMs. It grants no other authority.
- **`Hyper-V Administrators`:** members control every VM on the host, and the group is widely documented as a path to `SYSTEM`. Adding the AXP user to it is close to making that user an administrator. The other option, an elevated `axp`, runs the whole runtime with administrator authority, host-side jobs included. "The AXP user's authority" in this RFC then means administrator authority.
- **Console pipe denial of service on `hcs`:** the pipe's DACL lets any local account read it (§14). A process of any account that connects first takes the single instance, and that creation fails with `environment_start_failed`. Its pipe name is random, but other accounts can list pipe names. This gives denial of service only: the guest has written nothing before start.
- **Honest limits:** no adoption, so a host restart ends every session-created VM environment. AXP checks an image's hash and nothing else: an operator who builds an image from untrusted sources gets an untrusted root filesystem inside a strong boundary.

## Backward compatibility

- **Wire:** additive only. A new guarantee name, two template report fields, a `ServerPolicy` field, five error causes, a new `resource_limit` limit name, and no new method or error reason.
- **`oci`:** templates now report `survives_restart: true` and `shares_supported: true`. `max_environments_creating` can now fail an `oci` creation with `resource_limit`. A share that contains the runtime's state root, such as a share of the home directory, now fails with `environment_path_reserved`. So does a share of the directory holding the running `axp` executable, such as a workspace holding `target/debug/axp`, or of the directory holding a config or token file the runtime reads.
- **Older clients:** ignore `env.kernel_isolation`, `survives_restart` and `shares_supported`.
- **Embedders:** `ServerPolicy` gains `max_environments_creating`. An embedder that builds it with a struct literal stops compiling until it adds the field or uses `..Default::default()`.

## Alternatives considered

- **Podman machine or Docker Desktop on macOS and Windows:** containers inside one shared VM. Every environment shares one kernel, and the file sharing of those VMs fails the identity check (RFC 0006 §8.2).
- **WSL2 on Windows:** every WSL2 distribution runs in one shared VM with one kernel, and WSL interop exposes Windows files and executables to it by default. Isolating one environment from another is not possible there.
- **Apple's `container` tool:** runs each container in a lightweight VM, which matches this design. Its interfaces are a CLI and a Swift API, and its file sharing and vsock behaviour are its own. Building directly on Virtualization.framework keeps the device set and the guest kernel under AXP's control.
- **Windows Sandbox:** one instance at a time, configured per launch. It cannot run several environments.
- **Key over vsock on first connection:** RFC 0006's pattern. It trusts the transport alone, and leaves `hcs` with no defence if a later Windows build breaks the peer check. The per-boot initramfs needs no transport trust.
- **Key on the kernel command line:** trees can read it through `/proc/cmdline` on any mask error, and the hypervisor logs it on some platforms.
- **Plain share paths with periodic identity checks:** leaves a window of up to the check interval in which a swapped path is served. Rejected for shares.
- **Converting container images in AXP:** needs a layer applier and an erofs writer in Rust. Kept in Unresolved questions.
- **Adoption for `hcs`:** rejected. `ShouldTerminateOnLastHandleClosed` ends each compute system with its runtime, and one rule, never adopt, keeps both VM providers the same for clients.

## Unresolved questions

- **Image import:** whether AXP builds images from container images itself (`axp env image import`), instead of operators using `mkfs.erofs --tar`.
- **Linux KVM provider:** this RFC builds the guest kit and a QEMU test harness for CI. A shipped `kvm` provider on top of them gives Linux `env.kernel_isolation`.
- **Self-hosted runners:** who provides and maintains the `axp-vz` and `axp-hcs` runners.
- **Durable environments:** VM providers never adopt, so a restart ends every VM environment. Agent computers that outlive a restart need environment identity, generation, persistent storage and live process state kept apart. The generation counter is the start of that model.
- **Memory return:** whether guests return freed memory to the host (balloon device), which neither provider configures in this RFC.
