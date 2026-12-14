# AXP Guest Kit

Reproducible Linux guest kit builder for `axp` VM providers (`vz` and `hcs`), per RFC 0008 §3.

## Kernel series

- Minimum kernel version: `7.1` (`LANDLOCK_ACCESS_FS_RESOLVE_UNIX` support).
- Tracked series: newest kernel.org longterm series at `7.1` or later, or newest stable series until one exists.
- Security fixes in built kernel code trigger a new kit and patch release.

## Kernel config

Config fragments live in `guest-kit/config/kernel-x86_64.config` and `guest-kit/config/kernel-aarch64.config`.

### Built-in options

| Scope | Options |
| --- | --- |
| Both | `BLK_DEV_INITRD`, `BINFMT_ELF`, `BINFMT_SCRIPT`, `PROC_FS`, `SYSFS`, `EXT4_FS`, `EROFS_FS`, `OVERLAY_FS`, `TMPFS`, `DEVTMPFS`, `UNIX98_PTYS`, `DEVPTS_MULTIPLE_INSTANCES`, `CGROUPS`, `CGROUP_PIDS`, `MEMCG`, `CGROUP_SCHED`, `SECCOMP`, `SECCOMP_FILTER`, `SECURITY_LANDLOCK`, `LSM="landlock"`, `PID_NS`, `NAMESPACES`, `NET`, `INET`, `UNIX`, `VSOCKETS` |
| `vz` | `ARM_PSCI_FW` (`aarch64`), `ACPI` (`x86_64`), `VIRTIO_PCI`, `VIRTIO_BLK`, `FUSE_FS`, `VIRTIO_FS`, `VIRTIO_VSOCKETS`, `VIRTIO_CONSOLE`, `HW_RANDOM_VIRTIO` |
| `hcs` | `ACPI` (`x86_64`), `ARM_PSCI_FW` (`aarch64`), `HYPERV`, `HYPERV_STORAGE`, `BLK_DEV_SD`, `HYPERV_VSOCKETS`, `SERIAL_8250`, `SERIAL_8250_CONSOLE`, `NET_9P`, `9P_FS`, `NET_9P_FD`, `KALLSYMS` |

Each kernel builds both vsock transports, and Linux registers only one guest-to-host transport. On `hcs` the kernel command line holds `initcall_blacklist=virtio_vsock_init` so the Hyper-V transport registers. `initcall_blacklist` needs `KALLSYMS`. On `vz` the Hyper-V transport finds no VMBus and registers nothing.

### Excluded options

| Option | Purpose |
| --- | --- |
| `MODULES` | Block post-boot kernel module loading |
| `NETDEVICES` | Remove NIC drivers (keep loopback only) |
| `MAGIC_SYSRQ`, `DEVMEM`, `DEVKMEM`, `KEXEC`, `KEXEC_FILE` | Remove kernel debug and replacement interfaces |
| `BPF_SYSCALL`, `BPF_JIT`, `IO_URING`, `USERFAULTFD`, `USER_NS` | Reduce kernel syscall attack surface |
| `HYPERV_UTILS`, `HYPERV_BALLOON`, `HYPERV_NET` | Disable Hyper-V integration service drivers |

## Build and verify

```sh
SOURCE_DATE_EPOCH=1700000000 ./guest-kit/build-kit.sh \
  --arch x86_64 \
  --version 0.7.0 \
  --kernel-src /path/to/linux \
  --mke2fs /path/to/mke2fs.static \
  --verify-reproducible
```

- `build-kit.sh` packs `kernel`, `initramfs` (static musl `axp-env-agent` as `/init` and static `mke2fs`), `manifest.json`, and `SHA256SUMS`.
- `tar` runs with `--sort=name --mtime=@$SOURCE_DATE_EPOCH --owner=0 --group=0 --numeric-owner`.
- With `--kernel-src`, `build-kit.sh` writes the kernel's exact `/proc/version` line to `manifest.json`, read from the build's generated headers. The guest check V2 compares it byte for byte. A prebuilt `--kernel` needs `--kernel-version` and `--proc-version`.
- `--verify-reproducible` builds the kernel twice in separate build directories (with `--kernel-src`) and assembles the kit twice. It compares the kernel images, kit tars, `SHA256SUMS` and SBOMs with `cmp -s`, and fails on any difference.

## SBOM and GPL-2.0 sources

- `build-kit.sh` emits `axp-env-guest-<version>-<arch>.spdx.json` (SPDX 2.3) covering the kernel, kernel config hash, `axp-env-agent`, and `mke2fs`.
- `linux-kernel` and `mke2fs` are `GPL-2.0-only`.
- Releases publish exact pinned kernel and `e2fsprogs` source archives alongside the kit tar and kernel config.

## macOS entitlement

`guest-kit/entitlements/axp-vz.plist` grants `com.apple.security.virtualization` for `axp` `vz` builds:

```sh
codesign --force --entitlements guest-kit/entitlements/axp-vz.plist -s - target/release/axp
```
