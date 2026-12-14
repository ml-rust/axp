//! Linux VM guest `/init`, rootfs/share mounting, `AF_VSOCK` control & stream
//! relays, and clock/poweroff handling (RFC 0008 §6, §7, §8).

use std::ffi::CString;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axp_env_agent::protocol::{
    AGENT_BINARY_VERSION, AgentAuthResponse, AgentHello, CONTROL_PROTOCOL_VERSION,
    MAX_UNAUTH_FRAME_BYTES, RuntimeAuthMessage, StreamAuthFrame, StreamKind, StreamNonceSpec,
    VM_LOST_RUNTIME_POWEROFF_SECS, VSOCK_CONTROL_PORT, VSOCK_EGRESS_PORT, VSOCK_STREAM_PORT,
    VmBootConfig, VmDiskLocator, VmRootfsMode, VmShareTransport, compute_agent_mac,
    compute_stream_mac, hex_decode_32, hex_encode, read_frame_capped, verify_runtime_mac,
    write_frame,
};
use axp_sandbox::LINUX_PROXY_PORT;

use crate::agent::{
    AgentConfig, AgentTreeState, drain_pipe, install_sigchld_pipe, mark_non_stdio_cloexec,
    reap_zombies, run_control_loop, start_spawner_process_with_mode,
};

const BOOT_KEY_PATH: &str = "/axp-boot/key";
const BOOT_SEED_PATH: &str = "/axp-boot/seed";
const BOOT_CONFIG_PATH: &str = "/axp-boot/config";
const BOOT_DIR: &str = "/axp-boot";

const VMADDR_CID_HOST: u32 = 2;
const RNDADDENTROPY: libc::c_ulong = 0x4008_5203;
const EXT4_SUPER_MAGIC: u16 = 0xEF53;
const EXT4_MAGIC_OFFSET: usize = 1080;
const VM_RECONNECT_BACKOFF: Duration = Duration::from_secs(1);
const MAX_VM_PROXY_CONNECTIONS: usize = 64;

#[repr(C)]
struct RandPoolInfo {
    entropy_count: libc::c_int,
    buf_size: libc::c_int,
    buf: [u8; 32],
}

/// Boot-time secrets and configuration retained in memory by the VM guest agent.
pub struct VmBootState {
    pub key: [u8; 32],
    pub boot_id_hex: String,
    pub config: VmBootConfig,
    pub exe_fd: OwnedFd,
}

/// Parse `/axp-boot/key` accepting either 32 raw bytes or a 64-character hex string.
pub fn parse_boot_key(raw: &[u8]) -> io::Result<[u8; 32]> {
    if raw.len() == 32 {
        let mut key = [0u8; 32];
        key.copy_from_slice(raw);
        return Ok(key);
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid /axp-boot/key encoding"))?
        .trim();
    hex_decode_32(text).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Return `true` if `header` contains the ext4 superblock magic (`0xEF53` LE) at offset `1080`.
pub fn has_ext4_superblock_magic(header: &[u8]) -> bool {
    if header.len() < EXT4_MAGIC_OFFSET + 2 {
        return false;
    }
    u16::from_le_bytes([header[EXT4_MAGIC_OFFSET], header[EXT4_MAGIC_OFFSET + 1]])
        == EXT4_SUPER_MAGIC
}

/// Parse the SCSI LUN from a `/sys/block/<dev>/device` symlink target (`*:0:0:<lun>`).
pub fn parse_scsi_lun_from_device_link(target: &str) -> Option<u32> {
    let leaf = target.rsplit('/').find(|seg| !seg.is_empty())?;
    let mut parts = leaf.split(':');
    let _host = parts.next()?;
    let channel = parts.next()?;
    let target_id = parts.next()?;
    let lun_str = parts.next()?;
    if parts.next().is_some() || channel != "0" || target_id != "0" {
        return None;
    }
    lun_str.parse::<u32>().ok()
}

/// Locate a block device node (`/dev/<name>`) under `sys_block_dir` by `VmDiskLocator`.
pub fn find_block_device_in_sysfs(
    sys_block_dir: &Path,
    locator: &VmDiskLocator,
) -> io::Result<String> {
    let mut virtio_devs: Vec<String> = Vec::new();
    let mut any_virtio_serial = false;

    for entry in fs::read_dir(sys_block_dir)?.flatten() {
        let name = entry.file_name();
        let Some(dev_name) = name.to_str() else {
            continue;
        };
        let dev_path = entry.path();
        if dev_name.starts_with("vd") {
            virtio_devs.push(dev_name.to_string());
            if dev_path.join("serial").exists() {
                any_virtio_serial = true;
            }
        }
        match locator {
            VmDiskLocator::VirtioSerial(expected_serial) => {
                let serial_path = dev_path.join("serial");
                if let Ok(serial) = fs::read_to_string(serial_path)
                    && serial.trim() == expected_serial
                {
                    return Ok(format!("/dev/{dev_name}"));
                }
            }
            VmDiskLocator::VirtioIndex(_) => {}
            VmDiskLocator::ScsiLun(expected_lun) => {
                let device_link = dev_path.join("device");
                if let Ok(target) = fs::read_link(device_link)
                    && let Some(lun) = parse_scsi_lun_from_device_link(&target.to_string_lossy())
                    && lun == *expected_lun
                {
                    return Ok(format!("/dev/{dev_name}"));
                }
            }
        }
    }

    virtio_devs.sort();
    match locator {
        VmDiskLocator::VirtioIndex(idx) => {
            if let Some(dev_name) = virtio_devs.get(*idx) {
                return Ok(format!("/dev/{dev_name}"));
            }
        }
        VmDiskLocator::VirtioSerial(expected_serial) if !any_virtio_serial => {
            // macOS 13 Virtualization.framework lacks `setBlockDeviceIdentifier:`;
            // fall back deterministically to `vda` for root and `vdb` for data.
            let fallback = match expected_serial.as_str() {
                "axp-root" => Some("vda"),
                "axp-data" => Some("vdb"),
                _ => None,
            };
            if let Some(dev_name) = fallback
                && virtio_devs.iter().any(|d| d == dev_name)
            {
                return Ok(format!("/dev/{dev_name}"));
            }
        }
        _ => {}
    }

    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("block device not found for locator {locator:?}"),
    ))
}

/// Connect an `AF_VSOCK` stream socket to `(cid, port)`.
pub fn connect_vsock(cid: u32, port: u32) -> io::Result<OwnedFd> {
    // SAFETY: creating an `AF_VSOCK` stream socket with `SOCK_CLOEXEC`.
    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is newly created and owned here.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    // SAFETY: `libc::sockaddr_vm` is POD where zeroed bytes are valid.
    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    addr.svm_cid = cid;
    addr.svm_port = port;

    // SAFETY: `owned` is an open socket and `addr` is an initialized `sockaddr_vm`.
    let rc = unsafe {
        libc::connect(
            owned.as_raw_fd(),
            (&raw const addr).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(owned)
}

/// Adjust the guest wall clock via `clock_settime(CLOCK_REALTIME)` when `|drift| > 1s`.
pub fn sync_clock_if_drifted(utc_millis: u64) {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is a valid writable `timespec`.
    if unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &raw mut now) } != 0 {
        return;
    }
    let guest_millis = (now.tv_sec as i128) * 1000 + (now.tv_nsec as i128) / 1_000_000;
    let host_millis = utc_millis as i128;
    if (host_millis - guest_millis).abs() <= 1000 {
        return;
    }

    let target = libc::timespec {
        tv_sec: (utc_millis / 1000) as _,
        tv_nsec: ((utc_millis % 1000) * 1_000_000) as libc::c_long,
    };
    // SAFETY: `target` is a valid initialized `timespec`.
    let _ = unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &raw const target) };
}

/// Flush filesystems and power off the VM guest.
pub fn sync_and_poweroff() -> ! {
    // SAFETY: `sync()` and `reboot(RB_POWER_OFF)` are standard Linux shutdown syscalls.
    unsafe {
        libc::sync();
        libc::reboot(libc::RB_POWER_OFF);
    }
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}

/// Write `msg` to the kernel log at error level.
///
/// PID 1 exiting panics the guest kernel. The `hcs` compute system crash report carries
/// the kernel log and not the console output, so a fatal guest error is written here as
/// well as to stderr.
pub fn write_kmsg(msg: &str) {
    if let Ok(mut kmsg) = fs::OpenOptions::new().write(true).open("/dev/kmsg") {
        let _ = kmsg.write_all(format!("<3>{msg}\n").as_bytes());
    }
}

/// Prefix an I/O error with the boot step that failed, keeping its kind.
///
/// The guest prints a fatal error to its console and kernel log, and an OS error alone,
/// such as `os error 2`, does not say which file or mount failed.
fn ctx(what: impl std::fmt::Display) -> impl FnOnce(io::Error) -> io::Error {
    move |e| io::Error::new(e.kind(), format!("{what}: {e}"))
}

/// Execute the RFC 0008 §7 guest `/init` boot sequence.
pub fn boot_guest() -> io::Result<VmBootState> {
    // Step 1: Read `/axp-boot/{key,seed,config}` into memory and remove them immediately.
    let key_raw = fs::read(BOOT_KEY_PATH).map_err(ctx(format!("read {BOOT_KEY_PATH}")))?;
    let key = parse_boot_key(&key_raw)?;
    let seed_raw = fs::read(BOOT_SEED_PATH).map_err(ctx(format!("read {BOOT_SEED_PATH}")))?;
    if seed_raw.len() != 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected 32-byte /axp-boot/seed, got {}", seed_raw.len()),
        ));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&seed_raw);
    let config_raw = fs::read(BOOT_CONFIG_PATH).map_err(ctx(format!("read {BOOT_CONFIG_PATH}")))?;
    let config: VmBootConfig = serde_json::from_slice(&config_raw).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("parse {BOOT_CONFIG_PATH}: {e}"),
        )
    })?;

    let _ = fs::remove_file(BOOT_KEY_PATH);
    let _ = fs::remove_file(BOOT_SEED_PATH);
    let _ = fs::remove_file(BOOT_CONFIG_PATH);
    let _ = fs::remove_dir(BOOT_DIR);

    let mut boot_id = [0u8; 16];
    getrandom::getrandom(&mut boot_id)
        .map_err(|e| io::Error::other(format!("getrandom boot_id failed: {e}")))?;
    let boot_id_hex = hex_encode(&boot_id);

    // Step 2: Mount `/proc`, `/sys`, `/dev` (devtmpfs), `/sys/fs/cgroup` (cgroup2).
    mount_fs(
        "proc",
        "/proc",
        "proc",
        libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
        None,
    )?;
    mount_fs(
        "sysfs",
        "/sys",
        "sysfs",
        libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
        None,
    )?;
    mount_fs("devtmpfs", "/dev", "devtmpfs", libc::MS_NOSUID, None)?;
    mount_fs(
        "cgroup2",
        "/sys/fs/cgroup",
        "cgroup2",
        libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
        None,
    )?;

    add_entropy(&seed).map_err(ctx("seed /dev/random"))?;
    bring_lo_up().map_err(ctx("bring up lo"))?;

    // Step 3 & 4: Locate root & writable disks; format writable disk if no ext4 superblock.
    let sys_block = Path::new("/sys/block");
    let root_dev = find_block_device_in_sysfs(sys_block, &config.root_disk)
        .map_err(ctx(format!("find root disk {:?}", config.root_disk)))?;

    if config.rootfs == VmRootfsMode::Writable {
        let writable_loc = config.writable_disk.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "writable rootfs requires writable_disk in boot config",
            )
        })?;
        let rw_dev = find_block_device_in_sysfs(sys_block, writable_loc)
            .map_err(ctx(format!("find writable disk {writable_loc:?}")))?;
        ensure_ext4_formatted(&rw_dev).map_err(ctx(format!("format {rw_dev}")))?;

        // Step 5 (writable): mount root RO, writable RW, overlay at /newroot.
        mount_root_ro(&root_dev, "/mnt/ro")?;
        mount_fs(&rw_dev, "/mnt/rw", "ext4", 0, None)?;
        create_dir("/mnt/rw/upper")?;
        create_dir("/mnt/rw/work")?;
        mount_fs(
            "overlay",
            "/newroot",
            "overlay",
            0,
            Some("lowerdir=/mnt/ro,upperdir=/mnt/rw/upper,workdir=/mnt/rw/work"),
        )?;
    } else {
        // Step 5 (read-only): mount root RO, 1 MiB tmpfs upper/work, overlay at /newroot.
        mount_root_ro(&root_dev, "/mnt/ro")?;
        mount_fs(
            "tmpfs",
            "/mnt/rw",
            "tmpfs",
            libc::MS_NOSUID | libc::MS_NODEV,
            Some("size=1m"),
        )?;
        create_dir("/mnt/rw/upper")?;
        create_dir("/mnt/rw/work")?;
        mount_fs(
            "overlay",
            "/newroot",
            "overlay",
            0,
            Some("lowerdir=/mnt/ro,upperdir=/mnt/rw/upper,workdir=/mnt/rw/work"),
        )?;
    }

    // Step 6: Mount shares under `/newroot` and tmpfs dirs for read-only mode.
    for share in &config.shares {
        mount_vm_share(share).map_err(ctx(format!("mount share {}", share.guest_path)))?;
    }

    if config.rootfs == VmRootfsMode::ReadOnly {
        let tmpfs_bytes = (config.memory_bytes / 10).max(1024 * 1024);
        let tmpfs_opts = format!("size={tmpfs_bytes}");
        for rel in ["tmp", "run", "var/tmp"] {
            let target = format!("/newroot/{rel}");
            mount_fs(
                "tmpfs",
                &target,
                "tmpfs",
                libc::MS_NOSUID | libc::MS_NODEV,
                Some(&tmpfs_opts),
            )?;
        }
        remount_ro("/newroot").map_err(ctx("remount /newroot read-only"))?;
    }

    // Step 7: Keep own binary open across `switch_root`.
    let exe_fd = open_self_exe().map_err(ctx("open /proc/self/exe"))?;
    switch_root("/newroot").map_err(ctx("switch root to /newroot"))?;

    // Step 8: Configure cgroup v2 `/sys/fs/cgroup/axp-trees` and `oom_score_adj = -1000`.
    configure_vm_cgroup(config.pids, config.memory_bytes)
        .map_err(ctx("configure cgroup /sys/fs/cgroup/axp-trees"))?;
    let _ = fs::write("/proc/self/oom_score_adj", b"-1000");

    Ok(VmBootState {
        key,
        boot_id_hex,
        config,
        exe_fd,
    })
}

fn mount_fs(
    source: &str,
    target: &str,
    fstype: &str,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> io::Result<()> {
    mount_fs_inner(source, target, fstype, flags, data)
        .map_err(ctx(format!("mount {fstype} {source} on {target}")))
}

fn create_dir(path: &str) -> io::Result<()> {
    fs::create_dir_all(path).map_err(ctx(format!("create {path}")))
}

fn mount_fs_inner(
    source: &str,
    target: &str,
    fstype: &str,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> io::Result<()> {
    fs::create_dir_all(target)?;
    let c_src = CString::new(source).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let c_tgt = CString::new(target).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let c_fs = CString::new(fstype).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let c_data = data
        .map(CString::new)
        .transpose()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let data_ptr = c_data
        .as_ref()
        .map_or(std::ptr::null(), |s| s.as_ptr().cast::<libc::c_void>());

    // SAFETY: `c_src`, `c_tgt`, `c_fs`, and optional `c_data` are NUL-terminated C strings.
    if unsafe {
        libc::mount(
            c_src.as_ptr(),
            c_tgt.as_ptr(),
            c_fs.as_ptr(),
            flags,
            data_ptr,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn remount_ro(target: &str) -> io::Result<()> {
    let c_tgt = CString::new(target).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: `c_tgt` is NUL-terminated and remounts the mount point read-only.
    if unsafe {
        libc::mount(
            std::ptr::null(),
            c_tgt.as_ptr(),
            std::ptr::null(),
            libc::MS_REMOUNT | libc::MS_RDONLY,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn mount_root_ro(root_dev: &str, target: &str) -> io::Result<()> {
    if mount_fs(root_dev, target, "erofs", libc::MS_RDONLY, None).is_ok() {
        return Ok(());
    }
    mount_fs(root_dev, target, "ext4", libc::MS_RDONLY, Some("noload"))
}

fn mount_vm_share(share: &axp_env_agent::protocol::VmShareMount) -> io::Result<()> {
    let rel = share.guest_path.trim_start_matches('/');
    let target = if rel.is_empty() {
        "/newroot".to_string()
    } else {
        format!("/newroot/{rel}")
    };
    let mut flags = libc::MS_NODEV | libc::MS_NOSUID;
    if share.read_only {
        flags |= libc::MS_RDONLY;
    }

    match &share.transport {
        VmShareTransport::VirtioFs { tag } => mount_fs(tag, &target, "virtiofs", flags, None),
        VmShareTransport::Plan9Vsock { port, aname } => {
            let sock = connect_vsock(VMADDR_CID_HOST, *port).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("connect Plan 9 share port {port:#x} for {target}: {e}"),
                )
            })?;
            let opts = plan9_mount_options(sock.as_raw_fd(), aname)?;
            mount_fs("axp9p", &target, "9p", flags, Some(&opts))
        }
    }
}

/// Build `9p` mount data for an HCS Plan 9 share on connected socket `fd`.
///
/// `aname` comes from the boot config and lands inside comma-separated mount data, so
/// only `[A-Za-z0-9._-]` is accepted.
pub fn plan9_mount_options(fd: RawFd, aname: &str) -> io::Result<String> {
    if aname.is_empty()
        || !aname
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Plan 9 share aname `{aname}` must be non-empty [A-Za-z0-9._-]"),
        ));
    }
    Ok(format!(
        "trans=fd,rfdno={fd},wfdno={fd},version=9p2000.L,cache=none,aname={aname}"
    ))
}

fn add_entropy(seed: &[u8; 32]) -> io::Result<()> {
    let c_path = c"/dev/random";
    // SAFETY: static NUL-terminated path.
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is newly opened and owned here.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let info = RandPoolInfo {
        entropy_count: 256,
        buf_size: 32,
        buf: *seed,
    };
    // SAFETY: `RNDADDENTROPY` expects a pointer to `RandPoolInfo`.
    if unsafe { libc::ioctl(owned.as_raw_fd(), RNDADDENTROPY as _, &raw const info) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn bring_lo_up() -> io::Result<()> {
    // SAFETY: creating an `AF_INET` `SOCK_DGRAM` socket for `SIOCSIFFLAGS`.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is newly created and owned here.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    // SAFETY: `libc::ifreq` is POD where zeroed bytes are valid.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    ifr.ifr_name[0] = b'l' as libc::c_char;
    ifr.ifr_name[1] = b'o' as libc::c_char;

    // SAFETY: `SIOCGIFFLAGS` reads flags for `lo`.
    if unsafe { libc::ioctl(owned.as_raw_fd(), libc::SIOCGIFFLAGS as _, &raw mut ifr) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `ifr_ifru.ifru_flags` is initialized by `SIOCGIFFLAGS`.
    unsafe {
        ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    }
    // SAFETY: `SIOCSIFFLAGS` applies `IFF_UP | IFF_RUNNING` to `lo`.
    if unsafe { libc::ioctl(owned.as_raw_fd(), libc::SIOCSIFFLAGS as _, &raw const ifr) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn ensure_ext4_formatted(dev_path: &str) -> io::Result<()> {
    let mut f = fs::File::open(dev_path)?;
    let mut header = vec![0u8; EXT4_MAGIC_OFFSET + 2];
    if f.read_exact(&mut header).is_ok() && has_ext4_superblock_magic(&header) {
        return Ok(());
    }
    drop(f);

    let mke2fs = ["/sbin/mke2fs", "/bin/mke2fs", "/mke2fs"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "mke2fs binary not found"))?;

    let status = Command::new(mke2fs)
        .args(["-t", "ext4", "-F", dev_path])
        .status()?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "{mke2fs} -t ext4 -F {dev_path} failed with {status}"
        )));
    }
    Ok(())
}

fn open_self_exe() -> io::Result<OwnedFd> {
    let exe = c"/proc/self/exe";
    // SAFETY: static NUL-terminated path.
    let fd = unsafe { libc::open(exe.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is newly opened and owned here.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn switch_root(newroot: &str) -> io::Result<()> {
    for sub in ["proc", "sys", "dev"] {
        let src = format!("/{sub}");
        let dst = format!("{newroot}/{sub}");
        fs::create_dir_all(&dst)?;
        let c_src =
            CString::new(src).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let c_dst =
            CString::new(dst).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        // SAFETY: moving mount point from initramfs into `newroot`.
        if unsafe {
            libc::mount(
                c_src.as_ptr(),
                c_dst.as_ptr(),
                std::ptr::null(),
                libc::MS_MOVE,
                std::ptr::null(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
    }

    let c_newroot =
        CString::new(newroot).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let c_dot = c".";
    let c_slash = c"/";
    // SAFETY: standard `switch_root` sequence (`chdir`, `MS_MOVE`, `chroot`, `chdir`).
    unsafe {
        if libc::chdir(c_newroot.as_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::mount(
            c_dot.as_ptr(),
            c_slash.as_ptr(),
            std::ptr::null(),
            libc::MS_MOVE,
            std::ptr::null(),
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
        if libc::chroot(c_dot.as_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::chdir(c_slash.as_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn configure_vm_cgroup(pids: u32, memory_bytes: u64) -> io::Result<()> {
    let _ = fs::write("/sys/fs/cgroup/cgroup.subtree_control", b"+pids +memory");
    let tree_cg = "/sys/fs/cgroup/axp-trees";
    fs::create_dir_all(tree_cg)?;
    fs::write(format!("{tree_cg}/pids.max"), pids.to_string().as_bytes())?;
    let mem_limit = memory_bytes.saturating_sub(256 * 1024 * 1024);
    fs::write(
        format!("{tree_cg}/memory.max"),
        mem_limit.to_string().as_bytes(),
    )?;
    Ok(())
}

/// Authenticate a VM control vsock connection using the in-memory boot key.
pub fn authenticate_vm_vsock(fd: OwnedFd, state: &VmBootState) -> io::Result<OwnedFd> {
    // SAFETY: borrowing `fd` as a `File` for framed I/O; `std::mem::forget(sock)` preserves ownership in `fd`.
    let mut sock = unsafe { fs::File::from_raw_fd(fd.as_raw_fd()) };
    let res = (|| -> io::Result<()> {
        let hello = AgentHello {
            version: CONTROL_PROTOCOL_VERSION,
            environment_id: state.config.environment_id.clone(),
            generation: state.config.generation,
            boot_id_hex: Some(state.boot_id_hex.clone()),
            agent_version: Some(AGENT_BINARY_VERSION.to_string()),
        };
        write_frame(&mut sock, &hello)?;

        let auth_msg: RuntimeAuthMessage = read_frame_capped(&mut sock, MAX_UNAUTH_FRAME_BYTES)?;
        match auth_msg {
            RuntimeAuthMessage::AuthChallenge { nonce_r_hex } => {
                let nonce_r = hex_decode_32(&nonce_r_hex)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                let mut nonce_a = [0u8; 32];
                getrandom::getrandom(&mut nonce_a)
                    .map_err(|e| io::Error::other(format!("getrandom failed: {e}")))?;

                let agent_mac = compute_agent_mac(
                    &state.key,
                    &state.config.environment_id,
                    state.config.generation,
                    &nonce_r,
                    &nonce_a,
                );
                let resp = AgentAuthResponse {
                    nonce_a_hex: hex_encode(&nonce_a),
                    mac_hex: hex_encode(&agent_mac),
                };
                write_frame(&mut sock, &resp)?;

                let ok_msg: RuntimeAuthMessage =
                    read_frame_capped(&mut sock, MAX_UNAUTH_FRAME_BYTES)?;
                match ok_msg {
                    RuntimeAuthMessage::AuthOk {
                        mac_hex,
                        utc_millis,
                    } => {
                        let runtime_mac = hex_decode_32(&mac_hex)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                        if !verify_runtime_mac(
                            &state.key,
                            &state.config.environment_id,
                            state.config.generation,
                            &nonce_a,
                            &nonce_r,
                            &runtime_mac,
                        ) {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "runtime HMAC verification failed",
                            ));
                        }
                        if let Some(ms) = utc_millis {
                            sync_clock_if_drifted(ms);
                        }
                        Ok(())
                    }
                    _ => Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "expected AuthOk after AgentAuthResponse",
                    )),
                }
            }
            RuntimeAuthMessage::ProvisionKey { .. } => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "ProvisionKey is forbidden in VM mode",
            )),
            RuntimeAuthMessage::AuthOk { .. } => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected AuthOk before AuthChallenge",
            )),
        }
    })();

    // Prevent `File` from closing `fd`; ownership remains with `fd: OwnedFd`.
    std::mem::forget(sock);
    res?;
    Ok(fd)
}

/// Spawn vsock stream relay threads for a newly spawned tree in VM mode.
pub fn spawn_vm_stream_relays(
    state: &VmBootState,
    tree_id: &str,
    tty: bool,
    runtime_fds: Vec<OwnedFd>,
) -> io::Result<Vec<StreamNonceSpec>> {
    let mut specs = Vec::new();
    if tty {
        let Some(master_fd) = runtime_fds.into_iter().next() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing PTY master fd",
            ));
        };
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce)
            .map_err(|e| io::Error::other(format!("getrandom stream nonce failed: {e}")))?;
        let spec = StreamNonceSpec {
            kind: StreamKind::Pty,
            nonce_hex: hex_encode(&nonce),
        };
        specs.push(spec);
        spawn_stream_thread(state, tree_id, StreamKind::Pty, nonce, master_fd)?;
        return Ok(specs);
    }

    let kinds = [StreamKind::Stdout, StreamKind::Stderr, StreamKind::Stdin];
    for (kind, fd) in kinds.into_iter().zip(runtime_fds) {
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce)
            .map_err(|e| io::Error::other(format!("getrandom stream nonce failed: {e}")))?;
        specs.push(StreamNonceSpec {
            kind,
            nonce_hex: hex_encode(&nonce),
        });
        spawn_stream_thread(state, tree_id, kind, nonce, fd)?;
    }

    Ok(specs)
}

fn spawn_stream_thread(
    state: &VmBootState,
    tree_id: &str,
    kind: StreamKind,
    nonce: [u8; 16],
    local_fd: OwnedFd,
) -> io::Result<()> {
    let key = state.key;
    let env_id = state.config.environment_id.clone();
    let generation = state.config.generation;
    let tree_id_owned = tree_id.to_string();

    std::thread::Builder::new()
        .name(format!("axp-vm-stream-{}", kind.as_str()))
        .spawn(move || {
            let Ok(vsock_fd) = connect_vsock(VMADDR_CID_HOST, VSOCK_STREAM_PORT) else {
                return;
            };
            let mac = compute_stream_mac(&key, &env_id, generation, &tree_id_owned, kind, &nonce);
            let auth = StreamAuthFrame {
                tree_id: tree_id_owned,
                kind,
                nonce_hex: hex_encode(&nonce),
                mac_hex: hex_encode(&mac),
            };

            // SAFETY: borrowing `vsock_fd` as a `File` to write `StreamAuthFrame`; `forget` retains ownership.
            let mut vsock_file = unsafe { fs::File::from_raw_fd(vsock_fd.as_raw_fd()) };
            let write_res = write_frame(&mut vsock_file, &auth);
            std::mem::forget(vsock_file);
            if write_res.is_err() {
                return;
            }

            match kind {
                StreamKind::Stdout | StreamKind::Stderr => {
                    let mut src = fs::File::from(local_fd);
                    let mut dst = fs::File::from(vsock_fd);
                    let _ = io::copy(&mut src, &mut dst);
                    // SAFETY: `dst` is an open `AF_VSOCK` stream socket.
                    let _ = unsafe { libc::shutdown(dst.as_raw_fd(), libc::SHUT_WR) };
                }
                StreamKind::Stdin => {
                    let mut src = fs::File::from(vsock_fd);
                    let mut dst = fs::File::from(local_fd);
                    let _ = io::copy(&mut src, &mut dst);
                }
                StreamKind::Pty => {
                    let Ok(vsock_dup) = dup_fd(&vsock_fd) else {
                        return;
                    };
                    let Ok(pty_dup) = dup_fd(&local_fd) else {
                        return;
                    };
                    let t_in = std::thread::spawn(move || {
                        let mut src = fs::File::from(vsock_dup);
                        let mut dst = fs::File::from(pty_dup);
                        let _ = io::copy(&mut src, &mut dst);
                    });
                    let mut src = fs::File::from(local_fd);
                    let mut dst = fs::File::from(vsock_fd);
                    let _ = io::copy(&mut src, &mut dst);
                    // SAFETY: `dst` is an open `AF_VSOCK` stream socket.
                    let _ = unsafe { libc::shutdown(dst.as_raw_fd(), libc::SHUT_WR) };
                    let _ = t_in.join();
                }
            }
        })?;
    Ok(())
}

fn dup_fd(fd: &OwnedFd) -> io::Result<OwnedFd> {
    // SAFETY: `F_DUPFD_CLOEXEC` duplicates an open fd onto `>= 3` with `FD_CLOEXEC`.
    let duped = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if duped < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `duped` is a newly created descriptor owned here.
    Ok(unsafe { OwnedFd::from_raw_fd(duped) })
}

struct VmProxyGuard(Arc<AtomicUsize>);

impl Drop for VmProxyGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_vm_proxy_slot(active: &AtomicUsize) -> bool {
    let mut current = active.load(Ordering::Acquire);
    loop {
        if current >= MAX_VM_PROXY_CONNECTIONS {
            return false;
        }
        match active.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
}

/// Listen on `127.0.0.1:3128` and relay TCP connections to `VSOCK_EGRESS_PORT`.
pub fn run_vm_egress_relay() {
    let listener = match TcpListener::bind(("127.0.0.1", LINUX_PROXY_PORT)) {
        Ok(l) => l,
        Err(_) => return,
    };
    let active = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let Ok(tcp) = conn else {
            continue;
        };
        if !try_acquire_vm_proxy_slot(&active) {
            drop(tcp);
            continue;
        }
        let guard = VmProxyGuard(Arc::clone(&active));
        let _ = std::thread::Builder::new()
            .name("axp-vm-proxy".to_string())
            .spawn(move || {
                let _guard = guard;
                relay_tcp_to_vsock(tcp);
            });
    }
}

fn relay_tcp_to_vsock(mut tcp_in: TcpStream) {
    let Ok(vsock_fd) = connect_vsock(VMADDR_CID_HOST, VSOCK_EGRESS_PORT) else {
        let _ = tcp_in.shutdown(Shutdown::Both);
        return;
    };
    let Ok(vsock_dup) = dup_fd(&vsock_fd) else {
        let _ = tcp_in.shutdown(Shutdown::Both);
        return;
    };
    let Ok(mut tcp_out) = tcp_in.try_clone() else {
        let _ = tcp_in.shutdown(Shutdown::Both);
        return;
    };

    let t1 = std::thread::spawn(move || {
        let mut vsock_out = fs::File::from(vsock_fd);
        let _ = io::copy(&mut tcp_in, &mut vsock_out);
        let _ = tcp_in.shutdown(Shutdown::Both);
        // SAFETY: `vsock_out` is an open `AF_VSOCK` stream socket.
        let _ = unsafe { libc::shutdown(vsock_out.as_raw_fd(), libc::SHUT_WR) };
    });
    let mut vsock_in = fs::File::from(vsock_dup);
    let _ = io::copy(&mut vsock_in, &mut tcp_out);
    let _ = tcp_out.shutdown(Shutdown::Both);
    let _ = t1.join();
}

/// Entrypoint for the Linux VM PID-1 agent (`--platform vm` or `/axp-boot/config`).
pub fn run_vm_agent() -> io::Result<()> {
    let state = boot_guest()?;
    mark_non_stdio_cloexec()?;

    let sigchld_r = install_sigchld_pipe()?;
    let (spawner_fd, spawner_pid) =
        start_spawner_process_with_mode(true, state.config.memory_bytes)?;

    if state.config.has_egress {
        std::thread::Builder::new()
            .name("axp-vm-proxy-relay".to_string())
            .spawn(run_vm_egress_relay)?;
    }

    let config = AgentConfig {
        environment_id: state.config.environment_id.clone(),
        generation: state.config.generation,
        control_sock: String::new(),
        egress_sock: String::new(),
        self_exe: format!("/proc/self/fd/{}", state.exe_fd.as_raw_fd()),
        vm_mode: true,
        vm_bus: Some(state.config.bus),
    };

    let mut last_authed_at = Instant::now();
    let mut tree_state = AgentTreeState::new();
    loop {
        reap_zombies(spawner_pid);
        drain_pipe(sigchld_r.as_raw_fd());

        if last_authed_at.elapsed() >= Duration::from_secs(VM_LOST_RUNTIME_POWEROFF_SECS) {
            sync_and_poweroff();
        }

        let stream = match connect_vsock(VMADDR_CID_HOST, VSOCK_CONTROL_PORT) {
            Ok(s) => s,
            Err(_) => {
                std::thread::sleep(VM_RECONNECT_BACKOFF);
                continue;
            }
        };

        match authenticate_vm_vsock(stream, &state) {
            Ok(authed_fd) => {
                run_control_loop(
                    authed_fd.as_raw_fd(),
                    &config,
                    Some(&state),
                    spawner_fd.as_raw_fd(),
                    spawner_pid,
                    sigchld_r.as_raw_fd(),
                    &mut tree_state,
                );
                drop(authed_fd);
                last_authed_at = Instant::now();
            }
            Err(_) => {
                std::thread::sleep(VM_RECONNECT_BACKOFF);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan9_mount_options_carry_aname_and_refuse_injection() {
        assert_eq!(
            plan9_mount_options(7, "axp-share-1").unwrap(),
            "trans=fd,rfdno=7,wfdno=7,version=9p2000.L,cache=none,aname=axp-share-1"
        );
        for bad in ["", "a,b", "a b", "a=b", "../x", "x\0"] {
            assert!(plan9_mount_options(7, bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn ext4_superblock_magic_detection() {
        let mut buf = vec![0u8; EXT4_MAGIC_OFFSET + 2];
        assert!(!has_ext4_superblock_magic(&buf));
        assert!(!has_ext4_superblock_magic(&buf[..EXT4_MAGIC_OFFSET]));

        buf[EXT4_MAGIC_OFFSET] = 0x53;
        buf[EXT4_MAGIC_OFFSET + 1] = 0xEF;
        assert!(has_ext4_superblock_magic(&buf));

        buf[EXT4_MAGIC_OFFSET] = 0xEF;
        buf[EXT4_MAGIC_OFFSET + 1] = 0x53;
        assert!(!has_ext4_superblock_magic(&buf));
    }

    #[test]
    fn scsi_lun_and_virtio_serial_sysfs_parsing() {
        assert_eq!(
            parse_scsi_lun_from_device_link("../../devices/LNXSYSTM:00/0:0:0:1"),
            Some(1)
        );
        assert_eq!(parse_scsi_lun_from_device_link("0:0:0:0"), Some(0));
        assert_eq!(parse_scsi_lun_from_device_link("0:0:1:0"), None);
        assert_eq!(parse_scsi_lun_from_device_link("invalid"), None);

        let dir = std::env::temp_dir().join(format!("axp-vm-sysfs-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let vda = dir.join("vda");
        fs::create_dir_all(&vda).unwrap();
        fs::write(vda.join("serial"), "axp-root\n").unwrap();

        let found =
            find_block_device_in_sysfs(&dir, &VmDiskLocator::VirtioSerial("axp-root".to_string()))
                .expect("find virtio serial");
        assert_eq!(found, "/dev/vda");

        let sdb = dir.join("sdb");
        fs::create_dir_all(&sdb).unwrap();
        std::os::unix::fs::symlink("../../devices/vmbus/0:0:0:3", sdb.join("device")).unwrap();
        let found_scsi =
            find_block_device_in_sysfs(&dir, &VmDiskLocator::ScsiLun(3)).expect("find lun");
        assert_eq!(found_scsi, "/dev/sdb");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn find_block_device_virtio_index_and_macos13_fallback() {
        let dir =
            std::env::temp_dir().join(format!("axp-vm-sysfs-fallback-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("vda")).unwrap();
        fs::create_dir_all(dir.join("vdb")).unwrap();

        assert_eq!(
            find_block_device_in_sysfs(&dir, &VmDiskLocator::VirtioIndex(0)).unwrap(),
            "/dev/vda"
        );
        assert_eq!(
            find_block_device_in_sysfs(&dir, &VmDiskLocator::VirtioIndex(1)).unwrap(),
            "/dev/vdb"
        );
        assert_eq!(
            find_block_device_in_sysfs(&dir, &VmDiskLocator::VirtioSerial("axp-root".to_string()))
                .unwrap(),
            "/dev/vda"
        );
        assert_eq!(
            find_block_device_in_sysfs(&dir, &VmDiskLocator::VirtioSerial("axp-data".to_string()))
                .unwrap(),
            "/dev/vdb"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn boot_key_parsing_raw_and_hex() {
        let raw = [0x22u8; 32];
        assert_eq!(parse_boot_key(&raw).unwrap(), raw);
        let hex = format!("{}\n", hex_encode(&raw));
        assert_eq!(parse_boot_key(hex.as_bytes()).unwrap(), raw);
        assert!(parse_boot_key(b"too_short").is_err());
    }
}
