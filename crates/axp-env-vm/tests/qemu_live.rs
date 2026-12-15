//! Live Linux QEMU/KVM (`vhost-vsock`) VM boot and control conformance test (RFC 0008).
//!
//! Compiles on all platforms; executes the real QEMU VM boot on Linux when
//! `AXP_VM_QEMU_REQUIRED=1` or `AXP_VM_QEMU_KERNEL` is set. It boots one VM with a
//! read-only rootfs, then one with a writable rootfs. The writable case puts a static
//! `mke2fs` in the initramfs, from `AXP_VM_QEMU_MKE2FS`, `mke2fs.static`, or a static
//! `mke2fs` on `PATH`. With `AXP_VM_QEMU_REQUIRED=1` a missing static `mke2fs` fails the
//! test. The cases run in sequence because both bind the same host vsock ports.

#[cfg(not(target_os = "linux"))]
#[test]
fn live_vm_qemu_conformance() {
    eprintln!("skipping qemu_live: QEMU/vhost-vsock live VM test runs on Linux only");
}

#[cfg(target_os = "linux")]
mod linux_test {
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Read as _};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::task::{Context, Poll};
    use std::time::Duration;

    use axp_core::environment::{EnvironmentExec, EnvironmentHandle, ProcessOutput};
    use axp_env_agent::protocol::{
        VSOCK_CONTROL_PORT, VSOCK_STREAM_PORT, VmBootConfig, VmBusKind, VmDiskLocator, VmRootfsMode,
    };
    use axp_env_vm::console::ConsoleLogger;
    use axp_env_vm::control::{BoxedVmStream, VmControlConfig, VmControlServer, VmWatchConfig};
    use axp_env_vm::initramfs::{CpioEntry, build_newc_cpio_segment, write_boot_initramfs};
    use tokio::io::unix::AsyncFd;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
    use tokio::sync::mpsc;

    const AF_VSOCK: libc::c_int = 40;
    const VMADDR_CID_ANY: u32 = 0xFFFF_FFFF;
    const MIB: u64 = 1024 * 1024;

    struct VsockStream {
        inner: AsyncFd<OwnedFd>,
    }

    impl VsockStream {
        fn new(fd: OwnedFd) -> io::Result<Self> {
            // SAFETY: the `AsyncFd` owns `fd`, and this type never replaces it.
            let inner = unsafe { AsyncFd::register(fd) }?;
            Ok(Self { inner })
        }
    }

    impl AsyncRead for VsockStream {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            loop {
                let mut guard = match self.inner.poll_read_ready(cx) {
                    Poll::Ready(Ok(guard)) => guard,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                };

                let unfilled = buf.initialize_unfilled();
                let fd = self.inner.get_ref().as_raw_fd();
                // SAFETY: `fd` is an open non-blocking socket owned by `AsyncFd` and `unfilled` is writable.
                let rc = unsafe { libc::read(fd, unfilled.as_mut_ptr().cast(), unfilled.len()) };
                if rc >= 0 {
                    buf.advance(rc as usize);
                    return Poll::Ready(Ok(()));
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    guard.clear_ready();
                    continue;
                }
                return Poll::Ready(Err(err));
            }
        }
    }

    impl AsyncWrite for VsockStream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            loop {
                let mut guard = match self.inner.poll_write_ready(cx) {
                    Poll::Ready(Ok(guard)) => guard,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                };

                let fd = self.inner.get_ref().as_raw_fd();
                // SAFETY: `fd` is an open non-blocking socket owned by `AsyncFd` and `buf` is valid.
                let rc =
                    unsafe { libc::send(fd, buf.as_ptr().cast(), buf.len(), libc::MSG_NOSIGNAL) };
                if rc >= 0 {
                    return Poll::Ready(Ok(rc as usize));
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    guard.clear_ready();
                    continue;
                }
                return Poll::Ready(Err(err));
            }
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            let fd = self.inner.get_ref().as_raw_fd();
            // SAFETY: `fd` is an open socket owned by `AsyncFd`.
            let rc = unsafe { libc::shutdown(fd, libc::SHUT_WR) };
            if rc == 0 {
                Poll::Ready(Ok(()))
            } else {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOTCONN) {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Ready(Err(err))
                }
            }
        }
    }

    fn bind_vsock_listener(port: u32) -> io::Result<AsyncFd<OwnedFd>> {
        // SAFETY: creating a non-blocking `AF_VSOCK` stream socket with `SOCK_CLOEXEC`.
        let fd = unsafe {
            libc::socket(
                AF_VSOCK,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is newly created and owned here.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };

        let reuse: libc::c_int = 1;
        // SAFETY: `reuse` is a valid `c_int` option value for `SO_REUSEADDR`.
        let _ = unsafe {
            libc::setsockopt(
                owned.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&raw const reuse).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };

        // SAFETY: `libc::sockaddr_vm` is POD where zeroed bytes are valid.
        let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
        addr.svm_family = AF_VSOCK as libc::sa_family_t;
        addr.svm_cid = VMADDR_CID_ANY;
        addr.svm_port = port;

        // SAFETY: `owned` is an open socket and `addr` is an initialized `sockaddr_vm`.
        if unsafe {
            libc::bind(
                owned.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: `owned` is bound to `AF_VSOCK`.
        if unsafe { libc::listen(owned.as_raw_fd(), 64) } != 0 {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: the `AsyncFd` owns `owned`, and no caller replaces it.
        Ok(unsafe { AsyncFd::register(owned) }?)
    }

    fn accept_vsock_nonblock(listener_fd: libc::c_int) -> io::Result<VsockStream> {
        // SAFETY: `listener_fd` is a valid listening socket.
        let fd = unsafe {
            libc::accept4(
                listener_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is newly accepted and owned here.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        VsockStream::new(owned)
    }

    fn spawn_vsock_accept_loop(
        listener: AsyncFd<OwnedFd>,
        tx: mpsc::Sender<BoxedVmStream>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                let Ok(mut guard) = listener.readable().await else {
                    break;
                };
                match guard.try_io(|inner| accept_vsock_nonblock(inner.get_ref().as_raw_fd())) {
                    Ok(Ok(stream)) => {
                        if tx.send(Box::new(stream)).await.is_err() {
                            break;
                        }
                    }
                    Ok(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Ok(Err(_)) => break,
                    Err(_would_block) => continue,
                }
            }
        })
    }

    fn find_executable(name: &str, extra_dirs: &[&str]) -> Option<PathBuf> {
        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let candidate = dir.join(name);
                if is_executable_file(&candidate) {
                    return Some(candidate);
                }
            }
        }
        for dir in extra_dirs {
            let candidate = Path::new(dir).join(name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
        None
    }

    fn is_executable_file(path: &Path) -> bool {
        let Ok(meta) = fs::metadata(path) else {
            return false;
        };
        meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
    }

    fn is_static_elf(path: &Path) -> bool {
        let Ok(bytes) = fs::read(path) else {
            return false;
        };
        if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" || bytes[4] != 2 {
            return false;
        }
        let phoff = u64::from_le_bytes(bytes[32..40].try_into().unwrap_or([0; 8])) as usize;
        let phentsize = u16::from_le_bytes(bytes[54..56].try_into().unwrap_or([0; 2])) as usize;
        let phnum = u16::from_le_bytes(bytes[56..58].try_into().unwrap_or([0; 2])) as usize;
        if phentsize < 4 || phoff.saturating_add(phentsize.saturating_mul(phnum)) > bytes.len() {
            return false;
        }
        for i in 0..phnum {
            let off = phoff + i * phentsize;
            let p_type = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap_or([0; 4]));
            if p_type == 3 {
                return false;
            }
        }
        true
    }

    fn fill_random_32() -> [u8; 32] {
        let mut buf = [0u8; 32];
        let mut f = File::open("/dev/urandom").expect("open /dev/urandom");
        f.read_exact(&mut buf).expect("read random bytes");
        buf
    }

    fn resolve_expected_proc_version(kernel_path: &Path) -> String {
        if let Ok(val) = std::env::var("AXP_VM_QEMU_PROC_VERSION")
            && !val.trim().is_empty()
        {
            return val.trim().to_owned();
        }
        let sidecar = PathBuf::from(format!("{}.version", kernel_path.display()));
        if let Ok(val) = fs::read_to_string(&sidecar)
            && !val.trim().is_empty()
        {
            return val.trim().to_owned();
        }
        fs::read_to_string("/proc/version")
            .expect("read /proc/version")
            .trim()
            .to_owned()
    }

    #[tokio::test]
    async fn live_vm_qemu_conformance() {
        run_case(false).await;
        run_case(true).await;
    }

    async fn run_case(writable: bool) {
        eprintln!(
            "qemu_live: {} rootfs",
            if writable { "writable" } else { "read-only" }
        );
        let required = std::env::var("AXP_VM_QEMU_REQUIRED").ok().as_deref() == Some("1");
        let kernel_env = std::env::var("AXP_VM_QEMU_KERNEL")
            .ok()
            .filter(|v| !v.is_empty());

        if !required && kernel_env.is_none() {
            eprintln!(
                "skipping qemu_live: AXP_VM_QEMU_REQUIRED!=1 and AXP_VM_QEMU_KERNEL is unset"
            );
            return;
        }

        let qemu_bin = find_executable("qemu-system-x86_64", &[])
            .expect("qemu-system-x86_64 is required when AXP_VM_QEMU_REQUIRED=1 or AXP_VM_QEMU_KERNEL is set");
        let mke2fs_bin = find_executable("mke2fs", &["/sbin", "/usr/sbin"])
            .expect("mke2fs is required for live QEMU VM rootfs creation");
        let busybox_bin = find_executable("busybox", &["/bin", "/usr/bin"])
            .expect("busybox is required for live QEMU VM rootfs");

        OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/vhost-vsock")
            .expect("/dev/vhost-vsock must be accessible for live QEMU VM test");

        let kernel_path = PathBuf::from(
            kernel_env.expect("AXP_VM_QEMU_KERNEL must be set when AXP_VM_QEMU_REQUIRED=1"),
        );
        assert!(
            kernel_path.is_file(),
            "AXP_VM_QEMU_KERNEL `{}` does not exist",
            kernel_path.display()
        );

        let agent_path = PathBuf::from(
            std::env::var("AXP_VM_QEMU_AGENT")
                .ok()
                .filter(|v| !v.is_empty())
                .expect("AXP_VM_QEMU_AGENT must be set when running live QEMU VM test"),
        );
        assert!(
            is_executable_file(&agent_path),
            "AXP_VM_QEMU_AGENT `{}` does not exist or is not executable",
            agent_path.display()
        );

        let work_dir = tempfile::tempdir().expect("create temp dir for QEMU test");
        let root_staging = work_dir.path().join("rootfs");
        for dir in [
            "bin", "sbin", "etc", "proc", "sys", "dev", "tmp", "run", "var/tmp", "mnt",
        ] {
            fs::create_dir_all(root_staging.join(dir)).expect("create staging dir");
        }
        fs::set_permissions(root_staging.join("tmp"), PermissionsExt::from_mode(0o1777))
            .expect("chmod /tmp");
        fs::set_permissions(
            root_staging.join("var/tmp"),
            PermissionsExt::from_mode(0o1777),
        )
        .expect("chmod /var/tmp");

        let staged_busybox = root_staging.join("bin/busybox");
        fs::copy(&busybox_bin, &staged_busybox).expect("copy busybox");
        fs::set_permissions(&staged_busybox, PermissionsExt::from_mode(0o755))
            .expect("chmod busybox");
        for cmd in ["sh", "uname", "cat", "ls", "echo", "mkdir", "id"] {
            symlink("busybox", root_staging.join("bin").join(cmd)).expect("symlink busybox applet");
        }

        fs::write(
            root_staging.join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/sh\nagent:x:1000:1000:agent:/tmp:/bin/sh\n",
        )
        .expect("write /etc/passwd");
        fs::write(root_staging.join("etc/group"), "root:x:0:\nagent:x:1000:\n")
            .expect("write /etc/group");

        let root_img = work_dir.path().join("root.img");
        let mke2fs_out = Command::new(&mke2fs_bin)
            .arg("-t")
            .arg("ext4")
            .arg("-d")
            .arg(&root_staging)
            .arg("-F")
            .arg(&root_img)
            .arg("32M")
            .output()
            .expect("run mke2fs");
        assert!(
            mke2fs_out.status.success(),
            "mke2fs failed ({}): {}",
            mke2fs_out.status,
            String::from_utf8_lossy(&mke2fs_out.stderr)
        );

        let data_img = work_dir.path().join("data.img");
        let data_file = File::create(&data_img).expect("create blank data.img");
        data_file
            .set_len(32 * MIB)
            .expect("size data.img to 32 MiB");

        let static_mke2fs = std::env::var_os("AXP_VM_QEMU_MKE2FS")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| find_executable("mke2fs.static", &["/sbin", "/usr/sbin"]))
            .or_else(|| is_static_elf(&mke2fs_bin).then_some(mke2fs_bin.clone()));
        if let Some(p) = &static_mke2fs {
            assert!(
                is_static_elf(p),
                "static mke2fs `{}` is not a static executable",
                p.display()
            );
        }
        if writable && static_mke2fs.is_none() {
            assert!(
                !required,
                "the writable-rootfs case needs a static mke2fs: set AXP_VM_QEMU_MKE2FS"
            );
            eprintln!("skipping qemu_live writable case: no static mke2fs");
            return;
        }

        let agent_bytes = fs::read(&agent_path).expect("read AXP_VM_QEMU_AGENT");
        let mke2fs_bytes = static_mke2fs
            .as_ref()
            .map(|p| fs::read(p).expect("read static mke2fs"));

        let mut initramfs_entries = vec![
            CpioEntry {
                path: "proc",
                mode: 0o040_755,
                nlink: 2,
                data: &[],
            },
            CpioEntry {
                path: "sys",
                mode: 0o040_755,
                nlink: 2,
                data: &[],
            },
            CpioEntry {
                path: "dev",
                mode: 0o040_755,
                nlink: 2,
                data: &[],
            },
            CpioEntry {
                path: "newroot",
                mode: 0o040_755,
                nlink: 2,
                data: &[],
            },
            CpioEntry {
                path: "mnt",
                mode: 0o040_755,
                nlink: 2,
                data: &[],
            },
            CpioEntry {
                path: "sbin",
                mode: 0o040_755,
                nlink: 2,
                data: &[],
            },
            CpioEntry {
                path: "init",
                mode: 0o100_755,
                nlink: 1,
                data: &agent_bytes,
            },
        ];
        if let Some(bytes) = &mke2fs_bytes {
            initramfs_entries.push(CpioEntry {
                path: "sbin/mke2fs",
                mode: 0o100_755,
                nlink: 1,
                data: bytes,
            });
        }

        let kit_initramfs_path = work_dir.path().join("kit.initramfs");
        fs::write(
            &kit_initramfs_path,
            build_newc_cpio_segment(&initramfs_entries),
        )
        .expect("write kit.initramfs");
        let mut kit_initramfs_file = File::open(&kit_initramfs_path).expect("open kit.initramfs");

        let env_state_dir = work_dir.path().join("env-state");
        fs::create_dir_all(&env_state_dir).expect("create env-state dir");
        fs::set_permissions(&env_state_dir, PermissionsExt::from_mode(0o700))
            .expect("chmod env-state");

        let key = fill_random_32();
        let seed = fill_random_32();
        let use_writable = writable;
        let boot_cfg = VmBootConfig {
            environment_id: "env_qemu_live".to_owned(),
            generation: 1,
            rootfs: if use_writable {
                VmRootfsMode::Writable
            } else {
                VmRootfsMode::ReadOnly
            },
            pids: 64,
            memory_bytes: 512 * MIB,
            root_disk: VmDiskLocator::VirtioSerial("axp-root".to_owned()),
            writable_disk: use_writable.then(|| VmDiskLocator::VirtioSerial("axp-data".to_owned())),
            shares: Vec::new(),
            has_egress: false,
            bus: VmBusKind::Virtio,
        };

        let boot_initramfs_path = write_boot_initramfs(
            &mut kit_initramfs_file,
            &env_state_dir,
            &key,
            &seed,
            &boot_cfg,
        )
        .expect("write_boot_initramfs");
        assert!(boot_initramfs_path.exists());

        let control_listener =
            bind_vsock_listener(VSOCK_CONTROL_PORT).expect("bind AF_VSOCK control port");
        let stream_listener =
            bind_vsock_listener(VSOCK_STREAM_PORT).expect("bind AF_VSOCK stream port");

        let expected_proc_version = resolve_expected_proc_version(&kernel_path);
        let (control_server, ports) = VmControlServer::start(VmControlConfig {
            environment_id: "env_qemu_live".to_owned(),
            generation: 1,
            key,
            shares: Vec::new(),
            share_identities: Vec::new(),
            has_network: false,
            uid: 1000,
            gid: 1000,
            expected_proc_version,
            allowed_device_classes: [
                axp_env_vm::devices::VIRTIO_BLOCK,
                axp_env_vm::devices::VIRTIO_SOCKET,
                axp_env_vm::devices::VIRTIO_CONSOLE,
                axp_env_vm::devices::VIRTIO_ENTROPY,
            ]
            .map(str::to_owned)
            .to_vec(),
            boot_initramfs_path: Some(boot_initramfs_path.clone()),
            egress_proxy: None,
            watch_config: VmWatchConfig::default(),
        });

        let control_accept_task =
            spawn_vsock_accept_loop(control_listener, ports.control_tx.clone());
        let stream_accept_task = spawn_vsock_accept_loop(stream_listener, ports.stream_tx.clone());

        let guest_cid = 3 + (std::process::id() % 1000);
        // SAFETY: static NUL-terminated path `/dev/kvm`.
        let has_kvm = unsafe { libc::access(c"/dev/kvm".as_ptr(), libc::R_OK | libc::W_OK) == 0 };

        let mut qemu_cmd = tokio::process::Command::new(&qemu_bin);
        if has_kvm {
            qemu_cmd.args(["-enable-kvm", "-cpu", "host"]);
        } else {
            qemu_cmd.args(["-cpu", "max"]);
        }
        qemu_cmd
            .args([
                "-machine",
                "q35",
                "-m",
                "512M",
                "-smp",
                "2",
                "-display",
                "none",
                "-serial",
                "none",
                "-monitor",
                "none",
                "-no-reboot",
            ])
            .arg("-kernel")
            .arg(&kernel_path)
            .arg("-initrd")
            .arg(&boot_initramfs_path)
            .args(["-append", "console=hvc0 panic=-1 oops=panic"])
            .arg("-drive")
            .arg(format!(
                "file={},if=none,id=root,format=raw,readonly=on",
                root_img.display()
            ))
            .args(["-device", "virtio-blk-pci,drive=root,serial=axp-root"]);

        if use_writable {
            qemu_cmd
                .arg("-drive")
                .arg(format!(
                    "file={},if=none,id=data,format=raw",
                    data_img.display()
                ))
                .args(["-device", "virtio-blk-pci,drive=data,serial=axp-data"]);
        }

        qemu_cmd
            .args([
                "-device",
                &format!("vhost-vsock-pci,guest-cid={guest_cid}"),
                "-device",
                "virtio-serial-pci",
                "-chardev",
                "stdio,id=con0",
                "-device",
                "virtconsole,chardev=con0",
                "-device",
                "virtio-rng-pci",
                "-nic",
                "none",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut qemu_child = qemu_cmd.spawn().expect("spawn qemu-system-x86_64");
        let qemu_stdout = qemu_child.stdout.take().expect("qemu stdout pipe");
        let mut qemu_stderr = qemu_child.stderr.take().expect("qemu stderr pipe");
        let stderr_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            let _ = qemu_stderr.read_to_end(&mut buf).await;
            String::from_utf8_lossy(&buf).into_owned()
        });
        let console_logger =
            ConsoleLogger::spawn(&env_state_dir, qemu_stdout).expect("spawn ConsoleLogger");
        let console_log_path = console_logger.log_path().to_path_buf();

        tokio::select! {
            auth_res = control_server.wait_authenticated(Duration::from_secs(60)) => {
                if let Err(err) = auth_res {
                    let _ = qemu_child.kill().await;
                    let stderr_out = stderr_task.await.unwrap_or_default();
                    let console = fs::read_to_string(&console_log_path).unwrap_or_default();
                    panic!(
                        "QEMU guest failed to authenticate within 60s: {err}\nqemu stderr:\n{stderr_out}\nconsole.log:\n{console}"
                    );
                }
            }
            status = qemu_child.wait() => {
                let stderr_out = stderr_task.await.unwrap_or_default();
                let console = fs::read_to_string(&console_log_path).unwrap_or_default();
                panic!(
                    "QEMU exited before guest authenticated ({status:?})\nqemu stderr:\n{stderr_out}\nconsole.log:\n{console}"
                );
            }
        }

        if boot_initramfs_path.exists() {
            let _ = fs::remove_file(&boot_initramfs_path);
        }
        assert!(
            !boot_initramfs_path.exists(),
            "boot.initramfs must be removed after first authenticated connection"
        );

        let validation = match control_server.validate_instance().await {
            Ok(v) => v,
            Err(err) => {
                let _ = qemu_child.kill().await;
                let console = fs::read_to_string(&console_log_path).unwrap_or_default();
                panic!(
                    "validate_instance (V1-V4 + RFC 0006 checks) failed: {err}\nconsole.log:\n{console}"
                );
            }
        };
        assert!(
            validation.checks_run.iter().any(|c| c == "V3"),
            "validation must verify V3 (agent_is_pid1): {:?}",
            validation.checks_run
        );
        assert!(
            validation.checks_run.iter().any(|c| c == "V4"),
            "validation must verify V4 (tree /sys empty, /proc/cmdline empty, /dev allow-list): {:?}",
            validation.checks_run
        );

        let handle = Arc::clone(&control_server).into_handle(validation, None);
        let mut proc = handle
            .spawn(EnvironmentExec {
                argv: vec![
                    "/bin/sh".to_owned(),
                    "-c".to_owned(),
                    "echo LIVE_QEMU_OK; uname -r; cat /proc/self/oom_score_adj; ls /sys".to_owned(),
                ],
                env: Vec::new(),
                cwd: PathBuf::from("/tmp"),
                tty: false,
                terminal_size: None,
                stdin: false,
                proxy_password: None,
            })
            .await
            .expect("spawn command inside live QEMU VM");

        let (mut stdout_pipe, mut stderr_pipe) = match proc.output() {
            ProcessOutput::Pipes { stdout, stderr } => (stdout, stderr),
            ProcessOutput::Terminal(_) => panic!("expected pipe outputs"),
        };

        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let (out_res, err_res) = tokio::join!(
            stdout_pipe.read_to_end(&mut stdout_buf),
            stderr_pipe.read_to_end(&mut stderr_buf),
        );
        out_res.expect("read guest stdout");
        err_res.expect("read guest stderr");

        let status = proc.wait().await.expect("wait guest command");
        let stdout_str = String::from_utf8_lossy(&stdout_buf);
        let stderr_str = String::from_utf8_lossy(&stderr_buf);
        assert_eq!(
            status.code,
            Some(0),
            "guest command failed ({status:?}): stdout=`{stdout_str}` stderr=`{stderr_str}`"
        );
        assert!(
            stdout_str.contains("LIVE_QEMU_OK"),
            "stdout missing LIVE_QEMU_OK: `{stdout_str}`"
        );
        assert!(
            stdout_str.lines().any(|l| l.trim() == "0"),
            "stdout missing oom_score_adj=0: `{stdout_str}`"
        );

        handle.remove().await.expect("shut down VM cleanly");
        if tokio::time::timeout(Duration::from_secs(5), qemu_child.wait())
            .await
            .is_err()
        {
            let _ = qemu_child.kill().await;
            let _ = qemu_child.wait().await;
        }
        // `abort` only requests cancellation. Awaiting each handle waits until the task
        // is dropped, which closes its vsock listener before the next case binds the port.
        control_accept_task.abort();
        stream_accept_task.abort();
        let _ = control_accept_task.await;
        let _ = stream_accept_task.await;
        console_logger.abort();

        println!("LIVE_VM_QEMU_OK");
    }
}
