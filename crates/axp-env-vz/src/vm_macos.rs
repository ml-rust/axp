//! Virtualization.framework VM lifecycle, virtio device configuration,
//! vsock listener bridge, and delegate handling for macOS (RFC 0008 §§2, 5, 6, 8, 10).

use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use axp_core::{Error, Result};
use axp_env_agent::protocol::{VSOCK_CONTROL_PORT, VSOCK_EGRESS_PORT, VSOCK_STREAM_PORT};
use axp_env_vm::control::BoxedVmStream;
use block2::RcBlock;
use dispatch2::{DispatchQueue, DispatchRetained};
use objc2::rc::Retained;
use objc2::runtime::{NSObject, NSObjectProtocol, ProtocolObject};
use objc2::{AnyThread, DefinedClass, define_class, msg_send};
use objc2_foundation::{NSArray, NSError, NSFileHandle, NSString, NSUInteger, NSURL};
use objc2_virtualization::{
    VZDiskImageStorageDeviceAttachment, VZFileHandleSerialPortAttachment,
    VZGenericPlatformConfiguration, VZLinuxBootLoader, VZSharedDirectory, VZSingleDirectoryShare,
    VZVirtioBlockDeviceConfiguration, VZVirtioConsoleDeviceSerialPortConfiguration,
    VZVirtioEntropyDeviceConfiguration, VZVirtioFileSystemDeviceConfiguration,
    VZVirtioSocketConnection, VZVirtioSocketDevice, VZVirtioSocketDeviceConfiguration,
    VZVirtioSocketListener, VZVirtioSocketListenerDelegate, VZVirtualMachine,
    VZVirtualMachineConfiguration, VZVirtualMachineDelegate,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, watch};

use crate::sys_macos::set_nonblocking;

/// Callback invoked asynchronously when Virtualization.framework stops the VM.
pub type StopCallback = Arc<dyn Fn(String) + Send + Sync>;

/// Virtiofs directory share configuration passed to [`VzMachineConfig`].
#[derive(Debug, Clone)]
pub struct VzShareMountSpec {
    /// Pinned `/.vol/<dev>/<ino>` path on the host.
    pub pinned_vol_path: String,
    /// Virtiofs mount tag inside the guest.
    pub tag: String,
    /// Whether the share is exposed read-only.
    pub read_only: bool,
}

/// Pure-Rust configuration used to construct and start a [`VzMachineHandle`].
pub struct VzMachineConfig {
    pub kernel_path: PathBuf,
    pub initramfs_path: PathBuf,
    pub cmdline: String,
    pub cpus: u32,
    pub memory_bytes: u64,
    pub root_disk_path: PathBuf,
    pub writable_disk_path: Option<PathBuf>,
    pub shares: Vec<VzShareMountSpec>,
    pub console_write_fd: OwnedFd,
    pub control_tx: mpsc::Sender<BoxedVmStream>,
    pub stream_tx: mpsc::Sender<BoxedVmStream>,
    pub egress_tx: Option<mpsc::Sender<BoxedVmStream>>,
}

struct SendConnection(Retained<VZVirtioSocketConnection>);

// SAFETY: `SendConnection` is created on the VM's serial `DispatchQueue` and only ever
// dropped on that same serial `DispatchQueue` via `queue.exec_async`.
unsafe impl Send for SendConnection {}
// SAFETY: `SendConnection` holds no unsynchronized shared state across threads.
unsafe impl Sync for SendConnection {}

/// Async stream wrapping a duplicated socket fd while retaining the owning
/// `VZVirtioSocketConnection` until the stream is dropped.
struct VzSocketStream {
    stream: tokio::net::UnixStream,
    conn: Option<SendConnection>,
    queue: DispatchRetained<DispatchQueue>,
}

impl VzSocketStream {
    fn new(
        stream: tokio::net::UnixStream,
        conn: Retained<VZVirtioSocketConnection>,
        queue: DispatchRetained<DispatchQueue>,
    ) -> Self {
        Self {
            stream,
            conn: Some(SendConnection(conn)),
            queue,
        }
    }
}

impl Drop for VzSocketStream {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            // Release `VZVirtioSocketConnection` on the serial queue that owns the VM.
            self.queue.exec_async(move || {
                drop(conn);
            });
        }
    }
}

impl AsyncRead for VzSocketStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for VzSocketStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

struct VzVmDelegateIvars {
    stopped_tx: watch::Sender<Option<String>>,
    on_stop: Mutex<Option<StopCallback>>,
}

impl VzVmDelegateIvars {
    fn notify_stopped(&self, reason: String) {
        self.stopped_tx.send_replace(Some(reason.clone()));
        if let Some(cb) = self
            .on_stop
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            cb(reason);
        }
    }
}

define_class!(
    // SAFETY: `NSObject` has no subclassing requirements; `VzVmDelegate` implements `Drop` via
    // default ivar drop only and only accesses thread-safe `watch::Sender`/`Mutex` ivars.
    #[unsafe(super(NSObject))]
    #[ivars = VzVmDelegateIvars]
    struct VzVmDelegate;

    unsafe impl NSObjectProtocol for VzVmDelegate {}

    unsafe impl VZVirtualMachineDelegate for VzVmDelegate {
        #[unsafe(method(guestDidStopVirtualMachine:))]
        fn guest_did_stop(&self, _virtual_machine: &VZVirtualMachine) {
            self.ivars()
                .notify_stopped("guest stopped virtual machine".to_owned());
        }

        #[unsafe(method(virtualMachine:didStopWithError:))]
        fn did_stop_with_error(&self, _virtual_machine: &VZVirtualMachine, error: &NSError) {
            let msg = error.localizedDescription().to_string();
            self.ivars()
                .notify_stopped(format!("virtual machine stopped with error: {msg}"));
        }
    }
);

impl VzVmDelegate {
    fn new(
        stopped_tx: watch::Sender<Option<String>>,
        on_stop: Option<StopCallback>,
    ) -> Retained<Self> {
        let this = Self::alloc().set_ivars(VzVmDelegateIvars {
            stopped_tx,
            on_stop: Mutex::new(on_stop),
        });
        // SAFETY: `this` has initialized ivars and calls `NSObject`'s designated `init`.
        unsafe { msg_send![super(this), init] }
    }
}

struct VzSocketDelegateIvars {
    queue: DispatchRetained<DispatchQueue>,
    runtime: tokio::runtime::Handle,
    tx: mpsc::Sender<BoxedVmStream>,
}

define_class!(
    // SAFETY: `NSObject` has no subclassing requirements; ivars are `Send + Sync`.
    #[unsafe(super(NSObject))]
    #[ivars = VzSocketDelegateIvars]
    struct VzSocketDelegate;

    unsafe impl NSObjectProtocol for VzSocketDelegate {}

    unsafe impl VZVirtioSocketListenerDelegate for VzSocketDelegate {
        #[unsafe(method(listener:shouldAcceptNewConnection:fromSocketDevice:))]
        fn should_accept_connection(
            &self,
            _listener: &VZVirtioSocketListener,
            connection: &VZVirtioSocketConnection,
            _socket_device: &VZVirtioSocketDevice,
        ) -> objc2::runtime::Bool {
            // SAFETY: `connection` is a valid `VZVirtioSocketConnection` passed by VZ.
            let raw_fd = unsafe { connection.fileDescriptor() };
            if raw_fd < 0 {
                return objc2::runtime::Bool::NO;
            }
            // SAFETY: `raw_fd` is an open socket descriptor owned by `connection`.
            let dup_fd = unsafe { libc::fcntl(raw_fd, libc::F_DUPFD_CLOEXEC, 3) };
            if dup_fd < 0 {
                return objc2::runtime::Bool::NO;
            }
            // SAFETY: `dup_fd >= 0` is a newly duplicated descriptor owned here.
            let owned = unsafe { OwnedFd::from_raw_fd(dup_fd) };
            if set_nonblocking(owned.as_raw_fd()).is_err() {
                return objc2::runtime::Bool::NO;
            }
            let std_stream = std::os::unix::net::UnixStream::from(owned);
            let _guard = self.ivars().runtime.enter();
            let Ok(tokio_stream) = tokio::net::UnixStream::from_std(std_stream) else {
                return objc2::runtime::Bool::NO;
            };
            let retained_conn = objc2::Message::retain(connection);
            let vm_stream =
                VzSocketStream::new(tokio_stream, retained_conn, self.ivars().queue.clone());
            objc2::runtime::Bool::new(self.ivars().tx.try_send(Box::new(vm_stream)).is_ok())
        }
    }
);

impl VzSocketDelegate {
    fn new(
        queue: DispatchRetained<DispatchQueue>,
        runtime: tokio::runtime::Handle,
        tx: mpsc::Sender<BoxedVmStream>,
    ) -> Retained<Self> {
        let this = Self::alloc().set_ivars(VzSocketDelegateIvars { queue, runtime, tx });
        // SAFETY: `this` has initialized ivars and calls `NSObject`'s designated `init`.
        unsafe { msg_send![super(this), init] }
    }
}

struct VzObjcState {
    vm: Retained<VZVirtualMachine>,
    _vm_delegate: Retained<VzVmDelegate>,
    listeners: Vec<(
        u32,
        Retained<VZVirtioSocketListener>,
        Retained<VzSocketDelegate>,
    )>,
    vsock_dev: Retained<VZVirtioSocketDevice>,
}

// SAFETY: `VzObjcState` is created, accessed, and dropped strictly on the serial
// `DispatchQueue` associated with the `VZVirtualMachine`.
unsafe impl Send for VzObjcState {}
// SAFETY: All access to `VzObjcState` is serialized by `queue` and `Mutex`.
unsafe impl Sync for VzObjcState {}

/// Live `VZVirtualMachine` wrapper coordinating startup, shutdown, and vsock listeners.
pub struct VzMachineHandle {
    queue: DispatchRetained<DispatchQueue>,
    state: Arc<Mutex<Option<VzObjcState>>>,
    stopped_rx: watch::Receiver<Option<String>>,
}

impl VzMachineHandle {
    /// Return `true` when Apple's `Virtualization.framework` is supported on this host.
    pub fn is_supported() -> bool {
        // SAFETY: class method querying host virtualization capability.
        unsafe { VZVirtualMachine::isSupported() }
    }

    /// Build, validate, and boot a `VZVirtualMachine` on its own serial `DispatchQueue`.
    pub async fn start(cfg: VzMachineConfig, on_stop: Option<StopCallback>) -> Result<Self> {
        let runtime = tokio::runtime::Handle::current();
        let queue = DispatchQueue::new("dev.axp.vz.vm", None);
        let (stopped_tx, stopped_rx) = watch::channel(None);
        let (start_tx, start_rx) = oneshot::channel::<std::result::Result<(), String>>();

        let queue_for_work = queue.clone();
        let state_slot: Arc<Mutex<Option<VzObjcState>>> = Arc::new(Mutex::new(None));
        let state_for_work = Arc::clone(&state_slot);

        queue.exec_async(move || {
            let build_res = build_and_bind_vm(&cfg, &queue_for_work, &runtime, stopped_tx, on_stop);
            let objc_state = match build_res {
                Ok(s) => s,
                Err(err) => {
                    let _ = start_tx.send(Err(err));
                    return;
                }
            };

            let start_tx_cell = Arc::new(Mutex::new(Some(start_tx)));
            let completion_tx = Arc::clone(&start_tx_cell);
            let block = RcBlock::new(move |err_ptr: *mut NSError| {
                let outcome = if err_ptr.is_null() {
                    Ok(())
                } else {
                    // SAFETY: Virtualization.framework guarantees `err_ptr` is a valid `NSError` when non-null.
                    let err = unsafe { &*err_ptr };
                    Err(err.localizedDescription().to_string())
                };
                if let Some(tx) = completion_tx
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .take()
                {
                    let _ = tx.send(outcome);
                }
            });

            let vm_ref = objc_state.vm.clone();
            *state_for_work.lock().unwrap_or_else(|p| p.into_inner()) = Some(objc_state);
            // SAFETY: called on the VM's own serial `DispatchQueue` with a valid completion block.
            unsafe { vm_ref.startWithCompletionHandler(&block) };
        });

        match start_rx.await {
            Ok(Ok(())) => Ok(Self {
                queue,
                state: state_slot,
                stopped_rx,
            }),
            Ok(Err(reason)) => {
                let handle = Self {
                    queue,
                    state: state_slot,
                    stopped_rx,
                };
                drop(handle);
                Err(Error::ExecutionFailed {
                    reason: format!("environment_start_failed: failed to start VZ VM: {reason}"),
                })
            }
            Err(_) => {
                let handle = Self {
                    queue,
                    state: state_slot,
                    stopped_rx,
                };
                drop(handle);
                Err(Error::ExecutionFailed {
                    reason: "environment_start_failed: VZ VM start completion cancelled".to_owned(),
                })
            }
        }
    }

    /// Wait until the VM stops (via guest power-off or hypervisor error) and return the reason.
    pub async fn wait_stopped(&self) -> String {
        let mut rx = self.stopped_rx.clone();
        if let Some(reason) = rx.borrow().clone() {
            return reason;
        }
        let _ = rx.wait_for(|v| v.is_some()).await;
        rx.borrow()
            .clone()
            .unwrap_or_else(|| "virtual machine stopped".to_owned())
    }

    /// Wait up to `grace` for guest-initiated stop, then force-stop the VM if still running.
    pub async fn stop_with_grace(&self, grace: Duration) -> Result<()> {
        if self.stopped_rx.borrow().is_some() {
            return Ok(());
        }
        if tokio::time::timeout(grace, self.wait_stopped())
            .await
            .is_ok()
        {
            return Ok(());
        }
        self.force_stop().await
    }

    /// Force-stop the VM asynchronously using `stopWithCompletionHandler:`.
    pub async fn force_stop(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel::<std::result::Result<(), String>>();
        let state = Arc::clone(&self.state);
        self.queue.exec_async(move || {
            let guard = state.lock().unwrap_or_else(|p| p.into_inner());
            let Some(objc) = guard.as_ref() else {
                let _ = tx.send(Ok(()));
                return;
            };
            // SAFETY: called on the VM's serial `DispatchQueue`.
            let can_stop = unsafe { objc.vm.canStop() };
            if !can_stop {
                let _ = tx.send(Ok(()));
                return;
            }
            let tx_cell = Arc::new(Mutex::new(Some(tx)));
            let block = RcBlock::new(move |err_ptr: *mut NSError| {
                let res = if err_ptr.is_null() {
                    Ok(())
                } else {
                    // SAFETY: `err_ptr` is a valid `NSError` when non-null.
                    let err = unsafe { &*err_ptr };
                    Err(err.localizedDescription().to_string())
                };
                if let Some(sender) = tx_cell.lock().unwrap_or_else(|p| p.into_inner()).take() {
                    let _ = sender.send(res);
                }
            });
            // SAFETY: called on the VM's serial `DispatchQueue` while `canStop` is true.
            unsafe { objc.vm.stopWithCompletionHandler(&block) };
        });

        match tokio::time::timeout(Duration::from_secs(10), rx).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(reason))) => Err(Error::ExecutionFailed {
                reason: format!("failed to stop VZ VM: {reason}"),
            }),
            Ok(Err(_)) | Err(_) => Ok(()),
        }
    }

    /// Synchronously force-stop the VM from a non-Tokio cleanup thread.
    pub fn stop_blocking(&self, timeout: Duration) {
        let (tx, rx) = std::sync::mpsc::sync_channel::<()>(1);
        let state = Arc::clone(&self.state);
        self.queue.exec_async(move || {
            let guard = state.lock().unwrap_or_else(|p| p.into_inner());
            let Some(objc) = guard.as_ref() else {
                let _ = tx.try_send(());
                return;
            };
            // SAFETY: called on the VM's serial `DispatchQueue`.
            if !unsafe { objc.vm.canStop() } {
                let _ = tx.try_send(());
                return;
            }
            let tx_cell = Arc::new(Mutex::new(Some(tx)));
            let block = RcBlock::new(move |_err_ptr: *mut NSError| {
                if let Some(sender) = tx_cell.lock().unwrap_or_else(|p| p.into_inner()).take() {
                    let _ = sender.try_send(());
                }
            });
            // SAFETY: called on the VM's serial `DispatchQueue`.
            unsafe { objc.vm.stopWithCompletionHandler(&block) };
        });
        let _ = rx.recv_timeout(timeout);
    }
}

impl Drop for VzMachineHandle {
    fn drop(&mut self) {
        let taken = self.state.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(objc) = taken {
            self.queue.exec_async(move || {
                // SAFETY: executed on the VM's serial `DispatchQueue`.
                unsafe {
                    for (port, _, _) in &objc.listeners {
                        objc.vsock_dev.removeSocketListenerForPort(*port);
                    }
                    objc.vm.setDelegate(None);
                    if objc.vm.canStop() {
                        let noop = RcBlock::new(|_err: *mut NSError| {});
                        objc.vm.stopWithCompletionHandler(&noop);
                    }
                }
                drop(objc);
            });
        }
    }
}

fn path_to_nsurl(
    path: &std::path::Path,
    is_dir: bool,
) -> std::result::Result<Retained<NSURL>, String> {
    let s = path
        .to_str()
        .ok_or_else(|| format!("non-UTF-8 path `{}`", path.display()))?;
    Ok(NSURL::fileURLWithPath_isDirectory(
        &NSString::from_str(s),
        is_dir,
    ))
}

fn build_and_bind_vm(
    cfg: &VzMachineConfig,
    queue: &DispatchRetained<DispatchQueue>,
    runtime: &tokio::runtime::Handle,
    stopped_tx: watch::Sender<Option<String>>,
    on_stop: Option<StopCallback>,
) -> std::result::Result<VzObjcState, String> {
    // SAFETY: Virtualization.framework object creation on the VM's serial `DispatchQueue`.
    unsafe {
        if !VZVirtualMachine::isSupported() {
            return Err("Virtualization.framework is not supported on this host".to_owned());
        }

        let vm_cfg = VZVirtualMachineConfiguration::new();
        vm_cfg.setCPUCount(cfg.cpus as NSUInteger);
        vm_cfg.setMemorySize(cfg.memory_bytes);

        let platform = VZGenericPlatformConfiguration::new();
        vm_cfg.setPlatform(&platform.into_super());

        let kernel_url = path_to_nsurl(&cfg.kernel_path, false)?;
        let initrd_url = path_to_nsurl(&cfg.initramfs_path, false)?;
        let boot_loader =
            VZLinuxBootLoader::initWithKernelURL(VZLinuxBootLoader::alloc(), &kernel_url);
        boot_loader.setCommandLine(&NSString::from_str(&cfg.cmdline));
        boot_loader.setInitialRamdiskURL(Some(&initrd_url));
        vm_cfg.setBootLoader(Some(&boot_loader.into_super()));

        // Block storage: root clone (read-only) + optional writable disk.
        let root_url = path_to_nsurl(&cfg.root_disk_path, false)?;
        let root_att = VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_error(
            VZDiskImageStorageDeviceAttachment::alloc(),
            &root_url,
            true,
        )
        .map_err(|e| format!("failed to attach root disk: {}", e.localizedDescription()))?;
        let root_blk = VZVirtioBlockDeviceConfiguration::initWithAttachment(
            VZVirtioBlockDeviceConfiguration::alloc(),
            &root_att.into_super(),
        );
        let can_set_root_id: bool = unsafe {
            objc2::msg_send![
                &*root_blk,
                respondsToSelector: objc2::sel!(setBlockDeviceIdentifier:)
            ]
        };
        if can_set_root_id {
            root_blk.setBlockDeviceIdentifier(&NSString::from_str("axp-root"));
        }
        let mut storage_devices = vec![root_blk.into_super()];

        if let Some(rw_path) = &cfg.writable_disk_path {
            let rw_url = path_to_nsurl(rw_path, false)?;
            let rw_att = VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_error(
                VZDiskImageStorageDeviceAttachment::alloc(),
                &rw_url,
                false,
            )
            .map_err(|e| {
                format!(
                    "failed to attach writable disk: {}",
                    e.localizedDescription()
                )
            })?;
            let rw_blk = VZVirtioBlockDeviceConfiguration::initWithAttachment(
                VZVirtioBlockDeviceConfiguration::alloc(),
                &rw_att.into_super(),
            );
            let can_set_rw_id: bool = unsafe {
                objc2::msg_send![
                    &*rw_blk,
                    respondsToSelector: objc2::sel!(setBlockDeviceIdentifier:)
                ]
            };
            if can_set_rw_id {
                rw_blk.setBlockDeviceIdentifier(&NSString::from_str("axp-data"));
            }
            storage_devices.push(rw_blk.into_super());
        }
        vm_cfg.setStorageDevices(&NSArray::from_retained_slice(&storage_devices));

        // Directory shares (virtiofs using `/.vol/<dev>/<ino>` pinned host paths).
        if !cfg.shares.is_empty() {
            let mut share_devices = Vec::with_capacity(cfg.shares.len());
            for share in &cfg.shares {
                let share_url = NSURL::fileURLWithPath_isDirectory(
                    &NSString::from_str(&share.pinned_vol_path),
                    true,
                );
                let shared_dir = VZSharedDirectory::initWithURL_readOnly(
                    VZSharedDirectory::alloc(),
                    &share_url,
                    share.read_only,
                );
                let dir_share = VZSingleDirectoryShare::initWithDirectory(
                    VZSingleDirectoryShare::alloc(),
                    &shared_dir,
                );
                let tag = NSString::from_str(&share.tag);
                VZVirtioFileSystemDeviceConfiguration::validateTag_error(&tag)
                    .map_err(|e| format!("invalid virtiofs tag: {}", e.localizedDescription()))?;
                let fs_cfg = VZVirtioFileSystemDeviceConfiguration::initWithTag(
                    VZVirtioFileSystemDeviceConfiguration::alloc(),
                    &tag,
                );
                fs_cfg.setShare(Some(&dir_share.into_super()));
                share_devices.push(fs_cfg.into_super());
            }
            vm_cfg.setDirectorySharingDevices(&NSArray::from_retained_slice(&share_devices));
        }

        // Virtio socket device.
        let sock_cfg = VZVirtioSocketDeviceConfiguration::new();
        vm_cfg.setSocketDevices(&NSArray::from_retained_slice(&[sock_cfg.into_super()]));

        // Serial console (output-only pipe).
        let write_raw_fd = cfg
            .console_write_fd
            .try_clone()
            .map_err(|e| format!("failed to dup console write fd: {e}"))?
            .into_raw_fd();
        let write_handle = NSFileHandle::initWithFileDescriptor_closeOnDealloc(
            NSFileHandle::alloc(),
            write_raw_fd,
            true,
        );
        let serial_att =
            VZFileHandleSerialPortAttachment::initWithFileHandleForReading_fileHandleForWriting(
                VZFileHandleSerialPortAttachment::alloc(),
                None,
                Some(&write_handle),
            );
        let console_cfg = VZVirtioConsoleDeviceSerialPortConfiguration::new();
        console_cfg.setAttachment(Some(&serial_att.into_super()));
        let serial_super: objc2::rc::Retained<objc2_virtualization::VZSerialPortConfiguration> =
            console_cfg.into_super();
        vm_cfg.setSerialPorts(&NSArray::from_retained_slice(&[serial_super]));

        // Virtio entropy device.
        let entropy_cfg = VZVirtioEntropyDeviceConfiguration::new();
        vm_cfg.setEntropyDevices(&NSArray::from_retained_slice(&[entropy_cfg.into_super()]));

        // Network devices intentionally omitted (guest has loopback only).
        vm_cfg.validateWithError().map_err(|e| {
            format!(
                "VZ configuration validation failed: {}",
                e.localizedDescription()
            )
        })?;

        let vm = VZVirtualMachine::initWithConfiguration_queue(
            VZVirtualMachine::alloc(),
            &vm_cfg,
            queue,
        );
        let vm_delegate = VzVmDelegate::new(stopped_tx, on_stop);
        vm.setDelegate(Some(ProtocolObject::from_ref(&*vm_delegate)));

        let sock_devs = vm.socketDevices();
        let first_sock = sock_devs
            .firstObject()
            .ok_or_else(|| "VZ virtual machine missing VZVirtioSocketDevice".to_owned())?;
        let vsock_dev = first_sock
            .downcast::<VZVirtioSocketDevice>()
            .map_err(|_| "VZ socket device is not VZVirtioSocketDevice".to_owned())?;

        let mut listeners = Vec::new();
        let mut port_specs = vec![
            (VSOCK_CONTROL_PORT, cfg.control_tx.clone()),
            (VSOCK_STREAM_PORT, cfg.stream_tx.clone()),
        ];
        if let Some(egress_tx) = &cfg.egress_tx {
            port_specs.push((VSOCK_EGRESS_PORT, egress_tx.clone()));
        }

        for (port, tx) in port_specs {
            let delegate = VzSocketDelegate::new(queue.clone(), runtime.clone(), tx);
            let listener = VZVirtioSocketListener::new();
            listener.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
            vsock_dev.setSocketListener_forPort(&listener, port);
            listeners.push((port, listener, delegate));
        }

        Ok(VzObjcState {
            vm,
            _vm_delegate: vm_delegate,
            listeners,
            vsock_dev,
        })
    }
}
