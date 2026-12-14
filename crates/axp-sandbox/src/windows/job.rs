//! Windows Job Object limits, UI restrictions, and CPU-time IOCP watcher (RFC 0007 §3).

use crate::SandboxPolicy;

/// Job Object limits derived from [`crate::ResourceLimits`] and
/// [`SandboxPolicy::allow_proc_spawn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WindowsJobLimits {
    /// Whether child processes inside the job may spawn descendants.
    pub allow_proc_spawn: bool,
    /// Per-job committed memory limit in bytes (`JOB_OBJECT_LIMIT_JOB_MEMORY`), if bounded.
    pub data_bytes: Option<u64>,
    /// Per-job user-mode CPU time limit in seconds (`JOB_OBJECT_LIMIT_JOB_TIME`), if bounded.
    pub cpu_secs: Option<u64>,
}

impl WindowsJobLimits {
    /// Derive Job Object limits from `policy`.
    pub fn from_policy(policy: &SandboxPolicy) -> Self {
        Self {
            allow_proc_spawn: policy.allow_proc_spawn,
            data_bytes: policy.limits.data_bytes,
            cpu_secs: policy.limits.cpu_secs,
        }
    }

    /// Maximum concurrent active processes (`Some(1)` when `allow_proc_spawn` is false).
    pub fn active_process_limit(&self) -> Option<u32> {
        if self.allow_proc_spawn { None } else { Some(1) }
    }

    /// Convert `cpu_secs` into 100-nanosecond units for `PerJobUserTimeLimit`,
    /// saturating at the maximum valid `i64` tick count.
    pub fn cpu_time_100ns(&self) -> Option<i64> {
        const TICKS_PER_SEC: u64 = 10_000_000;
        self.cpu_secs.map(|secs| {
            let max_secs = (i64::MAX as u64) / TICKS_PER_SEC;
            (secs.min(max_secs) * TICKS_PER_SEC) as i64
        })
    }
}

/// Terminal exit outcome observed for a process tree inside a [`WindowsJobObject`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsJobExit {
    /// The first process exited normally or via termination with this exit code.
    Exited(i32),
    /// The job exceeded its `JOB_OBJECT_LIMIT_JOB_TIME` user-mode CPU limit.
    CpuTimeLimit,
}

#[cfg(target_os = "windows")]
mod win {
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::io;
    use std::mem::size_of;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use tokio::sync::watch;

    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::IO::{
        CreateIoCompletionPort, GetQueuedCompletionStatus, OVERLAPPED,
    };
    use windows_sys::Win32::System::JobObjects::{
        CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
        JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
        JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_JOB_TIME, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK, JOB_OBJECT_POST_AT_END_OF_JOB,
        JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_DISPLAYSETTINGS,
        JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES,
        JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS,
        JOB_OBJECT_UILIMIT_WRITECLIPBOARD, JOBOBJECT_ASSOCIATE_COMPLETION_PORT,
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_BASIC_UI_RESTRICTIONS,
        JOBOBJECT_END_OF_JOB_TIME_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectAssociateCompletionPortInformation, JobObjectBasicAccountingInformation,
        JobObjectBasicUIRestrictions, JobObjectEndOfJobTimeInformation,
        JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
        TerminateJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, INFINITE, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    use super::WindowsJobLimits;
    use crate::windows::WindowsSandboxError;
    use crate::windows::profile::OwnedHandle;

    /// Job notification codes posted to the shared completion port.
    const JOB_OBJECT_MSG_END_OF_JOB_TIME: u32 = 1;
    const JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO: u32 = 4;
    const JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT: u32 = 9;
    const JOB_OBJECT_MSG_JOB_MEMORY_LIMIT: u32 = 10;
    const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
    /// Upper bound on the wait between `ActiveProcesses` checks. The
    /// `ACTIVE_PROCESS_ZERO` message wakes a drain earlier.
    const DRAIN_RECHECK: Duration = Duration::from_secs(5);
    /// Memory events kept per job. Later events are counted but not stored.
    const MAX_MEMORY_EVENTS: usize = 16;

    /// State shared between a [`WindowsJobObject`] and the completion thread.
    #[derive(Debug)]
    struct JobShared {
        /// Raw job handle. Valid while the job is registered with the port.
        job_handle: usize,
        cpu_limit_hit: AtomicBool,
        memory_events: Mutex<Vec<String>>,
        zero_generation: Mutex<u64>,
        zero_cv: Condvar,
        zero_tx: watch::Sender<u64>,
    }

    impl JobShared {
        fn record_memory_event(&self, text: String) {
            crate::windows::log_line(&text);
            let mut events = self.memory_events.lock().unwrap_or_else(|e| e.into_inner());
            if events.len() < MAX_MEMORY_EVENTS {
                events.push(text);
            }
        }

        fn signal_zero(&self) {
            let mut generation = self
                .zero_generation
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *generation += 1;
            let value = *generation;
            self.zero_cv.notify_all();
            drop(generation);
            self.zero_tx.send_replace(value);
        }
    }

    /// The one completion port shared by every Job Object in the process.
    #[derive(Debug)]
    struct SharedPort {
        port: OwnedHandle,
        jobs: Mutex<HashMap<usize, Arc<JobShared>>>,
        next_key: AtomicUsize,
    }

    // SAFETY: the port handle is a process-wide kernel handle. It closes only
    // when the last `Arc<SharedPort>` drops, and the completion thread holds one.
    unsafe impl Send for SharedPort {}
    // SAFETY: see `Send`; all mutable state sits behind a `Mutex` or an atomic.
    unsafe impl Sync for SharedPort {}

    static SHARED_PORT: Mutex<Option<Arc<SharedPort>>> = Mutex::new(None);

    /// Return the shared port, creating it and its thread on first use.
    fn shared_port() -> Result<Arc<SharedPort>, WindowsSandboxError> {
        let mut slot = SHARED_PORT.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(port) = slot.as_ref() {
            return Ok(Arc::clone(port));
        }
        // SAFETY: `INVALID_HANDLE_VALUE` creates an unbound I/O completion port.
        let raw = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, ptr::null_mut(), 0, 1) };
        let port = OwnedHandle::new(raw).ok_or_else(|| WindowsSandboxError::Apply {
            reason: format!(
                "CreateIoCompletionPort failed: {}",
                io::Error::last_os_error()
            ),
        })?;
        let shared = Arc::new(SharedPort {
            port,
            jobs: Mutex::new(HashMap::new()),
            next_key: AtomicUsize::new(1),
        });
        let thread_port = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("axp-win-job-iocp".to_string())
            .spawn(move || completion_loop(thread_port))
            .map_err(|e| WindowsSandboxError::Apply {
                reason: format!("failed to spawn the job completion thread: {e}"),
            })?;
        *slot = Some(Arc::clone(&shared));
        Ok(shared)
    }

    /// Handle job notifications until the port fails.
    ///
    /// A port error ends limit detection for every job on it, so the thread
    /// logs the error, terminates every registered job, and drops the port.
    /// The next job creates a new port.
    fn completion_loop(port: Arc<SharedPort>) {
        loop {
            let mut message: u32 = 0;
            let mut key: usize = 0;
            let mut overlapped: *mut OVERLAPPED = ptr::null_mut();
            // SAFETY: the port handle stays open while `port` is alive.
            let ok = unsafe {
                GetQueuedCompletionStatus(
                    port.port.as_raw(),
                    &mut message,
                    &mut key,
                    &mut overlapped,
                    INFINITE,
                )
            };
            if ok == 0 && overlapped.is_null() {
                let err = io::Error::last_os_error();
                crate::windows::log_line(&format!(
                    "job completion port failed: {err}. Terminating every job on it."
                ));
                {
                    let mut slot = SHARED_PORT.lock().unwrap_or_else(|e| e.into_inner());
                    if slot.as_ref().is_some_and(|p| Arc::ptr_eq(p, &port)) {
                        *slot = None;
                    }
                }
                let jobs = port.jobs.lock().unwrap_or_else(|e| e.into_inner());
                for shared in jobs.values() {
                    // SAFETY: a job stays in the map until its owner removes it,
                    // and the owner closes the handle only after removal. The
                    // map lock is held here.
                    unsafe {
                        let _ = TerminateJobObject(shared.job_handle as HANDLE, 1);
                    }
                }
                return;
            }
            let pid = overlapped as usize;
            let jobs = port.jobs.lock().unwrap_or_else(|e| e.into_inner());
            let Some(shared) = jobs.get(&key) else {
                continue;
            };
            match message {
                JOB_OBJECT_MSG_END_OF_JOB_TIME => {
                    // Record the cause BEFORE terminating so exit observers see CpuTimeLimit.
                    shared.cpu_limit_hit.store(true, Ordering::SeqCst);
                    // SAFETY: the map lock is held, so the job handle is still open.
                    unsafe {
                        let _ = TerminateJobObject(shared.job_handle as HANDLE, 1);
                    }
                }
                JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO => shared.signal_zero(),
                JOB_OBJECT_MSG_JOB_MEMORY_LIMIT => shared.record_memory_event(format!(
                    "job memory limit reached (process {pid} could not allocate more)"
                )),
                JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT => shared
                    .record_memory_event(format!("process memory limit reached (process {pid})")),
                _ => {}
            }
        }
    }

    /// RAII wrapper around a Win32 Job Object registered with the shared
    /// completion port.
    #[derive(Debug)]
    pub struct WindowsJobObject {
        shared: Arc<JobShared>,
        key: usize,
        port: Arc<SharedPort>,
        job_handle: OwnedHandle,
    }

    impl WindowsJobObject {
        /// Create and configure a new Job Object enforcing `limits`, full UI
        /// restrictions, `KILL_ON_JOB_CLOSE`, and an IOCP listener for
        /// `JOB_OBJECT_MSG_END_OF_JOB_TIME`.
        pub fn create(limits: &WindowsJobLimits) -> Result<Self, WindowsSandboxError> {
            // SAFETY: null security attributes and anonymous job object name.
            let raw_job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
            let job_handle =
                OwnedHandle::new(raw_job).ok_or_else(|| WindowsSandboxError::Apply {
                    reason: format!("CreateJobObjectW failed: {}", io::Error::last_os_error()),
                })?;

            // Extended limits: NEVER set BREAKAWAY_OK or SILENT_BREAKAWAY_OK.
            let mut ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            let mut flags =
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;

            if !limits.allow_proc_spawn {
                flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                ext.BasicLimitInformation.ActiveProcessLimit = 1;
            }
            if let Some(data_bytes) = limits.data_bytes {
                flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
                ext.JobMemoryLimit = usize::try_from(data_bytes).unwrap_or(usize::MAX);
            }
            if let Some(cpu_100ns) = limits.cpu_time_100ns() {
                flags |= JOB_OBJECT_LIMIT_JOB_TIME;
                ext.BasicLimitInformation.PerJobUserTimeLimit = cpu_100ns;
            }
            ext.BasicLimitInformation.LimitFlags = flags;

            // SAFETY: `job_handle` is valid and `ext` matches `JobObjectExtendedLimitInformation`.
            let ok = unsafe {
                SetInformationJobObject(
                    job_handle.as_raw(),
                    JobObjectExtendedLimitInformation,
                    (&ext as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast::<c_void>(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                return Err(WindowsSandboxError::Apply {
                    reason: format!(
                        "SetInformationJobObject(ExtendedLimit) failed: {}",
                        io::Error::last_os_error()
                    ),
                });
            }

            // Always request IOCP notification rather than silent termination on CPU limit.
            let eoj = JOBOBJECT_END_OF_JOB_TIME_INFORMATION {
                EndOfJobTimeAction: JOB_OBJECT_POST_AT_END_OF_JOB,
            };
            // SAFETY: `job_handle` is valid and `eoj` matches `JobObjectEndOfJobTimeInformation`.
            let ok = unsafe {
                SetInformationJobObject(
                    job_handle.as_raw(),
                    JobObjectEndOfJobTimeInformation,
                    (&eoj as *const JOBOBJECT_END_OF_JOB_TIME_INFORMATION).cast::<c_void>(),
                    size_of::<JOBOBJECT_END_OF_JOB_TIME_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                return Err(WindowsSandboxError::Apply {
                    reason: format!(
                        "SetInformationJobObject(EndOfJobTime) failed: {}",
                        io::Error::last_os_error()
                    ),
                });
            }

            // Full UI restrictions.
            let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
                UIRestrictionsClass: JOB_OBJECT_UILIMIT_HANDLES
                    | JOB_OBJECT_UILIMIT_READCLIPBOARD
                    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
                    | JOB_OBJECT_UILIMIT_GLOBALATOMS
                    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                    | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                    | JOB_OBJECT_UILIMIT_DESKTOP
                    | JOB_OBJECT_UILIMIT_EXITWINDOWS,
            };
            // SAFETY: `job_handle` is valid and `ui` matches `JobObjectBasicUIRestrictions`.
            let ok = unsafe {
                SetInformationJobObject(
                    job_handle.as_raw(),
                    JobObjectBasicUIRestrictions,
                    (&ui as *const JOBOBJECT_BASIC_UI_RESTRICTIONS).cast::<c_void>(),
                    size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
                )
            };
            if ok == 0 {
                return Err(WindowsSandboxError::Apply {
                    reason: format!(
                        "SetInformationJobObject(BasicUIRestrictions) failed: {}",
                        io::Error::last_os_error()
                    ),
                });
            }

            // Associate the job with the shared completion port.
            let port = shared_port()?;
            let key = port.next_key.fetch_add(1, Ordering::Relaxed);
            let (zero_tx, _) = watch::channel(0u64);
            let shared = Arc::new(JobShared {
                job_handle: job_handle.as_raw() as usize,
                cpu_limit_hit: AtomicBool::new(false),
                memory_events: Mutex::new(Vec::new()),
                zero_generation: Mutex::new(0),
                zero_cv: Condvar::new(),
                zero_tx,
            });
            // Register before the association so no message finds an unknown key.
            port.jobs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(key, Arc::clone(&shared));
            let assoc = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
                CompletionKey: key as *mut c_void,
                CompletionPort: port.port.as_raw(),
            };
            // SAFETY: `job_handle` and the port handle are valid open handles.
            let ok = unsafe {
                SetInformationJobObject(
                    job_handle.as_raw(),
                    JobObjectAssociateCompletionPortInformation,
                    (&assoc as *const JOBOBJECT_ASSOCIATE_COMPLETION_PORT).cast::<c_void>(),
                    size_of::<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>() as u32,
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                port.jobs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&key);
                return Err(WindowsSandboxError::Apply {
                    reason: format!(
                        "SetInformationJobObject(AssociateCompletionPort) failed: {err}"
                    ),
                });
            }

            Ok(Self {
                shared,
                key,
                port,
                job_handle,
            })
        }

        /// Raw Win32 `HANDLE` for `PROC_THREAD_ATTRIBUTE_JOB_LIST`.
        pub fn raw_handle(&self) -> HANDLE {
            self.job_handle.as_raw()
        }

        /// Returns `true` if the completion thread observed `JOB_OBJECT_MSG_END_OF_JOB_TIME`.
        pub fn cpu_limit_hit(&self) -> bool {
            self.shared.cpu_limit_hit.load(Ordering::SeqCst)
        }

        /// Memory-limit events recorded for this job, oldest first.
        ///
        /// Covers `JOB_OBJECT_MSG_JOB_MEMORY_LIMIT` and
        /// `JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT`. At most 16 are kept.
        pub fn memory_events(&self) -> Vec<String> {
            self.shared
                .memory_events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        }

        /// Query the number of active processes currently inside this Job Object.
        pub fn active_process_count(&self) -> Result<u32, WindowsSandboxError> {
            let mut acct = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
            // SAFETY: `job_handle` is valid and `acct` matches `JobObjectBasicAccountingInformation`.
            let ok = unsafe {
                QueryInformationJobObject(
                    self.job_handle.as_raw(),
                    JobObjectBasicAccountingInformation,
                    (&mut acct as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast::<c_void>(),
                    size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(WindowsSandboxError::Apply {
                    reason: format!(
                        "QueryInformationJobObject(BasicAccounting) failed: {}",
                        io::Error::last_os_error()
                    ),
                });
            }
            Ok(acct.ActiveProcesses)
        }

        /// Terminate every process in the job immediately with `exit_code`.
        pub fn terminate(&self, exit_code: u32) -> Result<(), WindowsSandboxError> {
            // SAFETY: `job_handle` is a valid open job object handle.
            let ok = unsafe { TerminateJobObject(self.job_handle.as_raw(), exit_code) };
            if ok == 0 {
                return Err(WindowsSandboxError::Apply {
                    reason: format!("TerminateJobObject failed: {}", io::Error::last_os_error()),
                });
            }
            Ok(())
        }

        /// Call `TerminateJobObject` and poll `ActiveProcesses` up to 30 seconds
        /// until it reaches zero. Returns `Ok(true)` if drained, `Ok(false)` if
        /// processes remain after 30 seconds (RFC 0007 §3 stuck teardown).
        pub fn terminate_and_drain(&self) -> Result<bool, WindowsSandboxError> {
            self.terminate_and_drain_with_timeout(DEFAULT_DRAIN_TIMEOUT)
        }

        /// Call `TerminateJobObject` and wait until `ActiveProcesses` is zero or
        /// `timeout` elapses. `JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO` wakes the wait.
        pub fn terminate_and_drain_with_timeout(
            &self,
            timeout: Duration,
        ) -> Result<bool, WindowsSandboxError> {
            self.terminate(1)?;
            let deadline = Instant::now() + timeout;
            loop {
                let seen = *self
                    .shared
                    .zero_generation
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if self.active_process_count()? == 0 {
                    return Ok(true);
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Ok(false);
                }
                let guard = self
                    .shared
                    .zero_generation
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if *guard == seen {
                    let _ = self
                        .shared
                        .zero_cv
                        .wait_timeout(guard, remaining.min(DRAIN_RECHECK));
                }
            }
        }

        /// Async version of [`Self::terminate_and_drain_with_timeout`].
        pub async fn terminate_and_drain_async(
            &self,
            timeout: Duration,
        ) -> Result<bool, WindowsSandboxError> {
            self.terminate(1)?;
            let deadline = Instant::now() + timeout;
            // Subscribe before the first check so a zero message cannot slip by.
            let mut rx = self.shared.zero_tx.subscribe();
            loop {
                if self.active_process_count()? == 0 {
                    return Ok(true);
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Ok(false);
                }
                let _ = tokio::time::timeout(remaining.min(DRAIN_RECHECK), rx.changed()).await;
            }
        }
    }

    impl Drop for WindowsJobObject {
        fn drop(&mut self) {
            // Deregister before the job handle closes so the completion thread
            // never acts on a closed handle.
            self.port
                .jobs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.key);
        }
    }

    /// Check whether the current process can spawn keepers with
    /// `CREATE_BREAKAWAY_FROM_JOB` (RFC 0009 §3).
    pub fn check_keeper_breakaway_allowed() -> std::result::Result<(), String> {
        let mut in_job: i32 = 0;
        // SAFETY: `GetCurrentProcess()` returns a valid pseudo-handle and
        // `in_job` is stack storage for the `BOOL` output.
        let ok = unsafe { IsProcessInJob(GetCurrentProcess(), ptr::null_mut(), &mut in_job) };
        if ok == 0 {
            return Err(format!(
                "IsProcessInJob failed: {}",
                io::Error::last_os_error()
            ));
        }
        if in_job == 0 {
            return Ok(());
        }
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        // SAFETY: null job handle queries the current process's Job Object.
        let ok = unsafe {
            QueryInformationJobObject(
                ptr::null_mut(),
                JobObjectExtendedLimitInformation,
                (&mut info as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast::<c_void>(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(format!(
                "QueryInformationJobObject(JobObjectExtendedLimitInformation) failed: {}",
                io::Error::last_os_error()
            ));
        }
        let allowed = JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
        if (info.BasicLimitInformation.LimitFlags & allowed) != 0 {
            Ok(())
        } else {
            Err("current Windows Job Object does not allow breakaway (requires JOB_OBJECT_LIMIT_BREAKAWAY_OK or JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK)".to_owned())
        }
    }

    /// Return whether `peer_pid` belongs to `job` (RFC 0009 §6).
    pub fn is_peer_in_job(
        peer_pid: u32,
        job: &WindowsJobObject,
    ) -> Result<bool, WindowsSandboxError> {
        if peer_pid == 0 {
            return Err(WindowsSandboxError::Apply {
                reason: "invalid named pipe peer process id 0".to_owned(),
            });
        }
        // SAFETY: queries limited process info for `peer_pid`.
        let raw_proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, peer_pid) };
        let proc_handle = OwnedHandle::new(raw_proc).ok_or_else(|| WindowsSandboxError::Apply {
            reason: format!(
                "OpenProcess({peer_pid}) failed: {}",
                io::Error::last_os_error()
            ),
        })?;
        let mut in_job: i32 = 0;
        // SAFETY: `proc_handle` and `job.raw_handle()` are valid open handles.
        let ok = unsafe { IsProcessInJob(proc_handle.as_raw(), job.raw_handle(), &mut in_job) };
        if ok == 0 {
            return Err(WindowsSandboxError::Apply {
                reason: format!(
                    "IsProcessInJob({peer_pid}) failed: {}",
                    io::Error::last_os_error()
                ),
            });
        }
        Ok(in_job != 0)
    }
}

/// Check whether the current process allows launching keepers outside its
/// Job Object (RFC 0009 §3). Always returns `Ok(())` on non-Windows.
pub fn check_keeper_breakaway_allowed() -> std::result::Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        win::check_keeper_breakaway_allowed()
    }
    #[cfg(not(target_os = "windows"))]
    {
        Ok(())
    }
}

#[cfg(target_os = "windows")]
pub use win::{WindowsJobObject, is_peer_in_job};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EnforcementTier, ResourceLimits};

    #[test]
    fn from_policy_maps_spawn_memory_and_cpu_limits() {
        let policy = SandboxPolicy::from_parts(
            EnforcementTier::ProcessToken,
            Vec::new(),
            Vec::new(),
            false,
            false,
        )
        .with_limits(ResourceLimits {
            cpu_secs: Some(12),
            nofile: Some(1024),
            fsize_bytes: Some(4096),
            core_bytes: Some(0),
            data_bytes: Some(256 * 1024 * 1024),
        });

        let limits = WindowsJobLimits::from_policy(&policy);
        assert!(!limits.allow_proc_spawn);
        assert_eq!(limits.active_process_limit(), Some(1));
        assert_eq!(limits.data_bytes, Some(256 * 1024 * 1024));
        assert_eq!(limits.cpu_secs, Some(12));
        assert_eq!(limits.cpu_time_100ns(), Some(120_000_000));
    }

    #[test]
    fn from_policy_allows_unbounded_and_proc_spawn() {
        let policy = SandboxPolicy::from_parts(
            EnforcementTier::DevNone,
            Vec::new(),
            Vec::new(),
            true,
            false,
        )
        .with_limits(ResourceLimits {
            cpu_secs: None,
            nofile: None,
            fsize_bytes: None,
            core_bytes: None,
            data_bytes: None,
        });

        let limits = WindowsJobLimits::from_policy(&policy);
        assert!(limits.allow_proc_spawn);
        assert_eq!(limits.active_process_limit(), None);
        assert_eq!(limits.data_bytes, None);
        assert_eq!(limits.cpu_secs, None);
        assert_eq!(limits.cpu_time_100ns(), None);
    }

    #[test]
    fn cpu_time_100ns_saturates_huge_values() {
        let limits = WindowsJobLimits {
            allow_proc_spawn: true,
            data_bytes: None,
            cpu_secs: Some(u64::MAX),
        };
        let ticks = limits.cpu_time_100ns().expect("some ticks");
        assert!(ticks > 0);
        assert_eq!(ticks % 10_000_000, 0);
    }

    #[test]
    fn windows_job_limits_json_round_trips() {
        let limits = WindowsJobLimits {
            allow_proc_spawn: false,
            data_bytes: Some(512 * 1024 * 1024),
            cpu_secs: Some(90),
        };
        let json = serde_json::to_string(&limits).expect("serialize WindowsJobLimits");
        let decoded: WindowsJobLimits =
            serde_json::from_str(&json).expect("deserialize WindowsJobLimits");
        assert_eq!(decoded, limits);
    }
}
