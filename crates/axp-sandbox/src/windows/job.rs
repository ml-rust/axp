//! Windows Job Object limits, UI restrictions, and CPU-time IOCP watcher (RFC 0007 §3).

use crate::SandboxPolicy;

/// Job Object limits derived from [`crate::ResourceLimits`] and
/// [`SandboxPolicy::allow_proc_spawn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    use std::ffi::c_void;
    use std::io;
    use std::mem::size_of;
    use std::ptr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::IO::{
        CreateIoCompletionPort, GetQueuedCompletionStatus, OVERLAPPED, PostQueuedCompletionStatus,
    };
    use windows_sys::Win32::System::JobObjects::{
        CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
        JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_JOB_MEMORY,
        JOB_OBJECT_LIMIT_JOB_TIME, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOB_OBJECT_POST_AT_END_OF_JOB, JOB_OBJECT_UILIMIT_DESKTOP,
        JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
        JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES,
        JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS,
        JOB_OBJECT_UILIMIT_WRITECLIPBOARD, JOBOBJECT_ASSOCIATE_COMPLETION_PORT,
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_BASIC_UI_RESTRICTIONS,
        JOBOBJECT_END_OF_JOB_TIME_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectAssociateCompletionPortInformation, JobObjectBasicAccountingInformation,
        JobObjectBasicUIRestrictions, JobObjectEndOfJobTimeInformation,
        JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
        TerminateJobObject,
    };
    use windows_sys::Win32::System::Threading::INFINITE;

    use super::WindowsJobLimits;
    use crate::windows::WindowsSandboxError;
    use crate::windows::profile::OwnedHandle;

    /// Notification code posted by Windows when `JOB_OBJECT_POST_AT_END_OF_JOB` fires.
    const JOB_OBJECT_MSG_END_OF_JOB_TIME: u32 = 1;
    const JOB_COMPLETION_KEY: usize = 1;
    const SHUTDOWN_COMPLETION_KEY: usize = 2;
    const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

    #[derive(Clone, Copy)]
    struct SendRawHandle(HANDLE);

    // SAFETY: Windows kernel handles (Job Object, IOCP) are process-global and
    // safe to reference across threads until closed in `WindowsJobObject::drop`
    // after joining the watcher thread.
    unsafe impl Send for SendRawHandle {}

    /// RAII wrapper around a Win32 Job Object and its CPU-limit IOCP watcher.
    #[derive(Debug)]
    pub struct WindowsJobObject {
        watcher: Option<JoinHandle<()>>,
        cpu_limit_hit: Arc<AtomicBool>,
        iocp_handle: OwnedHandle,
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

            // Create IOCP and associate with the job object.
            // SAFETY: `INVALID_HANDLE_VALUE` creates an unbound I/O completion port.
            let raw_iocp =
                unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, ptr::null_mut(), 0, 1) };
            let iocp_handle =
                OwnedHandle::new(raw_iocp).ok_or_else(|| WindowsSandboxError::Apply {
                    reason: format!(
                        "CreateIoCompletionPort failed: {}",
                        io::Error::last_os_error()
                    ),
                })?;

            let assoc = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
                CompletionKey: JOB_COMPLETION_KEY as *mut c_void,
                CompletionPort: iocp_handle.as_raw(),
            };
            // SAFETY: `job_handle` and `iocp_handle` are valid open handles.
            let ok = unsafe {
                SetInformationJobObject(
                    job_handle.as_raw(),
                    JobObjectAssociateCompletionPortInformation,
                    (&assoc as *const JOBOBJECT_ASSOCIATE_COMPLETION_PORT).cast::<c_void>(),
                    size_of::<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>() as u32,
                )
            };
            if ok == 0 {
                return Err(WindowsSandboxError::Apply {
                    reason: format!(
                        "SetInformationJobObject(AssociateCompletionPort) failed: {}",
                        io::Error::last_os_error()
                    ),
                });
            }

            let cpu_limit_hit = Arc::new(AtomicBool::new(false));
            let watcher_flag = Arc::clone(&cpu_limit_hit);
            let iocp_raw = SendRawHandle(iocp_handle.as_raw());
            let job_raw = SendRawHandle(job_handle.as_raw());

            let watcher = std::thread::Builder::new()
                .name("axp-win-job-iocp".to_string())
                .spawn(move || {
                    let iocp = iocp_raw;
                    let job = job_raw;
                    loop {
                        let mut bytes_transferred: u32 = 0;
                        let mut completion_key: usize = 0;
                        let mut overlapped: *mut OVERLAPPED = ptr::null_mut();
                        // SAFETY: `iocp.0` remains open until `Drop` posts `SHUTDOWN_COMPLETION_KEY`
                        // and joins this thread.
                        let ok = unsafe {
                            GetQueuedCompletionStatus(
                                iocp.0,
                                &mut bytes_transferred,
                                &mut completion_key,
                                &mut overlapped,
                                INFINITE,
                            )
                        };
                        if ok == 0 && overlapped.is_null() {
                            break;
                        }
                        if completion_key == SHUTDOWN_COMPLETION_KEY {
                            break;
                        }
                        if completion_key == JOB_COMPLETION_KEY
                            && bytes_transferred == JOB_OBJECT_MSG_END_OF_JOB_TIME
                        {
                            // Record the cause BEFORE terminating so exit observers see CpuTimeLimit.
                            watcher_flag.store(true, Ordering::SeqCst);
                            // SAFETY: `job.0` remains open until this thread exits and is joined.
                            unsafe {
                                let _ = TerminateJobObject(job.0, 1);
                            }
                        }
                    }
                })
                .map_err(|e| WindowsSandboxError::Apply {
                    reason: format!("failed to spawn job IOCP watcher thread: {e}"),
                })?;

            Ok(Self {
                watcher: Some(watcher),
                cpu_limit_hit,
                iocp_handle,
                job_handle,
            })
        }

        /// Raw Win32 `HANDLE` for `PROC_THREAD_ATTRIBUTE_JOB_LIST`.
        pub fn raw_handle(&self) -> HANDLE {
            self.job_handle.as_raw()
        }

        /// Returns `true` if the IOCP watcher observed `JOB_OBJECT_MSG_END_OF_JOB_TIME`.
        pub fn cpu_limit_hit(&self) -> bool {
            self.cpu_limit_hit.load(Ordering::SeqCst)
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

        /// Call `TerminateJobObject` and poll `ActiveProcesses` until zero or
        /// `timeout` elapses.
        pub fn terminate_and_drain_with_timeout(
            &self,
            timeout: Duration,
        ) -> Result<bool, WindowsSandboxError> {
            self.terminate(1)?;
            let start = Instant::now();
            let mut backoff = Duration::from_millis(5);
            loop {
                if self.active_process_count()? == 0 {
                    return Ok(true);
                }
                if start.elapsed() >= timeout {
                    return Ok(false);
                }
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(Duration::from_millis(50));
            }
        }

        /// Async version of [`Self::terminate_and_drain_with_timeout`] that yields
        /// to the Tokio runtime between `QueryInformationJobObject` polls.
        pub async fn terminate_and_drain_async(
            &self,
            timeout: Duration,
        ) -> Result<bool, WindowsSandboxError> {
            self.terminate(1)?;
            let start = Instant::now();
            let mut backoff = Duration::from_millis(5);
            loop {
                if self.active_process_count()? == 0 {
                    return Ok(true);
                }
                if start.elapsed() >= timeout {
                    return Ok(false);
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_millis(50));
            }
        }
    }

    impl Drop for WindowsJobObject {
        fn drop(&mut self) {
            if let Some(handle) = self.watcher.take() {
                // SAFETY: `iocp_handle` is still open; posting `SHUTDOWN_COMPLETION_KEY`
                // wakes the blocking `GetQueuedCompletionStatus` call so `join()` returns.
                unsafe {
                    let _ = PostQueuedCompletionStatus(
                        self.iocp_handle.as_raw(),
                        0,
                        SHUTDOWN_COMPLETION_KEY,
                        ptr::null(),
                    );
                }
                let _ = handle.join();
            }
        }
    }
}

#[cfg(target_os = "windows")]
pub use win::WindowsJobObject;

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
}
