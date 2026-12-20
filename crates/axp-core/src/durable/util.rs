//! Shared helpers for durable host state I/O and diagnostics.

/// Run blocking store I/O, such as a commit that waits for the disk.
///
/// On a multi-thread Tokio runtime, the worker hands its other tasks to the
/// rest of the pool first, so a slow disk never stalls them. Elsewhere,
/// including a current-thread runtime, `f` runs inline.
pub(crate) fn blocking<R>(f: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

/// Write one line to the host's standard error, prefixed for durable state.
pub(crate) fn log_line(msg: &str) {
    eprintln!("[axp-durable] {msg}");
}
