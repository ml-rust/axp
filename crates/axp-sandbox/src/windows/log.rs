//! Runtime diagnostic log sink for the Windows sandbox backend.

type LogSink = Box<dyn Fn(&str) + Send + Sync>;

static LOG_SINK: std::sync::OnceLock<LogSink> = std::sync::OnceLock::new();

/// Route runtime log lines of the Windows sandbox to `sink`.
///
/// The first call wins and later calls return `false`. Without a sink, lines
/// go to standard error.
pub fn set_log_sink(sink: impl Fn(&str) + Send + Sync + 'static) -> bool {
    LOG_SINK.set(Box::new(sink)).is_ok()
}

/// Write one runtime log line, for example a stuck teardown or a removal error.
pub fn log_line(message: &str) {
    match LOG_SINK.get() {
        Some(sink) => sink(message),
        None => eprintln!("[axp-sandbox] {message}"),
    }
}
