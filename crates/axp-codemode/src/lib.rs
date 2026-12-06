//! `axp-codemode` — WASM Component Model execution support.
//!
//! This crate owns the in-process WebAssembly runtime used by AXP code-mode
//! jobs.

mod error;
mod runner;

pub use error::{Error, Result};
pub use runner::{
    CapabilityInvokeHandler, CapabilityInvokeResult, CodeModeEngine, CodeModeInterruptHandle,
    CodeModeRunner, DEFAULT_CAPABILITY_INVOKE_IMPORT, DEFAULT_ENTRYPOINT, DEFAULT_EPOCH_DEADLINE,
    DEFAULT_FUEL, DEFAULT_HOST_CALL_FUEL, DEFAULT_HOST_RESULT_IMPORT,
    DEFAULT_MAX_CAPABILITY_INVOCATIONS, DEFAULT_MAX_CAPABILITY_IO_BYTES,
    DEFAULT_MAX_COMPONENT_BYTES, DEFAULT_MAX_INSTANCES, DEFAULT_MAX_MEMORIES,
    DEFAULT_MAX_MEMORY_BYTES, DEFAULT_MAX_RESULT_BYTES, DEFAULT_MAX_TABLE_ELEMENTS,
    DEFAULT_MAX_TABLES, HostImports, RunOutput, RunnerConfig,
};
