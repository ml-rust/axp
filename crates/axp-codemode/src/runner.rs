//! WASM Component Model runner.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use wasmtime::{
    Config, Engine, OptLevel, Store, StoreContextMut, StoreLimits, StoreLimitsBuilder,
    UpdateDeadline,
    component::{Component, ComponentNamedList, Instance, Lift, Linker, TypedFunc},
};

use crate::{Error, Result};

/// Default exported function called by [`CodeModeRunner`].
pub const DEFAULT_ENTRYPOINT: &str = "run";

/// Default fuel budget charged to a component execution.
pub const DEFAULT_FUEL: u64 = 10_000_000;

/// Default epoch delta before an interrupt traps component execution.
pub const DEFAULT_EPOCH_DEADLINE: u64 = 1;

/// Default maximum size in bytes for a single linear memory.
pub const DEFAULT_MAX_MEMORY_BYTES: usize = 64 * 1024 * 1024;

/// Default maximum element count for a single table.
pub const DEFAULT_MAX_TABLE_ELEMENTS: usize = 10_000;

/// Default maximum number of core module instances per store.
pub const DEFAULT_MAX_INSTANCES: usize = 10;

/// Default maximum number of linear memories per store.
pub const DEFAULT_MAX_MEMORIES: usize = 4;

/// Default maximum number of tables per store.
pub const DEFAULT_MAX_TABLES: usize = 4;

/// Default maximum component binary size in bytes.
pub const DEFAULT_MAX_COMPONENT_BYTES: usize = 4 * 1024 * 1024;

/// Default maximum host capability invocations per component run.
pub const DEFAULT_MAX_CAPABILITY_INVOCATIONS: usize = 64;

/// Default maximum cumulative host capability I/O bytes per component run.
pub const DEFAULT_MAX_CAPABILITY_IO_BYTES: usize = 4 * 1024 * 1024;

/// Default fuel deducted per host capability invocation.
pub const DEFAULT_HOST_CALL_FUEL: u64 = 10_000;

/// Default maximum entrypoint string result size in bytes.
pub const DEFAULT_MAX_RESULT_BYTES: usize = 4 * 1024 * 1024;

/// Default root import name for a host-provided string result.
pub const DEFAULT_HOST_RESULT_IMPORT: &str = "host-result";

/// Default root import name for invoking a host-provided capability.
pub const DEFAULT_CAPABILITY_INVOKE_IMPORT: &str = "axp:capability/invoke";

/// Result returned by a host capability invocation handler.
pub type CapabilityInvokeResult = std::result::Result<String, String>;

/// Synchronous host callback used by `axp:capability/invoke`.
pub type CapabilityInvokeHandler =
    Arc<dyn Fn(&str, &str) -> CapabilityInvokeResult + Send + Sync + 'static>;

/// Result of one code-mode component execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutput {
    /// The exported function that was called.
    pub entrypoint: String,
    /// String returned by the component entrypoint, when it returns one.
    pub result: Option<String>,
}

/// Host imports available to a code-mode component.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostImports {
    /// String value exposed through the `host-result` root import.
    pub host_result: Option<String>,
}

/// Configuration for a [`CodeModeRunner`].
#[derive(Clone)]
pub struct RunnerConfig {
    /// Exported no-argument function to call after instantiation.
    pub entrypoint: String,
    /// Fuel budget for each run.
    pub fuel: u64,
    /// Maximum linear memory size per store in bytes.
    pub max_memory_bytes: usize,
    /// Maximum table element count per store.
    pub max_table_elements: usize,
    /// Maximum core module instances per store.
    pub max_instances: usize,
    /// Maximum linear memories per store.
    pub max_memories: usize,
    /// Maximum tables per store.
    pub max_tables: usize,
    /// Maximum component binary size in bytes.
    pub max_component_bytes: usize,
    /// Maximum host capability invocations per run.
    pub max_capability_invocations: usize,
    /// Maximum cumulative host capability input/output bytes per run.
    pub max_capability_io_bytes: usize,
    /// Fuel deducted per host capability invocation.
    pub host_call_fuel: u64,
    /// Maximum string size in bytes returned by the component entrypoint.
    pub max_result_bytes: usize,
    /// Host imports linked into each component instance.
    pub host_imports: HostImports,
    /// Optional handler linked as the `axp:capability/invoke` root import.
    pub capability_invoke: Option<CapabilityInvokeHandler>,
}

impl Default for RunnerConfig {
    fn default() -> Self {
        Self {
            entrypoint: DEFAULT_ENTRYPOINT.to_string(),
            fuel: DEFAULT_FUEL,
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            max_table_elements: DEFAULT_MAX_TABLE_ELEMENTS,
            max_instances: DEFAULT_MAX_INSTANCES,
            max_memories: DEFAULT_MAX_MEMORIES,
            max_tables: DEFAULT_MAX_TABLES,
            max_component_bytes: DEFAULT_MAX_COMPONENT_BYTES,
            max_capability_invocations: DEFAULT_MAX_CAPABILITY_INVOCATIONS,
            max_capability_io_bytes: DEFAULT_MAX_CAPABILITY_IO_BYTES,
            host_call_fuel: DEFAULT_HOST_CALL_FUEL,
            max_result_bytes: DEFAULT_MAX_RESULT_BYTES,
            host_imports: HostImports::default(),
            capability_invoke: None,
        }
    }
}

impl std::fmt::Debug for RunnerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunnerConfig")
            .field("entrypoint", &self.entrypoint)
            .field("fuel", &self.fuel)
            .field("max_memory_bytes", &self.max_memory_bytes)
            .field("max_table_elements", &self.max_table_elements)
            .field("max_instances", &self.max_instances)
            .field("max_memories", &self.max_memories)
            .field("max_tables", &self.max_tables)
            .field("max_component_bytes", &self.max_component_bytes)
            .field(
                "max_capability_invocations",
                &self.max_capability_invocations,
            )
            .field("max_capability_io_bytes", &self.max_capability_io_bytes)
            .field("host_call_fuel", &self.host_call_fuel)
            .field("max_result_bytes", &self.max_result_bytes)
            .field("host_imports", &self.host_imports)
            .field("capability_invoke", &self.capability_invoke.is_some())
            .finish()
    }
}

/// Shared WebAssembly engine reused across code-mode component executions.
#[derive(Clone)]
pub struct CodeModeEngine(Engine);

impl CodeModeEngine {
    /// Build a configured WebAssembly engine for code-mode execution.
    ///
    /// # Errors
    ///
    /// Returns an error if the underlying wasmtime engine cannot be configured.
    pub fn new() -> Result<Self> {
        let mut wasmtime_config = Config::new();
        wasmtime_config.wasm_component_model(true);
        wasmtime_config.consume_fuel(true);
        wasmtime_config.epoch_interruption(true);
        wasmtime_config.cranelift_opt_level(OptLevel::None);

        let engine = Engine::new(&wasmtime_config).map_err(Error::Engine)?;
        Ok(Self(engine))
    }
}

impl std::fmt::Debug for CodeModeEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CodeModeEngine").finish_non_exhaustive()
    }
}

/// Thread-safe handle that interrupts code-mode execution for one runner.
#[derive(Debug, Clone)]
pub struct CodeModeInterruptHandle {
    engine: Engine,
    interrupted: Arc<AtomicBool>,
}

impl CodeModeInterruptHandle {
    /// Request interruption of stores using this runner's engine.
    ///
    /// The next epoch check in a store whose deadline has been armed will trap.
    pub fn interrupt(&self) {
        self.interrupted.store(true, Ordering::Release);
        self.engine.increment_epoch();
    }
}

struct CodeModeStore {
    host_result: String,
    capability_invoke: Option<CapabilityInvokeHandler>,
    limits: StoreLimits,
    remaining_invocations: usize,
    remaining_io_bytes: usize,
    host_call_fuel: u64,
    in_host_call: bool,
}

fn check_not_interrupted(interrupt: &CodeModeInterruptHandle) -> Result<()> {
    if interrupt.interrupted.load(Ordering::Acquire) {
        return Err(Error::Run(wasmtime::Error::msg(
            "component execution interrupted",
        )));
    }
    Ok(())
}

fn charge_capability_io_bytes(data: &mut CodeModeStore, bytes: usize) -> wasmtime::Result<()> {
    let Some(next_io) = data.remaining_io_bytes.checked_sub(bytes) else {
        return Err(wasmtime::Error::msg(
            "capability invocation I/O byte limit exceeded",
        ));
    };
    data.remaining_io_bytes = next_io;
    Ok(())
}

fn execute_capability_invoke(
    store: &mut StoreContextMut<'_, CodeModeStore>,
    name: &str,
    params_json: &str,
) -> wasmtime::Result<(String,)> {
    {
        let data = store.data_mut();
        let Some(next_invocations) = data.remaining_invocations.checked_sub(1) else {
            return Err(wasmtime::Error::msg(
                "capability invocation count limit exceeded",
            ));
        };
        data.remaining_invocations = next_invocations;
    }

    let host_call_fuel = store.data().host_call_fuel;
    let remaining_fuel = store.get_fuel()?;
    let next_fuel = remaining_fuel
        .checked_sub(host_call_fuel)
        .ok_or_else(|| wasmtime::Error::msg("fuel exhausted during capability invocation"))?;
    store.set_fuel(next_fuel)?;

    let input_bytes = name.len().saturating_add(params_json.len());
    charge_capability_io_bytes(store.data_mut(), input_bytes)?;

    let handler = store
        .data()
        .capability_invoke
        .clone()
        .ok_or_else(|| wasmtime::Error::msg("capability invoke handler not configured"))?;

    let result = handler(name, params_json).map_err(wasmtime::Error::msg)?;
    charge_capability_io_bytes(store.data_mut(), result.len())?;

    Ok((result,))
}

fn call_entrypoint<R>(
    store: &mut Store<CodeModeStore>,
    entrypoint: TypedFunc<(), R>,
    interrupt: &CodeModeInterruptHandle,
) -> Result<R>
where
    R: ComponentNamedList + Lift,
{
    check_not_interrupted(interrupt)?;
    entrypoint.call(store, ()).map_err(Error::Run)
}

/// Runs WebAssembly components with configured host imports.
#[derive(Clone)]
pub struct CodeModeRunner {
    engine: Engine,
    config: RunnerConfig,
}

impl CodeModeRunner {
    /// Build a runner using the default entrypoint and fuel budget.
    ///
    /// # Errors
    ///
    /// Returns an error if the underlying wasmtime engine cannot be configured.
    pub fn new() -> Result<Self> {
        Self::with_config(RunnerConfig::default())
    }

    /// Build a runner with explicit configuration.
    ///
    /// # Errors
    ///
    /// Returns an error if the underlying wasmtime engine cannot be configured.
    pub fn with_config(config: RunnerConfig) -> Result<Self> {
        let engine = CodeModeEngine::new()?;
        Ok(Self::with_engine(&engine, config))
    }

    /// Build a runner sharing an existing [`CodeModeEngine`].
    pub fn with_engine(engine: &CodeModeEngine, config: RunnerConfig) -> Self {
        Self {
            engine: engine.0.clone(),
            config,
        }
    }

    /// Return a handle that can interrupt component execution from another thread.
    pub fn interrupt_handle(&self) -> CodeModeInterruptHandle {
        CodeModeInterruptHandle {
            engine: self.engine.clone(),
            interrupted: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Compile, instantiate, and call the configured component entrypoint.
    ///
    /// The component receives no WASI or ambient imports beyond those configured
    /// for this runner.
    ///
    /// # Errors
    ///
    /// Returns an error if the component fails to compile or instantiate, if the
    /// entrypoint is missing or has the wrong type, or if execution traps.
    pub fn run_component(&self, bytes: &[u8]) -> Result<RunOutput> {
        self.run_component_with_interrupt(bytes, &self.interrupt_handle())
    }

    fn build_linker(&self) -> Result<Linker<CodeModeStore>> {
        let mut linker = Linker::new(&self.engine);
        if self.config.host_imports.host_result.is_some() {
            linker
                .root()
                .func_wrap(
                    DEFAULT_HOST_RESULT_IMPORT,
                    |store: StoreContextMut<'_, CodeModeStore>, (): ()| {
                        Ok((store.data().host_result.clone(),))
                    },
                )
                .map_err(Error::Instantiate)?;
        }
        if self.config.capability_invoke.is_some() {
            linker
                .root()
                .func_wrap(
                    DEFAULT_CAPABILITY_INVOKE_IMPORT,
                    |mut store: StoreContextMut<'_, CodeModeStore>,
                     (name, params_json): (String, String)| {
                        if store.data().in_host_call {
                            return Err(wasmtime::Error::msg(
                                "reentrant host capability invocation is not allowed",
                            ));
                        }
                        store.data_mut().in_host_call = true;
                        let outcome = execute_capability_invoke(&mut store, &name, &params_json);
                        store.data_mut().in_host_call = false;
                        outcome
                    },
                )
                .map_err(Error::Instantiate)?;
        }
        Ok(linker)
    }

    fn build_store(&self, interrupt: &CodeModeInterruptHandle) -> Result<Store<CodeModeStore>> {
        let limits = StoreLimitsBuilder::new()
            .memory_size(self.config.max_memory_bytes)
            .table_elements(self.config.max_table_elements)
            .instances(self.config.max_instances)
            .memories(self.config.max_memories)
            .tables(self.config.max_tables)
            .trap_on_grow_failure(true)
            .build();

        let mut store = Store::new(
            &self.engine,
            CodeModeStore {
                host_result: self
                    .config
                    .host_imports
                    .host_result
                    .clone()
                    .unwrap_or_default(),
                capability_invoke: self.config.capability_invoke.clone(),
                limits,
                remaining_invocations: self.config.max_capability_invocations,
                remaining_io_bytes: self.config.max_capability_io_bytes,
                host_call_fuel: self.config.host_call_fuel,
                in_host_call: false,
            },
        );
        store.limiter(|s| &mut s.limits);
        store.set_fuel(self.config.fuel).map_err(Error::Fuel)?;
        store.set_epoch_deadline(DEFAULT_EPOCH_DEADLINE);
        let interrupted = Arc::clone(&interrupt.interrupted);
        store.epoch_deadline_callback(move |_| {
            if interrupted.load(Ordering::Acquire) {
                Err(wasmtime::Error::msg("component execution interrupted"))
            } else {
                Ok(UpdateDeadline::Continue(DEFAULT_EPOCH_DEADLINE))
            }
        });
        if interrupt.interrupted.load(Ordering::Acquire) {
            store.set_epoch_deadline(0);
        }
        Ok(store)
    }

    fn invoke_entrypoint(
        &self,
        store: &mut Store<CodeModeStore>,
        instance: &Instance,
        interrupt: &CodeModeInterruptHandle,
        requires_string_result: bool,
        accepts_string_result: bool,
    ) -> Result<Option<String>> {
        if requires_string_result {
            let entrypoint = instance
                .get_typed_func::<(), (String,)>(&mut *store, &self.config.entrypoint)
                .map_err(|source| Error::Entrypoint {
                    name: self.config.entrypoint.clone(),
                    source,
                })?;
            let (result,) = call_entrypoint(store, entrypoint, interrupt)?;
            Ok(Some(result))
        } else if accepts_string_result {
            match instance.get_typed_func::<(), (String,)>(&mut *store, &self.config.entrypoint) {
                Ok(entrypoint) => {
                    let (result,) = call_entrypoint(store, entrypoint, interrupt)?;
                    Ok(Some(result))
                }
                Err(string_source) => {
                    let entrypoint = instance
                        .get_typed_func::<(), ()>(&mut *store, &self.config.entrypoint)
                        .map_err(|_| Error::Entrypoint {
                            name: self.config.entrypoint.clone(),
                            source: string_source,
                        })?;
                    call_entrypoint(store, entrypoint, interrupt)?;
                    Ok(None)
                }
            }
        } else {
            let entrypoint = instance
                .get_typed_func::<(), ()>(&mut *store, &self.config.entrypoint)
                .map_err(|source| Error::Entrypoint {
                    name: self.config.entrypoint.clone(),
                    source,
                })?;
            call_entrypoint(store, entrypoint, interrupt)?;
            Ok(None)
        }
    }

    /// Compile, instantiate, and call the configured entrypoint with cancellation.
    ///
    /// The interrupt handle must come from this runner.
    ///
    /// # Errors
    ///
    /// Returns an error if the component fails to compile or instantiate, if the
    /// entrypoint is missing or has the wrong type, or if execution traps.
    pub fn run_component_with_interrupt(
        &self,
        bytes: &[u8],
        interrupt: &CodeModeInterruptHandle,
    ) -> Result<RunOutput> {
        if !Engine::same(&self.engine, &interrupt.engine) {
            return Err(Error::Run(wasmtime::Error::msg(
                "interrupt handle belongs to a different code-mode runner",
            )));
        }

        if bytes.len() > self.config.max_component_bytes {
            return Err(Error::Compile(wasmtime::Error::msg(format!(
                "component payload size {} exceeds limit of {} bytes",
                bytes.len(),
                self.config.max_component_bytes
            ))));
        }

        if !bytes.starts_with(b"\0asm") {
            return Err(Error::Compile(wasmtime::Error::msg(
                "component payload must be a binary WebAssembly component",
            )));
        }

        check_not_interrupted(interrupt)?;

        let component = Component::new(&self.engine, bytes).map_err(Error::Compile)?;
        let linker = self.build_linker()?;
        let mut store = self.build_store(interrupt)?;

        let instance = linker
            .instantiate(&mut store, &component)
            .map_err(Error::Instantiate)?;

        let requires_string_result = self.config.host_imports.host_result.is_some();
        let accepts_string_result =
            requires_string_result || self.config.capability_invoke.is_some();
        let result = self.invoke_entrypoint(
            &mut store,
            &instance,
            interrupt,
            requires_string_result,
            accepts_string_result,
        )?;

        if let Some(output) = result.as_ref() {
            if output.len() > self.config.max_result_bytes {
                return Err(Error::Run(wasmtime::Error::msg(format!(
                    "component result size {} exceeds limit of {} bytes",
                    output.len(),
                    self.config.max_result_bytes
                ))));
            }
        }

        Ok(RunOutput {
            entrypoint: self.config.entrypoint.clone(),
            result,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{atomic::AtomicUsize, mpsc};

    use super::*;

    fn compile_wat(wat: &str) -> Vec<u8> {
        wat::parse_str(wat).expect("valid wat")
    }

    fn capability_loop_component(calls: u32, post_loop_iters: u32) -> Vec<u8> {
        let wat = format!(
            r#"
        (component
          (import "axp:capability/invoke"
            (func $invoke (param "name" string) (param "params-json" string) (result string)))
          (core module $memory
            (memory (export "memory") 1)
            (global $next (mut i32) (i32.const 256))
            (data (i32.const 32) "say_hi")
            (data (i32.const 64) "{{}}")
            (func (export "cabi_realloc")
              (param i32 i32 i32 i32)
              (result i32)
              (local $ptr i32)
              global.get $next
              local.set $ptr
              global.get $next
              local.get 3
              i32.add
              global.set $next
              local.get $ptr))
          (core instance $memory-instance (instantiate $memory))
          (alias core export $memory-instance "memory" (core memory $memory-export))
          (alias core export $memory-instance "cabi_realloc" (core func $realloc))
          (core func $invoke-lowered
            (canon lower
              (func $invoke)
              (memory $memory-export)
              (realloc $realloc)
              string-encoding=utf8))
          (core instance $imports
            (export "axp:capability/invoke" (func $invoke-lowered)))
          (core instance $env
            (export "memory" (memory $memory-export)))
          (core module $m
            (import "" "axp:capability/invoke"
              (func $invoke-core (param i32 i32 i32 i32 i32)))
            (import "env" "memory" (memory 1))
            (func (export "run") (result i32)
              (local $remaining i32)
              (local $spins i32)
              i32.const {calls}
              local.set $remaining
              (block $invoke_done
                (loop $invoke_loop
                  local.get $remaining
                  i32.eqz
                  br_if $invoke_done
                  i32.const 32
                  i32.const 6
                  i32.const 64
                  i32.const 2
                  i32.const 0
                  call $invoke-core
                  local.get $remaining
                  i32.const 1
                  i32.sub
                  local.set $remaining
                  br $invoke_loop))
              i32.const {post_loop_iters}
              local.set $spins
              (block $spin_done
                (loop $spin_loop
                  local.get $spins
                  i32.eqz
                  br_if $spin_done
                  local.get $spins
                  i32.const 1
                  i32.sub
                  local.set $spins
                  br $spin_loop))
              i32.const 0))
          (core instance $i
            (instantiate $m
              (with "" (instance $imports))
              (with "env" (instance $env))))
          (alias core export $i "run" (core func $run))
          (func (export "run")
            (result string)
            (canon lift
              (core func $run)
              (memory $memory-export)
              (realloc $realloc)
              string-encoding=utf8)))
    "#
        );
        compile_wat(&wat)
    }

    const NOOP_COMPONENT: &str = r#"
        (component
          (core module $m
            (func (export "run")))
          (core instance $i (instantiate $m))
          (func (export "run") (canon lift (core func $i "run"))))
    "#;

    const LOOP_COMPONENT: &str = r#"
        (component
          (core module $m
            (func $run (export "run")
              (loop $again
                br $again)))
          (core instance $i (instantiate $m))
          (func (export "run") (canon lift (core func $i "run"))))
    "#;

    const HOST_RESULT_COMPONENT: &str = r#"
        (component
          (import "host-result" (func $host-result (result string)))
          (core module $memory
            (memory (export "memory") 1)
            (func (export "cabi_realloc")
              (param i32 i32 i32 i32)
              (result i32)
              i32.const 16))
          (core instance $memory-instance (instantiate $memory))
          (alias core export $memory-instance "memory" (core memory $memory-export))
          (alias core export $memory-instance "cabi_realloc" (core func $realloc))
          (core func $host-result-lowered
            (canon lower
              (func $host-result)
              (memory $memory-export)
              (realloc $realloc)
              string-encoding=utf8))
          (core instance $imports
            (export "host-result" (func $host-result-lowered)))
          (core instance $env
            (export "memory" (memory $memory-export)))
          (core module $m
            (import "" "host-result" (func $host-result-core (param i32)))
            (import "env" "memory" (memory 1))
            (func (export "run") (result i32)
              i32.const 0
              call $host-result-core
              i32.const 0))
          (core instance $i
            (instantiate $m
              (with "" (instance $imports))
              (with "env" (instance $env))))
          (alias core export $i "run" (core func $run))
          (func (export "run")
            (result string)
            (canon lift
              (core func $run)
              (memory $memory-export)
              (realloc $realloc)
              string-encoding=utf8)))
    "#;

    const CAPABILITY_INVOKE_COMPONENT: &str = r#"
        (component
          (import "axp:capability/invoke"
            (func $invoke (param "name" string) (param "params-json" string) (result string)))
          (core module $memory
            (memory (export "memory") 1)
            (global $next (mut i32) (i32.const 256))
            (data (i32.const 32) "say_hi")
            (data (i32.const 64) "{}")
            (func (export "cabi_realloc")
              (param i32 i32 i32 i32)
              (result i32)
              (local $ptr i32)
              global.get $next
              local.set $ptr
              global.get $next
              local.get 3
              i32.add
              global.set $next
              local.get $ptr))
          (core instance $memory-instance (instantiate $memory))
          (alias core export $memory-instance "memory" (core memory $memory-export))
          (alias core export $memory-instance "cabi_realloc" (core func $realloc))
          (core func $invoke-lowered
            (canon lower
              (func $invoke)
              (memory $memory-export)
              (realloc $realloc)
              string-encoding=utf8))
          (core instance $imports
            (export "axp:capability/invoke" (func $invoke-lowered)))
          (core instance $env
            (export "memory" (memory $memory-export)))
          (core module $m
            (import "" "axp:capability/invoke"
              (func $invoke-core (param i32 i32 i32 i32 i32)))
            (import "env" "memory" (memory 1))
            (func (export "run") (result i32)
              i32.const 32
              i32.const 6
              i32.const 64
              i32.const 2
              i32.const 0
              call $invoke-core
              i32.const 0))
          (core instance $i
            (instantiate $m
              (with "" (instance $imports))
              (with "env" (instance $env))))
          (alias core export $i "run" (core func $run))
          (func (export "run")
            (result string)
            (canon lift
              (core func $run)
              (memory $memory-export)
              (realloc $realloc)
              string-encoding=utf8)))
    "#;

    #[test]
    fn runs_no_arg_component_entrypoint() {
        let runner = CodeModeRunner::new().expect("runner config");

        let output = runner
            .run_component(&compile_wat(NOOP_COMPONENT))
            .expect("component should run");

        assert_eq!(output.entrypoint, DEFAULT_ENTRYPOINT);
        assert_eq!(output.result, None);
    }

    #[test]
    fn returns_configured_host_result() {
        let runner = CodeModeRunner::with_config(RunnerConfig {
            host_imports: HostImports {
                host_result: Some("ready".to_string()),
            },
            ..RunnerConfig::default()
        })
        .expect("runner config");

        let output = runner
            .run_component(&compile_wat(HOST_RESULT_COMPONENT))
            .expect("component should run");

        assert_eq!(output.entrypoint, DEFAULT_ENTRYPOINT);
        assert_eq!(output.result, Some("ready".to_string()));
    }

    #[test]
    fn missing_host_result_import_fails_without_config() {
        let runner = CodeModeRunner::new().expect("runner config");

        let err = runner
            .run_component(&compile_wat(HOST_RESULT_COMPONENT))
            .expect_err("missing import should fail");

        assert!(matches!(err, Error::Instantiate(_)));
    }

    #[test]
    fn invokes_configured_capability_handler() {
        let runner = CodeModeRunner::with_config(RunnerConfig {
            capability_invoke: Some(Arc::new(|name, params_json| {
                Ok(format!("{name}:{params_json}"))
            })),
            ..RunnerConfig::default()
        })
        .expect("runner config");

        let output = runner
            .run_component(&compile_wat(CAPABILITY_INVOKE_COMPONENT))
            .expect("component should run");

        assert_eq!(output.entrypoint, DEFAULT_ENTRYPOINT);
        assert_eq!(output.result, Some("say_hi:{}".to_string()));
    }

    #[test]
    fn missing_capability_invoke_import_fails_without_config() {
        let runner = CodeModeRunner::new().expect("runner config");

        let err = runner
            .run_component(&compile_wat(CAPABILITY_INVOKE_COMPONENT))
            .expect_err("missing import should fail");

        assert!(matches!(err, Error::Instantiate(_)));
    }

    #[test]
    fn capability_handler_error_traps_run() {
        let runner = CodeModeRunner::with_config(RunnerConfig {
            capability_invoke: Some(Arc::new(|_, _| Err("handler failed".to_string()))),
            ..RunnerConfig::default()
        })
        .expect("runner config");

        let err = runner
            .run_component(&compile_wat(CAPABILITY_INVOKE_COMPONENT))
            .expect_err("handler error should trap");

        assert!(matches!(err, Error::Run(_)));
        assert!(
            err.to_string().contains("handler failed"),
            "error display should include cause: {err}"
        );
    }

    #[test]
    fn missing_entrypoint_errors_before_run() {
        let runner = CodeModeRunner::with_config(RunnerConfig {
            entrypoint: "missing".to_string(),
            ..RunnerConfig::default()
        })
        .expect("runner config");

        let err = runner
            .run_component(&compile_wat(NOOP_COMPONENT))
            .expect_err("missing export should fail");

        assert!(matches!(err, Error::Entrypoint { .. }));
    }

    #[test]
    fn fuel_exhaustion_stops_component() {
        let runner = CodeModeRunner::with_config(RunnerConfig {
            fuel: 1_000,
            ..RunnerConfig::default()
        })
        .expect("runner config");

        let err = runner
            .run_component(&compile_wat(LOOP_COMPONENT))
            .expect_err("loop should exhaust fuel");

        assert!(matches!(err, Error::Run(_)));
    }

    #[test]
    fn interrupt_handle_stops_looping_component() {
        let runner = CodeModeRunner::with_config(RunnerConfig {
            fuel: u64::MAX,
            ..RunnerConfig::default()
        })
        .expect("runner config");
        let interrupt = runner.interrupt_handle();
        let run_interrupt = interrupt.clone();
        let bytes = compile_wat(LOOP_COMPONENT);

        let run =
            std::thread::spawn(move || runner.run_component_with_interrupt(&bytes, &run_interrupt));
        std::thread::sleep(std::time::Duration::from_millis(50));
        interrupt.interrupt();

        let result = run.join().expect("runner thread");
        assert!(matches!(result, Err(Error::Run(_))));
    }

    #[test]
    fn foreign_interrupt_handle_is_rejected() {
        let runner = CodeModeRunner::new().expect("runner config");
        let foreign_runner = CodeModeRunner::new().expect("runner config");
        let foreign_interrupt = foreign_runner.interrupt_handle();
        let bytes = compile_wat(NOOP_COMPONENT);

        assert!(matches!(
            runner.run_component_with_interrupt(&bytes, &foreign_interrupt),
            Err(Error::Run(source)) if source.to_string() == "interrupt handle belongs to a different code-mode runner"
        ));
    }

    #[test]
    fn memory_growth_exceeding_limit_traps() {
        let grow_component = compile_wat(
            r#"
            (component
              (core module $m
                (memory 1)
                (func (export "run")
                  (drop (memory.grow (i32.const 2)))))
              (core instance $i (instantiate $m))
              (func (export "run") (canon lift (core func $i "run"))))
            "#,
        );
        let runner = CodeModeRunner::with_config(RunnerConfig {
            max_memory_bytes: 2 * 65_536,
            ..RunnerConfig::default()
        })
        .expect("runner config");

        let err = runner
            .run_component(&grow_component)
            .expect_err("memory growth beyond limit should trap");

        assert!(matches!(err, Error::Run(_)));
    }

    #[test]
    fn concurrent_shared_engine_interrupt_isolates_other_run() {
        let engine = CodeModeEngine::new().expect("shared engine");
        let runner_a = CodeModeRunner::with_engine(
            &engine,
            RunnerConfig {
                fuel: u64::MAX,
                ..RunnerConfig::default()
            },
        );
        let interrupt_a = runner_a.interrupt_handle();
        let run_a_interrupt = interrupt_a.clone();
        let loop_bytes = compile_wat(LOOP_COMPONENT);

        let (b_entered_tx, b_entered_rx) = mpsc::channel();
        let (b_release_tx, b_release_rx) = mpsc::channel();
        let b_release_rx = Arc::new(std::sync::Mutex::new(b_release_rx));
        let runner_b = CodeModeRunner::with_engine(
            &engine,
            RunnerConfig {
                capability_invoke: Some(Arc::new(move |_, _| {
                    b_entered_tx.send(()).expect("signal entry");
                    b_release_rx
                        .lock()
                        .expect("release lock")
                        .recv()
                        .expect("release signal");
                    Ok("ok".to_string())
                })),
                ..RunnerConfig::default()
            },
        );
        let b_bytes = capability_loop_component(1, 20);

        let handle_b = std::thread::spawn(move || runner_b.run_component(&b_bytes));
        b_entered_rx.recv().expect("runner B entered capability");

        let handle_a = std::thread::spawn(move || {
            runner_a.run_component_with_interrupt(&loop_bytes, &run_a_interrupt)
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        interrupt_a.interrupt();

        let result_a = handle_a.join().expect("runner A thread");
        assert!(matches!(result_a, Err(Error::Run(_))));

        b_release_tx.send(()).expect("release runner B");
        let result_b = handle_b.join().expect("runner B thread");
        assert_eq!(
            result_b.expect("runner B should succeed").result,
            Some("ok".to_string())
        );
    }

    #[test]
    fn capability_invocation_count_cap_traps() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_counter = Arc::clone(&calls);
        let runner = CodeModeRunner::with_config(RunnerConfig {
            max_capability_invocations: 2,
            capability_invoke: Some(Arc::new(move |_, _| {
                calls_counter.fetch_add(1, Ordering::SeqCst);
                Ok("ok".to_string())
            })),
            ..RunnerConfig::default()
        })
        .expect("runner config");

        let err = runner
            .run_component(&capability_loop_component(3, 0))
            .expect_err("exceeding invocation cap should trap");

        assert!(matches!(err, Error::Run(_)));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn capability_io_byte_cap_traps() {
        let input_calls = Arc::new(AtomicUsize::new(0));
        let input_calls_counter = Arc::clone(&input_calls);
        let input_runner = CodeModeRunner::with_config(RunnerConfig {
            max_capability_io_bytes: 7,
            capability_invoke: Some(Arc::new(move |_, _| {
                input_calls_counter.fetch_add(1, Ordering::SeqCst);
                Ok("ok".to_string())
            })),
            ..RunnerConfig::default()
        })
        .expect("runner config");

        let input_err = input_runner
            .run_component(&compile_wat(CAPABILITY_INVOKE_COMPONENT))
            .expect_err("input exceeding I/O cap should trap");
        assert!(matches!(input_err, Error::Run(_)));
        assert_eq!(input_calls.load(Ordering::SeqCst), 0);

        let output_runner = CodeModeRunner::with_config(RunnerConfig {
            max_capability_io_bytes: 12,
            capability_invoke: Some(Arc::new(|_, _| Ok("0123456789".to_string()))),
            ..RunnerConfig::default()
        })
        .expect("runner config");

        let output_err = output_runner
            .run_component(&compile_wat(CAPABILITY_INVOKE_COMPONENT))
            .expect_err("output exceeding remaining I/O cap should trap");
        assert!(matches!(output_err, Error::Run(_)));
    }

    #[test]
    fn capability_host_call_fuel_exhaustion_traps() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_counter = Arc::clone(&calls);
        let runner = CodeModeRunner::with_config(RunnerConfig {
            fuel: 5_000,
            host_call_fuel: 4_000,
            capability_invoke: Some(Arc::new(move |_, _| {
                calls_counter.fetch_add(1, Ordering::SeqCst);
                Ok("ok".to_string())
            })),
            ..RunnerConfig::default()
        })
        .expect("runner config");

        let err = runner
            .run_component(&capability_loop_component(2, 0))
            .expect_err("host call fuel exhaustion should trap");

        assert!(matches!(err, Error::Run(_)));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn oversized_component_rejected_before_compile() {
        let bytes = compile_wat(NOOP_COMPONENT);
        let runner = CodeModeRunner::with_config(RunnerConfig {
            max_component_bytes: 8,
            ..RunnerConfig::default()
        })
        .expect("runner config");

        let err = runner
            .run_component(&bytes)
            .expect_err("oversized component should fail before compile");

        assert!(matches!(err, Error::Compile(_)));
    }

    #[test]
    fn text_wat_rejected_in_binary_mode() {
        let runner = CodeModeRunner::new().expect("runner config");

        let err = runner
            .run_component(NOOP_COMPONENT.as_bytes())
            .expect_err("WAT text should be rejected in binary-only mode");

        assert!(matches!(err, Error::Compile(_)));
    }

    #[test]
    fn entrypoint_result_exceeding_max_result_bytes_traps() {
        let runner = CodeModeRunner::with_config(RunnerConfig {
            max_result_bytes: 5,
            host_imports: HostImports {
                host_result: Some("0123456789".to_string()),
            },
            ..RunnerConfig::default()
        })
        .expect("runner config");

        let err = runner
            .run_component(&compile_wat(HOST_RESULT_COMPONENT))
            .expect_err("oversized entrypoint result should fail");

        assert!(matches!(err, Error::Run(_)));
    }
}
