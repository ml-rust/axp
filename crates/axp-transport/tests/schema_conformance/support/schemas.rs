//! Load the published schemas and build validators that never use the network.

use std::path::{Path, PathBuf};

use jsonschema::{Registry, Validator};
use serde_json::{Value, json};

pub fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

pub fn schema_dir(version: &str) -> PathBuf {
    workspace_root().join("schemas").join(version)
}

pub fn read_json(path: &Path) -> Value {
    let raw =
        std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

pub fn read_v1(file: &str) -> Value {
    read_json(&schema_dir("v1.0").join(file))
}

/// Every schema of `schemas/v1.0/`, registered under its `$id`.
///
/// A `$ref` between files resolves from the registry. An `$ref` that the registry
/// cannot answer is an error, so a test never reaches the network.
pub struct Schemas {
    registry: Registry<'static>,
}

impl Schemas {
    pub fn load() -> Self {
        let dir = schema_dir("v1.0");
        let mut registry = Registry::new();
        let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
            .expect("read schema dir")
            .map(|entry| entry.expect("dir entry").path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
            .collect();
        files.sort();
        for path in files {
            let doc = read_json(&path);
            let Some(id) = doc.get("$id").and_then(Value::as_str).map(str::to_owned) else {
                continue;
            };
            registry = registry
                .add(id, doc)
                .unwrap_or_else(|e| panic!("register {}: {e}", path.display()));
        }
        Self {
            registry: registry.prepare().expect("prepare registry"),
        }
    }

    /// Validator for `file`, or for the `#/...` fragment of it.
    pub fn validator(&self, file: &str, fragment: &str) -> Validator {
        let doc = read_v1(file);
        let id = doc["$id"].as_str().expect("$id");
        jsonschema::options()
            .offline()
            .with_registry(&self.registry)
            .build(&json!({ "$ref": format!("{id}{fragment}") }))
            .unwrap_or_else(|e| panic!("build validator for {file}{fragment}: {e}"))
    }
}

pub fn grants(items: &[&str]) -> Vec<axp_proto::Capability> {
    items
        .iter()
        .map(|g| axp_proto::Capability((*g).to_owned()))
        .collect()
}

pub fn errors_of(validator: &Validator, instance: &Value) -> Vec<String> {
    validator
        .iter_errors(instance)
        .map(|e| e.to_string())
        .collect()
}

pub fn assert_valid(validator: &Validator, instance: &Value, what: &str) {
    let errors = errors_of(validator, instance);
    assert!(
        errors.is_empty(),
        "{what} must match its schema.\ninstance: {instance}\nerrors: {errors:#?}"
    );
}

pub fn assert_invalid(validator: &Validator, instance: &Value, what: &str) {
    assert!(
        !validator.is_valid(instance),
        "{what} must be refused by its schema.\ninstance: {instance}"
    );
}
