//! The published `schemas/v1.0` files, embedded in the binary.
//!
//! References between files resolve from an in-memory registry, so a run never
//! reads the repository and never uses the network.

use std::collections::HashMap;

use jsonschema::Registry;
use serde_json::{Value, json};

include!(concat!(env!("OUT_DIR"), "/schema_files.rs"));

/// Name of the file that lists every `details.reason`.
pub(crate) const REASONS_FILE: &str = "error-reasons.json";

/// Validators for every published schema.
pub(crate) struct Schemas {
    registry: Registry<'static>,
    /// `$id` of each embedded file that has one.
    ids: HashMap<&'static str, String>,
}

impl Schemas {
    /// Register every embedded schema under its `$id`.
    pub(crate) fn load() -> Result<Self, String> {
        let mut registry = Registry::new();
        let mut ids = HashMap::new();
        for (name, text) in SCHEMA_FILES {
            let doc: Value = serde_json::from_str(text)
                .map_err(|e| format!("schema {name} is not JSON: {e}"))?;
            let Some(id) = doc.get("$id").and_then(Value::as_str).map(str::to_owned) else {
                continue;
            };
            ids.insert(*name, id.clone());
            registry = registry
                .add(id, doc)
                .map_err(|e| format!("cannot register schema {name}: {e}"))?;
        }
        let registry = registry
            .prepare()
            .map_err(|e| format!("cannot prepare the schema registry: {e}"))?;
        Ok(Self { registry, ids })
    }

    /// Check `instance` against `file`, or against the `#/...` fragment of it.
    pub(crate) fn check(&self, file: &str, fragment: &str, instance: &Value) -> Result<(), String> {
        let id = self.id_of(file)?;
        let validator = jsonschema::options()
            .offline()
            .with_registry(&self.registry)
            .build(&json!({ "$ref": format!("{id}{fragment}") }))
            .map_err(|e| format!("cannot build the validator for {file}{fragment}: {e}"))?;
        let errors: Vec<String> = validator
            .iter_errors(instance)
            .take(4)
            .map(|e| e.to_string())
            .collect();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "does not match {file}{fragment}: {}. Instance: {}",
                errors.join("; "),
                clip(&instance.to_string(), 300)
            ))
        }
    }

    fn id_of(&self, file: &str) -> Result<String, String> {
        if raw(file).is_none() {
            return Err(format!("no embedded schema named {file}"));
        }
        self.ids
            .get(file)
            .cloned()
            .ok_or_else(|| format!("schema {file} has no $id"))
    }
}

/// Text of an embedded schema file.
pub(crate) fn raw(file: &str) -> Option<&'static str> {
    SCHEMA_FILES
        .iter()
        .find(|(name, _)| *name == file)
        .map(|(_, text)| *text)
}

/// Cut `text` to at most `max` characters.
pub(crate) fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_owned()
    } else {
        let head: String = text.chars().take(max).collect();
        format!("{head}...")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_embedded_schema_registers_and_the_catalog_is_present() {
        let schemas = Schemas::load().expect("schemas load");
        assert!(raw(REASONS_FILE).is_some());
        schemas
            .check("common.json", "#/$defs/safe_u64", &json!(7))
            .expect("7 is a safe integer");
        assert!(
            schemas
                .check(
                    "common.json",
                    "#/$defs/safe_u64",
                    &json!(9_007_199_254_740_992_u64)
                )
                .is_err()
        );
    }

    #[test]
    fn the_embedded_list_matches_the_directory() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/v1.0");
        let on_disk = std::fs::read_dir(dir)
            .expect("read schema dir")
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("json"))
            .count();
        assert_eq!(on_disk, SCHEMA_FILES.len());
    }
}
