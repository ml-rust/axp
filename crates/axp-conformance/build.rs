//! Lists `schemas/v1.0/*.json` at build time, so the binary embeds every schema
//! and runs outside the repository.

use std::env;
use std::fs;
use std::path::PathBuf;

fn run() -> Result<(), String> {
    let manifest = env::var("CARGO_MANIFEST_DIR").map_err(|e| e.to_string())?;
    let out_dir = env::var("OUT_DIR").map_err(|e| e.to_string())?;
    let schema_dir = PathBuf::from(manifest).join("../../schemas/v1.0");
    println!("cargo:rerun-if-changed={}", schema_dir.display());

    let mut names = Vec::new();
    let entries = fs::read_dir(&schema_dir)
        .map_err(|e| format!("cannot read {}: {e}", schema_dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.extension().and_then(|e| e.to_str()) == Some("json")
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
        {
            names.push(name.to_owned());
        }
    }
    names.sort();

    let mut source = String::from("pub(crate) const SCHEMA_FILES: &[(&str, &str)] = &[\n");
    for name in &names {
        let path = schema_dir.join(name);
        source.push_str(&format!(
            "    ({name:?}, include_str!({:?})),\n",
            path.display().to_string()
        ));
    }
    source.push_str("];\n");
    fs::write(PathBuf::from(out_dir).join("schema_files.rs"), source).map_err(|e| e.to_string())
}

fn main() {
    if let Err(message) = run() {
        eprintln!("axp-conformance build script: {message}");
        std::process::exit(1);
    }
}
