//! The reason catalog of `schemas/v1.0/error-reasons.json`.
//!
//! The suite reads its expectations from the catalog, so a reason that the
//! suite expects always exists there, and the code and kind come from one place.

use std::collections::HashMap;

use serde_json::Value;

use crate::schemas;

/// One `details.reason` that a server can promise.
#[derive(Debug, Clone)]
pub(crate) struct Reason {
    pub kind: String,
    pub code: Option<i64>,
}

/// Every reason and the HTTP status of every JSON-RPC code.
#[derive(Debug)]
pub(crate) struct Catalog {
    reasons: HashMap<String, Reason>,
    statuses: HashMap<String, u16>,
}

impl Catalog {
    pub(crate) fn load() -> Result<Self, String> {
        let text = schemas::raw(schemas::REASONS_FILE)
            .ok_or_else(|| "the reason catalog is not embedded".to_owned())?;
        let doc: Value = serde_json::from_str(text)
            .map_err(|e| format!("the reason catalog is not JSON: {e}"))?;

        let mut statuses = HashMap::new();
        let map = doc
            .get("http_status_by_jsonrpc_code")
            .and_then(Value::as_object)
            .ok_or_else(|| "the catalog has no http_status_by_jsonrpc_code".to_owned())?;
        for (code, status) in map {
            let status = status
                .as_u64()
                .and_then(|s| u16::try_from(s).ok())
                .ok_or_else(|| format!("bad HTTP status for code {code}"))?;
            statuses.insert(code.clone(), status);
        }

        let mut reasons = HashMap::new();
        let list = doc
            .get("reasons")
            .and_then(Value::as_array)
            .ok_or_else(|| "the catalog has no reasons list".to_owned())?;
        for entry in list {
            let name = entry
                .get("reason")
                .and_then(Value::as_str)
                .ok_or_else(|| "a catalog entry has no reason".to_owned())?;
            let kind = entry
                .get("kind")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("catalog entry {name} has no kind"))?;
            reasons.insert(
                name.to_owned(),
                Reason {
                    kind: kind.to_owned(),
                    code: entry.get("jsonrpc_code").and_then(Value::as_i64),
                },
            );
        }
        Ok(Self { reasons, statuses })
    }

    pub(crate) fn reason(&self, name: &str) -> Option<&Reason> {
        self.reasons.get(name)
    }

    /// HTTP status that RFC 0010 section 8 maps to a JSON-RPC code.
    pub(crate) fn http_status(&self, code: i64) -> u16 {
        self.statuses
            .get(&code.to_string())
            .or_else(|| self.statuses.get("other"))
            .copied()
            .unwrap_or(500)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_loads_and_maps_codes() {
        let catalog = Catalog::load().expect("catalog loads");
        let unknown = catalog.reason("unknown_field").expect("unknown_field");
        assert_eq!(unknown.code, Some(-32602));
        assert_eq!(catalog.http_status(-32004), 401);
        assert_eq!(catalog.http_status(-32603), 500);
    }
}
