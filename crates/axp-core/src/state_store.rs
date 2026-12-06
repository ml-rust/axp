//! Read-only host state store exposed to authorized sessions via `state.list` and `state.read`.

use std::collections::{BTreeMap, btree_map::Entry};
use std::ops::Bound;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use axp_proto::{StateEntry, StateSummary};

/// Thread-safe, in-memory store of read-only host state resources keyed by URI.
///
/// Cheap to clone — all clones share the same underlying map via [`Arc`].
#[derive(Debug, Default, Clone)]
pub struct HostStateStore {
    inner: Arc<RwLock<BTreeMap<String, StateEntry>>>,
}

impl HostStateStore {
    /// Create a new, empty [`HostStateStore`].
    pub fn new() -> Self {
        Self::default()
    }

    fn read_map(&self) -> RwLockReadGuard<'_, BTreeMap<String, StateEntry>> {
        self.inner.read().unwrap_or_else(|p| p.into_inner())
    }

    fn write_map(&self) -> RwLockWriteGuard<'_, BTreeMap<String, StateEntry>> {
        self.inner.write().unwrap_or_else(|p| p.into_inner())
    }

    /// Insert or overwrite a state entry at `uri`, bumping its per-URI revision starting at `1`.
    pub fn set(
        &self,
        uri: impl Into<String>,
        content_type: impl Into<String>,
        value: serde_json::Value,
    ) -> u64 {
        let uri = uri.into();
        let content_type = content_type.into();
        let mut map = self.write_map();
        match map.entry(uri) {
            Entry::Occupied(mut occupied) => {
                let entry = occupied.get_mut();
                entry.content_type = content_type;
                entry.revision = entry.revision.saturating_add(1);
                entry.value = value;
                entry.revision
            }
            Entry::Vacant(vacant) => {
                let uri = vacant.key().clone();
                vacant.insert(StateEntry {
                    uri,
                    content_type,
                    revision: 1,
                    value,
                });
                1
            }
        }
    }

    /// List summaries of all stored state entries ordered by URI, optionally filtered by `prefix`.
    pub fn list(&self, prefix: Option<&str>) -> Vec<StateSummary> {
        let map = self.read_map();
        let to_summary = |entry: &StateEntry| StateSummary {
            uri: entry.uri.clone(),
            content_type: entry.content_type.clone(),
            revision: entry.revision,
        };
        match prefix {
            Some(p) => map
                .range::<str, _>((Bound::Included(p), Bound::Unbounded))
                .take_while(|(uri, _)| uri.starts_with(p))
                .map(|(_, entry)| to_summary(entry))
                .collect(),
            None => map.values().map(to_summary).collect(),
        }
    }

    /// Read the full state entry for `uri`, returning `None` if absent.
    pub fn read(&self, uri: &str) -> Option<StateEntry> {
        self.read_map().get(uri).cloned()
    }

    /// Remove the state entry for `uri`, returning `true` if an entry existed.
    pub fn remove(&self, uri: &str) -> bool {
        self.write_map().remove(uri).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_bumps_revision_and_read_returns_latest_entry() {
        let store = HostStateStore::new();
        assert_eq!(store.read("state://mesh/1"), None);

        let rev1 = store.set(
            "state://mesh/1",
            "application/json",
            serde_json::json!({"nodes": 10}),
        );
        assert_eq!(rev1, 1);

        let rev2 = store.set(
            "state://mesh/1",
            "application/json",
            serde_json::json!({"nodes": 20}),
        );
        assert_eq!(rev2, 2);

        let entry = store.read("state://mesh/1").expect("entry present");
        assert_eq!(entry.uri, "state://mesh/1");
        assert_eq!(entry.content_type, "application/json");
        assert_eq!(entry.revision, 2);
        assert_eq!(entry.value, serde_json::json!({"nodes": 20}));
    }

    #[test]
    fn list_filters_by_prefix_in_sorted_order_and_remove_deletes() {
        let store = HostStateStore::new();
        store.set(
            "state://solver/cfg",
            "application/json",
            serde_json::json!({"tol": 1e-6}),
        );
        store.set(
            "state://mesh/b",
            "application/json",
            serde_json::json!({"id": "b"}),
        );
        store.set(
            "state://mesh/a",
            "application/json",
            serde_json::json!({"id": "a"}),
        );

        let all = store.list(None);
        let all_uris: Vec<&str> = all.iter().map(|s| s.uri.as_str()).collect();
        assert_eq!(
            all_uris,
            vec!["state://mesh/a", "state://mesh/b", "state://solver/cfg"]
        );

        let mesh = store.list(Some("state://mesh/"));
        let mesh_uris: Vec<&str> = mesh.iter().map(|s| s.uri.as_str()).collect();
        assert_eq!(mesh_uris, vec!["state://mesh/a", "state://mesh/b"]);

        assert!(store.remove("state://mesh/a"));
        assert!(!store.remove("state://mesh/a"));
        assert_eq!(store.read("state://mesh/a"), None);

        let remaining = store.list(Some("state://mesh/"));
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].uri, "state://mesh/b");
    }
}
