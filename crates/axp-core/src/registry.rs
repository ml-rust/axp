//! [`ProviderRegistry`] — aggregates [`Provider`]s and serves the runtime discovery catalog.
//!
//! The registry caches name+desc at registration time (via [`Provider::index`]) so that
//! [`ProviderRegistry::index`] can be answered entirely from an in-memory cache without
//! calling any provider.  [`ProviderRegistry::describe`] routes on-demand to the owning
//! provider.
//!
//! # Collision-correct exposure
//!
//! When a single local name is exposed by exactly **one** provider it appears under its bare
//! local name (e.g. `"search"`).  When **two or more** providers expose the same local name,
//! every occurrence is qualified as `"<provider_id>:<local_name>"` (e.g. `"a:search"`).

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::{
    CapabilitySet, Error, Result, RuntimeCapability, check_schema,
    provider::{Provider, ResolvedCommand},
};

/// Minimum allowed length (in bytes) for a capability description.
const DESC_MIN_LEN: usize = axp_proto::MIN_CAPABILITY_DESC_LEN;
/// Maximum allowed length (in bytes) for a capability description.
const DESC_MAX_LEN: usize = axp_proto::MAX_CAPABILITY_DESC_LEN;
/// Provider id that [`ProviderRegistry::register`] refuses, because the qualified name
/// `tool:<local_name>` of a colliding capability would read as a `tool:` grant.
const RESERVED_PROVIDER_ID: &str = "tool";

/// Internal catalog entry mapping an exposed name back to its owning provider and local name.
struct CatalogEntry {
    /// The provider id that owns this capability.
    provider_id: String,
    /// The local name within the owning provider.
    local_name: String,
    /// Cached one-line description.
    desc: String,
}

/// Aggregates multiple [`Provider`]s and serves the unified runtime discovery catalog.
///
/// The registry enforces:
/// - No duplicate provider ids.
/// - No duplicate local names within a single provider.
/// - Description quality constraints on every capability description.
/// - Collision-correct namespacing when multiple providers share a local name.
///
/// All mutation happens through [`register`](Self::register); once a registration is rejected
/// the registry is left **completely unchanged** (validate-then-mutate).
pub struct ProviderRegistry {
    /// Registered providers keyed by their id.
    providers: HashMap<String, Arc<dyn Provider>>,
    /// Exposed catalog: maps the canonical exposed name → [`CatalogEntry`].
    catalog: HashMap<String, CatalogEntry>,
    /// Tracks how many providers currently expose each local name (for collision detection).
    name_counts: HashMap<String, usize>,
}

impl ProviderRegistry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self {
            providers: HashMap::new(),
            catalog: HashMap::new(),
            name_counts: HashMap::new(),
        }
    }

    /// Registers a provider with the registry.
    ///
    /// This method:
    /// 1. Validates the provider id (non-empty, no `:` or whitespace, not the reserved `tool`;
    ///    [`Error::CapabilityParse`]).
    /// 2. Rejects duplicate provider ids ([`Error::DuplicateProvider`]).
    /// 3. Calls [`Provider::index`] once to snapshot the catalog.
    /// 4. Validates every capability local name (non-empty, no `:` or whitespace; [`Error::CapabilityParse`]).
    /// 5. Rejects within-provider duplicate capability names ([`Error::DuplicateCapability`]).
    /// 6. Validates every capability description ([`Error::DescriptionQuality`]).
    /// 7. Calls [`Provider::describe`] for every capability and refuses a schema that AXP cannot
    ///    enforce ([`Error::InvalidCapabilitySchema`], see [`check_schema`]).
    /// 8. Updates the catalog with collision-correct namespacing.
    ///
    /// If any step fails the registry is left **unchanged**.
    pub fn register(&mut self, provider: Arc<dyn Provider>) -> Result<()> {
        let id = provider.id().to_owned();
        validate_identifier("provider id", &id)?;
        // A colliding capability is exposed as `<provider_id>:<local_name>`, so a
        // provider named `tool` would expose names that read as `tool:` grants.
        if id == RESERVED_PROVIDER_ID {
            return Err(Error::CapabilityParse {
                raw: id,
                reason: format!(
                    "provider id `{RESERVED_PROVIDER_ID}` is reserved: it would clash with the `tool:` grant prefix"
                ),
            });
        }

        // Step 1: reject duplicate provider id.
        if self.providers.contains_key(&id) {
            return Err(Error::DuplicateProvider { id });
        }

        // Step 2: snapshot the catalog from the provider.
        let listings = provider.index()?;

        // Step 3: validate capability names and reject within-provider duplicates.
        {
            let mut seen: HashSet<&str> = HashSet::new();
            for listing in &listings {
                validate_identifier("capability name", &listing.name)?;
                if !seen.insert(listing.name.as_str()) {
                    return Err(Error::DuplicateCapability {
                        provider: id,
                        name: listing.name.clone(),
                    });
                }
            }
        }

        // Step 4: validate all descriptions before mutating anything.
        for listing in &listings {
            check_description_quality(&id, &listing.name, &listing.desc)?;
        }

        // Step 5: refuse a schema with a rule that job.start cannot enforce.
        for listing in &listings {
            let schema = provider.describe(&listing.name)?.schema;
            check_schema(&schema).map_err(|err| Error::InvalidCapabilitySchema {
                provider: id.clone(),
                name: listing.name.clone(),
                schema_path: err.field_path,
                message: err.message,
            })?;
        }

        // Step 6: all validations passed — now mutate catalog and name_counts.
        //
        // Build temporary maps so that we can commit atomically (any panic here would be a
        // logic error, not a user error, but defensive construction is still cleaner).
        //
        // Collision-correct promotion logic:
        //  count == 1  → bare name (first owner)
        //  count == 2  → promote prior bare entry to qualified; add new as qualified
        //  count >= 3  → add new as qualified only
        for listing in &listings {
            let n = &listing.name;
            let count = self.name_counts.entry(n.clone()).or_insert(0);
            *count += 1;
            let qualified = format!("{id}:{n}");

            let make_entry = || CatalogEntry {
                provider_id: id.clone(),
                local_name: n.clone(),
                desc: listing.desc.clone(),
            };

            match *count {
                1 => {
                    self.catalog.insert(n.clone(), make_entry());
                }
                2 => {
                    // Promote the previous bare entry to its qualified form.
                    if let Some(prev) = self.catalog.remove(n) {
                        let prev_qualified = format!("{}:{}", prev.provider_id, prev.local_name);
                        self.catalog.insert(prev_qualified, prev);
                    }
                    // Insert the new provider's entry as qualified.
                    self.catalog.insert(qualified, make_entry());
                }
                _ => {
                    // Third provider onwards: always qualified, no promotion needed.
                    self.catalog.insert(qualified, make_entry());
                }
            }
        }

        self.providers.insert(id, provider);
        Ok(())
    }

    /// Returns the full capability catalog as an [`axp_proto::IndexResponse`].
    ///
    /// Served entirely from the in-memory cache — no providers are called.
    pub fn index(&self) -> Result<axp_proto::IndexResponse> {
        let mut entries: Vec<axp_proto::IndexEntry> = self
            .catalog
            .iter()
            .map(|(exposed_name, entry)| {
                axp_proto::IndexEntry::new(exposed_name.clone(), entry.desc.clone())
            })
            .collect();
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(axp_proto::IndexResponse::new(entries))
    }

    /// Returns the capability catalog visible to a session with `capabilities`.
    ///
    /// Discovery requires an explicit `tool:<name>` grant matching the
    /// registry-exposed capability name.
    pub fn index_for_capabilities(
        &self,
        capabilities: &CapabilitySet,
    ) -> Result<axp_proto::IndexResponse> {
        self.index_for_capabilities_filtered(capabilities, None, None, None)
    }

    /// Returns a deterministically sorted, optionally namespace-filtered and
    /// cursor-paginated capability catalog visible to a session with `capabilities`.
    pub fn index_for_capabilities_filtered(
        &self,
        capabilities: &CapabilitySet,
        namespace: Option<&str>,
        cursor: Option<&str>,
        limit: Option<usize>,
    ) -> Result<axp_proto::IndexResponse> {
        self.index_for_capabilities_filtered_with_query(
            capabilities,
            namespace,
            None,
            cursor,
            limit,
        )
    }

    /// Returns a deterministically sorted, optionally namespace- and keyword-filtered,
    /// cursor-paginated capability catalog visible to a session with `capabilities`.
    pub fn index_for_capabilities_filtered_with_query(
        &self,
        capabilities: &CapabilitySet,
        namespace: Option<&str>,
        query: Option<&str>,
        cursor: Option<&str>,
        limit: Option<usize>,
    ) -> Result<axp_proto::IndexResponse> {
        if limit == Some(0) {
            return Err(Error::InvalidPagination {
                reason: "limit must be greater than zero".to_owned(),
            });
        }

        let mut tokens: Vec<String> = query.map_or_else(Vec::new, |q| {
            q.split(|c: char| !c.is_ascii_alphanumeric())
                .filter(|t| !t.is_empty())
                .map(str::to_ascii_lowercase)
                .collect()
        });
        tokens.sort();
        tokens.dedup();

        let mut matched: Vec<(usize, &String, &CatalogEntry)> = self
            .catalog
            .iter()
            .filter_map(|(exposed_name, entry)| {
                if !discovery_permitted(capabilities, exposed_name)
                    || !namespace.is_none_or(|ns| entry.provider_id == ns)
                {
                    return None;
                }
                if tokens.is_empty() {
                    return Some((0, exposed_name, entry));
                }
                let haystack = format!(
                    "{} {}",
                    exposed_name.to_ascii_lowercase(),
                    entry.desc.to_ascii_lowercase()
                );
                let match_count = tokens
                    .iter()
                    .filter(|t| haystack.contains(t.as_str()))
                    .count();
                (match_count > 0).then_some((match_count, exposed_name, entry))
            })
            .collect();

        matched.sort_by(|(count_a, name_a, _), (count_b, name_b, _)| {
            Reverse(*count_a)
                .cmp(&Reverse(*count_b))
                .then_with(|| name_a.cmp(name_b))
        });

        let total = matched.len();
        let start = parse_pagination_cursor(cursor, total)?;
        let end = match limit {
            Some(limit) => start.saturating_add(limit).min(total),
            None => total,
        };
        let next_cursor = (end < total).then(|| end.to_string());
        let entries = matched
            .into_iter()
            .skip(start)
            .take(end.saturating_sub(start))
            .map(|(_, exposed_name, entry)| {
                axp_proto::IndexEntry::new(exposed_name.clone(), entry.desc.clone())
            })
            .collect();

        let mut resp = axp_proto::IndexResponse::new(entries);
        resp.next_cursor = next_cursor;
        Ok(resp)
    }

    /// Returns full detail for the capability identified by its **exposed** catalog name.
    ///
    /// The `name` must match an entry in the catalog (e.g. `"search"` when unambiguous, or
    /// `"a:search"` when qualified).  Returns [`Error::CapabilityNotFound`] if not found.
    pub fn describe(&self, name: &str) -> Result<axp_proto::CapabilityDetail> {
        let (entry, provider) = self.lookup(name)?;
        provider.describe(&entry.local_name)
    }

    /// Returns full detail for a session-visible capability by exposed catalog name.
    ///
    /// Names outside `capabilities` are treated the same as unknown names and
    /// return [`Error::CapabilityNotFound`], preventing discovery of ungranted
    /// provider capabilities.
    pub fn describe_for_capabilities(
        &self,
        name: &str,
        capabilities: &CapabilitySet,
    ) -> Result<axp_proto::CapabilityDetail> {
        if !discovery_permitted(capabilities, name) {
            return Err(Error::CapabilityNotFound {
                name: name.to_owned(),
            });
        }
        self.describe(name)
    }

    /// Resolve a capability by its exposed catalog name to a concrete argv command,
    /// routing to the owning provider (the bare local name is passed through, like
    /// [`describe`](Self::describe)).
    ///
    /// Returns [`Error::CapabilityNotFound`] if the name is unknown, or propagates
    /// [`Error::CapabilityParse`] from the provider if a required param is missing or
    /// non-string.
    pub fn resolve(&self, name: &str, params: &serde_json::Value) -> Result<ResolvedCommand> {
        let (entry, provider) = self.lookup(name)?;
        provider.resolve(&entry.local_name, params)
    }

    fn lookup(&self, name: &str) -> Result<(&CatalogEntry, &Arc<dyn Provider>)> {
        let entry = self
            .catalog
            .get(name)
            .ok_or_else(|| Error::CapabilityNotFound {
                name: name.to_owned(),
            })?;

        let provider =
            self.providers
                .get(&entry.provider_id)
                .ok_or_else(|| Error::CapabilityNotFound {
                    name: name.to_owned(),
                })?;

        Ok((entry, provider))
    }

    /// Returns `(provider_id, local_name)` for an exposed catalog capability name.
    #[cfg(test)]
    pub(crate) fn origin(&self, name: &str) -> Option<(&str, &str)> {
        self.catalog
            .get(name)
            .map(|entry| (entry.provider_id.as_str(), entry.local_name.as_str()))
    }

    /// Look up the owning provider and local capability name for an exposed catalog name.
    ///
    /// Clones both handles so callers can drop any registry lock before awaiting.
    pub(crate) fn lookup_provider(&self, name: &str) -> Result<(Arc<dyn Provider>, String)> {
        let (entry, provider) = self.lookup(name)?;
        Ok((Arc::clone(provider), entry.local_name.clone()))
    }
}

fn validate_identifier(kind: &str, raw: &str) -> Result<()> {
    if raw.is_empty() {
        return Err(Error::CapabilityParse {
            raw: raw.to_owned(),
            reason: format!("{kind} must not be empty"),
        });
    }
    if raw.contains(':') {
        return Err(Error::CapabilityParse {
            raw: raw.to_owned(),
            reason: format!("{kind} must not contain `:`"),
        });
    }
    if raw.chars().any(char::is_whitespace) {
        return Err(Error::CapabilityParse {
            raw: raw.to_owned(),
            reason: format!("{kind} must not contain whitespace"),
        });
    }
    if raw.contains('*') {
        return Err(Error::CapabilityParse {
            raw: raw.to_owned(),
            reason: format!("{kind} must not contain `*`"),
        });
    }
    Ok(())
}

fn discovery_permitted(capabilities: &CapabilitySet, exposed_name: &str) -> bool {
    capabilities
        .grants()
        .iter()
        .any(|grant| matches!(grant, RuntimeCapability::Tool(name) if name == exposed_name))
}

fn parse_pagination_cursor(cursor: Option<&str>, total: usize) -> Result<usize> {
    let Some(raw) = cursor else {
        return Ok(0);
    };
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidPagination {
            reason: format!("invalid pagination cursor `{raw}`"),
        });
    }
    let offset = raw.parse::<usize>().map_err(|_| Error::InvalidPagination {
        reason: format!("pagination cursor `{raw}` out of range"),
    })?;
    if offset > total {
        return Err(Error::InvalidPagination {
            reason: format!("pagination cursor {offset} exceeds result count {total}"),
        });
    }
    Ok(offset)
}

impl Default for ProviderRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// Validates a capability description against quality constraints.
///
/// Hard failures (each returns [`Error::DescriptionQuality`]):
/// - Empty (after trimming).
/// - Shorter than [`DESC_MIN_LEN`] bytes.
/// - Longer than [`DESC_MAX_LEN`] bytes.
/// - Merely echoes the capability name (case-insensitive, with or without underscores).
/// - Contains newline characters (`\n` or `\r`).
fn check_description_quality(provider: &str, cap_name: &str, desc: &str) -> Result<()> {
    let trimmed = desc.trim();

    let make_err = |reason: String| Error::DescriptionQuality {
        provider: provider.to_owned(),
        capability: cap_name.to_owned(),
        reason,
    };

    if trimmed.is_empty() {
        return Err(make_err("description must not be empty".to_owned()));
    }

    if trimmed.len() < DESC_MIN_LEN {
        return Err(make_err(format!(
            "description is too short ({} chars); minimum is {DESC_MIN_LEN}",
            trimmed.len()
        )));
    }

    if trimmed.len() > DESC_MAX_LEN {
        return Err(make_err(format!(
            "description is too long ({} chars); maximum is {DESC_MAX_LEN}",
            trimmed.len()
        )));
    }

    let lower = trimmed.to_lowercase();
    let name_lower = cap_name.to_lowercase();
    let name_spaced = cap_name.replace('_', " ").to_lowercase();
    if lower == name_lower || lower == name_spaced {
        return Err(make_err(
            "description must not merely echo the capability name".to_owned(),
        ));
    }

    if trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(make_err(
            "description must be a single line (no \\n or \\r)".to_owned(),
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::{
        CapabilityArg, CapabilityDescriptor, CapabilityListing, ExecutionSpec, NativeProvider,
    };

    // ── helpers ──────────────────────────────────────────────────────────────

    fn make_descriptor(name: &str, desc: &str, sig: &str) -> CapabilityDescriptor {
        CapabilityDescriptor {
            name: name.to_string(),
            desc: desc.to_string(),
            signature: sig.to_string(),
            schema: serde_json::json!({"type": "object"}),
            exec: ExecutionSpec {
                program: "true".into(),
                args_template: vec![],
            },
        }
    }

    fn native(id: &str, caps: &[(&str, &str, &str)]) -> Arc<dyn Provider> {
        let descriptors = caps
            .iter()
            .map(|(n, d, s)| make_descriptor(n, d, s))
            .collect();
        Arc::new(NativeProvider::new(id, descriptors).expect("test descriptors have unique names"))
    }

    fn sorted_names(registry: &ProviderRegistry) -> Vec<String> {
        let mut names: Vec<String> = registry
            .index()
            .unwrap()
            .entries
            .into_iter()
            .map(|e| e.name)
            .collect();
        names.sort();
        names
    }

    // ── single provider ───────────────────────────────────────────────────────

    #[test]
    fn single_provider_index_exposes_bare_names() {
        let mut reg = ProviderRegistry::new();
        reg.register(native(
            "native",
            &[
                (
                    "git_diff",
                    "Show uncommitted changes as a patch diff",
                    "git_diff(): string",
                ),
                (
                    "git_log",
                    "Show recent commit history for a repository",
                    "git_log(): string",
                ),
            ],
        ))
        .unwrap();

        let names = sorted_names(&reg);
        assert_eq!(names, vec!["git_diff", "git_log"]);
    }

    #[test]
    fn single_provider_describe_bare_name_works() {
        let mut reg = ProviderRegistry::new();
        reg.register(native(
            "native",
            &[(
                "git_diff",
                "Show uncommitted changes as a patch diff",
                "git_diff(): string",
            )],
        ))
        .unwrap();

        let detail = reg.describe("git_diff").unwrap();
        assert_eq!(detail.signature, "git_diff(): string");
    }

    #[test]
    fn single_provider_describe_unknown_returns_capability_not_found() {
        let mut reg = ProviderRegistry::new();
        reg.register(native(
            "native",
            &[(
                "git_diff",
                "Show uncommitted changes as a patch diff",
                "git_diff(): string",
            )],
        ))
        .unwrap();

        let err = reg.describe("nonexistent").unwrap_err();
        assert!(
            matches!(err, Error::CapabilityNotFound { ref name } if name == "nonexistent"),
            "unexpected error: {err}"
        );
    }

    // ── 2-provider collision ──────────────────────────────────────────────────

    #[test]
    fn two_provider_collision_qualifies_both_and_unique_caps_stay_bare() {
        let mut reg = ProviderRegistry::new();
        reg.register(native(
            "a",
            &[
                (
                    "search",
                    "Search across all indexed documents in provider A",
                    "search(q: string): string",
                ),
                (
                    "fetch_a",
                    "Fetch a resource from provider A endpoint",
                    "fetch_a(): string",
                ),
            ],
        ))
        .unwrap();
        reg.register(native(
            "b",
            &[
                (
                    "search",
                    "Search across all indexed documents in provider B",
                    "search(q: string): string",
                ),
                (
                    "fetch_b",
                    "Fetch a resource from provider B endpoint",
                    "fetch_b(): string",
                ),
            ],
        ))
        .unwrap();

        let names = sorted_names(&reg);

        // Qualified collision entries must be present.
        assert!(
            names.contains(&"a:search".to_string()),
            "missing a:search in {names:?}"
        );
        assert!(
            names.contains(&"b:search".to_string()),
            "missing b:search in {names:?}"
        );

        // Bare "search" must NOT be present (it was promoted away).
        assert!(
            !names.contains(&"search".to_string()),
            "bare 'search' must not appear in {names:?}"
        );

        // Unique caps must remain bare.
        assert!(
            names.contains(&"fetch_a".to_string()),
            "missing fetch_a in {names:?}"
        );
        assert!(
            names.contains(&"fetch_b".to_string()),
            "missing fetch_b in {names:?}"
        );
    }

    #[test]
    fn two_provider_collision_describe_routes_to_correct_provider() {
        let mut reg = ProviderRegistry::new();
        reg.register(native(
            "a",
            &[(
                "search",
                "Search across all indexed documents in provider A",
                "search_a(): string",
            )],
        ))
        .unwrap();
        reg.register(native(
            "b",
            &[(
                "search",
                "Search across all indexed documents in provider B",
                "search_b(): string",
            )],
        ))
        .unwrap();

        let detail_a = reg.describe("a:search").unwrap();
        assert_eq!(detail_a.signature, "search_a(): string");

        let detail_b = reg.describe("b:search").unwrap();
        assert_eq!(detail_b.signature, "search_b(): string");
    }

    // ── 3-provider collision ──────────────────────────────────────────────────

    #[test]
    fn three_provider_collision_all_qualified_no_bare() {
        let mut reg = ProviderRegistry::new();
        for id in ["a", "b", "c"] {
            reg.register(native(
                id,
                &[(
                    "search",
                    "Search across all indexed documents in this provider",
                    "search(q: string): string",
                )],
            ))
            .unwrap();
        }

        let names = sorted_names(&reg);

        assert!(
            names.contains(&"a:search".to_string()),
            "missing a:search in {names:?}"
        );
        assert!(
            names.contains(&"b:search".to_string()),
            "missing b:search in {names:?}"
        );
        assert!(
            names.contains(&"c:search".to_string()),
            "missing c:search in {names:?}"
        );
        assert!(
            !names.contains(&"search".to_string()),
            "bare 'search' must not appear with 3 providers in {names:?}"
        );
    }

    // ── within-provider duplicate name ─────────────────────────────────────────

    #[test]
    fn within_provider_duplicate_name_returns_duplicate_capability() {
        // NativeProvider's HashMap collapses duplicate names before `index()`, so a
        // within-provider duplicate can only be surfaced by a provider that returns both
        // listings from `index()` directly — hence the custom `DuplicateNameProvider`.
        let mut reg = ProviderRegistry::new();
        let err = reg.register(Arc::new(DuplicateNameProvider)).unwrap_err();
        assert!(
            matches!(err, Error::DuplicateCapability { ref provider, ref name }
                if provider == "dup_provider" && name == "dup_cap"),
            "unexpected error: {err}"
        );
    }

    // ── duplicate provider id ─────────────────────────────────────────────────

    #[test]
    fn duplicate_provider_id_returns_duplicate_provider() {
        let mut reg = ProviderRegistry::new();
        reg.register(native(
            "native",
            &[(
                "git_diff",
                "Show uncommitted changes as a patch diff",
                "git_diff(): string",
            )],
        ))
        .unwrap();

        let err = reg
            .register(native(
                "native",
                &[(
                    "git_log",
                    "Show recent commit history for a repository",
                    "git_log(): string",
                )],
            ))
            .unwrap_err();

        assert!(
            matches!(err, Error::DuplicateProvider { ref id } if id == "native"),
            "unexpected error: {err}"
        );
    }

    // ── description quality ───────────────────────────────────────────────────

    #[test]
    fn empty_description_returns_description_quality() {
        let mut reg = ProviderRegistry::new();
        let err = reg
            .register(native("p", &[("git_diff", "", "git_diff(): string")]))
            .unwrap_err();
        assert!(
            matches!(err, Error::DescriptionQuality { .. }),
            "expected DescriptionQuality, got: {err}"
        );
    }

    #[test]
    fn too_short_description_returns_description_quality() {
        // 5-char desc is below the 10-char minimum.
        let mut reg = ProviderRegistry::new();
        let err = reg
            .register(native("p", &[("git_diff", "Short", "git_diff(): string")]))
            .unwrap_err();
        assert!(
            matches!(err, Error::DescriptionQuality { .. }),
            "expected DescriptionQuality, got: {err}"
        );
    }

    #[test]
    fn too_long_description_returns_description_quality() {
        let long = "A".repeat(200); // 200 chars, exceeds 120-char max.
        let mut reg = ProviderRegistry::new();
        let err = reg
            .register(native("p", &[("git_diff", &long, "git_diff(): string")]))
            .unwrap_err();
        assert!(
            matches!(err, Error::DescriptionQuality { .. }),
            "expected DescriptionQuality, got: {err}"
        );
    }

    #[test]
    fn description_echoing_name_returns_description_quality() {
        // "git diff" is the underscore-replaced form of "git_diff".
        let mut reg = ProviderRegistry::new();
        let err = reg
            .register(native(
                "p",
                &[("git_diff", "git diff", "git_diff(): string")],
            ))
            .unwrap_err();
        assert!(
            matches!(err, Error::DescriptionQuality { .. }),
            "expected DescriptionQuality, got: {err}"
        );
    }

    #[test]
    fn multiline_description_returns_description_quality() {
        let mut reg = ProviderRegistry::new();
        let err = reg
            .register(native(
                "p",
                &[("git_diff", "Show diff\nwith newline", "git_diff(): string")],
            ))
            .unwrap_err();
        assert!(
            matches!(err, Error::DescriptionQuality { .. }),
            "expected DescriptionQuality, got: {err}"
        );
    }

    #[test]
    fn rejected_registration_leaves_registry_unchanged() {
        let mut reg = ProviderRegistry::new();

        // Register a valid provider first.
        reg.register(native(
            "native",
            &[(
                "git_diff",
                "Show uncommitted changes as a patch diff",
                "git_diff(): string",
            )],
        ))
        .unwrap();

        // Attempt to register a provider with a bad description — must fail.
        let result = reg.register(native("bad", &[("tool", "x", "tool(): void")]));
        assert!(result.is_err(), "expected registration to fail");

        // Registry must still contain only the original provider's entry.
        let names = sorted_names(&reg);
        assert_eq!(
            names,
            vec!["git_diff"],
            "registry was modified by rejected registration"
        );

        // The bad provider must not be reachable.
        let err = reg.describe("tool").unwrap_err();
        assert!(matches!(err, Error::CapabilityNotFound { .. }));
    }

    // ── custom provider for within-provider dup test ──────────────────────────

    /// A provider that intentionally returns two listings with the same name,
    /// exercising the registry's within-provider duplicate check.
    struct DuplicateNameProvider;

    impl Provider for DuplicateNameProvider {
        fn id(&self) -> &str {
            "dup_provider"
        }

        fn index(&self) -> Result<Vec<CapabilityListing>> {
            Ok(vec![
                CapabilityListing {
                    name: "dup_cap".to_string(),
                    desc: "First listing of the duplicated capability here".to_string(),
                },
                CapabilityListing {
                    name: "dup_cap".to_string(),
                    desc: "Second listing of the duplicated capability here".to_string(),
                },
            ])
        }

        fn describe(&self, local_name: &str) -> Result<axp_proto::CapabilityDetail> {
            Err(Error::CapabilityNotFound {
                name: local_name.to_owned(),
            })
        }

        fn resolve(
            &self,
            local_name: &str,
            _params: &serde_json::Value,
        ) -> Result<crate::provider::ResolvedCommand> {
            Err(Error::CapabilityNotFound {
                name: local_name.to_owned(),
            })
        }
    }

    // ── registry resolve ──────────────────────────────────────────────────────

    fn native_with_git_diff() -> Arc<dyn Provider> {
        let descriptors = vec![CapabilityDescriptor {
            name: "git_diff".to_string(),
            desc: "Show uncommitted changes as a patch diff".to_string(),
            signature: "git_diff(): string".to_string(),
            schema: serde_json::json!({"type": "object"}),
            exec: ExecutionSpec {
                program: "git".into(),
                args_template: vec![CapabilityArg::Literal("diff".into())],
            },
        }];
        Arc::new(NativeProvider::new("native", descriptors).expect("unique descriptor"))
    }

    #[test]
    fn registry_resolve_known_capability_returns_correct_command() {
        let mut reg = ProviderRegistry::new();
        reg.register(native_with_git_diff()).unwrap();
        let cmd = reg
            .resolve("git_diff", &serde_json::json!({}))
            .expect("resolve must succeed");
        assert_eq!(cmd.program, "git");
        assert_eq!(cmd.args, vec!["diff"]);
    }

    #[test]
    fn registry_resolve_unknown_name_returns_capability_not_found() {
        let mut reg = ProviderRegistry::new();
        reg.register(native_with_git_diff()).unwrap();
        let err = reg
            .resolve("nonexistent", &serde_json::json!({}))
            .unwrap_err();
        assert!(
            matches!(err, Error::CapabilityNotFound { ref name } if name == "nonexistent"),
            "expected CapabilityNotFound, got: {err}"
        );
    }

    #[test]
    fn index_for_capabilities_excludes_tools_when_only_proc_spawn_granted() {
        let mut reg = ProviderRegistry::new();
        reg.register(native_with_git_diff()).unwrap();

        let caps = CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]);
        let index = reg.index_for_capabilities(&caps).unwrap();
        assert!(
            index.entries.is_empty(),
            "proc.spawn alone must not expose tools in index: {:?}",
            index.entries
        );
    }

    #[test]
    fn describe_for_capabilities_denies_tool_when_only_proc_spawn_granted() {
        let mut reg = ProviderRegistry::new();
        reg.register(native_with_git_diff()).unwrap();

        let caps = CapabilitySet::new(vec![RuntimeCapability::ProcSpawn]);
        let err = reg
            .describe_for_capabilities("git_diff", &caps)
            .unwrap_err();
        assert!(
            matches!(err, Error::CapabilityNotFound { ref name } if name == "git_diff"),
            "expected CapabilityNotFound when only proc.spawn is granted, got: {err}"
        );
    }

    #[test]
    fn index_and_describe_for_capabilities_permit_explicit_tool_and_qualified_collision() {
        let mut reg = ProviderRegistry::new();
        reg.register(native(
            "a",
            &[(
                "search",
                "Search across all indexed documents in provider A",
                "search_a(): string",
            )],
        ))
        .unwrap();
        reg.register(native(
            "b",
            &[(
                "search",
                "Search across all indexed documents in provider B",
                "search_b(): string",
            )],
        ))
        .unwrap();

        let caps = CapabilitySet::new(vec![RuntimeCapability::Tool("a:search".to_owned())]);
        let index = reg.index_for_capabilities(&caps).unwrap();
        let names: Vec<&str> = index.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["a:search"]);

        let detail = reg.describe_for_capabilities("a:search", &caps).unwrap();
        assert_eq!(detail.signature, "search_a(): string");
        assert!(matches!(
            reg.describe_for_capabilities("b:search", &caps),
            Err(Error::CapabilityNotFound { ref name }) if name == "b:search"
        ));
    }

    #[test]
    fn register_rejects_invalid_provider_ids() {
        let mut reg = ProviderRegistry::new();
        for invalid in ["", "a:b", "bad id", "tab\tid"] {
            let err = reg
                .register(native(
                    invalid,
                    &[(
                        "git_diff",
                        "Show uncommitted changes as a patch diff",
                        "git_diff(): string",
                    )],
                ))
                .unwrap_err();
            assert!(
                matches!(err, Error::CapabilityParse { .. }),
                "expected CapabilityParse for provider id {invalid:?}, got: {err}"
            );
        }
        assert!(sorted_names(&reg).is_empty());
    }

    #[test]
    fn register_rejects_reserved_tool_provider_id() {
        let mut reg = ProviderRegistry::new();
        let err = reg
            .register(native(
                "tool",
                &[(
                    "git_diff",
                    "Show uncommitted changes as a patch diff",
                    "git_diff(): string",
                )],
            ))
            .unwrap_err();
        assert!(
            matches!(&err, Error::CapabilityParse { raw, reason }
                if raw == "tool" && reason.contains("reserved")),
            "expected CapabilityParse for the reserved provider id, got: {err}"
        );
        assert!(sorted_names(&reg).is_empty());
    }

    #[test]
    fn register_rejects_invalid_capability_names() {
        let mut reg = ProviderRegistry::new();
        for invalid in ["", "a:b", "bad tool", "bad\ntool"] {
            let err = reg
                .register(native(
                    "p",
                    &[(
                        invalid,
                        "Show uncommitted changes as a patch diff",
                        "tool(): string",
                    )],
                ))
                .unwrap_err();
            assert!(
                matches!(err, Error::CapabilityParse { .. }),
                "expected CapabilityParse for capability name {invalid:?}, got: {err}"
            );
        }
        assert!(sorted_names(&reg).is_empty());
    }

    #[test]
    fn origin_returns_provider_and_local_name_for_bare_and_collided() {
        let mut reg = ProviderRegistry::new();
        reg.register(native(
            "native",
            &[
                (
                    "read_file",
                    "Read and output the contents of a file by path",
                    "read_file(path: string): string",
                ),
                (
                    "search",
                    "Search across all indexed documents in native provider",
                    "search(): string",
                ),
            ],
        ))
        .unwrap();
        reg.register(native(
            "docs",
            &[(
                "search",
                "Search across all indexed documents in docs provider",
                "search(): string",
            )],
        ))
        .unwrap();

        assert_eq!(reg.origin("read_file"), Some(("native", "read_file")));
        assert_eq!(reg.origin("native:search"), Some(("native", "search")));
        assert_eq!(reg.origin("docs:search"), Some(("docs", "search")));
        assert_eq!(reg.origin("search"), None);
        assert_eq!(reg.origin("missing"), None);

        let (p_bare, local_bare) = reg.lookup_provider("read_file").unwrap();
        assert_eq!(p_bare.id(), "native");
        assert_eq!(local_bare, "read_file");

        let (p_docs, local_docs) = reg.lookup_provider("docs:search").unwrap();
        assert_eq!(p_docs.id(), "docs");
        assert_eq!(local_docs, "search");
    }

    #[test]
    fn index_for_capabilities_filtered_supports_namespace_pagination_and_rejects_invalid() {
        let mut reg = ProviderRegistry::new();
        reg.register(native(
            "alpha",
            &[
                ("zeta", "Run zeta tool in alpha provider", "zeta(): string"),
                (
                    "shared",
                    "Run shared tool in alpha provider",
                    "shared(): string",
                ),
                ("beta", "Run beta tool in alpha provider", "beta(): string"),
            ],
        ))
        .unwrap();
        reg.register(native(
            "gamma",
            &[
                (
                    "shared",
                    "Run shared tool in gamma provider",
                    "shared(): string",
                ),
                (
                    "delta",
                    "Run delta tool in gamma provider",
                    "delta(): string",
                ),
            ],
        ))
        .unwrap();

        let caps = CapabilitySet::new(vec![
            RuntimeCapability::Tool("zeta".into()),
            RuntimeCapability::Tool("beta".into()),
            RuntimeCapability::Tool("alpha:shared".into()),
            RuntimeCapability::Tool("gamma:shared".into()),
            RuntimeCapability::Tool("delta".into()),
        ]);

        // Unfiltered: sorted deterministically across both providers.
        let p1 = reg
            .index_for_capabilities_filtered(&caps, None, None, Some(2))
            .unwrap();
        let names1: Vec<&str> = p1.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names1, vec!["alpha:shared", "beta"]);
        assert_eq!(p1.next_cursor.as_deref(), Some("2"));

        let p2 = reg
            .index_for_capabilities_filtered(&caps, None, p1.next_cursor.as_deref(), Some(2))
            .unwrap();
        let names2: Vec<&str> = p2.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names2, vec!["delta", "gamma:shared"]);
        assert_eq!(p2.next_cursor.as_deref(), Some("4"));

        let p3 = reg
            .index_for_capabilities_filtered(&caps, None, p2.next_cursor.as_deref(), Some(2))
            .unwrap();
        let names3: Vec<&str> = p3.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names3, vec!["zeta"]);
        assert_eq!(p3.next_cursor, None);

        // Namespace filter matches provider_id for both qualified and bare names.
        let alpha_p1 = reg
            .index_for_capabilities_filtered(&caps, Some("alpha"), None, Some(2))
            .unwrap();
        let alpha_names1: Vec<&str> = alpha_p1.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(alpha_names1, vec!["alpha:shared", "beta"]);
        assert_eq!(alpha_p1.next_cursor.as_deref(), Some("2"));

        let alpha_p2 = reg
            .index_for_capabilities_filtered(
                &caps,
                Some("alpha"),
                alpha_p1.next_cursor.as_deref(),
                Some(2),
            )
            .unwrap();
        let alpha_names2: Vec<&str> = alpha_p2.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(alpha_names2, vec!["zeta"]);
        assert_eq!(alpha_p2.next_cursor, None);

        // Unknown namespace returns empty without error.
        let empty = reg
            .index_for_capabilities_filtered(&caps, Some("missing"), None, Some(10))
            .unwrap();
        assert!(empty.entries.is_empty());
        assert_eq!(empty.next_cursor, None);

        // Limit 0 and invalid cursors return InvalidPagination.
        assert!(matches!(
            reg.index_for_capabilities_filtered(&caps, None, None, Some(0)),
            Err(Error::InvalidPagination { .. })
        ));
        for bad_cursor in ["", "bad", "-1", "+1", "999"] {
            assert!(
                matches!(
                    reg.index_for_capabilities_filtered(&caps, None, Some(bad_cursor), Some(2)),
                    Err(Error::InvalidPagination { .. })
                ),
                "expected InvalidPagination for cursor {bad_cursor:?}"
            );
        }
    }

    #[test]
    fn index_for_capabilities_filtered_with_query_ranks_and_dedups_tokens() {
        let mut reg = ProviderRegistry::new();
        reg.register(native(
            "eng",
            &[
                (
                    "a_fea_only",
                    "Run FEA analysis on an input mesh",
                    "a_fea_only(): string",
                ),
                (
                    "b_mesh_5000",
                    "Generate 5000 element structural mesh",
                    "b_mesh_5000(): string",
                ),
                (
                    "z_fea_5000_elem",
                    "Solve FEA model with 5000 element limit",
                    "z_fea_5000_elem(): string",
                ),
            ],
        ))
        .unwrap();

        let caps = CapabilitySet::new(vec![
            RuntimeCapability::Tool("a_fea_only".into()),
            RuntimeCapability::Tool("b_mesh_5000".into()),
            RuntimeCapability::Tool("z_fea_5000_elem".into()),
        ]);

        // Duplicate "fea" tokens count once; 3-token match ranks first, 2-token second, 1-token third.
        let ranked = reg
            .index_for_capabilities_filtered_with_query(
                &caps,
                None,
                Some("fea FEA 5000 element"),
                None,
                None,
            )
            .unwrap();
        let names: Vec<&str> = ranked.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["z_fea_5000_elem", "b_mesh_5000", "a_fea_only"]);

        // Punctuation-only query yields no tokens and preserves lexicographical ordering.
        let punct = reg
            .index_for_capabilities_filtered_with_query(&caps, None, Some("...---"), None, None)
            .unwrap();
        let punct_names: Vec<&str> = punct.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            punct_names,
            vec!["a_fea_only", "b_mesh_5000", "z_fea_5000_elem"]
        );
    }

    #[test]
    fn register_refuses_an_unenforceable_schema_and_changes_nothing() {
        let provider = |schema: serde_json::Value| {
            crate::InProcessProvider::builder("app")
                .capability(
                    "save",
                    "Store one record in the database",
                    "save(input: object): object",
                    schema,
                    |_params, _ctx| Box::pin(async { Ok(crate::InProcessOutput::default()) }),
                )
                .build()
                .expect("provider")
        };
        let mut reg = ProviderRegistry::new();
        let err = reg
            .register(Arc::new(provider(serde_json::json!({
                "properties": {"id": {"minLenght": 1}}
            }))))
            .unwrap_err();
        assert!(
            matches!(err, Error::InvalidCapabilitySchema { ref provider, ref name, ref schema_path, .. }
                if provider == "app" && name == "save" && schema_path == "/properties/id/minLenght"),
            "{err:?}"
        );
        assert!(reg.index().unwrap().entries.is_empty());

        reg.register(Arc::new(provider(serde_json::json!({
            "properties": {"id": {"minLength": 1}}
        }))))
        .expect("the refused provider id stays free");
    }

    #[test]
    fn register_refuses_wildcard_in_provider_or_capability_name() {
        let mut reg = ProviderRegistry::new();
        let bad_provider = crate::InProcessProvider::builder("app*")
            .capability(
                "save",
                "Store one record",
                "save(): object",
                serde_json::json!({"type": "object"}),
                |_params, _ctx| Box::pin(async { Ok(crate::InProcessOutput::default()) }),
            )
            .build()
            .expect("provider");
        let err = reg.register(Arc::new(bad_provider)).unwrap_err();
        assert!(
            matches!(&err, Error::CapabilityParse { raw, reason }
                if raw == "app*" && reason.contains("must not contain `*`")),
            "{err:?}"
        );

        let bad_cap = crate::InProcessProvider::builder("app")
            .capability(
                "read_*",
                "Read records",
                "read_*(): object",
                serde_json::json!({"type": "object"}),
                |_params, _ctx| Box::pin(async { Ok(crate::InProcessOutput::default()) }),
            )
            .build()
            .expect("provider");
        let err = reg.register(Arc::new(bad_cap)).unwrap_err();
        assert!(
            matches!(&err, Error::CapabilityParse { raw, reason }
                if raw == "read_*" && reason.contains("must not contain `*`")),
            "{err:?}"
        );
    }
}
