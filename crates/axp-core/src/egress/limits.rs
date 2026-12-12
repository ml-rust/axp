//! Process-wide, per-session, and per-tree egress limits, descriptor budget,
//! token bucket, and DNS resolver trait (RFC 0005 §7).

use std::collections::HashMap;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use axp_proto::SessionId;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use super::EgressPolicy;

const RESERVED_RUNTIME_FDS: u64 = 256;
const MIN_EFFECTIVE_CONNECTIONS_TOTAL: usize = 16;
const MIN_FREE_FDS_FOR_TREE: usize = 3;
const FDS_PER_CONNECTION: usize = 2;

/// Abstraction over host DNS resolution for testability and bounded lookup enforcement.
pub trait DnsResolver: Send + Sync {
    /// Resolve `host:port` to a list of socket addresses.
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>>;
}

/// Default DNS resolver backed by [`std::net::ToSocketAddrs`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemDnsResolver;

impl DnsResolver for SystemDnsResolver {
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        (host, port).to_socket_addrs().map(Iterator::collect)
    }
}

/// Compute the effective process-wide egress connection cap from `soft_nofile`
/// and `policy` per RFC 0005 §7:
/// `(soft_nofile - 256 - max_egress_lookups_total) / 2`, capped at
/// `policy.max_egress_connections_total`.
///
/// Returns `None` if the resulting limit is below `16` (egress unavailable).
pub fn effective_max_connections_total(policy: &EgressPolicy, soft_nofile: u64) -> Option<usize> {
    let available = soft_nofile
        .saturating_sub(RESERVED_RUNTIME_FDS)
        .saturating_sub(policy.max_egress_lookups_total as u64)
        / 2;
    let capped = available.min(policy.max_egress_connections_total as u64);
    let cap = usize::try_from(capped).unwrap_or(usize::MAX);
    if cap < MIN_EFFECTIVE_CONNECTIONS_TOTAL {
        None
    } else {
        Some(cap)
    }
}

/// Best-effort query of the current process soft `RLIMIT_NOFILE` in safe Rust.
pub fn detect_soft_nofile() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let content = std::fs::read_to_string("/proc/self/limits").ok()?;
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("Max open files") {
                let soft_tok = rest.split_whitespace().next()?;
                if soft_tok == "unlimited" {
                    return Some(u64::MAX);
                }
                return soft_tok.parse::<u64>().ok();
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn compute_caps(policy: &EgressPolicy, soft_nofile: Option<u64>) -> (Option<usize>, usize) {
    match soft_nofile {
        Some(soft) => {
            let eff = effective_max_connections_total(policy, soft);
            let fd_cap = soft
                .saturating_sub(RESERVED_RUNTIME_FDS)
                .saturating_sub(policy.max_egress_lookups_total as u64);
            let fd_cap = usize::try_from(fd_cap).unwrap_or(usize::MAX);
            (eff, fd_cap)
        }
        None => {
            let eff = if policy.max_egress_connections_total < MIN_EFFECTIVE_CONNECTIONS_TOTAL {
                None
            } else {
                Some(policy.max_egress_connections_total)
            };
            let fd_cap = policy
                .max_egress_connections_total
                .saturating_mul(FDS_PER_CONNECTION);
            (eff, fd_cap)
        }
    }
}

struct EgressRuntimeInner {
    soft_nofile: Option<u64>,
    effective_connections_total: RwLock<Option<usize>>,
    connections_total: AtomicUsize,
    budgeted_fds_used: AtomicUsize,
    budgeted_fds_cap: AtomicUsize,
    connections_per_session: Mutex<HashMap<SessionId, usize>>,
    lookups_total: RwLock<Arc<Semaphore>>,
    resolver: RwLock<Arc<dyn DnsResolver>>,
}

impl std::fmt::Debug for EgressRuntimeInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EgressRuntimeInner")
            .field("soft_nofile", &self.soft_nofile)
            .field(
                "effective_connections_total",
                &self.effective_connections_total,
            )
            .field("connections_total", &self.connections_total)
            .field("budgeted_fds_used", &self.budgeted_fds_used)
            .field("budgeted_fds_cap", &self.budgeted_fds_cap)
            .finish_non_exhaustive()
    }
}

/// Process-wide egress runtime resource accounting shared across all proxied trees.
#[derive(Debug, Clone)]
pub struct EgressRuntimeState {
    inner: Arc<EgressRuntimeInner>,
}

impl EgressRuntimeState {
    /// Construct runtime state using the detected process `RLIMIT_NOFILE`.
    pub fn new(policy: &EgressPolicy) -> Self {
        Self::with_soft_nofile(policy, detect_soft_nofile())
    }

    /// Construct runtime state with an explicit soft `RLIMIT_NOFILE` override.
    ///
    /// When `soft_nofile` is `Some(n)`, applies [`effective_max_connections_total`].
    /// When `soft_nofile` is `None`, uses `policy.max_egress_connections_total`
    /// (requiring at least `16`) and a descriptor budget of `2 * cap`.
    pub fn with_soft_nofile(policy: &EgressPolicy, soft_nofile: Option<u64>) -> Self {
        let (effective_connections_total, budgeted_fds_cap) = compute_caps(policy, soft_nofile);

        Self {
            inner: Arc::new(EgressRuntimeInner {
                soft_nofile,
                effective_connections_total: RwLock::new(effective_connections_total),
                connections_total: AtomicUsize::new(0),
                budgeted_fds_used: AtomicUsize::new(0),
                budgeted_fds_cap: AtomicUsize::new(budgeted_fds_cap),
                connections_per_session: Mutex::new(HashMap::new()),
                lookups_total: RwLock::new(Arc::new(Semaphore::new(
                    policy.max_egress_lookups_total,
                ))),
                resolver: RwLock::new(Arc::new(SystemDnsResolver)),
            }),
        }
    }

    /// Override the DNS resolver used by newly spawned egress proxies (builder form).
    #[must_use]
    pub fn with_resolver(self, resolver: Arc<dyn DnsResolver>) -> Self {
        self.set_resolver(resolver);
        self
    }

    /// Replace the DNS resolver used by newly spawned egress proxies.
    pub fn set_resolver(&self, resolver: Arc<dyn DnsResolver>) {
        *self
            .inner
            .resolver
            .write()
            .unwrap_or_else(|p| p.into_inner()) = resolver;
    }

    /// Return the active DNS resolver handle.
    pub fn resolver(&self) -> Arc<dyn DnsResolver> {
        Arc::clone(
            &self
                .inner
                .resolver
                .read()
                .unwrap_or_else(|p| p.into_inner()),
        )
    }

    /// Update policy-derived connection caps, descriptor budget, and lookup semaphore.
    pub fn update_policy(&self, policy: &EgressPolicy) {
        let (eff, fd_cap) = compute_caps(policy, self.inner.soft_nofile);
        *self
            .inner
            .effective_connections_total
            .write()
            .unwrap_or_else(|p| p.into_inner()) = eff;
        self.inner.budgeted_fds_cap.store(fd_cap, Ordering::Release);
        *self
            .inner
            .lookups_total
            .write()
            .unwrap_or_else(|p| p.into_inner()) =
            Arc::new(Semaphore::new(policy.max_egress_lookups_total));
    }

    /// Returns `true` when the process descriptor budget supports egress proxying.
    pub fn is_available(&self) -> bool {
        self.effective_connections_total().is_some()
    }

    /// Returns `true` when the process descriptor budget is too small for egress proxying.
    pub fn is_unavailable(&self) -> bool {
        !self.is_available()
    }

    /// Returns the effective process-wide connection cap, or `None` if unavailable.
    pub fn effective_connections_total(&self) -> Option<usize> {
        *self
            .inner
            .effective_connections_total
            .read()
            .unwrap_or_else(|p| p.into_inner())
    }

    /// Current number of budgeted egress file descriptors in use.
    pub fn budgeted_fds_used(&self) -> usize {
        self.inner.budgeted_fds_used.load(Ordering::Acquire)
    }

    /// Total capacity of the egress descriptor budget.
    pub fn budgeted_fds_cap(&self) -> usize {
        self.inner.budgeted_fds_cap.load(Ordering::Acquire)
    }

    /// Remaining free descriptors in the egress descriptor budget.
    pub fn budgeted_fds_free(&self) -> usize {
        self.budgeted_fds_cap()
            .saturating_sub(self.budgeted_fds_used())
    }

    /// Current process-wide active egress connection count.
    pub fn connections_total(&self) -> usize {
        self.inner.connections_total.load(Ordering::Acquire)
    }

    /// Current active egress connection count for `session_id`.
    pub fn connections_for_session(&self, session_id: &SessionId) -> usize {
        self.inner
            .connections_per_session
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(session_id)
            .copied()
            .unwrap_or(0)
    }

    /// Reserve descriptor budget for a newly starting proxied process tree.
    ///
    /// Fails (`None`) if egress is unavailable or fewer than `max(3, listener_count)`
    /// budgeted descriptors are free.
    pub fn try_reserve_tree(&self, listener_count: usize) -> Option<FdBudgetGuard> {
        self.effective_connections_total()?;
        let min_free = MIN_FREE_FDS_FOR_TREE.max(listener_count);
        self.try_reserve_fds(listener_count, min_free)
    }

    /// Reserve 2 descriptors for an accepted client/upstream connection pair.
    pub fn try_reserve_connection_fds(&self) -> Option<FdBudgetGuard> {
        self.try_reserve_fds(FDS_PER_CONNECTION, FDS_PER_CONNECTION)
    }

    fn try_reserve_fds(&self, count: usize, min_free_required: usize) -> Option<FdBudgetGuard> {
        let cap = self.budgeted_fds_cap();
        let mut used = self.inner.budgeted_fds_used.load(Ordering::Acquire);
        loop {
            let free = cap.checked_sub(used)?;
            if free < min_free_required || free < count {
                return None;
            }
            let next = used.checked_add(count)?;
            match self.inner.budgeted_fds_used.compare_exchange_weak(
                used,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(FdBudgetGuard {
                        inner: Arc::clone(&self.inner),
                        count,
                    });
                }
                Err(observed) => used = observed,
            }
        }
    }

    /// Acquire a process-wide egress connection slot, checked at accept.
    pub fn try_acquire_total_connection(&self) -> Option<TotalConnectionGuard> {
        let cap = self.effective_connections_total()?;
        let mut cur = self.inner.connections_total.load(Ordering::Acquire);
        loop {
            if cur >= cap {
                return None;
            }
            let next = cur.checked_add(1)?;
            match self.inner.connections_total.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(TotalConnectionGuard {
                        inner: Arc::clone(&self.inner),
                    });
                }
                Err(observed) => cur = observed,
            }
        }
    }

    /// Acquire a per-session egress connection slot, checked at step 4.
    pub fn try_acquire_session_connection(
        &self,
        session_id: &SessionId,
        max_per_session: usize,
    ) -> Option<SessionConnectionGuard> {
        let mut map = self
            .inner
            .connections_per_session
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let cur = map.get(session_id).copied().unwrap_or(0);
        if cur >= max_per_session {
            return None;
        }
        map.insert(session_id.clone(), cur + 1);
        Some(SessionConnectionGuard {
            inner: Arc::clone(&self.inner),
            session_id: session_id.clone(),
        })
    }

    /// Try to acquire a process-wide DNS lookup slot without queueing.
    pub fn try_acquire_lookup_slot(&self) -> Option<OwnedSemaphorePermit> {
        let sem = Arc::clone(
            &self
                .inner
                .lookups_total
                .read()
                .unwrap_or_else(|p| p.into_inner()),
        );
        sem.try_acquire_owned().ok()
    }
}

/// RAII guard returning reserved descriptors to [`EgressRuntimeState`] on drop.
#[derive(Debug)]
pub struct FdBudgetGuard {
    inner: Arc<EgressRuntimeInner>,
    count: usize,
}

impl Drop for FdBudgetGuard {
    fn drop(&mut self) {
        self.inner
            .budgeted_fds_used
            .fetch_sub(self.count, Ordering::AcqRel);
    }
}

/// RAII guard releasing a process-wide connection slot on drop.
#[derive(Debug)]
pub struct TotalConnectionGuard {
    inner: Arc<EgressRuntimeInner>,
}

impl Drop for TotalConnectionGuard {
    fn drop(&mut self) {
        self.inner.connections_total.fetch_sub(1, Ordering::AcqRel);
    }
}

/// RAII guard releasing a per-session connection slot on drop.
#[derive(Debug)]
pub struct SessionConnectionGuard {
    inner: Arc<EgressRuntimeInner>,
    session_id: SessionId,
}

impl Drop for SessionConnectionGuard {
    fn drop(&mut self) {
        let mut map = self
            .inner
            .connections_per_session
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(count) = map.get_mut(&self.session_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.session_id);
            }
        }
    }
}

const NANOTOKENS_PER_TOKEN: u128 = 1_000_000_000;

#[derive(Debug)]
struct TokenBucketState {
    tokens_nano: u128,
    last_refill: Instant,
}

/// Exact fixed-point token bucket with burst equal to rate (tokens/second).
#[derive(Debug)]
pub struct TokenBucket {
    rate: u32,
    cap_nano: u128,
    state: Mutex<TokenBucketState>,
}

impl TokenBucket {
    /// Create a token bucket allowing `rate` connections/second with burst `rate`.
    pub fn new(rate: u32) -> Self {
        let cap_nano = (rate as u128) * NANOTOKENS_PER_TOKEN;
        Self {
            rate,
            cap_nano,
            state: Mutex::new(TokenBucketState {
                tokens_nano: cap_nano,
                last_refill: Instant::now(),
            }),
        }
    }

    /// Consume 1 token if available; returns `false` without waiting if empty.
    pub fn try_take(&self) -> bool {
        self.try_take_at(Instant::now())
    }

    fn try_take_at(&self, now: Instant) -> bool {
        if self.rate == 0 {
            return false;
        }
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let elapsed_ns = now.saturating_duration_since(guard.last_refill).as_nanos();
        let added = elapsed_ns.saturating_mul(self.rate as u128);
        guard.tokens_nano = guard.tokens_nano.saturating_add(added).min(self.cap_nano);
        guard.last_refill = now;
        if guard.tokens_nano >= NANOTOKENS_PER_TOKEN {
            guard.tokens_nano -= NANOTOKENS_PER_TOKEN;
            true
        } else {
            false
        }
    }
}

/// Per-tree concurrency and rate limits (RFC 0005 §7).
#[derive(Debug)]
pub struct TreeLimits {
    /// Semaphore capping concurrent in-handshake connections (`max_egress_handshakes`).
    pub handshakes: Arc<Semaphore>,
    /// Semaphore capping concurrent open connections (`max_egress_connections`).
    pub connections: Arc<Semaphore>,
    /// Semaphore capping concurrent DNS lookups (`max_egress_lookups`).
    pub lookups: Arc<Semaphore>,
    /// Token bucket for upstream connect rate (`egress_connect_rate_per_second`).
    pub connect_rate: TokenBucket,
}

impl TreeLimits {
    /// Construct per-tree limits from `policy`.
    pub fn new(policy: &EgressPolicy) -> Self {
        Self {
            handshakes: Arc::new(Semaphore::new(policy.max_egress_handshakes)),
            connections: Arc::new(Semaphore::new(policy.max_egress_connections)),
            lookups: Arc::new(Semaphore::new(policy.max_egress_lookups)),
            connect_rate: TokenBucket::new(policy.egress_connect_rate_per_second),
        }
    }

    /// Try to acquire a per-tree handshake slot without waiting.
    pub fn try_acquire_handshake(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.handshakes).try_acquire_owned().ok()
    }

    /// Try to acquire a per-tree connection slot without waiting.
    pub fn try_acquire_connection(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.connections).try_acquire_owned().ok()
    }

    /// Try to acquire a per-tree DNS lookup slot without waiting.
    pub fn try_acquire_lookup(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.lookups).try_acquire_owned().ok()
    }

    /// Try to take one token from the connect-rate bucket.
    pub fn try_take_connect_token(&self) -> bool {
        self.connect_rate.try_take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nofile_budget_math_matches_rfc_examples() {
        let policy = EgressPolicy::default();
        assert_eq!(effective_max_connections_total(&policy, 2048), Some(768));
        assert_eq!(effective_max_connections_total(&policy, 512), None);
        assert_eq!(effective_max_connections_total(&policy, 10_000), Some(1024));
        // 544 - 256 - 256 = 32 -> 16 (minimum allowed)
        assert_eq!(effective_max_connections_total(&policy, 544), Some(16));
        // 543 - 256 - 256 = 31 -> 15 (< 16, unavailable)
        assert_eq!(effective_max_connections_total(&policy, 543), None);
    }

    #[test]
    fn fd_budget_guards_release_on_drop_and_enforce_min_three_for_tree() {
        let policy = EgressPolicy {
            max_egress_lookups_total: 0,
            max_egress_connections_total: 16,
            ..EgressPolicy::default()
        };
        // soft = 256 + 32 = 288 -> cap = 32 fds, effective_total = 16
        let state = EgressRuntimeState::with_soft_nofile(&policy, Some(288));
        assert_eq!(state.effective_connections_total(), Some(16));
        assert_eq!(state.budgeted_fds_cap(), 32);

        // Reserve 15 connection pairs (30 fds), leaving 2 fds free.
        let mut guards = Vec::new();
        for _ in 0..15 {
            guards.push(state.try_reserve_connection_fds().expect("pair fits"));
        }
        assert_eq!(state.budgeted_fds_used(), 30);
        assert_eq!(state.budgeted_fds_free(), 2);

        // Starting a tree requires >= 3 free descriptors -> fails with 2 free.
        assert!(state.try_reserve_tree(1).is_none());

        // Dropping one pair frees 2 fds -> 4 free -> tree start succeeds (reserves 1).
        guards.pop();
        assert_eq!(state.budgeted_fds_free(), 4);
        let tree_guard = state.try_reserve_tree(1).expect("tree fits with 4 free");
        assert_eq!(state.budgeted_fds_used(), 29);

        drop(tree_guard);
        drop(guards);
        assert_eq!(state.budgeted_fds_used(), 0);
    }

    #[test]
    fn token_bucket_enforces_burst_and_refill() {
        let t0 = Instant::now();
        let bucket = TokenBucket {
            rate: 5,
            cap_nano: 5 * NANOTOKENS_PER_TOKEN,
            state: Mutex::new(TokenBucketState {
                tokens_nano: 5 * NANOTOKENS_PER_TOKEN,
                last_refill: t0,
            }),
        };
        for _ in 0..5 {
            assert!(bucket.try_take_at(t0));
        }
        assert!(!bucket.try_take_at(t0));

        let t1 = t0 + std::time::Duration::from_millis(200);
        assert!(bucket.try_take_at(t1));
        assert!(!bucket.try_take_at(t1));

        let t2 = t1 + std::time::Duration::from_secs(2);
        for _ in 0..5 {
            assert!(bucket.try_take_at(t2));
        }
        assert!(!bucket.try_take_at(t2));
    }

    #[test]
    fn session_and_total_connection_guards_cleanup() {
        let policy = EgressPolicy {
            max_egress_connections_total: 16,
            ..EgressPolicy::default()
        };
        let state = EgressRuntimeState::with_soft_nofile(&policy, None);
        let sid = SessionId("s_1".into());

        let s1 = state.try_acquire_session_connection(&sid, 2).unwrap();
        let s2 = state.try_acquire_session_connection(&sid, 2).unwrap();
        assert!(state.try_acquire_session_connection(&sid, 2).is_none());
        assert_eq!(state.connections_for_session(&sid), 2);

        drop(s1);
        assert_eq!(state.connections_for_session(&sid), 1);
        drop(s2);
        assert_eq!(state.connections_for_session(&sid), 0);
    }
}
