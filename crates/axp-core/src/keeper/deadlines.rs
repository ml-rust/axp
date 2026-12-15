//! Session stop deadlines the runtime sends to keepers (RFC 0009 §13).

use std::time::Duration;

use axp_proto::SessionId;

use crate::SessionStore;
use crate::keeper::job_runner::system_time_to_unix_ms;

/// Grace added after the idle timeout before a keeper stops its tree.
const IDLE_STOP_GRACE_MS: u64 = 30_000;

/// Least time between two sends that only extend the idle deadline.
const IDLE_EXTENSION_MIN_INTERVAL: Duration = Duration::from_secs(30);

/// Return `(expires_at_ms, idle_deadline_ms)` for `session_id`, in Unix
/// milliseconds. The idle deadline is `last_activity + idle_timeout + 30 s`.
pub(crate) fn session_deadline_snapshot(
    sessions: &SessionStore,
    session_id: &SessionId,
) -> (Option<u64>, Option<u64>) {
    let Some(session_handle) = sessions.get(session_id) else {
        return (None, None);
    };
    let s = session_handle.read().unwrap_or_else(|p| p.into_inner());
    let exp_ms = s.expires_at.map(system_time_to_unix_ms);
    let idle_ms = s.idle_timeout.map(|_| {
        let rec = s.to_record();
        rec.last_activity_ms
            .saturating_add(rec.idle_timeout_ms.unwrap_or(0))
            .saturating_add(IDLE_STOP_GRACE_MS)
    });
    (exp_ms, idle_ms)
}

/// Report whether the runtime sends `current` to the keeper. An expiry
/// change goes at once. An idle-only extension goes at most every 30 s, so a
/// keeper's idle deadline is at most 60 s late.
pub(crate) fn should_send_deadlines(
    last: (Option<u64>, Option<u64>),
    current: (Option<u64>, Option<u64>),
    last_sent_at: tokio::time::Instant,
) -> bool {
    if current == last {
        return false;
    }
    let only_idle_extended = current.0 == last.0
        && matches!((last.1, current.1), (Some(prev), Some(next)) if next > prev);
    !(only_idle_extended && last_sent_at.elapsed() < IDLE_EXTENSION_MIN_INTERVAL)
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use axp_proto::EnforcementTier;

    use super::*;
    use crate::CapabilitySet;

    fn fresh_token() -> crate::CapToken {
        crate::CapToken::generate().expect("token")
    }

    #[test]
    fn session_deadline_snapshot_keeps_expiry_and_idle_independent() {
        let sessions = SessionStore::new();
        let sid_both = SessionId("s_dl_both".to_owned());
        let handle = sessions
            .open_with_options(
                sid_both.clone(),
                None,
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                fresh_token(),
                crate::SessionOptions {
                    idle_timeout: Some(Duration::from_secs(120)),
                    ..crate::SessionOptions::default()
                },
            )
            .expect("open session");
        let exp = SystemTime::now() + Duration::from_secs(5);
        handle.write().unwrap().expires_at = Some(exp);

        let sid_exp_only = SessionId("s_dl_exp".to_owned());
        let handle_exp = sessions
            .open(
                sid_exp_only.clone(),
                None,
                EnforcementTier::DevNone,
                CapabilitySet::default(),
                fresh_token(),
            )
            .expect("open exp-only session");
        handle_exp.write().unwrap().expires_at = Some(exp);

        let (exp_ms, idle_ms) = session_deadline_snapshot(&sessions, &sid_both);
        let exp_ms = exp_ms.expect("expires_at_ms");
        let idle_ms = idle_ms.expect("idle_deadline_ms");
        // The idle deadline (~150 s ahead) stays independent of expiry (~5 s ahead).
        assert!(
            idle_ms >= exp_ms + 90_000,
            "idle_ms={idle_ms} collapsed toward exp_ms={exp_ms}"
        );

        let (exp2, idle2) = session_deadline_snapshot(&sessions, &sid_exp_only);
        assert!(exp2.is_some());
        assert_eq!(idle2, None);
        assert_eq!(
            session_deadline_snapshot(&sessions, &SessionId("s_missing".to_owned())),
            (None, None)
        );
    }

    #[test]
    fn should_send_deadlines_rate_limits_idle_extensions_only() {
        let now = tokio::time::Instant::now();
        let last = (Some(10_000), Some(20_000));

        assert!(!should_send_deadlines(last, last, now));
        assert!(!should_send_deadlines(
            last,
            (Some(10_000), Some(25_000)),
            now
        ));

        if let Some(twenty_nine_secs_ago) = now.checked_sub(Duration::from_secs(29)) {
            assert!(!should_send_deadlines(
                last,
                (Some(10_000), Some(25_000)),
                twenty_nine_secs_ago,
            ));
        }

        // An expiry change goes at once, even inside the 30 s window.
        assert!(should_send_deadlines(
            last,
            (Some(12_000), Some(25_000)),
            now
        ));

        if let Some(thirty_secs_ago) = now.checked_sub(Duration::from_secs(30)) {
            assert!(should_send_deadlines(
                last,
                (Some(10_000), Some(25_000)),
                thirty_secs_ago,
            ));
        }
    }
}
