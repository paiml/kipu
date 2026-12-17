// SPDX-License-Identifier: Apache-2.0
//! In-memory sign-in throttle: a handle that fails too often is refused for a while.
//!
//! Failures are counted per handle, case-folded and trimmed. Once [`MAX_FAILURES`] failures fall
//! inside a [`WINDOW_SECONDS`] window, the handle is refused until the oldest of them leaves the
//! window. The map is capped at [`MAX_KEYS`] so that an attacker cannot grow it without bound.

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, PoisonError};

/// Failed attempts allowed inside one window before the handle is refused.
pub const MAX_FAILURES: usize = 5;
/// Length of the counting window, in seconds: fifteen minutes.
pub const WINDOW_SECONDS: u64 = 15 * 60;
/// Most handles tracked at once. Beyond this, new handles share one overflow window, so a flood of
/// invented handles cannot buy unlimited guesses at a real one.
pub const MAX_KEYS: usize = 10_000;
/// Key of the shared window for handles that do not fit in the map. A real key never contains NUL.
const OVERFLOW_KEY: &str = "\0overflow";
/// Longest key kept, in characters. Longer handles share the key of their prefix.
const MAX_KEY_CHARS: usize = 128;

/// Failure times of one handle, oldest first, at most [`MAX_FAILURES`] of them.
#[derive(Debug, Default)]
struct Window {
    failures: VecDeque<u64>,
}

impl Window {
    /// Whether no failure in this window is still inside the counting window at `now`.
    fn is_expired(&self, now: u64) -> bool {
        self.failures
            .back()
            .is_none_or(|newest| newest.saturating_add(WINDOW_SECONDS) <= now)
    }

    /// Whether the handle is refused at `now`, and if so the seconds until it is not.
    fn blocked_for(&self, now: u64) -> Option<u64> {
        if self.failures.len() < MAX_FAILURES {
            return None;
        }
        let oldest = self.failures.front()?;
        let free_at = oldest.saturating_add(WINDOW_SECONDS);
        (free_at > now).then(|| free_at - now)
    }

    /// Remember one failure at `now`, keeping only the newest [`MAX_FAILURES`].
    fn push(&mut self, now: u64) {
        self.failures.push_back(now);
        while self.failures.len() > MAX_FAILURES {
            self.failures.pop_front();
        }
    }
}

/// Failed sign-in attempts per handle, shared by every request.
#[derive(Debug, Default)]
pub struct LoginThrottle {
    windows: Mutex<HashMap<String, Window>>,
}

impl LoginThrottle {
    /// An empty throttle that refuses nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `Ok` when `handle` may try to sign in at `now` (seconds since the Unix epoch), otherwise
    /// `Err` with the seconds to wait, at least one.
    pub fn check(&self, handle: &str, now: u64) -> Result<(), u64> {
        let key = key_for(handle);
        let windows = self.lock();
        let key = if windows.contains_key(&key) || windows.len() < MAX_KEYS {
            key
        } else {
            OVERFLOW_KEY.to_owned()
        };
        match windows.get(&key).and_then(|window| window.blocked_for(now)) {
            Some(wait) => Err(wait),
            None => Ok(()),
        }
    }

    /// Count one failed attempt by `handle` at `now`. A handle that is new while the map is full
    /// is counted in the shared overflow window, after expired windows have been dropped.
    pub fn record_failure(&self, handle: &str, now: u64) {
        let key = key_for(handle);
        let mut windows = self.lock();
        let mut key = key;
        if !windows.contains_key(&key) && windows.len() >= MAX_KEYS {
            windows.retain(|_, window| !window.is_expired(now));
            if windows.len() >= MAX_KEYS {
                OVERFLOW_KEY.clone_into(&mut key);
            }
        }
        windows.entry(key).or_default().push(now);
    }

    /// Forget the failures of `handle`, after a successful sign-in.
    pub fn record_success(&self, handle: &str) {
        let key = key_for(handle);
        self.lock().remove(&key);
    }

    /// Number of handles currently tracked.
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.lock().len()
    }

    /// The map, even if a panicking thread poisoned the lock: the counts stay usable.
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Window>> {
        self.windows.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The map key for a handle: trimmed, lowercased and cut to [`MAX_KEY_CHARS`] characters.
fn key_for(handle: &str) -> String {
    handle
        .trim()
        .to_lowercase()
        .chars()
        .take(MAX_KEY_CHARS)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_000_000;

    fn fail_times(throttle: &LoginThrottle, handle: &str, times: u64) {
        for step in 0..times {
            throttle.record_failure(handle, T0 + step);
        }
    }

    #[test]
    fn a_fresh_handle_may_sign_in() {
        assert_eq!(LoginThrottle::new().check("ada", T0), Ok(()));
    }

    #[test]
    fn four_failures_still_allow_a_try_and_the_fifth_blocks() {
        let throttle = LoginThrottle::new();
        fail_times(&throttle, "ada", 4);
        assert_eq!(throttle.check("ada", T0 + 10), Ok(()));
        throttle.record_failure("ada", T0 + 4);
        assert_eq!(throttle.check("ada", T0 + 10), Err(WINDOW_SECONDS - 10));
    }

    #[test]
    fn the_block_lasts_until_the_oldest_failure_leaves_the_window() {
        let throttle = LoginThrottle::new();
        fail_times(&throttle, "ada", 5);
        let last_moment_blocked = T0 + WINDOW_SECONDS - 1;
        assert!(throttle.check("ada", last_moment_blocked).is_err());
        assert_eq!(throttle.check("ada", T0 + WINDOW_SECONDS), Ok(()));
    }

    #[test]
    fn wait_is_never_zero() {
        let throttle = LoginThrottle::new();
        fail_times(&throttle, "ada", 5);
        let wait = throttle.check("ada", T0 + WINDOW_SECONDS - 1).unwrap_err();
        assert_eq!(wait, 1);
    }

    #[test]
    fn after_expiry_the_window_counts_from_zero_again() {
        let throttle = LoginThrottle::new();
        fail_times(&throttle, "ada", 5);
        let later = T0 + WINDOW_SECONDS + 100;
        assert_eq!(throttle.check("ada", later), Ok(()));
        throttle.record_failure("ada", later);
        assert_eq!(throttle.check("ada", later), Ok(()));
    }

    #[test]
    fn success_clears_the_failures() {
        let throttle = LoginThrottle::new();
        fail_times(&throttle, "ada", 4);
        throttle.record_success("ada");
        fail_times(&throttle, "ada", 4);
        assert_eq!(throttle.check("ada", T0 + 10), Ok(()));
    }

    #[test]
    fn handles_are_case_folded_and_trimmed() {
        let throttle = LoginThrottle::new();
        throttle.record_failure("  Ada ", T0);
        fail_times(&throttle, "ADA", 4);
        assert!(throttle.check("ada", T0 + 5).is_err());
        throttle.record_success("ada");
        assert_eq!(throttle.check(" Ada", T0 + 5), Ok(()));
    }

    #[test]
    fn another_handle_is_unaffected() {
        let throttle = LoginThrottle::new();
        fail_times(&throttle, "ada", 5);
        assert_eq!(throttle.check("grace", T0 + 10), Ok(()));
    }

    #[test]
    fn long_handles_share_a_bounded_key() {
        let throttle = LoginThrottle::new();
        let long = "a".repeat(500);
        throttle.record_failure(&long, T0);
        assert_eq!(throttle.tracked(), 1);
        assert_eq!(key_for(&long).chars().count(), MAX_KEY_CHARS);
    }

    #[test]
    fn full_map_drops_expired_windows_before_refusing_new_keys() {
        let throttle = LoginThrottle::new();
        for index in 0..MAX_KEYS {
            throttle.record_failure(&format!("old{index}"), T0);
        }
        let later = T0 + WINDOW_SECONDS;
        throttle.record_failure("newcomer", later);
        assert_eq!(throttle.tracked(), 1);
    }

    #[test]
    fn full_map_of_live_windows_counts_new_handles_in_a_shared_window() {
        let throttle = LoginThrottle::new();
        for index in 0..MAX_KEYS {
            throttle.record_failure(&format!("live{index}"), T0);
        }
        fail_times(&throttle, "fresh-target", 5);
        assert!(throttle.check("fresh-target", T0 + 2).is_err());
        assert!(throttle.check("another-new-handle", T0 + 2).is_err());
        assert_eq!(throttle.tracked(), MAX_KEYS + 1);
    }

    #[test]
    fn a_flood_of_invented_handles_cannot_unlock_unlimited_guesses() {
        let throttle = LoginThrottle::new();
        for index in 0..MAX_KEYS {
            throttle.record_failure(&format!("junk{index}"), T0);
        }
        for attempt in 0..MAX_FAILURES {
            assert_eq!(
                throttle.check("founder", T0 + 1),
                Ok(()),
                "attempt {attempt}"
            );
            throttle.record_failure("founder", T0 + 1);
        }
        assert!(throttle.check("founder", T0 + 1).is_err());
    }

    #[test]
    fn tracked_handles_stay_throttled_when_the_map_is_full() {
        let throttle = LoginThrottle::new();
        for index in 0..MAX_KEYS - 1 {
            throttle.record_failure(&format!("live{index}"), T0);
        }
        fail_times(&throttle, "target", 5);
        assert!(throttle.check("target", T0 + 10).is_err());
    }

    #[test]
    fn a_poisoned_lock_still_answers() {
        let throttle = std::sync::Arc::new(LoginThrottle::new());
        let clone = std::sync::Arc::clone(&throttle);
        let _ = std::thread::spawn(move || {
            let _guard = clone.windows.lock();
            panic!("poison the lock");
        })
        .join();
        assert_eq!(throttle.check("ada", T0), Ok(()));
        throttle.record_failure("ada", T0);
        assert_eq!(throttle.tracked(), 1);
    }
}
