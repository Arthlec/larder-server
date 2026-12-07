//! In-memory record of failed attempts, per key (a username or an address).
//!
//! Kept in memory on purpose: it is cleared by a restart, which an attacker
//! cannot trigger, and it costs no database write per failed sign-in.

use std::collections::HashMap;
use std::sync::Mutex;

use larder_server_domain::lockout::{Attempts, LockoutPolicy};

/// Entries kept at most; beyond that the oldest are dropped. Bounds memory
/// when someone tries many usernames or addresses.
const MAX_ENTRIES: usize = 10_000;

pub struct Throttle {
    policy: LockoutPolicy,
    entries: Mutex<HashMap<String, Attempts>>,
}

impl Throttle {
    pub fn new(policy: LockoutPolicy) -> Self {
        Self {
            policy,
            entries: Mutex::default(),
        }
    }

    /// `Err(seconds to wait)` while `key` is locked.
    pub fn check(&self, key: &str, now: i64) -> Result<(), i64> {
        self.policy.check(self.lock().get(key), now)
    }

    /// Counts an attempt for `key`, unless it is locked: `Err(seconds to
    /// wait)`. The attempt that reaches the limit still goes through; the
    /// next one is refused.
    ///
    /// Check and count are one step. Counting only once the outcome is
    /// known would let every request of a simultaneous burst pass the check
    /// before any of them had failed. Call [`Self::succeeded`] or
    /// [`Self::forgive`] when the attempt turns out not to be a failure.
    pub fn attempt(&self, key: &str, now: i64) -> Result<(), i64> {
        let mut entries = self.lock();
        self.policy.check(entries.get(key), now)?;
        self.record(&mut entries, key, now);
        Ok(())
    }

    /// Like [`Self::attempt`], but the attempt that goes over the limit is
    /// itself refused: for limits on what is done, not on what failed.
    pub fn attempt_within_limit(&self, key: &str, now: i64) -> Result<(), i64> {
        let mut entries = self.lock();
        self.policy.check(entries.get(key), now)?;
        self.record(&mut entries, key, now);
        self.policy.check(entries.get(key), now)
    }

    /// Takes back one counted attempt of `key`.
    pub fn forgive(&self, key: &str) {
        let mut entries = self.lock();
        if let Some(state) = entries.remove(key)
            && let Some(left) = self.policy.forgive(state)
        {
            entries.insert(key.to_string(), left);
        }
    }

    pub fn failed(&self, key: &str, now: i64) {
        self.record(&mut self.lock(), key, now);
    }

    fn record(&self, entries: &mut HashMap<String, Attempts>, key: &str, now: i64) {
        if entries.len() >= MAX_ENTRIES && !entries.contains_key(key) {
            entries.retain(|_, a| !self.policy.forgotten(a, now));
            if entries.len() >= MAX_ENTRIES {
                let oldest = entries
                    .iter()
                    .min_by_key(|(_, a)| a.last_failure)
                    .map(|(k, _)| k.clone());
                if let Some(oldest) = oldest {
                    entries.remove(&oldest);
                }
            }
        }
        let previous = entries.get(key).copied();
        entries.insert(key.to_string(), self.policy.record_failure(previous, now));
    }

    pub fn succeeded(&self, key: &str) {
        self.lock().remove(key);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Attempts>> {
        // A panic while holding the lock cannot leave the map inconsistent.
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_independent_and_success_clears() {
        let t = Throttle::new(LockoutPolicy::PER_ACCOUNT);
        for _ in 0..6 {
            t.failed("ana", 0);
        }
        assert_eq!(t.check("ana", 0), Err(30));
        assert_eq!(t.check("bob", 0), Ok(()));
        t.succeeded("ana");
        assert_eq!(t.check("ana", 0), Ok(()));
    }

    #[test]
    fn an_attempt_is_counted_in_the_same_step_as_it_is_checked() {
        let t = Throttle::new(LockoutPolicy::PER_ACCOUNT);
        let outcomes: Vec<_> = (0..8).map(|_| t.attempt("ana", 0)).collect();
        // Five free ones and the one that locks go through.
        assert_eq!(outcomes.iter().filter(|o| o.is_ok()).count(), 6);
        assert_eq!(outcomes[6], Err(30));
        t.forgive("ana");
        assert_eq!(t.check("ana", 0), Ok(()));
    }

    #[test]
    fn a_limit_on_what_is_done_refuses_the_attempt_over_it() {
        let t = Throttle::new(LockoutPolicy::REGISTRATIONS);
        let outcomes: Vec<_> = (0..12).map(|_| t.attempt_within_limit("ip", 0)).collect();
        assert_eq!(outcomes.iter().filter(|o| o.is_ok()).count(), 10);
    }

    #[test]
    fn memory_is_bounded() {
        let t = Throttle::new(LockoutPolicy::PER_ACCOUNT);
        for i in 0..MAX_ENTRIES + 50 {
            t.failed(&format!("user{i}"), i as i64);
        }
        assert!(t.lock().len() <= MAX_ENTRIES);
        // The newest entry is kept.
        assert!(t.lock().contains_key(&format!("user{}", MAX_ENTRIES + 49)));
    }
}
