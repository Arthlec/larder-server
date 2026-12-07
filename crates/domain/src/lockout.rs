//! Lockout after repeated failures, to slow down password guessing.
//!
//! Times are seconds since the Unix epoch, passed in, so the rules are
//! testable without a clock.

/// How many failures are tolerated and how long the lockout lasts after.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockoutPolicy {
    /// Failures without any penalty.
    pub free_failures: u32,
    /// Lockout after the first failure beyond the free ones, in seconds.
    /// Each further failure doubles it.
    pub base_lock_secs: i64,
    pub max_lock_secs: i64,
    /// Failures are forgotten after this long without a new one.
    pub forget_after_secs: i64,
    /// Count within a window of `forget_after_secs` that opens at the first
    /// failure, instead of forgetting after a quiet period: "so many per
    /// hour". The lock then lasts until the window closes.
    pub fixed_window: bool,
}

impl LockoutPolicy {
    /// Sign-ins for one username: 5 tries, then 30 s doubling up to 15 min.
    pub const PER_ACCOUNT: Self = Self {
        free_failures: 5,
        base_lock_secs: 30,
        max_lock_secs: 15 * 60,
        forget_after_secs: 15 * 60,
        fixed_window: false,
    };

    /// Sign-ins from one address, whatever the username. Looser, so a
    /// household behind one address is not locked out by one person, but it
    /// stops one address from trying a password against many usernames.
    pub const PER_ADDRESS: Self = Self {
        free_failures: 20,
        ..Self::PER_ACCOUNT
    };

    /// Account creation from one address: each one costs a password hash.
    /// Every attempt counts: 10 in an hour, counted from the first one.
    pub const REGISTRATIONS: Self = Self {
        free_failures: 10,
        base_lock_secs: 60 * 60,
        max_lock_secs: 60 * 60,
        forget_after_secs: 60 * 60,
        fixed_window: true,
    };

    /// The state after one more failure at `now`.
    pub fn record_failure(&self, previous: Option<Attempts>, now: i64) -> Attempts {
        let (failures, first_failure) = match previous {
            Some(p) if !self.forgotten(&p, now) => (p.failures + 1, p.first_failure),
            _ => (1, now),
        };
        let locked_until = match failures.checked_sub(self.free_failures + 1) {
            None => now,
            Some(_) if self.fixed_window => first_failure + self.forget_after_secs,
            Some(extra) => {
                let lock = self
                    .base_lock_secs
                    .saturating_mul(1i64 << extra.min(30))
                    .min(self.max_lock_secs);
                now + lock
            }
        };
        Attempts {
            failures,
            first_failure,
            last_failure: now,
            locked_until,
        }
    }

    /// The state with one failure taken back: an attempt counted before its
    /// outcome was known, which then succeeded. `None` when nothing is left.
    pub fn forgive(&self, state: Attempts) -> Option<Attempts> {
        let failures = state.failures.checked_sub(1).filter(|left| *left > 0)?;
        Some(Attempts {
            failures,
            // Without the failure that caused it, a lock has no reason.
            locked_until: if failures > self.free_failures {
                state.locked_until
            } else {
                state.last_failure
            },
            ..state
        })
    }

    /// `Err(seconds to wait)` while locked.
    pub fn check(&self, state: Option<&Attempts>, now: i64) -> Result<(), i64> {
        match state {
            Some(s) if s.locked_until > now => Err(s.locked_until - now),
            _ => Ok(()),
        }
    }

    /// Whether the state can be dropped: no lock and nothing left to count.
    pub fn forgotten(&self, state: &Attempts, now: i64) -> bool {
        let counted_from = if self.fixed_window {
            state.first_failure
        } else {
            state.last_failure
        };
        state.locked_until <= now && now - counted_from >= self.forget_after_secs
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attempts {
    pub failures: u32,
    pub first_failure: i64,
    pub last_failure: i64,
    pub locked_until: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: LockoutPolicy = LockoutPolicy::PER_ACCOUNT;

    fn fail_times(n: u32, now: i64) -> Option<Attempts> {
        (0..n).fold(None, |state, _| Some(P.record_failure(state, now)))
    }

    #[test]
    fn free_failures_do_not_lock() {
        let state = fail_times(5, 100);
        assert_eq!(P.check(state.as_ref(), 100), Ok(()));
    }

    #[test]
    fn the_next_failure_locks_for_the_base_time() {
        let state = fail_times(6, 100);
        assert_eq!(P.check(state.as_ref(), 100), Err(30));
        assert_eq!(P.check(state.as_ref(), 129), Err(1));
        assert_eq!(P.check(state.as_ref(), 130), Ok(()));
    }

    #[test]
    fn lock_doubles_and_is_capped() {
        assert_eq!(P.check(fail_times(7, 0).as_ref(), 0), Err(60));
        assert_eq!(P.check(fail_times(8, 0).as_ref(), 0), Err(120));
        assert_eq!(P.check(fail_times(11, 0).as_ref(), 0), Err(900));
        assert_eq!(P.check(fail_times(200, 0).as_ref(), 0), Err(900));
    }

    #[test]
    fn failures_are_forgotten_after_a_quiet_period() {
        let state = fail_times(5, 0);
        let later = P.record_failure(state, 15 * 60);
        assert_eq!(later.failures, 1);
        let soon = P.record_failure(state, 15 * 60 - 1);
        assert_eq!(soon.failures, 6);
    }

    #[test]
    fn a_locked_state_is_never_forgotten_early() {
        let state = fail_times(11, 0).unwrap();
        assert!(!P.forgotten(&state, 899));
        assert!(P.forgotten(&state, 900));
    }

    #[test]
    fn a_forgiven_failure_no_longer_counts_nor_locks() {
        let locked = fail_times(6, 100).unwrap();
        let forgiven = P.forgive(locked).unwrap();
        assert_eq!(forgiven.failures, 5);
        assert_eq!(P.check(Some(&forgiven), 100), Ok(()));
        assert_eq!(P.forgive(fail_times(1, 100).unwrap()), None);
        // Still over the limit: the lock stays.
        let still = P.forgive(fail_times(8, 100).unwrap()).unwrap();
        assert!(P.check(Some(&still), 100).is_err());
    }

    #[test]
    fn the_registration_hour_starts_at_the_first_attempt() {
        let r = LockoutPolicy::REGISTRATIONS;
        // One attempt every 50 minutes never fills an hour.
        let mut state = None;
        for attempt in 0..30 {
            let now = attempt * 50 * 60;
            state = Some(r.record_failure(state, now));
            assert_eq!(r.check(state.as_ref(), now), Ok(()), "attempt {attempt}");
        }
        // Eleven within the hour: locked until that hour ends, not for
        // another hour from the last attempt.
        let ten = (0..10).fold(None, |s, i| Some(r.record_failure(s, i * 60)));
        let eleven = Some(r.record_failure(ten, 30 * 60));
        assert_eq!(r.check(eleven.as_ref(), 30 * 60), Err(30 * 60));
        assert_eq!(r.check(eleven.as_ref(), 60 * 60), Ok(()));
        assert_eq!(r.record_failure(eleven, 60 * 60).failures, 1);
    }

    #[test]
    fn registrations_allow_ten_per_hour() {
        let r = LockoutPolicy::REGISTRATIONS;
        let ten = (0..10).fold(None, |s, _| Some(r.record_failure(s, 0)));
        assert_eq!(r.check(ten.as_ref(), 0), Ok(()));
        let eleven = Some(r.record_failure(ten, 0));
        assert_eq!(r.check(eleven.as_ref(), 0), Err(3600));
    }
}
