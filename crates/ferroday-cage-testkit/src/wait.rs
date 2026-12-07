//! Waiting in a test for what another thread or process brings about.
//!
//! A test often has no way to be told that a thread has ended, a process has
//! changed state, or a file has appeared, and looks again until it has. Each
//! look here is bounded by a patience, so a condition that never comes fails
//! the test rather than hanging the run. A wait on a descriptor has
//! [`fd::readable_by`](crate::fd::readable_by) instead, which sleeps in
//! `poll` rather than looking again.

use std::fmt::Display;
use std::time::{Duration, Instant};

/// How long a wait sleeps between two looks.
const STEP: Duration = Duration::from_millis(10);

/// Waits until `met` answers `true`, failing the test once `patience` has
/// passed without it.
///
/// `met` is asked at once, then every 10 milliseconds. The failure reads
/// `"{what}, after {patience:?}"`, so `what` says what went wrong: "the child
/// outlived its kill".
///
/// # Panics
///
/// Where `patience` passes and `met` has not answered `true`.
#[track_caller]
pub fn until(patience: Duration, what: impl Display, met: impl FnMut() -> bool) {
    assert!(within(patience, met), "{what}, after {patience:?}");
}

/// Waits until `met` answers `true`, and reports whether it did before
/// `patience` passed.
///
/// For a caller with something to do before it fails, such as killing what it
/// started or reporting what it found, and for one that asserts on the answer
/// later. `met` is asked as [`until`] asks it, and is asked once more after
/// the last sleep, so a condition that comes as the patience runs out counts.
pub fn within(patience: Duration, mut met: impl FnMut() -> bool) -> bool {
    let started = Instant::now();
    loop {
        if met() {
            return true;
        }
        if started.elapsed() >= patience {
            return false;
        }
        std::thread::sleep(STEP);
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::time::{Duration, Instant};

    #[test]
    fn a_condition_already_met_is_asked_once() {
        let asked = Cell::new(0);
        assert!(super::within(Duration::from_secs(30), || {
            asked.set(asked.get() + 1);
            true
        }));
        assert_eq!(asked.get(), 1);
    }

    #[test]
    fn a_condition_met_on_a_later_look_ends_the_wait() {
        let asked = Cell::new(0);
        assert!(super::within(Duration::from_secs(30), || {
            asked.set(asked.get() + 1);
            asked.get() == 3
        }));
        assert_eq!(asked.get(), 3);
    }

    #[test]
    fn a_condition_never_met_is_reported_once_the_patience_has_passed() {
        let patience = Duration::from_millis(50);
        let started = Instant::now();
        assert!(!super::within(patience, || false));
        assert!(started.elapsed() >= patience);
    }

    #[test]
    fn a_condition_that_comes_as_the_patience_runs_out_counts() {
        // Met only once the patience has passed, which the wait sees on the
        // look after its last sleep.
        let patience = Duration::from_millis(25);
        let started = Instant::now();
        assert!(super::within(patience, || started.elapsed() >= patience));
    }

    #[test]
    fn a_zero_patience_still_asks_once() {
        assert!(super::within(Duration::ZERO, || true));
        assert!(!super::within(Duration::ZERO, || false));
    }

    #[test]
    #[should_panic(expected = "the child outlived its kill, after 20ms")]
    fn a_wait_until_a_condition_never_met_fails_with_what_and_the_patience() {
        super::until(
            Duration::from_millis(20),
            "the child outlived its kill",
            || false,
        );
    }

    #[test]
    fn a_wait_until_a_condition_met_returns() {
        super::until(Duration::from_secs(30), "never failed", || true);
    }
}
