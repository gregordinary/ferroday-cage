//! What a throwaway child found of something only an attempt answers: whether
//! the kernel allows it.
//!
//! The overlay, the procfs and the user namespace probes each fork a child that
//! sets up what the attempt needs, makes it, and exits with one of the three
//! codes here, which [`Probe::of`] reads back.

use rustix::io::Errno;

/// The outcome of a probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Probe {
    /// The kernel allowed what the probe tried.
    Allowed,
    /// The kernel refused it.
    Refused,
    /// The probe never reached what it was to try, or failed at it for a reason
    /// that is no refusal, so it says nothing of either.
    Inconclusive,
}

/// The child did what it was to try.
pub(super) const EXIT_ALLOWED: i32 = 0;
/// The child tried it and was refused.
pub(super) const EXIT_REFUSED: i32 = 1;
/// The child could not try it, or failed at it for a reason that is no refusal.
pub(super) const EXIT_INCONCLUSIVE: i32 = 2;

impl Probe {
    /// Maps what [`sys::probe`](super::sys::probe) answers onto the outcome: the
    /// child's exit code, `None` where a signal ended it, or the failure of a
    /// fork or a reap.
    pub(super) fn of(ended: Result<Option<i32>, Errno>) -> Probe {
        match ended {
            Ok(Some(EXIT_ALLOWED)) => Probe::Allowed,
            Ok(Some(EXIT_REFUSED)) => Probe::Refused,
            // `EXIT_INCONCLUSIVE`, the exit `in_child` gives a child that
            // unwound, a signal, or no child at all.
            Ok(_) | Err(_) => Probe::Inconclusive,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_exit_code_stands_for_its_outcome() {
        assert_eq!(Probe::of(Ok(Some(EXIT_ALLOWED))), Probe::Allowed);
        assert_eq!(Probe::of(Ok(Some(EXIT_REFUSED))), Probe::Refused);
        assert_eq!(Probe::of(Ok(Some(EXIT_INCONCLUSIVE))), Probe::Inconclusive);
        // The exit `in_child` gives a child that unwound, a signal, and a fork
        // that failed.
        assert_eq!(Probe::of(Ok(Some(127))), Probe::Inconclusive);
        assert_eq!(Probe::of(Ok(None)), Probe::Inconclusive);
        assert_eq!(Probe::of(Err(Errno::AGAIN)), Probe::Inconclusive);
    }
}
