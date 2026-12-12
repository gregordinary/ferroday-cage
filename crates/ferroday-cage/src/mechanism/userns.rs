//! An out-of-band probe for the capabilities a user namespace of this
//! process's own grants it.
//!
//! A process that creates a user namespace holds every capability in it, and a
//! launch's setup is operations it performs with them. AppArmor's restriction
//! of unprivileged user namespaces, which Ubuntu enables, takes that away
//! without refusing the creation: a program no profile exempts is moved, as it
//! creates one, into a profile that refuses it every capability. The `unshare`
//! succeeds, and the launch fails at its first step that uses a capability.
//! Whether that happens to this process depends on the kernel's policy, the
//! profiles loaded, and this process's own confinement and privilege, which no
//! file reports together, so it is a namespace to create rather than a sysctl
//! to read.
//!
//! This forks a throwaway child that enters a user and a mount namespace as a
//! launch's first stage does, with the single-identity map written in process,
//! and makes its mount tree private, which the launch does before its first
//! mount. The child keeps the post-fork rule [`postfork`](super::postfork)
//! states, and its namespaces go away with it.

use super::postfork::userns::probe_child;
use super::sys;

/// The outcome of the user namespace probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UsernsProbe {
    /// The namespace was created, and the capabilities it grants were usable.
    Usable,
    /// The kernel refused to create the namespace, or created it and refused a
    /// step that uses a capability in it, with `EPERM` or `EACCES`.
    Refused,
    /// The probe failed for a reason that says nothing of either.
    Inconclusive,
}

/// The child created the namespace and used a capability in it.
pub(super) const EXIT_USABLE: i32 = 0;
/// The child's namespace, or a capability in it, was refused.
pub(super) const EXIT_REFUSED: i32 = 1;
/// The child failed at a step that asks nothing of the namespace, or with an
/// errno that is not a refusal.
pub(super) const EXIT_INCONCLUSIVE: i32 = 2;

/// Forks a child that creates a user namespace and uses a capability in it, as
/// a launch's first stage does, and reports whether the kernel allowed both.
///
/// Nothing changes anywhere the caller can see: the namespaces are the child's
/// own and go away when it exits.
pub(crate) fn probe_userns() -> UsernsProbe {
    let (uid_line, gid_line) = crate::idmap::single_identity_lines();

    // SAFETY: `probe_child` makes only raw syscalls over the data formatted
    // above, with no allocation, no lock, no libc and no panic.
    match unsafe { sys::probe(|| probe_child(&uid_line, &gid_line)) } {
        Ok(code) => classify(code),
        Err(_) => UsernsProbe::Inconclusive,
    }
}

/// Maps a child's exit code, `None` where a signal ended it, onto the probe
/// outcome.
fn classify(code: Option<i32>) -> UsernsProbe {
    match code {
        Some(EXIT_USABLE) => UsernsProbe::Usable,
        Some(EXIT_REFUSED) => UsernsProbe::Refused,
        // EXIT_INCONCLUSIVE, a signal, or anything else.
        _ => UsernsProbe::Inconclusive,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_exit_code_stands_for_its_outcome() {
        assert_eq!(classify(Some(EXIT_USABLE)), UsernsProbe::Usable);
        assert_eq!(classify(Some(EXIT_REFUSED)), UsernsProbe::Refused);
        assert_eq!(classify(Some(EXIT_INCONCLUSIVE)), UsernsProbe::Inconclusive);
        // The exit `in_child` gives a child that unwound, and a signal.
        assert_eq!(classify(Some(127)), UsernsProbe::Inconclusive);
        assert_eq!(classify(None), UsernsProbe::Inconclusive);
    }

    /// Where a sandbox can launch, the namespace its first stage creates is
    /// usable, and the probe finds it so.
    #[test]
    fn a_namespace_a_launch_can_use_is_found_usable() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        assert_eq!(probe_userns(), UsernsProbe::Usable);
    }
}
