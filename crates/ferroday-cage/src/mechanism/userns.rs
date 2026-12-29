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
use super::probe::Probe;
use super::sys;

/// Forks a child that creates a user namespace and uses a capability in it, as
/// a launch's first stage does, and reports whether the kernel allowed both. A
/// refusal is `EPERM` or `EACCES`, from the creation or from the step that uses
/// the capability; a failure for any other reason is inconclusive.
///
/// Nothing changes anywhere the caller can see: the namespaces are the child's
/// own and go away when it exits.
pub(crate) fn probe_userns() -> Probe {
    let (uid_line, gid_line) = crate::idmap::single_identity_lines();

    // SAFETY: `probe_child` makes only raw syscalls over the data formatted
    // above, with no allocation, no lock, no libc and no panic.
    Probe::of(unsafe { sys::probe(|| probe_child(&uid_line, &gid_line)) })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Where a sandbox can launch, the namespace its first stage creates is
    /// usable, and the probe finds it so.
    #[test]
    fn a_namespace_a_launch_can_use_is_found_usable() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        assert_eq!(probe_userns(), Probe::Allowed);
    }
}
