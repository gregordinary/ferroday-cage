//! An out-of-band probe for a fresh procfs.
//!
//! A sandbox with a PID namespace of its own mounts a procfs for that
//! namespace, and the kernel lets a process in a user namespace mount one only
//! where its mount namespace already holds a procfs that is fully visible: one
//! with no mount on any of its entries except the permanently empty
//! directories the kernel keeps for mounting on. A container runtime's masks
//! are such mounts, so inside a default container the mount is refused with
//! `EPERM` whatever the sandbox does. The rule also weighs the existing
//! procfs's own read-only and access-time flags, which no file reports.
//!
//! So whether a launch's procfs mounts is a mount to attempt rather than a
//! table to read. This forks a throwaway child that unshares a user, a mount
//! and a PID namespace, single-identity-maps itself, and forks once more so
//! that the grandchild is the new PID namespace's first process. That process
//! mounts a procfs as the launch's [`MountAction::Procfs`] step does: the same
//! [`FRESH_PROCFS`], made through the same mount API calls. The children keep
//! the post-fork discipline the launch stages keep (see
//! [`child`](super::postfork::child)).
//!
//! [`MountAction::Procfs`]: super::MountAction::Procfs

use rustix::mount::MountAttrFlags;

use super::plan::FreshFs;
use super::postfork::procfs::probe_child;
use super::sys;

/// The outcome of the procfs probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProcfsProbe {
    /// A fresh procfs mounted.
    Mounted,
    /// The kernel refused the mount.
    Refused,
    /// The probe could not set up the namespaces to test in, so it says nothing
    /// about the procfs: the caller defers to the user-namespace diagnosis.
    Inconclusive,
}

/// The procfs a launch mounts for a sandbox with a PID namespace of its own,
/// and the probe mounts as a launch does: the rule the kernel applies weighs a
/// new mount's flags against the existing procfs's, so the probe asks with the
/// launch's own.
pub(super) const FRESH_PROCFS: FreshFs = FreshFs {
    fstype: c"proc",
    params: &[],
    attributes: MountAttrFlags::MOUNT_ATTR_NOSUID
        .union(MountAttrFlags::MOUNT_ATTR_NODEV)
        .union(MountAttrFlags::MOUNT_ATTR_NOEXEC),
};

/// The grandchild mounted the procfs.
pub(super) const EXIT_MOUNTED: i32 = 0;
/// The grandchild reached the mount and it was refused.
pub(super) const EXIT_REFUSED: i32 = 1;
/// A child could not establish what the mount is tried in.
pub(super) const EXIT_SETUP_FAILED: i32 = 2;

/// Forks a child that mounts a fresh procfs in namespaces of its own, as a
/// launch with a PID namespace does, and reports whether the kernel allowed it.
///
/// Nothing is mounted anywhere the caller can see: the mount is made in the
/// grandchild's private mount namespace, which goes away when it exits.
pub(crate) fn probe_procfs_mount() -> ProcfsProbe {
    let (uid_line, gid_line) = crate::idmap::single_identity_lines();

    // SAFETY: `probe_child` makes only raw syscalls over the data formatted
    // above, with no allocation, no lock, no libc and no panic.
    match unsafe { sys::probe(|| probe_child(&uid_line, &gid_line)) } {
        Ok(code) => classify(code),
        Err(_) => ProcfsProbe::Inconclusive,
    }
}

/// Maps a child's exit code, `None` where a signal ended it, onto the probe
/// outcome.
fn classify(code: Option<i32>) -> ProcfsProbe {
    match code {
        Some(EXIT_MOUNTED) => ProcfsProbe::Mounted,
        Some(EXIT_REFUSED) => ProcfsProbe::Refused,
        // EXIT_SETUP_FAILED, a signal, or anything else: the test never reached
        // the mount.
        _ => ProcfsProbe::Inconclusive,
    }
}
