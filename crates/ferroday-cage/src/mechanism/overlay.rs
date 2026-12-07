//! Mounting an overlay from layers opened by descriptor, and an out-of-band
//! probe for unprivileged overlay support.
//!
//! [`mount_overlay`] is the one place an overlay is mounted. The launch mounts
//! an overlay-rooted cage's root with it, and the probe mounts a throwaway
//! overlay with it, so the probe tests the sequence the launch runs.
//!
//! Every layer is opened as a descriptor, without following a link, and the
//! kernel is handed the descriptor rather than the path. The build froze each
//! layer as a canonical path, which holds no link, so a link met at launch was
//! put in place since, by whatever can write a directory the path runs
//! through. Followed, it would mount whatever it names as a lower, or land the
//! sandbox's writes, or the overlay's work, wherever it points. The open
//! refuses it with `ELOOP` instead, and nothing resolves the path again once it
//! is open.
//!
//! Rooting a cage on an overlay needs a kernel that lets an unprivileged
//! process mount `overlay` inside a user namespace (Linux 5.11). Whether that
//! holds is not a sysctl to read but a mount to attempt, so the probe forks a
//! throwaway child that unshares a user and mount namespace, single-identity-
//! maps it, and mounts. The child touches no allocator or lock and only issues
//! raw syscalls before it exits, the same discipline the launch stages keep
//! (see [`child`](super::postfork::child)).
//!
//! The probe answers only the mount question. Whether the upper layer's
//! filesystem can record an overlay's metadata — the `user.*` xattr support
//! tmpfs gained in Linux 6.6 — is a separate, fork-free check the
//! [`host`](crate::host) module makes directly on the target filesystem.
//!
//! [`overlay_work_dir`] names the work directory an overlay keeps beside its
//! upper, for what creates one and what removes one.

pub(crate) use super::postfork::overlay::{MAX_LOWERS, OverlayLayers, mount_overlay};

use std::ffi::{CStr, OsStr, OsString};
use std::path::{Path, PathBuf};

use rustix::io::Errno;

use super::postfork::overlay::probe_child;
use super::sys;

/// The outcome of the overlay mount probe.
pub(crate) enum OverlayProbe {
    /// An unprivileged overlay mounted: the host supports overlay-rooted cages.
    Mounted,
    /// The kernel refused the overlay mount.
    MountFailed,
    /// The probe could not set up a user namespace to test in, so it says
    /// nothing about overlay support — the caller defers to the user-namespace
    /// diagnosis instead.
    Inconclusive,
}

/// The child exited having mounted the overlay.
pub(super) const EXIT_MOUNTED: i32 = 0;
/// The child reached the mount and it was refused.
pub(super) const EXIT_MOUNT_FAILED: i32 = 1;
/// The child could not establish the namespace to test in.
pub(super) const EXIT_SETUP_FAILED: i32 = 2;

/// Forks a child that mounts an unprivileged overlay of `lower`, writing into
/// `upper` with `work` beside it, and reports whether it succeeded.
///
/// Each is the canonical path of an existing directory on the host, opened by
/// the child as the launch opens a layer. The mount is never attached, and goes
/// with the child.
pub(crate) fn probe_overlay_mount(lower: &CStr, upper: &CStr, work: &CStr) -> OverlayProbe {
    // The single-identity map lines, formatted before the fork as the launch
    // formats its own.
    let (uid_line, gid_line) = crate::idmap::single_identity_lines();

    // SAFETY: `probe_child` makes only raw syscalls over the data frozen above,
    // with no allocation, no lock, no libc and no panic.
    match unsafe { sys::probe(|| probe_child(lower, upper, work, &uid_line, &gid_line)) } {
        Ok(code) => classify(code),
        Err(_) => OverlayProbe::Inconclusive,
    }
}

/// Maps the child's exit code, `None` where a signal ended it, onto the probe
/// outcome.
fn classify(code: Option<i32>) -> OverlayProbe {
    match code {
        Some(EXIT_MOUNTED) => OverlayProbe::Mounted,
        Some(EXIT_MOUNT_FAILED) => OverlayProbe::MountFailed,
        // EXIT_SETUP_FAILED, a signal, or anything else: the test never reached
        // a verdict on the mount.
        _ => OverlayProbe::Inconclusive,
    }
}

/// Whether an errno from a `user.*` xattr write means the filesystem does not
/// support that namespace, the condition that distinguishes an overlay-capable
/// upper from one (a pre-6.6 tmpfs) that cannot record overlay metadata.
///
/// Lives here beside the mount probe so the two halves of the overlay
/// preflight share one crate home; the caller in [`host`](crate::host) applies
/// it to a direct `setxattr` on the target filesystem.
pub(crate) fn xattr_unsupported(errno: Errno) -> bool {
    errno == Errno::NOTSUP
}

/// The overlay work directory the library manages beside `upper`: a hidden
/// sibling keyed to the upper's name, on the same filesystem the overlay
/// requires it share with the upper. Returns `None` when `upper` has no parent or
/// no file name.
///
/// [`Remove::overlay_upper`](crate::provision::Remove::overlay_upper), and so a
/// layered build's disposal, finds the work directory through this, and the
/// build's overlay resolution names it through [`overlay_work_name`], so the
/// directory an overlay-rooted sandbox creates and the one a removal of its
/// upper takes are the same.
pub(crate) fn overlay_work_dir(upper: &Path) -> Option<PathBuf> {
    let (parent, name) = (upper.parent()?, upper.file_name()?);
    Some(parent.join(overlay_work_name(name)))
}

/// The name of the work directory managed beside an upper named `upper`.
pub(crate) fn overlay_work_name(upper: &OsStr) -> OsString {
    let mut work_name = OsString::from(".");
    work_name.push(upper);
    work_name.push(".work");
    work_name
}
