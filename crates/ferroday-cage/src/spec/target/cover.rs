//! Whether a mount covers a path, and the part of the path beneath it: byte
//! comparisons the launch makes after its fork as the build makes them
//! before.

use std::ffi::CStr;

/// Whether a mount at `mount` hides an entry at `covered`: the same path, or a
/// directory the covered path sits beneath.
///
/// Both are rootfs-relative and carry no leading slash, as the launch freezes
/// every target, so the comparison is a plain component-aligned prefix test.
/// It is the one answer to whether a path is at or under a mount target, which
/// the procfs requirement, the managed `resolv.conf` bind, the placeholder
/// bookkeeping, and the launch's resolution of a target beneath an earlier
/// mount all ask. The launch asks it after the fork, which it allows: it
/// compares bytes, and neither allocates nor panics.
pub(crate) fn covers(mount: &CStr, covered: &CStr) -> bool {
    beneath(mount, covered).is_some()
}

/// The part of `path` beneath a mount at `mount`: empty where the two are the
/// same path, and `None` where `path` is not at or under `mount`, as
/// [`covers`] answers.
///
/// The separator after `mount` is not part of it, so the part is a path
/// relative to the tree mounted there: a bind's source, an overlay's layers,
/// or a descriptor the launch holds for the mount. The launch asks it after
/// the fork, which it allows: it slices the path it is given, and neither
/// allocates nor panics.
pub(crate) fn beneath<'p>(mount: &CStr, path: &'p CStr) -> Option<&'p CStr> {
    let rest = path.to_bytes_with_nul().strip_prefix(mount.to_bytes())?;
    // What follows the mount's target is the terminator alone, or a slash and
    // the rest of the path.
    let rest = match rest {
        [0] => rest,
        [b'/', rest @ ..] => rest,
        _ => return None,
    };
    CStr::from_bytes_with_nul(rest).ok()
}
