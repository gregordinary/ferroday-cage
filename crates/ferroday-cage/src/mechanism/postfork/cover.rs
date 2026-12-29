//! Whether a mount covers a path, and the part of the path beneath it: byte
//! comparisons the launch makes after its fork as the build makes them
//! before.

use crate::mechanism::MountOp;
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

/// An op whose mount covers a path: what [`latest_cover`] answers.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Cover<'o, 'p> {
    /// The op's index among those walked.
    pub(crate) at: usize,
    /// The op.
    pub(crate) op: &'o MountOp,
    /// The target its mount comes to rest on.
    pub(crate) over: &'o CStr,
    /// The part of the path beneath `over`, empty where the path is `over`
    /// itself.
    pub(crate) rest: &'p CStr,
}

/// The latest of `earlier` whose mount covers `path`, of those `admits` takes.
///
/// A lookup of `path` once every op of `earlier` has run crosses the mount of
/// that op last, so it is the tree `path` is in, and `rest` is where in that
/// tree. Each caller admits its own ops: those a launch brings to rest, those
/// that show a tree other than the one they found, those whose mount the setup
/// still holds. The launch asks it after the fork, which it allows: it walks a
/// slice and slices the path, and neither allocates nor panics.
pub(crate) fn latest_cover<'o, 'p>(
    earlier: &'o [MountOp],
    path: &'p CStr,
    admits: impl Fn(&Cover<'o, 'p>) -> bool,
) -> Option<Cover<'o, 'p>> {
    latest_cover_among(earlier, (0..earlier.len()).rev(), path, admits)
}

/// [`latest_cover`] of the ops of `ops` that `latest_first` names, for a caller
/// that knows which can cover `path`.
pub(crate) fn latest_cover_among<'o, 'p>(
    ops: &'o [MountOp],
    mut latest_first: impl Iterator<Item = usize>,
    path: &'p CStr,
    admits: impl Fn(&Cover<'o, 'p>) -> bool,
) -> Option<Cover<'o, 'p>> {
    latest_first.find_map(|at| {
        let op = ops.get(at)?;
        let (over, _) = op.action.arrival()?;
        let cover = Cover {
            at,
            op,
            over,
            rest: beneath(over, path)?,
        };
        admits(&cover).then_some(cover)
    })
}
