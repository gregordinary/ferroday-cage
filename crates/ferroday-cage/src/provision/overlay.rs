//! What an overlay records in its upper, and what its merged view shows.
//!
//! [`is_whiteout`] and [`is_opaque`] read the two markers an overlay writes to
//! hide what lies beneath.
//!
//! # A tree staged over a lower layer
//!
//! A layered build writes into an overlay upper, and the overlay shows that
//! upper over a read-only base. The kernel merges a directory only with a
//! directory, so a directory the upper creates where the base holds a symbolic
//! link to one hides the link: a base whose `/lib64` is `usr/lib64` loses its
//! dynamic linker the moment an increment's `lib64/` becomes a real directory in
//! the upper. [`copy_up`] is the answer. Before a chain is created in the upper,
//! it walks the chain through the merged view and makes the upper hold what
//! that view holds along it, so the kernel's own resolution in the upper then
//! goes where it would go in the mounted overlay.
//!
//! An entry it carries up keeps what the overlay's own copy-up keeps: a
//! directory's extended attributes, which the walk gives it, and its mode and
//! time, which the caller states; a link's target and time; and the owner and
//! group of either. Ownership is the one part the calling user cannot give, so
//! the walk records what is owed and the caller hands it to the copy-in child,
//! which sets it from inside the tree's identity map.

#[cfg(feature = "tarball")]
mod layered;

use std::ffi::CStr;
use std::os::fd::BorrowedFd;

use rustix::fs::{FileType, Stat};
use rustix::io::Errno;

#[cfg(feature = "tarball")]
pub(super) use layered::{Reached, child_is_opaque, copy_up, mark_opaque, modified};

/// Whether `stat` describes an overlay whiteout: a character device numbered
/// `0:0`, which the overlay shows as nothing at all, hiding whatever a lower
/// layer holds at the name.
///
/// The one definition.
/// [`Rooted::is_whiteout`](crate::provision::rooted::Rooted::is_whiteout) is its
/// predicate form for the host-side steps, the launch's placeholder checks among
/// them, which reach `provision` only through `Rooted`.
pub(super) fn is_whiteout(stat: &Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::CharacterDevice && stat.st_rdev == 0
}

/// The extended attribute an overlay marks an opaque directory with.
///
/// Every overlay this library mounts carries `userxattr`, which keeps the
/// overlay's own attributes in the `user.overlay.` namespace rather than
/// `trusted.overlay.`, where an unprivileged process could neither read nor
/// write them.
pub(super) const OPAQUE: &CStr = c"user.overlay.opaque";

/// Whether the directory `dir` carries the overlay's opaque marker, so the
/// overlay shows nothing of a lower layer beneath it.
///
/// The marker is the value `y`. The overlay gives the attribute one other
/// value, `x`, which says a directory holds whiteouts of another form and is
/// not opaque. A directory without the attribute, or on a filesystem without
/// `user.` attributes, carries no marker; any other failure to read it is the
/// caller's to report. `dir` must be open for reading: an `O_PATH` descriptor
/// cannot be asked for an attribute.
///
/// The one answer to the question: the layered walk ([`copy_up`]), the Gentoo
/// layer's reading of what an upper hides, and the launch's placeholder checks
/// through [`Rooted::is_opaque`](crate::provision::rooted::Rooted::is_opaque)
/// all ask it here. The layered walk asks it of a directory the caller cannot
/// open for reading too, as far as that can be answered (`child_is_opaque`).
pub(super) fn is_opaque(dir: BorrowedFd<'_>) -> Result<bool, Errno> {
    let mut value = [0u8; 1];
    match rustix::fs::fgetxattr(dir, OPAQUE, &mut value) {
        Ok(read) => Ok(value[..read] == *b"y"),
        Err(Errno::NODATA | Errno::NOTSUP | Errno::RANGE) => Ok(false),
        Err(errno) => Err(errno),
    }
}
