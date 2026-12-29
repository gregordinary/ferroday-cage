//! Overlay markers a test lays into an upper by hand, and the pause between
//! laying out a lower and making the upper over it.

use std::path::Path;
use std::time::Duration;

use crate::require;

/// The attribute an overlay an unprivileged process mounts keeps a directory's
/// marker in: `y` where the directory is opaque ([`opaque`]), and `x` where it
/// holds whiteouts of another form and is not.
pub const OPAQUE: &str = "user.overlay.opaque";

/// Waits until what the test has written counts as there before an upper made
/// next, for a test that applies the upper's changes to the lower.
///
/// An apply takes a lower that changed after the upper was made as changed
/// beneath the run, and holds it to the upper's birth time less a margin of ten
/// milliseconds, which the library keeps to itself. This is well past it.
pub fn settle() {
    std::thread::sleep(Duration::from_millis(50));
}

/// Makes an overlay whiteout at `path`, a character device numbered 0:0, and
/// answers whether it did.
///
/// A kernel before Linux 5.8 refuses an unprivileged caller one, and there
/// the skip [`require::OVERLAY`] governs is reported and the answer is
/// `false`.
///
/// # Panics
///
/// Where the whiteout cannot be made for any other reason, or where
/// [`require::OVERLAY`] demands the test run.
#[track_caller]
pub fn whiteout(path: &Path) -> bool {
    use rustix::fs::{CWD, FileType, Mode, mknodat};

    match mknodat(CWD, path, FileType::CharacterDevice, Mode::empty(), 0) {
        Ok(()) => true,
        Err(rustix::io::Errno::PERM) => {
            require::OVERLAY.skip("this kernel refuses an unprivileged whiteout");
            false
        }
        Err(errno) => panic!("making a whiteout at {}: {errno}", path.display()),
    }
}

/// Marks the directory at `path` opaque, as an overlay an unprivileged process
/// mounts records it, so the overlay shows nothing of a lower layer beneath
/// it, and answers whether it did.
///
/// A filesystem without `user.` attributes cannot hold the marker, and there
/// the skip [`require::OVERLAY`] governs is reported and the answer is
/// `false`.
///
/// # Panics
///
/// Where the marker cannot be set for any other reason, or where
/// [`require::OVERLAY`] demands the test run.
#[track_caller]
pub fn opaque(path: &Path) -> bool {
    use rustix::fs::{XattrFlags, lsetxattr};

    match lsetxattr(path, OPAQUE, b"y", XattrFlags::empty()) {
        Ok(()) => true,
        Err(rustix::io::Errno::NOTSUP) => {
            require::OVERLAY.skip("this filesystem holds no user. attributes");
            false
        }
        Err(errno) => panic!("marking {} opaque: {errno}", path.display()),
    }
}

/// Whether `path` holds an overlay whiteout, a character device numbered 0:0,
/// without following a link: how a test reads what a run deleted out of an
/// upper.
///
/// # Panics
///
/// Where nothing is at `path`, or it cannot be read.
#[track_caller]
pub fn is_whiteout(path: &Path) -> bool {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let metadata = std::fs::symlink_metadata(path)
        .unwrap_or_else(|err| panic!("reading {}: {err}", path.display()));
    metadata.file_type().is_char_device() && metadata.rdev() == 0
}
