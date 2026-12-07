//! The steps the walks of a tree share, each taken through a descriptor of the
//! directory the walk is inside: the names it holds ([`read_names`]), a
//! directory below it ([`open_dir_below`]), and the path that names an entry of
//! it where a call takes only a path ([`by_path`]).
//!
//! [`SourceLevel`] is one directory of a walk over a host tree to lay it into a
//! root, on a stack of the walk's own.

use std::ffi::{CStr, CString};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::fs::{self, OFlags};

use super::containment;
use super::error::ProvisionError;

/// One directory a walk of a host tree to lay into a root is inside: this
/// copy's, and the pre-configure overlay's.
pub(super) struct SourceLevel {
    /// The directory, held open so every name in it resolves against it.
    pub(super) dir: OwnedFd,
    /// Its host path, which names an entry in a failure or a report and
    /// resolves nothing.
    pub(super) path: PathBuf,
    /// The names still to visit, in name order.
    pub(super) names: std::vec::IntoIter<Vec<u8>>,
}

impl SourceLevel {
    /// The level for the directory `dir`, its names read and sorted.
    ///
    /// The names are read through the descriptor, so the directory listed is
    /// the one the walk holds open whatever has happened to its path since.
    /// They are sorted, so a walk of one tree is one sequence whatever order
    /// the filesystem hands them back — the same reason the export sorts its
    /// own walk. For a copy, sorting also fixes which name of a
    /// multiply-linked file carries the data and which become links, so two
    /// copies of one tree produce the same frames.
    pub(super) fn open(dir: OwnedFd, path: PathBuf) -> Result<SourceLevel, ProvisionError> {
        let mut names = read_names(dir.as_fd(), &path)?;
        names.sort();
        Ok(SourceLevel {
            dir,
            path,
            names: names.into_iter(),
        })
    }
}

/// The path that names the entry `name` of `dir` without following a link at
/// it, for a call that takes a path where the walk holds a descriptor: the
/// `proc` entry for the directory's descriptor, then the name.
///
/// The directory is the one the walk holds open, whatever its own path is now,
/// and the name is resolved in it as every other step of the walk resolves
/// one. It is how a symbolic link's or a named pipe's attributes are asked
/// for, since neither can be opened to be asked through a descriptor.
pub(super) fn by_path(
    dir: BorrowedFd<'_>,
    name: &[u8],
    subject: &Path,
) -> Result<CString, ProvisionError> {
    let mut path = format!("/proc/self/fd/{}/", dir.as_raw_fd()).into_bytes();
    path.extend_from_slice(name);
    CString::new(path).map_err(|_| ProvisionError::EntryRefused {
        path: subject.to_path_buf(),
        reason: "the entry name carries a NUL".to_string(),
    })
}

/// Opens the directory `name` under `dir` for reading, following no symbolic
/// link at it ([`containment::open_child_dir`]): an entry typed a directory
/// that has since become something else is refused by the kernel rather than
/// read as whatever it now is. `subject` names it in a failure.
pub(super) fn open_dir_below(
    dir: BorrowedFd<'_>,
    name: &CStr,
    subject: &Path,
) -> Result<OwnedFd, ProvisionError> {
    containment::open_child_dir(dir, name, OFlags::RDONLY)
        .map_err(|errno| ProvisionError::io("reading", subject, errno.into()))
}

/// Every entry name `dir` holds, `.` and `..` left out.
///
/// Read from a descriptor rather than from a path, so the directory listed is
/// the directory the walk holds open. `subject` names it in a failure. The
/// pre-configure overlay's walk lists its source directories through this too.
pub(super) fn read_names(
    dir: BorrowedFd<'_>,
    subject: &Path,
) -> Result<Vec<Vec<u8>>, ProvisionError> {
    // A `Dir` consumes its descriptor's offset, so it is handed one of its own,
    // `.` opened relative to the walk's: the caller goes on resolving every
    // entry against the descriptor it already holds.
    let handle = open_dir_below(dir, c".", subject)?;
    let mut names = Vec::new();
    for entry in fs::Dir::new(handle)
        .map_err(|errno| ProvisionError::io("reading", subject, errno.into()))?
    {
        let entry = entry.map_err(|errno| ProvisionError::io("reading", subject, errno.into()))?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        names.push(name.to_vec());
    }
    Ok(names)
}
