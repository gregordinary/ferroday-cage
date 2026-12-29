//! The steps the walks of a tree share, each taken through a descriptor of the
//! directory the walk is inside: the names it holds ([`read_names`]), a
//! directory below it ([`open_dir_below`]), and the path that names an entry of
//! it where a call takes only a path ([`by_path`]).
//!
//! [`descend`] is the walk over a host tree to lay it into a root, a
//! [`SourceLevel`] for each directory it is inside; what is done with each entry
//! is its caller's ([`Lay`]).

use std::ffi::{CStr, CString};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::fs::OFlags;

use super::containment;
use super::error::ProvisionError;
use crate::mechanism::bounds::MAX_DEPTH;

/// One directory a walk of a host tree to lay into a root is inside: this
/// copy's, and the pre-configure overlay's.
pub(super) struct SourceLevel {
    /// The directory, held open so every name in it resolves against it.
    pub(super) dir: OwnedFd,
    /// Its host path, which names an entry in a failure or a report and
    /// resolves nothing.
    pub(super) path: PathBuf,
    /// The names still to visit, in name order.
    names: std::vec::IntoIter<CString>,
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
    fn open(dir: OwnedFd, path: PathBuf) -> Result<SourceLevel, ProvisionError> {
        let mut names = read_names(dir.as_fd(), &path)?;
        names.sort();
        Ok(SourceLevel {
            dir,
            path,
            names: names.into_iter(),
        })
    }
}

/// What a walk of a host tree does with what it comes to.
pub(super) trait Lay {
    /// What is owed for a directory once everything in it has been laid.
    type Owed;

    /// Lays the entry `name` of `level`, without what it holds where it is a
    /// directory, which is answered to be gone into.
    fn entry(
        &mut self,
        level: &SourceLevel,
        name: CString,
    ) -> Result<Option<Below<Self::Owed>>, ProvisionError>;

    /// Settles what is `owed` for the directory `level`, now that everything in
    /// it is laid. Not asked for the source itself.
    fn leave(&mut self, level: &SourceLevel, owed: Self::Owed) -> Result<(), ProvisionError>;
}

/// A directory a walk is to go into.
pub(super) struct Below<T> {
    /// The directory, open for reading.
    pub(super) dir: OwnedFd,
    /// Its host path.
    pub(super) path: PathBuf,
    /// What is owed for it as the walk leaves it.
    pub(super) owed: T,
}

/// Walks the tree of the directory `root`, which `source` names, laying each
/// entry through `lay`: a directory before what it holds, and its names in
/// order.
///
/// The walk carries its own stack rather than recursing, so a source as deep as
/// it goes costs heap rather than call frames, on a thread whose stack may be
/// small. It holds a descriptor for each directory it is inside, and goes
/// [`MAX_DEPTH`] directories deep, the source itself among them.
///
/// # Errors
///
/// Returns [`ProvisionError::EntryRefused`], naming the directory, where the
/// tree is deeper; the failure to list a directory; and whatever `lay` answers.
pub(super) fn descend<L: Lay>(
    root: OwnedFd,
    source: &Path,
    lay: &mut L,
) -> Result<(), ProvisionError> {
    // Nothing is owed for the source.
    let mut stack = vec![(SourceLevel::open(root, source.to_path_buf())?, None)];
    while let Some((level, owed)) = stack.last_mut() {
        if let Some(name) = level.names.next() {
            if let Some(below) = lay.entry(level, name)? {
                // The directory above it is the last of the stack, so it is as
                // deep as the stack is long.
                if stack.len() >= MAX_DEPTH {
                    return Err(ProvisionError::entry_refused(
                        below.path,
                        format!("the source tree is deeper than {MAX_DEPTH} levels"),
                    ));
                }
                stack.push((SourceLevel::open(below.dir, below.path)?, Some(below.owed)));
            }
            continue;
        }
        if let Some(owed) = owed.take() {
            lay.leave(level, owed)?;
        }
        stack.pop();
    }
    Ok(())
}

/// The path that names the entry `name` of `dir` without following a link at
/// it, for a call that takes a path where the walk holds a descriptor: the
/// `proc` entry for the directory's descriptor ([`containment::held_path`]),
/// then the name.
///
/// The directory is the one the walk holds open, whatever its own path is now,
/// and the name is resolved in it as every other step of the walk resolves
/// one. It is how a symbolic link's or a named pipe's attributes are asked
/// for, since neither can be opened to be asked through a descriptor.
pub(super) fn by_path(dir: BorrowedFd<'_>, name: &CStr) -> CString {
    let mut path = containment::held_path(dir).into_bytes();
    path.push(b'/');
    path.extend_from_slice(name.to_bytes());
    CString::new(path).expect("two C strings joined hold no NUL")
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
        .map_err(ProvisionError::at("reading", subject))
}

/// Every entry name `dir` holds, `.` and `..` left out.
///
/// Read from a descriptor rather than from a path, so the directory listed is
/// the directory the walk holds open. `subject` names it in a failure. The
/// pre-configure overlay's walk lists its source directories through this too.
pub(super) fn read_names(
    dir: BorrowedFd<'_>,
    subject: &Path,
) -> Result<Vec<CString>, ProvisionError> {
    containment::dir_entries(dir)
        .and_then(|entries| {
            entries
                .map(|entry| entry.map(|entry| entry.file_name().to_owned()))
                .collect()
        })
        .map_err(ProvisionError::at("reading", subject))
}
