//! Where a path of an apply's target leads through the target's own symbolic
//! links, the one answer an apply gives for each path it protects
//! ([`Places::place`]).
//!
//! A run's changes are read from its upper, where the overlay resolved every
//! link the run wrote through. A write through a link the target holds is
//! listed under the name the link leads to: with `.bashrc` a link to
//! `dotfiles/bashrc`, an append to `.bashrc` is a change at `dotfiles/bashrc`,
//! which the path `.bashrc` alone does not protect. So each path an apply
//! protects is protected where the target's links lead it, as are what a link
//! inside a protected directory leads to ([`Places::links_within`]) and the
//! places git reads a repository at ([`super::git`]).

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::ffi::{CString, OsStr};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::{self, AtFlags, FileType, OFlags};
use rustix::io::Errno;

use super::super::containment::{self, MAX_FOLLOWS, splice};
use super::super::status::EntryId;
use super::entry::Cursor;
use super::protect::Protected;
use super::{Change, file_type};
use crate::mechanism::bounds::LINK_BUF;

/// The places of one target an apply protects besides the paths it was
/// given, found by resolving paths through the target's own links.
pub(super) struct Places {
    /// The target's top, from which every path is resolved, never through a
    /// link, each from where the one before left off.
    cursor: Cursor,
    /// The target's top's device, beyond which a walk does not descend.
    dev: u64,
    /// The target's top as the host names it, links resolved, against which an
    /// absolute path is read; `None` where it cannot be told.
    top: Option<PathBuf>,
    /// The places found, from the target's top.
    found: BTreeSet<PathBuf>,
    /// The directories [`links_within`](Self::links_within) has walked, by
    /// device and inode.
    walked: HashSet<EntryId>,
}

impl Places {
    /// The places of the target whose top is `target`, which the host names
    /// `target_path`.
    pub(super) fn new(target: BorrowedFd<'_>, target_path: &Path) -> Result<Places, Errno> {
        Ok(Places {
            cursor: Cursor::new(target)?,
            dev: fs::fstat(target)?.st_dev,
            top: std::fs::canonicalize(target_path).ok(),
            found: BTreeSet::new(),
            walked: HashSet::new(),
        })
    }

    /// The directory `path` of the target, reached without following a link,
    /// or `None` where there is none the caller can reach.
    pub(super) fn held(&mut self, path: &Path) -> Result<Option<OwnedFd>, Errno> {
        match self.cursor.resolve(path) {
            Ok(dir) => Ok(Some(dir)),
            Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::ACCESS) => Ok(None),
            Err(errno) => Err(errno),
        }
    }

    /// Records `path`, from the target's top, as a place found.
    pub(super) fn insert(&mut self, path: PathBuf) {
        self.found.insert(path);
    }

    /// Protects the place `path`, from the target's top, leads to, and each
    /// link it is reached through, and returns the place, with no link on it, or
    /// `None` where it lies outside the target or at no place at all.
    ///
    /// The links resolve as the kernel resolves them for the tool that reads
    /// the path, so a `..` after a link climbs from where the link leads, and an
    /// absolute one is read against the host ([`inside`](Self::inside)), as is
    /// one that climbs out of the target's top. What is not there yet is
    /// protected where it would be, since the tool reads it once it is.
    pub(super) fn place(&mut self, path: &Path) -> Result<Option<PathBuf>, Errno> {
        let top = self.held(Path::new(""))?;
        self.place_from(top, PathBuf::new(), path)
    }

    /// [`place`](Self::place) of `rest`, a path from the directory `at`, which
    /// is reached with no link on its path and is held as `dir`, or is not there
    /// where `dir` is `None`.
    pub(super) fn place_from(
        &mut self,
        mut dir: Option<OwnedFd>,
        mut at: PathBuf,
        rest: &Path,
    ) -> Result<Option<PathBuf>, Errno> {
        let mut pending: VecDeque<Vec<u8>> = VecDeque::new();
        splice(rest.as_os_str().as_bytes(), &mut pending);
        let mut follows = 0;
        let mut buffer = [0u8; LINK_BUF];
        while let Some(name) = pending.pop_front() {
            match name.as_slice() {
                b"" | b"." => continue,
                b".." => {
                    if !at.pop() {
                        // Out of the target, which the rest can lead back into.
                        let Some(inside) = self.back_inside(&pending) else {
                            return Ok(None);
                        };
                        pending.clear();
                        splice(inside.as_os_str().as_bytes(), &mut pending);
                    }
                    dir = self.held(&at)?;
                    continue;
                }
                _ => {}
            }
            let Ok(leaf) = CString::new(name) else {
                return Ok(None);
            };
            let next = at.join(OsStr::from_bytes(leaf.to_bytes()));
            let kind = match &dir {
                Some(dir) => match kind_at(dir.as_fd(), &leaf) {
                    // A name no directory can hold.
                    Err(Errno::NAMETOOLONG) => return Ok(None),
                    kind => kind?,
                },
                None => None,
            };
            match (kind, &dir) {
                (Some(FileType::Symlink), Some(held)) => {
                    self.found.insert(next);
                    follows += 1;
                    if follows > MAX_FOLLOWS {
                        return Ok(None);
                    }
                    let target = match containment::read_link(held.as_fd(), &leaf, &mut buffer) {
                        Ok(Some(target)) => target,
                        Ok(None) | Err(Errno::NOENT | Errno::INVAL) => return Ok(None),
                        Err(errno) => return Err(errno),
                    };
                    if target.first() == Some(&b'/') {
                        let Some(inside) = self.inside(Path::new(OsStr::from_bytes(target))) else {
                            return Ok(None);
                        };
                        at = PathBuf::new();
                        dir = self.held(&at)?;
                        splice(inside.as_os_str().as_bytes(), &mut pending);
                    } else {
                        splice(target, &mut pending);
                    }
                }
                (Some(FileType::Directory), Some(held)) => {
                    dir = match containment::open_child_dir(held, &leaf, OFlags::PATH) {
                        Ok(dir) => Some(dir),
                        Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::ACCESS) => None,
                        Err(errno) => return Err(errno),
                    };
                    at = next;
                }
                _ => {
                    dir = None;
                    at = next;
                }
            }
        }
        self.found.insert(at.clone());
        Ok(Some(at))
    }

    /// The host's `absolute` path as one from the target's top, or `None` where
    /// it leads elsewhere.
    ///
    /// The host resolves it up to the first directory that lies in the target,
    /// whatever links name it, and what follows is left for
    /// [`place`](Self::place) to resolve there.
    pub(super) fn inside(&self, absolute: &Path) -> Option<PathBuf> {
        let top = self.top.as_ref()?;
        let above: Vec<&Path> = absolute.ancestors().collect();
        for prefix in above.into_iter().rev() {
            let real = std::fs::canonicalize(prefix).ok()?;
            if let Ok(within) = real.strip_prefix(top) {
                return Some(within.join(absolute.strip_prefix(prefix).ok()?));
            }
        }
        None
    }

    /// Where `rest`, the names left of a path that has climbed out of the
    /// target's top, leads back into the target, as [`inside`](Self::inside)
    /// answers it, or `None` where it does not. `../project/f` in a target the
    /// host names `/srv/project` is the target's own `f`.
    fn back_inside(&self, rest: &VecDeque<Vec<u8>>) -> Option<PathBuf> {
        // Nothing is above the host's own root, so a `..` there stays.
        let top = self.top.as_ref()?;
        let mut above = top.parent().unwrap_or(top).to_path_buf();
        // An empty name, of a slash that ends a path or follows another, says
        // nothing.
        above.extend(
            rest.iter()
                .filter(|name| !name.is_empty())
                .map(|name| OsStr::from_bytes(name)),
        );
        self.inside(&above)
    }

    /// Protects what each symbolic link at or beneath `path`, a place with no
    /// link on its path, leads to, and what each link beneath a directory one
    /// of them leads to leads to in turn: a protected directory can hold a link
    /// to a script the tree holds elsewhere, as a hooks directory commonly
    /// does.
    ///
    /// A directory is walked once, however many links lead to it. One the
    /// caller cannot list is passed over, as the tool that reads it, run by the
    /// caller, cannot list it either; one on another filesystem than the
    /// target's top is passed over too, as an overlay of the target shows none
    /// of it. The target's top is not walked: where a link leads there,
    /// everything is protected already.
    pub(super) fn links_within(&mut self, path: &Path) -> Result<(), Errno> {
        let mut pending = vec![path.to_path_buf()];
        while let Some(path) = pending.pop() {
            if path.as_os_str().is_empty() {
                continue;
            }
            let Some(dir) = self.held(&path)? else {
                continue;
            };
            let stat = fs::fstat(&dir)?;
            if stat.st_dev != self.dev || !self.walked.insert(EntryId::of(&stat)) {
                continue;
            }
            let entries = match containment::dir_entries(dir.as_fd()) {
                Ok(entries) => entries
                    .map(|entry| {
                        entry.map(|entry| (entry.file_name().to_owned(), entry.file_type()))
                    })
                    .collect::<Result<Vec<(CString, FileType)>, Errno>>()?,
                Err(Errno::ACCESS) => continue,
                Err(errno) => return Err(errno),
            };
            for (name, kind) in entries {
                let kind = match kind {
                    FileType::Unknown => kind_at(dir.as_fd(), &name)?,
                    kind => Some(kind),
                };
                let entry = path.join(OsStr::from_bytes(name.to_bytes()));
                match kind {
                    Some(FileType::Directory) => pending.push(entry),
                    Some(FileType::Symlink) => {
                        if let Some(led) = self.place(&entry)? {
                            pending.push(led);
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// The places found, each a [`Protected::Path`], without one beneath
    /// another, which says nothing the other does not.
    pub(super) fn into_protected(self) -> Vec<Protected> {
        let mut found: Vec<PathBuf> = Vec::new();
        for path in self.found {
            if !found.last().is_some_and(|above| path.starts_with(above)) {
                found.push(path);
            }
        }
        found.into_iter().map(Protected::Path).collect()
    }
}

/// The type of the entry `name` of `dir`, or `None` where there is none, or the
/// caller cannot tell: a tool run by the caller cannot either.
pub(super) fn kind_at(
    dir: BorrowedFd<'_>,
    name: &std::ffi::CStr,
) -> Result<Option<FileType>, Errno> {
    match fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(file_type(&stat))),
        Err(Errno::NOENT | Errno::NOTDIR | Errno::ACCESS) => Ok(None),
        Err(errno) => Err(errno),
    }
}

/// The directories, from the target's top, that `changes` lie at or beneath:
/// the top, each directory on a change's path, and the change's own path, each
/// once, and each after the directories above it.
///
/// Built a directory at a time: a change's path adds the directories above it
/// up to the first one already found, since every one above that is found
/// too, and adds them from the shallowest down. A run's changes nested a
/// thousand deep then cost a thousand directories, and not a thousand for each
/// change. The changes come in path order, so the directories do too, which is
/// the order a [`Cursor`] reaches each from the one before in.
pub(super) fn candidates(changes: &[&Change]) -> Vec<PathBuf> {
    let mut found: HashSet<&Path> = HashSet::new();
    let mut candidates = Vec::new();
    for change in changes {
        let first = candidates.len();
        let above = change.path().ancestors();
        candidates.extend(
            above
                .take_while(|path| found.insert(path))
                .map(Path::to_path_buf),
        );
        candidates[first..].reverse();
    }
    candidates
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provision::changes::ChangeSet;
    use crate::provision::changes::apply::fixture::{layers, write};

    /// A path that climbs out of the target and comes back leads where the
    /// kernel takes it, whether by the target's own name, by a link beside the
    /// target, or more than once; one that stays out leads nowhere here.
    #[test]
    fn a_path_that_leaves_the_target_and_comes_back_is_followed() {
        let (scratch, _overlay, lower, _upper) = layers("places-out-and-back");
        std::fs::create_dir(lower.join("dotfiles")).unwrap();
        std::fs::create_dir(scratch.join("beside")).unwrap();
        std::os::unix::fs::symlink("../lower", scratch.join("beside/alias")).unwrap();
        let target = std::fs::File::open(&lower).unwrap();
        for (path, leads) in [
            ("../lower/dotfiles/bashrc", Some("dotfiles/bashrc")),
            ("dotfiles/../..//lower/./dotfiles/f", Some("dotfiles/f")),
            ("../beside/alias/dotfiles/bashrc", Some("dotfiles/bashrc")),
            ("../lower/../lower/dotfiles/f", Some("dotfiles/f")),
            ("../lower/not/there/yet", Some("not/there/yet")),
            ("../lower", Some("")),
            ("../beside/f", None),
            ("../missing/../lower/f", None),
            ("..", None),
        ] {
            let mut places = Places::new(target.as_fd(), &lower).unwrap();
            assert_eq!(
                places.place(Path::new(path)).unwrap().as_deref(),
                leads.map(Path::new),
                "{path}"
            );
        }
    }

    /// Each directory a change lies at or beneath is a candidate once, after
    /// every directory above it.
    #[test]
    fn each_directory_on_a_change_s_path_is_a_candidate_once() {
        let (_scratch, overlay, _lower, upper) = layers("places-candidates");
        for path in ["a/b/c/f", "a/b/g", "a/h", "z/y"] {
            write(upper.join(path), "run\n");
        }
        let changes = ChangeSet::read(&overlay).unwrap();
        let chosen: Vec<&Change> = changes.changes().iter().collect();
        let found = candidates(&chosen);
        let mut sorted = found.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), found.len());
        assert_eq!(sorted, found, "in the order of the changes' own paths");
        let expected: Vec<PathBuf> = [
            "", "a", "a/b", "a/b/c", "a/b/c/f", "a/b/g", "a/h", "z", "z/y",
        ]
        .map(PathBuf::from)
        .into();
        assert_eq!(sorted, expected);
        for (at, path) in found.iter().enumerate() {
            for above in path.ancestors().skip(1) {
                assert!(found[..at].iter().any(|seen| seen == above), "{path:?}");
            }
        }
    }
}
