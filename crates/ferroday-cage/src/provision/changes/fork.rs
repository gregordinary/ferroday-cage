//! Copying an upper to a new upper, so a session continues from one point
//! twice.

use std::collections::HashMap;
use std::ffi::{CStr, CString, OsStr};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::{self, AtFlags, FileType, Mode, OFlags, Stat, Timespec, Timestamps};
use rustix::io::Errno;

use super::super::ProvisionError;
use super::super::containment;
use super::super::overlay::{self, misread_record};
use super::super::walk::{by_path, read_names};
use super::super::xattr::{self, Holder};
use super::entry::{carries, climb, copy_data, drop_inherited_lists, open_dir, resolve, split};
use super::{ChangeSet, UpperEntry, reference};
use crate::Overlay;
use crate::mechanism::bounds::LINK_BUF;
use crate::mechanism::delete_tree;

impl ChangeSet {
    /// Copies the upper these changes were read from to `to`, a new upper over
    /// the same lowers, and returns the overlay of them.
    ///
    /// Two sessions then continue from one point, each over an upper of its
    /// own. The copy is the upper as it stands when it is copied, whiteouts
    /// and opaque markers included, and an attribute a command named
    /// `user.overlay.` kept as the overlay keeps it. Its files keep their
    /// holes, names that share an inode stay one file, and every entry keeps
    /// its mode, its access control lists and its times, whatever a default
    /// list above `to` would give it. The overlay's other bookkeeping is left
    /// behind, for the kernel to write afresh, and so is a file capability,
    /// which a run can set in its own namespace and the caller, outside it,
    /// cannot: a program that relies on one is given it again in the copy. A
    /// named pipe and a socket are made
    /// again; a device other than a whiteout cannot be, and is refused.
    ///
    /// `to` must not exist, its parent must, and it must lie outside the upper,
    /// which the copy would otherwise read as it wrote it. Copy an upper no
    /// sandbox is writing: a copy of a tree in motion is of no one moment of
    /// it. The returned overlay names no work directory, so a sandbox mounting
    /// it gets one of its own beside `to`.
    ///
    /// # The reference time
    ///
    /// The copy is created now, but holds changes a run made since it began,
    /// so its birth time says nothing of when that was. The fork records on the
    /// copy's top the reference these changes hold, the time an
    /// [`apply`](Self::apply) of them holds the target to: the upper's birth
    /// time, or what the fork that made this upper recorded. A
    /// [`read`](Self::read) of the copy takes that in place of the copy's own
    /// birth time, so an apply of the copy still refuses what the target
    /// changed after the run began. It is recorded where a sandbox the copy is
    /// mounted for cannot write it; see [`Apply::since`](super::Apply::since)
    /// for another reference.
    ///
    /// It is the second answer to laying a tree into another, beside
    /// [`CopyIn`](super::super::CopyIn). A copy-in lays a tree into a root
    /// through the identity map the root is owned through, and leaves the
    /// overlay's records out, since a root is no upper. A fork copies an upper
    /// of the caller's own, the single-identity map's, into another, and the
    /// records are what it exists to keep.
    ///
    /// # Errors
    ///
    /// [`ProvisionError::Io`] where `to` exists, its parent does not, an entry
    /// cannot be read or made, or the reference time cannot be recorded,
    /// [`ProvisionError::CopyDestInside`] where `to` lies inside the upper,
    /// [`ProvisionError::EntryRefused`] for a record the reader refuses or a
    /// device, and [`ProvisionError::SourceChanged`] for a file written to while it
    /// was copied. In each case, what the fork made is removed.
    pub fn fork(&self, to: impl AsRef<Path>) -> Result<Overlay, ProvisionError> {
        let to = to.as_ref();
        let made = |errno: Errno| ProvisionError::io("forking into", to, errno.into());
        let (_, name) = split(to).map_err(made)?;
        let parent_fd = fs::open(
            crate::path::parent_of(to),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(made)?;
        let source = fs::open(
            &self.upper,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(ProvisionError::at("reading", &self.upper))?;
        if containment::lies_within(parent_fd.as_fd(), source.as_fd()).map_err(made)? {
            return Err(ProvisionError::CopyDestInside {
                path: to.to_path_buf(),
                tree: self.upper.clone(),
            });
        }
        fs::mkdirat(&parent_fd, &name, Mode::from_raw_mode(0o700)).map_err(made)?;
        let copied = containment::open_child_dir(&parent_fd, &name, OFlags::RDONLY)
            .map_err(made)
            .and_then(|dest| {
                reference::record(dest.as_fd(), self.born).map_err(made)?;
                Fork {
                    from: &self.upper,
                    dest: &dest,
                    links: HashMap::new(),
                    directories: Vec::new(),
                }
                .copy(source)
            });
        if let Err(err) = copied {
            let _ = delete_tree(parent_fd.as_fd(), &name);
            return Err(err);
        }
        let mut overlay = Overlay::new();
        for lower in &self.lowers {
            overlay = overlay.lower(lower);
        }
        Ok(overlay.upper(to))
    }
}

/// The state one fork carries.
struct Fork<'a> {
    /// The upper copied from, which names an entry in a failure.
    from: &'a Path,
    /// The copy's top.
    dest: &'a OwnedFd,
    /// The first copy made of each file with several names, by the source's
    /// device and inode, as its path in the copy.
    links: HashMap<(u64, u64), PathBuf>,
    /// Each directory copied, in the order made.
    directories: Vec<Copied>,
}

/// A directory copied, and what it is given once nothing more is made in it.
struct Copied {
    path: PathBuf,
    /// The source's `stat`, whose mode and times it is given.
    stat: Stat,
    /// The source's access control lists. The directory is made without them:
    /// what is made beneath a default list inherits it, and a list that denies
    /// its owner write would refuse what goes into it, as the mode would.
    lists: xattr::Named,
}

/// One directory of the source the walk is inside, and its copy.
struct Level {
    /// The source's directory and its copy, while the walk is in the level
    /// itself. The walk lets go of them while it is beneath the level and
    /// climbs back to them, as the reader's does.
    held: Option<(OwnedFd, OwnedFd)>,
    /// The device and inode of the source's directory and of its copy, which
    /// the walk holds the two it climbs back to.
    ids: ((u64, u64), (u64, u64)),
    path: PathBuf,
    names: std::vec::IntoIter<CString>,
}

impl Level {
    /// The source's directory and its copy, of the level the walk is in.
    fn held(&self) -> (BorrowedFd<'_>, BorrowedFd<'_>) {
        let (source, dest) = self
            .held
            .as_ref()
            .expect("the walk holds the directories of the level it is in");
        (source.as_fd(), dest.as_fd())
    }
}

impl Fork<'_> {
    /// Copies the source's top, `source`, into the copy's top, and every entry
    /// beneath it.
    ///
    /// The walk carries its own stack, as the reader's does, and holds open the
    /// directories of the level it is in and not those above it, so a source
    /// nested deeper than the descriptor limit is copied whole.
    fn copy(mut self, source: OwnedFd) -> Result<(), ProvisionError> {
        let top = Path::new("");
        let stat = fs::fstat(&source).map_err(|errno| self.io(top, errno))?;
        let dest = containment::open_child_dir(self.dest, c".", OFlags::RDONLY)
            .map_err(|errno| self.io(top, errno))?;
        drop_inherited_lists(dest.as_fd()).map_err(|errno| self.io(top, errno))?;
        let lists = self.directory_attributes(source.as_fd(), dest.as_fd(), top)?;
        self.directories.push(Copied {
            path: PathBuf::new(),
            stat,
            lists,
        });
        let mut stack = vec![self.level(source, dest, PathBuf::new())?];
        while let Some(at) = stack.len().checked_sub(1) {
            let Some(name) = stack[at].names.next() else {
                let left = stack
                    .pop()
                    .expect("the stack holds the level the walk is in");
                if let Some(above) = stack.last_mut() {
                    let (source, dest) = left.held();
                    let climbed = |dir, id| {
                        climb(dir, id, OFlags::RDONLY)
                            .map_err(ProvisionError::at("forking", self.from.join(&above.path)))
                    };
                    let held = (climbed(source, above.ids.0)?, climbed(dest, above.ids.1)?);
                    above.held = Some(held);
                }
                continue;
            };
            let level = &stack[at];
            let path = level.path.join(OsStr::from_bytes(name.to_bytes()));
            let (source, dest) = level.held();
            if let Some((source, dest)) = self.entry(source, dest, &name, &path)? {
                let next = self.level(source, dest, path)?;
                stack[at].held = None;
                stack.push(next);
            }
        }
        // Deepest first, and each directory's mode after its lists, which move
        // it, and its times last, since every entry made in a directory moves
        // them.
        for Copied { path, stat, lists } in std::mem::take(&mut self.directories).into_iter().rev()
        {
            let path = path.as_path();
            let dir = open_dir(self.dest.as_fd(), path, OFlags::RDONLY)
                .map_err(|errno| self.io(path, errno))?;
            self.set_attributes(Holder::Fd(dir.as_fd()), lists, path)?;
            fs::fchmod(&dir, Mode::from_raw_mode(stat.st_mode & 0o7777))
                .map_err(|errno| self.io(path, errno))?;
            fs::futimens(&dir, &times(&stat)).map_err(|errno| self.io(path, errno))?;
        }
        Ok(())
    }

    /// The level for the source's directory `source` at `path` and its copy
    /// `dest`, its names sorted, so two forks of one upper make the same tree
    /// in the same order.
    fn level(
        &self,
        source: OwnedFd,
        dest: OwnedFd,
        path: PathBuf,
    ) -> Result<Level, ProvisionError> {
        let mut names = read_names(source.as_fd(), &self.from.join(&path))?;
        names.sort();
        let id = |dir: &OwnedFd| fs::fstat(dir).map(|stat| (stat.st_dev, stat.st_ino));
        let ids = (
            id(&source).map_err(|errno| self.io(&path, errno))?,
            id(&dest).map_err(|errno| self.io(&path, errno))?,
        );
        Ok(Level {
            held: Some((source, dest)),
            ids,
            path,
            names: names.into_iter(),
        })
    }

    /// Copies the entry `name` of `source` into `dest`, at `path`, and
    /// returns the source's directory and its copy where it is one.
    fn entry(
        &mut self,
        source: BorrowedFd<'_>,
        dest: BorrowedFd<'_>,
        name: &CStr,
        path: &Path,
    ) -> Result<Option<(OwnedFd, OwnedFd)>, ProvisionError> {
        let io = |errno: Errno| self.io(path, errno);
        let stat = fs::statat(source, name, AtFlags::SYMLINK_NOFOLLOW).map_err(io)?;
        let mode = Mode::from_raw_mode(stat.st_mode & 0o7777);
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => {
                return self.directory(source, dest, name, path, stat).map(Some);
            }
            FileType::RegularFile => {
                self.file(source, dest, name, path, &stat, mode)?;
                return Ok(None);
            }
            FileType::Symlink => {
                let mut buffer = [0u8; LINK_BUF];
                let Some(target) = containment::read_link(source, name, &mut buffer).map_err(io)?
                else {
                    return Err(ProvisionError::EntryRefused {
                        path: self.from.join(path),
                        reason: "the symlink target is longer than the fork reads".to_string(),
                    });
                };
                fs::symlinkat(OsStr::from_bytes(target), dest, name).map_err(io)?;
            }
            // A whiteout, which the kernel lets an unprivileged process make.
            FileType::CharacterDevice if overlay::is_whiteout(&stat) => {
                fs::mknodat(dest, name, FileType::CharacterDevice, mode, 0).map_err(io)?;
            }
            kind @ (FileType::Fifo | FileType::Socket) => {
                self.special(source, dest, name, path, kind, mode)?;
            }
            _ => {
                return Err(ProvisionError::EntryRefused {
                    path: self.from.join(path),
                    reason: "a device other than a whiteout, which an unprivileged copy cannot \
                             make"
                        .to_string(),
                });
            }
        }
        // A link has no mode, and a whiteout's says nothing. Their times, a
        // pipe's and a socket's are set by name, not following a link.
        fs::utimensat(dest, name, &times(&stat), AtFlags::SYMLINK_NOFOLLOW).map_err(io)?;
        Ok(None)
    }

    /// Makes the copy of the directory `name` of `source` in `dest`, at
    /// `path`, gives it the attributes a fork keeps but its access control
    /// lists, and returns the directory and its copy. The copy is given its
    /// lists, its mode and its times once nothing more is made in it.
    fn directory(
        &mut self,
        source: BorrowedFd<'_>,
        dest: BorrowedFd<'_>,
        name: &CStr,
        path: &Path,
        stat: Stat,
    ) -> Result<(OwnedFd, OwnedFd), ProvisionError> {
        let io = |errno: Errno| self.io(path, errno);
        let from = containment::open_child_dir(source, name, OFlags::RDONLY).map_err(io)?;
        fs::mkdirat(dest, name, Mode::from_raw_mode(0o700)).map_err(io)?;
        let to = containment::open_child_dir(dest, name, OFlags::RDONLY).map_err(io)?;
        let lists = self.directory_attributes(from.as_fd(), to.as_fd(), path)?;
        self.directories.push(Copied {
            path: path.to_path_buf(),
            stat,
            lists,
        });
        Ok((from, to))
    }

    /// Copies the regular file `name` of `source`, which `stat` described,
    /// into `dest`, at `path`, with the attributes a fork keeps, then the mode
    /// `mode` and its times. A file with several names, one of which is
    /// already copied, is linked to that copy instead.
    fn file(
        &mut self,
        source: BorrowedFd<'_>,
        dest: BorrowedFd<'_>,
        name: &CStr,
        path: &Path,
        stat: &Stat,
        mode: Mode,
    ) -> Result<(), ProvisionError> {
        let io = |errno: Errno| self.io(path, errno);
        let key = (stat.st_dev, stat.st_ino);
        if stat.st_nlink > 1
            && let Some(first) = self.links.get(&key)
        {
            let (parent, leaf) = split(first).map_err(io)?;
            let parent = resolve(self.dest.as_fd(), parent).map_err(io)?;
            fs::linkat(&parent, &leaf, dest, name, AtFlags::empty()).map_err(io)?;
            return Ok(());
        }
        let from = containment::open_typed_file(source, name, stat, OFlags::RDONLY)
            .map_err(|errno| self.copying(path, stat, errno))?;
        let to = fs::openat(
            dest,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(io)?;
        self.content(from.as_fd(), to.as_fd(), stat, path)?;
        let named = self.attributes(Holder::Fd(from.as_fd()), path)?;
        self.set_attributes(Holder::Fd(to.as_fd()), named, path)?;
        fs::fchmod(&to, mode).map_err(io)?;
        fs::futimens(&to, &times(stat)).map_err(io)?;
        if stat.st_nlink > 1 {
            self.links.insert(key, path.to_path_buf());
        }
        Ok(())
    }

    /// Makes the named pipe or socket `name` of `source` again in `dest`, at
    /// `path`, as `kind`, and gives it the attributes a fork keeps, then the
    /// mode `mode`.
    fn special(
        &self,
        source: BorrowedFd<'_>,
        dest: BorrowedFd<'_>,
        name: &CStr,
        path: &Path,
        kind: FileType,
        mode: Mode,
    ) -> Result<(), ProvisionError> {
        let io = |errno: Errno| self.io(path, errno);
        // Made owner-only, as a file is, and given its mode after its
        // attributes, which the umask would narrow in its making.
        fs::mknodat(dest, name, kind, Mode::from_raw_mode(0o600), 0).map_err(io)?;
        let from = by_path(source, name);
        let named = self.attributes(Holder::Path(&from), path)?;
        if kind == FileType::Fifo {
            let to = containment::open_created_fifo(dest, name).map_err(io)?;
            self.set_attributes(Holder::Fd(to.as_fd()), named, path)?;
            fs::fchmod(&to, mode).map_err(io)?;
        } else {
            let to = by_path(dest, name);
            self.set_attributes(Holder::Path(&to), named, path)?;
            containment::chmod_created_socket(dest, name, mode).map_err(io)?;
        }
        Ok(())
    }

    /// Copies the bytes of the file `from`, which `stat` described, into `to`,
    /// refusing a file written to since: what was copied is of no one moment of
    /// it.
    fn content(
        &self,
        from: BorrowedFd<'_>,
        to: BorrowedFd<'_>,
        stat: &Stat,
        path: &Path,
    ) -> Result<(), ProvisionError> {
        let copying = |errno: Errno| self.copying(path, stat, errno);
        copy_data(from, to, stat.st_size as u64).map_err(copying)?;
        let after = fs::fstat(from).map_err(copying)?;
        match UpperEntry::of(stat).holds(&after) {
            true => Ok(()),
            false => Err(copying(Errno::STALE)),
        }
    }

    /// The failure of copying the file at `path`, which `stat` described:
    /// `ESTALE` where it is no longer that file.
    fn copying(&self, path: &Path, stat: &Stat, errno: Errno) -> ProvisionError {
        match errno {
            Errno::STALE => ProvisionError::SourceChanged {
                path: self.from.join(path),
                recorded: stat.st_size as u64,
            },
            errno => self.io(path, errno),
        }
    }

    /// Copies the attributes of the directory `from` that a fork keeps onto its
    /// copy `to`, but for its access control lists, which it returns.
    fn directory_attributes(
        &self,
        from: BorrowedFd<'_>,
        to: BorrowedFd<'_>,
        path: &Path,
    ) -> Result<xattr::Named, ProvisionError> {
        let (lists, others): (xattr::Named, xattr::Named) = self
            .attributes(Holder::Fd(from), path)?
            .into_iter()
            .partition(|(name, _)| xattr::is_list(name));
        self.set_attributes(Holder::Fd(to), others, path)?;
        Ok(lists)
    }

    /// The attributes of `from` that a fork keeps: those an apply carries, the
    /// opaque marker, and an attribute a command named `user.overlay.`, which
    /// the overlay keeps escaped. Refuses a record the reader would read
    /// otherwise than the kernel.
    fn attributes(&self, from: Holder<'_>, path: &Path) -> Result<xattr::Named, ProvisionError> {
        let mut named = xattr::read_all(from).map_err(|errno| self.io(path, errno))?;
        for (name, value) in &named {
            if let Some(record) = misread_record(name, value) {
                return Err(ProvisionError::EntryRefused {
                    path: self.from.join(path),
                    reason: format!(
                        "it carries the overlay record {record}, which no overlay this library \
                         mounts writes, and which the reader would read otherwise than the kernel"
                    ),
                });
            }
        }
        named.retain(|(name, _)| {
            carries(name)
                || name == b"user.overlay.opaque"
                || name.starts_with(b"user.overlay.overlay.")
        });
        Ok(named)
    }

    /// Gives the copy `to` the attributes `named`.
    fn set_attributes(
        &self,
        to: Holder<'_>,
        named: xattr::Named,
        path: &Path,
    ) -> Result<(), ProvisionError> {
        let io = |errno: Errno| self.io(path, errno);
        for (name, value) in named {
            let name = CString::new(name).map_err(|_| io(Errno::INVAL))?;
            match &to {
                Holder::Fd(fd) => fs::fsetxattr(fd, &name, &value, fs::XattrFlags::empty()),
                Holder::Path(path) => fs::lsetxattr(*path, &name, &value, fs::XattrFlags::empty()),
            }
            .map_err(io)?;
        }
        Ok(())
    }

    /// The failure of reading or making `path`.
    fn io(&self, path: &Path, errno: Errno) -> ProvisionError {
        ProvisionError::io("forking", self.from.join(path), errno.into())
    }
}

/// An entry's access and modification times, to set on its copy.
fn times(stat: &Stat) -> Timestamps {
    Timestamps {
        last_access: Timespec {
            tv_sec: stat.st_atime,
            tv_nsec: stat.st_atime_nsec as _,
        },
        last_modification: Timespec {
            tv_sec: stat.st_mtime,
            tv_nsec: stat.st_mtime_nsec as _,
        },
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    use ferroday_cage_testkit::scratch::Scratch;
    use ferroday_cage_testkit::{overlay, xattr as test_xattr};

    use super::*;

    fn write(path: PathBuf, content: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    /// What a change set lists, without the upper's own identities.
    fn listed(overlay: &Overlay) -> Vec<(PathBuf, ChangeKindAndKinds)> {
        ChangeSet::read(overlay)
            .unwrap()
            .changes()
            .iter()
            .map(|change| {
                (
                    change.path().to_path_buf(),
                    (
                        change.kind(),
                        change.before(),
                        change.now(),
                        change.content_differs(),
                        change.mode_differs(),
                    ),
                )
            })
            .collect()
    }

    type ChangeKindAndKinds = (
        super::super::ChangeKind,
        Option<super::super::EntryKind>,
        Option<super::super::EntryKind>,
        bool,
        bool,
    );

    /// A fork into the upper it copies, however the directory there is named, is
    /// refused before anything is made: the walk would copy what it writes.
    #[test]
    fn a_fork_into_its_own_upper_is_refused() {
        let scratch = Scratch::new("fork-inside");
        let (lower, upper) = (scratch.join("lower"), scratch.join("upper"));
        std::fs::create_dir(&lower).unwrap();
        write(upper.join("dir/file"), "run\n");
        std::os::unix::fs::symlink(upper.join("dir"), scratch.join("alias")).unwrap();
        let changes = ChangeSet::read(&Overlay::new().lower(&lower).upper(&upper)).unwrap();
        for to in [
            upper.join("fork"),
            upper.join("dir/fork"),
            scratch.join("alias/fork"),
        ] {
            match changes.fork(&to) {
                Err(ProvisionError::CopyDestInside { path, tree }) => {
                    assert_eq!((path, tree), (to.clone(), upper.clone()));
                }
                other => panic!("{}: {other:?}", to.display()),
            }
            assert!(!to.exists());
        }
        changes.fork(scratch.join("beside")).unwrap();
    }

    #[test]
    fn a_fork_keeps_what_an_upper_records() {
        let scratch = Scratch::new("fork");
        let (lower, upper) = (scratch.join("lower"), scratch.join("upper"));
        for path in ["gone", "dir/old", "kept"] {
            write(lower.join(path), "lower\n");
        }
        std::fs::create_dir(&upper).unwrap();
        if !overlay::whiteout(&upper.join("gone")) {
            return;
        }
        std::fs::create_dir(upper.join("dir")).unwrap();
        assert!(test_xattr::set(
            &upper.join("dir"),
            "user.overlay.opaque",
            b"y"
        ));
        write(upper.join("dir/new"), "upper\n");
        write(upper.join("kept"), "upper\n");
        assert!(test_xattr::set(
            &upper.join("kept"),
            "user.overlay.origin",
            b""
        ));
        assert!(test_xattr::set(
            &upper.join("kept"),
            "user.overlay.overlay.mine",
            b"escaped"
        ));
        assert!(test_xattr::set(&upper.join("kept"), "user.note", b"kept"));
        std::fs::set_permissions(upper.join("kept"), PermissionsExt::from_mode(0o4750)).unwrap();
        std::fs::hard_link(upper.join("kept"), upper.join("second")).unwrap();
        std::os::unix::fs::symlink("kept", upper.join("link")).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            upper.join("fifo"),
            FileType::Fifo,
            Mode::from_raw_mode(0o640),
            0,
        )
        .unwrap();
        let sparse = std::fs::File::create(upper.join("sparse")).unwrap();
        sparse.set_len(1 << 30).unwrap();
        drop(sparse);

        let original = Overlay::new().lower(&lower).upper(&upper);
        let forked = ChangeSet::read(&original)
            .unwrap()
            .fork(scratch.join("fork"))
            .unwrap();
        assert_eq!(forked.get_lowers(), original.get_lowers());
        let fork = scratch.join("fork");
        assert_eq!(forked.get_upper(), Some(fork.as_path()));
        assert_eq!(listed(&forked), listed(&original));

        assert!(overlay::is_whiteout(&fork.join("gone")));
        assert_eq!(
            test_xattr::get(&fork.join("dir"), "user.overlay.opaque").as_deref(),
            Some(&b"y"[..])
        );
        assert_eq!(
            test_xattr::get(&fork.join("kept"), "user.overlay.origin"),
            None
        );
        assert_eq!(
            test_xattr::get(&fork.join("kept"), "user.overlay.overlay.mine").as_deref(),
            Some(&b"escaped"[..])
        );
        assert_eq!(
            test_xattr::get(&fork.join("kept"), "user.note").as_deref(),
            Some(&b"kept"[..])
        );
        let (kept, second) = (
            std::fs::metadata(fork.join("kept")).unwrap(),
            std::fs::metadata(fork.join("second")).unwrap(),
        );
        assert_eq!(kept.ino(), second.ino());
        assert_eq!(kept.mode() & 0o7777, 0o4750);
        let source = std::fs::metadata(upper.join("kept")).unwrap();
        assert_eq!(
            (kept.mtime(), kept.mtime_nsec()),
            (source.mtime(), source.mtime_nsec())
        );
        assert_eq!(
            std::fs::read_link(fork.join("link")).unwrap(),
            Path::new("kept")
        );
        assert!(
            std::fs::symlink_metadata(fork.join("fifo"))
                .unwrap()
                .file_type()
                .is_fifo()
        );
        let sparse = std::fs::metadata(fork.join("sparse")).unwrap();
        assert_eq!(sparse.len(), 1 << 30);
        assert!(sparse.blocks() * 512 < 1 << 20);

        // A fork never lands on an existing directory.
        assert!(matches!(
            ChangeSet::read(&original).unwrap().fork(&fork),
            Err(ProvisionError::Io { .. })
        ));
    }

    /// Every entry of a fork carries the access control lists of what it copies
    /// and no other: one a directory's default list, or one above the fork,
    /// would give a new entry is not given, and a directory whose own list
    /// denies its owner write is copied with what it holds.
    #[test]
    fn a_fork_keeps_each_entry_s_access_control_lists_and_adds_none() {
        use ferroday_cage_testkit::xattr::{ACCESS_ACL, DEFAULT_ACL, NO_ID, acl};

        let scratch = Scratch::new("fork-lists");
        if !test_xattr::holds_acls(&scratch) {
            ferroday_cage_testkit::require::FILESYSTEM
                .skip("the scratch directory's filesystem holds no access control lists");
            return;
        }
        let (lower, upper) = (scratch.join("lower"), scratch.join("upper"));
        std::fs::create_dir(&lower).unwrap();
        for path in ["open/plain", "open/sub/plain", "denied/inside", "plain"] {
            write(upper.join(path), "upper\n");
        }
        rustix::fs::mknodat(
            rustix::fs::CWD,
            upper.join("open/fifo"),
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        // Everyone the list names may write what is made in the directory.
        let shared = |user: u16| {
            acl(&[
                (0x01, 7, NO_ID),
                (0x02, user, 4242),
                (0x04, 5, NO_ID),
                (0x10, 7, NO_ID),
                (0x20, 5, NO_ID),
            ])
        };
        let denied = acl(&[
            (0x01, 5, NO_ID),
            (0x02, 5, 4242),
            (0x04, 5, NO_ID),
            (0x10, 5, NO_ID),
            (0x20, 0, NO_ID),
        ]);
        assert!(test_xattr::set(
            &upper.join("open"),
            DEFAULT_ACL,
            &shared(7)
        ));
        assert!(test_xattr::set(&upper.join("denied"), ACCESS_ACL, &denied));
        // The fork is made where new entries inherit a list of their own.
        let within = scratch.join("within");
        std::fs::create_dir(&within).unwrap();
        assert!(test_xattr::set(&within, DEFAULT_ACL, &shared(6)));

        let original = Overlay::new().lower(&lower).upper(&upper);
        let forked = ChangeSet::read(&original)
            .unwrap()
            .fork(within.join("fork"))
            .unwrap();
        let fork = within.join("fork");
        for path in [
            "",
            "open",
            "open/plain",
            "open/fifo",
            "open/sub",
            "open/sub/plain",
            "denied",
            "denied/inside",
            "plain",
        ] {
            for list in [ACCESS_ACL, DEFAULT_ACL] {
                assert_eq!(
                    test_xattr::get(&fork.join(path), list),
                    test_xattr::get(&upper.join(path), list),
                    "{list} of {path:?}",
                );
            }
            let mode = |tree: &Path| {
                std::fs::symlink_metadata(tree.join(path))
                    .unwrap()
                    .permissions()
                    .mode()
            };
            assert_eq!(mode(&fork), mode(&upper), "the mode of {path:?}");
        }
        assert_eq!(
            test_xattr::get(&fork.join("denied"), ACCESS_ACL),
            Some(denied)
        );
        assert_eq!(listed(&forked), listed(&original));
        // The scratch tree's guard removes what it can, as its owner.
        for tree in [&upper, &fork] {
            std::fs::set_permissions(tree.join("denied"), PermissionsExt::from_mode(0o700))
                .unwrap();
        }
    }

    /// A named pipe and a socket keep their modes, whatever the umask would take
    /// from one at its making, and a pipe its owner cannot read is copied too.
    #[test]
    fn a_fork_keeps_a_special_file_s_mode() {
        let scratch = Scratch::new("fork-special-modes");
        let (lower, upper) = (scratch.join("lower"), scratch.join("upper"));
        for dir in [&lower, &upper] {
            std::fs::create_dir(dir).unwrap();
        }
        let modes = [
            ("pipe", FileType::Fifo, 0o666),
            ("pipe-written", FileType::Fifo, 0o222),
            ("socket", FileType::Socket, 0o666),
            ("socket-written", FileType::Socket, 0o222),
        ];
        for (name, kind, mode) in modes {
            let path = upper.join(name);
            rustix::fs::mknodat(rustix::fs::CWD, &path, kind, Mode::empty(), 0).unwrap();
            std::fs::set_permissions(&path, PermissionsExt::from_mode(mode)).unwrap();
        }
        let original = Overlay::new().lower(&lower).upper(&upper);
        let forked = ChangeSet::read(&original)
            .unwrap()
            .fork(scratch.join("fork"))
            .unwrap();
        for (name, kind, mode) in modes {
            let copied = rustix::fs::lstat(scratch.join("fork").join(name)).unwrap();
            assert_eq!(FileType::from_raw_mode(copied.st_mode), kind, "{name}");
            assert_eq!(copied.st_mode & 0o7777, mode, "{name}");
        }
        assert_eq!(listed(&forked), listed(&original));
    }

    /// A file its owner may not write keeps its attributes: one in the `user.`
    /// namespace takes write permission to set, so the copy is given them
    /// before its mode.
    #[test]
    fn a_read_only_file_keeps_its_attributes() {
        let scratch = Scratch::new("fork-read-only");
        let (lower, upper) = (scratch.join("lower"), scratch.join("upper"));
        std::fs::create_dir(&lower).unwrap();
        write(upper.join("read-only"), "upper\n");
        assert!(test_xattr::set(
            &upper.join("read-only"),
            "user.note",
            b"kept"
        ));
        std::fs::set_permissions(upper.join("read-only"), PermissionsExt::from_mode(0o444))
            .unwrap();
        let original = Overlay::new().lower(&lower).upper(&upper);
        ChangeSet::read(&original)
            .unwrap()
            .fork(scratch.join("fork"))
            .unwrap();
        let copied = scratch.join("fork/read-only");
        assert_eq!(
            test_xattr::get(&copied, "user.note").as_deref(),
            Some(&b"kept"[..])
        );
        assert_eq!(std::fs::metadata(&copied).unwrap().mode() & 0o7777, 0o444);
    }

    /// A named pipe and a socket keep their access control lists.
    #[test]
    fn a_fork_keeps_a_special_file_s_access_control_list() {
        use ferroday_cage_testkit::xattr::{ACCESS_ACL, NO_ID, acl};

        let scratch = Scratch::new("fork-special-lists");
        if !test_xattr::holds_acls(&scratch) {
            ferroday_cage_testkit::require::FILESYSTEM
                .skip("the scratch directory's filesystem holds no access control lists");
            return;
        }
        let (lower, upper) = (scratch.join("lower"), scratch.join("upper"));
        for dir in [&lower, &upper] {
            std::fs::create_dir(dir).unwrap();
        }
        let list = acl(&[
            (0x01, 6, NO_ID),
            (0x02, 4, 4242),
            (0x04, 4, NO_ID),
            (0x10, 4, NO_ID),
            (0x20, 0, NO_ID),
        ]);
        let special = [("pipe", FileType::Fifo), ("socket", FileType::Socket)];
        for (name, kind) in special {
            let path = upper.join(name);
            rustix::fs::mknodat(rustix::fs::CWD, &path, kind, Mode::from_raw_mode(0o600), 0)
                .unwrap();
            assert!(test_xattr::set(&path, ACCESS_ACL, &list));
        }
        let original = Overlay::new().lower(&lower).upper(&upper);
        ChangeSet::read(&original)
            .unwrap()
            .fork(scratch.join("fork"))
            .unwrap();
        for (name, _) in special {
            assert_eq!(
                test_xattr::get(&scratch.join("fork").join(name), ACCESS_ACL),
                Some(list.clone()),
                "{name}"
            );
        }
    }

    /// A link, a named pipe and a socket keep their modification times, which
    /// are given each by name.
    #[test]
    fn a_fork_keeps_a_special_file_s_times() {
        let scratch = Scratch::new("fork-special-times");
        let (lower, upper) = (scratch.join("lower"), scratch.join("upper"));
        for dir in [&lower, &upper] {
            std::fs::create_dir(dir).unwrap();
        }
        std::os::unix::fs::symlink("elsewhere", upper.join("link")).unwrap();
        for (name, kind) in [("pipe", FileType::Fifo), ("socket", FileType::Socket)] {
            rustix::fs::mknodat(
                rustix::fs::CWD,
                upper.join(name),
                kind,
                Mode::from_raw_mode(0o600),
                0,
            )
            .unwrap();
        }
        let modified = Timespec {
            tv_sec: 1_000_000_000,
            tv_nsec: 123_456_789,
        };
        for name in ["link", "pipe", "socket"] {
            rustix::fs::utimensat(
                rustix::fs::CWD,
                upper.join(name),
                &Timestamps {
                    last_access: modified,
                    last_modification: modified,
                },
                AtFlags::SYMLINK_NOFOLLOW,
            )
            .unwrap();
        }
        let original = Overlay::new().lower(&lower).upper(&upper);
        ChangeSet::read(&original)
            .unwrap()
            .fork(scratch.join("fork"))
            .unwrap();
        for name in ["link", "pipe", "socket"] {
            let copied = rustix::fs::lstat(scratch.join("fork").join(name)).unwrap();
            assert_eq!(
                (copied.st_mtime, copied.st_mtime_nsec),
                (1_000_000_000, 123_456_789),
                "{name}"
            );
        }
    }

    /// The longest target Linux stores, `PATH_MAX` less its terminator, is
    /// carried whole.
    #[test]
    fn a_fork_carries_the_longest_link_target_whole() {
        let scratch = Scratch::new("fork-longest-link");
        let (lower, upper) = (scratch.join("lower"), scratch.join("upper"));
        for dir in [&lower, &upper] {
            std::fs::create_dir(dir).unwrap();
        }
        let longest = "l".repeat(4095);
        std::os::unix::fs::symlink(&longest, upper.join("link")).unwrap();
        let original = Overlay::new().lower(&lower).upper(&upper);
        let forked = ChangeSet::read(&original)
            .unwrap()
            .fork(scratch.join("fork"))
            .unwrap();
        assert_eq!(
            std::fs::read_link(scratch.join("fork/link")).unwrap(),
            Path::new(&longest)
        );
        assert_eq!(listed(&forked), listed(&original));
    }

    /// A file written to between its being looked at and its copy's end is not
    /// the file a fork copies: one cut short, and one rewritten at its length.
    #[test]
    fn a_file_that_changes_while_it_is_copied_is_refused() {
        let scratch = Scratch::new("fork-changed");
        let path = scratch.join("file");
        std::fs::write(&path, "at first\n").unwrap();
        let stat = rustix::fs::lstat(&path).unwrap();
        let dest = rustix::fs::open(scratch.path(), OFlags::PATH, Mode::empty()).unwrap();
        let fork = Fork {
            from: scratch.path(),
            dest: &dest,
            links: HashMap::new(),
            directories: Vec::new(),
        };
        let copy = || {
            let from = std::fs::File::open(&path).unwrap();
            let to = std::fs::File::create(scratch.join("copy")).unwrap();
            fork.content(from.as_fd(), to.as_fd(), &stat, Path::new("file"))
        };
        copy().unwrap();
        // Past the clock's tick, so the change time moves.
        std::thread::sleep(std::time::Duration::from_millis(20));
        for content in ["cut", "rewritten"] {
            std::fs::write(&path, content).unwrap();
            assert!(matches!(
                copy(),
                Err(ProvisionError::SourceChanged { path: at, recorded: 9 }) if at == path
            ));
        }
        std::fs::remove_file(scratch.join("copy")).unwrap();
    }

    /// A refused fork removes what it made.
    #[test]
    fn a_refused_fork_leaves_nothing() {
        let scratch = Scratch::new("fork-refused");
        let (lower, upper) = (scratch.join("lower"), scratch.join("upper"));
        std::fs::create_dir(&lower).unwrap();
        write(upper.join("a/b"), "upper\n");
        let overlay = Overlay::new().lower(&lower).upper(&upper);
        let changes = ChangeSet::read(&overlay).unwrap();
        if !test_xattr::set(&upper.join("a/b"), "user.overlay.metacopy", b"") {
            return;
        }
        assert!(matches!(
            changes.fork(scratch.join("fork")),
            Err(ProvisionError::EntryRefused { .. })
        ));
        assert!(!scratch.join("fork").exists());
    }
}
