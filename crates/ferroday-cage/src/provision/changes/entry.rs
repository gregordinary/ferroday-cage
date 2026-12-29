//! What an apply and a fork both do with an entry of an upper: reach the
//! directory its path names ([`split`], [`resolve`], [`open_dir`]), copy its
//! data with the holes kept ([`copy_data`]), and say which of its attributes
//! are carried ([`carries`]); and what every walk of the change sets does on
//! its way back up a tree ([`climb`]), and a run of paths resolved in order
//! does between one path and the next ([`Cursor`]).

use std::ffi::CString;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{self, Mode, OFlags, ResolveFlags, SeekFrom};
use rustix::io::Errno;

use crate::provision::error::ProvisionError;
use crate::provision::overlay::misread_record;
use crate::provision::{containment, xattr};

/// Whether an apply carries the attribute `name`: one in the `user.` namespace
/// or an access control list, and not one the host assigns.
pub(super) fn carries(name: &[u8]) -> bool {
    (name.starts_with(b"user.") || xattr::is_list(name)) && !containment::host_assigned_xattr(name)
}

/// Refuses the entry at `path`, which carries the attributes `named`, where one
/// is a record of the overlay's that a reader of the upper would read otherwise
/// than the kernel ([`misread_record`]).
pub(super) fn refuse_records(
    named: &xattr::Named,
    path: impl FnOnce() -> PathBuf,
) -> Result<(), ProvisionError> {
    match named
        .iter()
        .find_map(|(name, value)| misread_record(name, value))
    {
        Some(record) => Err(ProvisionError::entry_refused(
            path(),
            format!(
                "it carries the overlay record {record}, which no overlay this library mounts \
                 writes, and which the reader would read otherwise than the kernel"
            ),
        )),
        None => Ok(()),
    }
}

/// Takes off the directory `dir`, just made, the access control lists it
/// inherited from the directory it was made in, so what is made in it carries
/// the lists of what it is copied from and no other.
pub(super) fn drop_inherited_lists(dir: BorrowedFd<'_>) -> Result<(), Errno> {
    xattr::remove_list(dir, xattr::DEFAULT_ACL)?;
    xattr::remove_list(dir, xattr::ACCESS_ACL)
}

/// Copies the first `size` bytes of `from` into `to`, which is empty, keeping
/// the holes of a sparse file as holes: only the ranges `from` holds data in
/// are copied, and `to` is extended to `size` after. `ESTALE` where `from`
/// holds fewer bytes than `size`, which past its end reads as a hole.
pub(super) fn copy_data(from: BorrowedFd<'_>, to: BorrowedFd<'_>, size: u64) -> Result<(), Errno> {
    let mut at = 0u64;
    while at < size {
        let data = match fs::seek(from, SeekFrom::Data(at)) {
            Ok(data) => data,
            // Nothing but a hole from here on.
            Err(Errno::NXIO) => break,
            // A filesystem that cannot tell holes: copy the rest whole.
            Err(Errno::INVAL | Errno::OPNOTSUPP) => {
                copy_range(from, to, at, size - at)?;
                break;
            }
            Err(errno) => return Err(errno),
        };
        if data >= size {
            break;
        }
        let hole = fs::seek(from, SeekFrom::Hole(data))?.min(size);
        copy_range(from, to, data, hole - data)?;
        at = hole;
    }
    if fs::seek(from, SeekFrom::End(0))? < size {
        return Err(Errno::STALE);
    }
    fs::ftruncate(to, size)
}

/// Copies `len` bytes of `from` at `offset` into `to` at the same offset,
/// through `copy_file_range` where the kernel copies between the two, and a
/// buffer where it does not. `ESTALE` where `from` ends first.
fn copy_range(
    from: BorrowedFd<'_>,
    to: BorrowedFd<'_>,
    offset: u64,
    len: u64,
) -> Result<(), Errno> {
    let mut done = 0u64;
    while done < len {
        let (mut off_in, mut off_out) = (offset + done, offset + done);
        let want = usize::try_from(len - done).unwrap_or(usize::MAX);
        match fs::copy_file_range(from, Some(&mut off_in), to, Some(&mut off_out), want) {
            Ok(0) => return Err(Errno::STALE),
            Ok(copied) => done += copied as u64,
            Err(Errno::INTR) => continue,
            Err(Errno::XDEV | Errno::INVAL | Errno::OPNOTSUPP | Errno::NOSYS) => {
                return copy_buffered(from, to, offset + done, len - done);
            }
            Err(errno) => return Err(errno),
        }
    }
    Ok(())
}

/// [`copy_range`] through a buffer.
fn copy_buffered(
    from: BorrowedFd<'_>,
    to: BorrowedFd<'_>,
    offset: u64,
    len: u64,
) -> Result<(), Errno> {
    let mut buffer = vec![0u8; 64 * 1024];
    let mut done = 0u64;
    while done < len {
        let want = buffer
            .len()
            .min(usize::try_from(len - done).unwrap_or(usize::MAX));
        let read = match rustix::io::pread(from, &mut buffer[..want], offset + done) {
            Ok(0) => return Err(Errno::STALE),
            Ok(read) => read,
            Err(Errno::INTR) => continue,
            Err(errno) => return Err(errno),
        };
        let mut written = 0;
        while written < read {
            match rustix::io::pwrite(to, &buffer[written..read], offset + done + written as u64) {
                Ok(n) => written += n,
                Err(Errno::INTR) => continue,
                Err(errno) => return Err(errno),
            }
        }
        done += read as u64;
    }
    Ok(())
}

/// The longest path one call to the kernel takes, its terminating NUL
/// included: Linux's `PATH_MAX`.
const KERNEL_PATH_MAX: usize = 4096;

/// The directory `path`, relative to `top`, opened `O_PATH` beneath it, never
/// through a symbolic link: `ELOOP` or `ENOTDIR` where a component is a link or
/// not a directory.
///
/// The kernel walks the path, with `RESOLVE_BENEATH` and
/// `RESOLVE_NO_SYMLINKS`, in as few calls as `PATH_MAX` allows: a change's path
/// can be longer than `PATH_MAX`, which one `openat2` refuses, since the reader
/// lists paths twice as long and every change it lists must apply. Each
/// call walks on from the directory the one before reached.
///
/// An apply resolves each change's path from the top, and a walk of a call a
/// component would cost a number of calls that grows with the square of the
/// depth where a run nests its changes: tens of seconds for a few thousand
/// levels. The walk the kernel makes within one call costs it a small part of
/// a call of its own a component. Each path is walked afresh, so a directory
/// moved, or a mount made, since the last one was walked is found where it is
/// now.
pub(super) fn resolve(top: BorrowedFd<'_>, path: &Path) -> Result<OwnedFd, Errno> {
    let mut dir = fs::openat(
        top,
        c".",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let mut segment: Vec<u8> = Vec::new();
    for component in path.components() {
        let Component::Normal(name) = component else {
            return Err(Errno::INVAL);
        };
        let name = name.as_bytes();
        if !segment.is_empty() && segment.len() + 1 + name.len() >= KERNEL_PATH_MAX {
            dir = beneath(dir.as_fd(), &std::mem::take(&mut segment))?;
        }
        if !segment.is_empty() {
            segment.push(b'/');
        }
        segment.extend_from_slice(name);
    }
    if !segment.is_empty() {
        dir = beneath(dir.as_fd(), &segment)?;
    }
    Ok(dir)
}

/// The directory `path`, shorter than `PATH_MAX`, beneath `dir`, opened as
/// [`resolve`] opens one.
fn beneath(dir: BorrowedFd<'_>, path: &[u8]) -> Result<OwnedFd, Errno> {
    let path = CString::new(path).map_err(|_| Errno::INVAL)?;
    containment::open_dir_path(
        dir,
        &path,
        OFlags::PATH,
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
    )
}

/// Resolves the directories of a run of paths beneath one top, as [`resolve`]
/// does, each from where the path before it left off rather than from the top.
///
/// Resolving each of many paths from the top costs the kernel a lookup a
/// component, a time that grows with the square of the depth where the paths
/// nest, and a run nests its changes as deeply as the reader lists them. The
/// cursor holds the directory the last path named, with the device and inode
/// of each directory above it, and reaches the next path by climbing to where
/// the two part and descending the rest, or from the top where that is the
/// shorter way. Paths taken in order, as a change set lists them, cost a
/// lookup or two each. It holds one directory besides the top, so no depth
/// costs descriptors.
///
/// Each climb is held to the directory the cursor descended from, as
/// [`climb`] holds a walk's. Where one was moved meanwhile, the cursor starts
/// again from the top, and never continues from a place the path no longer
/// names. A directory moved while the cursor is in it is the one it was,
/// wherever it went, as it is to a walk that holds it, and a mount made over
/// one it holds is not seen. So an apply resolves through a cursor what it
/// checks before it writes anything, and what it reads of the upper, which it
/// holds to what the reader found; each directory of the target it writes in
/// is resolved afresh.
pub(super) struct Cursor {
    /// The top.
    top: OwnedFd,
    /// The names from the top down to the directory the cursor is in.
    names: Vec<CString>,
    /// The device and inode of the top and of each directory `names` leads
    /// through, the top's first.
    ids: Vec<(u64, u64)>,
    /// The directory the cursor is in, or `None` at the top.
    at: Option<OwnedFd>,
}

impl Cursor {
    /// A cursor at `top`.
    pub(super) fn new(top: BorrowedFd<'_>) -> Result<Cursor, Errno> {
        let top = fs::openat(
            top,
            c".",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let stat = fs::fstat(&top)?;
        Ok(Cursor {
            top,
            names: Vec::new(),
            ids: vec![(stat.st_dev, stat.st_ino)],
            at: None,
        })
    }

    /// The directory `path`, relative to the top, opened `O_PATH`, as
    /// [`resolve`] opens it and with its failures.
    pub(super) fn resolve(&mut self, path: &Path) -> Result<OwnedFd, Errno> {
        let mut wanted = Vec::new();
        for component in path.components() {
            let Component::Normal(name) = component else {
                return Err(Errno::INVAL);
            };
            wanted.push(name);
        }
        let shared = self
            .names
            .iter()
            .zip(&wanted)
            .take_while(|(held, name)| held.to_bytes() == name.as_bytes())
            .count();
        let climbs = self.names.len() - shared;
        if climbs > shared {
            self.restart();
        }
        while self.names.len() > shared {
            let below = self
                .at
                .take()
                .expect("the cursor holds the directory it is in");
            let above = self.ids[self.ids.len() - 2];
            self.names.pop();
            self.ids.pop();
            match climb(below.as_fd(), above, OFlags::PATH) {
                Ok(dir) if !self.names.is_empty() => self.at = Some(dir),
                Ok(_) => {}
                Err(_) => {
                    self.restart();
                    break;
                }
            }
        }
        for name in &wanted[self.names.len()..] {
            let parent = self.at.as_ref().unwrap_or(&self.top);
            let dir = containment::open_child_dir(parent, *name, OFlags::PATH)?;
            let stat = fs::fstat(&dir)?;
            self.names
                .push(CString::new(name.as_bytes()).map_err(|_| Errno::INVAL)?);
            self.ids.push((stat.st_dev, stat.st_ino));
            self.at = Some(dir);
        }
        rustix::io::fcntl_dupfd_cloexec(self.at.as_ref().unwrap_or(&self.top), 0)
    }

    /// The directory `path`, relative to the top, opened for `access`, as
    /// [`open_dir`] opens it.
    pub(super) fn open_dir(&mut self, path: &Path, access: OFlags) -> Result<OwnedFd, Errno> {
        match split(path) {
            Ok((parent, leaf)) => {
                containment::open_child_dir(&self.resolve(parent)?, &leaf, access)
            }
            Err(_) => containment::open_child_dir(&self.top, c".", access),
        }
    }

    /// Takes the cursor back to the top.
    fn restart(&mut self) {
        self.names.clear();
        self.ids.truncate(1);
        self.at = None;
    }
}

/// The directory `path`, relative to `top`, opened for `access`, as
/// [`resolve`] reaches it: `top` itself for an empty path.
pub(super) fn open_dir(top: BorrowedFd<'_>, path: &Path, access: OFlags) -> Result<OwnedFd, Errno> {
    match split(path) {
        Ok((parent, leaf)) => resolve(top, parent)
            .and_then(|parent| containment::open_child_dir(&parent, &leaf, access)),
        Err(_) => containment::open_child_dir(top, c".", access),
    }
}

/// The directory above `dir`, opened again for `access` on a walk's way back
/// up, where it is the directory whose device and inode are `above`: the one
/// the walk descended into `dir` from, and let go of while it was beneath it.
///
/// A walk of a tree that holds every directory from its top to where it is
/// holds a descriptor a level, and a tree nested deeper than the caller's
/// descriptor limit cannot be walked. The walks of the change sets hold the
/// level they are in and climb back by `..`. Resolving the path from the top
/// again instead would cost a lookup a level at each climb, a time that grows
/// with the square of the depth, and the tree is one a run nests as deeply as
/// it likes. A removal walks such a tree without climbing at all:
/// [`delete_tree`](crate::mechanism::delete_tree) renames a
/// deeper directory up into its start instead, since a removal must finish
/// where a writer moves a directory it is in, and a walk here may stop.
///
/// A `..` leads wherever the directory now is, so the directory it opens is
/// held to the one the walk left: one that is not, because `dir` was moved
/// meanwhile, is a failure, and the walk never continues there.
pub(super) fn climb(
    dir: BorrowedFd<'_>,
    above: (u64, u64),
    access: OFlags,
) -> Result<OwnedFd, io::Error> {
    held_to(containment::open_child_dir(dir, c"..", access)?, above)
}

/// `dir`, a directory a walk opened again by name on its way back up, where it
/// is still the one whose device and inode are `id`, and a failure where
/// something moved it meanwhile; see [`climb`].
pub(super) fn held_to(dir: OwnedFd, id: (u64, u64)) -> Result<OwnedFd, io::Error> {
    let stat = fs::fstat(&dir)?;
    if (stat.st_dev, stat.st_ino) != id {
        return Err(io::Error::other(
            "a directory the walk was beneath was moved, so the way back up leads elsewhere",
        ));
    }
    Ok(dir)
}

/// A change's path split into the directory it lies in and its own name.
/// `EINVAL` for a path naming no entry, which no change the reader lists does.
pub(super) fn split(path: &Path) -> Result<(&Path, CString), Errno> {
    let leaf = path.file_name().ok_or(Errno::INVAL)?;
    let leaf = CString::new(leaf.as_bytes()).map_err(|_| Errno::INVAL)?;
    Ok((path.parent().unwrap_or(Path::new("")), leaf))
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;

    /// A climb reaches the directory a walk descended from, and refuses the
    /// one `..` leads to once the directory it climbs from was moved.
    #[test]
    fn a_climb_is_refused_where_the_directory_was_moved() {
        let scratch = Scratch::new("changes-climb");
        std::fs::create_dir_all(scratch.join("a/b")).unwrap();
        std::fs::create_dir(scratch.join("elsewhere")).unwrap();
        let top = fs::open(&*scratch, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).unwrap();
        let a = open_dir(top.as_fd(), Path::new("a"), OFlags::RDONLY).unwrap();
        let stat = fs::fstat(&a).unwrap();
        let above = (stat.st_dev, stat.st_ino);
        let b = open_dir(top.as_fd(), Path::new("a/b"), OFlags::RDONLY).unwrap();
        let climbed = climb(b.as_fd(), above, OFlags::RDONLY).unwrap();
        let again = fs::fstat(&climbed).unwrap();
        assert_eq!((again.st_dev, again.st_ino), above);

        std::fs::rename(scratch.join("a/b"), scratch.join("elsewhere/b")).unwrap();
        let err = climb(b.as_fd(), above, OFlags::RDONLY).unwrap_err();
        assert!(err.to_string().contains("was moved"), "{err}");
    }

    /// A cursor reaches each path of a run as a walk from the top reaches it,
    /// climbing where it can and starting again from the top where a directory
    /// it climbs past was moved, and refuses a link and a file as a walk does.
    #[test]
    fn a_cursor_reaches_each_path_as_the_top_does() {
        let scratch = Scratch::new("changes-cursor");
        for dir in ["a/b/c", "a/d", "e/f", "elsewhere"] {
            std::fs::create_dir_all(scratch.join(dir)).unwrap();
        }
        std::os::unix::fs::symlink("a", scratch.join("link")).unwrap();
        std::fs::write(scratch.join("file"), "").unwrap();
        let top = fs::open(&*scratch, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).unwrap();
        let id = |dir: &OwnedFd| {
            let stat = fs::fstat(dir).unwrap();
            (stat.st_dev, stat.st_ino)
        };
        let mut cursor = Cursor::new(top.as_fd()).unwrap();
        for path in ["a/b/c", "a/b", "a/d", "e/f", "", "a/b/c", "a/b/c"] {
            let reached = cursor.resolve(Path::new(path)).unwrap();
            let walked = resolve(top.as_fd(), Path::new(path)).unwrap();
            assert_eq!(id(&reached), id(&walked), "{path:?}");
        }
        std::fs::rename(scratch.join("a/b"), scratch.join("elsewhere/b")).unwrap();
        let reached = cursor.resolve(Path::new("a/d")).unwrap();
        assert_eq!(
            id(&reached),
            id(&resolve(top.as_fd(), Path::new("a/d")).unwrap())
        );
        // A link is refused as one, or as no directory.
        let link = [Errno::LOOP, Errno::NOTDIR];
        assert!(link.contains(&cursor.resolve(Path::new("link/b")).unwrap_err()));
        assert!(link.contains(&resolve(top.as_fd(), Path::new("link/b")).unwrap_err()));
        assert_eq!(
            cursor.resolve(Path::new("file")).unwrap_err(),
            Errno::NOTDIR
        );
        assert_eq!(
            resolve(top.as_fd(), Path::new("file")).unwrap_err(),
            Errno::NOTDIR
        );
        assert_eq!(cursor.resolve(Path::new("a/b")).unwrap_err(), Errno::NOENT);
        assert!(cursor.resolve(Path::new("e/f")).is_ok());
    }

    /// A path longer than `PATH_MAX` is walked in parts, each a walk the kernel
    /// makes whole, and reaches the directory a walk a component at a time
    /// does.
    #[test]
    fn a_path_longer_than_path_max_resolves_in_parts() {
        let scratch = Scratch::new("changes-resolve-long");
        let name = "n".repeat(200);
        let top = fs::open(&*scratch, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).unwrap();
        let mut dir =
            fs::openat(&top, c".", OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).unwrap();
        let mut path = PathBuf::new();
        for _ in 0..50 {
            fs::mkdirat(&dir, name.as_str(), Mode::RWXU).unwrap();
            dir = containment::open_child_dir(&dir, name.as_str(), OFlags::RDONLY).unwrap();
            path.push(&name);
        }
        assert!(path.as_os_str().len() > 2 * KERNEL_PATH_MAX);
        let walked = resolve(top.as_fd(), &path).unwrap();
        let (a, b) = (fs::fstat(&walked).unwrap(), fs::fstat(&dir).unwrap());
        assert_eq!((a.st_dev, a.st_ino), (b.st_dev, b.st_ino));
    }

    /// A file cut short since its size was read is refused, however little of
    /// it is left, rather than copied as a hole to the size it had.
    #[test]
    fn a_file_shorter_than_its_size_is_not_copied() {
        let scratch = Scratch::new("apply-short");
        let from = fs::open(
            scratch.join("from"),
            OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .unwrap();
        rustix::io::write(&from, b"data").unwrap();
        for (size, outcome) in [
            (4, Ok(())),
            (5, Err(Errno::STALE)),
            (1 << 20, Err(Errno::STALE)),
        ] {
            let to = std::fs::File::create(scratch.join("to")).unwrap();
            assert_eq!(
                copy_data(from.as_fd(), to.as_fd(), size),
                outcome,
                "{size} bytes"
            );
        }
        fs::ftruncate(&from, 0).unwrap();
        let to = std::fs::File::create(scratch.join("to")).unwrap();
        assert_eq!(
            copy_data(from.as_fd(), to.as_fd(), 1),
            Err(Errno::STALE),
            "an empty file"
        );
        // A hole to the end is what the file holds.
        fs::ftruncate(&from, 1 << 20).unwrap();
        assert_eq!(copy_data(from.as_fd(), to.as_fd(), 1 << 20), Ok(()));
    }
}
