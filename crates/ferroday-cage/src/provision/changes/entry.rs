//! What an apply and a fork both do with an entry of an upper: reach the
//! directory its path names ([`split`], [`resolve`], [`open_dir`]), copy its
//! data with the holes kept ([`copy_data`]), and say which of its attributes
//! are carried ([`carries`]); and what every walk of the change sets does on
//! its way back up a tree ([`climb`]).

use std::ffi::CString;
use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};

use rustix::fs::{self, Mode, OFlags, SeekFrom};
use rustix::io::Errno;

use crate::provision::{containment, xattr};

/// Whether an apply carries the attribute `name`: one in the `user.` namespace
/// or an access control list, and not one the host assigns.
pub(super) fn carries(name: &[u8]) -> bool {
    (name.starts_with(b"user.") || xattr::is_list(name)) && !containment::host_assigned_xattr(name)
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

/// The directory `path`, relative to `top`, opened by descriptor one component
/// at a time, never through a symbolic link: `ELOOP` or `ENOTDIR` where a
/// component is a link or not a directory.
///
/// A chain of [`containment::open_child_dir`] rather than one
/// [`containment::open_dir`], because a change's path can be longer than
/// `PATH_MAX`, which one `openat2` refuses: the reader lists an upper however
/// deeply it nests, and every change it lists must apply. For every other path
/// a change set can hold, the two refuse the same ones.
pub(super) fn resolve(top: BorrowedFd<'_>, path: &Path) -> Result<OwnedFd, Errno> {
    let mut dir = fs::openat(
        top,
        c".",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    for component in path.components() {
        let Component::Normal(name) = component else {
            return Err(Errno::INVAL);
        };
        dir = containment::open_child_dir(&dir, name, OFlags::PATH)?;
    }
    Ok(dir)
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
    use std::os::fd::AsFd;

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
