//! What holds a name in a tree, read without following it: what
//! [`Rooted::stat`](crate::provision::rooted::Rooted::stat) answers and the
//! predicates of [`Rooted::remove_if`] and [`Rooted::truncate_if`] judge.
//!
//! [`Rooted::remove_if`]: crate::provision::rooted::Rooted::remove_if
//! [`Rooted::truncate_if`]: crate::provision::rooted::Rooted::truncate_if

use std::fs::File;
use std::io;

use rustix::fs::{FileType, Stat, Statx};

use super::overlay;

/// The entry a name in a tree holds, as the kernel described it when it was
/// looked at.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Status(Stat);

impl Status {
    /// The status `stat` describes.
    pub(crate) fn of(stat: Stat) -> Status {
        Status(stat)
    }

    /// The kernel's own description, for a reader of more than this answers.
    pub(crate) fn stat(&self) -> &Stat {
        &self.0
    }

    /// The entry's type. A symbolic link is one, wherever it leads.
    fn kind(&self) -> FileType {
        FileType::from_raw_mode(self.0.st_mode)
    }

    /// Whether it is a regular file.
    pub(crate) fn is_file(&self) -> bool {
        self.kind() == FileType::RegularFile
    }

    /// Whether it is a directory itself, which a link to one is not.
    pub(crate) fn is_directory(&self) -> bool {
        self.kind() == FileType::Directory
    }

    /// Whether it is a symbolic link.
    pub(crate) fn is_symlink(&self) -> bool {
        self.kind() == FileType::Symlink
    }

    /// How many bytes a regular file holds.
    pub(crate) fn size(&self) -> u64 {
        // The kernel states no negative size; the field's type is signed.
        u64::try_from(self.0.st_size).unwrap_or(0)
    }

    /// Which entry it is, whatever name it goes by.
    pub(crate) fn id(&self) -> EntryId {
        EntryId::of(&self.0)
    }

    /// The host ids that own it, its user's and its group's.
    pub(crate) fn host_owner(&self) -> (u32, u32) {
        (self.0.st_uid, self.0.st_gid)
    }

    /// Whether it is an empty regular file: the shape a launch's mount-point
    /// placeholder has, and keeps, for its whole life.
    pub(crate) fn is_empty_file(&self) -> bool {
        self.is_file() && self.size() == 0
    }

    /// Whether it is a regular file with something in it: the shape an
    /// identifier a script generated has, as against an empty file, a symbolic
    /// link, or an overlay whiteout.
    pub(crate) fn is_file_with_content(&self) -> bool {
        self.is_file() && self.size() > 0
    }

    /// Whether it is an overlay whiteout: a character device numbered 0:0, which
    /// is how an overlay upper records that the merged root no longer holds what
    /// a lower layer has at that name.
    ///
    /// A whiteout in a tree that is an overlay's upper is an absent entry to
    /// every reader of the merged root. Opening one for reading fails with
    /// `ENXIO`, since no driver backs the device. [`overlay::is_whiteout`] is
    /// the definition.
    pub(crate) fn is_whiteout(&self) -> bool {
        overlay::is_whiteout(&self.0)
    }
}

/// Which contents a file holds, without reading them: the entry it is, its size
/// and its change time.
///
/// Any write to a file moves its change time, which nothing but the kernel's
/// clock sets, and another file in its place is another entry. Two files of one
/// size written within one tick of the file system's clock, the second at the
/// inode the first freed, read as one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FileVersion {
    /// The file.
    id: EntryId,
    /// How many bytes it holds.
    size: i64,
    /// Its change time in seconds and nanoseconds, each widened to one type,
    /// since their own types differ by architecture.
    changed: (i128, i128),
}

impl FileVersion {
    /// The version of the open `file`.
    pub(super) fn of_open(file: &File) -> io::Result<FileVersion> {
        Ok(FileVersion::of(&rustix::fs::fstat(file)?))
    }

    /// The version of the file `stat` describes.
    pub(super) fn of(stat: &Stat) -> FileVersion {
        FileVersion {
            id: EntryId::of(stat),
            size: stat.st_size,
            changed: (i128::from(stat.st_ctime), i128::from(stat.st_ctime_nsec)),
        }
    }
}

/// Which entry of the host's file systems one is, by its device and its inode
/// number on it: what tells an entry apart from anything that has taken its
/// name since.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct EntryId {
    /// The device.
    dev: u64,
    /// The inode number.
    ino: u64,
}

impl EntryId {
    /// The entry `stat` describes.
    pub(super) fn of(stat: &Stat) -> EntryId {
        EntryId {
            dev: stat.st_dev,
            ino: stat.st_ino,
        }
    }

    /// The entry `statx` describes.
    pub(super) fn of_statx(statx: &Statx) -> EntryId {
        EntryId {
            dev: rustix::fs::makedev(statx.stx_dev_major, statx.stx_dev_minor),
            ino: statx.stx_ino,
        }
    }

    /// The device it is on.
    pub(super) fn device(self) -> u64 {
        self.dev
    }

    /// Its inode number there.
    pub(crate) fn inode(self) -> u64 {
        self.ino
    }
}
