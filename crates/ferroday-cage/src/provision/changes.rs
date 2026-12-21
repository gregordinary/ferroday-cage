//! What a run wrote through an overlay, read from its upper as a list of
//! changes against its lowers.
//!
//! An overlay keeps the lowers as they were and records every write in the
//! upper: a new or changed entry whole, a deletion as a whiteout, a directory
//! that replaced what the lowers held as an opaque one. [`ChangeSet::read`]
//! turns that record back into what changed, path by path, by asking the
//! lowers what each path held before the run.
//!
//! The upper is written by the command a sandbox confined, so the reader
//! treats it as a tree nothing vouches for. It is walked by descriptor, each
//! name resolved against the directory that holds it and never through a
//! symbolic link, as [`CopyIn`](super::CopyIn) walks a source. The lowers are
//! descended the same way, in step with the upper.

mod apply;
mod entry;
mod fork;
mod git;
mod places;
mod protect;
mod read;
mod reference;

pub use apply::{Apply, ApplyRefusal, ApplyRefusalReason, ApplyReport};
pub use protect::Protected;

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use rustix::fs::{FileType, Stat};

/// What a run wrote through an overlay: each path its upper changed, against
/// what the overlay's lowers held there.
///
/// Read from an [`Overlay`] with [`read`](Self::read). The list holds one
/// [`Change`] per path the merged view shows differently from the lowers
/// alone, sorted by path:
///
/// - **added**: no lower shows an entry at the path;
/// - **modified**: a lower shows an entry of the same type, and the run's
///   differs from it in content, mode, owner, or extended attributes, each of
///   which the change names;
/// - **removed**: the run deleted what a lower shows. A removed directory is
///   one change, its contents with it;
/// - **replaced**: the entry's type changed, a file become a directory, a
///   directory a symbolic link, or a named pipe a socket.
///
/// An entry beneath an added or replaced directory is a change of its own,
/// added. A directory the overlay copied up only because something beneath it
/// changed is not a change, nor is a file rewritten with the bytes it had, nor
/// a change of times alone: the merged view shows each as the lowers do.
///
/// # What is compared
///
/// Content is a file's bytes, compared only where the sizes match, a symbolic
/// link's target, and a device's number. The mode is the permission and set-id bits. The
/// owner is the uid and gid as the host stores them. The extended attributes
/// are compared without those the host assigns rather than the tree carries,
/// which include the overlay's own bookkeeping: an attribute a command named
/// `user.overlay.` is one the overlay keeps under another name, and is never a
/// difference.
///
/// # What the reader refuses
///
/// No overlay this library mounts records a renamed directory as a redirect, a
/// change of metadata alone as a metadata-only copy, or a deletion as anything
/// but a character device numbered 0:0: it mounts with `userxattr`, under which
/// the kernel creates none of them. A layer holding one came from elsewhere, and
/// the reader would read it otherwise than the kernel does, so
/// [`read`](Self::read) refuses it with [`ProvisionError::EntryRefused`],
/// naming the entry and the record.
///
/// # What the reader cannot read
///
/// The run can leave an entry the caller cannot read, such as a file of mode
/// `000`. Such an entry is listed with what the reader could learn, and
/// [`Change::is_readable`] says it is incomplete: a file's content compared as
/// differing, a directory's entries unlisted. A directory nested so deeply
/// that a path beneath it could pass 8 KiB is listed so too: the list holds
/// each change's path, and a nest's paths together grow with the square of its
/// depth, so the bound holds what one entry costs the reader.
///
/// # When to read it
///
/// The list is what the upper holds when it is read. Reading an upper while a
/// sandbox has its overlay mounted is sound, so the changes of a session can be
/// read between its commands; while a command is writing, they are the changes
/// of a tree in motion.
///
/// [`Remove::overlay_upper`](super::Remove::overlay_upper) discards a change
/// set, with the upper and the work directory beside it.
///
/// # Example
///
/// ```no_run
/// use ferroday_cage::Overlay;
/// use ferroday_cage::provision::ChangeSet;
///
/// # fn main() -> Result<(), ferroday_cage::provision::ProvisionError> {
/// let overlay = Overlay::new()
///     .lower("/home/user/project")
///     .upper("/home/user/.cache/runs/1/upper");
/// for change in ChangeSet::read(&overlay)?.changes() {
///     println!("{:?} {}", change.kind(), change.path().display());
/// }
/// # Ok(())
/// # }
/// ```
///
/// [`Overlay`]: crate::Overlay
/// [`ProvisionError::EntryRefused`]: crate::provision::error::ProvisionError::EntryRefused
#[derive(Debug, Clone)]
pub struct ChangeSet {
    upper: PathBuf,
    lowers: Vec<PathBuf>,
    changes: Vec<Change>,
    /// When the run the changes are of began, where that is known: the
    /// default reference an apply holds the target's changes to. The upper's
    /// birth time, where its filesystem records one, or for an upper a fork
    /// made, the reference of the change set it was forked from, which the
    /// fork recorded on it.
    born: Option<SystemTime>,
}

impl ChangeSet {
    /// The changes, sorted by path.
    pub fn changes(&self) -> &[Change] {
        &self.changes
    }

    /// Whether the run changed nothing the merged view shows.
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    /// The upper the changes were read from, as the overlay named it.
    pub fn get_upper(&self) -> &Path {
        &self.upper
    }

    /// The lowers the changes were read against, base first, as the overlay
    /// named them.
    pub fn get_lowers(&self) -> &[PathBuf] {
        &self.lowers
    }
}

/// One path a run changed, as a [`ChangeSet`] lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    path: PathBuf,
    /// The types of the entries the lowers held and the merged view holds now.
    /// [`EntryKind`] gives several types one name, and a change from one of
    /// those to another is a replacement as any other is.
    before: Option<FileType>,
    now: Option<FileType>,
    size: Option<u64>,
    differs: Differs,
    readable: bool,
    /// The upper's entry as the reader found it, for an entry the merged view
    /// holds now: what an apply holds the upper to, so it writes what was
    /// read and not what a run went on to write.
    upper: Option<UpperEntry>,
    /// The target of the symbolic link the merged view holds now, as the reader
    /// read it: what an apply judges, and writes, while the upper still holds
    /// the link it was read from.
    link: Option<Vec<u8>>,
}

/// An upper entry as the reader found it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UpperEntry {
    /// Its device and inode, which tell two names of one file apart from two
    /// files.
    dev: u64,
    ino: u64,
    /// Its link count.
    nlink: u64,
    /// Its permission and set-id bits.
    mode: u32,
    /// Its change time, seconds and nanoseconds, which any write to it moves.
    ctime: (i64, i64),
}

impl UpperEntry {
    fn of(stat: &Stat) -> UpperEntry {
        // `st_nlink` is 32 bits on some architectures and 64 on others, so the
        // conversion is a widening on one and the identity on the other. `allow`
        // rather than `expect`, for the reason the export's link count gives.
        #[allow(clippy::useless_conversion)]
        let nlink = u64::from(stat.st_nlink);
        UpperEntry {
            dev: stat.st_dev,
            ino: stat.st_ino,
            nlink,
            mode: stat.st_mode & 0o7777,
            ctime: (stat.st_ctime, stat.st_ctime_nsec as i64),
        }
    }

    /// Whether `stat` is still this entry, unchanged since it was read.
    fn holds(&self, stat: &Stat) -> bool {
        let now = UpperEntry::of(stat);
        (now.dev, now.ino, now.ctime) == (self.dev, self.ino, self.ctime)
    }
}

impl Change {
    /// Where the change is, relative to the top of the overlay: `src/main.rs`
    /// for a file the overlay shows at `src/main.rs` beneath its target.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// What kind of change it is.
    pub fn kind(&self) -> ChangeKind {
        match (self.before, self.now) {
            (None, _) => ChangeKind::Added,
            (_, None) => ChangeKind::Removed,
            (Some(before), Some(now)) if before == now => ChangeKind::Modified,
            (Some(_), Some(_)) => ChangeKind::Replaced,
        }
    }

    /// What the lowers held at the path, or `None` for an added entry.
    pub fn before(&self) -> Option<EntryKind> {
        self.before.map(EntryKind::of)
    }

    /// What the merged view holds at the path now, or `None` for a removed
    /// entry.
    pub fn now(&self) -> Option<EntryKind> {
        self.now.map(EntryKind::of)
    }

    /// The size of the file the merged view holds now, or `None` where it holds
    /// no file. A sparse file's size is its length, holes included.
    pub fn size(&self) -> Option<u64> {
        self.size
    }

    /// Whether a modified entry's content differs: a file's bytes, a symbolic
    /// link's target, or a device's number. `false` for every other kind of
    /// change.
    pub fn content_differs(&self) -> bool {
        self.differs.content
    }

    /// Whether a modified entry's permission or set-id bits differ.
    pub fn mode_differs(&self) -> bool {
        self.differs.mode
    }

    /// Whether a modified entry's uid or gid differs.
    pub fn owner_differs(&self) -> bool {
        self.differs.owner
    }

    /// Whether a modified entry's extended attributes differ, those the host
    /// assigns left out.
    pub fn attributes_differ(&self) -> bool {
        self.differs.attributes
    }

    /// Whether the reader read everything the change rests on.
    ///
    /// `false` where the run left something the caller cannot read: a file
    /// whose content is then counted as differing, a directory whose entries
    /// are not listed, or attributes not compared. A directory nested past
    /// what the reader lists has its entries unlisted too; see [What the
    /// reader cannot read](ChangeSet#what-the-reader-cannot-read).
    pub fn is_readable(&self) -> bool {
        self.readable
    }

    /// The target of the symbolic link the merged view holds now, as the
    /// reader read it, or `None` where it holds no link.
    pub(super) fn link(&self) -> Option<&[u8]> {
        self.link.as_deref()
    }
}

/// The kind of a [`Change`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ChangeKind {
    /// No lower shows an entry at the path.
    Added,
    /// A lower shows an entry of the same type, and the run's differs from it.
    Modified,
    /// The run deleted what a lower shows.
    Removed,
    /// The entry's type changed.
    Replaced,
}

/// The type of an entry a [`Change`] names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EntryKind {
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// A symbolic link.
    Symlink,
    /// A named pipe, a socket, or a device. A [`Replaced`](ChangeKind::Replaced)
    /// change from one of them to another has this on both sides.
    Other,
}

impl EntryKind {
    /// The kind of an entry of type `kind`.
    fn of(kind: FileType) -> EntryKind {
        match kind {
            FileType::RegularFile => EntryKind::File,
            FileType::Directory => EntryKind::Directory,
            FileType::Symlink => EntryKind::Symlink,
            _ => EntryKind::Other,
        }
    }
}

/// The type of the entry `stat` describes.
fn file_type(stat: &Stat) -> FileType {
    FileType::from_raw_mode(stat.st_mode)
}

/// What a modified entry differs from the lowers' in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Differs {
    content: bool,
    mode: bool,
    owner: bool,
    attributes: bool,
}

impl Differs {
    fn any(&self) -> bool {
        self.content || self.mode || self.owner || self.attributes
    }
}
