//! The package cache: where a run's downloads land, how they arrive there, and
//! how they are read back.
//!
//! Every archive layer keeps what it downloads in a directory that may outlive
//! the run and may be shared with other runs: the `cache_dir` a caller names on
//! the layer's builder, or a sibling of the tree being built
//! ([`PackageCache`]). What is in such a directory is bytes on a disk this crate
//! does not own, so every layer keeps one discipline over it, and this module is
//! that discipline stated once.
//!
//! # Filling it
//!
//! [`download`] fetches one entry from the first of a list of mirrors that
//! serves it, and [`prefetch`] fetches several at once where the transport can.
//! Both stream the body into a [`Staged`] file beside the entry, so nothing is
//! ever held whole in memory and nothing incomplete is ever visible at the
//! entry's name. A staging file a killed run left behind is removed the next
//! time the cache is [created](create). The body is held to the size the entry may hold, where one is
//! known, as it arrives. Once it is complete, the caller's own check reads it
//! back through the descriptor that wrote it, and only a body the check accepts
//! is published by the rename. Nothing unverified is ever at an entry's name,
//! so another run reading the cache never meets bytes this one has not checked.
//!
//! The check is the layer's, and is the same one a cache hit goes through: a
//! digest against the index for a `.deb` or a stage3, the control identity and
//! the package's own fields for an `.apk`, the signed Manifest and the identity
//! inside for a binary package. Whichever produced a file, a download or an
//! earlier run, one check decides whether it is the package.
//!
//! # Reading it back
//!
//! [`open_entry`] opens what the cache holds at a name without following a
//! symbolic link there and without waiting on a named pipe, and refuses anything
//! that is not a regular file. An entry held below directories of the cache's
//! own has that chain made by `create_within`, which refuses a link at any
//! directory of it, so a link planted at one is refused rather than followed out
//! of the cache too. A cache is a tree that is not fully trusted, so
//! its entries are opened as [`Rooted`] opens any such tree's files.
//!
//! An entry is checked by every step that reads it, since a descriptor held for
//! each from the check to the last read would be one a package. In a cache the
//! caller named, that is the whole check again. A cache the run made for itself
//! holds only what the run put there: it is made afresh, and no other user can
//! reach into it. There a step that opens an entry again asks whether the file
//! is still the one the run checked ([`Checked`]), and checks it whole only
//! where it is not.
//!
//! # Failing
//!
//! A download fails in one of four ways, which [`Failure`] keeps apart: the
//! mirror could not serve it, the check refused what arrived, the run was
//! cancelled, or a host operation on the cache failed. Only the first advances
//! a walk over mirrors. The last is [`ProvisionError::Io`] whichever layer asked,
//! as is a cache directory that cannot be created ([`PackageCache::beside`]): neither is about
//! a format, so neither is a layer's error.

use std::cell::Cell;
use std::convert::Infallible;
use std::fs::{self, File};
use std::io::{self, BufWriter, Seek, Write};
use std::path::{Path, PathBuf};

use super::containment;
use super::error::ProvisionError;
use super::fetch::Watch;
use super::removal::Remove;
use super::rooted::Rooted;
use super::staging::{DERIVED_CACHES, Staged};
use super::status::FileVersion;
use super::{Failover, Fetch, FetchError, FetchJob, FetchRequest, LimitedWriter, walk_mirrors};

/// The directory a run downloads its packages into, and whether the run owns it.
///
/// A caller that names a cache directory owns it: it survives the run, which is
/// the whole point of naming one. A run that names none downloads into a derived
/// sibling of the tree it is building, and that directory is the run's own: made
/// by the run, in place of whatever held its name, and readable by the calling
/// user alone.
///
/// A derived cache is removed when the value is dropped rather than at the end
/// of the successful path, so a failure disposes of it exactly as a success
/// does. Every `?` between creating the cache and finishing the bootstrap would
/// otherwise leave a base system's worth of packages beside a rootfs that was
/// never published. A run killed outright drops nothing, so the next
/// publication of the destination, and a [`remove`](super::remove) of it,
/// clear what it left, finding it by its suffix, which is one of
/// [`DERIVED_CACHES`].
pub(crate) struct PackageCache {
    path: PathBuf,
    owned: bool,
}

impl PackageCache {
    /// The cache for a run building `tree`, created: the caller's, or a
    /// sibling of the tree named after it with `suffix`.
    ///
    /// A sibling, not a child: an extracted package's entries land under the
    /// tree, so a cache beneath it could be overwritten before it is read, but a
    /// sibling is out of the extraction's contained reach.
    ///
    /// The suffix is the layer's, so two provisioners building one destination
    /// do not each dispose of the other's downloads.
    ///
    /// The caller's cache is created where it is missing, as [`create`] does.
    /// The run's own is made afresh: whatever holds its name is removed
    /// without following it, and a directory is made in its place with
    /// `create_dir`, which refuses a name taken again meanwhile, at
    /// [`OWN_MODE`]. The name is a predictable one beside the tree, so a
    /// directory already there could be anyone's: another user's, made where
    /// the tree's parent lets anyone make one, and writable by them, would
    /// otherwise hold the run's verified packages between their check and the
    /// package manager's read. A leftover the calling user cannot remove,
    /// such as another user's in a sticky directory, fails the run.
    ///
    /// # Errors
    ///
    /// Returns [`ProvisionError::Io`] naming the directory.
    pub(crate) fn beside(
        tree: &Path,
        cache_dir: Option<&Path>,
        suffix: &str,
    ) -> Result<PackageCache, ProvisionError> {
        match cache_dir {
            Some(dir) => {
                create(dir)?;
                Ok(PackageCache {
                    path: dir.to_path_buf(),
                    owned: false,
                })
            }
            None => {
                debug_assert!(
                    DERIVED_CACHES.contains(&suffix),
                    "a killed run's {suffix} is left for good unless the roster names it",
                );
                let path = PackageCache::derived(tree, suffix);
                create_own(&path)?;
                Ok(PackageCache { path, owned: true })
            }
        }
    }

    /// The directory a run building `tree` derives for itself, and removes,
    /// when the caller names none: the sibling of the tree named after it with
    /// `suffix`.
    ///
    /// Composed from the tree's parent and its final component, as an overlay
    /// upper's work directory is (`mechanism::overlay_work_dir`), rather than by
    /// appending to the path as it was spelled: `/srv/upper/` names the tree
    /// `/srv/upper`, and appending would derive `/srv/upper/.fcage-debs`, a
    /// directory inside it. A tree spelled with no final component, such as
    /// `.`, is named by its canonical path. The root directory has no sibling,
    /// and its cache is the root followed by the suffix.
    ///
    /// Answered on its own so a caller can tell whether a directory it was
    /// handed is that one, which the run would remove as its own; see
    /// `is_derived`, which asks it of the directory rather than of a spelling.
    pub(crate) fn derived(tree: &Path, suffix: &str) -> PathBuf {
        let sibling = |tree: &Path| {
            let (parent, name) = (tree.parent()?, tree.file_name()?);
            let mut name = name.to_os_string();
            name.push(suffix);
            Some(parent.join(name))
        };
        sibling(tree)
            .or_else(|| fs::canonicalize(tree).ok().as_deref().and_then(sibling))
            .unwrap_or_else(|| {
                let mut inside = tree.as_os_str().to_os_string();
                inside.push(suffix);
                PathBuf::from(inside)
            })
    }

    /// Whether `dir` is the directory [`derived`](Self::derived) names for
    /// `tree`, the one a run would remove as its own.
    ///
    /// Asked of the directories rather than of their spellings, by device and
    /// inode: `./root.fcage-debs` and `root.fcage-debs` name one directory, as
    /// does a path through a symbolic link, and a comparison of the paths calls
    /// them two. A run that took a caller's cache for a directory of its own
    /// would remove it. Where either does not exist they are not one directory.
    ///
    /// For a run that copies out of a caller's cache into one of its own.
    pub(crate) fn is_derived(tree: &Path, suffix: &str, dir: &Path) -> bool {
        use std::os::unix::fs::MetadataExt as _;
        match (
            fs::metadata(PackageCache::derived(tree, suffix)),
            fs::metadata(dir),
        ) {
            (Ok(own), Ok(dir)) => own.dev() == dir.dev() && own.ino() == dir.ino(),
            _ => false,
        }
    }

    /// The directory itself, to download into and to read back from.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Where the check of one entry of the cache is recorded, for an entry the
    /// run goes on to read again; `None` for a cache the caller named, whose
    /// entries are checked whole each time.
    pub(crate) fn checked(&self) -> Option<Checked> {
        self.owned.then(Checked::default)
    }
}

/// The file a run checked and published as an entry of a cache it made for
/// itself, by its version: its device, inode, size and change time.
///
/// It stands in for the check in such a cache alone ([`PackageCache::checked`]).
/// The run made the directory, in place of whatever held its name, and at a mode
/// that lets no other user into it, so nothing but this user's own processes can
/// write or replace what is there; and a write to the file, or another file at
/// its name, is another version, which is checked whole. In a directory others
/// can write, a version would say nothing of who wrote the file it describes.
#[derive(Debug, Default)]
pub(crate) struct Checked(Cell<Option<FileVersion>>);

impl Checked {
    /// Records `file` as the one checked. One the kernel cannot describe is
    /// recorded as none, and is checked again when it is read again.
    fn note(&self, file: &File) {
        self.0.set(version(file));
    }

    /// The record of `file` as checked, for a test of what reads one again.
    #[cfg(test)]
    pub(crate) fn of(file: &File) -> Checked {
        let checked = Checked::default();
        checked.note(file);
        checked
    }

    /// Whether `file`, the entry opened again, is the one that was checked,
    /// unwritten since.
    pub(crate) fn is(&self, file: &File) -> bool {
        self.0
            .get()
            .is_some_and(|checked| version(file) == Some(checked))
    }
}

/// The version of the open `file`, or `None` where the kernel cannot say.
fn version(file: &File) -> Option<FileVersion> {
    FileVersion::of_open(file).ok()
}

impl Drop for PackageCache {
    fn drop(&mut self) {
        if self.owned {
            // Best effort, as a drop must be. The cache holds what the run
            // downloaded, all of it the calling user's own.
            let _ = remove_own(&self.path);
        }
    }
}

/// The mode the run's own cache is made at: the calling user's alone, whatever
/// the umask or a set-group-ID parent would give a directory made without one.
const OWN_MODE: u32 = 0o700;

/// Removes the run's own cache at `path`, or whatever else is there.
///
/// Everything in one is the calling user's, and nothing published it, so there
/// is no publication lock beside it to take or to remove.
fn remove_own(path: &Path) -> Result<(), ProvisionError> {
    Remove::new(path)
        .identity_map(crate::IdentityMap::Single)
        .remove_lock(false)
        .run()
}

/// Makes the run's own cache at `path`, in place of whatever holds the name;
/// see [`PackageCache::beside`].
fn create_own(path: &Path) -> Result<(), ProvisionError> {
    use std::os::unix::fs::DirBuilderExt as _;

    // Removed as what it is: a link is removed as a link, never followed.
    remove_own(path)?;
    fs::DirBuilder::new()
        .mode(OWN_MODE)
        .create(path)
        .map_err(ProvisionError::at("creating the package cache", path))
}

/// Creates the cache directory `path`, and any directory above it that is
/// missing, and sweeps it of the staging files nothing is writing: a cache
/// the caller named, which the caller keeps.
///
/// A run killed outright leaves the download it was writing as a hidden
/// staging file beside the entry, and the next run to use the cache is the one
/// that can tell it is nobody's: [`Staged::sweep`].
///
/// # Errors
///
/// Returns [`ProvisionError::Io`] naming the directory. A cache that cannot be
/// created is a host failure whichever layer's cache it is.
fn create(path: &Path) -> Result<(), ProvisionError> {
    create_dir(path).map_err(ProvisionError::at("creating the package cache", path))
}

/// [`create`], for a caller that names the failure in its own error: a layer
/// that writes into the cache before any download makes it.
pub(crate) fn create_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    Staged::sweep(path);
    Ok(())
}

/// The mode a directory [`create_within`] makes is left at, stated rather than
/// left to the umask, as a tree's own directories are.
const DIR_MODE: u32 = 0o755;

/// Creates the directory `dir` below the package cache `cache`, and every
/// directory between them that is missing, refusing a symbolic link at any of
/// them; and sweeps `dir` as [`create`] sweeps a cache. The cache itself is
/// created where it is missing, as [`create`] creates it.
///
/// For an entry a cache holds below directories of its own: a Gentoo binary
/// package, under the binhost's path. The cache is the caller's, and may be
/// reached through a link. Nothing below it is, so a link at a directory of
/// the chain fails the call, rather than being followed out of the cache by
/// the download into it and the read back out of it. The chain is resolved
/// from a descriptor of the cache, with every link refused, and `dir` is
/// returned as that resolution found it, an `O_PATH` descriptor for an
/// [`Entry::dir`]: a link a co-tenant of a shared cache puts on the chain once
/// it is made then redirects nothing the entry's download and read do there.
///
/// # Errors
///
/// Returns [`ProvisionError::Io`] naming `dir`: for a link in the chain,
/// `ELOOP`, and for a `dir` that is not below `cache`, `EINVAL`.
pub(crate) fn create_within(
    cache: &Path,
    dir: &Path,
) -> Result<std::os::fd::OwnedFd, ProvisionError> {
    use std::os::fd::AsFd as _;
    use std::os::unix::ffi::OsStrExt as _;

    use rustix::io::Errno;

    let fail = |err: io::Error| ProvisionError::io("creating the package cache", dir, err);
    let components = dir
        .strip_prefix(cache)
        .ok()
        .and_then(|below| {
            crate::path::tree_components(
                below.as_os_str().as_bytes(),
                crate::path::LeadingSlash::Refused,
            )
            .ok()
        })
        .ok_or_else(|| fail(Errno::INVAL.into()))?;
    fs::create_dir_all(cache).map_err(ProvisionError::at("creating the package cache", cache))?;
    let root = containment::hold_top(cache).map_err(fail)?;
    let held =
        containment::create_dirs_unlinked(root.as_fd(), &components, DIR_MODE).map_err(fail)?;
    Staged::sweep_in(held.as_fd());
    Ok(held)
}

/// Opens the cache entry at `path` for reading.
///
/// The entry is looked at before it is opened, without following it, and only
/// a regular file is opened: a symbolic link planted at the name is refused
/// rather than followed out of the cache, and a named pipe, which an ordinary
/// open would wait on until something opened its other end, is refused without
/// being opened at all. The open is [`Rooted::reader`]'s, with the cache
/// directory as the tree, so this is the same answer every host-side read of a
/// tree that is not fully trusted gets.
///
/// # Errors
///
/// An entry that is absent is [`io::ErrorKind::NotFound`]; anything that is not
/// a regular file, or that was replaced between the look and the open, is
/// refused with an error naming it.
pub(crate) fn open_entry(path: &Path) -> io::Result<File> {
    let Some(name) = path.file_name() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} names no cache entry", path.display()),
        ));
    };
    Rooted::open(crate::path::parent_of(path))?.reader(name)
}

/// Opens the cache entry at `path` as [`open_entry`] does, and refuses one
/// that anyone but the calling user, or root, could rewrite in place.
///
/// For an entry read twice through one descriptor: once to verify it, and
/// once to lay its files down or to hand it on. The descriptor holds the file
/// against a rename over its name, which is how a download is published, but
/// not against a write into it. The file's owner, and anyone its mode lets
/// write it, could change its bytes between the two passes, after the check
/// and before the read that trusts it. A cache the caller names may be shared,
/// so an entry there is read only where its owner is the calling user or root
/// and its mode lets neither its group nor others write it. One refused here
/// is downloaded again by the cache pass, and published as a file of the run's
/// own, which [`Staged`] never makes writable by others.
///
/// # Errors
///
/// What [`open_entry`] answers, and [`io::ErrorKind::PermissionDenied`] for an
/// entry another user could write.
pub(crate) fn open_own_entry(path: &Path) -> io::Result<File> {
    own_only(open_entry(path)?, path)
}

/// `file`, the entry at `path` just opened, where no user but the calling one,
/// or root, could rewrite it; see [`open_own_entry`].
fn own_only(file: File, path: &Path) -> io::Result<File> {
    use std::os::unix::fs::MetadataExt as _;

    let meta = file.metadata()?;
    let owner = meta.uid();
    let own = owner == rustix::process::geteuid().as_raw() || owner == 0;
    if !own || meta.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} can be written by a user other than this one, so it is not read as a \
                 cache entry",
                path.display()
            ),
        ));
    }
    Ok(file)
}

impl Entry<'_> {
    /// Whether `file`, opened as the entry, is the one the run checked and
    /// published there ([`Checked`]), and so needs no other check.
    pub(crate) fn is_checked(&self, file: &File) -> bool {
        self.checked.is_some_and(|checked| checked.is(file))
    }

    /// Opens the entry as [`open_own_entry`] does, in the directory it holds
    /// where it holds one.
    pub(crate) fn open_own(&self) -> io::Result<File> {
        match self.dir {
            None => open_own_entry(self.path),
            Some(dir) => {
                let Some(name) = self.path.file_name() else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("{} names no cache entry", self.path.display()),
                    ));
                };
                let dir = rustix::io::fcntl_dupfd_cloexec(dir, 0)?;
                let file = Rooted::held(dir, crate::path::parent_of(self.path)).reader(name)?;
                own_only(file, self.path)
            }
        }
    }

    /// The staging file a download of the entry fills, beside it, in the
    /// directory it holds where it holds one.
    fn stage(&self) -> io::Result<(Staged, File)> {
        match self.dir {
            None => Staged::beside(self.path),
            Some(dir) => Staged::beside_in(rustix::io::fcntl_dupfd_cloexec(dir, 0)?, self.path),
        }
    }
}

/// Writes `bytes` to the cache entry at `path` as a run publishes one, at a
/// mode that lets no other user write it, for a test that seeds a cache:
/// [`open_own_entry`] refuses an entry written at a mode a group-writable umask
/// leaves.
#[cfg(test)]
pub(crate) fn seed(path: &Path, bytes: impl AsRef<[u8]>) {
    use std::os::unix::fs::PermissionsExt as _;

    fs::write(path, bytes).expect("the cache entry is writable");
    fs::set_permissions(path, fs::Permissions::from_mode(0o644))
        .expect("the cache entry's mode is settable");
}

/// A cache entry a download fills: where it is published, and the most its body
/// may hold.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Entry<'a> {
    /// The entry's path in the cache.
    pub(crate) path: &'a Path,
    /// The directory the entry is in, where the caller holds it: one it
    /// resolved without following a link, as [`create_within`] does, so the
    /// entry is staged, published and read there rather than wherever its
    /// path leads once a link is put on it. `None` where the path is resolved
    /// at each step.
    pub(crate) dir: Option<std::os::fd::BorrowedFd<'a>>,
    /// The size a verified source stated for the body, or the layer's own
    /// ceiling for it; `None` where nothing bounds it but the transport.
    ///
    /// It travels with the request, so a transport that honours it refuses an
    /// oversized framing before reading a byte, and it bounds the sink, because
    /// a transport of the caller's is free to ignore the request and the sink is
    /// the one place the bound cannot be ignored.
    pub(crate) size: Option<u64>,
    /// Where the file a download publishes is recorded as checked, for an entry
    /// that is read again ([`PackageCache::checked`]).
    pub(crate) checked: Option<&'a Checked>,
}

/// Why a download did not publish its entry.
#[derive(Debug)]
pub(crate) enum Failure<E> {
    /// The mirror could not serve the body. The one failure a walk over
    /// mirrors advances past, where [`FetchError::is_failover`] says so.
    Fetch(FetchError),
    /// The body arrived and the layer's check refused it.
    Refused(E),
    /// The run was cancelled while the download was under way.
    Cancelled,
    /// A host operation on the cache failed: staging the body, writing it,
    /// reading it back, or publishing it.
    Io(ProvisionError),
}

impl<E> Failover for Failure<E> {
    /// Only a transport failure the transport calls the mirror's state. A body
    /// that arrived and was refused, a cancellation, and a failure on this
    /// host's own disk are each the same whichever mirror is asked next.
    fn is_failover(&self) -> bool {
        matches!(self, Failure::Fetch(err) if err.is_failover())
    }
}

impl<E> From<ProvisionError> for Failure<E> {
    /// A failure of the host's own.
    fn from(err: ProvisionError) -> Failure<E> {
        Failure::Io(err)
    }
}

impl Failure<Infallible> {
    /// The failure of a step no check of the layer's runs in, as one of a
    /// download that has a check.
    fn unrefused<E>(self) -> Failure<E> {
        match self {
            Failure::Fetch(err) => Failure::Fetch(err),
            Failure::Refused(never) => match never {},
            Failure::Cancelled => Failure::Cancelled,
            Failure::Io(err) => Failure::Io(err),
        }
    }
}

impl<E: From<FetchError>> Failure<E> {
    /// The failure as the provisioning error a caller is shown, `wrap`
    /// surfacing the layer's own.
    ///
    /// A cancellation is the run's own outcome, and a host failure on the
    /// cache is the shared [`ProvisionError::Io`]; the other two are the
    /// layer's, a transport failure included, since a layer reports the mirror
    /// it was walking in its own terms.
    pub(crate) fn into_provision(self, wrap: impl FnOnce(E) -> ProvisionError) -> ProvisionError {
        match self {
            Failure::Fetch(err) => wrap(E::from(err)),
            Failure::Refused(err) => wrap(err),
            Failure::Cancelled => ProvisionError::Cancelled,
            Failure::Io(err) => err,
        }
    }
}

/// How large a buffer a body is written through.
///
/// A transport writes whatever its own reads deliver, which for a socket is
/// often a few kilobytes at a time; this turns those into fewer, larger writes
/// to the staging file.
const WRITE_BUFFER: usize = 64 * 1024;

/// The sink a body is written into: held to its size, then the staging file's
/// failures recorded, then buffered onto the staging file.
type Sink<'f> = LimitedWriter<Recording<BufWriter<&'f mut File>>>;

/// The sink a body is written into: buffered onto the staging file, keeping the
/// first failure the file reports, and failing the write that would carry it
/// past `size`.
fn sink(file: &mut File, size: Option<u64>) -> Sink<'_> {
    LimitedWriter::new(
        Recording {
            inner: BufWriter::with_capacity(WRITE_BUFFER, file),
            failed: None,
        },
        size.unwrap_or(u64::MAX),
    )
}

/// The staging file's writer, keeping the first failure it reports.
///
/// A body's writes run inside the transport, which meets a failure to write the
/// staging file as one more write failure and reports it as its own. That is a
/// [`FetchError`], which a walk over mirrors advances past: a full disk would be
/// asked of every mirror in turn, each downloading as much as fits, and the
/// failure reported would blame the last of them. What the disk said is
/// therefore recorded here, as it happens, for the reason [`Stoppable`]
/// records a cancellation, and reported as the host failure it is.
///
/// It sits beneath the [`LimitedWriter`], which refuses a body past its size
/// before the bytes reach here. That refusal is of what the mirror sent, and
/// stays a [`FetchError`].
struct Recording<W> {
    inner: W,
    /// The first failure the writer beneath reported.
    failed: Option<io::Error>,
}

impl<W> Recording<W> {
    /// Keeps `err` as the file's failure, if it is the first, and answers the
    /// copy the transport is handed in its place.
    ///
    /// `Interrupted` is not kept. It asks for the write to be made again, which
    /// `write_all` and `io::copy` do, so it is not a failure of the file.
    fn record(&mut self, err: io::Error) -> io::Error {
        if err.kind() == io::ErrorKind::Interrupted {
            return err;
        }
        let copy = match err.raw_os_error() {
            Some(code) => io::Error::from_raw_os_error(code),
            None => io::Error::new(err.kind(), err.to_string()),
        };
        self.failed.get_or_insert(err);
        copy
    }
}

impl<W: Write> Write for Recording<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf).map_err(|err| self.record(err))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush().map_err(|err| self.record(err))
    }
}

/// What the staging file made of a body once the transport has finished with
/// it: the first write the file refused while the body arrived, or, for a body
/// that `arrived` whole, the outcome of writing what is still buffered.
///
/// The buffered tail is discarded rather than written where the file has
/// already refused a write, or where the body did not arrive. Neither is
/// published, and the staging file goes with it.
fn finish(sink: Sink<'_>, arrived: bool) -> io::Result<()> {
    let Recording { inner, failed } = sink.into_inner();
    match failed {
        Some(failed) => {
            drop(inner.into_parts());
            Err(failed)
        }
        None if arrived => flush(inner),
        None => {
            drop(inner.into_parts());
            Ok(())
        }
    }
}

/// A request for `url`, stating `size` where one is known.
fn request(url: &str, size: Option<u64>) -> FetchRequest<'_> {
    let request = FetchRequest::new(url);
    match size {
        Some(size) => request.sized(size),
        None => request,
    }
}

/// Writes what is still buffered, reporting a failure the buffer's own `Drop`
/// would swallow.
///
/// A body whose tail never reached the disk would otherwise be checked as a
/// short file and refused as the wrong package: an authenticity answer to a
/// local write failure, which is the wrong thing to tell a caller and the wrong
/// thing for them to act on.
fn flush(buffered: BufWriter<&mut File>) -> io::Result<()> {
    buffered
        .into_inner()
        .map(|_| ())
        .map_err(io::IntoInnerError::into_error)
}

/// A sink that stops accepting bytes once the run has been cancelled.
///
/// A download is where a run spends its time, and a stage3 is a single file of
/// several hundred megabytes, so a check made only between mirrors or between
/// packages would answer a caller who asked to stop once the whole body had
/// arrived. Asking on every write is what stops one part way.
///
/// The stop is recorded here rather than read back out of the [`io::Error`] the
/// transport returns: a [`Fetch`] implementation is a caller's own and may
/// report a failed write however it likes, and a stop is something this crate
/// knows first-hand. So is a failure of the staging file, which [`Recording`]
/// keeps the same way.
struct Stoppable<'a, S> {
    inner: S,
    cancelled: &'a mut dyn FnMut() -> bool,
    stopped: bool,
}

impl<S: Write> Write for Stoppable<'_, S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if (self.cancelled)() {
            self.stopped = true;
            // Not `Interrupted`, which `io::copy` and `write_all` retry: a
            // cancellation is the one write failure that must not be retried.
            return Err(io::Error::other("the run was cancelled"));
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Downloads `entry` from the first of `mirrors` that serves it, publishing
/// what `verify` accepts.
///
/// `url_of` composes each mirror's URL for the entry. A mirror that
/// [could not serve it](FetchError::is_failover) advances the walk, and the last
/// such failure is reported once none is left; `unserved` supplies the failure
/// for a list with no mirror in it. Nothing else advances the walk: a body that
/// arrives and is refused, by `verify` or for running past the entry's size, was
/// answered for by the URL that was asked for, and asking elsewhere would hide
/// that.
///
/// `watch` is asked at every mirror and on every write of the body, so a
/// cancelled run stops part way through it, and the partial body goes with the
/// staging file. It hears each URL as it is fetched.
///
/// `verify` is the layer's check, handed the complete body rewound to its
/// start, with the URL it came from and the watch. What it returns is what the
/// call returns once the entry is published: the descriptor it read through,
/// typically, so the caller reads on from the bytes that were checked rather
/// than opening the name again. That holds against another download renaming
/// a file over the name; the staging file is the run's own, made at a mode
/// that lets nobody else write it, so nothing else writes into it.
///
/// # Errors
///
/// Returns [`Failure`] for whichever step failed. On every failure the staging
/// file is removed and the entry is left as it was.
pub(crate) fn download<M, T, E, W: Watch + ?Sized>(
    fetcher: &mut dyn Fetch,
    mirrors: &[M],
    url_of: impl Fn(&M) -> String,
    entry: Entry<'_>,
    watch: &mut W,
    mut verify: impl FnMut(File, &str, &mut W) -> Result<T, E>,
    unserved: impl FnOnce() -> FetchError,
) -> Result<T, Failure<E>> {
    walk_mirrors(
        mirrors,
        |mirror| {
            if watch.cancelled() {
                return Err(Failure::Cancelled);
            }
            let url = url_of(mirror);
            watch.fetching(&url);
            fetch(fetcher, &url, entry, watch, |file, watch| {
                verify(file, &url, watch)
            })
        },
        || Failure::Fetch(unserved()),
    )
}

/// Downloads one URL into `entry`, publishing what `verify` accepts.
fn fetch<T, E, W: Watch + ?Sized>(
    fetcher: &mut dyn Fetch,
    url: &str,
    entry: Entry<'_>,
    watch: &mut W,
    verify: impl FnOnce(File, &mut W) -> Result<T, E>,
) -> Result<T, Failure<E>> {
    let mut arriving = Arriving::new(entry)?;
    arriving
        .receive(fetcher, url, &mut || watch.cancelled())
        .map_err(Failure::unrefused)?;
    arriving.publish(|file| verify(file, watch))
}

/// An entry being downloaded, and the staging file its body fills.
///
/// What a walk and a batch do with one alike, apart from the layer's check and
/// watch, so that none of it is compiled again for each layer.
struct Arriving<'a> {
    entry: Entry<'a>,
    staged: Staged,
    file: File,
}

impl<'a> Arriving<'a> {
    /// Stages a download of `entry`.
    fn new(entry: Entry<'a>) -> Result<Arriving<'a>, ProvisionError> {
        let (staged, file) = entry
            .stage()
            .map_err(ProvisionError::at("staging a download of", entry.path))?;
        Ok(Arriving {
            entry,
            staged,
            file,
        })
    }

    /// Fetches `url` into the staging file, asking `cancelled` on every write
    /// of the body.
    fn receive(
        &mut self,
        fetcher: &mut dyn Fetch,
        url: &str,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), Failure<Infallible>> {
        let size = self.entry.size;
        let (fetched, overlong, stopped, written) = {
            let mut body = Stoppable {
                inner: sink(&mut self.file, size),
                cancelled,
                stopped: false,
            };
            let fetched = fetcher.fetch(&request(url, size), &mut body);
            let overlong = body.inner.refused(url);
            let written = finish(body.inner, fetched.is_ok());
            (fetched, overlong, body.stopped, written)
        };

        // A stopped write reaches the transport as a write failure, which is
        // what the sink has to answer it with. What it means is the run's own
        // outcome, and reporting it as a transport failure would send a walk to
        // the next mirror to do the same thing again.
        if stopped {
            return Err(Failure::Cancelled);
        }
        // The same holds for a write the staging file refused, which comes back
        // from the transport as the transport's failure: it is this host's
        // disk, and the next mirror would meet it too. So it is answered before
        // the transport's outcome is.
        written.map_err(|err| self.unwritten(err))?;
        overlong.and(fetched).map_err(Failure::Fetch)
    }

    /// The failure `err` of a write of the body the staging file refused.
    fn unwritten(&self, err: io::Error) -> ProvisionError {
        ProvisionError::io("writing a download to", self.staged.path(), err)
    }

    /// Hands the complete body to `verify`, from its start, and publishes it
    /// where `verify` accepts it, answering what that made of it. A body it
    /// refuses goes with the staging file.
    fn publish<T, E>(mut self, verify: impl FnOnce(File) -> Result<T, E>) -> Result<T, Failure<E>> {
        self.file.rewind().map_err(ProvisionError::at(
            "reading back a download at",
            self.staged.path(),
        ))?;
        let checked = self
            .entry
            .checked
            .and_then(|checked| Some((checked, self.file.try_clone().ok()?)));
        let verified = verify(self.file).map_err(Failure::Refused)?;
        self.staged.publish().map_err(ProvisionError::at(
            "publishing a download at",
            self.entry.path,
        ))?;
        // After the rename, which moves the file's change time.
        if let Some((checked, file)) = checked {
            checked.note(&file);
        }
        Ok(verified)
    }
}

/// Fetches the bodies of `batch` at once, each into its staging file of
/// `arriving`, answering whether each arrived whole and reached the disk.
///
/// A write a staging file refused is this host's disk rather than the job's
/// mirror, so the walk would meet it at its first mirror. The batch fails for
/// the first of them rather than leaving each job to find that out, and every
/// staging file of the batch goes unpublished.
fn receive_batch(
    fetcher: &mut dyn Fetch,
    batch: &[Job<'_>],
    arriving: &mut [Arriving<'_>],
) -> Result<Vec<bool>, ProvisionError> {
    let mut sinks: Vec<Sink<'_>> = arriving
        .iter_mut()
        .map(|arriving| sink(&mut arriving.file, arriving.entry.size))
        .collect();
    let outcomes = {
        let mut fetching: Vec<FetchJob<'_>> = sinks
            .iter_mut()
            .zip(batch)
            .map(|(sink, job)| FetchJob::new(request(&job.url, job.entry.size), sink))
            .collect();
        fetcher.fetch_all(&mut fetching)
    };
    // A job past the outcomes a transport answered with did not arrive.
    let mut arrived = vec![false; batch.len()];
    let mut refused = None;
    for (at, (sink, outcome)) in sinks.into_iter().zip(outcomes).enumerate() {
        // Asked of the sink as well as of the outcome, as the walk asks it: a
        // transport of the caller's may answer a body its size refused as one
        // that arrived. Such a job is left to the walk, which reports it as
        // the body past its size it is rather than as one `verify` refuses.
        let whole = outcome.is_ok() && sink.refused(&batch[at].url).is_ok();
        match finish(sink, whole) {
            Ok(()) => arrived[at] = whole,
            Err(err) => {
                refused.get_or_insert((at, err));
            }
        }
    }
    match refused {
        Some((at, err)) => Err(arriving[at].unwritten(err)),
        None => Ok(arrived),
    }
}

/// How many downloads one batch asks for.
///
/// Each job holds its staging file open for as long as the batch runs, through
/// three descriptors: the one its body is written through, the one its lock is
/// held on, and the one of the directory it is in ([`Staged`]). So this is a
/// bound on descriptors, at three times its value, and at four where the caller
/// holds each entry's directory for the batch, rather than on the transport,
/// which decides for itself how many of a batch to have in flight. It is also
/// the granularity a cancelled run stops at within a batch's downloads, which
/// is the reason it is not larger.
pub(crate) const BATCH: usize = 16;

/// One download of a batch: the URL to fetch, and the entry it fills.
#[derive(Debug)]
pub(crate) struct Job<'a> {
    /// The URL, on the first mirror that would be asked for the entry.
    pub(crate) url: String,
    /// The entry the body fills.
    pub(crate) entry: Entry<'a>,
}

/// Fills the cache with `jobs`, [`BATCH`] at a time, through
/// [`Fetch::fetch_all`], publishing each body `verify` accepts.
///
/// Answers, per job and in order, what `verify` made of it, or `None` where the
/// job did not arrive. That does not fail the call: this is an optimization
/// over [`download`] and nothing more, and a job it does not deliver is the
/// walk's, which has every mirror rather than the first. What is published is
/// exactly what the walk would have published, a body that arrived complete
/// within its size and that `verify` accepted; `verify` is handed it rewound,
/// with the job's index.
///
/// A body that arrived and that `verify` refuses ends the call, once the rest
/// of its batch is checked and what verified is published. The walk would ask
/// the same mirror for it first, and a refusal is not a failure it advances
/// past, so leaving the job to the walk would only download the body again to
/// refuse it again.
///
/// A host operation on the cache that fails ends the call instead: creating a
/// job's staging file, writing it, reading it back, or publishing it. Each is
/// this host's disk, the same whichever mirror the walk asks, so leaving the
/// job to the walk would only meet the failure again there. A full disk would
/// download as much of every job as fits and fail anyway, and a staging file
/// the host cannot create would be reported against a package rather than as
/// what it is.
///
/// `watch` hears each URL as its job is staged, and is asked before each batch.
/// It is not asked while a batch's bodies arrive: a transport that fetches
/// several at once writes each body from a thread of its own, and a watch is a
/// layer's observer, which only the thread that called into the provisioner
/// may ask. A cancelled run therefore stops at a batch boundary, which
/// [`BATCH`] bounds, and a body that arrived is still checked before it is
/// published.
///
/// # Errors
///
/// Returns [`Failure::Cancelled`] where the run was cancelled before a batch.
/// Returns [`Failure::Refused`] with the first refusal of the batch a body was
/// refused in. Returns [`Failure::Io`] where a job's staging file refused a write, once the
/// batch it was in has finished, and nothing of that batch is published; and
/// where a job's staging file could not be created, read back, or published, as
/// it fails.
pub(crate) fn prefetch<T, E, W: Watch + ?Sized>(
    fetcher: &mut dyn Fetch,
    jobs: &[Job<'_>],
    watch: &mut W,
    mut verify: impl FnMut(usize, File) -> Result<T, E>,
) -> Result<Vec<Option<T>>, Failure<E>> {
    let mut verified = Vec::with_capacity(jobs.len());
    for batch in jobs.chunks(BATCH) {
        if watch.cancelled() {
            return Err(Failure::Cancelled);
        }
        let mut arriving = Vec::with_capacity(batch.len());
        for job in batch {
            watch.fetching(&job.url);
            arriving.push(Arriving::new(job.entry)?);
        }
        let arrived = receive_batch(fetcher, batch, &mut arriving)?;

        // A job that did not arrive, or that its check refuses, drops its
        // staging file here, unpublished.
        let first = verified.len();
        let mut refusal = None;
        for (at, (arriving, arrived)) in arriving.into_iter().zip(arrived).enumerate() {
            let checked = match arrived {
                true => arriving.publish(|file| verify(first + at, file)),
                false => {
                    verified.push(None);
                    continue;
                }
            };
            verified.push(match checked {
                Ok(checked) => Some(checked),
                Err(Failure::Refused(err)) => {
                    refusal.get_or_insert(err);
                    None
                }
                Err(err) => return Err(err),
            });
        }
        if let Some(refusal) = refusal {
            return Err(Failure::Refused(refusal));
        }
    }
    Ok(verified)
}

/// A package a run acquires through the cache: what it is called, the entry it
/// fills, and the mirrors that serve it, the first asked first.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Package<'a> {
    /// Its name, for the announcement of its download.
    pub(crate) name: &'a str,
    /// The entry it fills.
    pub(crate) entry: Entry<'a>,
    /// The mirrors that serve it.
    pub(crate) mirrors: &'a [String],
}

/// Acquires every one of `packages` into the cache, answering what `check`
/// made of each, in order.
///
/// Four steps, the same for every layer that downloads packages one entry
/// apiece:
///
/// 1. The cache pass, before anything is fetched. An entry `check` accepts is
///    the package; one that is absent, unreadable, not a regular file, cut
///    short, or altered is a download waiting to happen rather than a refusal,
///    and the download replaces it by renaming over it.
/// 2. The announcement, through `announce`, of each package still missing, by
///    its position among them and their count. It is made over what is
///    actually being fetched, once the cache has been asked about every
///    package: a position among all the packages would count the ones already
///    cached, and show a fetch of three packages as reaching nine of ten. It
///    precedes the batch, because the batch fetches several at once, which is
///    the shape a fetch event has throughout this crate.
/// 3. A [batch](prefetch) from each missing package's first mirror, which is
///    the one the walk would ask first too.
/// 4. A [walk](download) over every mirror for each package the batch did not
///    deliver. The walk asks `watch` at each mirror and on every write of the
///    body, so a cancelled run stops within one package's worth of bytes, and
///    what has been published by then is complete and checked.
///
/// `url_of` composes the URL of the package at an index on a mirror. `check`
/// is the layer's own, the one a cache hit and a download both go through,
/// handed the package's index, its file from the start, and what names the
/// bytes in a refusal: the URL they arrived from, or the entry's path for a
/// cache hit.
///
/// What `check` made of a package is held until the last of them is acquired,
/// so it holds no descriptor: a closure of a thousand packages, which a desktop
/// or a phone image reaches, is past the soft limit of 1024 open files a process
/// commonly starts with. A layer that goes on to read a package opens its entry
/// again, and checks it again then, through the descriptor it reads, unless it
/// is the file checked here in a cache of the run's own ([`Checked`]).
///
/// # Errors
///
/// Returns [`Failure`] for a package whose download `check` refused, for the
/// first package no mirror served, for a cancellation, and for a host failure
/// on the cache.
pub(crate) fn acquire<T, E, W: Watch + ?Sized>(
    fetcher: &mut dyn Fetch,
    packages: &[Package<'_>],
    watch: &mut W,
    announce: impl Fn(&mut W, &str, usize, usize),
    url_of: impl Fn(usize, &str) -> String,
    mut check: impl FnMut(usize, File, &str) -> Result<T, E>,
) -> Result<Vec<T>, Failure<E>> {
    let mut held: Vec<Option<T>> = Vec::with_capacity(packages.len());
    let mut missing = Vec::new();
    for (at, package) in packages.iter().enumerate() {
        if watch.cancelled() {
            return Err(Failure::Cancelled);
        }
        let path = package.entry.path;
        let cached = package
            .entry
            .open_own()
            .ok()
            .and_then(|file| check(at, file, &path.display().to_string()).ok());
        if cached.is_none() {
            missing.push(at);
        }
        held.push(cached);
    }

    for (position, &at) in missing.iter().enumerate() {
        announce(watch, packages[at].name, position + 1, missing.len());
    }

    let (batched, jobs): (Vec<usize>, Vec<Job<'_>>) = missing
        .iter()
        .filter_map(|&at| {
            let package = &packages[at];
            let mirror = package.mirrors.first()?;
            let job = Job {
                url: url_of(at, mirror),
                entry: package.entry,
            };
            Some((at, job))
        })
        .unzip();
    let delivered = prefetch(fetcher, &jobs, watch, |job, file| {
        check(batched[job], file, &jobs[job].url)
    })?;
    for (at, delivered) in batched.into_iter().zip(delivered) {
        if delivered.is_some() {
            held[at] = delivered;
        }
    }

    for at in missing {
        if held[at].is_some() {
            continue;
        }
        let package = &packages[at];
        let acquired = download(
            fetcher,
            package.mirrors,
            |mirror| url_of(at, mirror),
            package.entry,
            watch,
            |file, url, _| check(at, file, url),
            || super::fetch::no_mirror(package.name),
        )?;
        held[at] = Some(acquired);
    }

    Ok(held
        .into_iter()
        .map(|held| held.expect("the cache, the batch or the walk acquired every package"))
        .collect())
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;
    use crate::provision::fetch::fixture::{Uniform, Watching};

    /// A transport serving one body for every URL but one naming `missing`.
    fn serving(body: &[u8]) -> Uniform {
        let mut fetcher = Uniform::new(body);
        fetcher.chunk = usize::MAX;
        fetcher.missing = Some("missing");
        fetcher
    }

    /// A check that accepts a body equal to `want`, handing back its bytes.
    fn holding(want: &[u8]) -> impl FnMut(File, &str, &mut Watching) -> Result<Vec<u8>, String> {
        let want = want.to_vec();
        move |mut file, _url, _watch| {
            let mut held = Vec::new();
            file.read_to_end(&mut held).map_err(|err| err.to_string())?;
            if held == want {
                Ok(held)
            } else {
                Err("not the package".to_string())
            }
        }
    }

    fn mirrors() -> Vec<String> {
        vec![
            "http://missing.example".to_string(),
            "http://serves.example".to_string(),
        ]
    }

    /// Two mirrors that both serve the entry, so a walk that reaches the second
    /// shows it advanced past the first.
    fn serving_mirrors() -> Vec<String> {
        vec![
            "http://first.example".to_string(),
            "http://second.example".to_string(),
        ]
    }

    fn unserved() -> FetchError {
        FetchError::not_found("the entry")
    }

    #[test]
    fn a_download_publishes_only_what_its_check_accepts() {
        // The body is written to a staging file as it arrives and checked
        // through that file's descriptor, so nothing unverified is ever visible
        // at the entry: the rename is what puts it there, and it follows the
        // check.
        let dir = Scratch::new("cache-verified");
        let path = dir.join("package");
        let entry = Entry {
            path: &path,
            dir: None,
            size: None,
            checked: None,
        };

        let mut fetcher = serving(b"not what the archive recorded");
        let refused = download(
            &mut fetcher,
            &mirrors(),
            |mirror| format!("{mirror}/package"),
            entry,
            &mut Watching::patient(),
            holding(b"the recorded bytes"),
            unserved,
        )
        .expect_err("a body the check refuses is not published");
        assert!(matches!(refused, Failure::Refused(_)), "{refused:?}");
        assert!(
            ferroday_cage_testkit::scratch::entries(&dir).is_empty(),
            "left behind: {:?}",
            ferroday_cage_testkit::scratch::entries(&dir)
        );
        // The first mirror did not serve it and the second served the wrong
        // bytes; the walk advanced past the first and stopped at the second.
        assert_eq!(
            fetcher.asked(),
            [
                "http://missing.example/package",
                "http://serves.example/package"
            ],
        );

        let mut watch = Watching::patient();
        let held = download(
            &mut serving(b"the recorded bytes"),
            &mirrors(),
            |mirror| format!("{mirror}/package"),
            entry,
            &mut watch,
            holding(b"the recorded bytes"),
            unserved,
        )
        .expect("a body the check accepts is published");
        assert_eq!(held, b"the recorded bytes");
        assert_eq!(fs::read(&path).unwrap(), b"the recorded bytes");
        assert_eq!(ferroday_cage_testkit::scratch::entries(&dir), ["package"]);
        assert_eq!(
            watch.fetched,
            [
                "http://missing.example/package",
                "http://serves.example/package"
            ],
        );
    }

    #[test]
    fn a_download_stops_at_the_size_its_entry_may_hold() {
        // The size travels with the request, and a transport is free to ignore
        // it, so it bounds the sink as well: a body past it is refused as it
        // arrives, as a transport failure, and the disk it would have filled is
        // never written.
        let dir = Scratch::new("cache-capped");
        let path = dir.join("package");
        let body = [b'x'; 4096];
        let mut fetcher = serving(&body);
        let err = download(
            &mut fetcher,
            &serving_mirrors(),
            |mirror| format!("{mirror}/package"),
            Entry {
                path: &path,
                dir: None,
                size: Some(16),
                checked: None,
            },
            &mut Watching::patient(),
            holding(&body),
            unserved,
        )
        .expect_err("a body over the size is refused");
        assert!(
            matches!(&err, Failure::Fetch(FetchError::Io { .. })),
            "{err:?}"
        );
        // A body past its size is what that mirror served, as one `verify`
        // refuses is, so the walk ends there.
        assert!(!err.is_failover(), "{err:?}");
        assert_eq!(fetcher.asked().len(), 1, "{:?}", fetcher.asked());
        assert!(
            ferroday_cage_testkit::scratch::entries(&dir).is_empty(),
            "left behind: {:?}",
            ferroday_cage_testkit::scratch::entries(&dir)
        );

        // At the size exactly, it is accepted.
        download(
            &mut serving(&body),
            &["http://serves.example".to_string()],
            |mirror| format!("{mirror}/package"),
            Entry {
                path: &path,
                dir: None,
                size: Some(body.len() as u64),
                checked: None,
            },
            &mut Watching::patient(),
            holding(&body),
            unserved,
        )
        .expect("a body at its size is published");
    }

    #[test]
    fn a_cancelled_download_stops_part_way_through_the_body() {
        // The watch is asked at the mirror and on every write, so a run
        // cancelled while the body arrives stops there rather than once all of
        // it has, and leaves neither the partial body nor an entry.
        let dir = Scratch::new("cache-cancelled");
        let path = dir.join("package");
        let mut fetcher = serving(&[b'x'; 64 * 1024]);
        fetcher.chunk = 512;
        // The mirror boundary, and three writes.
        let mut watch = Watching::stopping_after(4);
        let err = download(
            &mut fetcher,
            &["http://serves.example".to_string()],
            |mirror| format!("{mirror}/package"),
            Entry {
                path: &path,
                dir: None,
                size: None,
                checked: None,
            },
            &mut watch,
            holding(b""),
            unserved,
        )
        .expect_err("the run was cancelled");
        assert!(matches!(err, Failure::Cancelled), "{err:?}");
        assert_eq!(watch.asked, 5, "the body itself asked, and stopped at once");
        assert!(
            ferroday_cage_testkit::scratch::entries(&dir).is_empty(),
            "left behind: {:?}",
            ferroday_cage_testkit::scratch::entries(&dir)
        );
    }

    /// The marker the file-size test's child process finds its cache by.
    const FILE_SIZE_LIMITED: &str = "FERRODAY_CAGE_TEST_CACHE_FILE_SIZE";

    /// The file size the child process is limited to, well under one write
    /// buffer, so the staging file refuses a write part way through a body.
    const FILE_SIZE_LIMIT: u64 = 4096;

    #[test]
    fn a_staging_file_that_refuses_a_write_is_a_host_failure() {
        // The body's writes run inside the transport, which reports a write the
        // disk refused as its own failure. Read that way, a full disk sends the
        // walk to every mirror in turn and blames the last. The refusal here is
        // the kernel's own: the child process runs under a file-size limit, a
        // real write failure that, unlike a full disk, a test can arrange
        // without a filesystem of its own. The limit is the child's, so no
        // other test's writes are held to it.
        if let Some(dir) = std::env::var_os(FILE_SIZE_LIMITED) {
            let limit = rustix::process::Rlimit {
                current: Some(FILE_SIZE_LIMIT),
                maximum: Some(FILE_SIZE_LIMIT),
            };
            rustix::process::setrlimit(rustix::process::Resource::Fsize, limit)
                .expect("the file-size limit lowers");
            refused_writes_stop_the_download(Path::new(&dir));
            fs::write(Path::new(&dir).join("done"), b"").expect("the marker is written");
            return;
        }

        let dir = Scratch::new("cache-refused-write");
        // The child's output goes to pipes, which the limit does not cover. An
        // inherited standard output may be a file already past it, and the
        // harness's own report would then fail to be written.
        // A write past the limit raises `SIGXFSZ`, which ends the process by
        // default; ignored, the write fails with `EFBIG` instead.
        let child = ferroday_cage_testkit::process::run_bounded(
            ferroday_cage_testkit::process::rerun_ignoring(
                &ferroday_cage_testkit::test_name!(
                    a_staging_file_that_refuses_a_write_is_a_host_failure
                ),
                rustix::process::Signal::XFSZ,
            )
            .env(FILE_SIZE_LIMITED, dir.path()),
            std::time::Duration::from_secs(60),
        );
        assert!(
            child.status.success(),
            "the child process failed: {}\n{}{}",
            child.status,
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr),
        );
        // A child that matched no test would succeed having asserted nothing.
        assert_eq!(
            ferroday_cage_testkit::scratch::entries(&dir),
            ["done"],
            "the child ran the test"
        );
    }

    /// The child's half of the file-size test, in a cache under `dir`.
    fn refused_writes_stop_the_download(dir: &Path) {
        // Several write buffers' worth, in pieces, so the staging file is
        // written while the body is still arriving rather than only once it
        // has.
        let body = vec![b'x'; 4 * WRITE_BUFFER];
        let file_too_large = Some(rustix::io::Errno::FBIG.raw_os_error());

        let path = dir.join("package");
        let mut fetcher = serving(&body);
        fetcher.chunk = 4096;
        let err = download(
            &mut fetcher,
            &serving_mirrors(),
            |mirror| format!("{mirror}/package"),
            Entry {
                path: &path,
                dir: None,
                size: None,
                checked: None,
            },
            &mut Watching::patient(),
            holding(&body),
            unserved,
        )
        .expect_err("the staging file refuses the body");
        let Failure::Io(ProvisionError::Io { source, .. }) = &err else {
            panic!("a refused write is a host failure: {err:?}");
        };
        assert_eq!(source.raw_os_error(), file_too_large, "{source}");
        assert_eq!(
            fetcher.asked(),
            ["http://first.example/package"],
            "the walk stops at the first mirror",
        );
        assert!(
            ferroday_cage_testkit::scratch::entries(dir).is_empty(),
            "left: {:?}",
            ferroday_cage_testkit::scratch::entries(dir)
        );

        // A batch stops at the same failure rather than leaving each job to
        // the walk, which would meet it again.
        let paths = [dir.join("one"), dir.join("two")];
        let jobs: Vec<Job<'_>> = paths
            .iter()
            .map(|path| Job {
                url: "http://first.example/package".to_string(),
                entry: Entry {
                    path,
                    dir: None,
                    size: None,
                    checked: None,
                },
            })
            .collect();
        let mut fetcher = serving(&body);
        fetcher.chunk = 4096;
        let outcome = prefetch(&mut fetcher, &jobs, &mut Watching::patient(), |_, _| {
            Ok::<(), ()>(())
        });
        let Err(Failure::Io(ProvisionError::Io { source, .. })) = &outcome else {
            panic!("a refused write ends the batch: {outcome:?}");
        };
        assert_eq!(source.raw_os_error(), file_too_large, "{source}");
        assert!(
            ferroday_cage_testkit::scratch::entries(dir).is_empty(),
            "left: {:?}",
            ferroday_cage_testkit::scratch::entries(dir)
        );
    }

    #[test]
    fn a_body_past_its_size_is_left_to_the_walk_whatever_the_transport_answers() {
        // A transport of the caller's may answer a write its sink refused as a
        // body that arrived. The sink is asked whether it refused one, so the
        // job is not handed to the check as a body that fails it: the walk
        // reports it as the body past its size it is.
        struct Swallowing;
        impl Fetch for Swallowing {
            fn fetch(
                &mut self,
                _request: &FetchRequest<'_>,
                sink: &mut dyn Write,
            ) -> Result<(), FetchError> {
                let _ = sink.write_all(&[b'x'; 4096]);
                Ok(())
            }
        }

        let dir = Scratch::new("cache-batch-swallowed");
        let path = dir.join("package");
        let entry = Entry {
            path: &path,
            dir: None,
            size: Some(16),
            checked: None,
        };
        let jobs = [Job {
            url: "http://mirror.example/package".to_string(),
            entry,
        }];
        let mut checked = 0;
        let verified = prefetch(&mut Swallowing, &jobs, &mut Watching::patient(), |_, _| {
            checked += 1;
            Err::<(), _>("the body is not the one recorded")
        })
        .unwrap_or_else(|outcome| panic!("left to the walk: {outcome:?}"));
        assert_eq!(verified, [None]);
        assert_eq!(checked, 0, "nothing arrived to check");
        assert!(ferroday_cage_testkit::scratch::entries(&dir).is_empty());

        let err = download(
            &mut Swallowing,
            &["http://mirror.example".to_string()],
            |mirror| format!("{mirror}/package"),
            entry,
            &mut Watching::patient(),
            |_, _, _| Err::<(), _>("the body is not the one recorded"),
            unserved,
        )
        .expect_err("the walk refuses it");
        assert!(
            matches!(&err, Failure::Fetch(FetchError::Io { .. })),
            "refused as the body past its size: {err:?}"
        );
    }

    #[test]
    fn a_batch_publishes_what_verified_and_ends_at_a_refusal() {
        // A job that does not arrive is left for the walk. One that arrives and
        // is refused ends the call once its batch is checked: the walk would
        // fetch the same body from the same mirror and refuse it again. Nothing
        // of either is published or left staged, and no later batch is fetched.
        let dir = Scratch::new("cache-batch");
        let names: Vec<String> = ["good", "refused", "missing"]
            .into_iter()
            .map(str::to_string)
            .chain((3..=BATCH).map(|at| format!("later-{at}")))
            .collect();
        let paths: Vec<PathBuf> = names.iter().map(|name| dir.join(name)).collect();
        let jobs: Vec<Job<'_>> = names
            .iter()
            .zip(&paths)
            .map(|(name, path)| Job {
                url: format!("http://mirror.example/{name}"),
                entry: Entry {
                    path,
                    dir: None,
                    size: None,
                    checked: None,
                },
            })
            .collect();
        let check = |at: usize, mut file: File| {
            let mut held = String::new();
            file.read_to_string(&mut held)
                .map_err(|err| err.to_string())?;
            if names[at] == "refused" {
                return Err("refused".to_string());
            }
            Ok((at, held))
        };

        // Without the refused job, what did not arrive is left for the walk.
        let unrefused = [&jobs[0], &jobs[2]].map(|job| Job {
            url: job.url.clone(),
            entry: job.entry,
        });
        let verified = prefetch(
            &mut serving(b"a body"),
            &unrefused,
            &mut Watching::patient(),
            |at, file| check([0, 2][at], file),
        )
        .unwrap_or_else(|_| panic!("nothing ended the batch"));
        assert_eq!(verified, [Some((0, "a body".to_string())), None]);
        assert_eq!(ferroday_cage_testkit::scratch::entries(&dir), ["good"]);
        fs::remove_file(&paths[0]).unwrap();

        let mut fetcher = serving(b"a body");
        let mut watch = Watching::patient();
        let refused = prefetch(&mut fetcher, &jobs, &mut watch, check);
        assert!(
            matches!(&refused, Err(Failure::Refused(reason)) if reason == "refused"),
            "{refused:?}"
        );
        let mut expected: Vec<&str> = names[..BATCH]
            .iter()
            .map(String::as_str)
            .filter(|name| !["refused", "missing"].contains(name))
            .collect();
        expected.sort_unstable();
        assert_eq!(
            ferroday_cage_testkit::scratch::entries(&dir),
            expected,
            "what verified in the batch is published"
        );
        assert_eq!(
            fetcher.asked().len(),
            BATCH,
            "the later batch was not fetched"
        );
        assert_eq!(watch.fetched.len(), BATCH);
    }

    #[test]
    fn a_batch_reports_a_staging_file_it_cannot_create() {
        // The host's failure rather than the job's: the walk would meet it at
        // its first mirror, so the batch reports it rather than leaving the job
        // to be reported against a package.
        let dir = Scratch::new("cache-batch-unstaged");
        let staged = dir.join("staged");
        let unstaged = dir.join("absent/package");
        let jobs: Vec<Job<'_>> = [&staged, &unstaged]
            .into_iter()
            .map(|path| Job {
                url: "http://mirror.example/package".to_string(),
                entry: Entry {
                    path,
                    dir: None,
                    size: None,
                    checked: None,
                },
            })
            .collect();
        let mut fetcher = serving(b"a body");
        let outcome = prefetch(&mut fetcher, &jobs, &mut Watching::patient(), |_, _| {
            Ok::<(), ()>(())
        });
        let Err(Failure::Io(ProvisionError::Io { path, source, .. })) = &outcome else {
            panic!("a staging file that cannot be created ends the batch: {outcome:?}");
        };
        assert_eq!(path, &unstaged);
        assert_eq!(source.kind(), io::ErrorKind::NotFound, "{source}");
        assert!(
            fetcher.asked().is_empty(),
            "nothing of the batch was fetched"
        );
        assert!(
            ferroday_cage_testkit::scratch::entries(&dir).is_empty(),
            "left: {:?}",
            ferroday_cage_testkit::scratch::entries(&dir)
        );
    }

    #[test]
    fn a_batch_stops_at_its_boundary_when_the_run_is_cancelled() {
        let dir = Scratch::new("cache-batch-cancelled");
        let path = dir.join("package");
        let jobs = [Job {
            url: "http://mirror.example/package".to_string(),
            entry: Entry {
                path: &path,
                dir: None,
                size: None,
                checked: None,
            },
        }];
        let mut fetcher = serving(b"a body");
        let mut watch = Watching::stopping_after(0);
        let outcome = prefetch(&mut fetcher, &jobs, &mut watch, |_, _| Ok::<(), ()>(()));
        assert!(matches!(outcome, Err(Failure::Cancelled)));
        assert!(fetcher.asked().is_empty(), "nothing was fetched");
        assert!(ferroday_cage_testkit::scratch::entries(&dir).is_empty());
    }

    #[test]
    fn a_package_is_acquired_in_the_directory_its_entry_holds() {
        // An entry that holds its directory is staged, published and read
        // there, the cache pass included: what its path leads to since is
        // another directory's.
        use std::os::fd::AsFd as _;

        let dir = Scratch::new("cache-acquire-held");
        let (named, moved) = (dir.join("named"), dir.join("moved"));
        fs::create_dir(&named).unwrap();
        seed(&named.join("cached"), b"a body");
        let held = containment::hold_top(&named).unwrap();
        fs::rename(&named, &moved).unwrap();
        fs::create_dir(&named).unwrap();
        seed(&named.join("cached"), b"planted");

        let mirrors = serving_mirrors();
        let paths = [named.join("cached"), named.join("absent")];
        let packages = paths.each_ref().map(|path| Package {
            name: "package",
            entry: Entry {
                path,
                dir: Some(held.as_fd()),
                size: None,
                checked: None,
            },
            mirrors: &mirrors,
        });
        let mut fetcher = serving(b"a body");
        let bodies = acquire(
            &mut fetcher,
            &packages,
            &mut Watching::patient(),
            |_, _, _, _| {},
            |at, mirror| format!("{mirror}/{at}"),
            |_, mut file, _| {
                let mut body = String::new();
                file.read_to_string(&mut body).unwrap();
                match body.as_str() {
                    "a body" => Ok(body),
                    other => Err(other.to_string()),
                }
            },
        )
        .expect("both packages are acquired");
        assert_eq!(bodies, ["a body", "a body"]);
        assert_eq!(
            fetcher.asked(),
            ["http://first.example/1"],
            "the entry the held directory has is the package, and is not fetched"
        );
        assert_eq!(fs::read(moved.join("absent")).unwrap(), b"a body");
        assert!(!named.join("absent").exists(), "published by its path");
    }

    #[test]
    fn an_entry_is_known_again_by_the_file_checked_in_a_cache_of_the_runs_own() {
        let dir = Scratch::new("cache-checked");
        let own = PackageCache::beside(&dir.join("tree"), None, ".fcage-debs").unwrap();
        let named = PackageCache::beside(&dir.join("tree"), Some(&dir), ".fcage-debs").unwrap();
        assert!(
            named.checked().is_none(),
            "a caller's cache keeps no record"
        );

        let checked = own.checked().expect("the run's own cache keeps one");
        let path = own.path().join("entry");
        let entry = Entry {
            path: &path,
            dir: None,
            size: None,
            checked: Some(&checked),
        };
        let fetched = |entry| {
            download(
                &mut serving(b"a body"),
                &mirrors(),
                String::clone,
                entry,
                &mut Watching::patient(),
                holding(b"a body"),
                unserved,
            )
            .expect("the download is published")
        };
        fetched(entry);
        assert!(entry.is_checked(&entry.open_own().unwrap()));

        // Written in place, and of the same length, once the file system's
        // clock has moved on.
        let written = version(&entry.open_own().unwrap());
        while version(&entry.open_own().unwrap()) == written {
            fs::write(&path, b"a b0dy").unwrap();
        }
        assert!(!entry.is_checked(&entry.open_own().unwrap()), "written");

        // Another file at the name, with the same contents.
        fetched(entry);
        assert!(entry.is_checked(&entry.open_own().unwrap()));
        seed(&dir.join("other"), b"a body");
        fs::rename(dir.join("other"), &path).unwrap();
        assert!(!entry.is_checked(&entry.open_own().unwrap()), "replaced");

        // A body the check refused is recorded as nothing.
        let refused = own.checked().unwrap();
        let entry = Entry {
            checked: Some(&refused),
            ..entry
        };
        download(
            &mut serving(b"another"),
            &mirrors(),
            String::clone,
            entry,
            &mut Watching::patient(),
            holding(b"a body"),
            unserved,
        )
        .expect_err("the check refuses the body");
        assert!(!entry.is_checked(&entry.open_own().unwrap()), "refused");
    }

    #[test]
    fn an_entry_read_twice_is_one_no_other_user_could_rewrite() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = Scratch::new("cache-own-entry");
        let file = dir.join("entry");
        fs::write(&file, b"cached").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        open_own_entry(&file).expect("the calling user's own entry opens");
        // Writable by its group, or by anyone, it could change between the
        // check and the read that trusts it.
        for mode in [0o664, 0o646] {
            fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
            let err = open_own_entry(&file).expect_err("another user could write it");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{mode:o}");
        }
        // The plain open, for a file read once, does not ask.
        open_entry(&file).expect("a regular file opens");
    }

    /// Set in the child [`a_staged_file_is_writable_by_its_owner_alone`]
    /// starts, naming the directory it stages a file in: the umask is the
    /// process's, so the child changes its own.
    const UMASK_LOOSENED: &str = "FERRODAY_CAGE_TEST_UMASK_LOOSENED";

    #[test]
    fn a_staged_file_is_writable_by_its_owner_alone() {
        use std::os::unix::fs::MetadataExt as _;

        if let Some(dir) = std::env::var_os(UMASK_LOOSENED) {
            // A group-writable umask, as a shared directory's users set.
            rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o002));
            let dest = Path::new(&dir).join("entry");
            let (staged, mut file) = Staged::beside(&dest).expect("a staging file is made");
            file.write_all(b"verified").unwrap();
            staged.publish().expect("it is published");
            return;
        }
        let dir = Scratch::new("cache-staged-mode");
        let child = ferroday_cage_testkit::process::run_bounded(
            ferroday_cage_testkit::process::rerun(&ferroday_cage_testkit::test_name!(
                a_staged_file_is_writable_by_its_owner_alone
            ))
            .env(UMASK_LOOSENED, dir.path()),
            std::time::Duration::from_secs(60),
        );
        assert!(
            child.status.success(),
            "the child process failed: {}\n{}{}",
            child.status,
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr),
        );
        // Neither the group nor others write it, whatever the umask let through.
        let published = fs::metadata(dir.join("entry")).expect("the child ran the test");
        assert_eq!(published.mode() & 0o777, 0o644);
    }

    #[test]
    fn an_entry_is_opened_only_when_it_is_a_regular_file() {
        let dir = Scratch::new("cache-open");
        let file = dir.join("file");
        fs::write(&file, b"cached").unwrap();
        let mut held = String::new();
        open_entry(&file)
            .expect("a regular file opens")
            .read_to_string(&mut held)
            .unwrap();
        assert_eq!(held, "cached");

        assert_eq!(
            open_entry(&dir.join("absent")).unwrap_err().kind(),
            io::ErrorKind::NotFound,
        );

        // A link planted at the name is refused rather than followed.
        let link = dir.join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let err = open_entry(&link).expect_err("a link is not an entry");
        assert!(err.to_string().contains("is not a regular file"), "{err}");

        // A named pipe is refused without being opened, so nothing waits on a
        // writer that never comes.
        let fifo = dir.join("fifo");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .expect("a named pipe can be made");
        let (done, waited) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(open_entry(&fifo).map(|_| ())));
        let outcome = waited
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the open returned rather than waiting on the pipe");
        let err = outcome.expect_err("a pipe is not an entry");
        assert!(err.to_string().contains("is not a regular file"), "{err}");
    }

    #[test]
    fn the_run_s_own_cache_is_made_afresh_and_the_caller_s_is_kept() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let dir = Scratch::new("cache-own");
        let tree = dir.join("tree");
        let own = PackageCache::derived(&tree, ".fcage-debs");
        // Another user's directory at the predictable name, open to anyone,
        // holding a package of theirs.
        fs::create_dir(&own).unwrap();
        fs::set_permissions(&own, fs::Permissions::from_mode(0o777)).unwrap();
        fs::write(own.join("planted.deb"), b"theirs").unwrap();
        {
            let cache =
                PackageCache::beside(&tree, None, ".fcage-debs").expect("the cache is made");
            assert_eq!(cache.path(), own);
            let made = fs::symlink_metadata(&own).unwrap();
            assert!(made.is_dir());
            assert_eq!(made.mode() & 0o777, OWN_MODE);
            assert_eq!(fs::read_dir(&own).unwrap().count(), 0);
        }
        assert!(!own.exists(), "the run's own cache goes with it");

        // A link at the name is removed as a link, never followed.
        let elsewhere = dir.join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::write(elsewhere.join("kept"), b"kept").unwrap();
        std::os::unix::fs::symlink(&elsewhere, &own).unwrap();
        let cache = PackageCache::beside(&tree, None, ".fcage-debs").expect("the cache is made");
        assert!(fs::symlink_metadata(cache.path()).unwrap().is_dir());
        assert_eq!(fs::read(elsewhere.join("kept")).unwrap(), b"kept");
        drop(cache);

        // A cache the caller names is created where it is missing, and its
        // contents are the caller's to keep, as is the directory.
        let named = dir.join("named/cache");
        let cache =
            PackageCache::beside(&tree, Some(&named), ".fcage-debs").expect("it is created");
        fs::write(named.join("kept.deb"), b"kept").unwrap();
        drop(cache);
        let cache = PackageCache::beside(&tree, Some(&named), ".fcage-debs").expect("it is kept");
        drop(cache);
        assert_eq!(fs::read(named.join("kept.deb")).unwrap(), b"kept");
        assert_eq!(
            fs::metadata(&named).unwrap().uid(),
            rustix::process::geteuid().as_raw()
        );
    }

    #[test]
    fn a_derived_cache_is_a_sibling_however_the_tree_is_spelled() {
        // A trailing slash names the same tree, and appending to the spelling
        // would put the cache inside it, where an extraction can reach it.
        for (tree, cache) in [
            ("/srv/upper", "/srv/upper.cache"),
            ("/srv/upper/", "/srv/upper.cache"),
            ("/srv/upper/.", "/srv/upper.cache"),
            ("upper/", "upper.cache"),
        ] {
            assert_eq!(
                PackageCache::derived(Path::new(tree), ".cache"),
                Path::new(cache),
                "{tree}"
            );
        }
        // A spelling with no final component is named by where it resolves.
        let dir = Scratch::new("cache-derived");
        std::fs::create_dir_all(dir.join("tree/sub")).unwrap();
        assert_eq!(
            PackageCache::derived(&dir.join("tree/sub/.."), ".cache"),
            fs::canonicalize(dir.path()).unwrap().join("tree.cache"),
        );
    }

    #[test]
    fn a_link_below_the_cache_is_refused_rather_than_followed() {
        // A binary package sits below the binhost's path in the cache. A link
        // planted at one of those directories would carry the download, and
        // the read back, out of the cache.
        let dir = Scratch::new("cache-within");
        let (cache, outside) = (dir.join("cache"), dir.join("outside"));
        std::fs::create_dir_all(&outside).unwrap();
        create_within(&cache, &cache.join("binhost/app-misc/hello")).expect("the chain is created");
        create_within(&cache, &cache.join("binhost/app-misc/hello"))
            .expect("a chain already there is taken as it stands");
        assert!(cache.join("binhost/app-misc/hello").is_dir());

        std::os::unix::fs::symlink(&outside, cache.join("binhost/sys-apps")).unwrap();
        let err = create_within(&cache, &cache.join("binhost/sys-apps/coreutils"))
            .expect_err("a link in the chain is refused");
        assert!(
            matches!(&err, ProvisionError::Io { source, .. }
                if source.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error())),
            "{err:?}"
        );
        assert_eq!(
            std::fs::read_dir(&outside).unwrap().count(),
            0,
            "the link was followed"
        );

        // A directory that is not below the cache is not one to create there.
        assert!(create_within(&cache, &outside.join("x")).is_err());
    }

    #[test]
    fn a_link_put_on_the_chain_once_it_is_made_redirects_nothing() {
        // A co-tenant of a shared cache can swap a directory of the chain for
        // a link after the chain is made. The entry's download and read go
        // through the directory the chain's creation held, so the link leads
        // nowhere either of them goes.
        use std::os::fd::AsFd as _;

        let dir = Scratch::new("cache-held");
        let (cache, outside) = (dir.join("cache"), dir.join("outside"));
        std::fs::create_dir_all(&outside).unwrap();
        let chain = cache.join("binhost/app-misc");
        let held = create_within(&cache, &chain.join("hello")).expect("the chain is created");
        std::fs::rename(&chain, cache.join("binhost/moved")).unwrap();
        std::os::unix::fs::symlink(&outside, &chain).unwrap();

        let path = chain.join("hello/hello-1.gpkg.tar");
        let entry = Entry {
            path: &path,
            dir: Some(held.as_fd()),
            size: None,
            checked: None,
        };
        let published = download(
            &mut serving(b"the recorded bytes"),
            &mirrors(),
            |mirror| format!("{mirror}/package"),
            entry,
            &mut Watching::patient(),
            holding(b"the recorded bytes"),
            unserved,
        )
        .expect("the download is published");
        assert_eq!(published, b"the recorded bytes");
        assert!(
            ferroday_cage_testkit::scratch::entries(&outside).is_empty(),
            "the download followed the link"
        );
        let moved = cache.join("binhost/moved/hello/hello-1.gpkg.tar");
        assert_eq!(fs::read(&moved).unwrap(), b"the recorded bytes");

        // An entry the link's target holds is not the one read.
        std::fs::create_dir(outside.join("hello")).unwrap();
        seed(&outside.join("hello/hello-1.gpkg.tar"), b"planted");
        let mut read = Vec::new();
        entry
            .open_own()
            .expect("the held entry is opened")
            .read_to_end(&mut read)
            .unwrap();
        assert_eq!(read, b"the recorded bytes");
    }
}
