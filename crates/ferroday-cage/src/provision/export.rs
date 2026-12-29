//! Ownership-preserving rootfs export: write a provisioned tree to a POSIX/pax
//! tar whose entries carry the ownership the rootfs intends.
//!
//! A range-mapped sandbox writes real ownership, so the finished tree holds
//! files stored on the host at offset subordinate ids: a file the rootfs means
//! as uid 42 is owned `100000 + 42`. A host-side `tar` would record the offset
//! id, and could not read the `security.*` xattrs a setcap'd binary carries at
//! all. [`export_tar`] instead re-enters the identity map the tree was built
//! under — the machinery [`provision::remove`](super::remove) already runs —
//! so a forked child reads every entry as root of the mapped namespace, where
//! the ids and xattrs are its own.
//!
//! The child ([`mechanism::export`](crate::mechanism)) does only the
//! privileged, in-map reads and streams a flat frame protocol to this module,
//! which runs in ordinary `std` context. Here the frames are reassembled into
//! paths, hardlinks are coalesced by `(device, inode)`, and the pax/ustar
//! archive is encoded — all the heap-bearing work the post-fork child cannot
//! do. A caller's [`Export::filter`] is consulted here for the same reason:
//! the child holds no path to offer one and could not call a caller's code
//! post-fork. This side answers the child instead, telling it to skip an
//! excluded subtree and a file whose data the archive does not hold, so
//! nothing crosses the stream that the archive leaves out. ferrotape encodes
//! each entry's headers, so that every tar reader reads them back alike.

mod encode;
mod frames;

use std::ffi::CString;
use std::io::{self, BufReader, BufWriter, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::{fmt, fs};

use super::error::ProvisionError;
use super::identity::{Translation, compose_child_map};
use super::{Delegate, containment};
use crate::failure::ErrorChain;
use crate::mechanism::bounds::DATA_BUF;
use crate::mechanism::{
    DATA_FAILED, ExportStep, FRAME_DIR, FRAME_END, FRAME_ERROR, FRAME_FILE, FRAME_LEAVE,
    FRAME_SYMLINK, REPLY_SEND, REPLY_SKIP, asks_for_file, kill_export, outcome, start_export,
};
use crate::{IdMapper, IdentityMap};
use encode::{EncodeError, Overflow, TarWriter};
use frames::{
    FrameError, Meta, Reported, read_array, read_error, read_meta, read_reported, read_symlink,
};

/// An ownership-preserving rootfs export, configured then written.
///
/// The archive is the range-map-correct equivalent of `tar -C rootfs .` run
/// inside the sandbox's user namespace: a file a subordinate-mapped bootstrap
/// chowned to a system id appears at that id, not the host subordinate id it is
/// stored as, and a setcap'd binary's `security.capability` xattr survives.
/// Regular files, directories, symlinks, and hardlinks are emitted, with their
/// mode, ownership, and modification time. Extended attributes are emitted for
/// everything but symlinks — ACLs and file capabilities included — since the
/// kernel confines a symlink's attributes to the `security` and `trusted`
/// namespaces, which an unprivileged export can neither read in full nor an
/// unprivileged extraction restore. Each is a `SCHILY.xattr.` pax record, its
/// name written as its bytes. An attribute no record writes so that every tar
/// reader reads it back alike refuses its entry: a name holding `=`, which ends
/// a record's keyword, or `%3D` or `%25`, which GNU tar decodes and other
/// readers do not, and an empty value, which some readers take for no attribute
/// at all. A POSIX access control list is also written as the text
/// a `SCHILY.acl.access` or `SCHILY.acl.default` record holds, its users and
/// groups by id, since that is the form `tar --acls` applies and it passes the
/// attribute's own record over. The attributes the host assigns rather than
/// the tree carries are left out: security-module labels, integrity
/// measurements, and overlayfs's own bookkeeping. Character and block devices,
/// FIFOs, and sockets are skipped, as a deployed image's runtime provides its
/// own.
///
/// [`filter`](Self::filter) narrows that to a subset the caller names, so a
/// tree that holds more than the artifact should — a build cache, a mount
/// point a runtime fills in for itself — is exported without being edited
/// first.
///
/// Entries are emitted in sorted order — directory children by name, extended
/// attributes by name — so the output does not depend on the order the source
/// filesystem stores entries in. With [`clamp_mtime`](Self::clamp_mtime) set,
/// the archive is byte-reproducible given the tree. A directory is sorted in
/// memory the export sets aside before it starts reading, sized for several
/// hundred thousand entries among the directories it is inside at once; a
/// tree that needs more fails the export rather than being written out of
/// order.
///
/// The walk enters at most 128 levels of directory, the root among them. A
/// tree that nests deeper fails the export with [`ProvisionError::Io`], naming
/// the first directory past the bound, with `ELOOP` as its cause. A real root
/// nests a dozen levels; the bound is what keeps the export process, which
/// walks with no allocator, on a stack of known size.
///
/// A file that grows or shrinks while it is read fails the export with
/// [`ProvisionError::SourceChanged`], naming the file: the archive would
/// otherwise carry it cut or zero-padded. A name that stops holding the file
/// the walk inspected, before the walk opens it, fails the export too.
///
/// Every entry is read through the map, and the kernel reports an owner the
/// map does not hold as its overflow id: 65534 unless the host sets another.
/// Where the map holds no inside id 65534, as the single-identity map holds
/// root alone, that id can only be one the map does not hold, so the export
/// refuses the entry with [`ProvisionError::EntryRefused`], naming it: the tree
/// was built under another map. Where the map holds it, as the subordinate map
/// does, it is an id the tree may mean, and an entry the map does not hold is
/// recorded as owned by it, indistinguishably. Naming the map the tree was
/// built under is what keeps an archive from holding such an entry.
///
/// An id an access control list names that the map does not hold is reported
/// otherwise: the list's entry holds the id that stands for no one, which no
/// list the kernel stores holds. An entry whose list names one is refused the
/// same way under any map.
///
/// A file is archived at its length, a sparse file's holes as the zeros they
/// read as, and the export holds the archive to no ceiling. A tree untrusted
/// code wrote can hold a file that cost it nothing to make long: `truncate -s
/// 16T` writes no data. An export of such a tree bounds its sink, which
/// [`write_to`](Self::write_to) takes as any `Write`: one that refuses past a
/// ceiling fails the export there. What the archive leaves out is never read:
/// the walk skips a subtree the filter excludes, and a file's later names,
/// which the archive records as hard links, so a ceiling on the sink bounds
/// what the export reads as well as what it writes.
///
/// [`write_to_path`](Self::write_to_path) names a file, which the archive is
/// staged beside and renamed over, so the destination appears complete or not
/// at all; [`write_to`](Self::write_to) takes any `Write` sink, for a pipe, a
/// compressor, or a buffer in memory. [`export_tar`] is the shorthand for the
/// common case.
///
/// # Example
///
/// ```no_run
/// # fn main() -> Result<(), ferroday_cage::provision::ProvisionError> {
/// use ferroday_cage::IdentityMap;
/// use ferroday_cage::provision::Export;
///
/// let mut archive = Vec::new();
/// Export::new("/var/lib/myapp/rootfs")
///     .identity_map(IdentityMap::Subordinate)
///     .clamp_mtime(1_700_000_000)
///     .write_to(&mut archive)?;
/// # Ok(())
/// # }
/// ```
pub struct Export<'a> {
    rootfs: PathBuf,
    identity_map: IdentityMap,
    id_mapper: Option<Arc<dyn IdMapper>>,
    clamp_mtime: Option<i64>,
    filter: Option<Box<EntryPredicate<'a>>>,
}

/// The predicate an [`Export::filter`] holds: owned by the builder, borrowed by
/// the encoder.
///
/// `Send + Sync` because [`Export`] is: a configured export can be moved to
/// another thread or shared, and a caller's predicate is the only part of it
/// that could withdraw either.
type EntryPredicate<'a> = dyn Fn(&ExportEntry<'_>) -> bool + Send + Sync + 'a;

impl fmt::Debug for Export<'_> {
    /// Renders every setting, and the mapper and the filter by their presence
    /// rather than their contents: both are a caller's code, with nothing
    /// useful to show.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Export {
            rootfs,
            identity_map,
            id_mapper,
            clamp_mtime,
            filter,
        } = self;
        f.debug_struct("Export")
            .field("rootfs", rootfs)
            .field("identity_map", identity_map)
            .field(
                "id_mapper",
                &id_mapper.as_ref().map(|_| Delegate("dyn IdMapper")),
            )
            .field("clamp_mtime", clamp_mtime)
            .field("filter", &filter.as_ref().map(|_| Delegate("dyn Fn")))
            .finish()
    }
}

impl<'a> Export<'a> {
    /// Returns an export of the finished rootfs at `rootfs`.
    ///
    /// The identity map defaults to [`IdentityMap::Single`], under which the
    /// in-map child writes its own one-id map and every entry is recorded as
    /// root — the identity a single-mapped sandbox ran everything as.
    ///
    /// That is a sandbox's own default, because an export records every owner
    /// through the map: it has to be the map the tree was built under, and a
    /// tree built with every default was built under this one. A [`Remove`]
    /// defaults to the subordinate map instead, because a removal records no
    /// ownership.
    ///
    /// [`Remove`]: super::Remove
    pub fn new(rootfs: impl AsRef<Path>) -> Export<'a> {
        Export {
            rootfs: rootfs.as_ref().to_path_buf(),
            identity_map: IdentityMap::Single,
            id_mapper: None,
            clamp_mtime: None,
            filter: None,
        }
    }

    /// Sets the identity map the tree was built under.
    ///
    /// It must be the map the tree was built under. Naming it, rather than
    /// resolving the subordinate chain internally, is deliberate: a bootstrap
    /// done under an explicit [`IdentityMap::Ranges`] must be exported through
    /// the identical map, or the host subordinate ids will not round-trip to
    /// the ids the tree was built with.
    pub fn identity_map(mut self, map: IdentityMap) -> Export<'a> {
        self.identity_map = map;
        self
    }

    /// Exports through a caller-supplied identity-map delegate, for a tree
    /// built under [`CageBuilder::id_mapper`].
    ///
    /// Without one, the export resolves the bundled delegate chain, which
    /// covers a [`Subordinate`](IdentityMap::Subordinate) tree and a
    /// bundled-delegate [`Ranges`](IdentityMap::Ranges) one. A tree whose
    /// ownership a site-specific mapper established — one allocating ids the
    /// bundled delegates would not — must be exported through that same mapper,
    /// so its ids round-trip. The mapper and the
    /// [`identity_map`](Self::identity_map) must be the pair the tree was built
    /// under; a [`Single`](IdentityMap::Single) map self-establishes and
    /// ignores the mapper, as the launch does.
    ///
    /// The delegate is taken by value and kept, as every builder that takes one
    /// keeps it; [`CageBuilder::id_mapper`] says why.
    ///
    /// [`CageBuilder::id_mapper`]: crate::CageBuilder::id_mapper
    pub fn id_mapper(mut self, mapper: impl IdMapper + 'static) -> Export<'a> {
        self.id_mapper = Some(Arc::new(mapper));
        self
    }

    /// Caps every recorded modification time at `epoch`, a `SOURCE_DATE_EPOCH`
    /// ceiling in Unix seconds.
    ///
    /// Each entry's time is recorded as `min(mtime, epoch)`, pulling a
    /// bootstrap's wall-clock stamps down to the epoch while preserving any
    /// intrinsically earlier time. Unset, the real time is recorded and the
    /// archive is not byte-reproducible across runs.
    pub fn clamp_mtime(mut self, epoch: i64) -> Export<'a> {
        self.clamp_mtime = Some(epoch);
        self
    }

    /// Writes only the entries `keep` answers `true` for.
    ///
    /// The predicate is consulted once per entry, in the order the archive is
    /// written, and is the export's own statement of what the tree holds that
    /// the artifact should not — a build cache, a resolver's package lists, the
    /// contents of a directory a runtime fills in for itself. Without one every
    /// entry the walk reaches is written.
    ///
    /// **Excluding a directory excludes everything under it.** Its descendants
    /// are dropped without the predicate being consulted about them, so a rule
    /// naming the top of a subtree does not have to be restated for its
    /// contents. The tree's own root is an entry like any other and is offered
    /// too, as `/`; excluding it produces an empty archive.
    ///
    /// A hardlink is offered as [`ExportKind::File`]. Which of an inode's names
    /// carries the data is the encoder's choice rather than a property of the
    /// entry, so excluding the first name seen does not lose the file: the next
    /// kept name is written in full, and later ones link onto it.
    ///
    /// The archive stays byte-reproducible as long as the predicate is a pure
    /// function of the entry it is given — every input it has is already
    /// determined by the tree.
    ///
    /// The predicate runs on this side of the export rather than in the walking
    /// child, which is a post-fork reader that can neither call a caller's code
    /// nor assemble a path to offer it. The child offers each entry's metadata
    /// and waits for the answer, so nothing beneath an excluded directory is
    /// read, and neither is an excluded file's data.
    ///
    /// A closure rather than a named seam, which is the second answer to a
    /// question [`IdMapper`] answers with a trait. Its `Debug` supertrait is
    /// what a trait buys, and it buys nothing here: a filter renders by its
    /// presence either way, exactly as the identity-map delegate beside it
    /// does. That leaves a trait costing a type definition per rule for a
    /// predicate whose body is usually one comparison. `Send + Sync` is not
    /// optional, though — it is what keeps [`Export`] itself both.
    ///
    /// # Example
    ///
    /// A rootfs's `/dev` is a mount point the deployed runtime fills, so the
    /// archive carries the directory and nothing under it:
    ///
    /// ```no_run
    /// # fn main() -> Result<(), ferroday_cage::provision::ProvisionError> {
    /// use std::path::Path;
    /// use ferroday_cage::IdentityMap;
    /// use ferroday_cage::provision::Export;
    ///
    /// let dev = Path::new("/dev");
    /// Export::new("/var/lib/myapp/rootfs")
    ///     .identity_map(IdentityMap::Subordinate)
    ///     .filter(move |entry| entry.path() == dev || !entry.path().starts_with(dev))
    ///     .write_to_path("/var/lib/myapp/rootfs.tar")?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn filter(
        mut self,
        keep: impl Fn(&ExportEntry<'_>) -> bool + Send + Sync + 'a,
    ) -> Export<'a> {
        self.filter = Some(Box::new(keep));
        self
    }

    /// Writes the archive to `writer`.
    ///
    /// # Errors
    ///
    /// [`ProvisionError::ExportUnprivileged`] when the tree needs a range map
    /// and no delegate can establish one; [`ProvisionError::SourceChanged`] for
    /// a file that grew or shrank while it was read;
    /// [`ProvisionError::EntryRefused`] for an entry owned by, or whose access
    /// control list names, an id the map does not hold, where the map does not
    /// hold the overflow id either, and for one carrying an attribute no archive
    /// records as the tree holds it; and [`ProvisionError::Io`] for a failure of
    /// the export machinery, of the in-map reader, or of `writer`.
    pub fn write_to<W: Write>(self, mut writer: W) -> Result<(), ProvisionError> {
        export_inner(
            &self.rootfs,
            &mut writer,
            &self.identity_map,
            self.id_mapper.as_ref(),
            self.clamp_mtime,
            self.filter.as_deref(),
        )
    }

    /// Writes the archive to the file at `path`, which appears complete or not
    /// at all.
    ///
    /// The bytes go to a staging file beside `path`, which is synced and then
    /// renamed over it. A failure — an unreadable source entry, an identity map
    /// no delegate can establish, a full filesystem — removes the staging file
    /// and leaves whatever was already at `path` untouched, and a crash
    /// mid-write cannot leave a truncated archive behind a completed rename.
    /// Writing to the destination directly would instead destroy a previous
    /// archive to make a partial one, before the export had established that it
    /// could produce anything at all.
    ///
    /// The staging file is created afresh, so `path`'s own inode is replaced
    /// rather than rewritten: a hard link to the previous archive keeps it, and
    /// a symlink at `path` is replaced by the archive rather than followed. Its
    /// permissions are `0o644`, which the process umask can only narrow, so no
    /// user but its owner can write it, and `path`'s previous mode does not
    /// carry over.
    ///
    /// [`write_to`](Self::write_to) remains the call for a sink that is not a
    /// file — a pipe, a socket, a buffer in memory, a compressor.
    ///
    /// # Errors
    ///
    /// As [`write_to`](Self::write_to), plus
    /// [`ProvisionError::ExportDestInside`] where `path` lies inside the tree
    /// being exported, which would make the archive a member of itself, and
    /// [`ProvisionError::Io`] for a failure of the staging file, the sync, or
    /// the rename.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # fn main() -> Result<(), ferroday_cage::provision::ProvisionError> {
    /// use ferroday_cage::IdentityMap;
    /// use ferroday_cage::provision::Export;
    ///
    /// Export::new("/var/lib/myapp/rootfs")
    ///     .identity_map(IdentityMap::Subordinate)
    ///     .write_to_path("/var/lib/myapp/rootfs.tar")?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn write_to_path(self, path: impl AsRef<Path>) -> Result<(), ProvisionError> {
        let path = path.as_ref();
        let parent = crate::path::parent_of(path);
        refuse_dest_inside(&self.rootfs, path, parent)?;

        // Unique to this call, so two exports to one destination -- two
        // threads of one process included -- stage separately and the later
        // rename wins, which is what two shell redirections to one path do.
        let (staged, mut file) = super::Staged::beside(path)
            .map_err(ProvisionError::at("creating the staging file for", path))?;

        export_inner(
            &self.rootfs,
            &mut file,
            &self.identity_map,
            self.id_mapper.as_ref(),
            self.clamp_mtime,
            self.filter.as_deref(),
        )?;
        file.sync_all()
            .map_err(ProvisionError::at("syncing", staged.path()))?;
        drop(file);

        staged
            .publish()
            .map_err(ProvisionError::at("publishing", path))?;
        // The rename is durable only once the directory entry is, which is what
        // keeps a crash from resurrecting the destination the rename replaced.
        let parent_dir = fs::File::open(parent).map_err(ProvisionError::at("opening", parent))?;
        parent_dir
            .sync_all()
            .map_err(ProvisionError::at("syncing", parent))
    }
}

/// Refuses a destination that lies inside the tree being exported.
///
/// The comparison is between the tree and the *directory the archive would be
/// written into*, by [`containment::lies_within`], so it is about the
/// directories the kernel reaches rather than about how the two paths were
/// spelled: a symlinked directory, a relative source, a `..` in either, and a
/// bind mount presenting either at another path all reduce to the same answer.
/// The destination file itself is not compared, since it need not exist yet;
/// the directory holding it must, because the staging file goes there.
///
/// Where either side does not open as a directory the check abstains -- a
/// missing rootfs or a missing parent directory is a failure the export itself
/// reports a moment later, with the operation that met it named.
///
/// [`containment::lies_within`]: crate::provision::containment::lies_within
fn refuse_dest_inside(rootfs: &Path, dest: &Path, parent: &Path) -> Result<(), ProvisionError> {
    let (Ok(rootfs_dir), Ok(parent_dir)) =
        (containment::hold_top(rootfs), containment::hold_top(parent))
    else {
        return Ok(());
    };
    let inside = containment::lies_within(parent_dir.as_fd(), rootfs_dir.as_fd()).map_err(
        ProvisionError::at(
            "telling whether the archive lies inside the tree being exported",
            dest,
        ),
    )?;
    if inside {
        return Err(ProvisionError::ExportDestInside {
            path: dest.to_path_buf(),
            rootfs: rootfs.to_path_buf(),
        });
    }
    Ok(())
}

/// Writes the finished rootfs at `rootfs` to `writer` as a POSIX/pax tar whose
/// entries carry the ownership the rootfs intends, read from inside the
/// identity `map` that produced it.
///
/// The shorthand for [`Export`], carrying only the inputs every export needs.
/// Reach for the builder to clamp modification times, to filter what the
/// archive holds, or to name a caller-supplied identity-map delegate.
///
/// # Errors
///
/// As [`Export::write_to`].
pub fn export_tar<W: Write>(
    rootfs: impl AsRef<Path>,
    writer: W,
    map: IdentityMap,
) -> Result<(), ProvisionError> {
    Export::new(rootfs).identity_map(map).write_to(writer)
}

/// Exports `rootfs`, resolving a range map through `mapper` when given and the
/// bundled delegate chain otherwise.
///
/// The writer is a trait object, so the export is compiled once rather than
/// once for each sink a caller writes to. [`drive`] buffers what it writes, so
/// that costs a call through a pointer for each buffer written.
fn export_inner(
    rootfs: &Path,
    writer: &mut dyn Write,
    map: &IdentityMap,
    mapper: Option<&Arc<dyn IdMapper>>,
    clamp_mtime: Option<i64>,
    filter: Option<&EntryPredicate<'_>>,
) -> Result<(), ProvisionError> {
    let rootfs_c = CString::new(rootfs.as_os_str().as_bytes())
        .map_err(ProvisionError::at("exporting", rootfs))?;

    let source =
        compose_child_map(map, mapper).map_err(|reason| ProvisionError::ExportUnprivileged {
            path: rootfs.to_path_buf(),
            reason,
        })?;
    source.ensure_writable(rootfs)?;

    let overflow = Overflow::of(&Translation::of(&source.child_map()));
    let child = match start_export(&rootfs_c, source.child_map(), filter.is_some()) {
        Ok(child) => child,
        // The child's own account of what stopped it is reported exactly as the
        // same failure arriving mid-walk as a `FRAME_ERROR` would be.
        Err(failure) => {
            return Err(
                match failure.into_io("reading the export process's outcome") {
                    Ok(failed) => ProvisionError::io(failed.op, rootfs, failed.source),
                    Err(err) => ProvisionError::ExportUnprivileged {
                        path: rootfs.to_path_buf(),
                        reason: ErrorChain::new(&err).to_string(),
                    },
                },
            );
        }
    };

    let result = drive(
        child.stream(),
        child.replies(),
        writer,
        rootfs,
        clamp_mtime,
        filter,
        overflow,
    );

    // Reap the child regardless. A walk failure already surfaced as a frame; a
    // failure to reap is not worth masking the export's own outcome.
    if result.is_err() {
        kill_export(&child);
    }
    let _ = child.finish();
    result
}

/// Reads the child's frame stream and encodes the archive into `writer`,
/// answering the child on `replies` where it asks whether an entry's data or
/// contents go into the archive.
fn drive(
    stream: impl io::Read,
    replies: BorrowedFd<'_>,
    writer: &mut dyn Write,
    rootfs: &Path,
    clamp_mtime: Option<i64>,
    filter: Option<&EntryPredicate<'_>>,
    overflow: Overflow,
) -> Result<(), ProvisionError> {
    // As large as the child's writes, so each is taken in one read.
    let mut reader = BufReader::with_capacity(DATA_BUF, stream);
    let filtered = filter.is_some();
    let mut tar = TarWriter::new(BufWriter::new(writer), clamp_mtime, filter).overflow(overflow);

    // The child ends the stream with a frame that says so, so one that stops
    // short is a child that was lost.
    let read_err = |e: io::Error| {
        let source = match e.kind() {
            io::ErrorKind::UnexpectedEof => outcome::lost(),
            _ => e,
        };
        ProvisionError::io("reading the exported tree", rootfs, source)
    };
    // A failure of the child's own, met on `entry` in the directory the stream
    // has reached, or on that directory itself where it names none.
    let child_failed = |reported: Reported, tar: &TarWriter<'_, _>| {
        let Reported { step, errno, entry } = reported;
        let Some(step) = ExportStep::from_wire(step) else {
            // The child is this same build, so a step it does not carry means
            // the stream is malformed rather than newer.
            return read_err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected export failure step {step}"),
            ));
        };
        let entry = if entry.is_empty() { &b"."[..] } else { &entry };
        ProvisionError::io(
            step.describe(),
            tar.host_path(rootfs, entry),
            io::Error::from_raw_os_error(errno),
        )
    };
    let frame_err = |e: FrameError, tar: &TarWriter<'_, _>| match e {
        FrameError::Stream(e) => read_err(e),
        FrameError::Reported(reported) => child_failed(reported, tar),
    };
    // A reply the child cannot take is a child that is gone.
    let reply = |send: bool| {
        let reply = if send { REPLY_SEND } else { REPLY_SKIP };
        crate::mechanism::frame::write_full(replies, &[reply]).map_err(|errno| {
            let source = match errno {
                rustix::io::Errno::PIPE => outcome::lost(),
                errno => errno.into(),
            };
            ProvisionError::io("answering the export process", rootfs, source)
        })
    };
    let write_err = |e: io::Error| ProvisionError::io("writing the archive", rootfs, e);
    // A failure of an entry's own names the entry, as the tree holds it.
    let failed = |e: EncodeError, tar: &TarWriter<'_, _>, meta: &Meta| match e {
        EncodeError::Read(e) => read_err(e),
        EncodeError::Write(e) => write_err(e),
        EncodeError::Refused(reason) => {
            ProvisionError::entry_refused(tar.host_path(rootfs, &meta.name), reason)
        }
    };

    loop {
        let tag = match read_array(&mut reader) {
            Ok([tag]) => tag,
            Err(e) => return Err(read_err(e)),
        };
        match tag {
            FRAME_DIR => {
                let meta = read_meta(&mut reader, false).map_err(|e| frame_err(e, &tar))?;
                tar.enter_dir(&meta).map_err(|e| failed(e, &tar, &meta))?;
                if filtered {
                    reply(!tar.pruning())?;
                }
            }
            FRAME_FILE => {
                let meta = read_meta(&mut reader, true).map_err(|e| frame_err(e, &tar))?;
                let written = tar.place_file(&meta).map_err(|e| failed(e, &tar, &meta))?;
                // The child streams the data only where it goes into the
                // archive, so wherever it might not, it asks. Unasked, it
                // always does: nothing excludes an entry from an unfiltered
                // export, and a file of one link has no other name to be
                // recorded under.
                if asks_for_file(filtered, meta.nlink) {
                    reply(written)?;
                }
                if written {
                    tar.file_data(&meta, &mut reader)
                        .map_err(|e| failed(e, &tar, &meta))?;
                    // The child's word on whether the file held what it
                    // recorded, or why it could not be read.
                    match read_array(&mut reader).map_err(read_err)? {
                        [0] => {}
                        [DATA_FAILED] => {
                            let reported =
                                read_reported(&mut reader, &meta.name).map_err(read_err)?;
                            return Err(child_failed(reported, &tar));
                        }
                        _ => {
                            return Err(ProvisionError::SourceChanged {
                                path: tar.host_path(rootfs, &meta.name),
                                recorded: meta.size,
                            });
                        }
                    }
                }
            }
            FRAME_SYMLINK => {
                let meta = read_symlink(&mut reader).map_err(read_err)?;
                tar.symlink(&meta).map_err(|e| failed(e, &tar, &meta))?;
            }
            FRAME_LEAVE => tar.leave_dir(),
            FRAME_END => return tar.finish().map_err(write_err),
            FRAME_ERROR => {
                let reported = read_error(&mut reader).map_err(read_err)?;
                return Err(child_failed(reported, &tar));
            }
            other => {
                return Err(read_err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected export frame tag {other}"),
                )));
            }
        }
    }
}

/// What one entry offered to an [`Export::filter`] is.
///
/// Only the three kinds an export writes. Character and block devices, FIFOs,
/// and sockets are never offered: the export skips them before any filter is
/// consulted, since a deployed image's runtime provides its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ExportKind {
    /// A directory. Excluding one excludes everything under it.
    Directory,
    /// A regular file, or a second name for one — see
    /// [`Export::filter`] for why a hardlink is not a kind of its own.
    File,
    /// A symbolic link.
    Symlink,
}

/// One entry an [`Export`] is about to write, as its
/// [`filter`](Export::filter) sees it.
///
/// The path is where the entry sits *inside the tree*, spelled absolutely —
/// `/etc/hostname`, and `/` for the tree itself — which is how a mount target
/// and a Landlock grant name a location inside a tree too. Because it is a
/// [`Path`], [`starts_with`](Path::starts_with) compares whole components, so
/// `/dev` does not match `/devices`.
///
/// It is deliberately not the member name the archive carries. That name is
/// `./`-prefixed and gives a directory a trailing slash, and a leading `./` is
/// the one relative component [`Path::components`] does not normalize away — so
/// a rule written the way a rootfs is otherwise spoken about, `/dev`, would
/// silently match nothing.
///
/// The ownership is what the *rootfs* intends rather than what the host stores,
/// which is the whole point of exporting through the identity map: a file a
/// subordinate-mapped bootstrap chowned to uid 42 is offered as uid 42.
///
/// The modification time is the entry's own, before
/// [`clamp_mtime`](Export::clamp_mtime) applies — filtering decides what the
/// archive holds, and clamping decides how what it holds is recorded.
#[derive(Debug, Clone, Copy)]
pub struct ExportEntry<'a> {
    path: &'a Path,
    kind: ExportKind,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    mtime: i64,
}

impl ExportEntry<'_> {
    /// Where the entry sits inside the tree, spelled absolutely.
    pub fn path(&self) -> &Path {
        self.path
    }

    /// What the entry is.
    pub fn kind(&self) -> ExportKind {
        self.kind
    }

    /// The permission and set-id bits, without the type bits
    /// [`kind`](Self::kind) already answers for.
    pub fn mode(&self) -> u32 {
        self.mode
    }

    /// The owning user id, as the rootfs intends it.
    pub fn uid(&self) -> u32 {
        self.uid
    }

    /// The owning group id, as the rootfs intends it.
    pub fn gid(&self) -> u32 {
        self.gid
    }

    /// The file's length in bytes; zero for a directory or a symbolic link.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The modification time in Unix seconds, before any
    /// [`clamp_mtime`](Export::clamp_mtime).
    pub fn mtime(&self) -> i64 {
        self.mtime
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;
    use crate::provision::xattr::ACCESS_ACL;

    /// A metadata frame for a regular file named `name` holding `data`,
    /// followed by the data and the child's status byte.
    fn file_frame(name: &[u8], data: &[u8], status: u8) -> Vec<u8> {
        owned_file_frame(name, (0, 0), &[], data, status)
    }

    /// A file frame of `size` bytes of data as a child streams it on being
    /// told the file is skipped: its metadata, and neither the data nor the
    /// status byte.
    fn skipped(frame: &[u8], size: usize) -> Vec<u8> {
        frame[..frame.len() - size - 1].to_vec()
    }

    /// [`file_frame`], owned by `owner` and carrying `xattrs`.
    fn owned_file_frame(
        name: &[u8],
        owner: (u32, u32),
        xattrs: &[(&[u8], Vec<u8>)],
        data: &[u8],
        status: u8,
    ) -> Vec<u8> {
        linked_file_frame(name, owner, xattrs, data, status, 1)
    }

    /// [`owned_file_frame`], of a file with `nlink` links.
    fn linked_file_frame(
        name: &[u8],
        (uid, gid): (u32, u32),
        xattrs: &[(&[u8], Vec<u8>)],
        data: &[u8],
        status: u8,
        nlink: u64,
    ) -> Vec<u8> {
        let mut frame = vec![FRAME_FILE];
        frame.extend_from_slice(&(name.len() as u16).to_le_bytes());
        frame.extend_from_slice(name);
        frame.extend_from_slice(&0o100_644u32.to_le_bytes());
        frame.extend_from_slice(&uid.to_le_bytes());
        frame.extend_from_slice(&gid.to_le_bytes());
        frame.extend_from_slice(&1_700_000_000i64.to_le_bytes());
        frame.extend_from_slice(&(data.len() as u64).to_le_bytes());
        frame.extend_from_slice(&7u64.to_le_bytes());
        frame.extend_from_slice(&99u64.to_le_bytes());
        frame.extend_from_slice(&nlink.to_le_bytes());
        frame.extend_from_slice(&(xattrs.len() as u16).to_le_bytes());
        for (name, value) in xattrs {
            frame.extend_from_slice(&(name.len() as u16).to_le_bytes());
            frame.extend_from_slice(name);
            frame.extend_from_slice(&(value.len() as u32).to_le_bytes());
            frame.extend_from_slice(value);
        }
        frame.extend_from_slice(data);
        frame.push(status);
        frame
    }

    /// Runs `frames`, opened by the root's own directory frame, through the
    /// encoder as the child's stream.
    fn drive_frames(
        frames: &[u8],
        filter: Option<&EntryPredicate<'_>>,
    ) -> Result<(), ProvisionError> {
        drive_frames_through(frames, filter, Overflow::default())
    }

    /// [`drive_frames`], refusing what `overflow` names.
    fn drive_frames_through(
        frames: &[u8],
        filter: Option<&EntryPredicate<'_>>,
        overflow: Overflow,
    ) -> Result<(), ProvisionError> {
        drive_frames_answering(frames, filter, overflow).0
    }

    /// The frame a stream starts with, which enters the tree's top directory.
    fn top_frame() -> Vec<u8> {
        let mut frame = vec![FRAME_DIR];
        frame.extend_from_slice(&1u16.to_le_bytes());
        frame.push(b'.');
        frame.extend_from_slice(&0o40_755u32.to_le_bytes());
        frame.extend_from_slice(&[0; 8]);
        frame.extend_from_slice(&1_700_000_000i64.to_le_bytes());
        frame.extend_from_slice(&0u16.to_le_bytes());
        frame
    }

    /// [`drive_frames_through`], with the replies the encoder gave the child.
    fn drive_frames_answering(
        frames: &[u8],
        filter: Option<&EntryPredicate<'_>>,
        overflow: Overflow,
    ) -> (Result<(), ProvisionError>, Vec<u8>) {
        let mut stream = top_frame();
        stream.extend_from_slice(frames);
        stream.push(FRAME_LEAVE);
        stream.push(FRAME_END);
        let (read, write) =
            rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).expect("a pipe is creatable");
        rustix::io::write(&write, &stream).expect("the frames fit the pipe");
        drop(write);
        // The frames above are already the ones a child streams on hearing the
        // replies, which are kept to be read back.
        let (replies_read, replies) =
            rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).expect("a pipe is creatable");
        let outcome = drive(
            std::fs::File::from(read),
            std::os::fd::AsFd::as_fd(&replies),
            &mut io::sink(),
            Path::new("/srv/rootfs"),
            None,
            filter,
            overflow,
        );
        drop(replies);
        let mut answered = Vec::new();
        std::fs::File::from(replies_read)
            .read_to_end(&mut answered)
            .expect("the replies read back");
        (outcome, answered)
    }

    /// A stream that stops before the frame that ends it is a child that was
    /// lost, whether it stops between two frames or within one, and so is one
    /// that takes no reply.
    #[test]
    fn a_child_lost_while_it_exports_is_said_to_be_lost() {
        let run = |frames: &[u8], filter: Option<&EntryPredicate<'_>>, takes_replies: bool| {
            let (read, replies) = std::os::unix::net::UnixStream::pair().expect("a pair opens");
            if !takes_replies {
                drop(read);
            }
            let failed = drive(
                frames,
                std::os::fd::AsFd::as_fd(&replies),
                &mut io::sink(),
                Path::new("/srv/rootfs"),
                None,
                filter,
                Overflow::default(),
            );
            match failed.expect_err("the export fails") {
                ProvisionError::Io { op, source, .. } => (op, source.to_string()),
                other => panic!("an I/O failure, not {other:?}"),
            }
        };
        let said = "the process doing it ended without saying why".to_owned();
        for stopped in [&[][..], &[FRAME_DIR], &[FRAME_DIR, 1]] {
            assert_eq!(
                run(stopped, None, true),
                ("reading the exported tree", said.clone())
            );
        }
        // The top directory, which the child asks about where there is a filter.
        let top = top_frame();
        assert_eq!(
            run(&top, Some(&|_: &ExportEntry<'_>| true), false),
            ("answering the export process", said)
        );
    }

    #[test]
    fn a_failure_the_child_reports_names_the_entry_it_was_met_on() {
        let denied = rustix::io::Errno::ACCESS.raw_os_error();
        let error = |name: &[u8]| {
            let mut frame = vec![FRAME_ERROR];
            frame.extend_from_slice(&crate::mechanism::frame::encode_record(
                ExportStep::Open.wire(),
                denied,
            ));
            frame.extend_from_slice(&(name.len() as u16).to_le_bytes());
            frame.extend_from_slice(name);
            frame
        };
        let mut entered = vec![FRAME_DIR];
        entered.extend_from_slice(&3u16.to_le_bytes());
        entered.extend_from_slice(b"etc");
        entered.extend_from_slice(&0o40_755u32.to_le_bytes());
        entered.extend_from_slice(&[0; 8]);
        entered.extend_from_slice(&1_700_000_000i64.to_le_bytes());
        entered.extend_from_slice(&0u16.to_le_bytes());
        let path_of = |frames: &[u8]| match drive_frames(frames, None) {
            Err(ProvisionError::Io { path, source, .. }) => {
                assert_eq!(source.raw_os_error(), Some(denied));
                path
            }
            other => panic!("the export fails on the child's word: {other:?}"),
        };

        // An entry of the root.
        assert_eq!(path_of(&error(b"secret")), Path::new("/srv/rootfs/secret"));
        // An entry of a directory the stream entered, or that directory itself
        // where none is named.
        assert_eq!(
            path_of(&[entered.clone(), error(b"shadow")].concat()),
            Path::new("/srv/rootfs/etc/shadow")
        );
        assert_eq!(
            path_of(&[entered, error(b"")].concat()),
            Path::new("/srv/rootfs/etc")
        );
    }

    /// A failure the child met once an entry's frame began, reading one of its
    /// attributes or its data, arrives in that frame, and the export fails on
    /// the entry with the child's step and errno rather than on a stream that
    /// reads as malformed.
    #[test]
    fn a_failure_carried_in_an_entrys_frame_names_the_entry() {
        use crate::mechanism::frame::encode_record;
        use crate::mechanism::{DATA_FAILED, XATTR_FAILED};

        let overflow = rustix::io::Errno::OVERFLOW.raw_os_error();
        let failed = |frames: &[u8]| match drive_frames(frames, None) {
            Err(ProvisionError::Io {
                op, path, source, ..
            }) => {
                assert_eq!(source.raw_os_error(), Some(overflow));
                (op, path)
            }
            other => panic!("the export fails on the child's word: {other:?}"),
        };

        // An attribute's value: the marker in its length's place, then the
        // record, and nothing of the frame after it.
        let mut attribute = file_frame(b"ping", b"", 0);
        attribute.truncate(attribute.len() - 3);
        attribute.extend_from_slice(&1u16.to_le_bytes());
        attribute.extend_from_slice(&19u16.to_le_bytes());
        attribute.extend_from_slice(b"security.capability");
        attribute.extend_from_slice(&XATTR_FAILED.to_le_bytes());
        attribute.extend_from_slice(&encode_record(ExportStep::Xattr.wire(), overflow));
        assert_eq!(
            failed(&attribute),
            (
                ExportStep::Xattr.describe(),
                Path::new("/srv/rootfs/ping").to_path_buf()
            )
        );

        // The data: whole, then the marker in the status's place, then the
        // record.
        let mut data = file_frame(b"file", b"\0\0\0\0", 0);
        data.pop();
        data.push(DATA_FAILED);
        data.extend_from_slice(&encode_record(ExportStep::ReadData.wire(), overflow));
        assert_eq!(
            failed(&data),
            (
                ExportStep::ReadData.describe(),
                Path::new("/srv/rootfs/file").to_path_buf()
            )
        );
    }

    #[test]
    fn the_child_is_told_to_send_only_data_the_archive_keeps() {
        // An unfiltered export asks of a file with more than one link alone:
        // its first name's data goes into the archive, and a later name's is
        // recorded as a hard link, so the child sends nothing for it.
        let first = linked_file_frame(b"a", (0, 0), &[], b"abc", 0, 2);
        let second = skipped(&linked_file_frame(b"b", (0, 0), &[], b"abc", 0, 2), 3);
        let lone = file_frame(b"c", b"xyz", 0);
        let frames = [first, second, lone].concat();
        let (outcome, replies) = drive_frames_answering(&frames, None, Overflow::default());
        outcome.expect("the export completes");
        assert_eq!(replies, [REPLY_SEND, REPLY_SKIP]);

        // A filtered one asks of every entry, the root included, and is told
        // to skip what the filter excludes.
        let keep = |entry: &ExportEntry<'_>| entry.path() != Path::new("/dropped");
        let frames = [
            file_frame(b"kept", b"abc", 0),
            skipped(&file_frame(b"dropped", b"abc", 0), 3),
        ]
        .concat();
        let (outcome, replies) = drive_frames_answering(&frames, Some(&keep), Overflow::default());
        outcome.expect("the export completes");
        assert_eq!(replies, [REPLY_SEND, REPLY_SEND, REPLY_SKIP]);
    }

    #[test]
    fn an_entry_reading_as_the_overflow_id_is_refused_where_the_map_holds_none() {
        // Under the single-identity map an owner outside it reads as 65534,
        // which that map has no entry of its own for: the tree was built under
        // another map, and recording every such entry as `nobody` would be an
        // archive of a tree that never existed.
        let single = Overflow {
            uid: Some(65534),
            gid: Some(65534),
        };
        let file =
            |owner, xattrs: &[(&[u8], Vec<u8>)]| owned_file_frame(b"probe", owner, xattrs, b"x", 0);
        drive_frames_through(&file((0, 0), &[]), None, single).expect("a mapped entry exports");
        for owner in [(65534, 65534), (65534, 0), (0, 65534)] {
            match drive_frames_through(&file(owner, &[]), None, single) {
                Err(ProvisionError::EntryRefused { path, reason }) => {
                    assert_eq!(path, Path::new("/srv/rootfs/probe"));
                    assert!(reason.contains("another map"), "{reason}");
                }
                other => panic!("expected {owner:?} refused, got {other:?}"),
            }
        }

        // An access control list naming an id the map does not hold reads with
        // the id that stands for no one in its place, which is refused under
        // any map. The overflow id is not how a list reports one, so a list
        // naming it is a list like any other.
        use ferroday_cage_testkit::xattr::NO_ID;
        let acl = |named: u32| {
            ferroday_cage_testkit::xattr::acl(&[
                (0x01, 6, NO_ID),
                (0x04, 4, NO_ID),
                (0x08, 4, named),
                (0x10, 4, NO_ID),
                (0x20, 0, NO_ID),
            ])
        };
        let listed = |named| file((0, 0), &[(ACCESS_ACL.to_bytes(), acl(named))]);
        drive_frames_through(&listed(0), None, single).expect("a list naming root exports");
        drive_frames_through(&listed(65534), None, single).expect("the overflow id is an id");
        for overflow in [single, Overflow::default()] {
            match drive_frames_through(&listed(NO_ID), None, overflow) {
                Err(ProvisionError::EntryRefused { reason, .. }) => {
                    assert!(reason.contains("another map"), "{reason}");
                }
                other => panic!("expected the list refused, got {other:?}"),
            }
        }
        // A list no extraction could apply is refused for what is wrong with it.
        let shuffled = ferroday_cage_testkit::xattr::acl(&[
            (0x01, 6, NO_ID),
            (0x20, 0, NO_ID),
            (0x04, 4, NO_ID),
        ]);
        match drive_frames_through(
            &file((0, 0), &[(ACCESS_ACL.to_bytes(), shuffled)]),
            None,
            single,
        ) {
            Err(ProvisionError::EntryRefused { reason, .. }) => {
                assert!(reason.contains("out of order"), "{reason}");
            }
            other => panic!("expected the list refused, got {other:?}"),
        }

        // Where the map holds the id, it is one the tree may mean; and an
        // excluded entry adds nothing to the archive to refuse.
        drive_frames_through(&file((65534, 65534), &[]), None, Overflow::default())
            .expect("an id the map holds exports");
        let keep = |entry: &ExportEntry<'_>| entry.path() != Path::new("/probe");
        drive_frames_through(&skipped(&file((65534, 65534), &[]), 1), Some(&keep), single)
            .expect("an excluded entry is not refused");
    }

    #[test]
    fn a_file_the_child_saw_change_fails_the_export_naming_it() {
        // The child streams the size it recorded whatever the file held, so the
        // archive would carry a cut or padded file; its status byte is what
        // says so, and the export reports the file rather than the archive.
        drive_frames(&file_frame(b"intact", b"abc", 0), None).expect("an intact file exports");
        match drive_frames(&file_frame(b"grew", b"abc", 1), None) {
            Err(ProvisionError::SourceChanged { path, recorded }) => {
                assert_eq!(path, Path::new("/srv/rootfs/grew"));
                assert_eq!(recorded, 3);
            }
            other => panic!("expected a changed source, got {other:?}"),
        }
        // An excluded file adds nothing to the archive, so its change does not
        // matter to it.
        let keep = |entry: &ExportEntry<'_>| entry.path() != Path::new("/grew");
        drive_frames(&skipped(&file_frame(b"grew", b"abc", 1), 3), Some(&keep))
            .expect("an excluded file's change is not the archive's");
    }

    #[test]
    fn the_filter_renders_in_the_debug_by_its_presence() {
        // A caller's closure has nothing to show, so it is rendered the way the
        // identity-map delegate beside it is: present or absent.
        let plain = format!("{:?}", Export::new("/tmp/rootfs"));
        assert!(plain.contains("filter: None"), "{plain}");
        let filtered = format!("{:?}", Export::new("/tmp/rootfs").filter(|_| true));
        assert!(filtered.contains("filter: Some(<dyn Fn>)"), "{filtered}");
    }

    #[test]
    fn a_rootfs_holding_a_nul_is_refused_naming_the_nul() {
        let rootfs = Path::new("/rootfs\0beside");
        let err = Export::new(rootfs)
            .write_to(Vec::new())
            .expect_err("no path holds a NUL");
        assert!(
            matches!(
                &err,
                ProvisionError::Io { op: "exporting", path, source }
                    if path == rootfs
                        && source.kind() == io::ErrorKind::InvalidInput
                        && source.to_string().contains("nul byte")
            ),
            "{err:?}",
        );
    }
}
