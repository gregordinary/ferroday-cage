//! Rootfs provisioning: producing the root filesystem a sandbox runs in.
//!
//! A [`Provisioner`] populates a staging directory with a complete root
//! filesystem, and [`ensure`] publishes the result atomically: the
//! destination directory either does not exist or holds a fully provisioned
//! rootfs, never a partial one, even across crashes and concurrent callers.
//!
// The `Tarball` sentence links a feature-gated item, so its doc text is gated
// on the feature: present in the canonical all-features build, absent — link
// and all — from a no-feature `cargo doc`.
#![cfg_attr(
    feature = "tarball",
    doc = "
With the `tarball` feature, [`Tarball`] provisions from a tar archive
(plain, gzip, xz, or zstd, detected by content), extracting with
kernel-enforced containment so a hostile archive cannot write outside
the destination.

"
)]
//! # Example
//!
//! ```no_run
//! # #[cfg(feature = "tarball")]
//! # fn main() -> Result<(), ferroday_cage::provision::ProvisionError> {
//! use ferroday_cage::provision::{self, Tarball};
//!
//! let rootfs = "/var/cache/myapp/alpine-rootfs";
//! provision::ensure(rootfs, &mut Tarball::new("alpine-minirootfs.tar.gz"))?;
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "tarball"))]
//! # fn main() {}
//! ```

use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{FlockOperation, Mode, OFlags};
use rustix::io::Errno;

use crate::failure::path_io_error;
use crate::mechanism::frame;

// Read by every layer that extracts an archive: an access control list
// recorded as text names its users and groups by the root's own accounts.
#[cfg(feature = "tarball")]
mod accounts;
#[cfg(any(feature = "debian", feature = "alpine"))]
mod available;
#[cfg(any(feature = "debian", feature = "alpine"))]
mod binfmt;
#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
mod cache;
mod changes;
#[cfg(feature = "tarball")]
mod compress;
pub(crate) mod containment;
#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
mod coordinate;
mod copyin;
#[cfg(feature = "tarball")]
mod export;
#[cfg(feature = "tarball")]
mod extract;
// The transport seam and the digesting that verifies what it brings back serve
// every userland provisioner that talks to an archive, so they are compiled for
// each of them rather than gaining a feature of their own — a feature nothing
// could enable on purpose would only widen the powerset the `features` job
// walks. Each such gate names all three layers, and gains the next one the same
// way. The digesting is public for the one thing a caller holds of it: the
// `Digest` a plan records.
#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
pub mod digest;
// The plan document's syntax, which every userland layer's plan is written in
// -- and, for Gentoo, the syntax its archive publishes its binary-package index
// in as well.
/// The provisioners' readers of input nothing has verified yet, for the fuzz
/// targets alone, and for the crate's test that runs every target over the
/// committed fixtures.
#[cfg(any(test, fuzzing))]
pub(crate) mod fuzzing {
    /// Reads `text` as a Gentoo runtime dependency class.
    #[cfg(feature = "gentoo")]
    pub fn gentoo_dependencies(text: &[u8]) {
        super::gentoo::exercise_dependencies(text);
    }

    /// Reads `bytes` as a Gentoo binary package container.
    #[cfg(feature = "gentoo")]
    pub fn gpkg(bytes: &[u8]) {
        super::gentoo::exercise_container(bytes);
    }

    /// Reads `text` as a field-and-stanza document.
    #[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
    pub fn stanza_document(text: &[u8]) {
        super::document::exercise(text);
    }

    /// Reads `bytes` as the responses of an HTTP mirror.
    #[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
    pub fn http_response(bytes: &[u8]) {
        super::http::exercise(bytes);
    }

    /// Decodes `bytes` as a compressed stream.
    #[cfg(feature = "tarball")]
    pub fn decompress(bytes: &[u8]) {
        super::compress::exercise(bytes);
    }

    /// Reads `text` as a Debian `Release` and `Packages` index.
    #[cfg(feature = "debian")]
    pub fn debian_indexes(text: &[u8]) {
        super::debian::exercise_indexes(text);
    }

    /// Reads `bytes` as a `.deb`.
    #[cfg(feature = "debian")]
    pub fn deb(bytes: &[u8]) {
        super::debian::exercise_deb(bytes);
    }

    /// Reads `bytes` as an `APKINDEX` and a `.PKGINFO`.
    #[cfg(feature = "alpine")]
    pub fn apk_metadata(bytes: &[u8]) {
        super::alpine::exercise_metadata(bytes);
    }

    /// Reads `bytes` as an `.apk`.
    #[cfg(feature = "alpine")]
    pub fn apk_package(bytes: &[u8]) {
        super::alpine::exercise_package(bytes);
    }
}

#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
mod document;
#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
mod fetch;
#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
mod http;
mod identity;
#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
mod layer_error;
#[cfg(feature = "tarball")]
pub(crate) mod number;
#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
mod observe;
#[cfg(any(feature = "debian", feature = "alpine"))]
mod settings;
// The overlay upper a layered build installs into, which is a disposal handle
// rather than anything one userland knows about.
#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
mod layer;
// Establishing that a cleartext-signed document is authentic against a keyring,
// which is a question about the signature rather than about any archive that
// asks it. Alpine verifies RSA PKCS#1 over its own containers and reaches none
// of this, so the gate names the two layers whose trust chains are OpenPGP.
#[cfg(any(feature = "debian", feature = "gentoo"))]
mod openpgp;
pub(crate) mod rooted;
#[cfg(feature = "tarball")]
mod tar;
#[cfg(feature = "tarball")]
mod tarball;
mod xattr;

#[cfg(any(feature = "debian", feature = "alpine"))]
pub use available::Available;
#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
pub(crate) use cache::PackageCache;
pub use changes::{
    Apply, ApplyRefusal, ApplyRefusalReason, ApplyReport, Change, ChangeKind, ChangeSet, EntryKind,
    Protected,
};
pub use copyin::{AttributeSkip, CopyIn, CopyReport, SkippedAttribute, SkippedEntry, SkippedKind};
#[cfg(feature = "tarball")]
pub use export::{Export, ExportEntry, ExportKind, export_tar};
#[cfg(feature = "debian")]
pub(crate) use fetch::fetch_bounded;
#[cfg(feature = "gentoo")]
pub(crate) use fetch::no_mirror;
#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
pub(crate) use fetch::{
    Failover, Fetched, Watch, compose_mirrors, fetch_first, mirror_url, walk_mirrors,
};
#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
pub use fetch::{Fetch, FetchError, FetchJob, FetchRequest};
#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
pub use http::{HttpFetch, file_url};
#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
pub use layer::BuildLayer;
#[cfg(feature = "tarball")]
pub use tarball::Tarball;

pub use crate::relay::signals::Interrupt;

#[cfg(feature = "alpine")]
pub mod alpine;
#[cfg(feature = "debian")]
pub mod debian;
#[cfg(feature = "gentoo")]
pub mod gentoo;

/// Something a provisioner is doing, reported to a [`ProvisionObserver`].
///
/// Provisioning a root filesystem is the slow part of a first run — extracting
/// a 250 MB stage3, fetching and configuring a hundred packages — so a
/// provisioner reports what it is doing as it goes. This is the vocabulary
/// every provisioner shares: an archive's entries, and progress through its
/// source. A provisioner with more to say reports it through an observer of
/// its own, which a caller binds to that provisioner, as each archive layer's
/// `observe` does. The variants a given provisioner emits are its own
/// business; an observer matches the ones it cares about and ignores the rest,
/// which `#[non_exhaustive]` requires it to do anyway.
#[derive(Debug)]
#[non_exhaustive]
pub enum ProvisionEvent<'a> {
    /// An entry is about to be written into the staging tree.
    ///
    /// The path is relative to the staging directory, as the source records
    /// it.
    #[non_exhaustive]
    Entry {
        /// The entry's path within the tree being provisioned.
        path: &'a Path,
    },
    /// Progress through the provisioner's source.
    ///
    /// `total` is the source's size when the provisioner knows it — an archive
    /// read from a file — and `None` when it does not, as for an archive
    /// streamed from a reader of unknown length.
    #[non_exhaustive]
    Read {
        /// Bytes consumed from the source so far.
        done: u64,
        /// The source's total size, when known.
        total: Option<u64>,
    },
}

/// A standard stream of a command a provisioner runs in a cage.
///
/// The Debian and Alpine layers' own events carry this in their `CommandOutput`
/// variants, which is why it is here rather than in either of them: a
/// provisioner that runs a command in a cage has output to attribute to a
/// stream whichever archive it provisions from, and the attribution says
/// nothing about the archive. The Gentoo layer runs no command in a cage, and
/// its events carry none. The
/// events themselves stay with their layers, which speak each archive's own
/// vocabulary, and this does not.
#[cfg(any(feature = "debian", feature = "alpine"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Stream {
    /// Standard output.
    Stdout,
    /// Standard error.
    Stderr,
}

/// A progress and cancellation sink for a provisioning run.
///
/// Attached with [`Provision::observe`], and reached by a provisioner through
/// [`ProvisionRequest::report`] and [`ProvisionRequest::cancelled`]. Both
/// methods have a default body, so an observer implements only the half it
/// wants, and a plain `FnMut(ProvisionEvent<'_>)` closure is an observer that
/// reports and never cancels.
///
/// # Example
///
/// ```no_run
/// # #[cfg(feature = "tarball")]
/// # fn main() -> Result<(), ferroday_cage::provision::ProvisionError> {
/// use std::sync::Arc;
/// use std::sync::atomic::{AtomicBool, Ordering};
///
/// use ferroday_cage::provision::{
///     Provision, ProvisionEvent, ProvisionObserver, Tarball,
/// };
///
/// struct Progress {
///     stop: Arc<AtomicBool>,
/// }
///
/// impl ProvisionObserver for Progress {
///     fn progress(&mut self, event: ProvisionEvent<'_>) {
///         if let ProvisionEvent::Read { done, total: Some(total), .. } = event {
///             eprint!("\r{}%", done * 100 / total.max(1));
///         }
///     }
///
///     fn cancelled(&mut self) -> bool {
///         self.stop.load(Ordering::Relaxed)
///     }
/// }
///
/// let stop = Arc::new(AtomicBool::new(false));
/// Provision::new("/var/cache/myapp/alpine-rootfs")
///     .observe(&mut Progress { stop: Arc::clone(&stop) })
///     .run(&mut Tarball::new("alpine-minirootfs.tar.gz"))?;
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "tarball"))]
/// # fn main() {}
/// ```
pub trait ProvisionObserver {
    /// Receives one progress event.
    fn progress(&mut self, event: ProvisionEvent<'_>) {
        let _ = event;
    }

    /// Whether the run should stop.
    ///
    /// Consulted by a provisioner at the points where stopping is clean — an
    /// archive entry boundary, every few mebibytes of an entry's data, a read of
    /// an archive's source, a package boundary. Returning `true` aborts the
    /// run with [`ProvisionError::Cancelled`]; [`ensure`] then removes the
    /// staging tree, so a cancelled run leaves no destination behind, exactly
    /// as a failed one does.
    ///
    /// The default is `false`: a run that is never cancelled.
    fn cancelled(&mut self) -> bool {
        false
    }
}

/// A closure is an observer that reports and never cancels.
impl<F: FnMut(ProvisionEvent<'_>)> ProvisionObserver for F {
    fn progress(&mut self, event: ProvisionEvent<'_>) {
        self(event)
    }
}

/// The observer as a provisioning run carries it: shared, so the immutable
/// [`ProvisionRequest`] every provisioner holds can still call into it.
type ObserverCell<'o> = std::cell::RefCell<&'o mut dyn ProvisionObserver>;

/// The inputs to one provisioning run.
///
/// [`Provisioner::provision`] takes its inputs as this value rather than as
/// loose parameters, so that context a provisioner comes to need can be added
/// as accessors without changing the trait method's signature.
///
/// A provisioner reads what it understands and ignores the rest.
#[derive(Clone, Copy)]
pub struct ProvisionRequest<'a> {
    staging: &'a Path,
    observer: Option<&'a ObserverCell<'a>>,
}

impl<'a> ProvisionRequest<'a> {
    /// Returns a request naming `staging` as the directory to fill, with no
    /// observer attached.
    ///
    /// [`ensure`] and [`Provision::run`] build the request a provisioner
    /// receives; this constructor is for a caller driving a [`Provisioner`]
    /// directly.
    pub fn new(staging: &'a Path) -> ProvisionRequest<'a> {
        ProvisionRequest {
            staging,
            observer: None,
        }
    }

    /// The same request with `observer` attached.
    pub(crate) fn observed(self, observer: &'a ObserverCell<'a>) -> ProvisionRequest<'a> {
        ProvisionRequest {
            observer: Some(observer),
            ..self
        }
    }

    /// The directory to fill with the root filesystem's contents.
    ///
    /// It exists and is empty. It is not the rootfs's final location:
    /// [`ensure`] renames it into place once the provisioner returns.
    pub fn staging(&self) -> &'a Path {
        self.staging
    }

    /// Reports an event to the run's observer, if one is attached.
    ///
    /// A no-op otherwise, so a provisioner reports unconditionally rather than
    /// branching on whether anyone is listening.
    pub fn report(&self, event: ProvisionEvent<'_>) {
        if let Some(observer) = self.observer {
            observer.borrow_mut().progress(event);
        }
    }

    /// Whether the run has been cancelled, and the provisioner should stop.
    ///
    /// `false` when no observer is attached. A provisioner consults this at
    /// the boundaries where stopping is clean, and returns
    /// [`ProvisionError::Cancelled`] when it is `true`.
    pub fn cancelled(&self) -> bool {
        match self.observer {
            Some(observer) => observer.borrow_mut().cancelled(),
            None => false,
        }
    }
}

impl fmt::Debug for ProvisionRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProvisionRequest")
            .field("staging", &self.staging)
            .field("observed", &self.observer.is_some())
            .finish_non_exhaustive()
    }
}

/// Populates a staging directory with a complete root filesystem.
///
/// A provisioner is handed an existing, empty staging directory and fills
/// it; it must not assume the directory is the rootfs's final location.
/// [`ensure`] supplies the staging directory and publishes it atomically.
///
/// On error, the provisioner may leave the staging directory in any state;
/// the caller removes it.
///
/// The method takes `&mut self`, so a provisioner may carry mutable state
/// across the call — a fetcher's connections, a progress sink — and is
/// consumed by [`ensure`] through a `&mut` reference.
///
/// # Stability
///
/// Every method added to this trait in a later release will carry a default
/// body, so an existing implementation keeps compiling. New inputs arrive as
/// accessors on [`ProvisionRequest`] rather than as parameters, for the same
/// reason.
///
/// # Example
///
/// ```
/// use std::fs;
///
/// use ferroday_cage::provision::{ProvisionError, ProvisionRequest, Provisioner};
///
/// /// A provisioner that lays down a single marker file.
/// struct Marker;
///
/// impl Provisioner for Marker {
///     fn provision(&mut self, request: &ProvisionRequest<'_>) -> Result<(), ProvisionError> {
///         let path = request.staging().join("marker");
///         fs::write(&path, b"provisioned")
///             .map_err(|err| ProvisionError::io("writing", path, err))
///     }
/// }
/// ```
pub trait Provisioner {
    /// Fills the request's staging directory with the root filesystem's
    /// contents.
    fn provision(&mut self, request: &ProvisionRequest<'_>) -> Result<(), ProvisionError>;
}

/// The outcome of [`ensure`]: whether the rootfs was created by this call
/// or was already present.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Provisioned {
    /// The rootfs did not exist and was provisioned and published.
    Created,
    /// The rootfs already existed; the provisioner did not run.
    Existing,
}

/// An error from provisioning a rootfs.
///
/// Provisioning is a separate act from launching a sandbox, and carries its
/// own error type; it never appears inside [`Error`](crate::Error).
///
/// As with every error type in this crate, the message says what failed and on
/// what, and the cause underneath is returned from
/// [`source`](std::error::Error::source) rather than repeated in it: an OS
/// error, or a provisioner's own error under [`Other`](Self::Other). Print one
/// through [`ErrorChain`](crate::ErrorChain) to show the whole chain.
#[derive(Debug)]
#[non_exhaustive]
pub enum ProvisionError {
    /// The destination path cannot host a rootfs directory.
    ///
    /// The path has no final component, or something that is not a
    /// directory already exists there.
    #[non_exhaustive]
    DestUnusable {
        /// The destination as it was given.
        path: PathBuf,
    },
    /// A host I/O operation failed.
    ///
    /// That includes reading an archive: a source that fails to deliver what
    /// it holds, a file's read error or a stream's reset connection, is this,
    /// naming the archive, rather than [`Archive`](Self::Archive). It is the
    /// host's failure, and a retry may succeed where one of the archive's
    /// would not.
    #[non_exhaustive]
    Io {
        /// What the operation was doing.
        op: &'static str,
        /// The path the operation concerned.
        path: PathBuf,
        /// The underlying I/O error.
        source: io::Error,
    },
    /// The archive is malformed or truncated.
    ///
    /// What it declares is refused, or the compression it is wrapped in does
    /// not decode. The second carries the decoder's own failure as its
    /// [`source`](std::error::Error::source).
    #[non_exhaustive]
    Archive {
        /// The archive, as the caller named it: its file, or a stand-in for a
        /// stream that has none. Empty for an archive held in memory, which a
        /// caller names in an error of its own.
        path: PathBuf,
        /// The archive offset of the offending block, in bytes of the
        /// uncompressed stream.
        offset: u64,
        /// What was wrong.
        reason: String,
        /// The decoder's refusal of the compressed stream, where that is what
        /// was wrong.
        source: Option<io::Error>,
    },
    /// An archive entry attempted to reach outside the extraction root.
    ///
    /// The entry's path or hardlink target is absolute, contains `..`, or
    /// carries a NUL byte that would truncate it, or its resolution was carried
    /// out of the tree by a rename made while it ran. A symbolic link in the tree resolves
    /// inside the rootfs being extracted, as it does for the root itself, so it
    /// carries no entry outside: one naming a host path names the rootfs's own
    /// path of that name. Containment is enforced by the kernel during path
    /// resolution, not by inspecting the path text.
    ///
    /// This variant asserts a containment failure and nothing else. An entry
    /// refused for any other reason is [`EntryRefused`](Self::EntryRefused).
    #[non_exhaustive]
    EntryUnsafe {
        /// The entry's path as recorded in the archive.
        path: PathBuf,
        /// What was unsafe about it.
        reason: String,
    },
    /// An entry cannot be handled as it stands, for a reason that is not a
    /// containment failure.
    ///
    /// A malformed archive — a path component that is not a directory, a path
    /// through a loop of symbolic links, an empty symlink target — a source
    /// tree past a limit the copy protocol can carry
    /// (its depth, an entry name, a link target), or a source id the
    /// destination's identity map has no place for.
    ///
    /// Distinct from [`EntryUnsafe`](Self::EntryUnsafe), which means an entry
    /// tried to reach outside the tree it was being written into. Nothing here
    /// did.
    #[non_exhaustive]
    EntryRefused {
        /// The entry's path: as recorded in the archive, or as it sits in the
        /// source tree.
        path: PathBuf,
        /// Why it was refused.
        reason: String,
    },
    /// The file is not a tar archive, either as it stands or decompressed from
    /// a recognized compression format: it holds fewer bytes than one header,
    /// or its first block is no tar header.
    #[non_exhaustive]
    FormatUnrecognized {
        /// The file as it was given.
        path: PathBuf,
    },
    /// The run was cancelled through the observer.
    ///
    /// Reported by a provisioner whose [`ProvisionRequest::cancelled`] check
    /// answered `true`. [`ensure`] removes the staging tree, so the
    /// destination is left absent, as it is for any other failed run.
    Cancelled,
    /// A failure from a provisioner outside this crate.
    ///
    /// The stable channel through which a provisioner implemented elsewhere
    /// reports its own error type; build one with [`ProvisionError::other`].
    #[non_exhaustive]
    Other {
        /// The provisioner's own error.
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// A removal's destination names no tree: the path is empty, or has no
    /// final component, such as `.`, `..` or `/`.
    ///
    /// A removal unlinks its destination from the directory above it, so the
    /// path has to end in a name to unlink. An empty path is refused rather
    /// than read as one with nothing at it, since it is almost always a
    /// variable that was never set, and a removal of it would succeed having
    /// removed nothing.
    #[non_exhaustive]
    RemoveDestInvalid {
        /// The destination as it was given.
        path: PathBuf,
    },
    /// A tree could not be removed: it holds files owned through an
    /// identity map, and no delegate can establish that map to act on them.
    ///
    /// A range-mapped sandbox writes real ownership, so its rootfs can hold
    /// files the plain calling user cannot delete. [`remove`] escalates by
    /// re-entering the same map; this error is the escalation finding no
    /// delegate, with the reason naming what the host is missing.
    #[non_exhaustive]
    RemoveUnprivileged {
        /// The tree that could not be removed.
        path: PathBuf,
        /// The removal failure that triggered the escalation.
        source: io::Error,
        /// Why no delegate could establish the identity map.
        reason: String,
    },
    /// A tree could not be exported: it holds files owned through a range
    /// identity map, and no delegate can establish that map to read them at
    /// their intended ownership.
    ///
    /// [`export_tar`] re-enters the map the tree was built under so a file the
    /// rootfs means as a system id is read as that id, not the host
    /// subordinate id it is stored as. This error is that re-entry finding no
    /// delegate for a range map, with the reason naming what the host is
    /// missing.
    #[cfg(feature = "tarball")]
    #[non_exhaustive]
    ExportUnprivileged {
        /// The tree that could not be exported.
        path: PathBuf,
        /// Why no delegate could establish the identity map.
        reason: String,
    },
    /// An export's destination file lies inside the tree being exported.
    ///
    /// The archive would be a member of its own source: the walk reaches the
    /// file it is being written to, and what lands in the archive depends on
    /// how far the encoder had got when the walk arrived there. Reported by
    /// [`Export::write_to_path`], which names the destination and so can see
    /// it; [`Export::write_to`] takes a sink it cannot locate, and a caller
    /// that opens a file inside the tree itself gets the archive it asked for.
    #[cfg(feature = "tarball")]
    #[non_exhaustive]
    ExportDestInside {
        /// The destination as it was given.
        path: PathBuf,
        /// The tree it lies inside.
        rootfs: PathBuf,
    },
    /// A copy into a rootfs owned through a range map could not establish that
    /// map.
    ///
    /// Creating an entry owned by a mapped id needs a process inside the map,
    /// and no delegate could establish one.
    // The sentence links a feature-gated variant, so its doc text is gated on
    // the feature: present in the canonical all-features build, absent — link
    // and all — from a no-feature `cargo doc`.
    #[cfg_attr(
        feature = "tarball",
        doc = "
It is the mirror of [`ExportUnprivileged`](Self::ExportUnprivileged),
which arises for the same reason.
"
    )]
    #[non_exhaustive]
    CopyUnprivileged {
        /// The rootfs that could not be copied into.
        path: PathBuf,
        /// Why no delegate could establish the identity map.
        reason: String,
    },
    /// A file changed while it was being read, so the result could not
    /// reproduce it.
    ///
    /// A [`CopyIn`] reports it for a file in its source, and an export for a
    /// file in the tree it archives. Both commit a file's length before they
    /// read its contents, and the far side of the walk counts exactly that many
    /// bytes. A file that grew or shrank in between is therefore written
    /// truncated or zero-padded, and the run reports this rather than
    /// presenting the result as a copy. A copy also reports a name that stopped
    /// naming the file it had inspected before it opened it. A tree changing
    /// underneath a walk is something the caller would rather hear about than
    /// discover later.
    #[non_exhaustive]
    SourceChanged {
        /// The file that changed.
        path: PathBuf,
        /// The length the walk recorded for it.
        recorded: u64,
    },
    /// An overlay names no layer of a kind a [`ChangeSet`] needs: no upper,
    /// or no lower.
    #[non_exhaustive]
    OverlayLayerMissing {
        /// The kind of layer it names none of.
        layer: crate::OverlayLayer,
    },
    /// An [`Apply`] refused changes it was given, and wrote nothing.
    #[non_exhaustive]
    ApplyRefused {
        /// The target, as the caller named it.
        target: PathBuf,
        /// Each refused change, with why.
        refusals: Vec<ApplyRefusal>,
    },
    /// An [`Apply`] stopped while giving the entries it staged their names, or
    /// could not give a directory its mode and attributes: the target holds the
    /// changes in `applied` whole, and the one at `path` not at all or in part.
    #[non_exhaustive]
    ApplyIncomplete {
        /// The target, as the caller named it.
        target: PathBuf,
        /// The paths of the changes written, in the order they were.
        applied: Vec<PathBuf>,
        /// The path of the change the apply stopped at.
        path: PathBuf,
        /// What stopped it.
        source: io::Error,
    },
    /// A tree could not be worked on under the single-identity map: the
    /// calling process is not dumpable, so the child that enters the map
    /// cannot write it.
    ///
    /// An export, a copy in, and a removal that escalates work in a forked
    /// child under the tree's identity map, and under the single-identity map
    /// the child writes its own. The kernel gives a process it does not dump,
    /// and a child forked from it, `/proc/<pid>` files owned by root of its
    /// user namespace, which the child is not inside the namespace it created,
    /// so the run is refused before it forks; see
    /// [`Error::NotDumpable`](crate::Error::NotDumpable). A range map is
    /// written by a delegate, which this does not judge.
    #[non_exhaustive]
    NotDumpable {
        /// The tree the run was to work on.
        path: PathBuf,
    },
}

impl ProvisionError {
    /// This failure, reported inside an error of the caller's own that names
    /// `file` already: an [`Archive`](Self::Archive) refusal of that very file
    /// loses its path, and renders as one of an archive held in memory does,
    /// which its caller names. Any other failure is returned as it is.
    ///
    /// For a layer that reads a package file and reports a refusal of it in its
    /// own terms, so the rendered chain names the file once.
    #[cfg(any(feature = "debian", feature = "gentoo"))]
    pub(crate) fn named_by_caller(self, file: &Path) -> ProvisionError {
        match self {
            ProvisionError::Archive {
                path,
                offset,
                reason,
                source,
            } if path == file => ProvisionError::Archive {
                path: PathBuf::new(),
                offset,
                reason,
                source,
            },
            other => other,
        }
    }

    /// Wraps a provisioner's own error.
    ///
    /// The channel for a [`Provisioner`] implemented outside this crate: its
    /// error type travels intact and is reachable through
    /// [`source`](std::error::Error::source), so a consumer can downcast to it.
    /// The wrapper's own message says only that provisioning failed, and the
    /// provisioner's error is the next layer of the chain.
    ///
    /// # Example
    ///
    /// ```
    /// use std::error::Error as _;
    ///
    /// use ferroday_cage::ErrorChain;
    /// use ferroday_cage::provision::ProvisionError;
    ///
    /// let err = ProvisionError::other("the mirror rejected the request");
    /// let cause = err.source().expect("the provisioner's error");
    /// assert_eq!(cause.to_string(), "the mirror rejected the request");
    /// assert_eq!(
    ///     ErrorChain::new(&err).to_string(),
    ///     "provisioning failed: the mirror rejected the request",
    /// );
    /// ```
    pub fn other(source: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> ProvisionError {
        ProvisionError::Other {
            source: source.into(),
        }
    }
}

path_io_error! {
    ProvisionError,
    /// ```
    /// use std::fs;
    ///
    /// use ferroday_cage::provision::ProvisionError;
    ///
    /// # fn read(path: &std::path::Path) -> Result<Vec<u8>, ProvisionError> {
    /// fs::read(path).map_err(ProvisionError::at("reading", path))
    /// # }
    /// ```
}

impl fmt::Display for ProvisionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProvisionError::DestUnusable { path } if path.as_os_str().is_empty() => {
                f.write_str("cannot publish a rootfs at an empty path")
            }
            ProvisionError::DestUnusable { path } => write!(
                f,
                "cannot publish a rootfs at {}: the path has no final component or is not a directory",
                path.display(),
            ),
            // A path in this variant, and in the entry variants below, may be
            // an archive's own spelling of an entry, or a name a sandbox wrote
            // into a tree, so it is quoted: `{:?}` escapes a control character
            // rather than handing it to the terminal the error is printed on.
            // A path the caller configured reads the same way, which keeps one
            // rule per variant rather than one per site that builds it.
            ProvisionError::Io { op, path, .. } => {
                write!(f, "provisioning failed while {op} {path:?}")
            }
            ProvisionError::Archive {
                path,
                offset,
                reason,
                ..
            } if path.as_os_str().is_empty() => {
                write!(f, "malformed archive at offset {offset}: {reason}")
            }
            ProvisionError::Archive {
                path,
                offset,
                reason,
                ..
            } => write!(f, "malformed archive {path:?} at offset {offset}: {reason}"),
            ProvisionError::EntryUnsafe { path, reason } => write!(
                f,
                "the archive entry {path:?} reaches outside the extraction root: {reason}",
            ),
            ProvisionError::EntryRefused { path, reason } => {
                write!(f, "the entry {path:?} was refused: {reason}")
            }
            ProvisionError::FormatUnrecognized { path } => write!(
                f,
                "{} is not a tar archive, either as it stands or in a recognized compression \
                 format",
                path.display(),
            ),
            ProvisionError::Cancelled => f.write_str("provisioning was cancelled"),
            // The provisioner's own error says what failed; this layer says
            // only that it was provisioning, and leaves the rest to `source`.
            ProvisionError::Other { .. } => f.write_str("provisioning failed"),
            ProvisionError::RemoveDestInvalid { path } if path.as_os_str().is_empty() => {
                f.write_str("cannot remove a tree at an empty path")
            }
            ProvisionError::RemoveDestInvalid { path } => write!(
                f,
                "cannot remove {}: the path has no final component",
                path.display(),
            ),
            ProvisionError::RemoveUnprivileged { path, reason, .. } => write!(
                f,
                "cannot remove {}: the tree holds ids the caller cannot act on, and no delegate \
                 can establish the identity map to remove them ({reason})",
                path.display(),
            ),
            ProvisionError::CopyUnprivileged { path, reason } => write!(
                f,
                "cannot copy into {}: the rootfs is owned through a range identity map, \
                 and no delegate can establish the map to write it ({reason})",
                path.display(),
            ),
            ProvisionError::SourceChanged { path, recorded } => write!(
                f,
                "{path:?} changed while it was being read: {recorded} bytes were recorded for it, \
                 which is no longer what it holds",
            ),
            ProvisionError::OverlayLayerMissing { layer } => {
                write!(f, "the overlay names no {layer} layer")
            }
            ProvisionError::ApplyRefused { target, refusals } => {
                write!(
                    f,
                    "cannot apply the changes to {}: {} of them are refused",
                    target.display(),
                    refusals.len(),
                )?;
                for (at, refusal) in refusals.iter().take(REFUSALS_NAMED).enumerate() {
                    f.write_str(if at == 0 { " (" } else { "; " })?;
                    write!(f, "{refusal}")?;
                }
                match refusals.len().checked_sub(REFUSALS_NAMED) {
                    Some(0) | None if refusals.is_empty() => Ok(()),
                    Some(0) | None => f.write_str(")"),
                    Some(more) => write!(f, "; and {more} more)"),
                }
            }
            ProvisionError::ApplyIncomplete {
                target,
                applied,
                path,
                ..
            } => write!(
                f,
                "applying the changes to {} stopped at {path:?}, after {} were applied",
                target.display(),
                applied.len(),
            ),
            #[cfg(feature = "tarball")]
            ProvisionError::ExportUnprivileged { path, reason } => write!(
                f,
                "cannot export {}: the tree holds ids owned through a range identity map, \
                 and no delegate can establish the map to read them ({reason})",
                path.display(),
            ),
            #[cfg(feature = "tarball")]
            ProvisionError::ExportDestInside { path, rootfs } => write!(
                f,
                "cannot write the archive to {}: it lies inside {}, the tree being exported, \
                 so the archive would be a member of itself",
                path.display(),
                rootfs.display(),
            ),
            ProvisionError::NotDumpable { path } => write!(
                f,
                "cannot work on {} under the single-identity map: the calling process is not \
                 dumpable, so the child that enters the map cannot write it",
                path.display(),
            ),
        }
    }
}

/// How many refused changes [`ProvisionError::ApplyRefused`]'s message names;
/// its field holds them all.
const REFUSALS_NAMED: usize = 5;

impl std::error::Error for ProvisionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ProvisionError::Io { source, .. } => Some(source),
            ProvisionError::Archive {
                source: Some(source),
                ..
            } => Some(source),
            ProvisionError::Other { source } => Some(source.as_ref()),
            ProvisionError::RemoveUnprivileged { source, .. } => Some(source),
            ProvisionError::ApplyIncomplete { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// A rootfs publication, configured then run.
///
/// The extensible form of [`ensure`]: it takes the destination, a progress and
/// cancellation observer, and future options — a lock-free mode, a staleness
/// predicate — as methods here rather than as parameters of a free function.
///
/// # Example
///
/// ```no_run
/// # #[cfg(feature = "tarball")]
/// # fn main() -> Result<(), ferroday_cage::provision::ProvisionError> {
/// use ferroday_cage::provision::{Provision, ProvisionEvent, Tarball};
///
/// Provision::new("/var/cache/myapp/alpine-rootfs")
///     .observe(&mut |event: ProvisionEvent<'_>| eprintln!("{event:?}"))
///     .run(&mut Tarball::new("alpine-minirootfs.tar.gz"))?;
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "tarball"))]
/// # fn main() {}
/// ```
pub struct Provision<'obs> {
    dest: PathBuf,
    observer: Option<&'obs mut dyn ProvisionObserver>,
}

/// A delegate rendered by what it stands for, for the `Debug` impls of the
/// builders that hold one.
///
/// A fetcher, an observer, and an identity mapper are all supplied by the
/// caller as code behind a trait object. What a reader of a rendering wants
/// from one is whether it is there at all, so it renders as `<dyn Fetch>`
/// rather than as its contents, and an optional one as `Some(<dyn IdMapper>)`
/// or `None`.
///
/// [`IdMapper`](crate::IdMapper) does require `Debug`, so a mapper alone could
/// render its own. It does not, for two reasons: `Fetch` and
/// [`ProvisionObserver`] carry no such bound, so one delegate rendering unlike
/// the other two would be an inconsistency with nothing behind it, and a
/// caller's mapper is free to render at any length in a place that should stay
/// compact.
pub(crate) struct Delegate(pub(crate) &'static str);

impl fmt::Debug for Delegate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{}>", self.0)
    }
}

impl fmt::Debug for Provision<'_> {
    /// Renders the destination and whether an observer is attached. The
    /// observer itself is a caller's trait object, with nothing useful to show.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Provision")
            .field("dest", &self.dest)
            .field(
                "observer",
                &self
                    .observer
                    .as_ref()
                    .map(|_| Delegate("dyn ProvisionObserver")),
            )
            .finish()
    }
}

impl<'obs> Provision<'obs> {
    /// Returns a publication targeting `dest`.
    pub fn new(dest: impl AsRef<Path>) -> Provision<'obs> {
        Provision {
            dest: dest.as_ref().to_path_buf(),
            observer: None,
        }
    }

    /// Attaches a progress and cancellation observer to the run.
    ///
    /// The observer reaches the provisioner as
    /// [`ProvisionRequest::report`] and [`ProvisionRequest::cancelled`], so
    /// every provisioner speaks to it the same way. It hears the shared
    /// vocabulary, [`ProvisionEvent`], and stops any provisioner; a
    /// provisioner's own events reach only an observer bound to it, as an
    /// archive layer's `observe` binds one. A closure taking a
    /// [`ProvisionEvent`] is an observer that reports and never cancels.
    pub fn observe(mut self, observer: &'obs mut dyn ProvisionObserver) -> Provision<'obs> {
        self.observer = Some(observer);
        self
    }

    /// Publishes the rootfs, running `provisioner` if it is absent.
    ///
    /// # Errors
    ///
    /// As [`ensure`], plus [`ProvisionError::Cancelled`] when the observer
    /// stops the run.
    pub fn run(self, provisioner: &mut dyn Provisioner) -> Result<Provisioned, ProvisionError> {
        let Provision { dest, observer } = self;
        // Reborrowed explicitly, so the trait object's lifetime shortens to
        // this frame rather than staying pinned to the builder's.
        let mut observer = observer;
        let reborrowed: Option<&mut (dyn ProvisionObserver + '_)> = match &mut observer {
            Some(observer) => Some(&mut **observer),
            None => None,
        };
        ensure_inner(&dest, provisioner, reborrowed)
    }
}

/// A rootfs removal, configured then run.
///
/// The extensible form of [`remove`], and the one that names a caller-supplied
/// identity-map delegate.
///
/// # Example
///
/// ```no_run
/// # fn main() -> Result<(), ferroday_cage::provision::ProvisionError> {
/// use ferroday_cage::IdentityMap;
/// use ferroday_cage::provision::Remove;
///
/// Remove::new("/var/lib/myapp/rootfs")
///     .identity_map(IdentityMap::Subordinate)
///     .run()?;
/// # Ok(())
/// # }
/// ```
pub struct Remove {
    dest: PathBuf,
    /// The overlay work directory removed after `dest`, for a removal of an
    /// overlay upper.
    work: Option<PathBuf>,
    identity_map: crate::IdentityMap,
    id_mapper: Option<Arc<dyn crate::idmap::IdMapper>>,
    remove_lock: bool,
}

impl fmt::Debug for Remove {
    /// Renders the tree, the overlay work directory removed with it, the map
    /// both were written under, whether a caller-supplied mapper was given, and
    /// whether the publication lock is removed with the tree. The mapper
    /// renders by its presence rather than its contents.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Remove")
            .field("dest", &self.dest)
            .field("work", &self.work)
            .field("identity_map", &self.identity_map)
            .field(
                "id_mapper",
                &self.id_mapper.as_ref().map(|_| Delegate("dyn IdMapper")),
            )
            .field("remove_lock", &self.remove_lock)
            .finish()
    }
}

impl Remove {
    /// Returns a removal of the tree at `dest`.
    ///
    /// The identity map defaults to
    /// [`IdentityMap::Subordinate`](crate::IdentityMap::Subordinate), where a
    /// sandbox, an export and a [`CopyIn`] default to
    /// [`IdentityMap::Single`](crate::IdentityMap::Single). The difference is
    /// deliberate. A removal writes no ownership anywhere, so any map under
    /// which every owner in the tree is mapped removes it. The subordinate map
    /// maps every id the bundled delegates hand out, the caller as id 0 and its
    /// whole subordinate allocation, so it reaches a tree a single-mapped
    /// sandbox wrote as well as a range-mapped one. On a host where no delegate
    /// can establish it, a tree a single-mapped sandbox wrote is removed by
    /// naming [`Single`](crate::IdentityMap::Single).
    ///
    /// The publication lock beside `dest` is removed with the tree, matching
    /// [`remove`]; [`remove_lock(false)`](Self::remove_lock) is how a caller
    /// whose `dest` is not itself a published rootfs declines that.
    pub fn new(dest: impl AsRef<Path>) -> Remove {
        Remove {
            dest: dest.as_ref().to_path_buf(),
            work: None,
            identity_map: crate::IdentityMap::Subordinate,
            id_mapper: None,
            remove_lock: true,
        }
    }

    /// Returns a removal of the upper layer of an overlay root, together with
    /// the work directory the library manages beside it.
    ///
    /// Discarding the upper is how a run on
    /// [`overlay_rootfs`](crate::CageBuilder::overlay_rootfs) is reverted. The
    /// overlay also needs a work directory on the upper's filesystem, which the
    /// library creates as a hidden sibling of the upper and the kernel fills
    /// with a directory of mode `0`. This removes both, so nothing the overlay
    /// root created outlives it.
    ///
    /// Name the identity map the sandbox ran under with
    /// [`identity_map`](Self::identity_map): a sandbox's own default is
    /// [`IdentityMap::Single`](crate::IdentityMap::Single), while this
    /// builder's is the subordinate map, for the reason [`Remove::new`] gives.
    /// The map decides how an entry the calling user cannot remove is removed,
    /// so a tree a range-mapped sandbox wrote needs its map, and a single-mapped
    /// one needs no subordinate ids.
    ///
    /// The publication lock is not removed: an upper is not a published rootfs,
    /// so a `<upper>.lock` beside it is a path this removal has no claim to. An
    /// overlay that names its own work directory through
    /// [`Overlay::work`](crate::Overlay::work) removes that directory with a
    /// [`Remove::new`] of its own, with the lock declined.
    pub fn overlay_upper(upper: impl AsRef<Path>) -> Remove {
        let upper = upper.as_ref();
        Remove {
            dest: upper.to_path_buf(),
            work: crate::mechanism::overlay_work_dir(upper),
            identity_map: crate::IdentityMap::Subordinate,
            id_mapper: None,
            remove_lock: false,
        }
    }

    /// Sets the identity map the tree was written under.
    pub fn identity_map(mut self, map: crate::IdentityMap) -> Remove {
        self.identity_map = map;
        self
    }

    /// Removes through a caller-supplied identity-map delegate.
    ///
    /// Without one, the escalation resolves the bundled delegate chain. A tree
    /// whose ownership a site-specific mapper established — one allocating ids
    /// the bundled delegates would not — must be removed through that same
    /// mapper, so it can re-enter the map the tree was written under. The
    /// mapper and the [`identity_map`](Self::identity_map) must be the pair the
    /// tree was built under.
    ///
    /// The delegate is taken by value and kept, as every builder that takes one
    /// keeps it; [`CageBuilder::id_mapper`] says why.
    ///
    /// [`CageBuilder::id_mapper`]: crate::CageBuilder::id_mapper
    pub fn id_mapper(mut self, mapper: impl crate::idmap::IdMapper + 'static) -> Remove {
        self.id_mapper = Some(Arc::new(mapper));
        self
    }

    /// Removes through a delegate another builder already holds, or through
    /// the bundled chain for `None`: a staged build layer's disposal, which
    /// re-enters the delegate the layer was staged with.
    #[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
    pub(crate) fn shared_id_mapper(
        mut self,
        mapper: Option<Arc<dyn crate::idmap::IdMapper>>,
    ) -> Remove {
        self.id_mapper = mapper;
        self
    }

    /// Sets whether the `<dest>.lock` sibling goes with the tree.
    ///
    /// Defaults to `true`, because [`ensure`] wrote that file and a published
    /// rootfs and its lock round-trip together. Pass `false` for a `dest` that
    /// merely *contains* published rootfs trees rather than being one — a
    /// scratch directory, a cache, a work area holding several. There
    /// `<dest>.lock` is an unrelated path that the caller never named as a
    /// target, and removing it is a deletion outside the tree the caller asked
    /// about.
    ///
    /// The distinction is the caller's to make, because only the caller knows
    /// which of the two its `dest` is: both are directories, and a containing
    /// directory that happens to have no `.lock` sibling today is
    /// indistinguishable from a published one whose lock was already cleared.
    ///
    /// The tree itself is removed identically either way; this governs the
    /// sibling file only.
    ///
    /// The lock is also what a removal holds while it runs. A removal that
    /// takes the lock waits for a publication of the same destination to
    /// finish, and a publication waits for the removal in turn, so neither
    /// sees the other half done. A removal that declines the lock takes no part
    /// in that exclusion.
    pub fn remove_lock(mut self, remove: bool) -> Remove {
        self.remove_lock = remove;
        self
    }

    /// Removes the tree, and the overlay work directory beside it for an
    /// [`overlay_upper`](Self::overlay_upper) removal.
    ///
    /// # Errors
    ///
    /// As [`remove`].
    pub fn run(self) -> Result<(), ProvisionError> {
        remove_dest(
            &self.dest,
            &self.identity_map,
            self.id_mapper.as_ref(),
            self.remove_lock,
        )?;
        match &self.work {
            Some(work) => remove_dest(work, &self.identity_map, self.id_mapper.as_ref(), false),
            None => Ok(()),
        }
    }
}

/// Publishes a rootfs at `dest` atomically, provisioning it if absent.
///
/// The shorthand for [`Provision`], carrying only the inputs every publication
/// needs.
///
/// If `dest` already exists as a directory, it is taken as the previously
/// published rootfs and returned as [`Provisioned::Existing`] without
/// running the provisioner. Otherwise the provisioner fills a staging
/// directory beside `dest`, which is then renamed into place: `dest` only
/// ever appears complete, and an interrupted run cannot leave a
/// half-populated tree that a later caller would trust.
///
/// Concurrent calls — including from other processes — serialize on a
/// `<name>.lock` file beside `dest`; exactly one provisions and the rest
/// observe the published result. The lock file persists after the call, so a
/// later publication of the same destination serializes on the same inode;
/// [`remove`] deletes it along with the rootfs, and so also clears the one a
/// failed provision leaves beside no rootfs at all. Locking uses `flock`, so
/// `dest` should live on a local filesystem.
///
/// The lock, staging directory, and rename all operate on paths beside
/// `dest`, so `dest` must live under a directory the caller controls — not a
/// world-writable one such as a shared `/tmp`, where another user could
/// pre-plant those paths. The lock open refuses to follow a planted symlink,
/// and the staging cleanup removes a planted symlink rather than following it
/// into a removal of its target, but the parent's own path components are
/// trusted to be the caller's.
///
/// What a sandbox writes into the rootfs is live on the host: a file it makes
/// setuid is setuid to the calling user there, for any user who can reach it.
/// So the missing directories above `dest` are created owner-only, at mode
/// `0700`, and a parent that already exists, which keeps its mode, belongs
/// where no other user can reach the rootfs through it.
///
/// Before the rename, the staging tree's filesystem is synced, so a crash
/// after publication cannot leave truncated files behind the completed
/// rename.
///
/// The rename replaces nothing. A process that does not take the lock may
/// create `dest` after the check, and the publication then fails and leaves
/// what it made in place. A filesystem that does not support
/// `RENAME_NOREPLACE`, such as NFS, takes a plain rename instead, which
/// replaces such a directory if it is empty.
///
/// # Errors
///
/// Returns [`ProvisionError::DestUnusable`] when `dest` cannot host a
/// rootfs directory, any error of the provisioner itself, and
/// [`ProvisionError::Io`] for failures of the publication machinery. When
/// the provisioner fails, or the tree it built cannot be synced or published,
/// the staging directory is removed and `dest` is left as it was.
///
/// The two cleanups — the failed run's staging tree, and a previous run's stale
/// one — escalate with [`IdentityMap::Subordinate`](crate::IdentityMap::Subordinate)
/// and the bundled delegate chain, since nothing here names a map. A tree
/// provisioned under a caller-supplied mapper, or under an explicit
/// [`IdentityMap::Ranges`](crate::IdentityMap::Ranges) the bundled chain cannot
/// reproduce, therefore surfaces as
/// [`ProvisionError::RemoveUnprivileged`] rather than being cleaned; remove it
/// with [`Remove`] and the same map and delegate that wrote it.
pub fn ensure(
    dest: impl AsRef<Path>,
    provisioner: &mut dyn Provisioner,
) -> Result<Provisioned, ProvisionError> {
    ensure_inner(dest.as_ref(), provisioner, None)
}

/// The body of [`ensure`] and [`Provision::run`].
fn ensure_inner(
    dest: &Path,
    provisioner: &mut dyn Provisioner,
    observer: Option<&mut dyn ProvisionObserver>,
) -> Result<Provisioned, ProvisionError> {
    // Fast path: a published rootfs needs no lock.
    match fs::symlink_metadata(dest) {
        Ok(meta) if meta.is_dir() => return Ok(Provisioned::Existing),
        Ok(_) => {
            return Err(ProvisionError::DestUnusable {
                path: dest.to_path_buf(),
            });
        }
        Err(_) => {}
    }

    // A path with no final component names no directory to publish, and has
    // no lock beside it.
    let (Some(name), Some(lock_path)) = (dest.file_name(), lock_path(dest)) else {
        return Err(ProvisionError::DestUnusable {
            path: dest.to_path_buf(),
        });
    };
    let parent = crate::path::parent_of(dest);
    create_private_dirs(parent).map_err(|err| ProvisionError::io("creating", parent, err))?;

    // Held until this function returns, on the failure paths as on success.
    let _lock =
        lock_exclusive(&lock_path).map_err(|err| ProvisionError::io("locking", &lock_path, err))?;

    // Re-check under the lock: another caller may have finished the work
    // while this one waited.
    match fs::symlink_metadata(dest) {
        Ok(meta) if meta.is_dir() => return Ok(Provisioned::Existing),
        Ok(_) => {
            return Err(ProvisionError::DestUnusable {
                path: dest.to_path_buf(),
            });
        }
        Err(_) => {}
    }

    let mut staging_name = OsString::from(".");
    staging_name.push(name);
    staging_name.push(".staging");
    let staging = parent.join(staging_name);

    // A leftover staging tree is a crashed prior run; the lock guarantees
    // no live owner. The removal escalates through the identity map, since
    // the crashed run may have been range-mapped and left subordinate-owned
    // files. The removal never follows a symlink at the staging path: one
    // pre-planted there (in a world-writable parent) is removed as a link,
    // never followed into a removal of whatever it points at.
    match fs::symlink_metadata(&staging) {
        Ok(_) => remove_tree(&staging, &crate::IdentityMap::Subordinate, None)?,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(ProvisionError::io("inspecting", &staging, err)),
    }
    fs::create_dir(&staging).map_err(|err| ProvisionError::io("creating", &staging, err))?;

    // The observer is wrapped in a cell local to this frame, so its lifetime
    // and the staging path's unify — which `RefCell`'s invariance needs.
    let outcome = match observer {
        Some(observer) => {
            let cell = ObserverCell::new(observer);
            provisioner.provision(&ProvisionRequest::new(&staging).observed(&cell))
        }
        None => provisioner.provision(&ProvisionRequest::new(&staging)),
    };
    // A tree that failed to provision, or that could not be published, is
    // removed rather than left beside the destination. It may be a whole root
    // owned by subordinate ids, which the caller could not remove by hand.
    if let Err(err) = outcome.and_then(|()| publish(&staging, dest)) {
        let _ = remove_tree(&staging, &crate::IdentityMap::Subordinate, None);
        return Err(err);
    }

    let parent_dir =
        fs::File::open(parent).map_err(|err| ProvisionError::io("opening", parent, err))?;
    parent_dir
        .sync_all()
        .map_err(|err| ProvisionError::io("syncing", parent, err))?;

    Ok(Provisioned::Created)
}

/// Publishes the complete tree at `staging` as `dest`, by a rename that
/// replaces nothing.
///
/// The staging tree's filesystem is synced first, so the rename cannot become
/// durable ahead of the data it publishes.
///
/// [`ensure`] found nothing at `dest` under the lock, but the lock binds only
/// callers that take it. A plain `rename(2)` would replace an empty directory
/// another process made there since, so the rename is `RENAME_NOREPLACE`, and
/// whatever is at `dest` by then is left as it is. A filesystem that cannot
/// promise that, such as NFS, refuses the flag with `EINVAL`. There the
/// rename is a plain one, which still refuses a non-empty directory.
fn publish(staging: &Path, dest: &Path) -> Result<(), ProvisionError> {
    let staging_dir =
        fs::File::open(staging).map_err(|err| ProvisionError::io("opening", staging, err))?;
    rustix::fs::syncfs(&staging_dir)
        .map_err(|errno| ProvisionError::io("syncing", staging, errno.into()))?;
    drop(staging_dir);

    let cwd = rustix::fs::CWD;
    let renamed = match rustix::fs::renameat_with(
        cwd,
        staging,
        cwd,
        dest,
        rustix::fs::RenameFlags::NOREPLACE,
    ) {
        Err(Errno::INVAL) => fs::rename(staging, dest),
        renamed => renamed.map_err(io::Error::from),
    };
    renamed.map_err(|err| ProvisionError::io("publishing", dest, err))
}

/// Removes a rootfs directory, including one a range-mapped sandbox has
/// written.
///
/// The shorthand for [`Remove`], carrying only the inputs every removal needs.
///
/// A sandbox under a [range identity map](crate::IdentityMap) writes real
/// ownership: files it chowned to non-root ids are owned by subordinate ids
/// on the host, which the calling user cannot delete. This removal starts as
/// the calling user and, when ownership or a directory's own mode refuses it,
/// re-enters the same map. A forked process unshares a user namespace, the
/// bundled delegates establish the subordinate map for it, and the tree is
/// deleted from inside, where the ids are the caller's own. The rootless
/// container runtimes' `unshare rm` pattern, as a library call.
///
/// Both attempts walk the tree iteratively, holding a few descriptors and no
/// stack per level, and never follow a symbolic link. A tree a sandbox nested
/// arbitrarily deep therefore costs what a shallow one does, where a recursive
/// removal would exhaust the descriptor table or the stack.
///
/// Removing a path that does not exist is not an error, so the call is
/// idempotent; a path that is not a directory is removed as the file it is. A
/// path that cannot name a tree, an empty one or one with no final component
/// such as `.`, is refused before anything is touched.
///
/// The `<name>.lock` file [`ensure`] leaves beside the destination goes with
/// it, so create and destroy round-trip and nothing is left behind. The removal
/// holds that lock while it runs, so it waits for a publication of the same
/// destination in progress, and one that starts meanwhile waits for it. A
/// destination that was never published through `ensure` has no lock to
/// remove, and a removal of a destination whose provision failed clears the
/// lock that was left beside no rootfs. A caller whose destination *contains*
/// published trees rather than being one wants
/// [`Remove::remove_lock(false)`](Remove::remove_lock) instead, so the sibling
/// of a path it never published stays where it is.
///
/// # Errors
///
/// [`ProvisionError::RemoveDestInvalid`] for a destination that names no tree,
/// [`ProvisionError::Io`] for an ordinary removal failure, and
/// [`ProvisionError::RemoveUnprivileged`] when the tree needs the identity
/// map and no delegate can establish one — the reason names what the host
/// is missing.
///
/// The escalation resolves the bundled delegate chain for the subordinate
/// map, which covers a tree written under
/// [`IdentityMap::Subordinate`](crate::IdentityMap::Subordinate) or a
/// bundled-delegate [`IdentityMap::Ranges`](crate::IdentityMap::Ranges). For a
/// tree built under a caller-supplied delegate, use [`Remove::id_mapper`].
pub fn remove(dest: impl AsRef<Path>) -> Result<(), ProvisionError> {
    remove_dest(dest.as_ref(), &crate::IdentityMap::Subordinate, None, true)
}

/// The shared body of [`remove`] and [`Remove::run`]: take the publication lock
/// [`ensure`] keeps beside `dest`, remove whatever is at `dest` with the given
/// resolution, and delete the lock file while still holding it.
///
/// `lock` says whether the lock takes part at all. [`Remove::remove_lock`]
/// clears it, for a `dest` that holds published trees rather than being one.
///
/// The lock file is deleted after the tree, so a failure to delete the rootfs
/// leaves the lock guarding it. Deleting it while it is held is what keeps a
/// waiting publication honest: the publication is granted a lock on a file no
/// longer at the path, notices, and takes the lock again on the file a later
/// caller creates there, rather than proceeding beside it. A destination that
/// was never published through [`ensure`] has no lock until this creates one
/// to hold, which is not a way to tell a published destination from a
/// containing one: that is why [`Remove::remove_lock`] is a caller-supplied
/// flag rather than this probing for it.
fn remove_dest(
    dest: &Path,
    map: &crate::IdentityMap,
    mapper: Option<&Arc<dyn crate::idmap::IdMapper>>,
    lock: bool,
) -> Result<(), ProvisionError> {
    // Ahead of the lock and the absence check, so a path that cannot name a
    // tree is refused whether or not something is there.
    removal_leaf(dest)?;
    let held = match lock_path(dest).filter(|_| lock) {
        // Nothing at either path is nothing to remove and no lock to delete,
        // so there is no publication to exclude, and no lock file to create in
        // a directory that may not take one.
        Some(path) if !occupied(dest)? && !occupied(&path)? => return Ok(()),
        Some(path) => match lock_exclusive(&path) {
            Ok(held) => Some((path, held)),
            // The destination's directory went away in between, and with it
            // anything to remove.
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => return Err(ProvisionError::io("locking", &path, err)),
        },
        None => None,
    };

    match fs::symlink_metadata(dest) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(ProvisionError::io("inspecting", dest, err)),
        Ok(_) => remove_tree(dest, map, mapper)?,
    }

    if let Some((path, _held)) = held {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(ProvisionError::io("removing", &path, err)),
        }
    }
    Ok(())
}

/// Whether anything is at `path`, a symbolic link included, without following
/// one.
fn occupied(path: &Path) -> Result<bool, ProvisionError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(ProvisionError::io("inspecting", path, err)),
    }
}

/// The name of the publication lock [`ensure`] keeps beside a destination of
/// this name: `<name>.lock`.
fn lock_name(name: &std::ffi::OsStr) -> OsString {
    let mut lock = name.to_os_string();
    lock.push(".lock");
    lock
}

/// The path of the publication lock beside `dest`, or `None` for a path with no
/// final component, which [`ensure`] refuses to publish at.
fn lock_path(dest: &Path) -> Option<PathBuf> {
    let name = dest.file_name()?;
    Some(crate::path::parent_of(dest).join(lock_name(name)))
}

/// The mode of a directory the library creates on the host above a tree a
/// sandbox writes: a provisioned root, or an overlay upper.
///
/// Owner-only, because what a sandbox writes is live on the host. A file it
/// makes setuid is setuid to the host id that owns it, the calling user's for
/// what the sandbox's root made, and a directory it makes world-writable, as
/// a root's `/tmp` is, any local user can write into. A directory only its
/// owner can search closes the tree beneath it to every other user. The
/// tree's own top cannot be that directory: it is the sandbox's `/`, or the
/// merged directory an upper stands for, and keeps the mode the sandbox's
/// other ids need there.
pub(crate) const PRIVATE_DIR_MODE: u32 = 0o700;

/// Creates the directory `dir` and every missing directory above it at
/// [`PRIVATE_DIR_MODE`]: the directories a tree a sandbox writes lies in, as
/// far as the library makes them. A directory already there keeps the mode its
/// owner gave it.
///
/// The process umask narrows the mode as it narrows any `mkdir`'s, and can
/// only remove the owner's own bits from it.
pub(crate) fn create_private_dirs(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;

    fs::DirBuilder::new()
        .recursive(true)
        .mode(PRIVATE_DIR_MODE)
        .create(dir)
}

/// How many times [`lock_exclusive`] takes its lock again after the file it
/// locked was removed from the path while it waited.
///
/// One retry answers an ordinary removal; each further one needs another
/// removal to complete in the moment between an open and its lock. The bound
/// exists for the reason the resolution retries have one: the lock file sits
/// in a directory this crate does not control, and something deleting it in a
/// loop must not be able to hold a caller in this one forever.
const LOCK_ATTEMPTS: u32 = 16;

/// Takes an exclusive `flock` on the lock file at `path`, creating it if
/// absent, and returns the descriptor that holds it. Dropping the descriptor
/// releases the lock.
///
/// The one answer to taking a lock file, which [`ensure`] serializes
/// publications on and the Debian pool serializes its publishes on:
///
/// - `O_NOFOLLOW`, so a symbolic link pre-planted at the path cannot redirect
///   the lock, and with it the work the lock serializes, elsewhere.
/// - `O_CLOEXEC`, so a process the holder spawns does not inherit the
///   descriptor. A `flock` belongs to the open file description, so an
///   inherited copy keeps the lock held until that process exits as well,
///   whenever the holder itself lets go.
/// - `O_NONBLOCK`, and only a regular file kept, so a named pipe planted at
///   the path cannot hold the open waiting for a reader that never comes, as
///   the crate's other opens of names it does not control refuse to wait. The
///   descriptor does nothing but hold the lock, which the flag leaves alone,
///   so it is kept.
/// - Once the lock is granted, the path is checked to still name the file that
///   was locked. A removal deletes a lock file while it holds it, and a caller
///   that had opened the file before the deletion is granted a lock no later
///   caller can see. It takes the lock again on the file now at the path.
///
/// The wait for the lock is unbounded, which is what a caller that meets
/// contention wants: the work behind the lock rather than an error.
pub(crate) fn lock_exclusive(path: &Path) -> io::Result<std::os::fd::OwnedFd> {
    for _ in 0..LOCK_ATTEMPTS {
        let lock = rustix::fs::open(
            path,
            OFlags::CREATE
                | OFlags::WRONLY
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::NOCTTY
                | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::ROTH,
        )?;
        let held = rustix::fs::fstat(&lock)?;
        if rustix::fs::FileType::from_raw_mode(held.st_mode) != rustix::fs::FileType::RegularFile {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the lock file is not a regular file",
            ));
        }
        // The call `clippy.toml` sends every other site here for: this is
        // that answer.
        #[expect(clippy::disallowed_methods)]
        let locked = frame::retry_on_intr!(rustix::fs::flock(&lock, FlockOperation::LockExclusive));
        locked?;
        match rustix::fs::lstat(path) {
            Ok(named) if named.st_dev == held.st_dev && named.st_ino == held.st_ino => {
                return Ok(lock);
            }
            // Removed, or removed and created again, while this waited.
            Ok(_) | Err(Errno::NOENT) => continue,
            Err(errno) => return Err(errno.into()),
        }
    }
    Err(Errno::AGAIN.into())
}

/// Removes whatever is at `dest` — a directory tree, a file, a symbolic link —
/// as the calling user first, escalated through the identity map when
/// ownership or a directory's own mode refuses that.
///
/// Both attempts take [`delete_tree`](crate::mechanism::delete_tree)'s walk:
/// iterative, a few descriptors at any depth, never following a symbolic link.
/// It is the answer to removing a tree untrusted code may have written, where
/// `std::fs::remove_dir_all` recurses with a descriptor and a stack frame per
/// level and a sandbox can nest a tree deep enough to exhaust either.
///
/// The escalation re-enters `map`: a range map through `mapper` when one is
/// supplied and the bundled delegate chain otherwise, and a single-identity
/// map written by the removal child itself. The single map is worth
/// re-entering even though its ids are the caller's own already, because the
/// child holds `CAP_DAC_OVERRIDE` and `CAP_FOWNER` over them there: a
/// directory whose own mode denies the search or write the deletion needs
/// refuses the caller and yields to the mapped child.
///
/// Only those refusals, `EACCES` and `EPERM`, escalate. Every other failure is
/// one the mapped child would meet in the same place — a read-only filesystem,
/// a mount point in the tree — and is reported as the caller's own, rather than
/// as an escalation that a host without a delegate could not attempt.
///
/// Also used by [`ensure`]'s staging cleanup, so a crashed provisioning run
/// cannot wedge the destination.
pub(crate) fn remove_tree(
    dest: &Path,
    map: &crate::IdentityMap,
    mapper: Option<&Arc<dyn crate::idmap::IdMapper>>,
) -> Result<(), ProvisionError> {
    use std::os::unix::ffi::OsStrExt;

    let (parent, leaf) = parent_and_leaf(dest)?;
    let denied = match delete_in_process(parent, &leaf) {
        Ok(()) => return Ok(()),
        Err(errno @ (Errno::ACCESS | Errno::PERM)) => io::Error::from(errno),
        Err(errno) => return Err(ProvisionError::io("removing", dest, errno.into())),
    };

    let unprivileged = |source: io::Error, reason: String| ProvisionError::RemoveUnprivileged {
        path: dest.to_path_buf(),
        source,
        reason,
    };

    // The map to re-enter: the single map the child writes itself, or the
    // delegate and extents a range map is applied through.
    let map_source = match identity::compose_child_map(map, mapper) {
        Ok(source) => source,
        Err(reason) => return Err(unprivileged(denied, reason)),
    };
    map_source.ensure_writable(dest)?;

    let parent_c = std::ffi::CString::new(parent.as_os_str().as_bytes()).map_err(|_| {
        ProvisionError::io(
            "removing",
            dest,
            io::Error::from(io::ErrorKind::InvalidInput),
        )
    })?;

    crate::mechanism::remove_tree_mapped(&parent_c, &leaf, map_source.child_map()).map_err(
        |failure| match failure {
            crate::mechanism::RemoveFailure::Step { step, errno } => {
                ProvisionError::io(step.describe(), dest, io::Error::from_raw_os_error(errno))
            }
            crate::mechanism::RemoveFailure::Map(err) => {
                unprivileged(denied, crate::failure::ErrorChain::new(&err).to_string())
            }
            crate::mechanism::RemoveFailure::Malformed => ProvisionError::io(
                "reading the removal process's outcome",
                dest,
                io::Error::from_raw_os_error(Errno::PROTO.raw_os_error()),
            ),
        },
    )
}

/// The final component a removal unlinks `dest` by, or
/// [`ProvisionError::RemoveDestInvalid`] for a path with none: an empty one, or
/// one such as `.`, `..` or `/`.
fn removal_leaf(dest: &Path) -> Result<&std::ffi::OsStr, ProvisionError> {
    dest.file_name()
        .ok_or_else(|| ProvisionError::RemoveDestInvalid {
            path: dest.to_path_buf(),
        })
}

/// `dest`'s directory and final component, in the shapes the removal walk takes
/// them: a path to open and a name to resolve against it.
fn parent_and_leaf(dest: &Path) -> Result<(&Path, std::ffi::CString), ProvisionError> {
    use std::os::unix::ffi::OsStrExt;

    let leaf = removal_leaf(dest)?;
    let parent = crate::path::parent_of(dest);
    let leaf = std::ffi::CString::new(leaf.as_bytes()).map_err(|_| {
        ProvisionError::io(
            "removing",
            dest,
            io::Error::from(io::ErrorKind::InvalidInput),
        )
    })?;
    Ok((parent, leaf))
}

/// Deletes `leaf` under the directory at `parent` as the calling user, through
/// the walk every removal takes.
fn delete_in_process(parent: &Path, leaf: &std::ffi::CStr) -> Result<(), Errno> {
    let parent = rustix::fs::open(
        parent,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    crate::mechanism::delete_tree(std::os::fd::AsFd::as_fd(&parent), leaf)
}

/// A writer that forwards to an inner writer until a byte ceiling is crossed,
/// then fails.
///
/// It bounds what an untrusted producer can make the caller buffer, in the one
/// place the bound cannot be ignored. A mirror is free to answer a request for
/// a few megabytes with gigabytes whatever its framing claimed, and a
/// caller-supplied [`Fetch`] is free to ignore the size a request declares; a
/// gzip segment is free to expand a kilobyte into a gigabyte. In every case the
/// digest that would catch the substitution runs only after the bytes have been
/// spent, so the sink is where the ceiling belongs.
#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
pub(crate) struct LimitedWriter<W> {
    inner: W,
    remaining: u64,
}

#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
impl<W: io::Write> LimitedWriter<W> {
    /// Wraps `inner`, failing the write that would carry it past `limit` bytes
    /// in total.
    ///
    /// Generic over the writer rather than fixed to a `&mut dyn Write`, because
    /// a batched fetch hands each job a sink of its own to own for the length
    /// of the batch. A borrowed writer still fits: `&mut W` is a `Write`.
    pub(crate) fn new(inner: W, limit: u64) -> LimitedWriter<W> {
        LimitedWriter {
            inner,
            remaining: limit,
        }
    }

    /// The writer back, once the cap has done its work.
    pub(crate) fn into_inner(self) -> W {
        self.inner
    }
}

#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
impl<W: io::Write> io::Write for LimitedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() as u64 > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the stream exceeded the maximum size accepted for it",
            ));
        }
        let written = self.inner.write(buf)?;
        self.remaining -= written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// The current time as a Unix timestamp, or `None` if the clock is before
/// the epoch (which would make a freshness check meaningless).
///
/// Here rather than in any one layer because reading the wall clock is nobody's
/// question: a signature's validity window, a release's deadline, and the
/// timestamp a published pool stamps are three layers' worth of caller, and a
/// second reading of the clock is a second answer to when it is.
#[cfg(any(feature = "debian", feature = "gentoo"))]
pub(crate) fn now_epoch() -> Option<i64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|since| since.as_secs() as i64)
}

/// A file written beside the entry it is to become, and published by renaming
/// it onto that entry.
///
/// This is how everything the crate publishes into a directory others read is
/// written: a downloaded package or tarball, a copy of a cached package, a pool
/// file, an exported archive. The bytes go to the staging file, the caller
/// checks or syncs what it needs to, and only then does
/// [`publish`](Self::publish) rename it over the destination. Nothing at the
/// destination is ever a file still being written, and a destination that
/// already held a complete file keeps it until the new one is complete too.
///
/// The staging name is a hidden sibling of the destination, unique to the call
/// that made it, so the rename stays within one directory and one filesystem,
/// and concurrent writers of one destination each stage their own file. It
/// begins with as much of the destination's name as a name has room for. That is
/// provisions sharing a package cache, publishers sharing a pool, or two
/// threads exporting to one archive. A staging name shared between them would
/// let one writer's rename consume the other's file, publishing a file still
/// being written and failing the second writer with `ENOENT`. A name keyed to
/// the process alone is shared that way by every thread in it.
///
/// The file is created exclusively, which establishes that the name is this
/// call's alone and refuses a symbolic link planted at it rather than writing
/// through it. Nothing already at the name is ever removed to make room. What
/// is removed is this call's own file, when the value is dropped unpublished,
/// so a failure at any step leaves nothing behind in a directory that outlives
/// the call and never reuses the name.
///
/// A process killed outright runs no drop, and leaves its staging file. So the
/// file is held under an `flock` for as long as the value lives, which is what
/// tells one being written from one whose writer is gone: [`sweep`] removes
/// those, and a package cache is swept that way each time a run creates it.
/// A filesystem that keeps no locks stages its files unlocked, and a sweep,
/// which cannot lock them either, leaves them.
///
/// [`sweep`]: Self::sweep
#[cfg(feature = "tarball")]
pub(crate) struct Staged {
    /// The directory the staging file and its destination are in, resolved
    /// once: the staging file is made, published and removed relative to it,
    /// so a link put on the directory's path meanwhile redirects none of them.
    dir: std::os::fd::OwnedFd,
    /// The staging file's name in `dir`.
    staging: OsString,
    /// The destination's name in `dir`, which the rename publishes it at.
    dest: OsString,
    /// The staging file's path, which names it in a failure.
    path: PathBuf,
    /// Whether the rename happened, after which the name is no longer this
    /// value's to remove.
    published: bool,
    /// A descriptor of the staging file, sharing the open file description the
    /// lock is held on, so the lock lasts as long as this value does whether
    /// or not the caller keeps the file it was handed.
    _held: std::os::fd::OwnedFd,
}

/// What every staging file's name ends with.
#[cfg(feature = "tarball")]
const PARTIAL: &str = ".partial";

/// The most of a destination's name its staging name repeats: what a name of
/// the longest kind has room for beside the two dots, the unique digits and
/// [`PARTIAL`]. A destination may have the longest name there is, and what is
/// repeated only tells whoever lists the directory what the file was for.
#[cfg(feature = "tarball")]
const STAGED_NAME: usize =
    crate::mechanism::bounds::NAME_MAX - 2 - crate::host::UNIQUE_HEX_DIGITS - PARTIAL.len();

/// The mode a staging file is created at, which the umask can only narrow: no
/// user but its owner can write it, so bytes read back from it after a check
/// are the bytes the check read, whatever the umask or a shared cache's
/// directory would otherwise allow. A published file keeps it.
#[cfg(feature = "tarball")]
const STAGED_MODE: u32 = 0o644;

/// How many staging names [`Staged::beside`] tries before giving up, each one
/// lost to a [`Staged::sweep`] that took the file in the moment between its
/// creation and its lock.
///
/// One retry answers that; the bound is there for the reason
/// [`LOCK_ATTEMPTS`] is.
#[cfg(feature = "tarball")]
const STAGE_ATTEMPTS: u32 = 16;

#[cfg(feature = "tarball")]
impl Staged {
    /// Creates the staging file for `dest`, returning it with a descriptor open
    /// for reading and writing.
    ///
    /// Readable as well as writable so that what was written can be read back
    /// and checked through the descriptor that wrote it, before it is
    /// published, rather than through a second open of a name.
    ///
    /// The file is locked before it is handed back, and checked to still be at
    /// its name once it is: a [`sweep`](Self::sweep) that found it in the
    /// moment before the lock may have taken it, and a name it removed is
    /// given up for a fresh one.
    ///
    /// A `dest` that names no file, such as `/` or a path ending in `..`, is
    /// refused with [`io::ErrorKind::InvalidInput`]: a staging name is the
    /// destination's own name with a suffix, and it has none.
    pub(crate) fn beside(dest: &Path) -> io::Result<(Staged, fs::File)> {
        let dir = rustix::fs::open(
            crate::path::parent_of(dest),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Staged::beside_in(dir, dest)
    }

    /// [`beside`](Self::beside), in `dir`, a directory the caller holds,
    /// which `dest`'s path names: for a destination whose directory the caller
    /// resolved without following a link, which a resolution of the path here
    /// would follow.
    pub(crate) fn beside_in(
        dir: std::os::fd::OwnedFd,
        dest: &Path,
    ) -> io::Result<(Staged, fs::File)> {
        use std::os::unix::ffi::OsStrExt as _;

        use rustix::fs::AtFlags;

        let name = dest.file_name().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} names no file to stage beside", dest.display()),
            )
        })?;
        let repeated = &name.as_bytes()[..name.len().min(STAGED_NAME)];
        for _ in 0..STAGE_ATTEMPTS {
            let mut staging = OsString::from(".");
            staging.push(std::ffi::OsStr::from_bytes(repeated));
            staging.push(format!(".{}{PARTIAL}", crate::host::unique_hex()));
            let file = fs::File::from(rustix::fs::openat(
                &dir,
                &staging,
                OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
                Mode::from_raw_mode(STAGED_MODE),
            )?);
            let held = match try_lock(&file) {
                Ok(Locked::Held | Locked::Unsupported) => {
                    rustix::io::fcntl_dupfd_cloexec(&file, 0).map_err(io::Error::from)
                }
                // A sweep holds it, and is removing it.
                Ok(Locked::Elsewhere) => continue,
                Err(err) => Err(err),
            };
            let named =
                held.and_then(|held| still_named(&dir, &staging, &held).map(|named| (held, named)));
            let held = match named {
                Ok((held, true)) => held,
                Ok((_, false)) => continue,
                Err(err) => {
                    let _ = rustix::fs::unlinkat(&dir, &staging, AtFlags::empty());
                    return Err(err);
                }
            };
            let staged = Staged {
                path: crate::path::parent_of(dest).join(&staging),
                dir,
                staging,
                dest: name.to_os_string(),
                published: false,
                _held: held,
            };
            return Ok((staged, file));
        }
        Err(Errno::AGAIN.into())
    }

    /// Removes the staging files in `dir` that nothing is writing: what a run
    /// killed outright, rather than unwound, left behind there.
    ///
    /// A staging file is locked for as long as the value that made it lives,
    /// in this process or another, so one whose lock is free has no writer.
    /// It is removed only while this holds that lock and its name still holds
    /// the file that was locked, and only a name of the shape
    /// [`beside`](Self::beside) gives is looked at, so a file of anyone else's
    /// that happens to end in `.partial` is left alone. Anything at such a name
    /// that is not a regular file is left too.
    ///
    /// Best effort, as the removal a drop makes is: a directory that cannot be
    /// read, or a file that cannot be opened, locked, or removed, is left as it
    /// is, and what the sweep was for, the run, goes on.
    #[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
    pub(crate) fn sweep(dir: &Path) {
        let Ok(handle) = rustix::fs::open(
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return;
        };
        Staged::sweep_handle(&handle);
    }

    /// [`sweep`](Self::sweep), of the directory `dir` holds.
    #[cfg(feature = "gentoo")]
    pub(crate) fn sweep_in(dir: std::os::fd::BorrowedFd<'_>) {
        let Ok(handle) = rustix::fs::openat(
            dir,
            c".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return;
        };
        Staged::sweep_handle(&handle);
    }

    /// [`sweep`](Self::sweep), of the directory `handle` holds open for
    /// reading.
    #[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
    fn sweep_handle(handle: &std::os::fd::OwnedFd) {
        use std::os::fd::AsFd as _;

        use rustix::fs::{AtFlags, FileType};

        let Ok(entries) = rustix::fs::Dir::read_from(handle) else {
            return;
        };
        let names: Vec<std::ffi::CString> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_owned())
            .filter(|name| is_staging_name(name.to_bytes()))
            .collect();
        for name in names {
            let Ok(typed) = rustix::fs::statat(handle, &name, AtFlags::SYMLINK_NOFOLLOW) else {
                continue;
            };
            if FileType::from_raw_mode(typed.st_mode) != FileType::RegularFile {
                continue;
            }
            let Ok(file) =
                containment::open_typed_file(handle.as_fd(), &name, &typed, OFlags::RDONLY)
            else {
                continue;
            };
            if !matches!(try_lock(&file), Ok(Locked::Held)) {
                continue;
            }
            let still = rustix::fs::statat(handle, &name, AtFlags::SYMLINK_NOFOLLOW);
            if still.is_ok_and(|now| now.st_dev == typed.st_dev && now.st_ino == typed.st_ino) {
                let _ = rustix::fs::unlinkat(handle, &name, AtFlags::empty());
            }
        }
    }

    /// The staging file's own name, for a failure that is the staging file's.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Renames the staging file onto its destination.
    ///
    /// A descriptor the caller still holds keeps reading the file it opened,
    /// which after the rename is the published entry. A failed rename leaves
    /// the destination as it was, and the staging file goes when the value is
    /// dropped.
    pub(crate) fn publish(mut self) -> io::Result<()> {
        rustix::fs::renameat(&self.dir, &self.staging, &self.dir, &self.dest)?;
        self.published = true;
        Ok(())
    }
}

#[cfg(feature = "tarball")]
impl Drop for Staged {
    fn drop(&mut self) {
        if !self.published {
            // Best effort, as a drop must be. The name is unique to this call,
            // so what is removed is this call's own file and nothing else.
            let _ = rustix::fs::unlinkat(&self.dir, &self.staging, rustix::fs::AtFlags::empty());
        }
    }
}

/// What [`try_lock`] made of a staging file's lock.
#[cfg(feature = "tarball")]
enum Locked {
    /// This descriptor holds it now.
    Held,
    /// Another holds it, and the file is being written or being swept.
    Elsewhere,
    /// The filesystem keeps no locks.
    Unsupported,
}

/// Takes an exclusive `flock` on a staging file without waiting.
#[cfg(feature = "tarball")]
fn try_lock(file: &impl std::os::fd::AsFd) -> io::Result<Locked> {
    // `lock_exclusive` takes a lock file and waits its turn for it. A staging
    // file is locked by the call that created it, or tried by a sweep that
    // passes over one in use, and neither waits.
    #[expect(clippy::disallowed_methods)]
    let locked = frame::retry_on_intr!(rustix::fs::flock(
        file,
        FlockOperation::NonBlockingLockExclusive
    ));
    match locked {
        Ok(()) => Ok(Locked::Held),
        Err(Errno::WOULDBLOCK) => Ok(Locked::Elsewhere),
        Err(Errno::NOLCK | Errno::NOTSUP) => Ok(Locked::Unsupported),
        Err(errno) => Err(errno.into()),
    }
}

/// Whether `name` in `dir` still names the file `held` is a descriptor of.
#[cfg(feature = "tarball")]
fn still_named(
    dir: &std::os::fd::OwnedFd,
    name: &OsString,
    held: &std::os::fd::OwnedFd,
) -> io::Result<bool> {
    let held = rustix::fs::fstat(held)?;
    match rustix::fs::statat(dir, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(named) => Ok(named.st_dev == held.st_dev && named.st_ino == held.st_ino),
        Err(Errno::NOENT) => Ok(false),
        Err(errno) => Err(errno.into()),
    }
}

/// Whether `name` has the shape [`Staged::beside`] gives a staging file: a
/// dot, the destination's name or its beginning, a dot and the lowercase hex digits
/// [`host::unique_hex`](crate::host::unique_hex) writes, and [`PARTIAL`].
#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
fn is_staging_name(name: &[u8]) -> bool {
    let Some(rest) = name
        .strip_prefix(b".")
        .and_then(|rest| rest.strip_suffix(PARTIAL.as_bytes()))
    else {
        return false;
    };
    let Some(dot) = rest.iter().rposition(|byte| *byte == b'.') else {
        return false;
    };
    let (dest, hex) = (&rest[..dot], &rest[dot + 1..]);
    !dest.is_empty()
        && hex.len() == crate::host::UNIQUE_HEX_DIGITS
        && hex
            .iter()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Writes bytes to `dest` atomically and durably, through a [`Staged`] file
/// renamed onto it.
///
/// For bytes already in hand, such as a pool's index files or a digest document
/// a cache keeps. What arrives as a stream is staged the same way at the point
/// it is written to disk.
///
/// The staging file is synced before the rename, and the directory after it, so
/// once this returns the name holds the new bytes across a crash, and never a
/// file a crash left short. Not every file written here is checked when it is
/// read back. A pool's `Release` is the document digests are read from, and no
/// digest covers it. A publish merges into the `Packages` the pool already
/// holds without verifying it, so a short one would drop every package
/// published before. A by-hash index copy is never rewritten once its name
/// exists, so a short one would never be repaired.
///
/// Its errors are bare `io::Error`s, naming no path, for the caller to wrap
/// against the destination it asked for.
#[cfg(any(feature = "debian", feature = "gentoo"))]
pub(crate) fn write_atomically(dest: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write as _;

    let (staged, mut file) = Staged::beside(dest)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    staged.publish()?;
    fs::File::open(crate::path::parent_of(dest))?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch::Scratch;

    struct Touch;

    impl Provisioner for Touch {
        fn provision(&mut self, request: &ProvisionRequest<'_>) -> Result<(), ProvisionError> {
            let staging = request.staging();
            fs::write(staging.join("marker"), b"provisioned")
                .map_err(|err| ProvisionError::io("writing", staging, err))
        }
    }

    struct Fail;

    impl Provisioner for Fail {
        fn provision(&mut self, _request: &ProvisionRequest<'_>) -> Result<(), ProvisionError> {
            Err(ProvisionError::other("deliberate failure"))
        }
    }
    #[test]
    fn remove_is_idempotent_on_a_missing_path() {
        let dir = Scratch::for_test("provision", "remove-missing");
        remove(dir.join("never-created")).expect("removing nothing is not an error");
    }

    #[test]
    fn a_removal_refuses_a_path_that_names_no_tree() {
        // An empty path is an unset variable rather than a path with nothing at
        // it, and a path with no final component has no name to unlink from
        // its directory. Each is refused as a removal, through every entry
        // point, whether or not something is there.
        let dir = Scratch::for_test("provision", "remove-unnamed");
        let tree = dir.join("tree");
        fs::create_dir(&tree).unwrap();
        fs::write(tree.join("kept"), b"x").unwrap();
        let removals = |dest: &Path| {
            [
                remove(dest),
                Remove::new(dest).run(),
                Remove::new(dest).remove_lock(false).run(),
                Remove::overlay_upper(dest).run(),
            ]
        };
        for dest in [PathBuf::new(), tree.join(".."), dir.join("missing/..")] {
            for removed in removals(&dest) {
                let err = removed.expect_err("a path naming no tree is refused");
                assert!(
                    matches!(&err, ProvisionError::RemoveDestInvalid { path } if *path == dest),
                    "{}: {err:?}",
                    dest.display(),
                );
                let message = err.to_string();
                assert!(message.starts_with("cannot remove "), "{message}");
            }
        }
        assert_eq!(
            Remove::new("").run().unwrap_err().to_string(),
            "cannot remove a tree at an empty path",
        );
        assert!(
            tree.join("kept").is_file(),
            "a refused removal removed something"
        );
        // The shapes alone, without a removal that could reach the test's own
        // directory. A trailing `.` still names the directory before it.
        for unnamed in ["", ".", "..", "/", "./", "a/..", "/srv/.."] {
            assert!(
                matches!(
                    removal_leaf(Path::new(unnamed)),
                    Err(ProvisionError::RemoveDestInvalid { .. })
                ),
                "{unnamed:?}",
            );
        }
        assert_eq!(removal_leaf(Path::new("roots/a/.")).unwrap(), "a");
        // A publication keeps its own refusal and its own wording.
        let err = ensure(dir.join("missing/.."), &mut Touch).unwrap_err();
        assert!(matches!(err, ProvisionError::DestUnusable { .. }), "{err}");
        assert!(err.to_string().starts_with("cannot publish"), "{err}");
        assert_eq!(
            ensure("", &mut Touch).unwrap_err().to_string(),
            "cannot publish a rootfs at an empty path",
        );
    }

    #[test]
    fn removing_nothing_creates_no_lock_and_needs_no_write() {
        // The removal holds the publication lock only where there is something
        // to remove or a lock to delete; with neither, it touches nothing, so a
        // directory the caller cannot write is no obstacle to removing nothing.
        use std::os::unix::fs::PermissionsExt;

        let dir = Scratch::for_test("provision", "remove-nothing");
        let sealed = dir.join("sealed");
        fs::create_dir(&sealed).unwrap();
        fs::set_permissions(&sealed, fs::Permissions::from_mode(0o555)).unwrap();
        remove(sealed.join("never-created")).expect("removing nothing is not an error");
        assert_eq!(
            fs::read_dir(&sealed).unwrap().count(),
            0,
            "the removal left a lock"
        );
        fs::set_permissions(&sealed, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn remove_deletes_a_plain_tree() {
        let dir = Scratch::for_test("provision", "remove-plain");
        let tree = dir.join("tree");
        fs::create_dir_all(tree.join("a/b")).unwrap();
        fs::write(tree.join("a/b/file"), b"x").unwrap();
        fs::write(tree.join("top"), b"y").unwrap();
        std::os::unix::fs::symlink("a", tree.join("link")).unwrap();
        remove(&tree).expect("a caller-owned tree removes plainly");
        assert!(!tree.exists());
    }

    #[test]
    fn remove_deletes_a_non_directory() {
        let dir = Scratch::for_test("provision", "remove-file");
        let file = dir.join("file");
        fs::write(&file, b"x").unwrap();
        remove(&file).expect("a plain file is removed as itself");
        assert!(!file.exists());
    }

    #[test]
    fn ensure_creates_then_reuses() {
        let dir = Scratch::for_test("provision", "create");
        let dest = dir.join("rootfs");
        assert_eq!(ensure(&dest, &mut Touch).unwrap(), Provisioned::Created);
        assert!(dest.join("marker").is_file());
        assert_eq!(ensure(&dest, &mut Fail).unwrap(), Provisioned::Existing);
    }

    #[test]
    fn ensure_creates_the_missing_directories_above_the_rootfs_owner_only() {
        // What a sandbox writes into the root is live on the host, so the
        // directories the library makes above it close it to other users. One
        // that was already there keeps its own mode.
        use std::os::unix::fs::PermissionsExt as _;

        let dir = Scratch::for_test("provision", "private-parents");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let dest = dir.join("roots/alpine/rootfs");
        assert_eq!(ensure(&dest, &mut Touch).unwrap(), Provisioned::Created);
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(&dir.join("roots")), PRIVATE_DIR_MODE);
        assert_eq!(mode(&dir.join("roots/alpine")), PRIVATE_DIR_MODE);
        assert_eq!(mode(&dir), 0o755);
    }

    #[test]
    fn ensure_failure_leaves_no_dest_and_no_staging() {
        let dir = Scratch::for_test("provision", "fail");
        let dest = dir.join("rootfs");
        let err = ensure(&dest, &mut Fail).unwrap_err();
        assert!(matches!(err, ProvisionError::Other { .. }), "{err}");
        assert!(!dest.exists());
        assert!(!dir.join(".rootfs.staging").exists());
    }

    #[test]
    fn remove_takes_the_publication_lock_with_the_rootfs() {
        let dir = Scratch::for_test("provision", "lock-round-trip");
        let dest = dir.join("rootfs");
        let lock = dir.join("rootfs.lock");
        assert_eq!(ensure(&dest, &mut Touch).unwrap(), Provisioned::Created);
        assert!(lock.is_file(), "ensure takes a lock beside the destination");
        remove(&dest).expect("the published rootfs is removed");
        assert!(!dest.exists());
        assert!(!lock.exists(), "the lock goes with the rootfs");
    }

    #[test]
    fn declining_the_lock_removes_the_tree_and_leaves_the_sibling() {
        // A caller whose `dest` holds published trees rather than being one:
        // the `.lock` beside it belongs to whoever wrote it, and was never a
        // target of this removal.
        let dir = Scratch::for_test("provision", "keep-lock");
        let dest = dir.join("work");
        let sibling = dir.join("work.lock");
        assert_eq!(ensure(&dest, &mut Touch).unwrap(), Provisioned::Created);
        assert!(sibling.is_file());
        Remove::new(&dest)
            .remove_lock(false)
            .run()
            .expect("the tree is removed");
        assert!(!dest.exists(), "the tree itself goes either way");
        assert!(
            sibling.is_file(),
            "the sibling is not this removal's to take"
        );
    }

    #[test]
    fn a_removal_takes_the_lock_unless_asked_not_to() {
        // The builder defaults to `remove`'s behaviour, so reaching for
        // `Remove` to name a map does not silently change what is deleted.
        let dir = Scratch::for_test("provision", "builder-lock");
        let dest = dir.join("rootfs");
        let lock = dir.join("rootfs.lock");
        assert_eq!(ensure(&dest, &mut Touch).unwrap(), Provisioned::Created);
        Remove::new(&dest).run().expect("the rootfs is removed");
        assert!(!lock.exists(), "the default is the round-trip");
    }

    #[test]
    fn remove_clears_the_lock_a_failed_provision_left_behind() {
        let dir = Scratch::for_test("provision", "lock-orphan");
        let dest = dir.join("rootfs");
        let lock = dir.join("rootfs.lock");
        ensure(&dest, &mut Fail).unwrap_err();
        assert!(!dest.exists());
        assert!(lock.is_file(), "the failed run left its lock behind");
        // The destination is already absent, so this is the idempotent path;
        // it still clears the orphan.
        remove(&dest).expect("removing an absent rootfs is not an error");
        assert!(!lock.exists());
    }

    #[test]
    fn a_lock_is_not_inherited_by_a_process_its_holder_spawns() {
        // A `flock` belongs to the open file description, so a child that
        // inherited the descriptor would keep the lock held after the holder
        // let go -- a publish that returned, with its destination still locked
        // for as long as something it spawned lives on.
        //
        // The evidence is the child's own descriptor table, not a probe of the
        // lock: a probe also fails while another test's child, forked and not
        // yet executed, holds its copy of the descriptor.
        use std::os::unix::fs::MetadataExt;

        let dir = Scratch::for_test("provision", "lock-cloexec");
        let path = dir.join("held.lock");
        let held = lock_exclusive(&path).expect("the lock is taken");
        let lock = std::fs::metadata(&path).expect("the lock file is there");
        // `spawn` returns once the command has executed, so what the child
        // holds is what survived the exec.
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("a process is spawned while the lock is held");
        let held_by_child = std::fs::read_dir(format!("/proc/{}/fd", child.id()))
            .expect("the child's descriptors are listed")
            .filter_map(|entry| std::fs::metadata(entry.ok()?.path()).ok())
            .any(|file| (file.dev(), file.ino()) == (lock.dev(), lock.ino()));
        let _ = child.kill();
        let _ = child.wait();
        drop(held);
        assert!(
            !held_by_child,
            "the spawned process holds the lock file open"
        );
    }

    #[test]
    fn a_lock_path_holding_a_named_pipe_is_refused_without_waiting() {
        // Something that can write the directory a lock sits in can leave a
        // named pipe at its name. A blocking open of a pipe for writing waits
        // for a reader, so the lock would never be taken nor refused.
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = Scratch::for_test("provision", "lock-fifo");
        let path = dir.join("rootfs.lock");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &path,
            rustix::fs::FileType::Fifo,
            Mode::RUSR | Mode::WUSR,
            0,
        )
        .expect("a named pipe can be made");
        let attempt = |path: PathBuf| {
            let (sent, received) = mpsc::channel();
            std::thread::spawn(move || sent.send(lock_exclusive(&path).map(drop)));
            received
                .recv_timeout(Duration::from_secs(10))
                .expect("the lock returned rather than waiting on the pipe")
        };
        assert!(
            attempt(path.clone()).is_err(),
            "a pipe was taken for a lock"
        );

        // With a reader at its other end the open succeeds, and the pipe is
        // refused as what it is.
        let _reader = rustix::fs::open(
            &path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("the pipe opens for reading");
        let err = attempt(path).expect_err("a pipe was taken for a lock");
        assert!(err.to_string().contains("not a regular file"), "{err}");
    }

    #[test]
    fn a_waiter_whose_lock_file_was_removed_takes_the_lock_again() {
        // A removal deletes the lock file while it holds it. A caller already
        // queued on that file is then granted a lock on a file no later caller
        // can open, and must take the lock again on the one at the path, or two
        // publications proceed at once.
        use std::time::Duration;

        let dir = Scratch::for_test("provision", "lock-replaced");
        let path = dir.join("rootfs.lock");
        let held = lock_exclusive(&path).expect("the lock is taken");
        let waiter = std::thread::spawn({
            let path = path.clone();
            move || {
                let lock = lock_exclusive(&path).expect("the waiter takes the lock");
                let locked = rustix::fs::fstat(&lock).expect("the lock stats");
                let named = rustix::fs::lstat(&path).expect("the path names a lock file");
                (locked.st_ino, named.st_ino)
            }
        });
        // Long enough for the waiter to have opened the file and queued on it.
        std::thread::sleep(Duration::from_millis(200));
        fs::remove_file(&path).expect("the lock file is removable");
        drop(held);

        let (locked, named) = waiter.join().expect("the waiter finishes");
        assert_eq!(
            locked, named,
            "the waiter holds a lock on a file the path no longer names",
        );
    }

    #[test]
    fn a_removal_waits_for_a_publication_in_progress() {
        // `Remove` holds the publication lock, so it cannot delete a rootfs
        // out from under a provisioner still writing it, nor delete the lock
        // file that provisioner's waiters are queued on.
        use std::time::Duration;

        let dir = Scratch::for_test("provision", "remove-waits");
        let dest = dir.join("rootfs");
        fs::create_dir(&dest).unwrap();
        fs::write(dest.join("marker"), b"x").unwrap();
        let held = lock_exclusive(&dir.join("rootfs.lock")).expect("the lock is taken");
        let remover = std::thread::spawn({
            let dest = dest.clone();
            move || remove(&dest)
        });
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            dest.join("marker").exists(),
            "the removal ran while a publication held the lock",
        );
        drop(held);
        remover
            .join()
            .expect("the removal finishes")
            .expect("the removal succeeds once the lock is free");
        assert!(!dest.exists());
        assert!(!dir.join("rootfs.lock").exists(), "the lock goes with it");
    }

    /// The marker the deep-tree test's child process finds its tree by.
    const DEEP_TREE: &str = "FERRODAY_CAGE_TEST_DEEP_TREE";

    /// Lays out a chain of `depth` directories under `root`, each named
    /// `level`, through relative descriptors: a chain this deep is longer than
    /// `PATH_MAX` and cannot be spelled as one path. Returns the deepest.
    pub(super) fn deep_chain(root: &Path, depth: usize) -> std::os::fd::OwnedFd {
        let mut deep = rustix::fs::open(
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("the root opens");
        for _ in 0..depth {
            rustix::fs::mkdirat(&deep, c"level", Mode::RWXU).expect("a level is creatable");
            deep = rustix::fs::openat(
                &deep,
                c"level",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .expect("a level opens");
        }
        deep
    }

    #[test]
    fn a_tree_deeper_than_the_descriptor_limit_is_removed() {
        // A recursive removal holds a descriptor per level, so a tree a sandbox
        // nested deeper than the caller's descriptor limit could not be removed
        // at all -- and with a limit high enough, the recursion overflows the
        // stack instead. The removal runs in a child process of its own, so the
        // limit it lowers is its own rather than every other test's.
        if let Some(tree) = std::env::var_os(DEEP_TREE) {
            let limit = rustix::process::Rlimit {
                current: Some(32),
                maximum: Some(32),
            };
            rustix::process::setrlimit(rustix::process::Resource::Nofile, limit)
                .expect("the descriptor limit lowers");
            remove(PathBuf::from(tree)).expect("the deep tree is removed");
            return;
        }

        let dir = Scratch::for_test("provision", "deep-tree");
        let tree = dir.join("tree");
        fs::create_dir(&tree).unwrap();
        let deepest = deep_chain(&tree, 3_000);
        rustix::fs::symlinkat(c"/nowhere", &deepest, c"dangling").unwrap();
        drop(deepest);

        let child = ferroday_cage_testkit::process::run_bounded(
            ferroday_cage_testkit::process::rerun(
                "provision::tests::a_tree_deeper_than_the_descriptor_limit_is_removed",
            )
            .env(DEEP_TREE, &tree),
            std::time::Duration::from_secs(120),
        );
        assert!(
            child.status.success(),
            "the removal failed in the child: {}\n{}{}",
            child.status,
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr),
        );
        assert!(!tree.exists(), "the tree survived removal");
    }

    #[test]
    fn a_mode_locked_directory_deep_in_a_tree_yields_to_the_single_map() {
        // The caller removes everything it can, down a chain longer than
        // `PATH_MAX`, and then meets a directory whose own mode denies it the
        // read the walk needs -- what an overlay leaves in its work area, with
        // something inside it. The single-map escalation finishes the job.
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        let dir = Scratch::for_test("provision", "deep-sealed");
        let tree = dir.join("tree");
        fs::create_dir(&tree).unwrap();
        let deepest = deep_chain(&tree, 2_000);
        rustix::fs::symlinkat(c"/nowhere", &deepest, c"dangling").unwrap();
        rustix::fs::mkdirat(&deepest, c"work", Mode::RWXU).unwrap();
        let sealed = rustix::fs::openat(
            &deepest,
            c"work",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        drop(
            rustix::fs::openat(
                &sealed,
                c"inner",
                OFlags::CREATE | OFlags::WRONLY | OFlags::CLOEXEC,
                Mode::RUSR,
            )
            .unwrap(),
        );
        rustix::fs::fchmod(&sealed, Mode::empty()).unwrap();
        drop((sealed, deepest));

        remove_tree(&tree, &crate::IdentityMap::Single, None).expect("the tree is removed");
        assert!(!tree.exists(), "the tree survived removal");
    }

    #[test]
    fn an_overlay_upper_goes_with_its_work_directory_and_leaves_the_lock() {
        // The work directory is the library's own creation beside the upper,
        // and goes with it, mode-`0` inner directory and all. A `.lock` beside
        // the upper was never this removal's: an upper is not a published
        // rootfs.
        use std::os::unix::fs::PermissionsExt;

        let dir = Scratch::for_test("provision", "overlay-upper");
        let upper = dir.join("upper");
        fs::create_dir_all(upper.join("etc")).unwrap();
        fs::write(upper.join("etc/hostname"), b"build\n").unwrap();
        let work = crate::mechanism::overlay_work_dir(&upper).expect("the upper has a parent");
        fs::create_dir_all(work.join("work")).unwrap();
        fs::set_permissions(work.join("work"), fs::Permissions::from_mode(0o000)).unwrap();
        let lock = dir.join("upper.lock");
        fs::write(&lock, b"someone else's").unwrap();

        Remove::overlay_upper(&upper)
            .identity_map(crate::IdentityMap::Single)
            .run()
            .expect("the upper is removed");
        assert!(!upper.exists(), "the upper survived");
        assert!(!work.exists(), "the work directory survived");
        assert_eq!(fs::read(&lock).unwrap(), b"someone else's");
    }

    #[test]
    fn ensure_rejects_a_non_directory_dest() {
        let dir = Scratch::for_test("provision", "nondir");
        let dest = dir.join("rootfs");
        fs::write(&dest, b"file in the way").unwrap();
        let err = ensure(&dest, &mut Touch).unwrap_err();
        assert!(matches!(err, ProvisionError::DestUnusable { .. }), "{err}");
    }

    /// A provisioner that succeeds having made `dest` itself, as a process that
    /// takes no lock could while the tree is built, with `occupant` in it where
    /// one is named.
    struct Preempted {
        dest: PathBuf,
        occupant: Option<&'static str>,
    }

    impl Provisioner for Preempted {
        fn provision(&mut self, request: &ProvisionRequest<'_>) -> Result<(), ProvisionError> {
            fs::write(request.staging().join("marker"), b"provisioned").unwrap();
            fs::create_dir(&self.dest).unwrap();
            if let Some(occupant) = self.occupant {
                fs::write(self.dest.join(occupant), b"theirs").unwrap();
            }
            Ok(())
        }
    }

    #[test]
    fn a_publication_replaces_nothing_and_leaves_no_staging_behind() {
        // The lock binds only the callers that take it. A directory another
        // process made at the destination after the check stays as it is,
        // empty or not, and the tree that could not be published goes rather
        // than staying beside it.
        for occupant in [None, Some("theirs")] {
            let dir = Scratch::for_test("provision", "preempted");
            let dest = dir.join("rootfs");
            let mut provisioner = Preempted {
                dest: dest.clone(),
                occupant,
            };
            let err = ensure(&dest, &mut provisioner).expect_err("the destination was taken");
            assert!(matches!(err, ProvisionError::Io { .. }), "{err}");
            let held: Vec<_> = fs::read_dir(&dest)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            assert_eq!(
                held,
                occupant.into_iter().map(OsString::from).collect::<Vec<_>>(),
                "what was made at the destination is left as it was",
            );
            assert!(
                !dir.join(".rootfs.staging").exists(),
                "the staging tree is removed",
            );
        }
    }

    #[test]
    fn ensure_clears_stale_staging() {
        let dir = Scratch::for_test("provision", "stale");
        let dest = dir.join("rootfs");
        let staging = dir.join(".rootfs.staging");
        fs::create_dir_all(staging.join("leftover")).unwrap();
        assert_eq!(ensure(&dest, &mut Touch).unwrap(), Provisioned::Created);
        assert!(dest.join("marker").is_file());
        assert!(!dest.join("leftover").exists());
        assert!(!staging.exists());
    }

    #[test]
    fn ensure_serializes_concurrent_callers() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static RUNS: AtomicUsize = AtomicUsize::new(0);

        struct Counting;

        impl Provisioner for Counting {
            fn provision(&mut self, request: &ProvisionRequest<'_>) -> Result<(), ProvisionError> {
                let staging = request.staging();
                RUNS.fetch_add(1, Ordering::SeqCst);
                // Stay in the provisioner long enough that the other
                // threads pile up on the lock.
                std::thread::sleep(std::time::Duration::from_millis(50));
                fs::write(staging.join("marker"), b"x")
                    .map_err(|err| ProvisionError::io("writing", staging, err))
            }
        }

        let dir = Scratch::for_test("provision", "concurrent");
        let dest = dir.join("rootfs");
        let outcomes: Vec<Provisioned> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..4)
                .map(|_| scope.spawn(|| ensure(&dest, &mut Counting).unwrap()))
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(RUNS.load(Ordering::SeqCst), 1);
        assert_eq!(
            outcomes
                .iter()
                .filter(|o| **o == Provisioned::Created)
                .count(),
            1
        );
    }

    #[cfg(feature = "debian")]
    #[test]
    fn concurrent_writes_of_one_cache_entry_all_succeed() {
        // The shared-cache race: several provisions download the same package
        // at once and publish it under the same content-addressed name. Every
        // writer must succeed, and the published bytes must be the package.
        let dir = Scratch::for_test("provision", "cache-race");
        let bytes = vec![0xab; 64 * 1024];
        let writers: Vec<_> = (0..8)
            .map(|_| {
                let dir = dir.to_path_buf();
                let bytes = bytes.clone();
                std::thread::spawn(move || write_atomically(&dir.join("entry"), &bytes))
            })
            .collect();
        for writer in writers {
            writer.join().unwrap().expect("a concurrent write succeeds");
        }
        assert_eq!(fs::read(dir.join("entry")).unwrap(), bytes);

        // Nothing is left staged: the cache holds the published entry alone.
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name != "entry")
            .collect();
        assert!(leftovers.is_empty(), "staging files remain: {leftovers:?}");
    }

    #[cfg(feature = "debian")]
    #[test]
    fn a_failed_publish_leaves_nothing_staged() {
        // Staging names are unique per call, so a failure that left one behind
        // would accumulate in a cache directory rather than being reused. The
        // publishing rename is made to fail by occupying the destination with
        // a non-empty directory.
        let dir = Scratch::for_test("provision", "cache-publish-failure");
        fs::create_dir(dir.join("entry")).unwrap();
        fs::write(dir.join("entry").join("occupant"), b"").unwrap();
        assert!(write_atomically(&dir.join("entry"), b"payload").is_err());
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name != "entry")
            .collect();
        assert!(leftovers.is_empty(), "staging files remain: {leftovers:?}");
    }

    #[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
    #[test]
    fn a_sweep_removes_the_staging_files_nothing_holds() {
        // A run killed outright leaves its staging file, unlocked once the
        // process is gone. A live one holds its own, which no sweep may take,
        // and a file merely ending in `.partial` is not a staging file at all.
        let dir = Scratch::for_test("provision", "staging-sweep");
        let (held, file) = Staged::beside(&dir.join("entry")).expect("a staging file");
        let orphan = dir.join(".entry.0123456789abcdef.partial");
        fs::write(&orphan, b"part of a download").unwrap();
        let foreign = dir.join(".notes.partial");
        fs::write(&foreign, b"the caller's own").unwrap();
        let shaped_link = dir.join(".link.fedcba9876543210.partial");
        std::os::unix::fs::symlink(&foreign, &shaped_link).unwrap();

        Staged::sweep(&dir);
        assert!(!orphan.exists(), "a staging file nothing holds was kept");
        assert!(
            held.path().exists(),
            "a staging file being written was swept"
        );
        assert!(foreign.exists(), "a file of another shape was swept");
        assert!(
            shaped_link.symlink_metadata().is_ok(),
            "a link at a staging name was removed"
        );

        // The lock is the value's: the caller letting go of the file it was
        // handed, as an export does before it publishes, leaves it held.
        drop(file);
        Staged::sweep(&dir);
        assert!(held.path().exists(), "the lock went with the caller's file");
    }

    /// A destination may have the longest name a directory holds, and its
    /// staging name is no longer, so it is staged and published as any other.
    #[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
    #[test]
    fn a_destination_with_the_longest_name_is_staged_and_published() {
        use std::io::Write as _;
        use std::os::unix::ffi::OsStrExt as _;

        let dir = Scratch::for_test("provision", "staged-long-name");
        for length in [STAGED_NAME, STAGED_NAME + 1, 255] {
            let dest = dir.join("n".repeat(length));
            let (staged, mut file) =
                Staged::beside(&dest).unwrap_or_else(|err| panic!("{length}: {err}"));
            let name = staged.path().file_name().unwrap().as_bytes();
            assert!(is_staging_name(name), "{length}");
            assert!(name.starts_with(b".nnnn"), "{length}");
            file.write_all(b"payload").unwrap();
            staged
                .publish()
                .unwrap_or_else(|err| panic!("{length}: {err}"));
            assert_eq!(fs::read(&dest).unwrap(), b"payload", "{length}");
        }
        assert_eq!(fs::read_dir(&*dir).unwrap().count(), 3);
    }

    /// A destination that names no file has no name to stage beside, and is
    /// refused rather than staged under a name holding a slash.
    #[cfg(feature = "tarball")]
    #[test]
    fn a_destination_that_names_no_file_is_not_staged() {
        let dir = Scratch::new("staged-no-name");
        for dest in [Path::new("/"), &dir.join("x/..")] {
            let held = rustix::fs::open(
                &*dir,
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .expect("the scratch directory opens");
            let Err(err) = Staged::beside_in(held, dest) else {
                panic!("{} was staged", dest.display());
            };
            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidInput,
                "{}: {err}",
                dest.display()
            );
        }
        assert_eq!(
            fs::read_dir(&*dir).unwrap().count(),
            0,
            "a staging file was made"
        );
    }

    #[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
    #[test]
    fn a_staging_name_has_one_shape() {
        for (name, staging) in [
            (&b".entry.0123456789abcdef.partial"[..], true),
            (b".a.b.0123456789abcdef.partial", true),
            (b"..0123456789abcdef.partial", false),
            (b".entry.0123456789ABCDEF.partial", false),
            (b".entry.0123456789abcde.partial", false),
            (b"entry.0123456789abcdef.partial", false),
            (b".entry.0123456789abcdef", false),
            (b".notes.partial", false),
        ] {
            assert_eq!(
                is_staging_name(name),
                staging,
                "{}",
                String::from_utf8_lossy(name)
            );
        }
    }
}
