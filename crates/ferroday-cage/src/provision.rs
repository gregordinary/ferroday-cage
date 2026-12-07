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

use std::fmt;
use std::io;
use std::path::Path;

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
mod error;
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
#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
mod document;
#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
mod fetch;
#[cfg(any(test, fuzzing))]
pub(crate) mod fuzzing;
#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
mod http;
mod identity;
#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
mod layer_error;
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
mod publish;
mod removal;
pub(crate) mod rooted;
mod staging;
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
pub use error::ProvisionError;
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
pub use publish::{Provision, ensure};
pub(crate) use removal::remove_tree;
pub use removal::{Remove, remove};
pub(crate) use staging::PRIVATE_DIR_MODE;
#[cfg(feature = "tarball")]
pub(crate) use staging::Staged;
#[cfg(any(test, feature = "debian", feature = "alpine", feature = "gentoo"))]
pub(crate) use staging::create_private_dirs;
#[cfg(feature = "debian")]
pub(crate) use staging::lock_exclusive;
#[cfg(any(feature = "debian", feature = "gentoo"))]
pub(crate) use staging::write_atomically;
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
