//! What a Debian run reports as it goes ([`DebianEvent`]), and the observer it
//! reports to and asks whether to stop ([`DebianObserver`]).

use super::super::Stream;
use super::plan::Plan;

/// A progress and cancellation sink for a Debian bootstrap.
///
/// Attached with [`Debian::observe`], and shaped like
/// [`ProvisionObserver`](crate::provision::ProvisionObserver): one method for
/// events, one for cancellation, both with default bodies, so an observer
/// implements only the half it wants and a plain
/// `FnMut(DebianEvent<'_>)` closure is an observer that reports and never
/// cancels.
///
/// Cancelling is what the trait adds over the closure: a bootstrap fetches and
/// verifies indexes, downloads a hundred packages, and runs several `dpkg`
/// waves in a cage, and a caller that wants to stop it part-way answers
/// [`cancelled`](Self::cancelled).
///
/// # Example
///
/// ```no_run
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use std::sync::Arc;
/// use std::sync::atomic::{AtomicBool, Ordering};
///
/// use ferroday_cage::provision::debian::{Debian, DebianEvent, DebianObserver};
///
/// struct Progress {
///     stop: Arc<AtomicBool>,
/// }
///
/// impl DebianObserver for Progress {
///     fn progress(&mut self, event: DebianEvent<'_>) {
///         if let DebianEvent::Downloading { package, index, total, .. } = event {
///             eprintln!("{package} ({index}/{total})");
///         }
///     }
///
///     fn cancelled(&mut self) -> bool {
///         self.stop.load(Ordering::Relaxed)
///     }
/// }
///
/// let stop = Arc::new(AtomicBool::new(false));
/// let mut debian = Debian::builder("trixie").build()?;
/// let plan = debian.observe(&mut Progress { stop: Arc::clone(&stop) }).resolve()?;
/// # let _ = plan;
/// # Ok(())
/// # }
/// ```
///
/// # Stability
///
/// Every method added to this trait in a later release will carry a default
/// body, so an existing implementation keeps compiling.
///
/// [`Debian::observe`]: crate::provision::debian::Debian::observe
pub trait DebianObserver {
    /// Receives one progress event.
    fn progress(&mut self, event: DebianEvent<'_>) {
        let _ = event;
    }

    /// Whether the work should stop.
    ///
    /// Consulted at the points where stopping is clean: each mirror a release,
    /// an index or a package walk asks, each batch of downloads, each write of
    /// a package's body as it downloads, each package extracted, and the start
    /// of each `dpkg` wave. So a
    /// [`resolve`](crate::provision::debian::Observed::resolve) or an
    /// [`available`](crate::provision::debian::Observed::available) stops on
    /// its way through the archives, and a bootstrap between two waves, between
    /// two packages, or part way through a download.
    ///
    /// Returning `true` aborts with [`DebianError::Cancelled`], which a
    /// provisioning run reports as [`ProvisionError::Cancelled`]. A run driven
    /// through [`provision::ensure`](crate::provision::ensure) then removes the
    /// staging tree, and a
    /// [`stage_layer`](crate::provision::debian::Observed::stage_layer) its
    /// upper, so a cancelled bootstrap leaves nothing behind.
    ///
    /// The default is `false`: work that is never cancelled.
    ///
    /// [`ProvisionError::Cancelled`]: crate::provision::ProvisionError::Cancelled
    /// [`DebianError::Cancelled`]: crate::provision::debian::error::DebianError::Cancelled
    fn cancelled(&mut self) -> bool {
        false
    }
}

/// A progress event from a Debian bootstrap.
#[derive(Debug)]
#[non_exhaustive]
pub enum DebianEvent<'a> {
    /// A URL is about to be fetched.
    ///
    /// The event announces an intent, not a transfer in flight. Where several
    /// resources are fetched at once, every URL in a batch is announced before
    /// any of them is asked for, so the order is the order they were queued in
    /// rather than the order they arrive.
    #[non_exhaustive]
    Fetching {
        /// The URL.
        url: &'a str,
    },
    /// The dependency closure is being resolved.
    Resolving,
    /// A dependency the resolver could not satisfy: a name no configured
    /// archive carries, a name it carries only at a version the constraint
    /// rules out, one an exclusion removed that a hard dependency needed, one a
    /// [`pin`](crate::provision::debian::DebianBuilder::pin) holds at a version
    /// that cannot answer what was asked of it, or, in a layered build, one
    /// that nothing the base keeps and nothing the increment installs
    /// satisfies.
    ///
    /// Reported for every such refusal before the run fails, so a caller fixing
    /// an install list sees the whole list rather than the first entry of it.
    /// The failure that follows carries the same set as one sentence.
    #[non_exhaustive]
    Unsatisfiable {
        /// What could not be supplied: the dependency group as the archive,
        /// or a layered build's base, declares it, alternatives included, or
        /// the package name where the caller named one directly.
        requirement: &'a str,
        /// Who asked for it: the selected package whose dependency it was, a
        /// package a layered build's base keeps, or the install list.
        required_by: &'a str,
        /// What the wall was, as the clause following "and": that the name is
        /// absent, that it is excluded, what is available instead of what
        /// the constraint asked for, the version the pin holds it at, or the
        /// upgrade that replaced what satisfied it.
        reason: &'a str,
    },
    /// The dependency closure has been resolved, carrying the plan that
    /// installs it, or a [`plan`](crate::provision::debian::DebianBuilder::plan)
    /// the run was given stands in for a resolution.
    ///
    /// Emitted by every call that answers with a plan or installs one, once:
    /// [`resolve`], [`resolve_layer`], [`stage_layer`] and a bootstrap. An
    /// install emits it before the first download, so a consumer observes the
    /// exact, archive-verified manifest a full
    /// [`provision`](crate::provision::ensure) installs without a separate pass.
    /// Every digest in a plan the run resolved chains back to the release
    /// signature. Those of a plan it was given are the caller's word.
    ///
    /// [`resolve`]: crate::provision::debian::Observed::resolve
    /// [`resolve_layer`]: crate::provision::debian::Observed::resolve_layer
    /// [`stage_layer`]: crate::provision::debian::Observed::stage_layer
    #[non_exhaustive]
    Resolved {
        /// The plan a bootstrap or a layered build installs.
        plan: &'a Plan,
    },
    /// A package is being downloaded.
    #[non_exhaustive]
    Downloading {
        /// The package name.
        package: &'a str,
        /// Its position in the download, from 1.
        index: usize,
        /// The total number of packages.
        total: usize,
    },
    /// A package's files are being extracted.
    #[non_exhaustive]
    Extracting {
        /// The package name.
        package: &'a str,
    },
    /// Output from a dpkg wave running inside the cage.
    #[non_exhaustive]
    CommandOutput {
        /// Which standard stream the bytes came from.
        stream: Stream,
        /// The raw output bytes; not line-buffered, not guaranteed UTF-8.
        bytes: &'a [u8],
    },
    /// Every configured repository's index has been read and merged into the
    /// package set a resolution draws from.
    ///
    /// Reported once per resolution, before the closure is computed. Installing
    /// a [`plan`](crate::provision::debian::DebianBuilder::plan) reads no index
    /// and reports none.
    #[non_exhaustive]
    Index {
        /// How many packages the merged index offers, each name counted once.
        packages: usize,
        /// How many stanzas were read and not kept, because this layer cannot
        /// act on them: a stanza missing its package's name, version,
        /// architecture, or pool path, one stating its package's name or
        /// version outside the alphabet Debian policy gives each, one stating
        /// neither a SHA-256 nor a SHA-512, or either other than as lowercase
        /// hex of its width, or one whose pool path would leave the mirror. A
        /// package left out this way is one a resolution cannot select. A live
        /// archive reports zero.
        skipped: usize,
    },
    /// Two packages of the root a resolution produces cannot be installed
    /// together: one states a `Conflicts` or `Breaks` entry naming the other.
    ///
    /// Each party is one the resolution selects, or, in a layered build, one
    /// the base keeps, which a layer does not remove. Reported for every such
    /// pair, alongside every [`Unsatisfiable`](Self::Unsatisfiable), before
    /// the run fails, and the failure carries the same set as one sentence.
    #[non_exhaustive]
    Conflict {
        /// The entry, as its field states it: `Conflicts: mail-transport-agent`
        /// or `Breaks: libfoo1 (<< 2.0)`.
        relation: &'a str,
        /// The package stating it, as `name version`.
        stated_by: &'a str,
        /// Whether the package stating it is one a layered build's base keeps,
        /// rather than one the resolution selects.
        stated_in_base: bool,
        /// The package it names, as `name version`.
        against: &'a str,
        /// Whether the package it names is one a layered build's base keeps.
        against_in_base: bool,
    },
}
