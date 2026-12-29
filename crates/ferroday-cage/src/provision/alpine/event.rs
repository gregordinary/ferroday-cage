//! What an Alpine run reports as it goes ([`AlpineEvent`]), and the observer it
//! reports to and asks whether to stop ([`AlpineObserver`]).

use super::super::Stream;
use super::plan::Plan;

/// An observer of an Alpine bootstrap's progress.
///
/// Attached with [`Alpine::observe`]. Every method has a default body, so an
/// implementation takes only the events it cares about — and every method added
/// in a later release will carry one too, so an existing implementation keeps
/// compiling.
///
/// # Example
///
/// ```no_run
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use ferroday_cage::provision::alpine::{Alpine, AlpineEvent, AlpineObserver};
///
/// struct Progress;
///
/// impl AlpineObserver for Progress {
///     fn progress(&mut self, event: AlpineEvent<'_>) {
///         if let AlpineEvent::Downloading { package, index, total, .. } = event {
///             eprintln!("{package} ({index}/{total})");
///         }
///     }
/// }
///
/// let mut alpine = Alpine::builder("v3.23").include(["alpine-base"]).build()?;
/// let plan = alpine.observe(&mut Progress).resolve()?;
/// # let _ = plan;
/// # Ok(())
/// # }
/// ```
///
/// [`Alpine::observe`]: crate::provision::alpine::Alpine::observe
pub trait AlpineObserver {
    /// Receives one progress event.
    fn progress(&mut self, event: AlpineEvent<'_>) {
        let _ = event;
    }

    /// Whether the work should stop.
    ///
    /// Consulted where stopping is clean — each mirror an index read or a
    /// download walks, a package boundary, a batch of downloads, a script
    /// boundary — and on each write of a package's body as it downloads. So a
    /// [`resolve`](crate::provision::alpine::Observed::resolve) or an
    /// [`available`](crate::provision::alpine::Observed::available)
    /// stops on its way through the repositories, and a bootstrap between two
    /// packages, two scripts, or part way through a download.
    ///
    /// Returning `true` aborts with [`AlpineError::Cancelled`], which a
    /// provisioning run reports as [`ProvisionError::Cancelled`]. A run driven
    /// through [`provision::ensure`](crate::provision::ensure) then removes the
    /// staging tree, so a cancelled bootstrap leaves no destination behind.
    ///
    /// [`ProvisionError::Cancelled`]: crate::provision::ProvisionError::Cancelled
    /// [`AlpineError::Cancelled`]: crate::provision::alpine::error::AlpineError::Cancelled
    fn cancelled(&mut self) -> bool {
        false
    }
}

/// A progress event from an Alpine bootstrap.
#[derive(Debug)]
#[non_exhaustive]
pub enum AlpineEvent<'a> {
    /// A URL is being fetched.
    #[non_exhaustive]
    Fetching {
        /// The URL.
        url: &'a str,
    },
    /// The dependency closure is being resolved.
    Resolving,
    /// The `apk-tools` the configured repositories offer, beside the release
    /// whose rules the resolution follows.
    ///
    /// Every release is resolved by apk-tools 3.0's rules, as measured against
    /// `apk.static` [`measured_against`](Self::Rules::measured_against).
    /// Reported once per resolution, once every index has been verified and
    /// before [`Resolving`](Self::Resolving). Where `measured` is false, the
    /// repositories offer another `apk-tools` or none, as a release before
    /// v3.23 offers apk-tools 2.14, and that release's own `apk` may resolve a
    /// request otherwise. Installing a
    /// [`plan`](crate::provision::alpine::AlpineBuilder::plan) reads no index
    /// and reports none.
    #[non_exhaustive]
    Rules {
        /// The version of the `apk-tools` package the repositories offer for
        /// the architecture, the highest where they offer several, or `None`
        /// where none offers it.
        apk_tools: Option<&'a str>,
        /// The `apk-tools` release whose rules the resolution follows, as they
        /// were measured.
        measured_against: &'static str,
        /// Whether `apk_tools` is that release, an Alpine rebuild of it
        /// included.
        measured: bool,
    },
    /// The closure has been resolved, carrying the plan that installs it, or a
    /// [`plan`](crate::provision::alpine::AlpineBuilder::plan) the run was given
    /// stands in for a resolution.
    ///
    /// Emitted by every call that answers with a plan or installs one, once:
    /// [`resolve`], [`resolve_layer`], [`stage_layer`] and a bootstrap. An
    /// install emits it before the first package is downloaded, so a consumer
    /// sees the exact manifest a [`provision::ensure`](crate::provision::ensure)
    /// installs without a separate pass.
    ///
    /// [`resolve`]: crate::provision::alpine::Observed::resolve
    /// [`resolve_layer`]: crate::provision::alpine::Observed::resolve_layer
    /// [`stage_layer`]: crate::provision::alpine::Observed::stage_layer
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
        /// Its position among the packages being downloaded, from 1.
        index: usize,
        /// How many packages are being downloaded, which is the plan's total
        /// less whatever the cache already held.
        total: usize,
    },
    /// A package's files are being laid down.
    #[non_exhaustive]
    Extracting {
        /// The package name.
        package: &'a str,
    },
    /// One of a package's scripts is about to run.
    #[non_exhaustive]
    Script {
        /// The package the script belongs to.
        package: &'a str,
        /// Which script it is: `pre-install`, `post-install` or `trigger`.
        script: &'static str,
    },
    /// Output from a script running inside the cage.
    #[non_exhaustive]
    CommandOutput {
        /// Which standard stream the bytes came from.
        stream: Stream,
        /// The raw output bytes; not line-buffered, not guaranteed UTF-8.
        bytes: &'a [u8],
    },
}
