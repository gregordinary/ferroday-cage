//! The Debian userland provisioner: bootstrap a suite rootfs from the archive.
//!
//! [`Debian`] implements [`Provisioner`]: it fetches the
//! archive's signed release, resolves the base system plus the caller's
//! packages, downloads and extracts them, and — for a full bootstrap —
//! configures them by running dpkg inside a [`Cage`](crate::Cage) rooted at
//! the staging tree. No external tool is invoked; the archive is spoken to
//! directly over a pluggable [`Fetch`] transport, and its signature is
//! verified against an embedded keyring.
//!
//! The read half is reachable on its own. [`Debian::resolve`] reports the
//! resolved package set without downloading, for previewing a bootstrap or
//! keying a build cache on it, and [`Debian::available`] reports the names the
//! configured archives offer at all — the question a resolve cannot answer,
//! since it reports a closure rather than a catalogue. Beyond the read half,
//! [`DebianBuilder::pre_configure_overlay`] lays caller configuration into the
//! rootfs before the configure wave runs, and [`Pool`] writes a local
//! trusted pool a later bootstrap resolves against.
//!
//! No `.deb` is ever held in memory. A download is written to a staging file as
//! it arrives and digested on the way through, and published with a rename only
//! once the digest matches; installing reads it back the same way, streaming the
//! `data.tar` through the decompressor into the extractor; and [`Pool`] reaches a
//! control member by seeking to it. So a 90 MB kernel package costs what a shell
//! script costs, whichever direction it is moving in.
//!
//! # Example
//!
//! ```no_run
//! use ferroday_cage::provision::{self, debian::Debian};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut debian = Debian::builder("trixie")
//!     .include(["build-essential"])
//!     .build()?;
//! provision::ensure("/var/lib/machines/trixie", &mut debian)?;
//! # Ok(())
//! # }
//! ```

mod arch;
mod bootstrap;
mod deb;
mod digests;
mod index;
mod layer;
mod pin;
mod plan;
mod pool;
mod release;
mod repository;
mod resolve;
mod version;

use layer::InstalledSet;
use std::fmt;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub use arch::{Interpreter, foreign_interpreter, host_architecture};
pub use index::{ParsePriorityError, Priority, build_depend_names};
pub use pin::{UnheldPin, UnheldReason};
pub use plan::{Plan, PlannedPackage, ResolvedArchive};
pub use pool::Pool;
pub use repository::{Repository, RepositoryBuilder};

use super::cache;
use super::coordinate::{self, Nesting};
use super::document::Carried;
use super::extract::{Extraction, Placement};
use super::identity::Ownership;
use super::layer::Staging;
use super::layer_error::layer_error;
use super::observe::layer_observer;
use super::rooted::Rooted;
use super::settings;
use super::{
    Available, BuildLayer, Delegate, Fetch, FetchError, Fetched, HttpFetch, PackageCache,
    ProvisionError, ProvisionRequest, Provisioner, Staged, Stream, compose_mirrors, fetch_bounded,
    fetch_first, mirror_url, walk_mirrors,
};
use crate::provision::digest::{Algorithm, Digest};
use crate::status::ExitStatus;
use crate::{IdMapper, IdentityMap};
use bootstrap::{Installable, StatOverride};
use digests::Digests;
use index::{Index, Package};
use pin::Pins;

/// The suffix a run-owned `.deb` cache takes on the tree it is building.
const DEB_CACHE: &str = ".fcage-debs";
use crate::provision::openpgp::{Keyring, MAX_SIGNED_DOCUMENT_BYTES};
use release::{Release, ReleasePriority};

/// The mode a bootstrapped rootfs's own root directory takes.
///
/// The mode `base-files` ships `/` as, applied to the tree being assembled
/// rather than read off whichever package was extracted last; see
/// [`extract_packages`].
const ROOTFS_ROOT_MODE: u32 = 0o755;

/// The Debian archive keyring shipped with the crate, the binary
/// `debian-archive-keyring`. A caller can substitute their own with
/// [`DebianBuilder::keyring`].
///
/// Visible to the crate because the verification apparatus is tested against it:
/// a real archive keyring exercises the subkey walk and the expiry arithmetic in
/// ways a synthesized certificate cannot.
pub(crate) const EMBEDDED_KEYRING: &[u8] = include_bytes!("keyring/debian-archive-keyring.gpg");

/// The default mirror: the Debian content-delivery front end.
const DEFAULT_MIRROR: &str = "http://deb.debian.org/debian";

/// A Debian userland provisioner.
///
/// Built with [`Debian::builder`] and run through
/// [`ensure`](super::ensure). See the module documentation for the pipeline.
///
/// A `Debian` is `Send`, so a caller may build one on a coordinating thread and
/// provision on a worker. It is not `Sync`: every operation takes `&mut self`,
/// so a shared reference cannot do anything with one. [`Fetch`] carries the
/// same bound for this reason.
pub struct Debian {
    suite: String,
    architecture: String,
    base_priority: Priority,
    includes: Vec<String>,
    excludes: Vec<String>,
    extract_only: bool,
    identity_map: IdentityMap,
    cache_dir: Option<PathBuf>,
    overlay: Option<PathBuf>,
    /// The `SOURCE_DATE_EPOCH` every maintainer script is given, set by
    /// [`DebianBuilder::source_date_epoch`]. `None` gives them none.
    source_date_epoch: Option<i64>,
    /// The pristine base a layered build stages its increment over, set by
    /// [`DebianBuilder::base_layer`]. `None` for a full bootstrap; required by
    /// [`Debian::stage_layer`] and [`Debian::resolve_layer`].
    base_layer: Option<PathBuf>,
    /// A plan to install verbatim in place of resolving, set by
    /// [`DebianBuilder::plan`]. `None` for an ordinary bootstrap, which
    /// resolves against the archives.
    plan: Option<Plan>,
    /// The versions a resolution is held to, set by [`DebianBuilder::pin`].
    /// Empty for a resolution free to take whatever the archives now offer.
    pin: Pins,
    /// The archive sources, the primary at index zero followed by any
    /// additional repositories, merged into one resolution.
    repositories: Vec<Repository>,
    fetcher: Box<dyn Fetch>,
    /// The caller's identity-map delegate, set by [`DebianBuilder::id_mapper`];
    /// `None` resolves a range map through the bundled chain.
    id_mapper: Option<Arc<dyn IdMapper>>,
}

/// The builder's configuration, borrowed apart from its transport.
///
/// Every step of a bootstrap reads some of this and none of it reads all, so
/// the steps took it as positional arguments and re-threaded it through each
/// other -- fourteen of them at the widest, with `includes` beside `excludes`
/// and `cache_dir` beside `overlay`, either pair transposable without a
/// compiler complaint and producing a wrong bootstrap. Gathered once here, a
/// step names what it reads and a call site cannot mis-order it.
///
/// The transport and the observer are not part of it. Both are used mutably,
/// both are a sink rather than a setting, and every function below takes them
/// last and in that order.
struct Bootstrap<'a> {
    /// The target architecture.
    architecture: &'a str,
    /// The archive sources, the primary at index zero.
    repositories: &'a [Repository],
    /// The priority floor the base system is seeded from.
    base_priority: Priority,
    /// Names the caller asked for beyond the base system.
    includes: &'a [String],
    /// Names the caller asked to be left out.
    excludes: &'a [String],
    /// A plan to install verbatim in place of resolving.
    plan: Option<&'a Plan>,
    /// The versions a resolution is held to.
    pin: &'a Pins,
    /// Whether to stop after unpacking, running no configure wave.
    extract_only: bool,
    /// The map the bootstrap's cages run under.
    identity_map: &'a IdentityMap,
    /// The delegate a range map is established through, where the caller
    /// supplied one.
    id_mapper: Option<&'a Arc<dyn IdMapper>>,
    /// The caller's package cache, or `None` for one beside the staging tree.
    cache_dir: Option<&'a Path>,
    /// A tree laid over the staging root between the unpack and configure
    /// waves.
    overlay: Option<&'a Path>,
    /// The `SOURCE_DATE_EPOCH` the maintainer scripts are given.
    source_date_epoch: Option<i64>,
}

impl Debian {
    /// The configuration and the transport, borrowed apart.
    ///
    /// Two values rather than one because the transport is used mutably while
    /// the configuration is read, and a single borrow of `self` could not be
    /// both. The destructure is exhaustive, with no `..`: a field added to the
    /// builder stops this compiling until someone decides whether a bootstrap
    /// reads it.
    fn split(&mut self) -> (Bootstrap<'_>, &mut dyn Fetch) {
        let Debian {
            architecture,
            repositories,
            base_priority,
            includes,
            excludes,
            plan,
            pin,
            extract_only,
            identity_map,
            id_mapper,
            cache_dir,
            overlay,
            source_date_epoch,
            fetcher,
            // Read by the entry points rather than by a step: it decides which
            // of them a call is, and by the time there is a bootstrap to
            // configure the base has already been read.
            base_layer: _,
            // The suite names the release a resolution checks against, which
            // the repository at index zero already carries.
            suite: _,
        } = self;
        (
            Bootstrap {
                architecture,
                repositories,
                base_priority: *base_priority,
                includes,
                excludes,
                plan: plan.as_ref(),
                pin,
                extract_only: *extract_only,
                identity_map,
                id_mapper: id_mapper.as_ref(),
                cache_dir: cache_dir.as_deref(),
                overlay: overlay.as_deref(),
                source_date_epoch: *source_date_epoch,
            },
            fetcher.as_mut(),
        )
    }
}

/// Refuses an install list entry naming a release no repository publishes,
/// and an exclusion naming a release at all.
///
/// An entry written `name/release` asks for the name from the repository
/// configured with that suite, so a release none is configured with is a
/// mistake the configuration already shows, refused before anything is
/// fetched. An exclusion removes a name from the closure whichever release
/// would have supplied it, so a release in one would be read as part of a name
/// no package has, and would quietly exclude nothing.
fn validate_selection(
    includes: &[String],
    excludes: &[String],
    repositories: &[Repository],
) -> Result<(), DebianError> {
    for entry in includes {
        let (name, release) = resolve::split_release(entry);
        let Some(release) = release else {
            continue;
        };
        if name.is_empty()
            || !repositories
                .iter()
                .any(|repository| repository.suite == release)
        {
            return Err(DebianError::config(format!(
                "the include {entry:?} asks for a package from the release {release:?}, and \
                     no configured repository publishes that suite"
            )));
        }
    }
    if let Some(entry) = excludes.iter().find(|entry| entry.contains('/')) {
        return Err(DebianError::config(format!(
            "the exclude {entry:?} names a release, and an exclusion removes a package \
                 whichever release would supply it; name the package alone"
        )));
    }
    Ok(())
}

/// Refuses a plan handed to `plan()` that contradicts the rest of the
/// configuration.
///
/// A plan describes a resolution that already happened, so a setting shaping a
/// resolution is a contradiction rather than a refinement, and picking a silent
/// precedence between the two would produce a rootfs matching neither.
///
/// A refusal quotes the suite and the architecture the plan states with `{:?}`:
/// a document is a file the caller may have taken from elsewhere, and nothing
/// holds its header to an alphabet. The configured suite and architecture have
/// passed [`coordinate::check`], and are named bare. [`validate_pin`] quotes a
/// pin's the same way.
fn validate_plan(
    plan: &Plan,
    suite: &str,
    architecture: &str,
    repositories: usize,
    base_priority_set: bool,
    includes: &[String],
    excludes: &[String],
) -> Result<(), DebianError> {
    let contradiction = |reason: String| Err(DebianError::config(reason));
    settings::plan_with_selection(includes, excludes).map_err(DebianError::config)?;
    if base_priority_set {
        return contradiction(
            "a plan already names its base system, so base_priority() has no seed to \
             filter; drop one of the two"
                .to_string(),
        );
    }
    if plan.suite != suite {
        return contradiction(format!(
            "the plan resolves suite {:?} but the bootstrap is configured for {suite}",
            plan.suite,
        ));
    }
    settings::plan_architecture(&plan.architecture, architecture).map_err(DebianError::config)?;
    // Each package names the archive it came from as an index, and a verbatim
    // install fetches through the repository at that index, so a plan resolved
    // against more repositories than are configured has packages with nowhere
    // to be fetched from.
    if plan.archives.len() > repositories {
        return contradiction(format!(
            "the plan resolved against {} archives but only {repositories} repositories \
             are configured, so some of its packages name no mirror",
            plan.archives.len(),
        ));
    }
    // The archive count bounds a plan whose packages agree with its own archive
    // list, which is every plan a document produced: reading one refuses a
    // package naming an archive the document does not carry. `Plan` is public
    // and `Clone`, though, so a caller can take one from `resolve()` and edit
    // it, and the index is what a bootstrap slices the repository list with.
    // It is checked here, where the configuration is frozen, rather than left to
    // panic mid-download; `Plan::to_document` makes the same check on the way
    // out.
    for package in &plan.packages {
        // A document is held to this as it is read; a `Plan` is public and
        // `Clone`, so one taken from `resolve()` and edited reaches here having
        // passed nothing. First, because it is what admits the name the
        // refusal below names.
        if let Some(reason) = package.unaddressable() {
            return contradiction(reason);
        }
        if package.archive >= repositories {
            return contradiction(format!(
                "the plan's package {} names archive {} but only {repositories} repositories \
                 are configured, so it names no mirror",
                package.name, package.archive,
            ));
        }
    }
    // Installed twice, a package's files would be extracted twice, the later
    // version's over the earlier's, into a root whose database records one
    // package of each name.
    if let Some((first, again)) = settings::named_twice(&plan.packages, |package| &package.name) {
        return contradiction(settings::plan_names_twice(
            &again.name,
            &first.version,
            &again.version,
        ));
    }
    Ok(())
}

/// Refuses a plan handed to `pin()` that contradicts the rest of the
/// configuration.
///
/// Far less is a contradiction here than for `plan()`. A pin constrains a
/// resolution rather than replacing one, so everything that shapes what is
/// selected — the includes, the exclusions, the base seed's priority floor —
/// composes with it, and the repository list is free to differ from the one the
/// pin was resolved against. What remains is a pin that cannot mean anything: a
/// resolution that will not happen, one for a different coordinate, or one whose
/// entries a plan document's reader would refuse.
fn validate_pin(
    pin: &Plan,
    suite: &str,
    architecture: &str,
    plan_set: bool,
) -> Result<(), DebianError> {
    let contradiction = |reason: String| Err(DebianError::config(reason));
    if plan_set {
        return contradiction(
            "plan() installs a resolved plan instead of resolving, so there is no resolution \
             for pin() to hold to versions; drop one of the two"
                .to_string(),
        );
    }
    if pin.suite != suite {
        return contradiction(format!(
            "the pin resolves suite {:?} but the bootstrap is configured for {suite}",
            pin.suite,
        ));
    }
    if pin.architecture != architecture {
        return contradiction(format!(
            "the pin resolves architecture {:?} but the bootstrap is configured for \
             {architecture}",
            pin.architecture,
        ));
    }
    // A pin is a plan document, read by the same reader, and an entry it would
    // refuse is worth refusing here too. Its digest needs no check: a `Digest`
    // is held to its algorithm's shape when it is made, so one spelled any other
    // way, which could only ever mismatch, never reaches a pin.
    for package in &pin.packages {
        if let Some(reason) = package.unaddressable() {
            return contradiction(reason);
        }
    }
    Ok(())
}

impl fmt::Debug for Debian {
    /// Renders the bootstrap's settings and its repositories. The fetcher is a
    /// caller's trait object and renders as its presence rather than its
    /// contents; each repository names its trust anchor without dumping it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Debian")
            .field("suite", &self.suite)
            .field("architecture", &self.architecture)
            .field("base_priority", &self.base_priority)
            .field("includes", &self.includes)
            .field("excludes", &self.excludes)
            .field("plan", &self.plan)
            .field("pin", &self.pin)
            .field("extract_only", &self.extract_only)
            .field("identity_map", &self.identity_map)
            .field("cache_dir", &self.cache_dir)
            .field("overlay", &self.overlay)
            .field("source_date_epoch", &self.source_date_epoch)
            .field("base_layer", &self.base_layer)
            .field("repositories", &self.repositories)
            .field("fetcher", &Delegate("dyn Fetch"))
            .field(
                "id_mapper",
                &self.id_mapper.as_ref().map(|_| Delegate("dyn IdMapper")),
            )
            .finish()
    }
}

impl Debian {
    /// Returns a builder for a bootstrap of `suite` (for example `trixie`).
    pub fn builder(suite: impl Into<String>) -> DebianBuilder {
        DebianBuilder {
            suite: suite.into(),
            architecture: None,
            mirror: None,
            fallbacks: Vec::new(),
            snapshot_fallbacks: Vec::new(),
            components: Vec::new(),
            base_priority: None,
            includes: Vec::new(),
            excludes: Vec::new(),
            plan: None,
            pin: None,
            extract_only: false,
            identity_map: IdentityMap::Single,
            cache_dir: None,
            overlay: None,
            source_date_epoch: None,
            base_layer: None,
            keyring_path: None,
            trust_unsigned: false,
            allow_stale: false,
            repositories: Vec::new(),
            fetcher: None,
            id_mapper: None,
        }
    }

    /// Resolves the install plan for the configured suite, downloading and
    /// unpacking nothing.
    ///
    /// This performs the read half of a bootstrap: it fetches and verifies the
    /// signed release, confirms it identifies as the requested suite, fetches
    /// and verifies the package index, and resolves the base system plus the
    /// caller's [`include`](DebianBuilder::include)s into the exact set of
    /// packages a bootstrap would install. It stops there — no package is
    /// downloaded, and no staging tree is created — and returns the resolved
    /// [`Plan`].
    ///
    /// The plan is the same closure [`provision`](super::ensure) installs: both
    /// resolve through one shared path, so a plan taken immediately before a
    /// bootstrap describes what that bootstrap lays down. Every digest in it is
    /// archive-verified, chaining back to the release signature, so the plan is
    /// a sound basis for a content-addressed build cache. Because nothing runs,
    /// `resolve` needs neither a `qemu-user` binfmt handler nor an establishable
    /// identity map, and so serves a foreign architecture the host cannot
    /// execute.
    ///
    /// # Errors
    ///
    /// Returns a [`DebianError`] for a fetch failure, a signature or freshness
    /// failure, a release that does not offer the requested suite,
    /// architecture, or components, or a caller `include` that resolves to no
    /// package, and [`DebianError::Config`] where a
    /// [`base_layer`](DebianBuilder::base_layer) is set: such a provisioner
    /// resolves an increment, and [`resolve_layer`](Self::resolve_layer) is its
    /// read half.
    ///
    /// A resolution that cannot be satisfied reports every refusal it met as a
    /// [`DebianEvent::Unsatisfiable`], and every pair of packages in the root
    /// that conflict as a [`DebianEvent::Conflict`], and then fails once with
    /// all of them named, so an install list with four mistakes in it is
    /// corrected in one pass rather than four. Where the [`pin`](DebianBuilder::pin) is among
    /// what it refused, the failure is [`DebianError::Pin`], naming every
    /// package the pin could not be held to.
    pub fn resolve(&mut self) -> Result<Plan, DebianError> {
        self.observe(&mut Silent).resolve()
    }

    /// Reports the names the configured archives offer, resolving nothing.
    ///
    /// It fetches and verifies each repository's release and index exactly as a
    /// resolve does, merges them, and returns the [`Available`] name set.
    /// Nothing is downloaded, nothing is unpacked, and no closure is computed —
    /// so it needs neither a `qemu-user` binfmt handler nor an establishable
    /// identity map, and serves a foreign architecture the host cannot execute.
    ///
    /// This is a different question from [`resolve`](Self::resolve), and the
    /// resolvers cannot stand in for it. A resolve *fails* where a name cannot
    /// be satisfied rather than answering a question about it — and it fails
    /// about a whole closure, so a name that is perfectly available appears in
    /// the failure when something else in its dependency tree is not. A resolve
    /// does name every refusal rather than the first, which makes a failed one
    /// a usable list of what to correct, but that is a list of what this
    /// particular closure could not have and not an answer about a set of
    /// names. Asking here costs one pass over the index for any number of
    /// names, where a resolve per name re-fetches and re-parses it every time.
    ///
    /// The builder's [`include`](DebianBuilder::include),
    /// [`exclude`](DebianBuilder::exclude), and
    /// [`base_priority`](DebianBuilder::base_priority) settings do not apply:
    /// they shape a resolution, and this performs none. The suite, the
    /// architecture, the repositories, and the fetcher are what it reads.
    ///
    /// # Errors
    ///
    /// Returns a [`DebianError`] for a fetch failure, a signature or freshness
    /// failure, or a release that does not offer the requested suite,
    /// architecture, or components.
    pub fn available(&mut self) -> Result<Available, DebianError> {
        self.observe(&mut Silent).available()
    }

    /// Resolves the increment a layered build would install over its base,
    /// downloading and unpacking nothing.
    ///
    /// The layered counterpart of [`resolve`](Self::resolve): it reads the base
    /// layer's already-installed set from its dpkg status database, then
    /// resolves the configured [`include`](DebianBuilder::include)s against the
    /// merged archive-and-repository index while treating that set as satisfied,
    /// returning the [`Plan`] of only the packages the base does not already
    /// carry. Requires a [`base_layer`](DebianBuilder::base_layer); every digest
    /// in the plan is archive-verified, exactly as [`resolve`](Self::resolve)
    /// reports.
    ///
    /// A base package the increment upgrades is replaced, along with every name
    /// the replaced version supplied, and the plan is held to every hard
    /// dependency of the root it produces: those of the packages it installs,
    /// and those of the packages the base keeps. A package the base keeps
    /// whose dependency an upgrade breaks is upgraded with it where apt would
    /// upgrade it. What is still unmet is refused, reported as a
    /// [`DebianEvent::Unsatisfiable`] like any other refusal, since a layer
    /// removes nothing from its base. A conflict with a package the base keeps
    /// is avoided where a choice avoids it, or an upgrade apt would take, and
    /// otherwise refused as a [`DebianEvent::Conflict`].
    ///
    /// Like [`resolve`](Self::resolve) it downloads no package and runs nothing,
    /// so it needs neither a `qemu-user` binfmt handler nor an establishable
    /// identity map; it reads only the base's status database and the archives'
    /// release and index. Use it to preview a layer or key a build-root cache on
    /// the increment without staging it.
    ///
    /// # Errors
    ///
    /// Returns a [`DebianError`] for the same fetch, signature, and resolution
    /// failures as [`resolve`](Self::resolve), and [`DebianError::Config`] when
    /// no base layer is set or the base is not a fully configured bootstrap.
    pub fn resolve_layer(&mut self) -> Result<Plan, DebianError> {
        self.observe(&mut Silent).resolve_layer()
    }

    /// The body of [`resolve_layer`](Self::resolve_layer), reporting to
    /// `observer`.
    ///
    /// One body for the two public entry points -- the unobserved one above and
    /// [`Observed::resolve_layer`] -- rather than a body on each.
    fn resolve_layer_reporting(
        &mut self,
        observer: &mut dyn DebianObserver,
    ) -> Result<Plan, DebianError> {
        let Some(base) = self.base_layer.clone() else {
            return Err(DebianError::config(
                "resolve_layer requires a base layer set with DebianBuilder::base_layer",
            ));
        };
        // Reading the base's set is what refuses a base that is not a
        // configured bootstrap, so it runs whether or not a plan makes the
        // resolution below unnecessary.
        let assume_installed = layer::read_installed_set(&base, &self.architecture)?;

        let suite = self.suite.clone();
        let (config, fetcher) = self.split();
        // As for a whole root: a plan is the increment, and staging installs it
        // verbatim.
        if let Some(plan) = config.plan {
            let plan = plan.clone();
            observer.progress(DebianEvent::Resolved { plan: &plan });
            return Ok(plan);
        }
        let architecture = config.architecture.to_string();
        let (packages, archives) = resolve_delta(&config, &assume_installed, fetcher, observer)?;
        Ok(Plan::project(&suite, &architecture, &packages, &archives))
    }

    /// Stages this provisioner's packages as an increment over the base layer,
    /// installing only the delta into a disposable overlay `upper`.
    ///
    /// Requires a [`base_layer`](DebianBuilder::base_layer). It resolves the
    /// increment [`resolve_layer`](Self::resolve_layer) reports, downloads it,
    /// extracts it into `upper`, and configures it by running dpkg in a cage
    /// rooted on an overlay of the pristine base (the read-only lower) and
    /// `upper` (the writable increment) — so dpkg reads the base's configured
    /// database and lands the increment's state in `upper`, the base untouched.
    /// The returned [`BuildLayer`] owns `upper`: root a build cage on
    /// [`overlay_rootfs(base, layer.path())`](crate::CageBuilder::overlay_rootfs)
    /// to build against the merged `base + increment` view, then drop the layer
    /// to discard the increment.
    ///
    /// `upper` is created if absent, along with the overlay work directory beside
    /// it, and any missing directory above it owner-only, since what the
    /// increment holds is live on the host. The identity map, cache directory, additional repositories, and
    /// pre-configure overlay configured on the builder all apply, exactly as to a
    /// full bootstrap; the map must match the one the base was built under.
    ///
    /// A call that fails and created `upper` leaves nothing behind: the upper
    /// and its work directory are disposed of exactly as dropping the returned
    /// layer would dispose of them, since a failure hands the caller no handle
    /// to drop. An `upper` that already existed is the caller's, and a failure
    /// leaves it in place, holding whatever the call wrote into it. The package
    /// cache goes with the call either way, unless the builder named a
    /// [`cache_dir`](DebianBuilder::cache_dir), which is the caller's and
    /// survives.
    ///
    /// # Preconditions
    ///
    /// The increment's configure wave runs the target's binaries, so a foreign
    /// architecture needs the same `qemu-user` binfmt handler a full bootstrap
    /// does, and a range identity map must be establishable — both checked before
    /// any download. It roots a cage on an unprivileged overlay, so the host must
    /// support one on `upper`'s filesystem;
    /// [`host::overlay_blocker`](crate::host::overlay_blocker) reports what is
    /// missing, and `stage_layer` refuses a host that cannot before downloading.
    ///
    /// # Errors
    ///
    /// Returns [`ProvisionError`], with a [`DebianError`] surfaced through
    /// [`ProvisionError::Other`] for a fetch, resolution, or configuration
    /// failure, an unmet host precondition, a base that is not a configured
    /// bootstrap, or no base layer set.
    pub fn stage_layer(&mut self, upper: impl AsRef<Path>) -> Result<BuildLayer, ProvisionError> {
        self.observe(&mut Silent).stage_layer(upper)
    }

    /// The body of [`stage_layer`](Self::stage_layer), reporting to `observer`.
    fn stage_layer_reporting(
        &mut self,
        upper: &Path,
        observer: &mut dyn DebianObserver,
    ) -> Result<BuildLayer, ProvisionError> {
        // A base layer is required; the increment has nothing to layer over
        // otherwise. Cloned rather than borrowed: the configuration is borrowed
        // out of the same value below, and the base is one path.
        let Some(base) = self.base_layer.clone() else {
            return Err(ProvisionError::from(DebianError::config(
                "stage_layer requires a base layer set with DebianBuilder::base_layer",
            )));
        };

        // Preflights before any download, the same fail-early posture the full
        // bootstrap takes: the increment's configure wave runs the target's
        // binaries, and a range map must be establishable.
        arch::preflight_foreign(&arch::host_architecture(), &self.architecture)
            .map_err(ProvisionError::from)?;
        super::layer::sandbox_preflight(&self.identity_map, self.id_mapper.as_ref())
            .map_err(|reason| ProvisionError::from(DebianError::config(reason)))?;

        // The base's configured set seeds the resolver, and reading it refuses a
        // base that is not a configured bootstrap.
        let assume_installed =
            layer::read_installed_set(&base, &self.architecture).map_err(ProvisionError::from)?;

        // Create the upper and refuse a host that cannot establish an
        // unprivileged overlay on its filesystem, before any download. The
        // guard is taken as the upper is created, not on the way out, so a
        // failure below disposes of a partly-installed increment instead of
        // orphaning it: there is no handle in an `Err` for the caller to drop.
        // It disposes only of an upper this call created; one that was already
        // there is the caller's.
        let staging = Staging::begin(upper, self.identity_map.clone(), self.id_mapper.clone())?;
        super::layer::overlay_preflight(upper)
            .map_err(|reason| ProvisionError::from(DebianError::config(reason)))?;

        // The archives cache: the caller's shared one, or a sibling of the
        // upper, which goes with this frame however it ends.
        let archives = PackageCache::beside(upper, self.cache_dir.as_deref(), DEB_CACHE)?;

        // Resolve the increment against the base's installed set, download it,
        // extract it into the upper, and configure it through the overlay.
        // A staging run installs the increment rather than reporting it, so
        // the archive state goes to the `Resolved` event and no further.
        let (config, fetcher) = self.split();
        let wanted: Vec<Wanted> = match config.plan {
            // A plan is the resolution here as it is for a whole root: the
            // release and the index are never fetched, and what it names is
            // installed over the base. Reported as the resolved manifest so an
            // observer sees the same event either way.
            Some(plan) => {
                observer.progress(DebianEvent::Resolved { plan });
                plan.packages.iter().map(Wanted::from_planned).collect()
            }
            None => {
                let (packages, _archives) =
                    resolve_delta(&config, &assume_installed, fetcher, observer)
                        .map_err(ProvisionError::from)?;
                packages.iter().map(Wanted::from_package).collect()
            }
        };
        // An empty increment — every requested package already in the base, or a
        // plan that names none — needs no download and no dpkg wave, which
        // also keeps dpkg from being handed an empty unpack, which it refuses.
        // The pre-configure overlay is still the caller's configuration of the
        // build root, and is laid exactly where a wave would have found it:
        // whether the packages asked for were already in the base is no reason
        // for the root to differ.
        if wanted.is_empty() {
            if let Some(source) = config.overlay {
                let ownership = Ownership::new(config.identity_map, config.id_mapper);
                super::extract::overlay_tree(upper, source, Some((&base, &ownership)))
                    .map_err(|err| ProvisionError::from(DebianError::Overlay(err)))?;
            }
            return Ok(staging.finish());
        }
        let installables = acquire_debs(
            fetcher,
            config.repositories,
            &wanted,
            archives.path(),
            observer,
        )?;
        let private = private_copy(upper, config.cache_dir, &installables)?;
        let installing = private.as_ref().unwrap_or(&archives).path();
        let statoverride = extract_packages(
            upper,
            Some((&base, Ownership::new(config.identity_map, config.id_mapper))),
            config.architecture,
            &installables,
            installing,
            observer,
        )?;

        let env = maintainer_env(config.source_date_epoch);
        let wave = bootstrap::Configure {
            archives_host: installing,
            installables: &installables,
            statoverride: &statoverride,
            identity_map: config.identity_map,
            id_mapper: config.id_mapper,
            env: &env,
            source_date_epoch: config.source_date_epoch,
        };
        bootstrap::configure_delta(&base, upper, &wave, config.overlay, observer)
            .map_err(ProvisionError::from)?;

        // The read-only archives bind left an empty mount point in the upper.
        // Removed as the empty directory it is: anything else at the name is
        // not the launch's to take.
        let _ = std::fs::remove_dir(upper.join(bootstrap::ARCHIVES.trim_start_matches('/')));

        Ok(staging.finish())
    }
}

/// Builder for a [`Debian`] provisioner.
pub struct DebianBuilder {
    suite: String,
    architecture: Option<String>,
    mirror: Option<String>,
    fallbacks: Vec<String>,
    /// The backstops among `fallbacks` that serve a past state of the
    /// archive.
    snapshot_fallbacks: Vec<String>,
    components: Vec<String>,
    /// The base seed's priority floor; `None` until the caller sets one, so a
    /// plan can refuse an explicit floor without refusing the default.
    base_priority: Option<Priority>,
    includes: Vec<String>,
    excludes: Vec<String>,
    /// A previously resolved plan to install verbatim, in place of resolving.
    plan: Option<Plan>,
    /// A previously resolved plan to hold a resolution's versions to, rather
    /// than to install in place of one.
    pin: Option<Plan>,
    extract_only: bool,
    identity_map: IdentityMap,
    cache_dir: Option<PathBuf>,
    overlay: Option<PathBuf>,
    source_date_epoch: Option<i64>,
    base_layer: Option<PathBuf>,
    keyring_path: Option<PathBuf>,
    trust_unsigned: bool,
    allow_stale: bool,
    repositories: Vec<Repository>,
    fetcher: Option<Box<dyn Fetch>>,
    id_mapper: Option<Arc<dyn IdMapper>>,
}

impl fmt::Debug for DebianBuilder {
    /// Renders every setting made so far, including the primary repository's,
    /// which are held separately until [`build`](Self::build) assembles them.
    /// The keyring is named by its path rather than read, and the fetcher — a
    /// caller's trait object — by its presence.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DebianBuilder")
            .field("suite", &self.suite)
            .field("architecture", &self.architecture)
            .field("mirror", &self.mirror)
            .field("fallbacks", &self.fallbacks)
            .field("snapshot_fallbacks", &self.snapshot_fallbacks)
            .field("components", &self.components)
            .field("base_priority", &self.base_priority)
            .field("includes", &self.includes)
            .field("excludes", &self.excludes)
            .field("plan", &self.plan)
            .field("pin", &self.pin)
            .field("extract_only", &self.extract_only)
            .field("identity_map", &self.identity_map)
            .field("cache_dir", &self.cache_dir)
            .field("overlay", &self.overlay)
            .field("source_date_epoch", &self.source_date_epoch)
            .field("base_layer", &self.base_layer)
            .field("keyring_path", &self.keyring_path)
            .field("trust_unsigned", &self.trust_unsigned)
            .field("allow_stale", &self.allow_stale)
            .field("repositories", &self.repositories)
            .field(
                "fetcher",
                &self.fetcher.as_ref().map(|_| Delegate("dyn Fetch")),
            )
            .field(
                "id_mapper",
                &self.id_mapper.as_ref().map(|_| Delegate("dyn IdMapper")),
            )
            .finish()
    }
}

impl DebianBuilder {
    /// Sets the target architecture (a Debian name such as `amd64` or
    /// `arm64`). The default is the host's architecture.
    pub fn architecture(mut self, architecture: impl Into<String>) -> Self {
        self.architecture = Some(architecture.into());
        self
    }

    /// Sets the primary mirror URL. The default is the Debian CDN front end.
    ///
    /// This, along with [`components`](Self::components),
    /// [`keyring`](Self::keyring), [`trust_unsigned`](Self::trust_unsigned), and
    /// [`allow_stale_release`](Self::allow_stale_release), configures the
    /// primary repository — the one that owns the finished rootfs's
    /// `sources.list`. Additional sources are added with
    /// [`repository`](Self::repository).
    ///
    /// The default transport speaks `http://` and `file://` only, so an
    /// `https://` mirror needs a fetcher of the caller's own, set with
    /// [`fetcher`](Self::fetcher); without one the URL is refused when the solve
    /// first reaches for it. Carrying a TLS stack is the consumer's decision,
    /// not the crate's — the archive signature, not the transport, is what
    /// authenticates a package.
    pub fn mirror(mut self, mirror: impl Into<String>) -> Self {
        self.mirror = Some(mirror.into());
        self
    }

    /// Adds a backstop URL for the primary mirror, tried in order after it when
    /// a fetch reports the resource missing, fails at the transport, or is
    /// answered with an unsuccessful HTTP status.
    ///
    /// A backstop serves the same suite through a second URL, and its release
    /// is held to the freshness the primary's is. One serving a past state of
    /// the archive, such as a `snapshot.debian.org` timestamp, is added with
    /// [`snapshot_fallback`](Self::snapshot_fallback) instead. A backstop is a
    /// fetch-time concern only: the finished rootfs's `sources.list` names the
    /// primary mirror, not the backstop.
    ///
    /// A backstop is fetched through the same transport as the primary, so the
    /// scheme constraint of [`mirror`](Self::mirror) applies to it too.
    pub fn mirror_fallback(mut self, url: impl Into<String>) -> Self {
        self.fallbacks.push(url.into());
        self
    }

    /// Adds a backstop URL for the primary mirror that serves a past state of
    /// the archive, tried in order with the
    /// [`mirror_fallback`](Self::mirror_fallback) backstops.
    ///
    /// This expresses a live primary mirror with a `snapshot.debian.org`
    /// fallback for a version that has rotated off the live pool. A snapshot's
    /// release is past its `Valid-Until` by design, so a release this backstop
    /// serves is accepted as [`allow_stale_release`](Self::allow_stale_release)
    /// accepts one, the signature still verified, while a release the live
    /// mirror serves is still held to its freshness. That keeps the live
    /// mirror, or whatever answers in its place, from delivering an expired
    /// release.
    ///
    /// A mirror whose URL ends in the moment it was taken, as a
    /// `snapshot.debian.org` URL does in `20260101T000000Z`, has its release
    /// held to that moment: dated no later than it, and where the release
    /// states a `Valid-Until`, valid at it. So whatever answers for the URL
    /// cannot serve a release signed after the snapshot was taken, nor, for a
    /// suite that states a `Valid-Until`, one that had expired by then. A suite
    /// that states none, as Debian's stable suite does, is bounded from above
    /// alone: any earlier release the key signed passes, as it does from a live
    /// mirror. A URL ending in anything else holds the release to no moment.
    pub fn snapshot_fallback(mut self, url: impl Into<String>) -> Self {
        let url = url.into();
        self.snapshot_fallbacks.push(url.clone());
        self.fallbacks.push(url);
        self
    }

    /// Adds a [`Repository`] merged into the resolution alongside the primary.
    ///
    /// An additional repository is a distinct source — a local trusted `.deb`
    /// pool, a signed feature repository, a backports suite — contributing
    /// packages to one merged closure. Each name resolves to one version across
    /// every repository, chosen as apt chooses one by default. Each release
    /// ranks its own versions: one marked `NotAutomatic`, as `experimental` is,
    /// ranks lowest, and one also marked `ButAutomaticUpgrades`, as a backports
    /// suite is, ranks above that and below every other release. A version from
    /// a higher-ranked release is taken over one from a lower-ranked release
    /// whatever the versions are, so adding `experimental` to reach one package
    /// changes nothing else. Between releases of one rank the higher version
    /// wins, so a package a feature repository ships at a higher version
    /// supersedes the primary's. An exact tie resolves to the earlier
    /// repository, the primary first. A package only one repository ships is
    /// pulled from it, whatever its rank. To take a package from a
    /// lower-ranked release, name it with the release in
    /// [`include`](Self::include).
    ///
    /// The base system is seeded from the primary alone: a repository marking
    /// a package essential or required adds nothing to the seed, though a
    /// seeded name resolves to whichever repository's version wins.
    ///
    /// Every configured repository is trusted with the whole root. Each
    /// release is verified against its own repository's anchor, but the names
    /// are shared: any repository that wins a name supplies that package,
    /// `debian-archive-keyring` included, and with it the keys the primary's
    /// source in the finished rootfs trusts.
    ///
    /// Each additional repository writes its own
    /// `/etc/apt/sources.list.d/<name>.list` into the finished rootfs, unless
    /// its mirror is a `file://` URL: that names a host path the finished root
    /// cannot see, so no source is written for it.
    pub fn repository(mut self, repository: Repository) -> Self {
        self.repositories.push(repository);
        self
    }

    /// Sets the archive components. The default is `main`.
    pub fn components<I, S>(mut self, components: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.components = components.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the least essential [`Priority`] band the base system seeds from.
    ///
    /// The base system is every essential package plus every package at least
    /// as essential as this floor, as the primary repository marks them. The
    /// default, [`Priority::Required`], is
    /// `debootstrap`'s minbase: essential and required packages only. A less
    /// essential floor such as [`Priority::Important`] additionally seeds that
    /// band — `cron`, `logrotate`, and the like — matching the corresponding
    /// bootstrap variant, so a package the archive marks that priority is
    /// present without being named in [`include`](Self::include). Floors below
    /// [`Priority::Standard`] are not meaningful for a base system: they seed
    /// the bulk of the archive.
    pub fn base_priority(mut self, priority: Priority) -> Self {
        self.base_priority = Some(priority);
        self
    }

    /// Adds packages to install beyond the base system.
    ///
    /// A name resolves to the version the repositories rank first, as
    /// [`repository`](Self::repository) describes. An entry written
    /// `name/release` asks for the name from the repository configured with the
    /// suite `release`, apt's own `name/release` request: that repository's
    /// highest version of the name is installed, whatever its rank. Each
    /// versioned dependency of it that the base, the selection, and the
    /// candidates cannot meet is taken from the same release where that release
    /// meets it, and that version's dependencies likewise. This is how a
    /// package is taken from a release ranked below the rest, such as
    /// `linux-image-amd64/trixie-backports`, without the release supplying
    /// anything nothing asked of it.
    ///
    /// An entry naming a release no repository is configured with is refused
    /// at [`build`](Self::build) with [`DebianError::Config`], and one naming a
    /// package the release does not carry fails the resolution.
    ///
    /// A name a [`pin`](Self::pin) holds is taken at its pinned version by
    /// every route, a release's included. An entry naming a release that
    /// offers the name only at another version, or a versioned dependency the
    /// pinned version does not meet, fails the resolution with
    /// [`DebianError::Pin`].
    pub fn include<I, S>(mut self, packages: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.includes.extend(packages.into_iter().map(Into::into));
        self
    }

    /// Installs a previously resolved [`Plan`] verbatim, resolving nothing.
    ///
    /// The bootstrap fetches exactly the packages the plan records, by the
    /// digests it records, and never touches a release or a package index. That
    /// is the whole win: the index is around 9 MB for trixie amd64, and a
    /// reproduce mode that has already resolved once has no use for a second
    /// resolution — nor for the divergence when the archive publishes between
    /// the two.
    ///
    /// # The trust model changes
    ///
    /// Skipping the release and the index means the package digests no longer
    /// chain to an archive signature at install time. **The plan becomes the
    /// trust anchor**: it was archive-verified when it was produced, and
    /// installing from it asserts that whoever kept it kept it intact. Each
    /// `.deb` is still verified against the digest the plan records, so a
    /// tampered mirror is caught; what is no longer checked is that the plan
    /// itself still describes what the archive says.
    ///
    /// That trade is exactly what a reproduce mode wants and exactly what an
    /// ordinary build should not take, so it is opt-in by construction: a
    /// builder that sets no plan resolves as it always has, chaining every
    /// digest to a repository signature.
    ///
    /// # Refused combinations
    ///
    /// A plan describes a resolution that already happened, so anything that
    /// would shape a resolution contradicts it and is refused at
    /// [`build`](Self::build) with [`DebianError::Config`] rather than given a
    /// silent precedence: [`include`](Self::include), [`exclude`](Self::exclude),
    /// and [`base_priority`](Self::base_priority). A plan whose suite or
    /// architecture disagrees with the builder's is refused the same way, as is
    /// one naming more archives than there are repositories to fetch them from,
    /// and one naming a package twice, since a root holds one package of a
    /// name. Where the builder names no architecture the plan's is adopted,
    /// since a plan states which architecture it is for.
    ///
    /// Everything that shapes *how* rather than *what* still applies:
    /// [`cache_dir`](Self::cache_dir), [`identity_map`](Self::identity_map),
    /// [`pre_configure_overlay`](Self::pre_configure_overlay),
    /// [`source_date_epoch`](Self::source_date_epoch), the repositories, and
    /// the fetcher. A package is fetched from the repository its
    /// [`PlannedPackage::archive`] names, so a reproduce run may point the same
    /// plan at a snapshot mirror.
    ///
    /// [`base_layer`](Self::base_layer) applies too, and a plan set alongside
    /// one is the increment rather than the whole root: it is what
    /// [`Debian::stage_layer`] installs over the base and what
    /// [`Debian::resolve_layer`] reports, exactly as a plan without a base layer
    /// is what a whole bootstrap installs. The plan to keep for that is the one
    /// [`Debian::resolve_layer`] produced.
    pub fn plan(mut self, plan: Plan) -> Self {
        self.plan = Some(plan);
        self
    }

    /// Holds a resolution to the versions a previously resolved [`Plan`]
    /// recorded, resolving everything the plan does not name.
    ///
    /// Where [`plan`](Self::plan) replaces a resolution, this constrains one.
    /// The bootstrap fetches and verifies every release and index as it always
    /// does and computes the closure over what the archives offer now; each
    /// package the pin names is selected at the pinned version rather than at
    /// the highest offered, and its recorded digest must be the one the archive
    /// records for that version. Everything else — a package added to the
    /// closure since, a dependency the pinned version pulls in, a repository
    /// the pin says nothing about — resolves normally.
    ///
    /// The pinned version is the one selected by every route a resolution
    /// takes to a version: the candidate, an [`include`](Self::include) entry
    /// written `name/release`, a versioned dependency such an entry takes from
    /// its release, and an upgrade of a name a [`base_layer`](Self::base_layer)
    /// holds. An upgrade takes the pinned version wherever it is above the
    /// installed one, whatever the rank of its release. A name the base layer
    /// supplies and nothing upgrades keeps the base's version, since the pin
    /// constrains what the resolution selects and the base is not selected.
    ///
    /// # When this is the one that fits
    ///
    /// A plan covering a build whose inputs are not all archives. Where some
    /// packages are compiled by the build itself and published to a local
    /// [`Pool`], [`plan`](Self::plan) requires those compiles to be
    /// byte-reproducible, since it installs every package by a recorded digest
    /// and a compile that differs by a timestamp no longer matches. Pinning
    /// only the archive-sourced packages gives a document that fixes the half a
    /// mirror controls and leaves the locally built half to resolve at whatever
    /// the pool now holds.
    ///
    /// # The trust model does not change
    ///
    /// Unlike [`plan`](Self::plan), nothing here leaves the archive signature
    /// chain: every digest installed is still read from an index whose own
    /// digest a verified release records. The pin narrows which version is
    /// selected; it never becomes the authority for what the bytes are. A pin
    /// whose digest disagrees with the archive's for the same version is
    /// refused rather than preferred, which is how one version published twice
    /// over different bytes is caught.
    ///
    /// # Refused combinations
    ///
    /// A pin and a [`plan`](Self::plan) together are refused at
    /// [`build`](Self::build) with [`DebianError::Config`]: a plan resolves
    /// nothing, so there is no resolution for a pin to constrain. A pin whose
    /// suite or architecture disagrees with the builder's is refused the same
    /// way, as is one naming a package twice. [`include`](Self::include),
    /// [`exclude`](Self::exclude), and [`base_priority`](Self::base_priority)
    /// are *not* refused — a pin constrains the versions a selection resolves
    /// to and says nothing about what is selected, which is the whole of what
    /// separates it from a plan.
    ///
    /// # Errors at resolution
    ///
    /// A pin the archives cannot supply fails the resolve or the bootstrap with
    /// [`DebianError::Pin`], naming every package at once: the archives have
    /// published past the pinned version, dropped the package, or record
    /// different bytes for it. A snapshot mirror is what holds a pin against an
    /// archive that keeps moving.
    ///
    /// A pin the resolution cannot be held to fails it the same way, after the
    /// closure is computed, naming each package with what was asked of it. An
    /// install list entry asks for a pinned name from a release that offers it
    /// only at another version, or a selected package needs a version of a
    /// pinned name that the pinned one does not meet. The resolution does not
    /// take another version in either case, so the pin or the install list has
    /// to change.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use ferroday_cage::provision::debian::{Debian, Plan};
    ///
    /// // The committed document: the versions the mirror served, and nothing
    /// // about the packages this build compiles for itself.
    /// let kept = Plan::parse_document(&std::fs::read_to_string("archives.plan")?)?;
    ///
    /// let mut debian = Debian::builder("trixie")
    ///     .repository(ferroday_cage::provision::debian::Repository::builder("trixie")
    ///         .mirror("file:///srv/pool")
    ///         .trust_unsigned(true)
    ///         .build()?)
    ///     .include(["build-essential", "kernel-image"])
    ///     .pin(kept)
    ///     .build()?;
    /// # let _ = &mut debian;
    /// # Ok(())
    /// # }
    /// ```
    pub fn pin(mut self, pin: Plan) -> Self {
        self.pin = Some(pin);
        self
    }

    /// Excludes packages from the resolved install closure.
    ///
    /// An excluded package is dropped from the base seed and skipped as a
    /// dependency alternative, so a group such as `network-manager |
    /// isc-dhcp-client` resolves to the other alternative rather than pulling
    /// the excluded one. This is apt's `pkgname-` deselection: a way to keep a
    /// package a broader selection would otherwise draw in. A hard dependency
    /// that only the excluded package can satisfy fails the bootstrap rather
    /// than producing a broken closure, as does excluding a package that is
    /// also an [`include`](Self::include).
    ///
    /// An exclusion names a package alone. One written with a release is
    /// refused at [`build`](Self::build) with [`DebianError::Config`], since an
    /// exclusion removes the package whichever release would supply it.
    pub fn exclude<I, S>(mut self, packages: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.excludes.extend(packages.into_iter().map(Into::into));
        self
    }

    /// Stops after laying out the packages' files, without configuring them.
    ///
    /// An extract-only rootfs has run no maintainer scripts. It holds the
    /// packages' files and an empty dpkg database, which records none of them
    /// as installed. It is the escape hatch for a foreign architecture with no
    /// qemu binfmt handler, where the packages' code cannot run.
    ///
    /// It applies to a whole bootstrap only. Alongside a
    /// [`base_layer`](Self::base_layer) it is refused at [`build`](Self::build)
    /// with [`DebianError::Config`]: an increment is registered in the base's
    /// dpkg database only by running dpkg over the merged view, so an
    /// extract-only one would leave files in the merged root that no database
    /// records.
    pub fn extract_only(mut self, extract_only: bool) -> Self {
        self.extract_only = extract_only;
        self
    }

    /// Selects the identity map of the cages the bootstrap's dpkg runs in,
    /// and with it the ownership the finished rootfs carries.
    ///
    /// The right map follows from what the rootfs is for. The default,
    /// [`IdentityMap::Single`], serves a build or run environment consumed
    /// back inside single-identity cages: ownership Debian would assign to
    /// system users is quietly flattened to root — reconciled by the
    /// bootstrap's ownership stubs — which such cages cannot observe, and
    /// the caller-owned output needs no extra host support to manage. A
    /// rootfs that is itself the product — deployed, exported, or run under
    /// a range map — wants [`IdentityMap::Subordinate`]: the system ids are
    /// then real, every chown a maintainer script performs genuinely
    /// happens, and no stub or override is involved. That map requires the
    /// `subid` feature and a host that can establish it; a bootstrap that
    /// cannot fails before any download, never falling back to the flattened
    /// form. Non-root ownership a subordinate-mapped bootstrap writes lands
    /// as subordinate ids on the host, and a directory so owned refuses the
    /// plain caller's removal; [`remove`](super::remove) deletes the
    /// produced rootfs either way.
    ///
    /// Extraction without configuration ([`extract_only`](Self::extract_only))
    /// runs no cage and is unaffected by the map.
    pub fn identity_map(mut self, map: IdentityMap) -> Self {
        self.identity_map = map;
        self
    }

    /// Supplies the delegate that establishes a range
    /// [`identity_map`](Self::identity_map), replacing the bundled fallback
    /// chain, as [`CageBuilder::id_mapper`] does for one sandbox.
    ///
    /// Every cage the bootstrap's dpkg runs in is launched through it, and so
    /// is the removal of a [`stage_layer`](Debian::stage_layer) increment. The
    /// preflight that refuses an unavailable map before any download asks it
    /// too. A tree a site-specific delegate established ownership in is
    /// exported, copied into, and removed through that same delegate:
    /// [`Export::id_mapper`](super::Export::id_mapper),
    /// [`CopyIn::id_mapper`](super::CopyIn::id_mapper), and
    /// [`Remove::id_mapper`](super::Remove::id_mapper). The delegate is taken by
    /// value and kept; [`CageBuilder::id_mapper`] says why.
    ///
    /// [`CageBuilder::id_mapper`]: crate::CageBuilder::id_mapper
    pub fn id_mapper(mut self, mapper: impl IdMapper + 'static) -> Self {
        self.id_mapper = Some(Arc::new(mapper));
        self
    }

    /// Sets a directory to cache downloaded packages in, content-addressed
    /// and reused across bootstraps. Without one, packages are downloaded to
    /// a directory beside the tree being built and discarded when the run ends,
    /// whether it succeeded or failed.
    ///
    /// A cache directory set here is the caller's and is never removed, which is
    /// what makes it a cache: it is created if absent, and both it and its
    /// contents outlive the run.
    ///
    /// Concurrent bootstraps may share one cache directory, including ones in
    /// separate processes and ones whose package sets overlap. Each entry is
    /// staged under a name unique to the writer and published with a rename,
    /// so a package two bootstraps download at once resolves to the one file
    /// they both name, and is verified against its digest before reuse.
    ///
    /// The cache also records the date of the newest release each mirror
    /// served for each suite, and a later run refuses a release from that
    /// mirror dated before it with [`DebianError::Release`]. That holds for
    /// every release freshness applies to: a signed repository's, from a mirror
    /// that is not a snapshot, unless [`allow_stale_release`] is set. Without a
    /// cache directory nothing is recorded, and a mirror can serve any release
    /// the key signed that has not passed its `Valid-Until`. A record that
    /// another user could write, or that this one cannot read, fails the run
    /// with [`DebianError::Io`] rather than being read as none.
    ///
    /// [`allow_stale_release`]: Self::allow_stale_release
    pub fn cache_dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.cache_dir = Some(dir.as_ref().to_path_buf());
        self
    }

    /// Lays a directory tree into the rootfs after the packages are unpacked
    /// and before the configure wave runs their configuration scripts.
    ///
    /// The source is a rootfs-shaped directory: its contents are copied into
    /// the staging root — `source/etc/locale.gen` becomes `/etc/locale.gen` —
    /// preserving file modes and symlinks, under the same kernel-enforced
    /// containment as package extraction, so nothing in the source can be
    /// written outside the root. A file replaces the package's own copy of the
    /// same path, which is how a shipped conffile is overridden; directories
    /// merge. Entries land owned by the calling user, which the identity map
    /// presents as root inside.
    ///
    /// The overlay is placed once every package is unpacked and before the one
    /// wave that configures them, so their `postinst` scripts observe the
    /// injected configuration — a debconf pre-seed, a hardware-probe guard —
    /// essential packages' included. Two kinds of script run earlier and do not
    /// see it. Unpacking runs every package's `preinst`. A full bootstrap also
    /// installs and configures its core packages first, one at a time:
    /// `base-passwd`, `base-files`, `dpkg`, `libc6`, `perl-base`, and `mawk`.
    ///
    /// A layered build lays the overlay into its increment the same way, after
    /// the increment is unpacked and before it is configured, and lays it even
    /// when the increment installs nothing, so the build root does not depend
    /// on whether the base already held what was asked for.
    /// [`extract_only`](Self::extract_only) configures nothing and ignores it.
    pub fn pre_configure_overlay(mut self, source: impl AsRef<Path>) -> Self {
        self.overlay = Some(source.as_ref().to_path_buf());
        self
    }

    /// Gives every maintainer script `SOURCE_DATE_EPOCH`, set to `epoch` in
    /// Unix seconds, so the tools they run date what they write from it rather
    /// than from the clock.
    ///
    /// In a bootstrap those tools are the ones that create accounts. `useradd`,
    /// `pwconv`, and `systemd-sysusers` record the day of each account's last
    /// password change in `/etc/shadow`. Without an epoch that day is the one
    /// the bootstrap ran on, so one plan installed on two different days gives
    /// two different roots.
    ///
    /// An epoch in the first day of 1970 records an empty field, as `useradd`
    /// and `pwconv` write it, because `/etc/shadow` reads a day of zero as a
    /// demand for a new password at the next login. `systemd-sysusers` writes
    /// the zero, and the bootstrap empties each one its run wrote, in
    /// `/etc/shadow` and in `/etc/shadow-`, once the scripts have run.
    ///
    /// The value is a plain timestamp rather than something read from the
    /// environment, so a pipeline that pins a build date passes the same number
    /// here and to [`Export::clamp_mtime`](crate::provision::Export::clamp_mtime).
    /// The epoch dates what the scripts write, and the clamp caps the
    /// modification times the archive records; a byte-reproducible archive
    /// takes both. The records of a run that no epoch dates, dpkg's own log
    /// among them, are removed from every bootstrap, with or without one.
    ///
    /// Unset, the maintainer environment carries no time. A layered build
    /// passes the epoch to the increment's scripts as a full bootstrap does,
    /// and [`extract_only`](Self::extract_only) runs no script and ignores it.
    ///
    /// The epoch is a moment already past, as the convention has it: the time
    /// of the source's last change. shadow's tools refuse one later than the
    /// build host's clock and date from the clock instead, while
    /// `systemd-sysusers` takes it, so a future epoch leaves the accounts dated
    /// two ways.
    ///
    /// # Refused values
    ///
    /// A negative epoch is refused at [`build`](Self::build) with
    /// [`DebianError::Config`]. The account tools read the variable as an
    /// unsigned count and date from the clock when it is negative, which is the
    /// date this setting exists to replace. `clamp_mtime` accepts one, because
    /// a ceiling before 1970 is still a ceiling.
    pub fn source_date_epoch(mut self, epoch: i64) -> Self {
        self.source_date_epoch = Some(epoch);
        self
    }

    /// Stages this provisioner's packages as an increment over an existing base,
    /// rather than as a full bootstrap.
    ///
    /// `base` is a rootfs already provisioned the ordinary way through
    /// [`ensure`](super::ensure) — a full, configured bootstrap, not an
    /// [`extract_only`](Self::extract_only) tree. Setting it turns the built
    /// [`Debian`] into a layered provisioner: [`Debian::stage_layer`] resolves
    /// only the packages the base does not already carry and installs that
    /// increment into a disposable overlay upper, and [`Debian::resolve_layer`]
    /// previews the same increment. The base's already-installed set is read
    /// from its own dpkg status database, so the resolver treats every package
    /// the base configured — and the virtuals they provide — as satisfied and
    /// closes over only the delta, holding what the base keeps to working
    /// beside it.
    ///
    /// The base and its layers must share a suite and architecture, and must use
    /// the same [`identity_map`](Self::identity_map): a base configured under the
    /// single-identity map carries flattened ownership that a range-mapped layer
    /// would not agree with, and the reverse. The layer's configure wave runs the
    /// increment's maintainer scripts, so a foreign architecture needs the same
    /// `qemu-user` binfmt handler a full bootstrap does.
    ///
    /// A [`Debian`] built with a base layer is used through `stage_layer` or
    /// `resolve_layer`, and never as a whole-root provisioner: a bootstrap
    /// through [`ensure`](super::ensure) and [`Debian::resolve`] each refuse it
    /// with [`DebianError::Config`], rather than treat the increment as a whole
    /// root. A [`plan`](Self::plan) set beside a base layer is that increment.
    /// An increment is always configured, so [`extract_only`](Self::extract_only)
    /// alongside a base layer is refused at [`build`](Self::build).
    pub fn base_layer(mut self, base: impl AsRef<Path>) -> Self {
        self.base_layer = Some(base.as_ref().to_path_buf());
        self
    }

    /// Overrides the embedded archive keyring with one read from `path` (a
    /// binary OpenPGP keyring).
    ///
    /// A keyring alongside [`trust_unsigned`](Self::trust_unsigned) is refused
    /// at [`build`](Self::build) with [`DebianError::Config`]: one asks for the
    /// release to be verified and the other for it not to be.
    pub fn keyring(mut self, path: impl AsRef<Path>) -> Self {
        self.keyring_path = Some(path.as_ref().to_path_buf());
        self
    }

    /// Trusts the archive without verifying its signature, fetching a plain
    /// `Release` instead of `InRelease`.
    ///
    /// This is apt's `[trusted=yes]`: appropriate for a local or `file://`
    /// mirror under the caller's control, never for a remote one. Because it
    /// drops the only authenticity check, authenticity rests on the transport
    /// alone, so [`build`](Self::build) requires one that supplies some: every
    /// mirror must be `file://` or `https://`, and any other scheme —
    /// `http://` included — is refused. So is a [`keyring`](Self::keyring)
    /// named alongside it.
    pub fn trust_unsigned(mut self, trust: bool) -> Self {
        self.trust_unsigned = trust;
        self
    }

    /// Accepts a signed release that is past its `Valid-Until`.
    ///
    /// By default, a `Valid-Until` the release carries must be parseable and
    /// unexpired, and the archive signature must not itself have expired, so a
    /// stale but validly-signed release cannot be replayed to deliver
    /// superseded packages. (A release that omits `Valid-Until`, as the Debian
    /// stable suite does, carries no freshness bound and is accepted either
    /// way.) Setting this relaxes the freshness check for every mirror while
    /// still verifying the signature, for the legitimate case of pinning a
    /// historical archive state — for example a primary mirror that is a
    /// `snapshot.debian.org` suite, whose `Valid-Until` has deliberately
    /// passed, and whose release is held to the moment its URL names, as
    /// [`snapshot_fallback`](Self::snapshot_fallback) describes. A live mirror
    /// with a snapshot backstop relaxes it for the backstop alone, with
    /// [`snapshot_fallback`](Self::snapshot_fallback). The
    /// key that made the signature must still be in force: a state signed
    /// only by keys that have since expired is refused. It has no effect on a
    /// [`trust_unsigned`](Self::trust_unsigned) mirror, which is never
    /// freshness-checked. Nor is a release held to the newest one a
    /// [`cache_dir`](Self::cache_dir) records its mirror serving, and none is
    /// recorded.
    ///
    /// The finished rootfs's source for the repository carries the same
    /// posture, `check-valid-until=no`, so the root's `apt` reads the release
    /// the root was built from.
    pub fn allow_stale_release(mut self, allow: bool) -> Self {
        self.allow_stale = allow;
        self
    }

    /// Substitutes the transport. The default speaks plain HTTP and
    /// `file://`; a consumer needing HTTPS or a proxy supplies their own.
    ///
    /// The transport is taken by value and kept for the provisioner's whole
    /// life, so the finished [`Debian`] can be moved to another thread with
    /// it; [`Fetch`] says why.
    pub fn fetcher(mut self, fetcher: impl Fetch + 'static) -> Self {
        self.fetcher = Some(Box::new(fetcher));
        self
    }

    /// Validates the configuration and freezes it into a [`Debian`].
    ///
    /// # Errors
    ///
    /// Returns [`DebianError::Config`] for a configuration that contradicts
    /// itself — a plan alongside a setting that would reshape it, a plan and a
    /// pin at once, either resolved for a different suite or architecture, or
    /// [`extract_only`](Self::extract_only) over a
    /// [`base_layer`](Self::base_layer) — for a negative
    /// [`source_date_epoch`](Self::source_date_epoch), and for a suite,
    /// component, or architecture the archive cannot be addressed by: an empty
    /// value, one carrying whitespace, a control character, or another
    /// character a URL path cannot carry as written (such as `%`, `?`, `#`, or
    /// one outside ASCII), or one that would resolve outside the mirror root
    /// through a leading `/`, a `..` segment, or an empty or `.` segment. The
    /// suite and the component may otherwise contain slashes, since both may
    /// name a subtree; the architecture may not.
    ///
    /// The same refusal covers a keyring named by [`keyring`](Self::keyring)
    /// that is not an OpenPGP keyring holding a usable key, a keyring named
    /// alongside [`trust_unsigned`](Self::trust_unsigned), a mirror URL
    /// carrying whitespace or a control character, an
    /// [`include`](Self::include) naming a release no repository publishes,
    /// and an [`exclude`](Self::exclude) naming a release at all.
    ///
    /// Returns [`DebianError::Io`] when a keyring named by
    /// [`keyring`](Self::keyring) cannot be read.
    pub fn build(self) -> Result<Debian, DebianError> {
        if self.suite.trim().is_empty() {
            return Err(DebianError::config("no suite was given"));
        }
        if self.extract_only && self.base_layer.is_some() {
            return Err(DebianError::config(
                "extract_only runs no dpkg, and a layered build registers its increment \
                         in the base's dpkg database only by running it, so the increment's files \
                         would be in the merged root and in no database; drop one of the two",
            ));
        }
        settings::check_source_date_epoch(self.source_date_epoch).map_err(DebianError::config)?;
        let stated = self.plan.as_ref().or(self.pin.as_ref());
        let architecture = settings::settle_architecture(
            self.architecture.as_deref(),
            stated.map(|plan| plan.architecture.as_str()),
            arch::host_architecture,
        )
        .map_err(DebianError::config)?;
        // The architecture is a path segment of every index URL and of the
        // merged-usr layout, so it passes the same check the suite and the
        // components do at repository construction. It is a single segment: the
        // archive spells it `binary-<architecture>`, one directory deep.
        coordinate::check(
            "the bootstrap's architecture",
            &architecture,
            Nesting::Single,
        )
        .map_err(DebianError::config)?;
        // The primary's anchor: the caller's keyring, the decision to trust it
        // unsigned, or the embedded archive keyring where the caller named
        // neither. Naming both is refused before the keyring is read.
        let trust = repository::trust_anchor(
            self.keyring_path.as_deref(),
            self.trust_unsigned,
            "reading the keyring",
            || Ok(repository::Trust::Archive),
        )?;
        let components = if self.components.is_empty() {
            vec!["main".to_string()]
        } else {
            self.components
        };
        // The primary repository: its mirror list is the configured mirror
        // followed by any snapshot backstops, and its trust anchor is the one
        // settled above. Repository construction rejects an unsigned http://
        // mirror, the same refusal the flattened configuration made.
        let mirrors = compose_mirrors(
            self.mirror.unwrap_or_else(|| DEFAULT_MIRROR.to_string()),
            self.fallbacks,
        )
        .map_err(DebianError::config)?;
        let primary = Repository::primary(
            self.suite.clone(),
            mirrors,
            self.snapshot_fallbacks,
            components,
            trust,
            self.allow_stale,
        )?;

        let mut repositories = Vec::with_capacity(1 + self.repositories.len());
        repositories.push(primary);
        repositories.extend(self.repositories);
        repository::validate_distinct_entries(&repositories)?;
        validate_selection(&self.includes, &self.excludes, &repositories)?;

        if let Some(plan) = &self.plan {
            validate_plan(
                plan,
                &self.suite,
                &architecture,
                repositories.len(),
                self.base_priority.is_some(),
                &self.includes,
                &self.excludes,
            )?;
        }

        let pin = match &self.pin {
            None => Pins::none(),
            Some(pin) => {
                validate_pin(pin, &self.suite, &architecture, self.plan.is_some())?;
                Pins::of(pin)?
            }
        };

        Ok(Debian {
            suite: self.suite,
            architecture,
            base_priority: self.base_priority.unwrap_or(Priority::Required),
            includes: self.includes,
            excludes: self.excludes,
            plan: self.plan,
            pin,
            extract_only: self.extract_only,
            identity_map: self.identity_map,
            cache_dir: self.cache_dir,
            overlay: self.overlay,
            source_date_epoch: self.source_date_epoch,
            base_layer: self.base_layer,
            repositories,
            fetcher: self.fetcher.unwrap_or_else(|| Box::new(HttpFetch::new())),
            id_mapper: self.id_mapper,
        })
    }
}

impl Provisioner for Debian {
    fn provision(&mut self, request: &ProvisionRequest<'_>) -> Result<(), ProvisionError> {
        self.provision_reporting(request, &mut Unbound { request })
    }
}

impl Debian {
    /// Binds a [`DebianObserver`] for one run, returning a provisioner that
    /// reports to it.
    ///
    /// A closure is an observer, so a caller that only wants events writes one
    /// and never names the trait; a caller that also wants to *stop* the
    /// bootstrap implements [`DebianObserver`] and answers its
    /// [`cancelled`](DebianObserver::cancelled).
    ///
    /// The sink is borrowed for the returned value's lifetime, not the
    /// provisioner's, so a `Debian` outlives every observed run and whatever the
    /// sink borrows is free again as soon as the run ends:
    ///
    /// ```no_run
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use ferroday_cage::provision::debian::{Debian, DebianEvent};
    ///
    /// let mut debian = Debian::builder("trixie").build()?;
    /// let mut log: Vec<String> = Vec::new();
    ///
    /// let mut sink = |event: DebianEvent<'_>| {
    ///     if let DebianEvent::Fetching { url, .. } = event {
    ///         log.push(url.to_string());
    ///     }
    /// };
    /// let plan = debian.observe(&mut sink).resolve()?;
    /// drop(sink);
    ///
    /// // `log` is free here, and `debian` is still usable.
    /// println!("fetched {} resources for {} packages", log.len(), plan.packages.len());
    /// # Ok(())
    /// # }
    /// ```
    pub fn observe<'o>(&'o mut self, sink: &'o mut dyn DebianObserver) -> Observed<'o> {
        Observed { debian: self, sink }
    }

    /// The body of [`Provisioner::provision`], reporting to `observer` and
    /// stopping when it answers `true` to being cancelled.
    fn provision_reporting(
        &mut self,
        request: &ProvisionRequest<'_>,
        observer: &mut dyn DebianObserver,
    ) -> Result<(), ProvisionError> {
        super::layer::whole_root_preflight(
            self.base_layer.is_some(),
            "provision::ensure",
            "Debian::stage_layer",
        )
        .map_err(|reason| ProvisionError::from(DebianError::config(reason)))?;
        let (config, fetcher) = self.split();
        bootstrap_suite(request.staging(), &config, fetcher, observer)
    }
}

impl Observed<'_> {
    /// Resolves the install plan, reporting progress. See [`Debian::resolve`].
    pub fn resolve(&mut self) -> Result<Plan, DebianError> {
        // Before the plan is answered: beside a base layer, a plan is the
        // increment rather than the whole root.
        super::layer::whole_root_preflight(
            self.debian.base_layer.is_some(),
            "Debian::resolve",
            "Debian::resolve_layer",
        )
        .map_err(DebianError::config)?;
        let suite = self.debian.suite.clone();
        let (config, fetcher) = self.debian.split();
        // A plan set with `plan()` *is* the resolution: a bootstrap installs it
        // verbatim and fetches no index. Resolving afresh here would answer with
        // a different closure from the one the same value installs, which is the
        // one thing this is documented not to do -- and the plan is recommended
        // as a build-cache key, where a key that does not describe what is built
        // is worse than none.
        if let Some(plan) = config.plan {
            let plan = plan.clone();
            self.sink.progress(DebianEvent::Resolved { plan: &plan });
            return Ok(plan);
        }
        let architecture = config.architecture.to_string();
        let (packages, archives) = resolve_packages(&config, fetcher, self.sink)?;
        Ok(Plan::project(&suite, &architecture, &packages, &archives))
    }

    /// Resolves a layered build's increment, reporting progress. See
    /// [`Debian::resolve_layer`].
    pub fn resolve_layer(&mut self) -> Result<Plan, DebianError> {
        self.debian.resolve_layer_reporting(self.sink)
    }

    /// Reports the names the archives offer, reporting progress. See
    /// [`Debian::available`].
    pub fn available(&mut self) -> Result<Available, DebianError> {
        // Unpinned whatever the builder holds: this reports what the archives
        // offer, and a pin describes a selection from it rather than a bound on
        // what may be asked about.
        let (config, fetcher) = self.debian.split();
        let (index, _archives) = merged_index(
            fetcher,
            config.repositories,
            config.architecture,
            &Pins::none(),
            config.cache_dir,
            self.sink,
        )?;
        Ok(index.into_available())
    }

    /// Stages a layered build's increment, reporting progress. See
    /// [`Debian::stage_layer`].
    pub fn stage_layer(&mut self, upper: impl AsRef<Path>) -> Result<BuildLayer, ProvisionError> {
        self.debian.stage_layer_reporting(upper.as_ref(), self.sink)
    }
}

/// The whole bootstrap, as a free function over borrowed configuration.
fn bootstrap_suite(
    staging: &Path,
    config: &Bootstrap<'_>,
    fetcher: &mut dyn Fetch,
    observer: &mut dyn DebianObserver,
) -> Result<(), ProvisionError> {
    let &Bootstrap {
        architecture,
        repositories,
        plan,
        extract_only,
        identity_map,
        id_mapper,
        cache_dir,
        overlay,
        source_date_epoch,
        // Read by the resolution this delegates to rather than here.
        base_priority: _,
        includes: _,
        excludes: _,
        pin: _,
    } = config;
    // A full bootstrap must be able to run the target's binaries.
    if !extract_only {
        arch::preflight_foreign(&arch::host_architecture(), architecture)
            .map_err(ProvisionError::from)?;
        super::layer::sandbox_preflight(identity_map, id_mapper)
            .map_err(|reason| ProvisionError::from(DebianError::config(reason)))?;
    }

    let packages = match plan {
        // A plan is the resolution: the release and the index are never
        // fetched, which is the whole of what this saves. The plan is reported
        // as the resolved manifest so an observer sees the same event either
        // way, and it is reported as it stands rather than re-projected.
        Some(plan) => {
            observer.progress(DebianEvent::Resolved { plan });
            plan.packages.iter().map(Wanted::from_planned).collect()
        }
        // A bootstrap installs the plan rather than reporting it, so the archive
        // state goes to the `Resolved` event and no further.
        None => {
            let (packages, _archives) =
                resolve_packages(config, fetcher, observer).map_err(ProvisionError::from)?;
            packages
                .iter()
                .map(Wanted::from_package)
                .collect::<Vec<_>>()
        }
    };

    // The cache disposes of itself when this frame ends, on the failure paths
    // below as on the success path, and so does a private copy taken from it.
    let archives = PackageCache::beside(staging, cache_dir, DEB_CACHE)?;
    let installables = acquire_debs(fetcher, repositories, &packages, archives.path(), observer)?;
    let private = private_copy(staging, cache_dir, &installables)?;
    let installing = private.as_ref().unwrap_or(&archives).path();

    let statoverride = stage_extract(staging, architecture, &installables, installing, observer)?;

    if !extract_only {
        let env = maintainer_env(source_date_epoch);
        let wave = bootstrap::Configure {
            archives_host: installing,
            installables: &installables,
            statoverride: &statoverride,
            identity_map,
            id_mapper,
            env: &env,
            source_date_epoch,
        };
        bootstrap::configure(staging, &wave, repositories, overlay, observer)
            .map_err(ProvisionError::from)?;
        // The read-only bind mount left an empty mount point in the rootfs.
        // Removed as the empty directory it is: anything else at the name is
        // not the launch's to take.
        let _ = std::fs::remove_dir(staging.join(bootstrap::ARCHIVES.trim_start_matches('/')));
    }

    Ok(())
}

/// Fetches and verifies every repository's release and index, merges the
/// indexes, and resolves the install closure, downloading nothing.
///
/// Shared by [`Debian::resolve`] and the full bootstrap, so the plan a caller
/// previews and the plan a bootstrap installs come from one code path and
/// cannot drift apart. Each repository's release is verified against that
/// repository's own keyring and bound to its own suite; freshness is enforced
/// on each release unless its repository trusts unsigned, waives it, or the
/// release came from one of its snapshot backstops. The
/// per-component indexes are tagged with their repository's index and merged,
/// each name ranked across the union as [`Index::merge`] ranks it, so the
/// resolved set draws each package from the repository that ships its winning
/// version. The base system is seeded from the primary's index alone.
fn resolve_packages(
    config: &Bootstrap<'_>,
    fetcher: &mut dyn Fetch,
    observer: &mut dyn DebianObserver,
) -> Result<(Vec<Package>, Vec<ResolvedArchive>), DebianError> {
    let (index, archives) = merged_index(
        fetcher,
        config.repositories,
        config.architecture,
        config.pin,
        config.cache_dir,
        observer,
    )?;

    observer.progress(DebianEvent::Resolving);
    let mut base = index.base_seed(config.base_priority);
    base.push("apt".to_string());
    let (packages, refusals) = resolve::resolve(&index, &base, config.includes, config.excludes);
    report_refusals(refusals, observer)?;

    let packages = emit_resolved(
        config.repositories,
        config.architecture,
        packages,
        &archives,
        observer,
    );
    Ok((packages, archives))
}

/// Reports every refusal a resolution collected, then fails with all of them
/// named. A resolution that refused nothing returns `Ok` and reports nothing.
///
/// The two halves are both the point. The events let a caller watching progress
/// see each refusal as its own item, which is what a list a user has to correct
/// wants to be; the error carries the same set as one sentence, for the caller
/// who only ever sees the failure. Neither is a summary of the other.
///
/// A resolution that refused the pin fails with [`DebianError::Pin`] instead,
/// naming every package the pin could not be held to, as a pin the archives
/// cannot supply fails before the resolution starts. Every refusal, the pin's
/// and the rest, is still reported as an event.
fn report_refusals(
    refusals: resolve::Refusals,
    observer: &mut dyn DebianObserver,
) -> Result<(), DebianError> {
    if refusals.is_empty() {
        return Ok(());
    }
    for refusal in refusals.iter() {
        observer.progress(DebianEvent::Unsatisfiable {
            requirement: refusal.requirement(),
            required_by: refusal.required_by(),
            reason: &refusal.reason(),
        });
    }
    for conflict in refusals.conflicts() {
        observer.progress(DebianEvent::Conflict {
            relation: &conflict.relation,
            stated_by: &conflict.stated_by,
            stated_in_base: conflict.stated_in_base,
            against: &conflict.against,
            against_in_base: conflict.against_in_base,
        });
    }
    let unheld = refusals.unheld();
    if !unheld.is_empty() {
        return Err(DebianError::Pin { unheld });
    }
    Err(DebianError::Resolve {
        reason: refusals.describe(),
    })
}

/// Resolves the increment a layered build installs over its base.
///
/// The caller's packages are closed against the merged index while
/// `assume_installed` — the base layer's configured set, and the virtuals it
/// provides — is treated as satisfied, so only the delta the base does not
/// already carry is selected, and the root base and delta make together is
/// held to every dependency it carries, as [`resolve::resolve_seeded`]
/// describes. There is no base-system seed and no `apt`: the base supplies
/// both. This is [`resolve_packages`]'s read-merge-and-report structure with
/// the priority seed replaced by the base's installed set.
fn resolve_delta(
    config: &Bootstrap<'_>,
    assume_installed: &InstalledSet,
    fetcher: &mut dyn Fetch,
    observer: &mut dyn DebianObserver,
) -> Result<(Vec<Package>, Vec<ResolvedArchive>), DebianError> {
    let (index, archives) = merged_index(
        fetcher,
        config.repositories,
        config.architecture,
        config.pin,
        config.cache_dir,
        observer,
    )?;

    observer.progress(DebianEvent::Resolving);
    let (packages, refusals) = resolve::resolve_seeded(
        &index,
        &[],
        config.includes,
        config.excludes,
        assume_installed,
    );
    report_refusals(refusals, observer)?;

    let packages = emit_resolved(
        config.repositories,
        config.architecture,
        packages,
        &archives,
        observer,
    );
    Ok((packages, archives))
}

/// Fetches and verifies every repository's release and index and merges them
/// into one package set, downloading no package.
///
/// The fetch-and-merge half of a resolution, shared by the full-bootstrap
/// [`resolve_packages`] and the layered-build [`resolve_delta`] so both draw
/// from an identically built and verified index. Each repository's release is
/// verified against its own keyring and bound to its own suite; the per-component
/// indexes are tagged with their repository's index and the rank its release
/// marks itself with, and merged into one ranked set.
///
/// Where the caller keeps a package cache, `cache_dir`, a release held to
/// freshness is also held to the newest the cache records its mirror serving
/// for the suite ([`release::Newest`]), and recorded there where it is newer.
fn merged_index(
    fetcher: &mut dyn Fetch,
    repositories: &[Repository],
    architecture: &str,
    pins: &Pins,
    cache_dir: Option<&Path>,
    observer: &mut dyn DebianObserver,
) -> Result<(Index, Vec<ResolvedArchive>), DebianError> {
    // Each repository contributes one text block per component, tagged with the
    // repository's index so the merged index knows where each package came from,
    // and with how its release ranks its versions.
    let mut index_inputs: Vec<(usize, ReleasePriority, String)> = Vec::new();
    // The archive state, in repository order, so a package's origin tag indexes
    // straight into it.
    let mut archives: Vec<ResolvedArchive> = Vec::new();
    for (origin, repository) in repositories.iter().enumerate() {
        let (release, served) = fetch_release(fetcher, repository, observer)?;
        release
            .check(
                &repository.suite,
                architecture,
                &repository.components,
                repository.require_fresh(&served.mirror),
            )
            .and_then(|()| match release::snapshot_taken(&served.mirror) {
                Some(taken) => release.check_snapshot(taken),
                None => Ok(()),
            })
            .map_err(|reason| DebianError::Release {
                subject: served.url.clone(),
                reason,
            })?;
        if let Some(cache) = cache_dir
            && repository.require_fresh(&served.mirror)
        {
            release::Newest::of(cache, &served.mirror, &repository.suite)
                .hold(&release, &served.url)?;
        }
        let text = fetch_index(
            fetcher,
            repository,
            architecture,
            &release,
            &served,
            observer,
        )?;
        let Served {
            mirror,
            sha256,
            signed_by,
            signing_key,
            ..
        } = served;
        archives.push(ResolvedArchive {
            mirror,
            suite: repository.suite.clone(),
            components: repository.components.clone(),
            release_sha256: sha256,
            date: release.date().map(str::to_string),
            valid_until: release.valid_until().map(str::to_string),
            signed_by,
            signing_key,
            // A record built from a live resolution has no document behind it,
            // so there is nothing to carry.
            carried: Carried::new(),
        });
        index_inputs.push((origin, release.priority(), text));
    }

    let index = Index::merge(
        index_inputs
            .iter()
            .map(|(origin, priority, text)| index::Source {
                origin: *origin,
                suite: &repositories[*origin].suite,
                priority: *priority,
                text,
            }),
        architecture,
        pins,
    );
    observer.progress(DebianEvent::Index {
        packages: index.package_count(),
        skipped: index.skipped(),
    });
    // Before the closure is computed, so a pin the archives have moved past
    // refuses the resolution rather than being quietly resolved around.
    pins.check(&index)?;
    Ok((index, archives))
}

/// Projects a resolved package set into a [`Plan`] and reports it through the
/// [`Resolved`](DebianEvent::Resolved) event, returning the packages unchanged.
///
/// The manifest is thus observable inline, without a separate resolve pass, for
/// both a full bootstrap and a layered build. The suite named is the primary
/// repository's, the one the caller requested; it always exists, as the builder
/// seeds element zero with the primary.
fn emit_resolved(
    repositories: &[Repository],
    architecture: &str,
    packages: Vec<Package>,
    archives: &[ResolvedArchive],
    observer: &mut dyn DebianObserver,
) -> Vec<Package> {
    let suite = repositories
        .first()
        .map_or("", |repository| repository.suite.as_str());
    let plan = Plan::project(suite, architecture, &packages, archives);
    observer.progress(DebianEvent::Resolved { plan: &plan });
    packages
}

/// Fetches and verifies a repository's release, returning its parsed form.
///
/// The fetch walks the repository's mirror list in order, advancing past a URL
/// that reports the release missing or fails at the transport. On the signed
/// path the archive signature is verified against the repository's keyring,
/// and held to be unexpired where [`Repository::require_fresh`] holds the
/// mirror that served it to freshness.
///
/// A release file is the trust root, so nothing signed declares its length. It
/// is fetched under [`MAX_SIGNED_DOCUMENT_BYTES`], the ceiling every layer holds
/// an unsized signed document to and the most that verifying one reads. The
/// unsigned `Release` a trusted local mirror serves is held to the same
/// ceiling: it is the same document without its armor.
fn fetch_release(
    fetcher: &mut dyn Fetch,
    repository: &Repository,
    observer: &mut dyn DebianObserver,
) -> Result<(Release, Served), DebianError> {
    let (body, served) = match repository.keyring() {
        None => {
            let Fetched {
                mirror,
                url,
                body: bytes,
            } = fetch_release_document(fetcher, repository, "Release", observer)?;
            let mirror = mirror.to_string();
            let sha256 = Digest::of(Algorithm::Sha256, &bytes);
            let Ok(body) = String::from_utf8(bytes) else {
                return Err(DebianError::Release {
                    subject: url,
                    reason: "it is not UTF-8".to_string(),
                });
            };
            // Nothing verified it, so no key is named. An empty list is the
            // record of that, and is not the same as an omitted repository.
            (
                body,
                Served {
                    url,
                    mirror,
                    sha256,
                    signed_by: Vec::new(),
                    signing_key: Vec::new(),
                },
            )
        }
        Some(keyring_bytes) => {
            let Fetched {
                mirror,
                url,
                body: bytes,
            } = fetch_release_document(fetcher, repository, "InRelease", observer)?;
            let mirror = mirror.to_string();
            let sha256 = Digest::of(Algorithm::Sha256, &bytes);
            // The keyring parsed when the repository was built, so this is a
            // second parse of the same bytes rather than a new question; a
            // refusal is reported against the release it was to verify.
            let verified = Keyring::parse(keyring_bytes)
                .and_then(|keyring| keyring.verify(&bytes, repository.require_fresh(&mirror)))
                .map_err(|err| DebianError::Signature {
                    subject: url.clone(),
                    reason: err.to_string(),
                })?;
            (
                verified.body,
                Served {
                    url,
                    mirror,
                    sha256,
                    signed_by: vec![verified.certificate],
                    signing_key: vec![verified.signing_key],
                },
            )
        }
    };
    let release = Release::parse(&body).map_err(|reason| DebianError::Release {
        subject: served.url.clone(),
        reason,
    })?;
    Ok((release, served))
}

/// How a repository's release was obtained: where it came from, and which key
/// verified it.
///
/// The facts a [`ResolvedArchive`] and a failure report need that the release
/// body does not itself carry.
struct Served {
    /// The URL the release was fetched from, which every failure reading it
    /// names as its subject.
    url: String,
    /// The mirror that served the release.
    ///
    /// The first mirror the release's indexes are asked of, since they are
    /// held to what this release records; see [`served_first`]. It is not where
    /// the packages go to: a bootstrap walks the mirrors its repositories are
    /// configured with, so this records the choice that was made rather than
    /// deciding a later one. It reaches a caller as
    /// [`ResolvedArchive::mirror`].
    mirror: String,
    /// The SHA-256 of the release file as the mirror served it: the
    /// `InRelease`, signature and all, or the `Release` of a repository trusted
    /// unsigned. It reaches a caller as [`ResolvedArchive::release_sha256`].
    sha256: Digest,
    /// The verifying certificate's primary-key fingerprint, or empty for a
    /// trusted-unsigned repository.
    signed_by: Vec<String>,
    /// The fingerprint of the component key within that certificate which made
    /// the signature, or empty for a trusted-unsigned repository.
    signing_key: Vec<String>,
}

/// Fetches, verifies, and decompresses a repository's package index for every
/// component, returning the concatenated text ready to merge.
///
/// Components are joined with a blank line between them, because that is what
/// separates one deb822 paragraph from the next. An index ends with the final
/// field of its last stanza rather than with a blank line — the archive's own
/// files and this crate's [`Pool`] alike — so joining them end to end would fold
/// the first stanza of each component into the last stanza of the one before it,
/// and every package that stanza named would be lost from the index without any
/// digest check noticing: each component verified against the release
/// individually, and only their concatenation was wrong.
///
/// A component whose index holds no stanzas contributes nothing and is skipped,
/// so an empty component — a pool created before the build that fills it — does
/// not introduce a stray paragraph break.
///
/// `served` is where `release` came from: its URL, which a release that lists
/// no index for a component is reported against, and the mirror that served
/// it, which every component's walk asks first.
fn fetch_index(
    fetcher: &mut dyn Fetch,
    repository: &Repository,
    architecture: &str,
    release: &Release,
    served: &Served,
    observer: &mut dyn DebianObserver,
) -> Result<String, DebianError> {
    let mut merged = String::new();
    for component in &repository.components {
        let text = fetch_component_index(
            fetcher,
            repository,
            architecture,
            component,
            release,
            served,
            observer,
        )?;
        append_component(&mut merged, &text);
    }
    Ok(merged)
}

/// Appends one component's index to the merged text, separated from what is
/// already there by the blank line that ends a deb822 paragraph.
///
/// Each index is normalized to end with exactly one newline before the next is
/// joined on, so the result is well-formed whether a component's file ends with
/// its last field, with a blank line, or with several. An index holding no
/// stanzas is skipped rather than contributing an empty paragraph.
fn append_component(merged: &mut String, text: &str) {
    if text.trim().is_empty() {
        return;
    }
    if !merged.is_empty() {
        merged.push('\n');
    }
    merged.push_str(text.trim_end_matches('\n'));
    merged.push('\n');
}

/// Fetches one component's index, walking the repository's mirror list from
/// the mirror that served the release.
///
/// The candidate compressions the release lists a digest for are determined
/// once, from the release; the mirror walk then tries them in order on each
/// mirror, advancing to the next mirror when one reports the index missing. A
/// fetched index is verified against the release digest — a mismatch is fatal,
/// not a reason to try another mirror — and decompressed.
///
/// The walk starts at the mirror that served the release and goes on through
/// the rest in the order they are configured; see [`served_first`] for why.
///
/// Every length the release states for the component is held to
/// [`MAX_INDEX_BYTES`], and a release stating more is refused before anything
/// is asked for.
///
/// Where the release declares `Acquire-By-Hash`, each compression is asked for
/// by its digest first and by its name second, the order apt queues the two
/// in. A partial mirror or a caching proxy may carry the named index and not
/// the by-hash copies, and it serves the index all the same. The name is asked
/// only when the digest path failed to serve: bytes that arrived and do not
/// match the digest stop the walk there, as they do everywhere else.
///
/// `served` is where `release` came from, as [`fetch_index`] takes it.
fn fetch_component_index(
    fetcher: &mut dyn Fetch,
    repository: &Repository,
    architecture: &str,
    component: &str,
    release: &Release,
    served: &Served,
    observer: &mut dyn DebianObserver,
) -> Result<String, DebianError> {
    // Prefer the smallest available index; every candidate is verified against
    // the release digest, so the choice is trust-neutral. Which compressions
    // exist is a property of the release, the same across every mirror. The
    // release states each index's length beside its digest, and that length
    // travels with the fetch as its ceiling: it is free, and it bounds what a
    // mirror can spend before the digest check runs.
    let candidates: Vec<(String, u64, &Digests)> = ["Packages.xz", "Packages.gz", "Packages"]
        .iter()
        .filter_map(|suffix| {
            let rel = format!("{component}/binary-{architecture}/{suffix}");
            release
                .digest(&rel)
                .map(|(size, digests)| (rel, size, digests))
        })
        .collect();
    if candidates.is_empty() {
        return Err(DebianError::Release {
            subject: served.url.clone(),
            reason: format!("it lists no index for component {component} on {architecture}"),
        });
    }
    // Each length is the release's own statement, and an index is held in
    // memory, so every one the release makes is held to the layer's ceiling
    // before it bounds anything.
    if let Some((rel, size, _)) = candidates
        .iter()
        .find(|(_, size, _)| *size > MAX_INDEX_BYTES)
    {
        return Err(DebianError::Release {
            subject: served.url.clone(),
            reason: format!(
                "it states {size} bytes for {rel}, more than the {MAX_INDEX_BYTES} this layer \
                 reads of an index"
            ),
        });
    }
    // The release states the uncompressed index's length too, whether or not a
    // mirror serves that file, and it bounds the decompression the way the
    // compressed length bounds the fetch: a few megabytes of xz may expand into
    // gigabytes, and the digest says nothing about what they expand into.
    let expanded = release
        .digest(&format!("{component}/binary-{architecture}/Packages"))
        .map_or(MAX_INDEX_BYTES, |(size, _)| size);

    let suite = &repository.suite;
    // What an exhausted walk reports, as `fetch_first` reports one: the
    // resource below the mirror rather than a URL on any one of them.
    let unserved = format!("dists/{suite}/{component}/binary-{architecture}/Packages");
    // Three walks, each inside the next: the locations of one encoding (its
    // by-hash path, then its name), the encodings within one mirror, and the
    // mirrors. A walk that ends without an answer has failed over as surely as
    // a fetch that answered nothing, so its last failure is what advances the
    // walk around it -- and every `exhausted` closure is unreachable, a
    // location list never being empty, the empty candidate list having been
    // refused above, and a repository with no mirror at construction.
    let not_served = || DebianError::Fetch(FetchError::not_found(&unserved));
    walk_mirrors(
        &served_first(&repository.mirrors, &served.mirror),
        |mirror| {
            // A mirror boundary: nothing is half-read, so stopping here costs
            // nothing, and a resolve stops between one mirror and the next
            // rather than only once the whole list has answered.
            if observer.cancelled() {
                return Err(DebianError::Cancelled);
            }
            walk_mirrors(
                &candidates,
                |(rel, size, digests)| {
                    let mut locations = Vec::with_capacity(2);
                    // Under the strongest digest the release records, as apt
                    // asks: an archive recording SHA-512 alone publishes its
                    // `by-hash` copies under that algorithm alone.
                    if release.acquire_by_hash() {
                        let (algorithm, digest) = digests.strongest();
                        locations.push(mirror_url(
                            mirror,
                            &format!(
                                "dists/{suite}/{component}/binary-{architecture}/by-hash/\
                                 {algorithm}/{}",
                                digest.hex()
                            ),
                        ));
                    }
                    locations.push(mirror_url(mirror, &format!("dists/{suite}/{rel}")));
                    walk_mirrors(
                        &locations,
                        |url| {
                            observer.progress(DebianEvent::Fetching { url });
                            let bytes = fetch_bounded(fetcher, url, *size)?;
                            verify_digest(url, &bytes, digests)?;
                            decompress_index(url, &bytes, expanded)
                        },
                        not_served,
                    )
                },
                not_served,
            )
        },
        not_served,
    )
}

/// The mirrors an index walk asks, in order: `served`, the mirror that served
/// the release the index is held to, then the rest of `mirrors` as configured.
///
/// The release records the digest every index is held to, and the mirrors of
/// one repository need not publish the same state at one moment: a snapshot
/// backstop publishes the state of its date, and a live mirror today's. A walk
/// from the first mirror would ask the live mirror for the index of a release
/// the snapshot served, and the live mirror's index, published under the same
/// name, is not the one that release records. A digest mismatch ends a walk
/// rather than advancing it, so the run would fail as though a mirror had
/// tampered with the index, over a transient failure that had sent the release
/// to the backstop.
fn served_first<'m>(mirrors: &'m [String], served: &'m str) -> Vec<&'m str> {
    std::iter::once(served)
        .chain(
            mirrors
                .iter()
                .map(String::as_str)
                .filter(|mirror| *mirror != served),
        )
        .collect()
}

/// Fetches the release document `name` of `repository`'s suite from the first
/// of its mirrors that serves it, held to [`MAX_SIGNED_DOCUMENT_BYTES`].
fn fetch_release_document<'r>(
    fetcher: &mut dyn Fetch,
    repository: &'r Repository,
    name: &str,
    observer: &mut dyn DebianObserver,
) -> Result<Fetched<'r>, DebianError> {
    fetch_first(
        fetcher,
        &repository.mirrors,
        &format!("dists/{}/{name}", repository.suite),
        MAX_SIGNED_DOCUMENT_BYTES,
        observer,
        || DebianError::Cancelled,
    )
}

/// Downloads (or reuses from cache) and verifies every selected package.
///
/// Each package's bytes are fetched from its own repository's mirrors — the
/// repository the merged index retained its winning version from — walking that
/// mirror list on a missing or failed URL, so a version that has rotated off a
/// live pool is served by the repository's snapshot backstop.
///
/// The cache pass, the batch and the walk are [`cache::acquire`]'s, with
/// [`verify_deb`] as the check: a cached entry is the package only where its
/// digests match, and a download is published only once they have, so the
/// cache never holds a `.deb` that was not checked.
fn acquire_debs(
    fetcher: &mut dyn Fetch,
    repositories: &[Repository],
    packages: &[Wanted],
    archives_host: &Path,
    observer: &mut dyn DebianObserver,
) -> Result<Vec<Installable>, ProvisionError> {
    let entries: Vec<PathBuf> = packages
        .iter()
        .map(|package| archives_host.join(cache_name(&package.digests)))
        .collect();
    let wanted: Vec<cache::Package<'_>> = packages
        .iter()
        .zip(&entries)
        .map(|(package, path)| cache::Package {
            name: &package.name,
            entry: cache::Entry {
                path,
                dir: None,
                size: package.size,
            },
            mirrors: &repositories[package.origin].mirrors,
        })
        .collect();
    cache::acquire(
        fetcher,
        &wanted,
        observer,
        |observer, package, index, total| {
            observer.progress(DebianEvent::Downloading {
                package,
                index,
                total,
            });
        },
        |at, mirror| mirror_url(mirror, &packages[at].filename),
        |at, mut file, subject| verify_deb(&mut file, &entries[at], subject, &packages[at].digests),
    )
    .map_err(|failure| failure.into_provision(ProvisionError::from))?;

    Ok(packages
        .iter()
        .map(|package| Installable {
            name: package.name.clone(),
            deb_path: format!("{}/{}", bootstrap::ARCHIVES, cache_name(&package.digests)),
            digests: package.digests.clone(),
        })
        .collect())
}

/// The name a package with `digests` is cached under: its SHA-256 where the
/// archive records one, so an entry an earlier run cached keeps its name, and
/// otherwise its SHA-512, whose width keeps the two apart.
fn cache_name(digests: &Digests) -> String {
    format!("{}.deb", digests.planned().hex())
}

/// Holds a `.deb` to every digest its index recorded, reading `file` once from
/// its start.
///
/// The one check a package is held to, whichever produced the file: a cache
/// hit, a download before it is published, and the copy a run installs from.
/// It streams the digests, so validating a cached kernel package costs the
/// memory of validating a shell script.
/// `entry` is where the package is or is about to be, for a read that fails;
/// `subject` names the bytes in a refusal, the URL they were fetched from or the
/// path they were read at.
fn verify_deb(
    file: &mut File,
    entry: &Path,
    subject: &str,
    digests: &Digests,
) -> Result<(), DebianError> {
    digests
        .check_stream(file)
        .map_err(DebianError::at("reading the package", entry))?
        .map_err(|mismatch| DebianError::Digest {
            subject: subject.to_string(),
            expected: mismatch.expected.clone(),
            actual: mismatch.actual,
        })
}

/// Copies the packages a run installs out of a cache the caller named, into a
/// directory only this run writes, returning that directory; `None` where the
/// packages were downloaded into such a directory in the first place.
///
/// The host verifies each package as it extracts it, and `dpkg` reads the same
/// `.deb` again minutes later, by path, through a read-only bind. A cache the
/// caller named outlives the run and may be shared, with other runs and with
/// other writers, so a package replaced there between the two reads would be
/// installed unverified. The copy closes that gap: the extraction verifies the
/// copy, and every `dpkg` wave reads the copy, which nothing else can replace.
///
/// The directory is the one a run without a cache of its own downloads into,
/// beside the tree being built, and it goes with the run however the run ends.
/// A caller who named that very directory as their cache is the one case left
/// alone: it is theirs to keep, and the run treats it as its own already. That
/// is asked of the directory, whatever path names it, since a copy into the
/// caller's cache under another spelling would remove the cache with the copy.
fn private_copy(
    tree: &Path,
    cache_dir: Option<&Path>,
    installables: &[Installable],
) -> Result<Option<PackageCache>, ProvisionError> {
    let Some(cache_dir) = cache_dir else {
        return Ok(None);
    };
    if PackageCache::is_derived(tree, DEB_CACHE, cache_dir) {
        return Ok(None);
    }
    let private = PackageCache::beside(tree, None, DEB_CACHE)?;
    for installable in installables {
        let name = cache_name(&installable.digests);
        let from = cache_dir.join(&name);
        copy_package(&from, &private.path().join(&name))
            .map_err(|source| ProvisionError::io("copying a package to install", &from, source))?;
    }
    Ok(Some(private))
}

/// Copies one package to `to`, through a [`Staged`] file beside it, so a copy
/// left over from an earlier run is replaced rather than trusted.
fn copy_package(from: &Path, to: &Path) -> io::Result<()> {
    let mut source = cache::open_entry(from)?;
    let (staged, mut copy) = Staged::beside(to)?;
    io::copy(&mut source, &mut copy)?;
    drop(copy);
    staged.publish()
}

/// One `.deb` to acquire: what the download needs and nothing else.
///
/// The two sources of an install set project onto this — a fresh resolution's
/// [`Package`], and a [`Plan`]'s [`PlannedPackage`] — so the download,
/// the digest check, and the cache reuse are one path whichever produced it.
struct Wanted {
    /// The package name, for the progress report and the dpkg install order.
    name: String,
    /// The archive-recorded digests, which name the cache entry and are the
    /// check the download is held to.
    digests: Digests,
    /// The pool path, relative to the mirror root.
    filename: String,
    /// The archive-recorded length of the `.deb`, which bounds what the
    /// download may spend. `None` where nothing states it.
    size: Option<u64>,
    /// Which repository serves it, as an index into the configured list.
    origin: usize,
}

impl Wanted {
    /// Projects a freshly resolved package.
    fn from_package(package: &Package) -> Wanted {
        Wanted {
            name: package.name.clone(),
            digests: package.digests.clone(),
            filename: package.filename.clone(),
            size: package.size,
            origin: package.origin,
        }
    }

    /// Projects a package a plan names.
    ///
    /// The plan's archive index is the repository index, which is what
    /// [`validate_plan`] holds the configuration to.
    ///
    /// Installing from a plan fetches no index, so the length that bounds the
    /// download is the one the plan recorded from the index it was resolved
    /// against. A plan that recorded none leaves the download bounded by the
    /// fetcher's own ceiling, and verified against the plan's digest exactly as
    /// any other is.
    fn from_planned(package: &PlannedPackage) -> Wanted {
        Wanted {
            name: package.name.clone(),
            digests: Digests::from(package.digest.clone()),
            filename: package.filename.clone(),
            size: package.size,
            origin: package.archive,
        }
    }
}

/// Stage one: lay out the merged-usr farm and every package's files, and
/// initialize the dpkg database.
///
/// Returns the derived [`StatOverride`] — one record per file a package ships
/// with non-root ownership. The file is not written here: dpkg rejects a
/// statoverride naming `root` until `base-passwd` has created `/etc/passwd`, so
/// configuration writes it after the base-passwd wave. An extract-only rootfs,
/// which never configures, does not carry it.
fn stage_extract(
    staging: &Path,
    architecture: &str,
    installables: &[Installable],
    archives_host: &Path,
    observer: &mut dyn DebianObserver,
) -> Result<StatOverride, ProvisionError> {
    let statoverride = extract_packages(
        staging,
        None,
        architecture,
        installables,
        archives_host,
        observer,
    )?;
    init_dpkg_database(staging)?;
    Ok(statoverride)
}

/// Lays every package's files into `staging`, returning the derived
/// [`StatOverride`]. A whole root gets the merged-usr farm first.
///
/// The extraction half of [`stage_extract`], without the dpkg database
/// initialization. A layered build reuses it to extract an increment into an
/// overlay upper, where the base's own dpkg database, seen through the overlay,
/// is left untouched, so no empty database is written over it. `over` is that
/// base, and the base decides the layout: every entry is placed through it
/// ([`Extraction::over`]), so a package shipping a legacy top-level path lands
/// in `usr` exactly where the base's merged-usr links send it, and no farm is
/// laid into the upper. A farm there would shadow whatever the base holds at
/// those names, a base that keeps `/bin` a directory included. The base comes
/// with the identity map the upper is owned through, which a directory the
/// extraction carries up from it is given the base's ownership through.
fn extract_packages(
    staging: &Path,
    over: Option<(&Path, Ownership)>,
    architecture: &str,
    installables: &[Installable],
    archives_host: &Path,
    observer: &mut dyn DebianObserver,
) -> Result<StatOverride, ProvisionError> {
    if over.is_none() {
        create_merged_usr(staging, architecture)?;
    }
    let (over, ownership) = over.unzip();

    // Every `.deb` ships a `./` entry, so the tree being assembled would
    // otherwise take the mode and modification time of whichever package
    // happened to be extracted last. A rootfs root is `0755`, the mode
    // `base-files` itself ships, and stating it keeps the published directory
    // independent of both the package set and the caller's umask.
    let mut extraction = Extraction::new(staging)?
        .root_mode(ROOTFS_ROOT_MODE)
        .over(over)?
        .owned_through(ownership.unwrap_or_default());
    let mut statoverride = StatOverride::default();
    // A statoverride record is one newline-terminated line; a path component
    // carrying an embedded newline would split into a second, forged record
    // (a setuid grant on an unrelated path, say). A conforming .deb never
    // ships such a path, and the signed digest chain keeps a mirror from
    // forging one, so this is defense in depth for an unreachable case: reject
    // rather than emit a line the framing cannot be trusted to contain.
    let mut malformed: Option<(&str, Vec<Vec<u8>>)> = None;
    for installable in installables {
        // A package boundary again: the staging tree is discarded wholesale by
        // `ensure` when this returns an error, so a partial layout is not a
        // hazard.
        if observer.cancelled() {
            return Err(ProvisionError::Cancelled);
        }
        observer.progress(DebianEvent::Extracting {
            package: &installable.name,
        });
        let filename = installable
            .deb_path
            .rsplit('/')
            .next()
            .expect("the deb path has a file name");
        let path = archives_host.join(filename);
        let mut file = cache::open_own_entry(&path)
            .map_err(|err| ProvisionError::io("reading the package", &path, err))?;
        // Re-verify against the digest the package was acquired under, rather
        // than trust the bytes on disk: the download and this read are separate
        // steps. The file read here is the one every dpkg wave reads later,
        // in a directory only this run writes (see `private_copy`), so this is
        // also the check that covers dpkg's read.
        //
        // Streamed, and the extraction that follows streams too, so installing a
        // kernel package costs the memory of installing a shell script — the
        // property the download and `Pool::publish` both keep, held to here as
        // well. `extract_deb` rewinds before it seeks to the data member, so the
        // digest pass leaving the file at its end costs nothing.
        verify_deb(
            &mut file,
            &path,
            &path.display().to_string(),
            &installable.digests,
        )
        .map_err(ProvisionError::from)?;
        deb::extract_deb(
            &path,
            &mut file,
            &mut extraction,
            &mut |entry, components| {
                if entry.uid() != 0 || entry.gid() != 0 {
                    if components
                        .iter()
                        .any(|component| component.contains(&b'\n'))
                    {
                        malformed.get_or_insert_with(|| (&installable.name, components.to_vec()));
                        return Ok(Placement::Write);
                    }
                    statoverride.record(entry.mode(), absolute_path(components));
                }
                // A `.deb`'s files are dpkg's to arbitrate, and this hook only
                // records ownership as they go past, so every entry is written.
                Ok(Placement::Write)
            },
            &mut || observer.cancelled(),
        )?;
    }
    if let Some((package, components)) = malformed {
        return Err(ProvisionError::from(DebianError::MalformedEntry {
            package: package.to_string(),
            path: absolute_path(&components),
        }));
    }
    extraction.finalize(staging)?;
    Ok(statoverride)
}

/// Creates the merged-usr symlink farm for `architecture` in `staging`.
fn create_merged_usr(staging: &Path, architecture: &str) -> Result<(), ProvisionError> {
    for dir in arch::merged_usr_dirs(architecture) {
        let target = staging.join("usr").join(dir);
        std::fs::create_dir_all(&target)
            .map_err(|err| ProvisionError::io("creating", &target, err))?;
        let link = staging.join(dir);
        if !arch::exists(&link) {
            std::os::unix::fs::symlink(format!("usr/{dir}"), &link)
                .map_err(|err| ProvisionError::io("linking", &link, err))?;
        }
    }
    Ok(())
}

/// Initializes the dpkg database: empty `status` and `available`, and the
/// working directories dpkg expects.
///
/// It runs after every package's files are laid down, so a package is free to
/// have shipped any of these paths, a symbolic link out of the tree among
/// them. Every step therefore goes through [`Rooted`]:
/// a link resolves inside the tree, as it does for dpkg reading it from inside
/// the sandbox, and a name already taken is left as the package laid it.
fn init_dpkg_database(staging: &Path) -> Result<(), ProvisionError> {
    let tree = Rooted::open(staging)
        .map_err(|err| ProvisionError::io("opening the tree", staging, err))?;
    for dir in ["var/lib/dpkg/info", "var/lib/dpkg/updates"] {
        tree.create_dir_all(dir)
            .map_err(|err| ProvisionError::io("creating", tree.path(dir), err))?;
    }
    for file in ["var/lib/dpkg/status", "var/lib/dpkg/available"] {
        let taken = tree
            .exists(file)
            .map_err(|err| ProvisionError::io("inspecting", tree.path(file), err))?;
        if !taken {
            tree.write(file, b"")
                .map_err(|err| ProvisionError::io("writing", tree.path(file), err))?;
        }
    }
    Ok(())
}

/// The maintainer-script environment: non-interactive, deterministic locale
/// and timezone, and the caller's `SOURCE_DATE_EPOCH` where one was set.
fn maintainer_env(source_date_epoch: Option<i64>) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = [
        ("DEBIAN_FRONTEND", "noninteractive"),
        ("DEBCONF_NONINTERACTIVE_SEEN", "true"),
        ("LC_ALL", "C.UTF-8"),
        ("TZ", "UTC"),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_string(), value.to_string()))
    .collect();
    if let Some(epoch) = source_date_epoch {
        env.push(("SOURCE_DATE_EPOCH".to_string(), epoch.to_string()));
    }
    env
}

/// Verifies bytes against every digest the release records for them, naming
/// the URL they were fetched from on a mismatch.
fn verify_digest(url: &str, bytes: &[u8], digests: &Digests) -> Result<(), DebianError> {
    digests
        .check_bytes(bytes)
        .map_err(|mismatch| DebianError::Digest {
            subject: url.to_string(),
            expected: mismatch.expected.clone(),
            actual: mismatch.actual,
        })
}

/// The most of one index this layer reads, compressed or expanded: the bound on
/// an index whose release states no uncompressed length for it, and the most a
/// release may state.
///
/// The Debian archive states a length for every index, and so does [`Pool`]; a
/// third-party archive need not. A length is signed where the release is, and
/// is whatever the repository wrote where the repository is trusted unsigned,
/// and a signer's mistake is as large as anyone else's. So a stated length
/// bounds an index within this ceiling rather than in place of it, and a
/// release stating more is refused ([`DebianError::Release`]) rather than its
/// index read as far as the ceiling, which would parse as a smaller archive. A
/// merged unstable index is under a hundred megabytes of text, so this leaves
/// room for any real archive while keeping a few megabytes of compressed input
/// from expanding without bound.
///
/// A [`Pool`] publish holds the index it merges into to the same bound, since
/// that index is read before any release has recorded a length for it.
const MAX_INDEX_BYTES: u64 = 256 * 1024 * 1024;

/// Decompresses a fetched index into text, refusing one that expands past
/// `limit` bytes rather than reading a truncated prefix of it.
///
/// `limit` is the uncompressed length the release states, or
/// [`MAX_INDEX_BYTES`] where it states none. Every failure is the index's,
/// named by the URL it was fetched from: the bytes are already in memory and
/// verified, so nothing here is a host I/O operation. A stream the decoder
/// refuses carries the decoder's own failure as the error's source; one that
/// decodes past `limit` has no cause beyond the length.
fn decompress_index(url: &str, bytes: &[u8], limit: u64) -> Result<String, DebianError> {
    let unusable = |reason: &str, source: Option<io::Error>| DebianError::Index {
        subject: url.to_string(),
        reason: reason.to_string(),
        source,
    };
    let text = super::compress::inflate(bytes, limit).map_err(|refused| match refused {
        super::compress::Inflate::Undecodable(err) => unusable("it does not decompress", Some(err)),
        super::compress::Inflate::Overlong => unusable(
            &format!("it expands past the {limit} bytes it may expand to"),
            None,
        ),
    })?;
    String::from_utf8(text).map_err(|_| unusable("it is not UTF-8 text", None))
}

/// Joins path components into an absolute path for a statoverride line.
///
/// Components are lossily decoded as UTF-8. Debian policy requires package
/// paths to be UTF-8, so a conforming archive round-trips exactly; a
/// non-UTF-8 path would be mangled here, which dpkg then rejects at
/// configuration rather than mis-applying an override.
fn absolute_path(components: &[Vec<u8>]) -> String {
    let mut path = String::from("/");
    for (i, component) in components.iter().enumerate() {
        if i > 0 {
            path.push('/');
        }
        path.push_str(&String::from_utf8_lossy(component));
    }
    path
}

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
    /// of each `dpkg` wave. So a [`resolve`](Observed::resolve) or an
    /// [`available`](Observed::available) stops on its way through the
    /// archives, and a bootstrap between two waves, between two packages, or
    /// part way through a download.
    ///
    /// Returning `true` aborts with [`DebianError::Cancelled`], which a
    /// provisioning run reports as [`ProvisionError::Cancelled`]. A run driven
    /// through [`provision::ensure`](crate::provision::ensure) then removes the
    /// staging tree, and a [`stage_layer`](Observed::stage_layer) its upper,
    /// so a cancelled bootstrap leaves nothing behind.
    ///
    /// The default is `false`: work that is never cancelled.
    ///
    /// [`ProvisionError::Cancelled`]: crate::provision::ProvisionError::Cancelled
    fn cancelled(&mut self) -> bool {
        false
    }
}

layer_observer! {
    observer: DebianObserver,
    event: DebianEvent,
    layer: Debian,
    field: debian,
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
    /// [`pin`](DebianBuilder::pin) holds at a version that cannot answer what
    /// was asked of it, or, in a layered build, one that nothing the base keeps
    /// and nothing the increment installs satisfies.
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
    /// The dependency closure has been resolved, carrying the plan the
    /// bootstrap will install.
    ///
    /// Emitted mid-bootstrap once resolution completes and before the first
    /// download, so a consumer observes the exact, archive-verified manifest a
    /// full [`provision`](super::ensure) installs without a separate
    /// [`Debian::resolve`] pass. Every digest in the plan chains back to the
    /// release signature, the same as [`Debian::resolve`] reports.
    #[non_exhaustive]
    Resolved {
        /// The plan the bootstrap will install.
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
    /// a [`plan`](DebianBuilder::plan) reads no index and reports none.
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

/// An error from bootstrapping a Debian userland.
///
/// Surfaces through [`ProvisionError::Other`]; downcast to inspect it.
#[derive(Debug)]
#[non_exhaustive]
pub enum DebianError {
    /// The provisioner was misconfigured, or a host precondition (a foreign
    /// architecture's binfmt handler) is unmet.
    #[non_exhaustive]
    Config {
        /// What is wrong with the configuration.
        reason: String,
    },
    /// Fetching a resource failed.
    Fetch(FetchError),
    /// The archive signature was not accepted: it did not verify against the
    /// keyring, or the key or signature was refused on its own terms.
    #[non_exhaustive]
    Signature {
        /// The URL of the release whose signature was checked.
        subject: String,
        /// Why the signature was not accepted.
        reason: String,
    },
    /// The release is malformed, expired, or does not offer what was asked: an
    /// architecture, a component, or an index for one of them.
    #[non_exhaustive]
    Release {
        /// The URL the release was fetched from.
        subject: String,
        /// What is wrong with the release.
        reason: String,
    },
    /// A package index could not be read: it does not decompress, it is not
    /// text, or it expands past the length the release states for it.
    #[non_exhaustive]
    Index {
        /// The URL the index was fetched from.
        subject: String,
        /// What is wrong with the index.
        reason: String,
        /// The decoder's own failure, where the index is a stream it refused.
        /// `None` where nothing beneath the reason failed: an index that
        /// decodes past its stated length, or decodes to something other than
        /// text.
        source: Option<io::Error>,
    },
    /// A package shipped an entry whose path cannot be represented safely in
    /// the dpkg metadata derived from it.
    ///
    /// The message quotes the path with `{:?}`: it is the package's own
    /// spelling, and one holding a newline is what this refuses.
    #[non_exhaustive]
    MalformedEntry {
        /// The package that shipped it, by the name its index states.
        package: String,
        /// The offending path, lossily decoded.
        path: String,
    },
    /// The dependency closure could not be resolved.
    #[non_exhaustive]
    Resolve {
        /// Why the closure could not be resolved.
        reason: String,
    },
    /// Bytes did not have the digest the archive recorded for them.
    ///
    /// Either a mirror served something other than the resource the release or
    /// the index named, or a cached package no longer holds the bytes it was
    /// acquired under.
    ///
    /// The bytes are held to every digest the archive recorded, SHA-256 and
    /// SHA-512 alike, and the first that differs, SHA-256 first, is the one
    /// named.
    #[non_exhaustive]
    Digest {
        /// What was checked: the URL a resource was fetched from, or the path
        /// of a cached package read back to be installed.
        subject: String,
        /// The digest the archive recorded.
        expected: Digest,
        /// The digest the bytes actually have, under the same algorithm.
        actual: Digest,
    },
    /// The bootstrap's observer asked it to stop.
    ///
    /// A provisioning run surfaces it as [`ProvisionError::Cancelled`];
    /// [`Debian::resolve`] and [`Debian::available`] return it as it is.
    Cancelled,
    /// A dpkg wave exited unsuccessfully.
    #[non_exhaustive]
    Configure {
        /// Which wave failed.
        wave: &'static str,
        /// dpkg's exit status.
        status: ExitStatus,
        /// The packages dpkg named under `Errors were encountered while
        /// processing`, in the order it listed them.
        ///
        /// Empty when dpkg failed without naming any: it exits non-zero for
        /// reasons no package owns, and an empty list says only that the wave's
        /// output held no such list. Why each package failed is not here — dpkg
        /// writes that alongside the list, and it reaches a
        /// [`DebianObserver`] as
        /// [`DebianEvent::CommandOutput`].
        ///
        /// The names are on the error, rather than in the observer's stream
        /// alone, because the observer is optional: a caller that takes no
        /// progress events, or renders them only under a verbosity flag, still
        /// has to be told which package failed.
        ///
        /// Each is as the list spelled it. A maintainer script writes to the
        /// same stream, so a name here is the sandbox's text rather than one
        /// the index vouched for, and the error's message quotes each one.
        packages: Vec<String>,
    },
    /// Packages were not left in the installed state after configuration.
    #[non_exhaustive]
    NotConfigured {
        /// The packages the status database does not record as installed and
        /// configured: in a state short of `installed`, or flagged in error.
        packages: Vec<String>,
    },
    /// Launching a cage for a configuration wave failed.
    Launch(crate::Error),
    /// The pre-configure overlay could not be laid into the staging tree.
    Overlay(ProvisionError),
    /// A `.deb` presented to [`Pool::publish`] could not be read, or does not
    /// belong in the pool being written.
    #[non_exhaustive]
    Deb {
        /// The `.deb` file concerned.
        path: PathBuf,
        /// What was wrong with it.
        reason: String,
    },
    /// The resolution could not be held to a [`pin`](DebianBuilder::pin): the
    /// archives cannot supply a pinned package at its version and bytes, or the
    /// resolution asks for one from a release, or at a version, the pinned
    /// entry cannot answer. Each package's [`UnheldReason`] says which.
    #[non_exhaustive]
    Pin {
        /// Every package the pin could not be held to, in name order, each
        /// carrying what the archives offer instead.
        unheld: Vec<UnheldPin>,
    },
    /// A [`Plan`] document could not be read, or a [`Plan`] could not be
    /// written as one.
    #[non_exhaustive]
    PlanDocument {
        /// What is wrong with the document, or with the plan that could not be
        /// rendered as one.
        reason: String,
    },
    /// A host I/O operation failed.
    #[non_exhaustive]
    Io {
        /// What the operation was doing.
        op: &'static str,
        /// The path concerned.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
}

layer_error! {
    DebianError,
    accounts,
    /// This is the form the bootstrap's host-side steps use, where the path is
    /// composed from a contained tree and the operation is known before the
    /// call that might fail.
}

impl fmt::Display for DebianError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DebianError::Config { reason } => {
                write!(f, "the Debian bootstrap is misconfigured: {reason}")
            }
            DebianError::Fetch(_) => f.write_str("the Debian bootstrap could not fetch a resource"),
            DebianError::Signature { subject, reason } => {
                write!(f, "the signature over {subject} was not accepted: {reason}")
            }
            DebianError::Release { subject, reason } => {
                write!(f, "the release {subject} is unusable: {reason}")
            }
            DebianError::Index {
                subject, reason, ..
            } => {
                write!(f, "the index {subject} is unusable: {reason}")
            }
            DebianError::MalformedEntry { package, path } => {
                write!(
                    f,
                    "the package {package} ships an unrepresentable path: {path:?}"
                )
            }
            DebianError::Resolve { reason } => write!(f, "dependency resolution failed: {reason}"),
            DebianError::Digest {
                subject,
                expected,
                actual,
            } => write!(
                f,
                "{subject} does not have the {} digest the archive recorded for it: \
                 expected {}, got {}",
                expected.algorithm().name(),
                expected.hex(),
                actual.hex(),
            ),
            DebianError::Cancelled => f.write_str("the bootstrap was cancelled"),
            DebianError::Configure {
                wave,
                status,
                packages,
            } => {
                write!(f, "the dpkg {wave} step exited with {status}")?;
                // Each name is quoted with `{:?}`: the list is read from what
                // the wave wrote to its stderr, which a maintainer script
                // writes too, so a control character in it is escaped rather
                // than handed to the terminal the error is printed on.
                for (at, package) in packages.iter().enumerate() {
                    let lead = if at == 0 { ", processing " } else { ", " };
                    write!(f, "{lead}{package:?}")?;
                }
                Ok(())
            }
            DebianError::NotConfigured { packages } => write!(
                f,
                "these packages were not configured: {}",
                packages.join(", "),
            ),
            DebianError::Launch(_) => f.write_str("a configuration step could not launch"),
            DebianError::Overlay(_) => {
                f.write_str("the pre-configure overlay could not be applied")
            }
            DebianError::Deb { path, reason } => {
                write!(
                    f,
                    "the .deb {} cannot be published: {reason}",
                    path.display()
                )
            }
            DebianError::Pin { unheld } => {
                let held = unheld
                    .iter()
                    .map(UnheldPin::to_string)
                    .collect::<Vec<_>>()
                    .join("; ");
                write!(f, "the resolution cannot be held to the pin: {held}")
            }
            DebianError::PlanDocument { reason } => {
                write!(f, "the install plan document is not usable: {reason}")
            }
            DebianError::Io { op, path, .. } => write!(
                f,
                "a Debian bootstrap step failed while {op} {}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for DebianError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            DebianError::Fetch(err) => Some(err),
            DebianError::Index {
                source: Some(source),
                ..
            } => Some(source),
            DebianError::Launch(err) => Some(err),
            DebianError::Overlay(err) => Some(err),
            DebianError::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<crate::Error> for DebianError {
    fn from(err: crate::Error) -> Self {
        DebianError::Launch(err)
    }
}

/// Reads `text` as a `Release` and as a `Packages` index, for a fuzz target:
/// neither may panic.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise_indexes(text: &[u8]) {
    let Ok(text) = std::str::from_utf8(text) else {
        return;
    };
    let _ = release::Release::parse(text);
    let _ = index::Index::parse(text, "amd64");
}

/// Reads `bytes` as a `.deb`, for a fuzz target.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise_deb(bytes: &[u8]) {
    deb::exercise(bytes);
}

#[cfg(test)]
mod tests;
