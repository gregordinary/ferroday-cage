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
mod archive;
mod base;
mod bootstrap;
mod builder;
mod deb;
mod digests;
mod error;
mod event;
mod index;
mod install;
mod installed;
mod keyring;
mod pin;
mod plan;
mod pool;
mod release;
mod repository;
mod resolve;
mod version;

pub use super::openpgp::{CertificateHorizon, Expiry};
pub use arch::{Interpreter, foreign_interpreter, host_architecture};
pub use builder::DebianBuilder;
pub use error::DebianError;
pub use event::{DebianEvent, DebianObserver};
pub use index::{ParsePriorityError, Priority, build_depend_names};
pub(crate) use keyring::EMBEDDED_KEYRING;
pub use pin::{UnheldPin, UnheldReason};
pub use plan::{Plan, PlannedPackage, ResolvedArchive};
pub use pool::Pool;
pub use repository::{Repository, RepositoryBuilder};

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::error::ProvisionError;
use super::layer::{Staging, refuse_overlap, refuse_staged};
use super::observe::layer_observer;
use super::{Available, BuildLayer, Delegate, Fetch, PlanKind, ProvisionRequest, Provisioner};
use crate::{IdMapper, IdentityMap};
use archive::fetch_archives;
use base::Base;
use install::{install, preflight, resolution};
use pin::Pins;

/// The suffix a run-owned `.deb` cache takes on the tree it is building.
const DEB_CACHE: &str = ".fcage-debs";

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
    /// A plan to install verbatim in place of resolving, set by
    /// [`DebianBuilder::plan`]. `None` for an ordinary bootstrap, which
    /// resolves against the archives.
    plan: Option<Plan>,
    /// The versions a resolution is held to, set by [`DebianBuilder::pin`].
    /// Empty for a resolution free to take whatever the archives now offer.
    pin: Pins,
    extract_only: bool,
    identity_map: IdentityMap,
    cache_dir: Option<PathBuf>,
    overlay: Option<PathBuf>,
    /// The `SOURCE_DATE_EPOCH` every maintainer script is given, set by
    /// [`DebianBuilder::source_date_epoch`]. `None` gives them none.
    source_date_epoch: Option<i64>,
    /// The archive sources, the primary at index zero followed by any
    /// additional repositories, merged into one resolution.
    repositories: Vec<Repository>,
    fetcher: Box<dyn Fetch>,
    /// The caller's identity-map delegate, set by [`DebianBuilder::id_mapper`];
    /// `None` resolves a range map through the bundled chain.
    id_mapper: Option<Arc<dyn IdMapper>>,
}

impl fmt::Debug for Debian {
    /// Renders the bootstrap's settings and its repositories. The fetcher is a
    /// caller's trait object and renders as its presence rather than its
    /// contents; each repository names its trust anchor without dumping it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Debian {
            suite,
            architecture,
            base_priority,
            includes,
            excludes,
            plan,
            pin,
            extract_only,
            identity_map,
            cache_dir,
            overlay,
            source_date_epoch,
            repositories,
            fetcher: _,
            id_mapper,
        } = self;
        f.debug_struct("Debian")
            .field("suite", suite)
            .field("architecture", architecture)
            .field("base_priority", base_priority)
            .field("includes", includes)
            .field("excludes", excludes)
            .field("plan", plan)
            .field("pin", pin)
            .field("extract_only", extract_only)
            .field("identity_map", identity_map)
            .field("cache_dir", cache_dir)
            .field("overlay", overlay)
            .field("source_date_epoch", source_date_epoch)
            .field("repositories", repositories)
            .field("fetcher", &Delegate("dyn Fetch"))
            .field(
                "id_mapper",
                &id_mapper.as_ref().map(|_| Delegate("dyn IdMapper")),
            )
            .finish()
    }
}

impl Debian {
    /// The repositories a resolution reads, the primary first and then each
    /// [`repository`](DebianBuilder::repository) in the order it was added.
    ///
    /// The primary is the one the builder's own settings describe: its suite,
    /// mirrors, components and keyring.
    pub fn repositories(&self) -> &[Repository] {
        &self.repositories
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
    /// a sound basis for a content-addressed build cache. A provisioner given a
    /// [`plan`](DebianBuilder::plan) answers with that one, as the caller gave
    /// it. Because nothing runs, `resolve` needs neither a `qemu-user` binfmt
    /// handler nor an establishable identity map, and so serves a foreign
    /// architecture the host cannot execute.
    ///
    /// # Errors
    ///
    /// Returns a [`DebianError`] for a fetch failure, a signature or freshness
    /// failure, a release that does not offer the requested suite,
    /// architecture, or components, or a caller `include` that resolves to no
    /// package, and [`DebianError::Config`] for a [`plan`](DebianBuilder::plan)
    /// that is an increment ([`PlanKind`]).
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
    /// carry. `base` is what [`stage_layer`](Self::stage_layer) takes. Every
    /// digest in the plan is archive-verified, exactly as
    /// [`resolve`](Self::resolve) reports.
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
    /// the base is not a fully configured bootstrap, its `dpkg` is another
    /// architecture's, or a [`plan`](DebianBuilder::plan) is a whole root
    /// ([`PlanKind`]).
    pub fn resolve_layer(&mut self, base: impl AsRef<Path>) -> Result<Plan, DebianError> {
        self.observe(&mut Silent).resolve_layer(base)
    }

    /// The body of [`resolve_layer`](Self::resolve_layer), reporting to
    /// `observer`.
    ///
    /// One body for the two public entry points -- the unobserved one above and
    /// [`Observed::resolve_layer`] -- rather than a body on each.
    fn resolve_layer_reporting(
        &mut self,
        base: &Path,
        observer: &mut dyn DebianObserver,
    ) -> Result<Plan, DebianError> {
        self.refuse_plan_of_another_kind(PlanKind::Increment)?;
        // Reading the base's set is what refuses a base that is not a
        // configured bootstrap, so it runs whether or not a plan makes the
        // resolution below unnecessary.
        let base = Base::read(base, &self.architecture)?;

        Ok(resolution(self, Some(base.installed()), observer)?.into_plan())
    }

    /// Stages this provisioner's packages as an increment over `base`,
    /// installing only the delta into a disposable overlay `upper`.
    ///
    /// `base` is a rootfs already provisioned through
    /// [`ensure`](crate::provision::ensure): a full, configured bootstrap, not
    /// an [`extract_only`](DebianBuilder::extract_only) tree. Its
    /// already-installed set is read from its own dpkg status database, so the
    /// resolver treats every package the base configured, and the virtuals they
    /// provide, as satisfied and closes over only the delta, holding what the
    /// base keeps to working beside it. The base and its layers share a suite
    /// and an architecture, and the same
    /// [`identity_map`](DebianBuilder::identity_map): a base configured under the
    /// single-identity map carries flattened ownership that a range-mapped
    /// layer would not agree with, and the reverse.
    ///
    /// It resolves the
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
    /// leaves it in place, holding whatever the call wrote into it. It is taken
    /// only where it is a directory the caller owns, as a launch takes an
    /// overlay layer: anything else at its name, a link to a directory or
    /// another user's directory, is refused. So is one that already holds an
    /// increment's dpkg database: an increment is resolved against its base
    /// alone, so a second one would answer for nothing the first installed.
    ///
    /// The package cache goes with the call either way, unless the builder named
    /// a [`cache_dir`](DebianBuilder::cache_dir), which is the caller's and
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
    /// failure, an unmet host precondition, or a base that is not a configured
    /// bootstrap of the same architecture, and [`DebianError::Config`] for a [`plan`](DebianBuilder::plan)
    /// that is a whole root ([`PlanKind`]), for an `upper` that is the base,
    /// lies inside it or holds it, or that an increment was staged into
    /// already, each refused before anything is made, and for a provisioner built
    /// [`extract_only`](DebianBuilder::extract_only): an increment is registered
    /// in the base's dpkg database only by running dpkg over the merged view, so
    /// an extract-only one would leave files in the merged root that no database
    /// records.
    pub fn stage_layer(
        &mut self,
        base: impl AsRef<Path>,
        upper: impl AsRef<Path>,
    ) -> Result<BuildLayer, ProvisionError> {
        self.observe(&mut Silent).stage_layer(base, upper)
    }

    /// The body of [`stage_layer`](Self::stage_layer), reporting to `observer`.
    fn stage_layer_reporting(
        &mut self,
        base: &Path,
        upper: &Path,
        observer: &mut dyn DebianObserver,
    ) -> Result<BuildLayer, ProvisionError> {
        self.refuse_plan_of_another_kind(PlanKind::Increment)?;
        if self.extract_only {
            return Err(DebianError::config(
                "extract_only runs no dpkg, and a layered build registers its increment in the \
                 base's dpkg database only by running it, so the increment's files would be in \
                 the merged root and in no database",
            )
            .into());
        }
        let ownership = preflight(self)?;

        // The base's configured set seeds the resolver, and reading it refuses a
        // base that is not a configured bootstrap. One that is also where the
        // increment would be written is refused before anything is made.
        let base = {
            let read = Base::read(base, &self.architecture).map_err(ProvisionError::from)?;
            refuse_overlap(base, upper, |reason| DebianError::config(reason).into())?;
            read
        };
        refuse_staged(upper, installed::STATUS, "dpkg", |reason| {
            DebianError::config(reason).into()
        })?;

        // Create the upper and refuse a host that cannot establish an
        // unprivileged overlay on its filesystem, before any download. The
        // guard is taken as the upper is created, not on the way out, so a
        // failure below disposes of a partly-installed increment instead of
        // orphaning it: there is no handle in an `Err` for the caller to drop.
        // It disposes only of an upper this call created; one that was already
        // there is the caller's.
        let staging = Staging::begin(upper, self.identity_map.clone(), self.id_mapper.clone())?;
        super::preflight::overlay_preflight(upper)
            .map_err(|reason| ProvisionError::from(DebianError::config(reason)))?;

        install(self, upper, Some(&base), &ownership, observer)?;
        Ok(staging.finish())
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
        self.refuse_plan_of_another_kind(PlanKind::WholeRoot)?;
        let ownership = preflight(self)?;
        install(self, request.staging(), None, &ownership, observer)
    }

    /// Refuses a [`plan`](DebianBuilder::plan) of another kind than `call`
    /// installs, before anything is read: an increment given to a call that
    /// installs a whole root, or a whole root to one that stages an increment.
    fn refuse_plan_of_another_kind(&self, call: PlanKind) -> Result<(), DebianError> {
        match self
            .plan
            .as_ref()
            .and_then(|plan| plan.kind.refusal(call, "Debian"))
        {
            Some(reason) => Err(DebianError::config(reason)),
            None => Ok(()),
        }
    }
}

impl Observed<'_> {
    /// Resolves the install plan, reporting progress. See [`Debian::resolve`].
    pub fn resolve(&mut self) -> Result<Plan, DebianError> {
        self.debian
            .refuse_plan_of_another_kind(PlanKind::WholeRoot)?;
        Ok(resolution(self.debian, None, self.sink)?.into_plan())
    }

    /// Resolves a layered build's increment, reporting progress. See
    /// [`Debian::resolve_layer`].
    pub fn resolve_layer(&mut self, base: impl AsRef<Path>) -> Result<Plan, DebianError> {
        self.debian
            .resolve_layer_reporting(base.as_ref(), self.sink)
    }

    /// Reports the names the archives offer, reporting progress. See
    /// [`Debian::available`].
    pub fn available(&mut self) -> Result<Available, DebianError> {
        // Unpinned whatever the builder holds: this reports what the archives
        // offer, and a pin describes a selection from it rather than a bound on
        // what may be asked about.
        let archives = fetch_archives(
            self.debian.fetcher.as_mut(),
            &self.debian.repositories,
            &self.debian.architecture,
            self.debian.cache_dir.as_deref(),
            self.sink,
        )?;
        let index = archives.merged(&self.debian.architecture, &Pins::none(), self.sink)?;
        Ok(index.into_available())
    }

    /// Stages a layered build's increment, reporting progress. See
    /// [`Debian::stage_layer`].
    pub fn stage_layer(
        &mut self,
        base: impl AsRef<Path>,
        upper: impl AsRef<Path>,
    ) -> Result<BuildLayer, ProvisionError> {
        self.debian
            .stage_layer_reporting(base.as_ref(), upper.as_ref(), self.sink)
    }
}

layer_observer! {
    observer: DebianObserver,
    event: DebianEvent,
    layer: Debian,
    field: debian,
}

/// Reads `text` as a `Release` and as a `Packages` index, for a fuzz target:
/// neither may panic, nor may the checks a bootstrap holds a release to.
///
/// A text signed in the clear, as an `InRelease` is, is read for the body the
/// signature covers, which is what a bootstrap parses. Nothing verifies it here.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise_indexes(text: &[u8]) {
    const SIGNED: &str = "-----BEGIN PGP SIGNED MESSAGE-----";
    const SIGNATURE: &str = "\n-----BEGIN PGP SIGNATURE-----";
    let Ok(text) = std::str::from_utf8(text) else {
        return;
    };
    let body = match text
        .strip_prefix(SIGNED)
        .and_then(|rest| rest.split_once("\n\n"))
    {
        Some((_, body)) => body.split(SIGNATURE).next().unwrap_or_default(),
        None => text,
    };
    if let Ok(release) = release::Release::parse(body) {
        for date in [release.date(), release.valid_until()]
            .into_iter()
            .flatten()
        {
            let _ = release::parse_rfc5322(date);
        }
        for valid_until in [false, true] {
            let _ = release.check("trixie", "amd64", &["main".to_string()], valid_until);
        }
    }
    index::Index::parse(text, "amd64").read_all();
}

/// Reads `text` as a base's dpkg status database, for a fuzz target: it may not
/// panic, and it gives no more packages than the text has stanzas.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise_status(text: &[u8]) {
    let Ok(text) = std::str::from_utf8(text) else {
        return;
    };
    let installed = base::parse_installed_set(text, "amd64");
    let stanzas = super::document::parse(text).count();
    assert!(installed.members().count() <= stanzas);
}

/// Reads `bytes` as a `.deb`, for a fuzz target.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise_deb(bytes: &[u8]) {
    deb::exercise(bytes);
}

#[cfg(test)]
mod tests;
