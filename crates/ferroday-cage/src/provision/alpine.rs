//! The Alpine userland provisioner: bootstrap a release rootfs from an apk
//! repository.
//!
//! The layer talks to the repository directly over the shared
//! [`Fetch`] transport, as the Debian layer does, and verifies
//! what it fetches against a [`KeySet`] of RSA public keys — the crate's bundle
//! for Alpine and postmarketOS, or a caller's own. No `apk` binary is invoked.
//!
//! # What binds an apk repository together
//!
//! Both formats this layer reads are the same container: independent gzip
//! segments laid end to end, each holding a tar archive. A package is three of
//! them — the signature, the control segment, and the file tree — and an index
//! is two, the signature and the records.
//!
//! Every digest the format defines is taken over *compressed* bytes: the RSA
//! signature covers the raw bytes of the segment after it, an index record's
//! `C:` field is a SHA-1 over the package's control segment as it lies in the
//! file, and `.PKGINFO`'s `datahash` is a SHA-256 over the data segment as it
//! lies in the file. So the chain from a signing key to a file on disk runs
//! RSA over SHA-1, then SHA-1 again, then SHA-256 — and the layer verifies
//! exactly that, because the published format offers nothing stronger and
//! verifying less than `apk` does would be worse rather than safer. Alpine's
//! current signing keys are 4096-bit; the older ones it still ships, mips64's
//! only key among them, are 2048-bit.
//!
//! # Example
//!
//! ```no_run
//! use ferroday_cage::provision::alpine::Alpine;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut alpine = Alpine::builder("v3.23")
//!     .components(["main", "community"])
//!     .build()?;
//! assert!(alpine.available()?.contains("busybox"));
//! # Ok(())
//! # }
//! ```

mod apk;
mod arch;
mod archive;
mod base;
mod base64;
mod bootstrap;
mod builder;
mod error;
mod event;
mod glob;
mod index;
mod install;
mod installed;
mod keyring;
mod pin;
mod pkginfo;
mod plan;
mod protected;
mod release;
mod repository;
mod resolve;
mod sign;
mod unpack;

pub use arch::host_architecture;
pub use builder::AlpineBuilder;
pub use error::AlpineError;
pub use event::{AlpineEvent, AlpineObserver};
pub use keyring::KeySet;
pub use pin::{UnheldPin, UnheldReason};
pub use plan::{Plan, PlannedPackage, ResolvedIndex};
pub use repository::{Repository, RepositoryBuilder};

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ferrata::record::Record;

use super::error::ProvisionError;
use super::layer::{Staging, refuse_overlap, refuse_staged};
use super::observe::layer_observer;
use super::{Available, BuildLayer, Delegate, Fetch, PlanKind, ProvisionRequest, Provisioner};
use crate::{IdMapper, IdentityMap};
#[cfg(any(test, fuzzing))]
use archive::MAX_CONTROL_SEGMENT;
use archive::read_index;
use base::Base;
use index::Index;
use install::{Resolved, bootstrap_release, install, preflight, refuse_carried};
use pin::Pins;

/// The apk series whose rules answer every question this layer asks in apk's
/// terms: version order, dependency syntax, reading an index, and resolution.
///
/// apk-tools 3.0, which Alpine ships from v3.23, for every release. A release
/// before v3.23 ships apk-tools 2.14, and is resolved by 3.0's rules all the
/// same, since the root is built here rather than by that release's `apk`;
/// [`AlpineEvent::Rules`] reports, per resolution, the `apk-tools` the
/// repositories offer beside the release these rules were measured against.
const DIALECT: ferrata::Dialect = ferrata::Dialect::V3_0;

/// The version of the `apk-tools` `index` offers, the highest where it offers
/// several, and whether it is the release [`DIALECT`]'s rules were measured
/// against, an Alpine rebuild of it included.
///
/// Asked of ferrata's [`Dialect::for_release`](ferrata::Dialect::for_release)
/// over every record the configured repositories offer the architecture,
/// rather than the primary's `main` alone: a postmarketOS repository carries
/// no `apk-tools`, and a root configured with it takes Alpine's. An
/// `apk-tools` of a series no dialect follows, such as a release's 2.14, and
/// repositories offering none are reported rather than refused, and resolved
/// by [`DIALECT`]'s rules as every release is.
fn apk_tools_of(index: &Index) -> (Option<String>, bool) {
    match ferrata::Dialect::for_release(index.records()) {
        // A version `index::unusable` admitted, so in the grammar, which
        // `Display` writes as its bytes.
        Ok(selection) => (
            Some(selection.apk_tools().to_string()),
            selection.dialect() == DIALECT && selection.is_measured(),
        ),
        Err(refused) => (refused.apk_tools().map(ToString::to_string), false),
    }
}

/// An Alpine userland provisioner.
///
/// Built with [`Alpine::builder`]. [`available`](Self::available) reports the
/// names the configured repositories offer, reading and verifying each index
/// without downloading a package.
pub struct Alpine {
    /// The architecture every index is read for, and the one `noarch` joins.
    architecture: String,
    /// The repositories, the primary first, in the order a merge applies them.
    repositories: Vec<Repository>,
    /// The packages the caller asked for, which is the whole seed of a
    /// resolution: sorted and without a repeat, since it is a set.
    world: Vec<String>,
    /// The packages that are never selected.
    excludes: Vec<String>,
    /// The versions a resolution is held to, empty where none was given.
    pins: Pins,
    /// A plan to install instead of resolving one, where the caller gave one.
    plan: Option<Plan>,
    /// Whether to lay the files out and run nothing.
    extract_only: bool,
    /// The map the script cages run under.
    identity_map: IdentityMap,
    /// The delegate that map is established through, set by
    /// [`AlpineBuilder::id_mapper`]; `None` resolves a range map through the
    /// bundled chain.
    id_mapper: Option<Arc<dyn IdMapper>>,
    /// Where downloaded packages are kept across runs, where the caller named a
    /// place.
    cache_dir: Option<PathBuf>,
    /// A tree laid over the unpacked closure before the scripts run.
    overlay: Option<PathBuf>,
    /// The date the scripts are given and the accounts they create are
    /// recorded at, set by [`AlpineBuilder::source_date_epoch`].
    source_date_epoch: Option<i64>,
    /// The transport every fetch goes through.
    fetcher: Box<dyn Fetch>,
}

impl fmt::Debug for Alpine {
    /// Renders the configuration, and the transport and the identity-map
    /// delegate by their presence rather than their contents: both are a
    /// caller's code, with nothing useful to show.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Alpine {
            architecture,
            repositories,
            world,
            excludes,
            pins,
            plan,
            extract_only,
            identity_map,
            id_mapper,
            cache_dir,
            overlay,
            source_date_epoch,
            fetcher: _,
        } = self;
        f.debug_struct("Alpine")
            .field("architecture", architecture)
            .field("repositories", repositories)
            .field("world", world)
            .field("excludes", excludes)
            .field("pins", pins)
            .field("plan", plan)
            .field("extract_only", extract_only)
            .field("identity_map", identity_map)
            .field(
                "id_mapper",
                &id_mapper.as_ref().map(|_| Delegate("dyn IdMapper")),
            )
            .field("cache_dir", cache_dir)
            .field("overlay", overlay)
            .field("source_date_epoch", source_date_epoch)
            .field("fetcher", &Delegate("dyn Fetch"))
            .finish()
    }
}

impl Alpine {
    /// Resolves the install plan for the configured release, downloading and
    /// unpacking nothing.
    ///
    /// This performs the read half of a bootstrap: it fetches each repository's
    /// index, verifies its signature against that repository's keys, merges
    /// them, and resolves the caller's [`include`](AlpineBuilder::include)s into
    /// the exact set of packages a bootstrap would install. It stops there — no
    /// package is downloaded, and no staging tree is created — and returns the
    /// resolved [`Plan`].
    ///
    /// A [`plan`](AlpineBuilder::plan) set on the builder is the resolution, so
    /// it is what this returns, and no index is fetched.
    ///
    /// Because nothing runs, `resolve` needs neither a `qemu-user` binfmt
    /// handler nor an establishable identity map, and so serves an architecture
    /// the host cannot execute.
    ///
    /// # What seeds a resolution
    ///
    /// The included set, and nothing else. apk publishes no priority field and
    /// no essential flag, so unlike a Debian bootstrap there is no band of
    /// packages the archive itself nominates as the base — a closure holds what
    /// was asked for and what that requires. `alpine-base` is the conventional
    /// minimal set and is a package like any other; name it to get it.
    ///
    /// # Errors
    ///
    /// Returns [`AlpineError::Config`] when nothing was included and no plan is
    /// set, [`AlpineError::Fetch`], [`AlpineError::Container`],
    /// [`AlpineError::Signature`] or [`AlpineError::Index`] for a repository
    /// that cannot be read or verified, and [`AlpineError::Resolve`] for a
    /// closure the repositories cannot supply.
    pub fn resolve(&mut self) -> Result<Plan, AlpineError> {
        self.observe(&mut Silent).resolve()
    }

    /// The resolution, over a base layer where there is one.
    ///
    /// One body for the whole-root and the layered cases, so the two cannot
    /// resolve differently: a base is the root the request is resolved over,
    /// and nothing else about the resolution changes.
    fn resolve_over(
        &mut self,
        base: Option<&Base>,
        observer: &mut dyn AlpineObserver,
    ) -> Result<Resolved, AlpineError> {
        if self.world.is_empty() {
            return Err(AlpineError::config(
                "a resolution installs the packages named with include(), and none were \
                         named; apk has no priority field, so there is no set the repositories \
                         nominate on the caller's behalf",
            ));
        }
        let (records, indexes) = self.read_indexes(observer)?;
        let index = Index::merge(records, &self.architecture);
        let (apk_tools, measured) = apk_tools_of(&index);
        observer.progress(AlpineEvent::Rules {
            apk_tools: apk_tools.as_deref(),
            measured_against: DIALECT.measured_against(),
            measured,
        });
        observer.progress(AlpineEvent::Resolving);
        // Before the resolution, so a pin the repositories have moved past
        // refuses it rather than quietly resolving to something else.
        self.pins.check(&index)?;
        let installs = resolve::resolve(&index, &self.world, &self.excludes, &self.pins, base)?;
        Ok(Resolved {
            plan: Plan::project(
                PlanKind::over(base.is_some()),
                self.release(),
                &self.architecture,
                &installs,
                &indexes,
            ),
            // Each an index's record, whose name `index::unusable` admitted as
            // text.
            order: installs
                .iter()
                .map(|(_, record)| record.name().to_string())
                .collect(),
        })
    }

    /// Resolves the increment a layered build would install over its base,
    /// downloading and unpacking nothing.
    ///
    /// The layered counterpart of [`resolve`](Self::resolve): it reads `base`'s
    /// `lib/apk/db/installed` database and `/etc/apk/world`, then resolves the
    /// configured [`include`](AlpineBuilder::include)s over the base as `apk
    /// add` would over that root, returning the [`Plan`] of only the packages
    /// the increment adds. `base` is what [`stage_layer`](Self::stage_layer)
    /// takes.
    ///
    /// The base answers at its recorded versions rather than merely by name.
    /// Where `apk add` would upgrade, replace or remove a package the base
    /// holds — a dependency the base's version is too old for, or a package the
    /// base's world no longer reaches — the resolution is refused, naming the
    /// package and why: an increment installs over a base, and what the base
    /// carries cannot change without rebuilding the base.
    ///
    /// A [`plan`](AlpineBuilder::plan) set on the builder is the increment, so it
    /// is what this returns, held to naming no package the base carries as
    /// [`stage_layer`](Self::stage_layer) holds it.
    ///
    /// Like [`resolve`](Self::resolve) it downloads no package and runs nothing,
    /// so it needs neither a `qemu-user` binfmt handler nor an establishable
    /// identity map. Use it to preview a layer or to key a build-root cache on
    /// the increment without staging it.
    ///
    /// # Errors
    ///
    /// Returns an [`AlpineError`] for the same fetch, signature, and resolution
    /// failures as [`resolve`](Self::resolve), and [`AlpineError::Config`] when
    /// the base is not a provisioned Alpine root of this architecture, or a
    /// plan names a package it carries.
    pub fn resolve_layer(&mut self, base: impl AsRef<Path>) -> Result<Plan, AlpineError> {
        self.observe(&mut Silent).resolve_layer(base)
    }

    /// Refuses a [`plan`](AlpineBuilder::plan) of another kind than `call`
    /// installs, before anything is read: an increment given to a call that
    /// installs a whole root, or a whole root to one that stages an increment.
    pub(super) fn refuse_plan_of_another_kind(&self, call: PlanKind) -> Result<(), AlpineError> {
        match self
            .plan
            .as_ref()
            .and_then(|plan| plan.kind.refusal(call, "Alpine"))
        {
            Some(reason) => Err(AlpineError::config(reason)),
            None => Ok(()),
        }
    }

    /// The release the primary repository publishes, which is the one the
    /// builder was opened on.
    fn release(&self) -> &str {
        self.repositories
            .first()
            .expect("a provisioner always holds its primary repository")
            .release()
    }

    /// Fetches, verifies and parses every configured index.
    ///
    /// The two halves travel together because they are the same walk: the
    /// records a resolution reads and the record of what was read are produced
    /// by one pass, and a plan that named an index it had not verified would be
    /// describing something other than what it resolved against.
    fn read_indexes(
        &mut self,
        observer: &mut dyn AlpineObserver,
    ) -> Result<(Vec<Vec<Record>>, Vec<ResolvedIndex>), AlpineError> {
        let mut records = Vec::new();
        let mut indexes = Vec::new();
        for repository in &self.repositories {
            for (component, path) in repository.indexes(&self.architecture) {
                let (read, resolved) = read_index(
                    &mut *self.fetcher,
                    repository,
                    component,
                    &path,
                    &self.architecture,
                    observer,
                )?;
                records.push(read);
                indexes.push(resolved);
            }
        }
        Ok((records, indexes))
    }

    /// The package names the configured repositories offer.
    ///
    /// This is the question a resolve cannot answer, since a resolve reports a
    /// closure rather than a catalogue. Every index is fetched and its signature
    /// verified, so this is as authenticated as a bootstrap; no package is
    /// downloaded.
    ///
    /// # Errors
    ///
    /// Returns [`AlpineError::Fetch`] when no mirror of a repository serves its
    /// index, [`AlpineError::Container`] or [`AlpineError::Signature`] when what
    /// one serves is not a signed apk container this key set accepts, and
    /// [`AlpineError::Index`] when the records it carries are not the ones the
    /// format defines.
    pub fn available(&mut self) -> Result<Available, AlpineError> {
        self.observe(&mut Silent).available()
    }

    /// Stages this provisioner's packages as an increment over `base`,
    /// installing only what the base does not carry into a disposable overlay
    /// `upper`.
    ///
    /// `base` is a root this crate or `apk` provisioned: it is read for its
    /// `lib/apk/db/installed` database, and refused if it holds none. Unlike a
    /// Debian base, an [`extract_only`](AlpineBuilder::extract_only) root is a
    /// usable one: an apk registration is a file format rather than a
    /// program's output, so a root laid out without running anything still
    /// records exactly what it holds.
    ///
    /// It resolves the
    /// increment [`resolve_layer`](Self::resolve_layer) reports, downloads it,
    /// extracts it into `upper`, and runs its install scripts in a cage rooted
    /// on an overlay of the pristine base (the read-only lower) and `upper` (the
    /// writable increment) — so a script reads the base's shell and the base's
    /// accounts, and everything it writes lands in `upper`, the base untouched.
    /// The returned [`BuildLayer`] owns `upper`: root a build cage on
    /// [`overlay_rootfs(base, layer.path())`](crate::CageBuilder::overlay_rootfs)
    /// to build against the merged `base + increment` view, then drop the layer
    /// to discard the increment.
    ///
    /// `upper` is created if absent, along with the overlay work directory
    /// beside it, and any missing directory above it owner-only, since what
    /// the increment holds is live on the host. The identity map, cache directory, additional repositories and
    /// pre-configure overlay configured on the builder all apply exactly as to a
    /// full bootstrap, and [`extract_only`](AlpineBuilder::extract_only) stages
    /// the increment's files and registers them without running a script.
    ///
    /// A call that fails and created `upper` leaves nothing behind: the upper
    /// and its work directory are disposed of exactly as dropping the returned
    /// layer would dispose of them, since a failure hands the caller no handle
    /// to drop. An `upper` that already existed is the caller's, and a failure
    /// leaves it in place, holding whatever the call wrote into it. It is taken
    /// only where it is a directory the caller owns, as a launch takes an
    /// overlay layer: anything else at its name, a link to a directory or
    /// another user's directory, is refused. One an
    /// increment was staged into already is refused: what the merged root
    /// records is the base's records and this increment's, so the earlier one's
    /// files would stay with nothing that records them. The package cache goes
    /// with the call either way, unless the builder named a
    /// [`cache_dir`](AlpineBuilder::cache_dir), which is the caller's and
    /// survives.
    ///
    /// # What the merged root records
    ///
    /// An overlay unions files, so the `lib/apk/db/installed` written into
    /// `upper` shadows the base's outright. It is therefore written to describe
    /// the whole merged root: the base's records are carried through byte for
    /// byte, and the increment's are sorted in among them. The same holds for
    /// the trigger list, the archived scripts, `/etc/apk/world` and
    /// `/etc/apk/repositories`. An `apk` run inside the build root reads one
    /// coherent database.
    ///
    /// A path the increment ships and a package of the base holds is settled as
    /// two packages of one bootstrap settle it, by what the base's database
    /// records of that package. Where the increment's package may take the path,
    /// its file shadows the base's in the merged view and the base's record in
    /// `upper` gives the path up, which is the one change made to it. Where the
    /// base's package keeps the path, nothing is laid over the base's file.
    /// Anything else fails the staging with [`AlpineError::Collision`], as it
    /// fails a bootstrap.
    ///
    /// A directory the base holds keeps the base's owner and mode, as `apk add`
    /// leaves a directory a root already holds. So does anything else at a
    /// protected path that no package of the base owns, such as a setting
    /// written there by hand, or that has changed since the package giving it
    /// up laid it down: the increment's entry is written beside it under apk's
    /// `.apk-new` suffix, or not at all where the two hold the same. What is
    /// beneath `/etc` is protected, and the base's
    /// `/etc/apk/protected_paths.d/*.list` names other directories, or exempts
    /// some, as `apk add` reads them. Where two of those files disagree about a
    /// directory, for which `apk` takes the one the filesystem lists last, it is
    /// protected.
    ///
    /// # Preconditions
    ///
    /// The increment's scripts run the target's binaries, so a foreign
    /// architecture needs the same `qemu-user` binfmt handler a full bootstrap
    /// does, and a range identity map must be establishable — both checked
    /// before any download. It roots a cage on an unprivileged overlay, so the
    /// host must support one on `upper`'s filesystem;
    /// [`host::overlay_blocker`](crate::host::overlay_blocker) reports what is
    /// missing, and `stage_layer` refuses a host that cannot before downloading.
    ///
    /// # Errors
    ///
    /// Returns [`ProvisionError`], with an [`AlpineError`] surfaced through
    /// [`ProvisionError::Other`] for a fetch, resolution, or script failure, an
    /// unmet host precondition, or a base that is not a provisioned Alpine root,
    /// and [`AlpineError::Config`] for an `upper` that is the base, lies inside
    /// it or holds it, or that an increment was staged into already, refused
    /// before anything is made.
    pub fn stage_layer(
        &mut self,
        base: impl AsRef<Path>,
        upper: impl AsRef<Path>,
    ) -> Result<BuildLayer, ProvisionError> {
        self.observe(&mut Silent).stage_layer(base, upper)
    }

    /// The body of [`stage_layer`](Self::stage_layer), reporting to `observer`.
    ///
    /// One body for the two public entry points -- the unobserved one above and
    /// [`Observed::stage_layer`] -- rather than a body on each.
    fn stage_layer_reporting(
        &mut self,
        base: &Path,
        upper: &Path,
        observer: &mut dyn AlpineObserver,
    ) -> Result<BuildLayer, ProvisionError> {
        // The same fail-early posture the full bootstrap takes, and then the
        // base itself: reading it refuses a tree that is not a provisioned root
        // before anything is created or downloaded, and one that is also where
        // the increment would be written is refused there too.
        self.refuse_plan_of_another_kind(PlanKind::Increment)?;
        let ownership = preflight(self).map_err(ProvisionError::from)?;
        let base = {
            let read = Base::read(base, &self.architecture).map_err(ProvisionError::from)?;
            refuse_overlap(base, upper, |reason| AlpineError::config(reason).into())?;
            read
        };
        refuse_staged(
            upper,
            &format!("{}/{}", installed::DB_DIR, base::INSTALLED),
            "apk",
            |reason| AlpineError::config(reason).into(),
        )?;

        // The guard is taken as the upper is created, not on the way out, so a
        // failure below disposes of a partly-installed increment instead of
        // orphaning it: there is no handle in an `Err` for the caller to drop.
        // It disposes only of an upper this call created; one that was already
        // there is the caller's.
        let staging = Staging::begin(upper, self.identity_map.clone(), self.id_mapper.clone())?;
        // Refuse a host that cannot establish an unprivileged overlay on the
        // upper's filesystem before any download.
        //
        // Not for an extract-only staging, which runs nothing and so roots no
        // cage of its own, for the same reason `preflight` skips the identity
        // map and the interpreter there. A caller who goes on to root a build
        // cage on the result meets the primitive's own check.
        if !self.extract_only {
            super::preflight::overlay_preflight(upper)
                .map_err(|reason| ProvisionError::from(AlpineError::config(reason)))?;
        }

        install(self, upper, Some(&base), &ownership, observer)?;
        Ok(staging.finish())
    }
}

layer_observer! {
    observer: AlpineObserver,
    event: AlpineEvent,
    layer: Alpine,
    field: alpine,
}

impl Provisioner for Alpine {
    /// Bootstraps the configured release into the request's staging directory.
    ///
    /// Reached through [`provision::ensure`](super::ensure), which publishes the
    /// finished tree atomically and removes it on any failure.
    fn provision(&mut self, request: &ProvisionRequest<'_>) -> Result<(), ProvisionError> {
        self.provision_reporting(request, &mut Unbound { request })
    }
}

impl Alpine {
    /// Reports this bootstrap's progress to `sink`, which sees every
    /// [`AlpineEvent`] and can stop the run.
    ///
    /// The returned value is a [`Provisioner`] and carries the read entry points
    /// too, so one attachment covers a resolve and the bootstrap that follows
    /// it.
    pub fn observe<'o>(&'o mut self, sink: &'o mut dyn AlpineObserver) -> Observed<'o> {
        Observed { alpine: self, sink }
    }

    /// The bootstrap, with an observer already chosen.
    fn provision_reporting(
        &mut self,
        request: &ProvisionRequest<'_>,
        observer: &mut dyn AlpineObserver,
    ) -> Result<(), ProvisionError> {
        bootstrap_release(self, request.staging(), observer)
    }
}

impl Observed<'_> {
    /// [`Alpine::resolve`], reporting to the attached sink.
    pub fn resolve(&mut self) -> Result<Plan, AlpineError> {
        self.alpine
            .refuse_plan_of_another_kind(PlanKind::WholeRoot)?;
        // A plan set with `plan()` is the resolution: a bootstrap installs it
        // verbatim and reads no index. Resolving here would ask for an answer
        // no configuration has both of, since a plan takes the place of the
        // packages a resolution is asked for.
        if let Some(plan) = &self.alpine.plan {
            return Ok(plan.clone());
        }
        Ok(self.alpine.resolve_over(None, self.sink)?.plan)
    }

    /// [`Alpine::available`], reporting to the attached sink.
    ///
    /// The sink sees one [`Fetching`](AlpineEvent::Fetching) per index, which is
    /// the whole of what this call does.
    pub fn available(&mut self) -> Result<Available, AlpineError> {
        // Unpinned whatever the builder holds: this reports what the
        // repositories offer, and a pin describes a selection from it rather
        // than a bound on what may be asked about.
        let (records, _indexes) = self.alpine.read_indexes(self.sink)?;
        Ok(Index::merge(records, &self.alpine.architecture).into_available())
    }

    /// [`Alpine::resolve_layer`], reporting to the attached sink.
    pub fn resolve_layer(&mut self, base: impl AsRef<Path>) -> Result<Plan, AlpineError> {
        self.alpine
            .refuse_plan_of_another_kind(PlanKind::Increment)?;
        let base = Base::read(base.as_ref(), &self.alpine.architecture)?;
        // As for a whole root, and held to the base staging would hold it to.
        if let Some(plan) = &self.alpine.plan {
            refuse_carried(plan, &base)?;
            return Ok(plan.clone());
        }
        Ok(self.alpine.resolve_over(Some(&base), self.sink)?.plan)
    }

    /// [`Alpine::stage_layer`], reporting to the attached sink.
    ///
    /// The sink sees the increment's downloads and the output of every script
    /// run in the overlay-rooted cage, which is the whole of what a layered
    /// build has to report.
    pub fn stage_layer(
        &mut self,
        base: impl AsRef<Path>,
        upper: impl AsRef<Path>,
    ) -> Result<BuildLayer, ProvisionError> {
        self.alpine
            .stage_layer_reporting(base.as_ref(), upper.as_ref(), self.sink)
    }
}

/// Containers a repository actually published, for the tests that read them,
/// and the repositories and provisioners the layer's tests build over them.
///
/// The reader is held to bytes an archive served rather than to bytes this crate
/// wrote: a writer that agrees with its own reader proves nothing about either.
/// `tests/fixtures/alpine-archive/README.md` records where each came from and
/// what it was chosen for, and the crate manifest excludes the directory from
/// the packaged tarball.
#[cfg(test)]
pub(super) mod fixtures;

/// Reads `bytes` as an `APKINDEX` and as a `.PKGINFO`, for a fuzz target:
/// neither may panic.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise_metadata(bytes: &[u8]) {
    let _ = index::parse("fuzzed", bytes);
    let _ = pkginfo::PkgInfo::parse("fuzzed", bytes);
}

/// Reads `bytes` as a root's installed-package database, for a fuzz target: it
/// may not panic, and each record it gives carries bytes of the database.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise_installed(bytes: &[u8]) {
    if let Ok(records) = installed::parse(bytes) {
        assert!(records.len() <= bytes.len());
    }
}

/// Reads `bytes` as an `.apk`, its segments and its file tree, for a fuzz
/// target: it may not panic.
///
/// The package is read as one a verified index identifies, by the identity of
/// whatever control segment it holds, so the parsing behind the comparison is
/// reached rather than refused at it.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise_package(bytes: &[u8]) {
    let Some(identity) = apk::identity_of(bytes, MAX_CONTROL_SEGMENT) else {
        return;
    };
    let _ = apk::read_package(
        "fuzzed",
        &mut apk::Segments::new(bytes),
        &identity,
        MAX_CONTROL_SEGMENT,
    );
}

#[cfg(test)]
mod tests;
