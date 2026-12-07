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
mod base64;
mod bootstrap;
mod index;
mod installed;
mod keyring;
mod layer;
mod pin;
mod pkginfo;
mod plan;
mod release;
mod repository;
mod resolution;
mod sign;

use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::io::{self, Seek as _};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub use keyring::KeySet;
pub use pin::{UnheldPin, UnheldReason};
pub use plan::{Plan, PlannedPackage, ResolvedIndex};
pub use repository::{Repository, RepositoryBuilder};

use super::{binfmt, cache};

use super::digest::{self, Algorithm, Digest};
use super::extract::{Cancelled, Extraction, Placement};
use super::identity::Ownership;
// `super::layer` is the shared one; this module has a `layer` of its own, which
// reads a provisioned base rather than describing how a cage is rooted on it.
use super::error::ProvisionError;
use super::layer::{Rooting, Staging};
use super::layer_error::layer_error;
use super::observe::layer_observer;
use super::overlay::{AncestorLink, Merged, merged_lookup};
use super::rooted::Rooted;
use super::tar::TarReader;
use super::{
    Available, BuildLayer, Delegate, Fetch, FetchError, Fetched, HttpFetch, PackageCache,
    ProvisionRequest, Provisioner, Stream, compose_mirrors, fetch_first, mirror_url, settings,
};
use crate::{IdMapper, IdentityMap};
use bootstrap::{Declared, Laid, ScriptSubject};
use ferrata::record::Record;
use ferrotape::{Entry, EntryKind};
use index::Index;
use installed::{Carried, Claim, Database, Shape};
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

/// The default mirror: the Alpine content-delivery front end.
const DEFAULT_MIRROR: &str = "http://dl-cdn.alpinelinux.org/alpine";

/// The ceiling on an index as it arrives, compressed.
///
/// Nothing in an apk repository declares an index's size — there is no signed
/// release above it to record one — so this is the layer's own number rather
/// than an archive's, stated through [`FetchRequest::sized`] as every bound on
/// a fetch is. Alpine's largest published index is `edge/community/x86_64` at around 2.5 MB,
/// so this is generous by a factor of twenty-five and still the reason a hostile
/// mirror cannot stream forever.
const MAX_INDEX_FETCH: u64 = 64 * 1024 * 1024;

/// The ceiling on an index's records, decompressed.
///
/// The bound the fetch ceiling above cannot give: gzip is a compression format,
/// so 2.5 MB on the wire can be gigabytes in hand. Alpine's largest index
/// decompresses to around 11 MB today.
const MAX_INDEX_RECORDS: u64 = 128 * 1024 * 1024;

/// The suffix a run-owned package cache takes on the tree it is building.
const APK_CACHE: &str = ".fcage-apks";

/// The mode a bootstrapped rootfs's own root directory takes.
///
/// Alpine's packages ship no entry for the root, so nothing in the closure
/// states it; `0755` is what `alpine-baselayout` gives every top-level directory
/// and what the published minirootfs unpacks to. Stating it keeps the published
/// directory independent of the caller's umask.
const ROOTFS_ROOT_MODE: u32 = 0o755;

/// The ceiling on a package's control segment, decompressed and compressed
/// alike.
///
/// `.PKGINFO` and a handful of shell scripts: the largest across the
/// `alpine-base` closure is 11 KB, from a kilobyte and a half on the wire. The
/// bound is here because gzip is a compression format and this segment is read
/// before anything about the package has been authenticated.
const MAX_CONTROL_SEGMENT: u64 = 16 * 1024 * 1024;

/// The Alpine architecture name for the host.
///
/// This is what [`AlpineBuilder::architecture`] defaults to when a caller names
/// none, and it is exposed so a caller composing its own defaults — a cache key,
/// an artifact record — reaches the same answer the bootstrap will.
///
/// The name comes from `uname` rather than from `std::env::consts::ARCH`, as the
/// Debian layer's does and for the same reason: `ARCH` reports the architecture
/// the *calling binary* was compiled for, and reports `arm` for both the ARMv6
/// and ARMv7 userlands that Alpine publishes as `armhf` and `armv7`.
///
/// Returns the raw machine name when it is not one this table knows, so a caller
/// on an unusual host can still proceed by naming the architecture explicitly.
///
/// # Example
///
/// ```no_run
/// use ferroday_cage::provision::alpine::{Alpine, host_architecture};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let architecture = host_architecture();
/// let alpine = Alpine::builder("v3.23").architecture(&architecture).build()?;
/// # let _ = alpine;
/// # Ok(())
/// # }
/// ```
pub fn host_architecture() -> String {
    let uname = rustix::system::uname();
    let machine = uname.machine().to_string_lossy();
    match machine.as_ref() {
        "armv7l" => "armv7",
        "armv6l" => "armhf",
        "i686" | "i586" | "i386" => "x86",
        other => other,
    }
    .to_string()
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
    /// The pristine base a layered build stages its increment over, set by
    /// [`AlpineBuilder::base_layer`]. `None` for a full bootstrap; required by
    /// [`Alpine::stage_layer`] and [`Alpine::resolve_layer`].
    base_layer: Option<PathBuf>,
    /// The transport every fetch goes through.
    fetcher: Box<dyn Fetch>,
}

impl fmt::Debug for Alpine {
    /// Renders the configuration, and the transport and the identity-map
    /// delegate by their presence rather than their contents: both are a
    /// caller's code, with nothing useful to show.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Alpine")
            .field("architecture", &self.architecture)
            .field("repositories", &self.repositories)
            .field("world", &self.world)
            .field("excludes", &self.excludes)
            .field("pins", &self.pins)
            .field("plan", &self.plan)
            .field("extract_only", &self.extract_only)
            .field("identity_map", &self.identity_map)
            .field(
                "id_mapper",
                &self.id_mapper.as_ref().map(|_| Delegate("dyn IdMapper")),
            )
            .field("cache_dir", &self.cache_dir)
            .field("overlay", &self.overlay)
            .field("source_date_epoch", &self.source_date_epoch)
            .field("base_layer", &self.base_layer)
            .field("fetcher", &Delegate("dyn Fetch"))
            .finish()
    }
}

impl Alpine {
    /// Returns a builder for a bootstrap of `release` — `v3.23`, `edge`, or
    /// postmarketOS's `v26.06`.
    pub fn builder(release: impl Into<String>) -> AlpineBuilder {
        AlpineBuilder {
            release: release.into(),
            architecture: None,
            mirror: None,
            fallbacks: Vec::new(),
            components: None,
            keys: None,
            includes: Vec::new(),
            excludes: Vec::new(),
            pin: None,
            plan: None,
            extract_only: false,
            identity_map: IdentityMap::Single,
            id_mapper: None,
            cache_dir: None,
            overlay: None,
            source_date_epoch: None,
            base_layer: None,
            repositories: Vec::new(),
            fetcher: None,
        }
    }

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
    /// set, or when a [`base_layer`](AlpineBuilder::base_layer) is — such a
    /// provisioner stages an increment, and [`resolve_layer`](Self::resolve_layer)
    /// is its read half — [`AlpineError::Fetch`], [`AlpineError::Container`],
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
        base: Option<&layer::Base>,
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
        let installs = resolution::resolve(&index, &self.world, &self.excludes, &self.pins, base)?;
        Ok(Resolved {
            plan: Plan::project(self.release(), &self.architecture, &installs, &indexes),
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
    /// The layered counterpart of [`resolve`](Self::resolve): it reads the base
    /// layer's `lib/apk/db/installed` database and `/etc/apk/world`, then
    /// resolves the configured [`include`](AlpineBuilder::include)s over the
    /// base as `apk add` would over that root, returning the [`Plan`] of only
    /// the packages the increment adds. Requires a
    /// [`base_layer`](AlpineBuilder::base_layer).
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
    /// no base layer is set, the base is not a provisioned Alpine root of this
    /// architecture, or a plan names a package it carries.
    pub fn resolve_layer(&mut self) -> Result<Plan, AlpineError> {
        self.observe(&mut Silent).resolve_layer()
    }

    /// Reads the configured base layer, refusing a provisioner that has none.
    ///
    /// `entry` names the method that needs one, so the refusal says which call
    /// was made rather than only that something was missing.
    fn read_base_layer(&self, entry: &str) -> Result<layer::Base, AlpineError> {
        let Some(base) = self.base_layer.as_deref() else {
            return Err(AlpineError::config(format!(
                "{entry} stages over a base root, and none was set with \
                     AlpineBuilder::base_layer",
            )));
        };
        layer::Base::read(base, &self.architecture)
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

    /// Stages this provisioner's packages as an increment over the base layer,
    /// installing only what the base does not carry into a disposable overlay
    /// `upper`.
    ///
    /// Requires a [`base_layer`](AlpineBuilder::base_layer). It resolves the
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
    /// leaves it in place, holding whatever the call wrote into it. The package
    /// cache goes with the call either way, unless the builder named a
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
    /// leaves a directory a root already holds.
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
    /// unmet host precondition, a base that is not a provisioned Alpine root, or
    /// no base layer set.
    pub fn stage_layer(&mut self, upper: impl AsRef<Path>) -> Result<BuildLayer, ProvisionError> {
        self.observe(&mut Silent).stage_layer(upper)
    }

    /// The body of [`stage_layer`](Self::stage_layer), reporting to `observer`.
    ///
    /// One body for the two public entry points -- the unobserved one above and
    /// [`Observed::stage_layer`] -- rather than a body on each.
    fn stage_layer_reporting(
        &mut self,
        upper: &Path,
        observer: &mut dyn AlpineObserver,
    ) -> Result<BuildLayer, ProvisionError> {
        // The same fail-early posture the full bootstrap takes, and then the
        // base itself: reading it refuses a tree that is not a provisioned root
        // before anything is created or downloaded.
        preflight(self).map_err(ProvisionError::from)?;
        let base = self
            .read_base_layer("stage_layer")
            .map_err(ProvisionError::from)?;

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

        install(self, upper, Some(&base), observer)?;
        Ok(staging.finish())
    }
}

/// Builder for an [`Alpine`] provisioner.
///
/// The setters configure the primary repository — its mirrors, components and
/// keys — and [`repository`](Self::repository) adds further ones after it.
pub struct AlpineBuilder {
    release: String,
    architecture: Option<String>,
    mirror: Option<String>,
    fallbacks: Vec<String>,
    /// `None` where the caller never named any, which is what the default
    /// applies to; an empty list they named is the componentless layout.
    components: Option<Vec<String>>,
    keys: Option<KeySet>,
    includes: Vec<String>,
    excludes: Vec<String>,
    pin: Option<Plan>,
    plan: Option<Plan>,
    extract_only: bool,
    identity_map: IdentityMap,
    id_mapper: Option<Arc<dyn IdMapper>>,
    cache_dir: Option<PathBuf>,
    overlay: Option<PathBuf>,
    source_date_epoch: Option<i64>,
    base_layer: Option<PathBuf>,
    repositories: Vec<Repository>,
    fetcher: Option<Box<dyn Fetch>>,
}

impl fmt::Debug for AlpineBuilder {
    /// Renders every setting made so far, naming the keys rather than holding
    /// them, and the transport and the identity-map delegate by their
    /// presence, as [`Alpine`]'s own rendering does.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlpineBuilder")
            .field("release", &self.release)
            .field("architecture", &self.architecture)
            .field("mirror", &self.mirror)
            .field("fallbacks", &self.fallbacks)
            .field("components", &self.components)
            .field("keys", &self.keys)
            .field("includes", &self.includes)
            .field("excludes", &self.excludes)
            .field("pin", &self.pin)
            .field("plan", &self.plan)
            .field("extract_only", &self.extract_only)
            .field("identity_map", &self.identity_map)
            .field(
                "id_mapper",
                &self.id_mapper.as_ref().map(|_| Delegate("dyn IdMapper")),
            )
            .field("cache_dir", &self.cache_dir)
            .field("overlay", &self.overlay)
            .field("source_date_epoch", &self.source_date_epoch)
            .field("base_layer", &self.base_layer)
            .field("repositories", &self.repositories)
            .field(
                "fetcher",
                &self.fetcher.as_ref().map(|_| Delegate("dyn Fetch")),
            )
            .finish()
    }
}

impl AlpineBuilder {
    /// Sets the architecture to bootstrap. The default is
    /// [`host_architecture`].
    pub fn architecture(mut self, architecture: impl Into<String>) -> Self {
        self.architecture = Some(architecture.into());
        self
    }

    /// Sets the primary repository's mirror URL, the archive root rather than
    /// the release directory. The default is Alpine's content-delivery front
    /// end.
    pub fn mirror(mut self, url: impl Into<String>) -> Self {
        self.mirror = Some(url.into());
        self
    }

    /// Adds a backstop mirror for the primary repository, tried in order after
    /// it when a fetch reports the resource missing or fails at the transport.
    ///
    /// It backs the packages as well as the index, so a package rebuilt to a
    /// higher `-r` — which removes its predecessor from a live mirror — is
    /// served by the backstop for as long as a plan naming the predecessor is
    /// still being installed.
    pub fn mirror_fallback(mut self, url: impl Into<String>) -> Self {
        self.fallbacks.push(url.into());
        self
    }

    /// Sets the primary repository's components. The default is `main`.
    ///
    /// An empty list is not the default but the other layout: a repository with
    /// no components is addressed as `<release>/<architecture>`, which is what
    /// postmarketOS publishes.
    pub fn components<I, S>(mut self, components: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.components = Some(components.into_iter().map(Into::into).collect());
        self
    }

    /// Verifies the primary repository against `keys` instead of the bundled
    /// Alpine keys for the architecture being bootstrapped.
    ///
    /// The route for a repository of the caller's own is usually to extend the
    /// bundle rather than replace it: [`KeySet::alpine`] then
    /// [`KeySet::insert`].
    pub fn keys(mut self, keys: KeySet) -> Self {
        self.keys = Some(keys);
        self
    }

    /// Adds packages to install, which is the whole seed of a resolution.
    ///
    /// apk publishes no priority field and no essential flag, so nothing is
    /// installed that was not named here or required by something that was.
    /// `alpine-base` is the conventional minimal set and is an ordinary package;
    /// name it to get it.
    ///
    /// This is the set written to `/etc/apk/world` in the finished rootfs — what
    /// the root asked for, as against the closure it resolved to. It is a set:
    /// the order packages are named in changes neither the closure nor the
    /// file, which lists them sorted, as `apk` writes it.
    ///
    /// # Errors
    ///
    /// A name carrying a version operator is refused at [`build`](Self::build)
    /// with [`AlpineError::Config`]: holding a resolution to a version is what
    /// [`pin`](Self::pin) is for.
    ///
    /// So is a name carrying an apk repository tag, such as `busybox@edge`. A
    /// [`Repository`] carries no tag, and every name resolves against every
    /// configured repository. And so is anything else that is not a package
    /// name as apk reads one, such as `!busybox`, which apk reads as a conflict:
    /// [`exclude`](Self::exclude) is how a package is kept out.
    pub fn include<I, S>(mut self, packages: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.includes.extend(packages.into_iter().map(Into::into));
        self
    }

    /// Excludes packages from the resolved install closure.
    ///
    /// An excluded package is never selected: its records are withheld from the
    /// resolution, so a dependency on a name several packages provide resolves
    /// through one of the others. apk has no alternative groups, so a dependency
    /// that only an excluded package could have satisfied fails the resolution,
    /// naming the excluded packages that would have answered it, rather than
    /// producing a broken closure. So does excluding a package that is also an
    /// [`include`](Self::include).
    pub fn exclude<I, S>(mut self, packages: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.excludes.extend(packages.into_iter().map(Into::into));
        self
    }

    /// Holds a resolution to the versions a previously resolved [`Plan`]
    /// recorded, resolving everything the plan does not name.
    ///
    /// The resolution runs as it always does — every index fetched and verified,
    /// the closure computed over what the repositories offer now — and each
    /// package the pin names is offered at the pinned version, and with the
    /// pinned control segment, alone. Everything else, including a package added
    /// to the closure since and a dependency the pinned version pulls in,
    /// resolves normally.
    ///
    /// A pin withholds records rather than requesting packages: every route to
    /// a pinned name — a dependency, a provided name, and an `install_if`
    /// condition alike — reaches the pinned package or nothing, and a package
    /// the pin names that the resolution does not select stays out. A name a
    /// [`base_layer`](Self::base_layer) carries keeps the base's version, since
    /// a layered build never changes its base.
    ///
    /// # The trust model does not change
    ///
    /// Nothing here leaves the repository signature chain: every control
    /// identity is still read from an index whose own signature was verified.
    /// The pin narrows which version is selected; it never becomes the authority
    /// for what the bytes are. Where two repositories offer the pinned version,
    /// the one recording the pinned control identity is selected, wherever it
    /// sits in the order. A pin whose control identity no repository records
    /// for that version is refused rather than preferred, which is how one
    /// version published twice over different bytes is caught.
    ///
    /// # Errors
    ///
    /// [`build`](Self::build) refuses a pin with [`AlpineError::Config`] when it
    /// names one package twice — a pin is keyed by name, so two entries state
    /// two versions to hold it at — when it resolves another architecture, or
    /// when an entry states a version this grammar cannot compare.
    ///
    /// A pin the repositories cannot supply fails the resolution with
    /// [`AlpineError::Pin`], naming every package at once — the repositories
    /// have published past the pinned version, dropped the package, or record a
    /// different control segment for it. Alpine keeps one version of each
    /// package per release, so a pin outlives a publication only where the
    /// caller keeps a mirror that does. So does a dependency the pinned version
    /// does not meet where a version the pin withholds would, naming the
    /// requirement.
    pub fn pin(mut self, pin: Plan) -> Self {
        self.pin = Some(pin);
        self
    }

    /// Installs the packages a previously resolved [`Plan`] names, resolving
    /// nothing.
    ///
    /// No index is fetched and no closure is computed: the plan *is* the
    /// resolution, and that omission is the whole of what it saves. Each package
    /// is still fetched from the index directory the plan records, and each is
    /// still bound to that plan by the control identity recomputed over what
    /// arrives, so the trust chain is the plan's rather than a fresh
    /// repository's.
    ///
    /// [`pin`](Self::pin) is the other half of the same pair and answers a
    /// different question: a pin holds a *resolution* to recorded versions while
    /// still computing one, and so still needs the repositories to agree.
    ///
    /// Alongside a [`base_layer`](Self::base_layer) a plan is the increment
    /// rather than the whole root: what [`Alpine::stage_layer`] installs over the
    /// base and [`Alpine::resolve_layer`] reports, as a plan without one is what
    /// a bootstrap installs and [`Alpine::resolve`] reports.
    ///
    /// # Errors
    ///
    /// [`build`](Self::build) refuses a plan the configuration cannot install,
    /// with [`AlpineError::Config`]: one resolved for another architecture; one
    /// naming an index it does not itself carry, or more indexes than the
    /// configured repositories publish, or an index whose release and component
    /// are not what the repository in that slot publishes; and one stating a
    /// package no index for its architecture could publish: by a name or a
    /// version outside the format, with a malformed control identity, or for
    /// an architecture other than the plan's or `noarch`; and one naming a
    /// package twice, which a root cannot hold. It also refuses the
    /// combinations that would silently drop half of what was asked for —
    /// [`include`](Self::include), [`exclude`](Self::exclude) and
    /// [`pin`](Self::pin) all describe a resolution, and a plan is one already.
    pub fn plan(mut self, plan: Plan) -> Self {
        self.plan = Some(plan);
        self
    }

    /// Lays the packages' files out and runs nothing.
    ///
    /// No script runs and no trigger fires, so the tree is what the packages
    /// ship and nothing a script would have derived from it: no `busybox` applet
    /// links, no accounts a `.pre-install` would have added. Because nothing
    /// executes, this serves an architecture the host cannot run. With no
    /// accounts to name them by, the entries a package states another owner for
    /// stay root's, as under the single-identity map; see
    /// [`identity_map`](Self::identity_map).
    ///
    /// # This still registers what it installed
    ///
    /// Unlike the Debian layer's extract-only, which leaves an empty `dpkg`
    /// database because registering a package there *means running `dpkg`*, this
    /// writes the full `/lib/apk/db` and `/etc/apk` state. An apk installed
    /// record is a file format rather than a program's output, so registration
    /// costs nothing and needs nothing executed — and a root that knows what it
    /// holds is worth more than one that does not.
    pub fn extract_only(mut self, extract_only: bool) -> Self {
        self.extract_only = extract_only;
        self
    }

    /// Builds the root under `map` rather than under the default
    /// single-identity map: the install scripts run under it, and the entries
    /// a package states another owner for are given that owner through it.
    ///
    /// Under the single-identity map only root exists, so every entry of the
    /// finished root is owned by root, and the installed database records
    /// that. Most of Alpine is root-owned throughout — every entry of every
    /// package in the `alpine-base` closure is — so for most roots that is no
    /// change at all. What it flattens is two things. `alpine-baselayout`'s
    /// `.post-install` assigns `/etc/shadow` to the `shadow` group, which fails
    /// there as it fails under `apk` in the same situation, and Alpine's scripts
    /// tolerate it. And a package's own non-root entries, such as
    /// `dbus-daemon-launch-helper`, which is `root:messagebus` and setuid, land
    /// as root.
    ///
    /// Under a range map such as [`IdentityMap::Subordinate`] the system ids
    /// exist. The scripts' calls succeed, and each entry a package states
    /// another owner for is given it as `apk` gives it: by the names its
    /// archive records, looked up in the root's own `/etc/passwd` and
    /// `/etc/group` once the package's `.pre-install` has created the accounts,
    /// and by the archive's ids where the root has no such names. The installed
    /// database records the ids given. An id the map does not hold fails the
    /// bootstrap with [`AlpineError::Ownership`] rather than flattening the
    /// entry.
    ///
    /// [`extract_only`](Self::extract_only) runs no `.pre-install`, so it gives
    /// no owner under either map.
    pub fn identity_map(mut self, map: IdentityMap) -> Self {
        self.identity_map = map;
        self
    }

    /// Supplies the delegate that establishes a range
    /// [`identity_map`](Self::identity_map), replacing the bundled fallback
    /// chain, as [`CageBuilder::id_mapper`] does for one sandbox.
    ///
    /// Every cage an install script runs in is launched through it, and so is
    /// the removal of a [`stage_layer`](Alpine::stage_layer) increment. The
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

    /// Keeps downloaded packages in `dir` across runs.
    ///
    /// Without one, packages are downloaded into a directory beside the rootfs
    /// being built and removed with it, so a repeated bootstrap re-downloads
    /// everything. A cache directory is the caller's: this layer only ever adds
    /// to it. An entry is named for the package's control identity as well as
    /// its file name, so packages that share a file name and differ in
    /// architecture or content, such as one architecture's build and another's
    /// or a postmarketOS republish of an Alpine package, are kept side by side
    /// rather than replacing each other. The one entry a download replaces is
    /// one at that name that does not read back as the package.
    ///
    /// An entry is used only when it reads back as the package the plan names —
    /// its control identity matches, and its file tree digests to what its own
    /// metadata says — so a truncated or substituted entry is downloaded again
    /// rather than trusted. Its own signature is read and not verified, as for a
    /// fresh download: the control identity already fixes the bytes it covers.
    pub fn cache_dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.cache_dir = Some(dir.as_ref().to_path_buf());
        self
    }

    /// Copies the tree at `source` over the unpacked packages before their
    /// scripts run.
    ///
    /// The window is the one that matters: after every package's files are down,
    /// so this overwrites what they shipped, and before any script runs, so a
    /// script reads the injected values. A configuration file placed here is the
    /// one `busybox`'s applet install or a `.post-install` sees.
    ///
    /// It is laid under [`extract_only`](Self::extract_only) too. The tree is
    /// still assembled there; what does not happen is the scripts that would
    /// have read it.
    pub fn pre_configure_overlay(mut self, source: impl AsRef<Path>) -> Self {
        self.overlay = Some(source.as_ref().to_path_buf());
        self
    }

    /// Dates what the install scripts write by `epoch`, in Unix seconds, rather
    /// than by the clock.
    ///
    /// Every script is given `SOURCE_DATE_EPOCH`, for the tools that read it.
    /// The ones a bootstrap reaches create accounts, and busybox's `adduser`,
    /// which Alpine's scripts call, is not among them: it records the day it
    /// ran as each new account's last password change in `/etc/shadow`, and in
    /// the previous version of the file it leaves beside it. So once the
    /// scripts have run, every such day the run wrote is rewritten as the
    /// epoch's. The days a package shipped are kept. Without an epoch, one plan
    /// installed on two different days gives two different roots.
    ///
    /// An epoch in the first day of 1970 records no day at all, which disables
    /// password aging for those accounts. `/etc/shadow` reads a last change on
    /// day zero as a demand for a new password at the next login, so
    /// shadow-utils' `useradd` writes the same empty field for that epoch.
    ///
    /// The value is a plain timestamp, so a pipeline that pins a build date
    /// passes the same number here and to
    /// [`Export::clamp_mtime`](crate::provision::Export::clamp_mtime), and a
    /// byte-reproducible archive takes both. A layered build dates the accounts
    /// its increment creates as a full bootstrap does, and
    /// [`extract_only`](Self::extract_only) runs no script and ignores it.
    ///
    /// # Refused values
    ///
    /// A negative epoch is refused at [`build`](Self::build) with
    /// [`AlpineError::Config`]: `/etc/shadow` counts days from 1970 and has no
    /// way to record one before it.
    pub fn source_date_epoch(mut self, epoch: i64) -> Self {
        self.source_date_epoch = Some(epoch);
        self
    }

    /// Stages over the provisioned root at `base` rather than bootstrapping a
    /// whole one.
    ///
    /// This turns the [`Alpine`] into a layered provisioner:
    /// [`Alpine::stage_layer`] resolves only what `base` does not already carry
    /// and installs that increment into a disposable overlay upper, and
    /// [`Alpine::resolve_layer`] reports the increment without installing it.
    ///
    /// `base` is a root this crate or `apk` provisioned — it is read for its
    /// `lib/apk/db/installed` database, and refused if it holds none. Unlike the
    /// Debian layer, an [`extract_only`](Self::extract_only) base is a usable
    /// one: an apk registration is a file format rather than a program's output,
    /// so a root laid out without running anything still records exactly what it
    /// holds.
    ///
    /// An [`Alpine`] built with a base layer is used through `stage_layer` or
    /// `resolve_layer`, and never as a whole-root provisioner: a bootstrap
    /// through [`ensure`](super::ensure) and [`Alpine::resolve`] each refuse it
    /// with [`AlpineError::Config`], rather than treat the increment as a whole
    /// root.
    pub fn base_layer(mut self, base: impl AsRef<Path>) -> Self {
        self.base_layer = Some(base.as_ref().to_path_buf());
        self
    }

    /// Adds a repository after the primary, and after any added before it.
    ///
    /// Order is meaning, as it is in `/etc/apk/repositories`: where two
    /// candidates rank equal, such as two builds of one version, apk installs
    /// the one the repository configured first offers, and so does a
    /// resolution here. A later version wins wherever it comes from. A
    /// repository whose packages are to win a tie, as postmarketOS's are
    /// meant to over Alpine's, is configured first: as the primary, with
    /// Alpine's repository added after it.
    pub fn repository(mut self, repository: Repository) -> Self {
        self.repositories.push(repository);
        self
    }

    /// Fetches through `fetcher` rather than through the built-in transport.
    ///
    /// The built-in [`HttpFetch`] speaks `http://` and `file://`. Every archive
    /// this layer is written against serves plain HTTP, so a caller needs this
    /// for a mirror behind TLS, behind a proxy, or on a transport of their own.
    ///
    /// The transport is taken by value and kept for the provisioner's whole
    /// life; [`Fetch`] says why.
    pub fn fetcher(mut self, fetcher: impl Fetch + 'static) -> Self {
        self.fetcher = Some(Box::new(fetcher));
        self
    }

    /// Validates the configuration and freezes it into an [`Alpine`].
    ///
    /// # Errors
    ///
    /// Returns [`AlpineError::Config`] when the architecture is not one a
    /// repository can be addressed by, when the bundle holds no keys for it and
    /// none were given, when a mirror URL carries whitespace or a control
    /// character, when the primary repository's release or a component is
    /// not addressable, when a [`plan`](Self::plan) does not describe
    /// something this configuration could install, or when the
    /// [`source_date_epoch`](Self::source_date_epoch) is negative.
    pub fn build(self) -> Result<Alpine, AlpineError> {
        settings::check_source_date_epoch(self.source_date_epoch).map_err(AlpineError::config)?;
        let stated = self.plan.as_ref().or(self.pin.as_ref());
        let architecture = settings::settle_architecture(
            self.architecture.as_deref(),
            stated.map(|plan| plan.architecture.as_str()),
            host_architecture,
        )
        .map_err(AlpineError::config)?;

        let keys = match self.keys {
            Some(keys) => keys,
            None => KeySet::alpine(&architecture)?,
        };
        let mirrors = compose_mirrors(
            self.mirror.unwrap_or_else(|| DEFAULT_MIRROR.to_string()),
            self.fallbacks,
        )
        .map_err(AlpineError::config)?;
        let components = self.components.unwrap_or_else(|| vec!["main".to_string()]);

        for name in self.includes.iter().chain(&self.excludes) {
            // Before the version operators, so `foo@edge>=1` is reported for
            // the tag, which is the part with no remedy here.
            if name.contains('@') {
                return Err(AlpineError::config(format!(
                    "{name:?} names a repository tag, and the repositories configured here \
                         carry none; a name resolves against every configured repository",
                )));
            }
            if name.contains(['<', '>', '=', '~']) {
                return Err(AlpineError::config(format!(
                    "{name:?} names a package and a version, and include() and exclude() \
                         name packages; hold a resolution to a version with pin() instead",
                )));
            }
            // apk reads a leading `!` as a conflict, and a request is not where
            // this layer states one: exclude() withholds a package instead.
            let entry = DIALECT.dependency(name);
            if !entry.is_ok_and(|entry| !entry.is_conflict() && entry.name() == name) {
                return Err(AlpineError::config(format!(
                    "{name:?} is not a package name, which is what include() and exclude() name",
                )));
            }
        }

        let mut repositories = Vec::with_capacity(1 + self.repositories.len());
        repositories.push(Repository::primary(
            self.release,
            mirrors,
            components,
            keys,
        )?);
        repositories.extend(self.repositories);

        if let Some(plan) = &self.plan {
            validate_plan(
                plan,
                &architecture,
                &index_slots(&repositories, &architecture),
                self.pin.is_some(),
                &self.includes,
                &self.excludes,
            )?;
        }
        if let Some(pin) = &self.pin {
            validate_pin(pin, &architecture)?;
        }
        let mut world = self.includes;
        world.sort();
        world.dedup();

        Ok(Alpine {
            architecture,
            repositories,
            world,
            excludes: self.excludes,
            pins: match &self.pin {
                Some(plan) => Pins::of(plan)?,
                None => Pins::none(),
            },
            plan: self.plan,
            extract_only: self.extract_only,
            identity_map: self.identity_map,
            id_mapper: self.id_mapper,
            cache_dir: self.cache_dir,
            overlay: self.overlay,
            source_date_epoch: self.source_date_epoch,
            base_layer: self.base_layer,
            fetcher: self
                .fetcher
                .unwrap_or_else(|| Box::new(HttpFetch::new()) as Box<dyn Fetch>),
        })
    }
}

/// One slot of the index walk: which repository publishes it, and what it
/// publishes there.
struct IndexSlot<'a> {
    /// Which of the configured repositories serves it, as an index into them.
    origin: usize,
    /// The release, as that repository requested it.
    release: &'a str,
    /// The component published there, or `None` for a repository that publishes
    /// none — the `<release>/<architecture>` layout.
    component: Option<&'a str>,
}

/// The index slots a configuration publishes, in the order they are read.
///
/// The slots are the walk [`Alpine::read_indexes`] makes — every repository, and
/// within it every component it publishes — so slot *i* of a plan is the one
/// described at *i* here. The correspondence is positional, which is what
/// [`validate_plan`] holds a caller-supplied plan to and what lets a package
/// reach the mirror list it is fetched over.
fn index_slots<'a>(repositories: &'a [Repository], architecture: &str) -> Vec<IndexSlot<'a>> {
    let mut slots = Vec::new();
    for (origin, repository) in repositories.iter().enumerate() {
        for (component, _) in repository.indexes(architecture) {
            slots.push(IndexSlot {
                origin,
                release: repository.release(),
                component,
            });
        }
    }
    slots
}

/// What must hold of a [`Plan`] used as a pin.
///
/// A pin is read as constraints rather than as a manifest, so it needs less of
/// the plan than [`validate_plan`] does: no index is consulted and nothing is
/// fetched by name. What it does need is that every entry states a version this
/// grammar can compare, because a version it cannot parse compares equal to
/// nothing and would be reported as a repository that had published past the pin
/// rather than as the malformed entry it is.
///
/// A refusal quotes the architecture the pin states, as [`validate_plan`] quotes
/// a plan's.
fn validate_pin(pin: &Plan, architecture: &str) -> Result<(), AlpineError> {
    let contradiction = |reason: String| Err(AlpineError::config(reason));
    if pin.architecture != architecture {
        return contradiction(format!(
            "the pin resolves architecture {:?} but the bootstrap is configured for \
             {architecture}",
            pin.architecture,
        ));
    }
    for package in &pin.packages {
        if let Some(reason) = package.unaddressable() {
            return contradiction(reason);
        }
    }
    Ok(())
}

/// What must hold of a caller-supplied [`Plan`] before a bootstrap is built from
/// it.
///
/// A plan reaches a bootstrap without having been resolved by it, so nothing the
/// resolution guarantees can be assumed: not that the packages are the
/// configuration's architecture, not that their names are ones a repository
/// could publish, and not that the indexes they name are ones the configuration
/// walks. Every one of those is cheaper to refuse here, where the configuration
/// is frozen, than partway through a download — which is where each of them
/// would otherwise surface.
///
/// The counterpart of the Debian layer's `validate_plan`, and it answers the
/// same questions in the same order.
///
/// A refusal quotes the architecture, the release and the component the plan
/// states with `{:?}`: a document is a file the caller may have taken from
/// elsewhere, and nothing holds its header or its index stanzas to an alphabet.
/// The configured architecture, releases and components have passed
/// [`coordinate::check`](crate::provision::coordinate::check), and are named bare. A package is named bare once
/// [`PlannedPackage::unaddressable`] has admitted its name, which is the first
/// thing asked of it.
fn validate_plan(
    plan: &Plan,
    architecture: &str,
    slots: &[IndexSlot<'_>],
    pin_set: bool,
    includes: &[String],
    excludes: &[String],
) -> Result<(), AlpineError> {
    let contradiction = |reason: String| Err(AlpineError::config(reason));
    settings::plan_with_selection(includes, excludes).map_err(AlpineError::config)?;
    if pin_set {
        return contradiction(
            "plan() installs a resolved plan instead of resolving, so there is no resolution for \
             pin() to hold to versions; drop one of the two"
                .to_string(),
        );
    }
    settings::plan_architecture(&plan.architecture, architecture).map_err(AlpineError::config)?;
    // Each package names the index it came from, and a bootstrap fetches it
    // through the repository that serves that index, so a plan resolved against
    // more indexes than the configuration publishes has packages with no mirror
    // to walk.
    if plan.indexes.len() > slots.len() {
        return contradiction(format!(
            "the plan resolved against {} indexes but the configured repositories publish {}, so \
             some of its packages name no mirror",
            plan.indexes.len(),
            slots.len(),
        ));
    }
    // The correspondence is positional, and a package's URL is composed from the
    // configured mirror and the plan's own release and component. Two
    // configurations that publish the same number of indexes in a different
    // order therefore compose URLs no mirror serves, and the walk that follows
    // would blame every mirror for a directory none of them was ever asked to
    // publish. The mirrors themselves are deliberately not compared: a plan
    // carried to a different configuration fetches from that configuration's
    // mirrors, which is what makes it portable.
    for (at, (index, slot)) in plan.indexes.iter().zip(slots).enumerate() {
        let describe = |release: &str, component: Option<&str>| match component {
            Some(component) => format!("{release}/{component}"),
            None => release.to_string(),
        };
        if index.release != slot.release || index.component.as_deref() != slot.component {
            return contradiction(format!(
                "the plan's index {at} is {:?} and the configured repository publishes {} there, \
                 so its packages would be fetched from a directory that repository does not serve",
                describe(&index.release, index.component.as_deref()),
                describe(slot.release, slot.component),
            ));
        }
    }
    for package in &plan.packages {
        // A document is held to this as it is read; a `Plan` is public and
        // `Clone`, so one taken from `resolve()` and edited reaches here having
        // passed nothing. First, because it is what admits the name the
        // refusal below names.
        if let Some(reason) = package
            .unaddressable()
            .or_else(|| package.foreign_to(&plan.architecture))
        {
            return contradiction(reason);
        }
        if package.index >= plan.indexes.len() {
            return contradiction(format!(
                "the plan's package {} names index {} but the plan records {}, so it names no \
                 mirror",
                package.name,
                package.index,
                plan.indexes.len(),
            ));
        }
    }
    // Installed twice, a package would be recorded twice and its scripts run
    // twice, into a root that can only hold it once.
    if let Some((first, again)) = settings::named_twice(&plan.packages, |package| &package.name) {
        return contradiction(settings::plan_names_twice(
            &again.name,
            &first.version,
            &again.version,
        ));
    }
    Ok(())
}

/// Fetches, verifies and parses one repository index.
///
/// `path` is mirror-relative, and the index comes from the first mirror that
/// serves it ([`fetch_first`]). A mirror that serves something that does not
/// verify is fatal rather than a reason to try the next, since what it served
/// was answered for by the URL that was asked for.
fn read_index(
    fetcher: &mut dyn Fetch,
    repository: &Repository,
    component: Option<&str>,
    path: &str,
    architecture: &str,
    observer: &mut dyn AlpineObserver,
) -> Result<(Vec<Record>, ResolvedIndex), AlpineError> {
    let Fetched { mirror, url, body } = fetch_first(
        fetcher,
        &repository.mirrors,
        path,
        MAX_INDEX_FETCH,
        observer,
        || AlpineError::Cancelled,
    )?;
    let (records, signed_by, description) = parse_index(&url, &body, repository, architecture)?;
    Ok((
        records,
        ResolvedIndex {
            mirror: mirror.to_string(),
            release: repository.release().to_string(),
            component: component.map(str::to_string),
            // Over the container as it arrived, signature segment included, so
            // the value names the exact bytes whose signature was checked.
            sha256: Digest::of(Algorithm::Sha256, &body),
            signed_by,
            description,
            // A record built from a live resolution has no document behind it,
            // so there is nothing to carry. Qualified: this module's own
            // `Carried` is the installed database's, a different question with
            // the same name.
            carried: super::document::Carried::new(),
        },
    ))
}

/// Verifies an index container, holds it to the release and the architecture
/// it was fetched as, and reads the records it carries.
///
/// `url` names where it came from, for the errors.
fn parse_index(
    url: &str,
    bytes: &[u8],
    repository: &Repository,
    architecture: &str,
) -> Result<(Vec<Record>, String, Option<String>), AlpineError> {
    let mut segments = apk::Segments::new(bytes);
    // An index is the trust root: nothing above it vouches for it, so its own
    // signature is what is verified, against this repository's keys and no
    // other's.
    let metadata = apk::read_metadata(
        url,
        &mut segments,
        apk::Anchor::Signature(&repository.keys),
        MAX_INDEX_RECORDS,
    )?;
    // Nothing in an index follows its records, and a trailing segment is
    // covered by no digest the format defines, so it is a refusal rather than a
    // curiosity.
    if !segments
        .at_end()
        .map_err(|err| AlpineError::unreadable(url, "its end is unreadable", err))?
    {
        return Err(AlpineError::container(
            url,
            "a segment follows its records, which nothing signed accounts for",
        ));
    }
    let records = metadata
        .member("APKINDEX")
        .ok_or_else(|| AlpineError::index(url, "its signed segment carries no APKINDEX member"))?;
    // Whatever the repository chose to write there: Alpine writes `git
    // describe` of the tree the index was built from, postmarketOS a timestamp,
    // and the format defines neither. Alpine's is what binds the index to the
    // release it was fetched as, since one key signs many releases; the record
    // keeps what was written, on one line.
    let description = metadata
        .member("DESCRIPTION")
        .and_then(|member| description_of(&member.data));
    release::check(
        url,
        repository.release(),
        &metadata.signed_by,
        description.as_deref(),
    )?;
    let records = index::parse(url, &records.data)?;
    if let Some(reason) = index::foreign_to(&records, architecture) {
        return Err(AlpineError::index(url, reason));
    }
    Ok((records, metadata.signed_by, description))
}

/// An index's `DESCRIPTION` member as a plan records it, or `None` where it
/// holds nothing but whitespace.
///
/// Each run of whitespace in it, a line break included, is one space, and none
/// leads or trails. A plan document's field is one line, and a member of
/// several lines would otherwise resolve and then make the plan impossible to
/// write. `apk` prints the member as it stands where it reports an index it
/// read, and records it nowhere in the root, so this is the only record of it
/// there is. No index Alpine or postmarketOS publishes describes itself in
/// more than one line; a repository of the caller's own may.
fn description_of(member: &[u8]) -> Option<String> {
    let description = String::from_utf8_lossy(member)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    (!description.is_empty()).then_some(description)
}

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
    /// [`resolve`](Observed::resolve) or an [`available`](Observed::available)
    /// stops on its way through the repositories, and a bootstrap between two
    /// packages, two scripts, or part way through a download.
    ///
    /// Returning `true` aborts with [`AlpineError::Cancelled`], which a
    /// provisioning run reports as [`ProvisionError::Cancelled`]. A run driven
    /// through [`provision::ensure`](super::ensure) then removes the staging
    /// tree, so a cancelled bootstrap leaves no destination behind.
    ///
    /// [`ProvisionError::Cancelled`]: super::ProvisionError::Cancelled
    fn cancelled(&mut self) -> bool {
        false
    }
}

layer_observer! {
    observer: AlpineObserver,
    event: AlpineEvent,
    layer: Alpine,
    field: alpine,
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
    /// request otherwise. Installing a [`plan`](AlpineBuilder::plan) reads no
    /// index and reports none.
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
    /// The closure has been resolved, carrying the plan the bootstrap will
    /// install.
    ///
    /// Emitted mid-bootstrap, once every index has been verified and before the
    /// first package is downloaded, so a consumer sees the exact manifest a
    /// [`provision::ensure`](super::ensure) installs without a separate
    /// [`Alpine::resolve`] pass.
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
        // The whole-root closure would answer a question a provisioner with a
        // base layer never asks -- hundreds of packages the base already
        // carries -- and read as the plan it would install.
        super::preflight::whole_root_preflight(
            self.alpine.base_layer.is_some(),
            "Alpine::resolve",
            "Alpine::resolve_layer",
        )
        .map_err(AlpineError::config)?;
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
    pub fn resolve_layer(&mut self) -> Result<Plan, AlpineError> {
        let base = self.alpine.read_base_layer("resolve_layer")?;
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
    pub fn stage_layer(&mut self, upper: impl AsRef<Path>) -> Result<BuildLayer, ProvisionError> {
        self.alpine.stage_layer_reporting(upper.as_ref(), self.sink)
    }
}

/// One package the cache holds as the plan names it, waiting to be laid down.
///
/// What [`read_acquired`] found, without the descriptor it read: [`lay_down`]
/// opens the entry again and checks it again before it extracts anything from
/// it. A descriptor held per package from the cache pass to the extraction
/// would hold a closure's worth at once, and a closure of a thousand packages,
/// which a postmarketOS image reaches, is past the soft limit of 1024 open files
/// a process commonly starts with.
#[derive(Debug)]
struct Acquired {
    /// The plan entry it answers, which is where its name, version and
    /// architecture are checked against what arrived.
    planned: PlannedPackage,
    /// What the container says about itself, and where its file tree begins.
    package: apk::Package,
    /// The package's entry in the cache, which the extraction opens again and
    /// the errors name.
    path: PathBuf,
    /// The size the record states as `S:`: the index's, which the plan
    /// records, or the file's length where the index stated none.
    ///
    /// The index's rather than the file's because the two can differ for the
    /// one package. The signature segment is covered by no digest, so a mirror
    /// can serve another signature over the same control and data segments,
    /// and the package still answers the plan. Recording the index's, a root
    /// built twice from one plan records one size whichever mirror served it.
    size: u64,
}

/// What must hold before anything is downloaded.
///
/// An unavailable identity map, an unrunnable architecture, or a host that
/// cannot install the network filter the scripts' sandboxes carry is a
/// configuration problem, and each is cheaper to report now than after a
/// closure has been fetched. None applies to an extract-only run, which
/// executes nothing, so such a run reaches none of this.
///
/// A caller-supplied plan is not checked here: it is checked by
/// [`validate_plan`] at `build()`, where the configuration is frozen and where
/// the refusal reaches a caller who never provisions at all.
fn preflight(alpine: &Alpine) -> Result<(), AlpineError> {
    if alpine.extract_only {
        return Ok(());
    }
    preflight_foreign(&host_architecture(), &alpine.architecture)?;
    super::preflight::sandbox_preflight(&alpine.identity_map, alpine.id_mapper.as_ref())
        .map_err(AlpineError::config)
}

/// The whole bootstrap: preflight, then install into the staging tree.
fn bootstrap_release(
    alpine: &mut Alpine,
    staging: &Path,
    observer: &mut dyn AlpineObserver,
) -> Result<(), ProvisionError> {
    super::preflight::whole_root_preflight(
        alpine.base_layer.is_some(),
        "provision::ensure",
        "Alpine::stage_layer",
    )
    .map_err(|reason| ProvisionError::from(AlpineError::config(reason)))?;
    preflight(alpine).map_err(ProvisionError::from)?;
    install(alpine, staging, None, observer)
}

/// Resolve or read the plan, fetch and verify every package, lay the closure
/// down, and configure it.
///
/// `into` is the tree being written — a whole root for a bootstrap, the overlay
/// upper for a layered build — and `base` is the provisioned root beneath it
/// where there is one. One body serves both so that a layered build differs from
/// a bootstrap in what it resolves against and where its scripts are rooted, and
/// in nothing else.
fn install(
    alpine: &mut Alpine,
    into: &Path,
    base: Option<&layer::Base>,
    observer: &mut dyn AlpineObserver,
) -> Result<(), ProvisionError> {
    // A plan is the resolution: no index is fetched, which is the whole of what
    // installing from one saves. It is reported as it stands rather than
    // re-projected, so an observer sees the same event either way. A resolution
    // also says the order apk installs its packages in; a plan is ordered once
    // its packages are in hand.
    let (plan, resolved_order) = match alpine.plan.clone() {
        Some(plan) => (plan, None),
        None => {
            let resolved = alpine
                .resolve_over(base, observer)
                .map_err(ProvisionError::from)?;
            (resolved.plan, Some(resolved.order))
        }
    };
    observer.progress(AlpineEvent::Resolved { plan: &plan });

    // The state the finished root carries. The base's own is carried forward
    // rather than replaced: these files shadow the base's copies through the
    // overlay, so each has to describe the merged root.
    //
    // An increment with nothing in it takes every step below over no package.
    // It downloads nothing and runs nothing, and what a caller reads back from
    // the merged view — the state, the pre-configure overlay, the mode of the
    // root itself — does not depend on whether the base happened to carry
    // everything that was asked for.
    //
    // A plan names every package rather than the seeds a resolution closed over,
    // and `plan()` forbids `include()` — so the configured world is empty and
    // the plan's own names are what the root wants. Written as world, they pin
    // the closure for a later `apk`: an empty file says nothing is wanted, which
    // is what `apk fix` acts on.
    let wanted: Vec<Vec<u8>> = match &alpine.plan {
        Some(plan) => plan
            .packages
            .iter()
            .map(|p| p.name.clone().into_bytes())
            .collect(),
        None => alpine
            .world
            .iter()
            .map(|name| name.clone().into_bytes())
            .collect(),
    };
    // Sorted as `apk` writes it, so the merged root's file is one list rather
    // than the base's followed by the increment's.
    let mut world = joined(base.map_or(&[], layer::Base::world), wanted);
    world.sort();
    let sources = joined(
        base.map_or(&[], layer::Base::repositories),
        alpine
            .repositories
            .iter()
            .flat_map(super::alpine::Repository::sources),
    );
    let beneath = base
        .map(|base| {
            Rooted::open(base.path()).map_err(AlpineError::at("opening the base", base.path()))
        })
        .transpose()
        .map_err(ProvisionError::from)?;
    // What a directory the host side carries up from the base is re-owned
    // through: the map the install scripts run under.
    let ownership = Ownership::new(&alpine.identity_map, alpine.id_mapper.as_ref());
    let state = bootstrap::State {
        world: &world,
        architecture: &alpine.architecture,
        sources: &sources,
        repositories: &alpine.repositories,
        beneath: beneath.as_ref(),
        ownership: &ownership,
    };

    if let Some(base) = base {
        refuse_carried(&plan, base).map_err(ProvisionError::from)?;
    }

    // The cache disposes of itself when this frame ends, on the failure paths
    // below as on the success path.
    let cache = PackageCache::beside(into, alpine.cache_dir.as_deref(), APK_CACHE)?;
    let acquired = acquire(
        &mut *alpine.fetcher,
        &plan,
        &alpine.repositories,
        &alpine.architecture,
        cache.path(),
        observer,
    )?;

    let order = match &resolved_order {
        Some(names) => resolved_order_of(&acquired, names),
        None => install_order(&acquired).map_err(ProvisionError::from)?,
    };
    let carried = base.map(layer::Base::carried).unwrap_or_default();
    let (mut database, subjects) = lay_down(
        into,
        base.map(|base| (base.path(), ownership.clone())),
        carried,
        &acquired,
        &alpine.architecture,
        &order,
        observer,
    )?;

    // After every package's files are down, so this overwrites what they
    // shipped, and before any script runs, so a script reads what was injected.
    if let Some(overlay) = &alpine.overlay {
        super::extract::overlay_tree(into, overlay, base.map(|base| (base.path(), &ownership)))?;
    }

    if alpine.extract_only {
        // Registration is a file format here rather than a program's output, so
        // an extract-only root still knows what it holds.
        return bootstrap::register(into, &database, &state).map_err(ProvisionError::from);
    }
    // A base's own trigger-watching packages fire for the directories this
    // install created, which is what `apk` does: a trigger belongs to the root
    // rather than to the transaction. Their scripts are read out of the base's
    // archive once, and each subject borrows its own.
    let archived = match base {
        Some(base) => base.trigger_scripts().map_err(ProvisionError::from)?,
        None => Vec::new(),
    };
    let watching = match base {
        Some(base) => base
            .trigger_subjects(&archived)
            .map_err(ProvisionError::from)?,
        None => Vec::new(),
    };
    bootstrap::configure(
        bootstrap::Site {
            staging: into,
            rooting: Rooting::over(base.map(layer::Base::path)),
            identity_map: &alpine.identity_map,
            id_mapper: alpine.id_mapper.as_ref(),
            source_date_epoch: alpine.source_date_epoch,
        },
        &mut database,
        &subjects,
        &watching,
        &state,
        observer,
    )
    .map_err(ProvisionError::from)
}

/// Refuses an increment that names a package the base already carries.
///
/// The resolver reports this as the upgrade it is, with the dependency that
/// forced it; a plan reaches here without having been resolved against this
/// base at all, so the check is made against the plan rather than only inside
/// the resolution.
fn refuse_carried(plan: &Plan, base: &layer::Base) -> Result<(), AlpineError> {
    let carried: Vec<&ferrata::Name> = base.records().map(Record::name).collect();
    let doubled: Vec<&str> = plan
        .packages
        .iter()
        .map(|package| package.name.as_str())
        .filter(|name| carried.iter().any(|carried| carried == name))
        .collect();
    if doubled.is_empty() {
        return Ok(());
    }
    Err(AlpineError::config(format!(
        "the increment would install {}, which the base layer already carries; an increment \
         installs over a base rather than replacing part of it",
        doubled.join(", "),
    )))
}

/// A base layer's lines and this run's, in that order and without a repeat.
///
/// The base's order is kept because `apk` reads `/etc/apk/repositories` top to
/// bottom, and a line the base already records is not written twice.
fn joined<T: Clone + PartialEq>(carried: &[T], mine: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut all = carried.to_vec();
    for one in mine {
        if !all.contains(&one) {
            all.push(one);
        }
    }
    all
}

/// Fetches every package the plan names into the cache and verifies it there.
///
/// A cached entry is used only when it reads back as the package the plan names.
/// That is a stronger check than a Debian pool's, and it has to be: an apk index
/// publishes no digest of the whole file, so what identifies a package is its
/// signature, the control identity the index recorded, and the `datahash`
/// binding its file tree — all of which this reads anyway.
///
/// The cache pass, the batch and the walk are [`cache::acquire`]'s. A download
/// is held to the same read ([`read_acquired`]) before it is published, so the
/// cache never holds a package that was not checked, and the
/// [`Acquired`] that check produced is the one the root is laid down from. Each
/// package is read once, whichever produced it.
///
/// Each package is fetched over the mirrors of the repository that serves the
/// index it came from, walked in configured order, so a package that has rotated
/// off a live mirror is served by that repository's backstop. The plan's own
/// record of which mirror served the index is provenance rather than a fetch
/// instruction; it is the configuration that says where to fetch from.
fn acquire(
    fetcher: &mut dyn Fetch,
    plan: &Plan,
    repositories: &[Repository],
    architecture: &str,
    cache: &Path,
    observer: &mut dyn AlpineObserver,
) -> Result<Vec<Acquired>, ProvisionError> {
    // Positional, and `validate_plan` has already held the plan to it, so a slot
    // a package names is one this resolves.
    let slots = index_slots(repositories, architecture);

    // Where each package is: the index it was resolved from, the mirrors of
    // the repository that publishes it, and its cache entry.
    let mut sources: Vec<(&ResolvedIndex, &[String], PathBuf)> =
        Vec::with_capacity(plan.packages.len());
    for planned in &plan.packages {
        let index = plan.indexes.get(planned.index).ok_or_else(|| {
            ProvisionError::from(AlpineError::config(format!(
                "the plan attributes {} to index {}, and records {}",
                planned.name,
                planned.index,
                plan.indexes.len(),
            )))
        })?;
        let mirrors = slots
            .get(planned.index)
            .map(|slot| repositories[slot.origin].mirrors.as_slice())
            .ok_or_else(|| {
                ProvisionError::from(AlpineError::config(format!(
                    "the plan attributes {} to index {}, and the configured repositories \
                         publish {}",
                    planned.name,
                    planned.index,
                    slots.len(),
                )))
            })?;
        let name = planned.cache_name().ok_or_else(|| {
            ProvisionError::from(AlpineError::config(format!(
                "the plan states {:?} with the control identity {:?}, which names no cache \
                     entry",
                planned.name, planned.control_identity,
            )))
        })?;
        sources.push((index, mirrors, cache.join(name)));
    }

    // Each held to the index's `S:`, a length a verified source declared; an
    // index that states none leaves the download bounded by the fetcher's own
    // ceiling, which is weaker rather than wrong.
    let wanted: Vec<cache::Package<'_>> = plan
        .packages
        .iter()
        .zip(&sources)
        .map(|(planned, (_, mirrors, path))| cache::Package {
            name: &planned.name,
            entry: cache::Entry {
                path,
                dir: None,
                size: planned.size,
            },
            mirrors,
        })
        .collect();
    cache::acquire(
        fetcher,
        &wanted,
        observer,
        |observer, package, index, total| {
            observer.progress(AlpineEvent::Downloading {
                package,
                index,
                total,
            });
        },
        |at, mirror| {
            mirror_url(
                &sources[at].0.directory_under(mirror),
                &format!("{architecture}/{}", plan.packages[at].file_name()),
            )
        },
        |at, file, _| {
            read_acquired(file, &sources[at].2, &plan.packages[at], architecture)
                .map(|(held, _)| held)
        },
    )
    .map_err(|failure| failure.into_provision(ProvisionError::from))
}

/// Reads a cached `.apk` and holds it to the plan entry it answers.
///
/// This is the index-to-package binding, and it is the whole of what
/// authenticates a package: the control identity is recomputed over the bytes
/// that arrived and compared to the one the plan records — which came out of a
/// verified index, or out of a plan a caller kept — and the package's own name,
/// version and architecture are compared to the plan's.
///
/// `file` is the package, read from its start, and `path` its entry in the
/// cache, for the errors. The descriptor is handed back beside what it read, at
/// the end of the file, for a caller that goes on to extract the file tree:
/// [`lay_down`] extracts through the descriptor this checked, because a cache
/// directory is the caller's and written for concurrent writers, so another
/// open of the name is another file, which this check says nothing about.
///
/// The binding is what a signature alone cannot do. A signature says that *some*
/// package was signed; without the binding a mirror answers a request for
/// `musl-1.2.5-r23` with a validly signed `musl-1.2.5-r0` and nothing notices.
/// The package's own signature, meanwhile, adds nothing the identity has not
/// already fixed, and [`apk::Anchor`] records why it is read rather than
/// verified.
fn read_acquired(
    mut file: File,
    path: &Path,
    planned: &PlannedPackage,
    architecture: &str,
) -> Result<(Acquired, File), AlpineError> {
    let subject = planned.file_name();
    let size = match planned.size {
        Some(size) => size,
        None => file
            .metadata()
            .map_err(AlpineError::at("measuring a package", path))?
            .len(),
    };
    let package = apk::read_package(
        &subject,
        &mut apk::Segments::new(&mut file),
        MAX_CONTROL_SEGMENT,
    )?;

    if package.control_identity != planned.control_identity {
        return Err(AlpineError::Digest {
            subject,
            expected: planned.control_identity.clone(),
            actual: package.control_identity,
        });
    }
    // The identity above already fixes the control segment's bytes, so these
    // cannot disagree with it unless the plan itself does. They are checked
    // because a plan is a document a caller may have edited, and a plan whose
    // fields contradict the package it names should be refused rather than
    // silently overruled by the digest.
    let stated = |what: &str, want: &str, got: &str| {
        AlpineError::config(format!(
            "the plan names {} at {what} {want:?}, and the package it identifies states \
                 {got:?}",
            planned.name,
        ))
    };
    if package.info.name != planned.name {
        return Err(stated("package", &planned.name, &package.info.name));
    }
    if package.info.version != planned.version {
        return Err(stated("version", &planned.version, &package.info.version));
    }
    if !package.info.is_noarch() && package.info.architecture != architecture {
        return Err(stated(
            "architecture",
            architecture,
            &package.info.architecture,
        ));
    }

    let acquired = Acquired {
        planned: planned.clone(),
        package,
        path: path.to_path_buf(),
        size,
    };
    Ok((acquired, file))
}

/// A resolution: the plan it projects to, and the order apk installs its
/// packages in.
struct Resolved {
    /// The packages to install, in name order, and what they were resolved
    /// against.
    plan: Plan,
    /// The same packages' names, in the order apk installs them, which is the
    /// order they are laid down and configured in.
    order: Vec<String>,
}

/// The acquired packages' positions in the order a resolution installs them in.
///
/// A resolution names each package once and acquires each package it names, so
/// every name finds the one package acquired for it.
fn resolved_order_of(acquired: &[Acquired], order: &[String]) -> Vec<usize> {
    let at: HashMap<&str, usize> = acquired
        .iter()
        .enumerate()
        .map(|(at, held)| (held.planned.name.as_str(), at))
        .collect();
    order
        .iter()
        .filter_map(|name| at.get(name.as_str()).copied())
        .collect()
}

/// The order a plan's packages are laid down and configured in, where no
/// resolution ordered them: the order `apk add` installs them in for their
/// names, every package a plan names being acquired, which is the world the
/// finished root records.
///
/// The order is apk's ([`ferrata::resolve::order`]): every package after what
/// it depends on, cycles broken where apk breaks them, and a package an
/// `install_if` condition brings in after the packages the condition names.
/// The last matters where the package's entries are owned by an account the
/// other's pre-install creates: `dbus-daemon-launch-helper` needs nothing of
/// `dbus`, and is owned by the `messagebus` group `dbus`'s pre-install adds.
///
/// A plan installs without reading an index, so each package is ordered as the
/// record its own `.PKGINFO` describes, the one the installed database records.
/// The original resolution's request is not recorded, so the order can differ
/// from the one a bootstrap that resolved the same plan installs in.
fn install_order(acquired: &[Acquired]) -> Result<Vec<usize>, AlpineError> {
    let mut records = Vec::with_capacity(acquired.len());
    for held in acquired {
        let fields = installed::fields(
            &held.package.info,
            &held.planned.architecture,
            held.size,
            &held.package.control_identity,
        );
        let record = Record::from_fields(DIALECT, fields).map_err(|err| {
            AlpineError::container(
                held.path.display().to_string(),
                format!("its fields do not read: {err}"),
            )
        })?;
        records.push(record);
    }
    let request = resolution::request_of(acquired.iter().map(|held| held.planned.name.as_str()))
        .map_err(AlpineError::config)?;
    Ok(ferrata::resolve::order(&records, &request))
}

/// Lays every package's file tree into the staging tree, building the installed
/// database as it goes.
///
/// One pass per package, in `order`. Each package's cache entry is opened again
/// here and read through [`read_acquired`] again, as the cache pass read it: its
/// control identity against the plan's, its name, version and architecture, and
/// `datahash` over its file tree. The file tree is then decoded from that same
/// descriptor, so what is laid down is what that check read, whatever the
/// cache's name held in between, and the record, the scripts and the triggers
/// are that read's too. One package's descriptor is open at a time; `acquired`
/// is what the cache pass found, which says which entry to open and what it
/// must be. The check costs a second digest of each file before it is
/// decoded, which a file the cache pass has just read serves from memory.
///
/// `architecture` is the one the bootstrap targets, which a package is held to
/// as it was in the cache.
///
/// `over` is the base a layered build's staging tree is an overlay upper over,
/// which the extraction places every entry through ([`Extraction::over`]), so a
/// link the base holds is never hidden by a directory of the increment's. It
/// comes with the identity map the staging tree is owned through, which a
/// directory carried up from the base is given the base's ownership through.
/// The database records each path as the package spells it, as `apk` does.
///
/// Every entry is laid down as the calling user, whom the root's identity map
/// presents as root, and the database records root as each one's owner. An
/// entry whose package states another owner is returned among its subject's
/// [`declared`](ScriptSubject::declared), with the device and inode it was laid
/// down as, for the configure wave to give it that owner once the package's
/// pre-install has run.
///
/// A directory several packages ship has the mode and the owner one of them
/// states ([`Database::claim`]), and one the base holds keeps the base's, since
/// `apk add` leaves a directory a root already holds as it finds it. Each
/// package's record states what the package does, whichever the directory has,
/// so an owner a package states for a directory it does not describe is returned
/// among its subject's declarations as well, with nothing laid down to give it.
fn lay_down(
    staging: &Path,
    over: Option<(&Path, Ownership)>,
    carried: Carried,
    acquired: &[Acquired],
    architecture: &str,
    order: &[usize],
    observer: &mut dyn AlpineObserver,
) -> Result<(Database, Vec<ScriptSubject<'static>>), ProvisionError> {
    let (over, ownership) = over.unzip();
    let below = over
        .map(|base| {
            Rooted::open(base).map_err(|err| ProvisionError::io("opening the base", base, err))
        })
        .transpose()?;
    let mut extraction = Extraction::new(staging)?
        .root_mode(ROOTFS_ROOT_MODE)
        .over(over)?
        .owned_through(ownership.unwrap_or_default());
    let mut database = Database::carrying(carried);
    let mut subjects = Vec::with_capacity(order.len());
    // The entries that state an owner other than root, by path: the last entry
    // written at a path is the one on disk, so it is the one whose owner holds,
    // and an entry stating root clears an earlier one's.
    let mut stated: HashMap<Vec<u8>, Declared> = HashMap::new();
    // The directories a package states an owner for and another describes.
    let mut unapplied: Vec<Declared> = Vec::new();
    let tree = Rooted::open(staging).map_err(|err| ProvisionError::io("opening", staging, err))?;
    let mut held_below = |path: &[u8]| match &below {
        Some(below) => holds_directory(&tree, below, path),
        None => Ok(false),
    };

    for at in order {
        // A package boundary again: the staging tree is discarded wholesale by
        // `ensure` when this returns an error, so a partial layout is no hazard.
        if observer.cancelled() {
            return Err(ProvisionError::Cancelled);
        }
        let found = &acquired[*at];
        let (held, mut file) = cache::open_own_entry(&found.path)
            .map_err(AlpineError::at("reading a package", &found.path))
            .and_then(|file| read_acquired(file, &found.path, &found.planned, architecture))
            .map_err(ProvisionError::from)?;
        observer.progress(AlpineEvent::Extracting {
            package: &held.package.info.name,
        });

        let record = installed::Record::open(
            &held.package.info,
            // The plan's rather than `.PKGINFO`'s, since a package built for
            // every architecture says `noarch` where the index — and so the
            // record apk writes — says the repository's.
            &held.planned.architecture,
            held.size,
            held.package.control_identity.clone(),
            held.package.control_identity_hex.clone(),
        )
        .with_scripts(held.package.scripts.clone());
        let at = database.add(record);

        // Rewound rather than reopened: the check left this descriptor at the
        // end of the file it authenticated.
        file.seek(std::io::SeekFrom::Start(held.package.data_at))
            .map_err(|err| ProvisionError::io("reading the package", &held.path, err))?;
        let mut archive = TarReader::new(apk::data_reader(&mut file), &held.path);
        lay_package(
            &mut extraction,
            &tree,
            &mut database,
            at,
            &mut archive,
            &mut held_below,
            &mut |entry, path, placement| {
                let declared = stated_owner(at, entry, &path);
                if placement == Placement::Skip {
                    unapplied.extend(declared);
                    return;
                }
                let superseded = match declared {
                    Some(declared) => stated.insert(path, declared),
                    None => stated.remove(&path),
                };
                // A directory an earlier package described until this one did:
                // its record still holds it, and states the owner it stated.
                unapplied
                    .extend(superseded.filter(|earlier| earlier.directory && earlier.record != at));
            },
            &mut || observer.cancelled(),
        )?;

        subjects.push(ScriptSubject {
            name: held.package.info.name.clone(),
            version: held.package.info.version.clone(),
            scripts: held
                .package
                .scripts
                .iter()
                .map(|(kind, body)| (*kind, Cow::Owned(body.clone())))
                .collect(),
            triggers: held
                .package
                .info
                .triggers
                .iter()
                .cloned()
                .map(Cow::Owned)
                .collect(),
            declared: Vec::new(),
        });
    }

    extraction.finalize(staging)?;

    // Each entry's device and inode as it was laid down, read through the same
    // in-root resolution the extraction placed it by. They are what the
    // configure wave tells the entry apart from a replacement by.
    let mut stated: Vec<Declared> = stated.into_values().collect();
    stated.sort_by(|a, b| a.path.cmp(&b.path));
    for mut declared in stated {
        let relative = Path::new(OsStr::from_bytes(&declared.path));
        let Some(stat) = tree
            .stat(relative)
            .map_err(|err| ProvisionError::io("inspecting", tree.path(relative), err))?
        else {
            continue;
        };
        declared.laid = Some(Laid::of(&stat));
        // A subject was pushed for every record added, in the same pass, so a
        // record's number is its subject's place.
        subjects[declared.record].declared.push(declared);
    }
    for declared in unapplied {
        subjects[declared.record].declared.push(declared);
    }
    Ok((database, subjects))
}

/// Whether the base `below` holds a directory at `path` that the merged view of
/// it and the upper `tree` shows, on its own or beneath one the upper holds: a
/// directory carried up, to hold what an earlier entry wrote in it, is the
/// base's all the same.
fn holds_directory(tree: &Rooted, below: &Rooted, path: &[u8]) -> Result<bool, ProvisionError> {
    let relative = Path::new(OsStr::from_bytes(path));
    let inspecting = |err| ProvisionError::io("inspecting", below.path(relative), err);
    // A base's link at an ancestor is one its own tree resolves, so the question
    // passes down through the copy of it the upper holds.
    let shown =
        merged_lookup(&[tree, below], relative, AncestorLink::PassesDown).map_err(inspecting)?;
    let Merged::Entry { .. } = shown else {
        return Ok(false);
    };
    let stat = below.stat(relative).map_err(inspecting)?;
    Ok(stat.is_some_and(|stat| rustix::fs::FileType::from_raw_mode(stat.st_mode).is_dir()))
}

/// The owner `entry` states, where it is anyone but root, as a [`Declared`]
/// for the record numbered `at`, not yet read as it was laid down.
///
/// An owner is root where its name is `root` or absent and its id is 0, which
/// is how nearly every entry of every package is owned. The name `root` is not
/// looked up: a root whose `/etc/passwd` gave it another id would be no root.
fn stated_owner(at: usize, entry: &Entry, path: &[u8]) -> Option<Declared> {
    let root = |name: &[u8], id: u32| (name.is_empty() || name == b"root") && id == 0;
    if root(entry.uname(), entry.uid()) && root(entry.gname(), entry.gid()) {
        return None;
    }
    Some(Declared {
        record: at,
        path: path.to_vec(),
        directory: entry.kind() == EntryKind::Directory,
        uname: entry.uname().to_vec(),
        gname: entry.gname().to_vec(),
        uid: entry.uid(),
        gid: entry.gid(),
        laid: None,
    })
}

/// Lays one package's file tree into `tree` through the collision policy,
/// recording each entry against the package numbered `at`.
///
/// `laid` hears each entry the record of it took, with its root-relative path
/// and whether the extraction writes it: a directory the record holds and
/// another package describes, or the base holds, is left as it is. `held_below`
/// answers whether the base holds a directory at a path. `cancelled` is asked
/// as [`Extraction::extract`] asks it.
///
/// A directory laid where an earlier package's link is
/// ([`Claim::Through`]) is the one claim the record cannot settle alone,
/// because whether the link resolves to a directory is a fact about the tree.
/// The extraction keeps a link that does and replaces one that does not, so
/// once the package is laid down a path that holds a real directory where a
/// link was is a link replaced, and refused as `apk` refuses it. Asking the
/// tree afterwards rather than resolving the link here keeps that rule in one
/// place, the extraction's.
///
/// The extraction and the tree it writes come apart, as do the database and the
/// package's number in it, so this takes one argument more than the lint allows
/// rather than a bundle gathered for this call alone.
#[expect(clippy::too_many_arguments)]
fn lay_package<R: std::io::Read>(
    extraction: &mut Extraction,
    tree: &Rooted,
    database: &mut Database,
    at: usize,
    archive: &mut TarReader<R>,
    held_below: &mut HeldBelow<'_>,
    laid: &mut dyn FnMut(&Entry, Vec<u8>, Placement),
    cancelled: &mut Cancelled<'_>,
) -> Result<(), ProvisionError> {
    let mut through = Vec::new();
    extraction.extract(
        archive,
        &mut |entry, components| {
            let recorded = record_entry(database, at, entry, components, &mut through)?;
            let path = components.join(&b'/');
            let placement = match recorded {
                Recorded::Kept => return Ok(Placement::Skip),
                Recorded::Shared => Placement::Skip,
                Recorded::Taken if entry.kind() == EntryKind::Directory && held_below(&path)? => {
                    Placement::Skip
                }
                Recorded::Taken => Placement::Write,
            };
            laid(entry, path, placement);
            Ok(placement)
        },
        cancelled,
    )?;
    for (path, owner) in through {
        let relative = Path::new(OsStr::from_bytes(&path));
        let stat = tree
            .stat(relative)
            .map_err(|err| ProvisionError::io("inspecting", tree.path(relative), err))?;
        if stat.is_some_and(|stat| rustix::fs::FileType::from_raw_mode(stat.st_mode).is_dir()) {
            let claimant = database.record(at).name.clone();
            return Err(ProvisionError::from(AlpineError::Collision {
                owner,
                directory: Some(claimant.clone()),
                claimant,
                path: String::from_utf8_lossy(&path).into_owned(),
            }));
        }
    }
    Ok(())
}

/// Whether a layered build's base holds a directory at a root-relative path.
type HeldBelow<'a> = dyn FnMut(&[u8]) -> Result<bool, ProvisionError> + 'a;

/// What became of an entry the collision policy was asked about.
#[derive(Debug, PartialEq, Eq)]
enum Recorded {
    /// The record took it: lay it down.
    Taken,
    /// The record took a directory that another package describes.
    Shared,
    /// The earlier package keeps the path, and the record does not hold it.
    Kept,
}

/// Records one archive entry against the package laying it down, and decides
/// whether it may.
///
/// A kept claim skips the entry rather than failing it: returning an error would
/// abandon the package, and what the policy says is that *this file* stays as the
/// earlier package left it. The extractor is told so through
/// [`Placement::Skip`], which is the only way to say it — the record and the tree
/// have to agree, and a
/// record saying the earlier package still owns the path while the later
/// package's bytes sat on disk would leave the finished root disagreeing with its
/// own `Z:` digest.
///
/// A contested claim is a collision, returned before the entry is written, so
/// the extraction stops at the entry boundary and nothing of it reaches the
/// tree. A directory over an earlier package's link is pushed onto `through`,
/// with the package that laid the link, for [`lay_package`] to settle against
/// the tree.
///
/// A path holding a newline is refused the same way. The database is read a
/// line at a time, so such a path would be recorded as more lines than one,
/// and what the archive spelled after the newline would be read back as fields
/// of the record, or as a record of its own: a package the root does not hold,
/// at a version the archive chose.
fn record_entry(
    database: &mut Database,
    at: usize,
    entry: &Entry,
    components: &[Vec<u8>],
    through: &mut Vec<(Vec<u8>, String)>,
) -> Result<Recorded, ProvisionError> {
    let path = components.join(&b'/');
    if path.contains(&b'\n') {
        return Err(ProvisionError::EntryRefused {
            path: PathBuf::from(OsStr::from_bytes(&path)),
            reason: "holds a newline, which the installed database cannot record".to_string(),
        });
    }
    // Read on every entry, whatever its kind, though only a file's and a
    // link's is recorded: a package whose record is garbled anywhere is one
    // apk wrote no such record into.
    let checksum = stated_checksum(entry)?;
    // Root, which is what the extraction leaves every entry owned by. An entry
    // whose package states another owner is given it, and the record told so,
    // in the configure wave.
    let (uid, gid) = (0, 0);
    let shape = match entry.kind() {
        EntryKind::Directory => Shape::Directory,
        EntryKind::Symlink => Shape::Link,
        _ => Shape::File,
    };
    let collision = |database: &mut Database, owner, directory| {
        ProvisionError::from(AlpineError::Collision {
            owner,
            claimant: database.record(at).name.clone(),
            path: String::from_utf8_lossy(&path).into_owned(),
            directory,
        })
    };

    let mut recorded = Recorded::Taken;
    match database.claim(at, &path, shape) {
        Claim::Free | Claim::Replaces => {}
        Claim::Shared => recorded = Recorded::Shared,
        Claim::Kept => return Ok(Recorded::Kept),
        Claim::Through { owner } => through.push((path.clone(), owner)),
        Claim::Contested { owner } => return Err(collision(database, owner, None)),
        Claim::Unlike { owner, directory } => {
            return Err(collision(database, owner, Some(directory)));
        }
    }

    match shape {
        // Directories are shared by construction — every package ships the
        // ones it writes into — so every package that ships one records it.
        Shape::Directory => database.record(at).directory(&path, uid, gid, entry.mode()),
        Shape::Link | Shape::File => {
            database
                .record(at)
                .file(&path, uid, gid, entry.mode(), checksum);
        }
    }
    Ok(recorded)
}

/// The SHA-1 an `APK-TOOLS.checksum.SHA1` pax record states for `entry`, where
/// it carries one.
///
/// apk writes the record for every file and symbolic link of a package's data
/// segment -- over the contents of a file, over the target of a link -- and it
/// is what an installed-database record carries as its `Z:` field, so it is
/// read here rather than by digesting a tree just written. The record reaches
/// the layer as the archive spells it, a vendor's keyword the tar reader passes
/// through. A value that is not a SHA-1 in lowercase hex refuses the entry: the
/// record is the package's own statement of what the file holds, and a
/// database written from a garbled one would disagree with the file.
fn stated_checksum(entry: &Entry) -> Result<Option<[u8; 20]>, ProvisionError> {
    let Some(value) = entry.pax_records().get(b"APK-TOOLS.checksum.SHA1") else {
        return Ok(None);
    };
    digest::unhex(value)
        .map(Some)
        .ok_or_else(|| ProvisionError::EntryRefused {
            path: PathBuf::from(OsStr::from_bytes(entry.path())),
            reason: "its apk file checksum record is not a SHA-1 in lowercase hex".to_string(),
        })
}

/// Checks that a full bootstrap for `target` can execute on `host`.
///
/// A bootstrap the host runs natively needs nothing. A foreign one runs the
/// target's `busybox` and install scripts through a `qemu-user` binfmt handler,
/// which is the kernel-side question [`binfmt::preflight`] answers and words for
/// every layer. The names here are Alpine's, and the mapping onto qemu's is this
/// layer's own because each distribution spells its architectures differently.
fn preflight_foreign(host: &str, target: &str) -> Result<(), AlpineError> {
    // Identical architectures always run. Beyond that, an x86_64 host runs x86
    // binaries through the near-universal IA-32 compatibility mode, and the
    // relation is directional. Other nominally-compatible pairs — aarch64
    // running armv7 — depend on optional kernel support that is absent on many
    // hosts, so they are treated as foreign.
    if host == target || (host == "x86_64" && target == "x86") {
        return Ok(());
    }
    binfmt::preflight(host, target, qemu_interpreter(target))
        .map_err(|refusal| refusal.into_error(AlpineError::config, AlpineError::io))
}

/// The `qemu-user` interpreter that runs `architecture`'s binaries, by the name
/// its binfmt handler is registered under, or `None` where qemu has none.
fn qemu_interpreter(architecture: &str) -> Option<&'static str> {
    Some(match architecture {
        "x86_64" => "x86_64",
        "x86" => "i386",
        "aarch64" => "aarch64",
        "armv7" | "armhf" => "arm",
        "ppc64le" => "ppc64le",
        "s390x" => "s390x",
        "riscv64" => "riscv64",
        "loongarch64" => "loongarch64",
        _ => return None,
    })
}

/// A failure provisioning an Alpine rootfs.
#[derive(Debug)]
#[non_exhaustive]
pub enum AlpineError {
    /// The configuration cannot be provisioned from as it stands.
    #[non_exhaustive]
    Config {
        /// What is wrong with it, and what to do instead.
        reason: String,
    },
    /// An apk container is malformed, truncated, or carries something the
    /// reader refuses.
    #[non_exhaustive]
    Container {
        /// What was being read: a package's file name, or the URL of an index.
        subject: String,
        /// What was wrong with it.
        reason: String,
        /// The read that failed, where the container could not be read rather
        /// than read as something this reader refuses: a gzip stream that does
        /// not decode, a segment past its ceiling, or the file itself.
        source: Option<io::Error>,
    },
    /// A signature was not accepted: it did not verify against the key set, or
    /// the signature member was refused on its own terms.
    #[non_exhaustive]
    Signature {
        /// What was being verified: a package's file name, or the URL of an
        /// index.
        subject: String,
        /// Why the signature was not accepted.
        reason: String,
    },
    /// Bytes did not have the digest the archive recorded for them.
    ///
    /// The container held together; what it carries is not what something that
    /// vouched for it said it would be. Either a mirror served a package that
    /// is not the one the index named, or the package's own file tree is not
    /// the one its metadata names.
    ///
    /// The digests are text rather than a [`Digest`], for the first case: what
    /// an index names a package by is its control identity, `Q1` and the
    /// base64 of a SHA-1, which is not one. The second is the SHA-256 the
    /// package's `.PKGINFO` states, as it spells it.
    #[non_exhaustive]
    Digest {
        /// The file name of the package that was checked, in either case.
        subject: String,
        /// The digest that was expected, as the archive spells it.
        expected: String,
        /// The digest the bytes actually have.
        actual: String,
    },
    /// An index is not one a resolution can read: its records are not the ones
    /// the format defines, or it is not an index of the release it was fetched
    /// as.
    ///
    /// The container held together and its signature verified; what it carries
    /// is not a readable set of records, or its signed `DESCRIPTION` names
    /// another release. Alpine signs every release of an architecture with one
    /// key, so the description is what tells a requested release from another
    /// one a mirror served in its place.
    #[non_exhaustive]
    Index {
        /// The URL of the index.
        subject: String,
        /// What was wrong with it.
        reason: String,
    },
    /// A pin could not be held: the repositories no longer supply a package at
    /// the version and with the bytes a plan recorded, or the resolution
    /// requires a pinned package at a version other than the pinned one.
    #[non_exhaustive]
    Pin {
        /// Every package that could not be held, in name order.
        unheld: Vec<UnheldPin>,
    },
    /// A plan document could not be read, or a plan could not be written as
    /// one.
    #[non_exhaustive]
    PlanDocument {
        /// What was wrong with it.
        reason: String,
    },
    /// The request is not one the repositories can answer: `apk add` would
    /// refuse it, or, over a base layer, answer it by changing a package the
    /// base holds.
    #[non_exhaustive]
    Resolve {
        /// What could not be resolved, and how it came about.
        reason: String,
    },
    /// Two packages ship the same path and neither says it may take it from
    /// the other, or one ships it as a directory and the other as an entry that
    /// is not one.
    ///
    /// For two files, `apk` warns, skips the file, and records the package as
    /// broken. A root is something a caller goes on to build on, so this layer
    /// refuses instead rather than publish a tree whose contents depend on
    /// which package was unpacked first. A directory and an entry that is not
    /// one are refused whichever comes first and whatever either package's
    /// `replaces` says, as `apk` fails to lay the second of them down: no
    /// package can take a directory another one's files lie in. A link that
    /// resolves to a directory satisfies a later directory entry, which is not
    /// a collision.
    ///
    /// Either package may be one a layered build's base holds, which laid the
    /// path down first.
    #[non_exhaustive]
    Collision {
        /// The package that laid the path down.
        owner: String,
        /// The package that would have overwritten it.
        claimant: String,
        /// The path both ship.
        path: String,
        /// Where the two ship the path as different kinds of entry, whichever
        /// of them ships it as a directory; `None` where neither does. The two
        /// may be one package, shipping the path both ways.
        directory: Option<String>,
    },
    /// An install script did not succeed.
    #[non_exhaustive]
    Script {
        /// The package whose script it was.
        package: String,
        /// Which script it was: `pre-install`, `post-install` or `trigger`.
        script: &'static str,
        /// How it ended.
        status: crate::ExitStatus,
    },
    /// A cage could not be built or run.
    Launch(crate::Error),
    /// An entry could not be given the owner its package states.
    ///
    /// Carries what the child entered into the root's identity map reported,
    /// such as an id the map has no room for.
    Ownership(ProvisionError),
    /// The bootstrap's observer asked it to stop.
    ///
    /// Surfaces to a caller as [`super::ProvisionError::Cancelled`].
    Cancelled,
    /// Fetching from the archive failed.
    Fetch(FetchError),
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

impl AlpineError {
    /// A malformed container, naming what was being read and what was wrong.
    pub(crate) fn container(subject: impl Into<String>, reason: impl Into<String>) -> AlpineError {
        AlpineError::Container {
            subject: subject.into(),
            reason: reason.into(),
            source: None,
        }
    }

    /// A container that could not be read, naming what was being read, the
    /// part of it the read was in, and the read's own failure.
    ///
    /// The failure is the cause rather than part of the reason, so a rendered
    /// chain states it once.
    pub(crate) fn unreadable(
        subject: impl Into<String>,
        reason: impl Into<String>,
        source: io::Error,
    ) -> AlpineError {
        AlpineError::Container {
            subject: subject.into(),
            reason: reason.into(),
            source: Some(source),
        }
    }

    /// A signature that was not accepted, naming what it covered and why.
    pub(crate) fn signature(subject: impl Into<String>, reason: impl Into<String>) -> AlpineError {
        AlpineError::Signature {
            subject: subject.into(),
            reason: reason.into(),
        }
    }

    /// An index whose records could not be read, naming which and why.
    pub(crate) fn index(subject: impl Into<String>, reason: impl Into<String>) -> AlpineError {
        AlpineError::Index {
            subject: subject.into(),
            reason: reason.into(),
        }
    }
}

layer_error!(AlpineError, accounts);

impl fmt::Display for AlpineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AlpineError::Config { reason } => {
                write!(f, "the Alpine bootstrap is misconfigured: {reason}")
            }
            AlpineError::Container {
                subject, reason, ..
            } => {
                write!(f, "the apk container {subject} is unusable: {reason}")
            }
            AlpineError::Signature { subject, reason } => {
                write!(f, "the signature over {subject} was not accepted: {reason}")
            }
            AlpineError::Digest {
                subject,
                expected,
                actual,
            } => write!(
                f,
                "{subject} does not have the digest the archive recorded for it: \
                 expected {expected}, got {actual}",
            ),
            AlpineError::Index { subject, reason } => {
                write!(f, "the index {subject} is unusable: {reason}")
            }
            AlpineError::Pin { unheld } => {
                write!(f, "the resolution could not be held to its pin: ")?;
                for (at, one) in unheld.iter().enumerate() {
                    if at > 0 {
                        write!(f, "; ")?;
                    }
                    write!(f, "{one}")?;
                }
                Ok(())
            }
            AlpineError::PlanDocument { reason } => {
                write!(f, "the Alpine plan document is unusable: {reason}")
            }
            AlpineError::Resolve { reason } => {
                write!(f, "dependency resolution failed: {reason}")
            }
            AlpineError::Collision {
                owner,
                claimant,
                path,
                directory: None,
            } => write!(
                f,
                "{claimant} and {owner} both ship {path:?}, and neither declares that it \
                 replaces the other",
            ),
            AlpineError::Collision {
                owner,
                claimant,
                path,
                directory: Some(_),
            } if owner == claimant => write!(
                f,
                "{claimant} ships {path:?} both as a directory and as an entry that is not one",
            ),
            AlpineError::Collision {
                owner,
                claimant,
                path,
                directory: Some(directory),
            } => {
                let other = if directory == owner { claimant } else { owner };
                write!(
                    f,
                    "{directory} ships {path:?} as a directory and {other} as an entry that is \
                     not one, which no replaces settles",
                )
            }
            AlpineError::Script {
                package,
                script,
                status,
            } => write!(f, "the {package} {script} script {status}"),
            AlpineError::Launch(_) => f.write_str("an install script could not launch"),
            AlpineError::Ownership(_) => {
                f.write_str("an entry could not be given the owner its package states")
            }
            AlpineError::Cancelled => f.write_str("the bootstrap was cancelled"),
            AlpineError::Fetch(_) => f.write_str("the Alpine bootstrap could not fetch a resource"),
            AlpineError::Io { op, path, .. } => write!(
                f,
                "an Alpine bootstrap step failed while {op} {}",
                path.display(),
            ),
        }
    }
}

impl std::error::Error for AlpineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            AlpineError::Fetch(err) => Some(err),
            AlpineError::Launch(err) => Some(err),
            AlpineError::Ownership(err) => Some(err),
            AlpineError::Io { source, .. } => Some(source),
            AlpineError::Container {
                source: Some(source),
                ..
            } => Some(source),
            _ => None,
        }
    }
}

/// Containers a repository actually published, for the tests that read them.
///
/// The reader is held to bytes an archive served rather than to bytes this crate
/// wrote: a writer that agrees with its own reader proves nothing about either.
/// `tests/fixtures/alpine-archive/README.md` records where each came from and
/// what it was chosen for, and the crate manifest excludes the directory from
/// the packaged tarball.
#[cfg(test)]
pub(super) mod fixtures {
    /// 1320 bytes, and its data segment is an empty tar: the degenerate case a
    /// reader that treats an empty third segment as a missing one fails on.
    pub(super) const ALPINE_BASE: &[u8] =
        include_bytes!("../../../tests/fixtures/alpine-archive/alpine-base-3.23.5-r0.apk");

    /// A data segment of directories and regular files, and `arch = x86_64`
    /// rather than `noarch`.
    pub(super) const ALPINE_KEYS: &[u8] =
        include_bytes!("../../../tests/fixtures/alpine-archive/alpine-keys-2.6-r0.apk");

    /// Carries a symbolic link, and is large enough that its data segment spans
    /// many decoder buffers — the case that catches a reader which hashes the
    /// wrong bytes or loses a boundary.
    pub(super) const MUSL: &[u8] =
        include_bytes!("../../../tests/fixtures/alpine-archive/musl-1.2.5-r23.apk");

    /// Four install scripts, a `replaces` with a priority, and a file tree deep
    /// enough to exercise every line an installed record can carry.
    pub(super) const ALPINE_BASELAYOUT: &[u8] =
        include_bytes!("../../../tests/fixtures/alpine-archive/alpine-baselayout-3.7.2-r0.apk");

    /// The `installed` records `apk` itself wrote for `alpine-baselayout` and
    /// `musl`, lifted from Alpine's own published minirootfs.
    ///
    /// The database writer is measured against these rather than against its
    /// own output: they are what the tool this layer has to agree with produced,
    /// for two of the packages committed here.
    pub(super) const MINIROOTFS_INSTALLED: &[u8] =
        include_bytes!("../../../tests/fixtures/alpine-archive/minirootfs-installed");

    /// Alpine's `v3.23/main/x86_64` index.
    pub(super) const INDEX: &[u8] =
        include_bytes!("../../../tests/fixtures/alpine-archive/APKINDEX.tar.gz");

    /// postmarketOS's `v26.06/x86_64` index: the same container, a different
    /// key, a path one level shallower.
    pub(super) const POSTMARKETOS_INDEX: &[u8] =
        include_bytes!("../../../tests/fixtures/alpine-archive/pmos-APKINDEX.tar.gz");

    /// A published postmarketOS package, signed by a key no trust anchor holds.
    ///
    /// Its index is signed by `build.postmarketos.org` and the package by
    /// `pmos@local-6a50011b`, which varies from one postmarketOS package to the
    /// next. So it is the case that decides how a package is authenticated.
    pub(super) const POSTMARKETOS_BASELAYOUT: &[u8] =
        include_bytes!("../../../tests/fixtures/alpine-archive/pmos-baselayout-62-r0.apk");

    /// The name of the key that signs every Alpine x86_64 fixture here.
    pub(super) const ALPINE_KEY_NAME: &str = "alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub";
}

/// Reads `bytes` as an `APKINDEX` and as a `.PKGINFO`, for a fuzz target:
/// neither may panic.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise_metadata(bytes: &[u8]) {
    let _ = index::parse("fuzzed", bytes);
    let _ = pkginfo::PkgInfo::parse("fuzzed", bytes);
}

/// Reads `bytes` as an `.apk`, its segments and its file tree, for a fuzz
/// target: it may not panic.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise_package(bytes: &[u8]) {
    let _ = apk::read_package(
        "fuzzed",
        &mut apk::Segments::new(bytes),
        MAX_CONTROL_SEGMENT,
    );
}

#[cfg(test)]
mod tests;
