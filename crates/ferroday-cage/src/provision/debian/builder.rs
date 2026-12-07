//! A Debian provisioner's configuration ([`DebianBuilder`]): each setting, and
//! the checks [`build`](DebianBuilder::build) holds the settings, a pin and a
//! caller-supplied plan to before it freezes them.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::super::coordinate::{self, Nesting};
use super::super::{Delegate, Fetch, HttpFetch, compose_mirrors, settings};
use super::error::DebianError;
use super::index::Priority;
use super::pin::Pins;
use super::plan::Plan;
use super::repository::Repository;
use super::{Debian, arch, repository, resolve};
use crate::{IdMapper, IdentityMap};

/// The default mirror: the Debian content-delivery front end.
const DEFAULT_MIRROR: &str = "http://deb.debian.org/debian";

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
        let DebianBuilder {
            suite,
            architecture,
            mirror,
            fallbacks,
            snapshot_fallbacks,
            components,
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
            base_layer,
            keyring_path,
            trust_unsigned,
            allow_stale,
            repositories,
            fetcher,
            id_mapper,
        } = self;
        f.debug_struct("DebianBuilder")
            .field("suite", suite)
            .field("architecture", architecture)
            .field("mirror", mirror)
            .field("fallbacks", fallbacks)
            .field("snapshot_fallbacks", snapshot_fallbacks)
            .field("components", components)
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
            .field("base_layer", base_layer)
            .field("keyring_path", keyring_path)
            .field("trust_unsigned", trust_unsigned)
            .field("allow_stale", allow_stale)
            .field("repositories", repositories)
            .field("fetcher", &fetcher.as_ref().map(|_| Delegate("dyn Fetch")))
            .field(
                "id_mapper",
                &id_mapper.as_ref().map(|_| Delegate("dyn IdMapper")),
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
    ///
    /// [`PlannedPackage::archive`]: crate::provision::debian::plan::PlannedPackage::archive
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
    ///
    /// [`Pool`]: crate::provision::debian::pool::Pool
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
    /// plain caller's removal; [`remove`](crate::provision::remove) deletes the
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
    /// [`Export::id_mapper`](crate::provision::Export::id_mapper),
    /// [`CopyIn::id_mapper`](crate::provision::CopyIn::id_mapper), and
    /// [`Remove::id_mapper`](crate::provision::Remove::id_mapper). The delegate
    /// is taken by value and kept; [`CageBuilder::id_mapper`] says why.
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
    /// [`ensure`](crate::provision::ensure) — a full, configured bootstrap, not
    /// an [`extract_only`](Self::extract_only) tree. Setting it turns the built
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
    /// through [`ensure`](crate::provision::ensure) and [`Debian::resolve`]
    /// each refuse it with [`DebianError::Config`], rather than treat the
    /// increment as a whole root. A [`plan`](Self::plan) set beside a base
    /// layer is that increment. An increment is always configured, so
    /// [`extract_only`](Self::extract_only) alongside a base layer is refused
    /// at [`build`](Self::build).
    pub fn base_layer(mut self, base: impl AsRef<Path>) -> Self {
        self.base_layer = Some(base.as_ref().to_path_buf());
        self
    }

    /// Overrides the embedded archive keyring with one read from `path` (a
    /// binary OpenPGP keyring).
    ///
    /// A keyring alongside [`trust_unsigned`](Self::trust_unsigned) is refused
    /// at [`build`](Self::build) with [`DebianError::Config`]: one asks for the
    /// release to be verified and the other for it not to be. So is a file of
    /// more than 16 MiB, far past any keyring.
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
            repository::Trust::archive,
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
pub(super) fn validate_plan(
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
pub(super) fn validate_pin(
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provision::debian::keyring::EMBEDDED_KEYRING;
    use crate::scratch::Scratch;

    #[test]
    fn the_builder_requires_a_suite() {
        // A whitespace-only suite is rejected. `Debian` is not `Debug`
        // (it holds trait objects), so this matches rather than unwraps.
        assert!(matches!(
            Debian::builder("  ").build(),
            Err(DebianError::Config { .. })
        ));
    }

    #[test]
    fn the_builder_defaults_are_applied() {
        let debian = Debian::builder("trixie").build().unwrap();
        // A single-mirror bootstrap has exactly the primary repository, carrying
        // the default mirror, components, suite, and a signed trust anchor.
        assert_eq!(debian.repositories.len(), 1);
        let primary = &debian.repositories[0];
        assert_eq!(primary.mirrors, [DEFAULT_MIRROR]);
        assert_eq!(primary.components, ["main"]);
        assert_eq!(primary.suite, "trixie");
        assert!(!primary.trust_unsigned());
        assert!(!debian.architecture.is_empty());
    }

    /// Each repository reports the horizon of the keyring its releases are
    /// verified against: the shipped keyring's for the default primary, the
    /// same for a caller who names those bytes, and none for a repository
    /// trusted unsigned.
    #[test]
    fn each_repository_reports_its_keyrings_horizon() {
        let default = Debian::builder("trixie").build().unwrap();
        let shipped = default.repositories()[0]
            .keyring_horizon()
            .expect("the default primary is signed");
        assert!(!shipped.is_empty());
        for held in &shipped {
            assert!(
                held.fingerprint.len() == 40
                    && held
                        .fingerprint
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase()),
                "{held:?}"
            );
        }

        let scratch = Scratch::new("repository-horizon");
        let path = scratch.join("caller.gpg");
        std::fs::write(&path, EMBEDDED_KEYRING).unwrap();
        let named = Debian::builder("trixie").keyring(&path).build().unwrap();
        assert_eq!(named.repositories()[0].keyring_horizon(), Some(shipped));

        let unsigned = Debian::builder("trixie")
            .mirror("file:///srv/mirror")
            .trust_unsigned(true)
            .build()
            .unwrap();
        assert_eq!(unsigned.repositories()[0].keyring_horizon(), None);
    }

    #[test]
    fn the_primary_anchor_records_whose_keyring_it_is() {
        // The finished root names the keyring package's file for the embedded
        // keyring and writes a caller's at a stem of its own, so the primary
        // has to remember which of the two verified it, whatever the bytes.
        let default = Debian::builder("trixie").build().unwrap();
        assert!(matches!(
            default.repositories[0].trust,
            repository::Trust::Archive(_)
        ));

        let scratch = Scratch::new("primary-anchor-provenance");
        let path = scratch.join("caller.gpg");
        // The embedded keyring's own bytes, named by the caller: still the
        // caller's to keep current.
        std::fs::write(&path, EMBEDDED_KEYRING).unwrap();
        let named = Debian::builder("trixie").keyring(&path).build().unwrap();
        assert!(matches!(
            &named.repositories[0].trust,
            repository::Trust::Signed { bytes, .. } if bytes == EMBEDDED_KEYRING
        ));
    }

    #[test]
    fn the_builder_carries_the_base_priority_and_excludes() {
        // The base priority defaults to required and the exclude list to empty;
        // both builder methods carry their values through to the provisioner.
        let default = Debian::builder("trixie").build().unwrap();
        assert_eq!(default.base_priority, Priority::Required);
        assert!(default.excludes.is_empty());

        let configured = Debian::builder("trixie")
            .base_priority(Priority::Important)
            .exclude(["isc-dhcp-client", "dhcpcd-base"])
            .build()
            .unwrap();
        assert_eq!(configured.base_priority, Priority::Important);
        assert_eq!(configured.excludes, ["isc-dhcp-client", "dhcpcd-base"]);
    }

    #[test]
    fn an_extract_only_increment_is_refused() {
        // A layered build registers its increment by running dpkg over the
        // merged view, which an extract-only run never does.
        let refused = Debian::builder("trixie")
            .base_layer("/var/cache/build/base")
            .extract_only(true)
            .build();
        assert!(
            matches!(&refused, Err(DebianError::Config { reason }) if reason.contains("extract_only")),
            "{refused:?}",
        );
        // Either alone is a configuration.
        assert!(
            Debian::builder("trixie")
                .base_layer("/var/cache/build/base")
                .build()
                .is_ok()
        );
        assert!(Debian::builder("trixie").extract_only(true).build().is_ok());
    }

    #[test]
    fn a_keyring_named_for_a_primary_trusted_unsigned_is_refused() {
        // One setting asks for the release to be verified and the other for it
        // not to be, and neither may quietly win. The keyring is not read: the
        // path named here does not exist, and the refusal is the contradiction
        // rather than the missing file.
        let refused = Debian::builder("trixie")
            .mirror("file:///srv/debs")
            .keyring("/nonexistent/keyring.gpg")
            .trust_unsigned(true)
            .build();
        assert!(
            matches!(&refused, Err(DebianError::Config { reason })
                if reason.contains("trust_unsigned") && reason.contains("keyring.gpg")),
            "{refused:?}",
        );
        // Either alone is a configuration.
        assert!(
            Debian::builder("trixie")
                .mirror("file:///srv/debs")
                .trust_unsigned(true)
                .build()
                .is_ok()
        );
        let scratch = Scratch::new("debian-primary-keyring");
        let keyring = scratch.join("archive-keyring.gpg");
        std::fs::write(&keyring, EMBEDDED_KEYRING).expect("the keyring is writable");
        let debian = Debian::builder("trixie")
            .keyring(&keyring)
            .build()
            .expect("a keyring alone is a configuration");
        assert!(matches!(
            debian.repositories[0].trust,
            repository::Trust::Signed { .. }
        ));
    }

    #[test]
    fn a_negative_source_date_epoch_is_refused() {
        // The account tools read the variable as unsigned and date from the
        // clock when it is negative, so the setting would silently do nothing.
        // Zero is 1970 and is a date they accept.
        let refused = Debian::builder("trixie").source_date_epoch(-1).build();
        assert!(
            matches!(&refused, Err(DebianError::Config { reason }) if reason.contains("negative")),
            "{refused:?}",
        );
        assert!(
            Debian::builder("trixie")
                .source_date_epoch(0)
                .build()
                .is_ok()
        );
    }

    #[test]
    fn an_unsigned_http_primary_is_refused() {
        // The primary repository enforces the same unsigned-over-http refusal
        // the flattened configuration did.
        assert!(matches!(
            Debian::builder("trixie")
                .mirror("http://deb.debian.org/debian")
                .trust_unsigned(true)
                .build(),
            Err(DebianError::Config { .. })
        ));
    }

    #[test]
    fn an_additional_repository_follows_the_primary() {
        let extra = Repository::builder("trixie")
            .mirror("file:///srv/local-debs")
            .trust_unsigned(true)
            .name("local")
            .build()
            .expect("the repository validates");
        let debian = Debian::builder("trixie")
            .repository(extra)
            .build()
            .expect("the builder validates");
        assert_eq!(debian.repositories.len(), 2);
        // The primary is element zero; the additional repository follows.
        assert_eq!(debian.repositories[0].mirrors, [DEFAULT_MIRROR]);
        assert_eq!(debian.repositories[1].name.as_deref(), Some("local"));
    }
}
