//! An Alpine provisioner's configuration ([`AlpineBuilder`]): each setting, and
//! the checks [`build`](AlpineBuilder::build) holds the settings, a pin and a
//! caller-supplied plan to before it freezes them.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::super::{Delegate, Fetch, HttpFetch, compose_mirrors, settings};
use super::arch::host_architecture;
use super::archive::{IndexSlot, index_slots};
use super::error::AlpineError;
#[cfg(test)]
use super::fixtures;
use super::keyring::KeySet;
use super::pin::Pins;
use super::plan::Plan;
use super::repository::Repository;
use super::{Alpine, DIALECT};
use crate::{IdMapper, IdentityMap};

/// The default mirror: the Alpine content-delivery front end.
const DEFAULT_MIRROR: &str = "http://dl-cdn.alpinelinux.org/alpine";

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
        let AlpineBuilder {
            release,
            architecture,
            mirror,
            fallbacks,
            components,
            keys,
            includes,
            excludes,
            pin,
            plan,
            extract_only,
            identity_map,
            id_mapper,
            cache_dir,
            overlay,
            source_date_epoch,
            base_layer,
            repositories,
            fetcher,
        } = self;
        f.debug_struct("AlpineBuilder")
            .field("release", release)
            .field("architecture", architecture)
            .field("mirror", mirror)
            .field("fallbacks", fallbacks)
            .field("components", components)
            .field("keys", keys)
            .field("includes", includes)
            .field("excludes", excludes)
            .field("pin", pin)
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
            .field("base_layer", base_layer)
            .field("repositories", repositories)
            .field("fetcher", &fetcher.as_ref().map(|_| Delegate("dyn Fetch")))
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
    /// through [`ensure`](crate::provision::ensure) and [`Alpine::resolve`]
    /// each refuse it with [`AlpineError::Config`], rather than treat the
    /// increment as a whole root.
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
///
/// [`PlannedPackage::unaddressable`]: crate::provision::alpine::plan::PlannedPackage::unaddressable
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provision::alpine::fixtures::{canned, postmarketos, provisioner};

    #[test]
    fn a_negative_source_date_epoch_is_refused() {
        // /etc/shadow counts days from 1970. Zero is 1970 itself, which is a
        // valid epoch: its accounts are recorded with no day rather than day
        // zero, which `dated` covers.
        let refused = Alpine::builder("v3.23").source_date_epoch(-1).build();
        assert!(
            matches!(&refused, Err(AlpineError::Config { reason }) if reason.contains("negative")),
            "{refused:?}",
        );
        let built = Alpine::builder("v3.23")
            .source_date_epoch(0)
            .build()
            .expect("the builder validates");
        assert_eq!(built.source_date_epoch, Some(0));
    }

    #[test]
    fn an_architecture_the_bundle_has_no_keys_for_needs_keys_of_its_own() {
        let err = Alpine::builder("v3.23")
            .architecture("sparc64")
            .build()
            .expect_err("the bundle has no sparc64 keys");
        assert!(matches!(err, AlpineError::Config { .. }), "{err}");
        // And naming them is the whole remedy: the architecture itself is not
        // refused, since a mirror may serve one this crate has never heard of.
        let mut keys = KeySet::new();
        keys.insert(
            fixtures::ALPINE_KEY_NAME,
            include_str!("keyring/alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub"),
        )
        .expect("the key parses");
        Alpine::builder("v3.23")
            .architecture("sparc64")
            .keys(keys)
            .build()
            .expect("a key set of the caller's own is enough");
    }

    #[test]
    fn an_architecture_that_is_not_one_path_segment_is_refused() {
        for architecture in ["../etc", "x86_64/sub", "", "  ", "x86 64"] {
            let err = Alpine::builder("v3.23")
                .architecture(architecture)
                .build()
                .expect_err("the architecture is not addressable");
            assert!(
                matches!(err, AlpineError::Config { .. }),
                "{architecture:?}: {err}",
            );
        }
    }

    #[test]
    fn the_primary_defaults_to_main_and_an_empty_list_is_the_other_layout() {
        let default = Alpine::builder("v3.23")
            .architecture("x86_64")
            .build()
            .expect("the bootstrap configures");
        assert_eq!(
            default.repositories[0].indexes("x86_64"),
            [(
                Some("main"),
                "v3.23/main/x86_64/APKINDEX.tar.gz".to_string()
            )],
        );
        let shallow = Alpine::builder("v26.06")
            .architecture("x86_64")
            .components::<[&str; 0], &str>([])
            .build()
            .expect("the bootstrap configures");
        assert_eq!(
            shallow.repositories[0].indexes("x86_64"),
            [(None, "v26.06/x86_64/APKINDEX.tar.gz".to_string())],
        );
    }

    #[test]
    fn a_pin_naming_one_package_twice_is_refused_where_it_is_given() {
        let mut plan = provisioner(&["busybox"])
            .build()
            .expect("the bootstrap configures")
            .resolve()
            .expect("busybox resolves");
        let first = plan.packages[0].clone();
        plan.packages.push(first);
        let err = provisioner(&["busybox"])
            .pin(plan)
            .build()
            .expect_err("there is no version to hold it at");
        assert!(
            matches!(&err, AlpineError::Config { reason } if reason.contains("twice")),
            "{err}",
        );
    }

    #[test]
    fn a_requested_name_carrying_a_version_is_refused_where_it_is_named() {
        // Rather than at the resolution, as a package nothing offers: the
        // caller wrote a constraint where a name goes, and the message that
        // says so belongs at the setter.
        for name in ["busybox>=1.37", "musl=1.2.5-r23", "python3~3.12"] {
            let err = Alpine::builder("v3.23")
                .architecture("x86_64")
                .include([name])
                .build()
                .expect_err("a constraint is not a package name");
            assert!(matches!(err, AlpineError::Config { .. }), "{name}: {err}");
        }
    }

    #[test]
    fn a_requested_name_carrying_a_repository_tag_is_refused_where_it_is_named() {
        // apk's world spells a tagged repository `name@tag`. No repository here
        // carries a tag, so the name would otherwise reach the resolution and
        // fail late as a package nothing offers.
        for (include, exclude) in [
            (&["busybox@edge"][..], &[][..]),
            (&["busybox@edge>=1.37"][..], &[][..]),
            (&["busybox"][..], &["musl@testing"][..]),
        ] {
            let err = Alpine::builder("v3.23")
                .architecture("x86_64")
                .include(include.iter().copied())
                .exclude(exclude.iter().copied())
                .build()
                .expect_err("a tag names no configured repository");
            assert!(
                matches!(&err, AlpineError::Config { reason } if reason.contains("repository tag")),
                "{include:?} {exclude:?}: {err}",
            );
        }
    }

    #[test]
    fn a_mirror_url_the_roots_repositories_file_cannot_hold_is_refused_at_build() {
        // A finished root lists its mirrors one to a line in
        // `/etc/apk/repositories`, so a newline in one would add a repository
        // nobody configured. A `file://` mirror or a transport of the caller's
        // would otherwise carry it all the way there; the builder refuses it
        // before anything is fetched or written.
        let planted = "file:///srv/alpine\nhttp://planted.example/alpine";
        for built in [
            Alpine::builder("v3.23")
                .architecture("x86_64")
                .mirror(planted)
                .build()
                .map(drop),
            Alpine::builder("v3.23")
                .architecture("x86_64")
                .mirror_fallback(planted)
                .build()
                .map(drop),
            Repository::builder("v3.23")
                .mirror("file:///srv/alpine")
                .mirror_fallback(planted)
                .keys(KeySet::postmarketos())
                .build()
                .map(drop),
        ] {
            let err = built.expect_err("the mirror is refused");
            assert!(
                matches!(&err, AlpineError::Config { reason } if reason.contains("planted.example")),
                "{err}",
            );
        }
    }

    #[test]
    fn a_plan_resolved_against_more_indexes_than_are_configured_is_refused() {
        // A package names the index it came from, and the mirrors it is fetched
        // over are the ones the repository publishing that index is configured
        // with. A plan the configuration cannot account for therefore names no
        // mirror, and says so before anything is downloaded.
        let plan = Alpine::builder("v3.23")
            .architecture("x86_64")
            .mirror("http://mirror.invalid/alpine")
            .repository(postmarketos())
            .include(["busybox"])
            .fetcher(canned())
            .build()
            .expect("the bootstrap configures")
            .resolve()
            .expect("busybox resolves");
        assert_eq!(plan.indexes.len(), 2, "one index from each repository");

        let err = Alpine::builder("v3.23")
            .architecture("x86_64")
            .mirror("http://mirror.invalid/alpine")
            .plan(plan)
            .extract_only(true)
            .fetcher(canned())
            .build()
            .expect_err("the second repository is not configured");
        assert!(
            matches!(&err, AlpineError::Config { reason } if reason.contains("name no mirror")),
            "{err}",
        );
    }

    /// A plan the canned repository would resolve, for the refusals below to
    /// start from something valid.
    #[cfg(test)]
    fn resolved_plan() -> Plan {
        Alpine::builder("v3.23")
            .architecture("x86_64")
            .mirror("http://mirror.invalid/alpine")
            .include(["busybox"])
            .fetcher(canned())
            .build()
            .expect("the bootstrap configures")
            .resolve()
            .expect("busybox resolves")
    }

    /// The refusal `build()` gives for `plan`, under `configure`.
    fn refuses_plan(plan: Plan, configure: impl FnOnce(AlpineBuilder) -> AlpineBuilder) -> String {
        let builder = Alpine::builder("v3.23")
            .architecture("x86_64")
            .mirror("http://mirror.invalid/alpine")
            .extract_only(true)
            .fetcher(canned())
            .plan(plan);
        match configure(builder).build() {
            Err(AlpineError::Config { reason }) => reason,
            other => panic!("expected a configuration refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_plan_resolved_for_another_architecture_is_refused_at_build() {
        // Refused where the configuration is frozen, rather than after the
        // first package has downloaded, as a per-package "states architecture"
        // error the run would otherwise end in.
        let mut plan = resolved_plan();
        plan.architecture = "aarch64".to_string();
        let reason = refuses_plan(plan, |builder| builder);
        assert!(reason.contains("aarch64"), "{reason}");
        assert!(reason.contains("x86_64"), "{reason}");
    }

    #[test]
    fn what_a_plan_or_a_pin_states_reaches_a_refusal_with_its_control_characters_escaped() {
        // A plan document is a file the caller may have taken from elsewhere,
        // and nothing holds its header or its index stanzas to an alphabet.
        use crate::failure::hostile::{TEXT as HOSTILE, assert_escaped};
        let mut plan = resolved_plan();
        plan.architecture = HOSTILE.to_string();
        let reason = refuses_plan(plan.clone(), |builder| builder);
        assert!(
            reason.contains("the plan resolves architecture"),
            "{reason}"
        );
        assert_escaped(&reason);
        let pinned = Alpine::builder("v3.23")
            .architecture("x86_64")
            .mirror("http://mirror.invalid/alpine")
            .fetcher(canned())
            .pin(plan)
            .build();
        match pinned {
            Err(AlpineError::Config { reason }) => {
                assert!(reason.contains("the pin resolves architecture"), "{reason}");
                assert_escaped(&reason);
            }
            other => panic!("expected the pin refused, got {other:?}"),
        }

        for (release, component) in [(HOSTILE, Some("main")), ("v3.23", Some(HOSTILE))] {
            let mut plan = resolved_plan();
            plan.indexes[0].release = release.to_string();
            plan.indexes[0].component = component.map(str::to_string);
            let reason = refuses_plan(plan, |builder| builder);
            assert!(reason.contains("the plan's index 0"), "{reason}");
            assert_escaped(&reason);
        }

        // A package's name is admitted before a refusal names it bare, so one
        // that names no index the plan records is refused for its name first.
        let mut plan = resolved_plan();
        plan.packages[0].name = HOSTILE.to_string();
        plan.packages[0].index = plan.indexes.len();
        let reason = refuses_plan(plan, |builder| builder);
        assert!(reason.contains("addressed by"), "{reason}");
        assert_escaped(&reason);
    }

    #[test]
    fn a_plan_naming_one_package_twice_is_refused_at_build() {
        // A root holds one package of a name. Installed, the second entry would
        // write a second installed record, archive its scripts twice and run
        // them twice; the refusal is the one a pin naming a package twice gets.
        let mut plan = resolved_plan();
        let mut again = plan.packages[0].clone();
        again.version = "0.1-r0".to_string();
        plan.packages.push(again);
        let reason = refuses_plan(plan.clone(), |builder| builder);
        assert!(reason.contains("twice"), "{reason}");
        assert!(reason.contains(&plan.packages[0].name), "{reason}");

        // Identical entries are no less a duplicate.
        let mut plan = resolved_plan();
        let first = plan.packages[0].clone();
        plan.packages.push(first);
        let reason = refuses_plan(plan, |builder| builder);
        assert!(reason.contains("twice"), "{reason}");
    }

    #[test]
    fn a_builder_naming_no_architecture_adopts_the_plans() {
        // The other half of the check above, and the reason it is not a trap: a
        // plan states which architecture it is for, so refusing one the caller
        // never contradicted — over a host default they never chose — would be a
        // confusing rejection. The Debian builder adopts a plan's architecture
        // for exactly this reason, and a pin's the same way.
        let mut plan = resolved_plan();
        plan.architecture = "aarch64".to_string();
        for package in &mut plan.packages {
            package.architecture = "aarch64".to_string();
        }
        let alpine = Alpine::builder("v3.23")
            .mirror("http://mirror.invalid/alpine")
            .extract_only(true)
            .fetcher(canned())
            .plan(plan)
            .build()
            .expect("the plan states the architecture");
        assert_eq!(alpine.architecture, "aarch64");
    }

    #[test]
    fn a_plan_whose_index_is_not_the_one_configured_in_that_slot_is_refused() {
        // The correspondence is positional and a package's URL is composed from
        // the configured mirror with the plan's own release and component, so a
        // mismatched slot composes a directory no mirror serves. Without this
        // the whole mirror walk 404s and blames mirrors that were never asked
        // for that directory.
        let mut plan = resolved_plan();
        plan.indexes[0].component = Some("community".to_string());
        let reason = refuses_plan(plan, |builder| builder);
        assert!(reason.contains("v3.23/community"), "{reason}");
        assert!(reason.contains("v3.23/main"), "{reason}");

        // The mirror is deliberately not compared: a plan carried to another
        // configuration fetches from that configuration's mirrors, which is
        // what makes it portable.
        let mut moved = resolved_plan();
        moved.indexes[0].mirror = "http://elsewhere.invalid/alpine".to_string();
        Alpine::builder("v3.23")
            .architecture("x86_64")
            .mirror("http://mirror.invalid/alpine")
            .extract_only(true)
            .fetcher(canned())
            .plan(moved)
            .build()
            .expect("a plan resolved elsewhere still installs here");
    }

    #[test]
    fn a_plan_naming_a_package_by_a_path_is_refused_at_build() {
        // `Plan` is public and `Clone`, so a plan taken from `resolve()` and
        // edited reaches `build()` without having passed the index's gate. The
        // name composes the cache path the downloaded bytes are published at,
        // before anything has checked what they are.
        let mut plan = resolved_plan();
        plan.packages[0].name = "../../escaped".to_string();
        let reason = refuses_plan(plan, |builder| builder);
        assert!(reason.contains("addressed by"), "{reason}");
    }

    #[test]
    fn a_plan_entry_no_index_could_have_published_is_refused_at_build() {
        // The same gates a document passes as it is read, for a `Plan` edited
        // in code: an entry's architecture is written into the installed
        // database as it stands, and its identity is compared exactly.
        let mut plan = resolved_plan();
        plan.packages[0].architecture = "aarch64".to_string();
        let reason = refuses_plan(plan, |builder| builder);
        assert!(reason.contains("aarch64"), "{reason}");

        let mut plan = resolved_plan();
        plan.packages[0].architecture = "noarch".to_string();
        Alpine::builder("v3.23")
            .architecture("x86_64")
            .mirror("http://mirror.invalid/alpine")
            .extract_only(true)
            .fetcher(canned())
            .plan(plan)
            .build()
            .expect("noarch belongs to every architecture");

        let mut plan = resolved_plan();
        plan.packages[0].control_identity = "Q1short=".to_string();
        let reason = refuses_plan(plan, |builder| builder);
        assert!(reason.contains("control identity"), "{reason}");
    }

    #[test]
    fn a_plan_beside_a_resolution_of_its_own_is_refused() {
        // Each of these describes a resolution, and a plan is one already; the
        // bootstrap would install the plan and silently drop the rest.
        for (what, configure) in [
            (
                "include",
                Box::new(|builder: AlpineBuilder| builder.include(["busybox"]))
                    as Box<dyn FnOnce(AlpineBuilder) -> AlpineBuilder>,
            ),
            (
                "exclude",
                Box::new(|builder: AlpineBuilder| builder.exclude(["busybox"])),
            ),
            (
                "pin",
                Box::new(|builder: AlpineBuilder| builder.pin(resolved_plan())),
            ),
        ] {
            let reason = refuses_plan(resolved_plan(), configure);
            assert!(reason.contains(what), "{what}: {reason}");
            assert!(reason.contains("drop one of the two"), "{what}: {reason}");
        }
    }
}
