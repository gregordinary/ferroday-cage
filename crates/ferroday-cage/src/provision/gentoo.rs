//! The Gentoo userland provisioner: bootstrap a rootfs from a signed stage3,
//! and install prebuilt packages into it.
//!
//! A run is two waves, and a run that asks for no package is the first alone,
//! byte for byte:
//!
//! 1. Resolve a stage3 variant to the build the archive currently publishes,
//!    verify the signed documents that vouch for it, and extract the tarball.
//! 2. Read the extracted root's own package database, resolve the caller's
//!    atoms against it and the binary-package index, and fetch, verify and
//!    merge what is missing.
//!
//! # Resolution starts from a populated root
//!
//! That is the shape neither of the other two userlands has, and it decides the
//! resolver's inputs rather than being a detail of them. Debian and Alpine
//! bootstrap from nothing, so their resolvers start with an empty root and the
//! archive is the only source of truth. A stage3 arrives with 296 packages
//! already installed and a database describing them, so resolution here asks
//! what is *missing* — and it is measurably load-bearing, because one of those
//! 296 has no binary package in the archive at all.
//!
//! # What binds the archive together
//!
//! One key, vouching for cleartext-signed documents that vouch for the bytes:
//!
//! ```text
//! vendored release certificates
//!   -> latest-stage3.txt      (cleartext-signed)  the variants, their sizes
//!   -> <tarball>.DIGESTS      (cleartext-signed)  the tarball's SHA-512
//!   -> <tarball>              (bytes)             verified, then extracted
//!
//! vendored release certificates
//!   -> <package>/Manifest     (cleartext-signed)  each member's SHA-512
//!   -> the members            (bytes)             verified, then read
//! ```
//!
//! The release certificates are the part of Gentoo's vendored service-key
//! bundle that Gentoo's own tooling trusts for these documents: the ones
//! `sec-keys/openpgp-keys-gentoo-release` installs.
//!
//! The subkey that signs a package's `Manifest` is the one that signs the
//! pointer and the digest documents, so the binary-package half adds no trust
//! anchor: the crate's OpenPGP verification is called on one more document.
//!
//! That is the same shape Debian's release chain has, and it is verified with
//! the same machinery: the crate's OpenPGP verification establishes each
//! document's authenticity, and the digest it carries is what the fetched bytes
//! are held to. A `.sha256` sidecar sits beside every tarball and is never read
//! — nothing signs it, and a chain resting on an unauthenticated file is not a
//! chain.
//!
//! What no signature covers is the binary-package index, in any form, so a
//! mirror decides which builds a resolution chooses and what it is told about
//! them. A `Manifest` carries no field naming the package, so without more a
//! genuine, correctly signed *other* package would pass every check. Each
//! container is therefore held, after its `Manifest` verifies, to the plan
//! entry the resolution produced. Its signed metadata must name the package and
//! build the entry names. It must state the slot, USE flags, dependencies and
//! build time the index stated, which the resolution acted on. It must be built
//! for a target the root's own packages were built for. The container must also
//! have the MD5 the index stated, so a plan pins the exact containers it
//! resolved.
//!
//! Two gaps stay open, and both are facts about the archive rather than about
//! this layer. Nothing Gentoo signs names the binhost, and binhosts that share a
//! target differ only in compiler flags. A mirror serving one such binhost's
//! index and containers in place of another's, `x86-64-v3` for `x86-64`, passes
//! every check a live resolution makes. A plan resolved from the right binhost
//! is not open to it on replay, since the MD5s it records are that binhost's.
//! And nothing vouches for the index's own freshness, so the rollback the
//! stage3's signed timestamp shuts is open here.

mod atom;
mod builder;
mod digests;
mod error;
mod event;
mod gpkg;
mod index;
mod install;
mod installed;
mod keyring;
mod plan;
mod pointer;
mod resolve;
mod stage3;
mod vdb;
mod version;

pub use super::openpgp::Expiry;
pub use builder::GentooBuilder;
pub use error::GentooError;
pub use event::{GentooEvent, GentooObserver};
pub use index::Catalogue;
pub use installed::{Installed, InstalledPackage, installed};
pub use keyring::CertificateHorizon;
pub use plan::{Plan, PlannedPackage};
pub use stage3::{Stage3, Variants};

use std::fmt;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::digest::{self, Digest};
use super::error::ProvisionError;
use super::layer::{BuildLayer, Staging};
use super::observe::layer_observer;
use super::openpgp::Keyring;
use super::{Delegate, Fetch, PackageCache, ProvisionRequest, Provisioner, Tarball, cache};
use crate::IdentityMap;
use install::cached_or_fetched;
use stage3::{Resolution, kept_digests};

/// The archive the layer reads unless the caller names another.
const DEFAULT_MIRROR: &str = "http://distfiles.gentoo.org";

/// How old a pointer may be before the layer refuses to act on it, unless the
/// caller says otherwise.
///
/// About four regeneration cycles. The document is rebuilt for every
/// architecture on a weekly schedule whether or not new builds landed in it, so
/// a live archive never approaches this; what it bounds is a mirror replaying a
/// correctly signed document long after it stopped being current.
const DEFAULT_MAX_POINTER_AGE: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// The ceiling on a binary package's metadata archive, which the container
/// declares no length for until its Manifest has been read.
///
/// The largest a real one runs to is a few tens of kilobytes; this is far above
/// that and far below a bound that means nothing. It applies to the compressed
/// member, and again to the contents of every entry it inflates to, those the
/// layer does not keep included, since a decompression bomb spends its bytes
/// in the second.
const MAX_METADATA_BYTES: u64 = 16 * 1024 * 1024;

/// The most paths one binary package may ship.
///
/// Every one becomes a line of the database entry's `CONTENTS`, held in memory
/// until the entry is written. The largest package Gentoo publishes ships tens
/// of thousands; this is an order above that, and it bounds what a container
/// whose length passed the index's `SIZE` can still make the merge spend.
const MAX_CONTENTS_ENTRIES: usize = 1_000_000;

/// Where portage keeps its database inside a root.
///
/// Here rather than in either half that names it, because the pair is what must
/// agree: [`vdb`] writes an entry under this path and [`installed`] reads one
/// back, and a spelling that moved in one alone would register packages where
/// the layer will not find them — resolution would report a populated root as
/// empty and install every dependency it already had.
pub(super) const DB_DIR: &str = "var/db/pkg";

/// The file inside a database entry holding the ordinal the package's merge
/// was stamped with.
///
/// Here for the reason [`DB_DIR`] is: [`vdb`] writes it and [`installed`]
/// reads it back, and the merge ordinal continues from the greatest one the
/// entries record. A spelling that moved in one alone would have a merge
/// reissue an ordinal an entry already carries.
pub(super) const COUNTER_FILE: &str = "COUNTER";

/// The file inside a database entry naming the MD5 of the binary package it was
/// merged from, where it was merged from one.
///
/// Here for the reason [`COUNTER_FILE`] is: [`vdb`] writes it, and
/// [`installed`] reads it back to tell which build a replayed plan finds the
/// root already holding.
pub(super) const BINPKGMD5_FILE: &str = "BINPKGMD5";

/// The suffix of the cache a run downloads into when the caller named no
/// directory of their own.
const STAGE3_CACHE: &str = ".fcage-stage3";

/// A Gentoo stage3 bootstrap, configured then run.
///
/// The architecture is the tree the archive publishes under — `amd64`, `arm64`,
/// `x86` — and names a directory in every URL the layer fetches.
///
/// # Example
///
/// ```
/// use ferroday_cage::provision::gentoo::Gentoo;
///
/// # fn main() -> Result<(), ferroday_cage::provision::gentoo::GentooError> {
/// let gentoo = Gentoo::builder("amd64").build()?;
/// // Every certificate the crate would verify a document against, with the
/// // date its authority lapses.
/// assert!(gentoo.keyring_horizon().iter().any(|held| held.signs));
/// # Ok(())
/// # }
/// ```
pub struct Gentoo {
    /// The architecture every document is read for, and a directory in each
    /// URL the layer fetches.
    architecture: String,
    /// The variant to resolve, where the caller named one.
    variant: Option<String>,
    /// The binhost sub-architecture to install binary packages from, where the
    /// caller named one.
    binhost: Option<String>,
    /// The atoms to install from the binhost, parsed at build time so a
    /// misspelled one is refused before anything is fetched.
    install: Vec<atom::Atom>,
    /// The USE flags the caller would rather a build carried, in the order they
    /// were named.
    prefer_use: Vec<resolve::Preference>,
    /// A resolution to install instead of performing one, where the caller
    /// supplied a plan.
    plan: Option<Plan>,
    /// The root a layered build stages its increment over, where the caller
    /// named one.
    base_layer: Option<PathBuf>,
    /// The build directory to resolve within instead of the one the pointer
    /// currently names, where the caller pinned one.
    build_id: Option<String>,
    /// A resolution to act on instead of performing one, where the caller
    /// carried one over from an earlier call.
    stage3: Option<Stage3>,
    /// How old a pointer may be, or `None` where the caller cleared the bound.
    max_pointer_age: Option<Duration>,
    /// The archives to read, the primary first.
    mirrors: Vec<String>,
    /// Where the tarball is kept across runs, where the caller named a place.
    cache_dir: Option<PathBuf>,
    /// The certificates every signed document is verified against.
    keyring: Keyring,
    /// The transport every fetch goes through.
    fetcher: Box<dyn Fetch>,
}

impl fmt::Debug for Gentoo {
    /// Renders the configuration. The keyring is not rendered: it is a fixed
    /// trust anchor, and what a reader can act on about it is
    /// [`keyring_horizon`](Gentoo::keyring_horizon) rather than its bytes. The
    /// transport is named by neither its type nor its state, a `Fetch` being a
    /// caller's value this crate knows nothing renderable about.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gentoo")
            .field("architecture", &self.architecture)
            .field("variant", &self.variant)
            .field("binhost", &self.binhost)
            .field("install", &self.install)
            .field("prefer_use", &self.prefer_use)
            .field("plan", &self.plan)
            .field("base_layer", &self.base_layer)
            .field("build_id", &self.build_id)
            .field("stage3", &self.stage3)
            .field("max_pointer_age", &self.max_pointer_age)
            .field("mirrors", &self.mirrors)
            .field("cache_dir", &self.cache_dir)
            .field("fetcher", &Delegate("dyn Fetch"))
            .finish_non_exhaustive()
    }
}

impl Gentoo {
    /// The architecture the layer reads the archive for.
    pub fn architecture(&self) -> &str {
        &self.architecture
    }

    /// What each certificate this layer trusts can still be trusted to do, and
    /// until when, in the order the keyring holds them.
    ///
    /// The certificates are Gentoo's release certificates, those
    /// `sec-keys/openpgp-keys-gentoo-release` installs, which are the ones
    /// Gentoo's own tooling verifies its releases and binary packages against.
    /// The vendored keyring holds Gentoo's whole service-key bundle, and a
    /// signature by any other certificate in it is refused, so none is
    /// reported.
    ///
    /// Gentoo publishes no deadline on the keyring itself, and nothing makes
    /// its certificates lapse together, so this is how a caller learns the
    /// anchor is ageing before an archive fetch tells them. The judgement is the
    /// verification's own rather than a second reading of the same certificates,
    /// so what is reported here is what a signature would actually be held to.
    ///
    /// The list does not reduce to one date, and
    /// [`CertificateHorizon`] says why: the keyring records which certificates
    /// could sign, never which one the archive signs with. A caller acting on a
    /// single number takes it from the certificate that verified a document it
    /// actually read.
    ///
    /// The judgement is made as of the system clock. One that reads before the
    /// Unix epoch judges every certificate as of the epoch, before any of them
    /// existed, so each reports that it cannot sign; on such a clock every
    /// document's verification is refused.
    pub fn keyring_horizon(&self) -> Vec<CertificateHorizon> {
        self.keyring
            .horizon()
            .into_iter()
            .map(|held| CertificateHorizon {
                fingerprint: held.fingerprint,
                user_id: held.user_id,
                expires: held.expires,
                signs: held.signs,
            })
            .collect()
    }

    /// The stage3 variants the architecture publishes, from the signed
    /// enumeration.
    ///
    /// The read half of a resolution: it fetches the pointer document, verifies
    /// it against the keyring, and reports what it names. Nothing is downloaded.
    ///
    /// # Errors
    ///
    /// Returns [`GentooError::Fetch`] when no mirror serves the pointer,
    /// [`GentooError::Signature`] when what one served does not verify,
    /// [`GentooError::Stale`] when the pointer is older than
    /// [`max_pointer_age`](GentooBuilder::max_pointer_age), and
    /// [`GentooError::Document`] when it names no stage3 this crate can address.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use ferroday_cage::provision::gentoo::Gentoo;
    ///
    /// # fn main() -> Result<(), ferroday_cage::provision::gentoo::GentooError> {
    /// let mut gentoo = Gentoo::builder("amd64").build()?;
    /// let variants = gentoo.variants()?;
    /// assert!(variants.contains("amd64-openrc"));
    /// # Ok(())
    /// # }
    /// ```
    pub fn variants(&mut self) -> Result<Variants, GentooError> {
        self.observe(&mut Silent).variants()
    }

    /// What the configured binhost publishes.
    ///
    /// The read half of an install: it fetches the binary-package index,
    /// parses it, and reports the names and versions it names. Nothing is
    /// downloaded, so this serves an architecture the host could never run.
    ///
    /// Nothing signs the index, and no amount of asking would change that —
    /// Gentoo publishes no signature over it in any form. Every package it
    /// names carries a cleartext-signed `Manifest` of its own, which is what an
    /// install verifies; the index decides which package is asked for, and a
    /// hostile mirror can therefore decide that. An install holds each
    /// container's signed metadata to what the index said about it, which
    /// [`GentooError::Container`] describes.
    ///
    /// # Errors
    ///
    /// Returns [`GentooError::Config`] when no binhost sub-architecture was
    /// named, [`GentooError::Fetch`] when no mirror serves the index, and
    /// [`GentooError::Index`] when what one served could not be read as one.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use ferroday_cage::provision::gentoo::Gentoo;
    ///
    /// # fn main() -> Result<(), ferroday_cage::provision::gentoo::GentooError> {
    /// let mut gentoo = Gentoo::builder("amd64").binhost("x86-64").build()?;
    /// let catalogue = gentoo.packages()?;
    /// println!("{} packages in {} builds", catalogue.len(), catalogue.builds());
    /// # Ok(())
    /// # }
    /// ```
    pub fn packages(&mut self) -> Result<Catalogue, GentooError> {
        self.observe(&mut Silent).packages()
    }

    /// What installing the configured atoms into the root at `root` would
    /// install.
    ///
    /// The read half of an install wave: it fetches the index, reads what
    /// `root` already has, resolves the two against each other and reports the
    /// [`Plan`]. Nothing is downloaded and nothing is merged.
    ///
    /// # Why this takes a root
    ///
    /// Because on this archive the answer has no meaning without one, and that
    /// is the shape neither of the other userlands has. A stage3 arrives with
    /// 296 packages already installed, and one of them — `app-crypt/pinentry` —
    /// the binhost does not publish in any version. It is in `dev-vcs/git`'s
    /// runtime closure, so resolving git against an empty root does not merely
    /// produce a larger plan: it fails, on an atom the real root answers.
    ///
    /// So `root` is the root the packages would be installed into: the one a
    /// bootstrap has already published, or the base of a layered build. A
    /// resolution against a root that does not exist yet is a resolution
    /// against nothing, which this archive does not support and which a
    /// signature that defaulted the root would quietly produce.
    ///
    /// # Errors
    ///
    /// Returns [`GentooError::Config`] when no binhost or no atom was named,
    /// [`GentooError::Fetch`] or [`GentooError::Index`] for an index that
    /// cannot be read, [`GentooError::Database`] for a root whose own database
    /// cannot be, and [`GentooError::Resolve`] for a request the binhost cannot
    /// satisfy — naming every atom it could not answer and every conflict it
    /// met, rather than only the first.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use ferroday_cage::provision::gentoo::Gentoo;
    ///
    /// # fn main() -> Result<(), ferroday_cage::provision::gentoo::GentooError> {
    /// let mut gentoo = Gentoo::builder("amd64")
    ///     .binhost("x86-64")
    ///     .install(["dev-vcs/git"])
    ///     .build()?;
    /// let plan = gentoo.resolve_packages("/var/lib/machines/gentoo")?;
    /// for package in &plan.packages {
    ///     println!("{}-{} build {}", package.name, package.version, package.build_id);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// A resolution reports which atom blocked which, which packages form a
    /// cycle, and which slot two builds contended for. Those are events rather
    /// than part of the plan, so a caller that wants them binds a sink with
    /// [`observe`](Self::observe) and calls
    /// [`Observed::resolve_packages`] instead.
    pub fn resolve_packages(&mut self, root: impl AsRef<Path>) -> Result<Plan, GentooError> {
        self.observe(&mut Silent).resolve_packages(root)
    }
}

impl Gentoo {
    /// Resolves the configured variant to a build, and that build to the digest
    /// its bytes will be held to.
    ///
    /// The whole read half of a bootstrap: it fetches and verifies the pointer,
    /// matches the variant against what that names, then fetches and verifies
    /// the digest document beside the chosen build and reads the SHA-512 out of
    /// it. Where the [`cache_dir`](GentooBuilder::cache_dir) holds a copy of
    /// that document a provision kept, the copy is verified and read instead.
    /// Nothing is downloaded and nothing is written, so this serves an
    /// architecture the host could never run.
    ///
    /// A [`build_id`](GentooBuilder::build_id) resolves within that build
    /// directory instead of the one the pointer names, and skips the pointer
    /// entirely: a pin is a caller saying which build they want, and asking the
    /// archive which is current would not change the answer.
    ///
    /// # Errors
    ///
    /// As [`variants`](Self::variants), plus [`GentooError::Config`] when no
    /// variant was named or the named one is not in the enumeration — which
    /// names what the architecture does offer — and when a
    /// [`base_layer`](GentooBuilder::base_layer) is set, since a layered build
    /// downloads no stage3: [`resolve_packages`](Self::resolve_packages) over
    /// the base is its read half.
    pub fn resolve(&mut self) -> Result<Stage3, GentooError> {
        self.observe(&mut Silent).resolve()
    }
}

impl Provisioner for Gentoo {
    /// Provisions the configured variant into the request's staging directory.
    ///
    /// Reached through [`provision::ensure`](super::ensure), which supplies the
    /// staging directory, serializes concurrent callers, publishes the finished
    /// tree atomically and removes it on any failure — exactly as it does for
    /// every other provisioner.
    ///
    /// A run that has not resolved resolves as its first step, so a caller who
    /// only wants a root never has to.
    ///
    /// [`ProvisionRequest::cancelled`] is consulted at every step boundary and
    /// while the tarball is being written, which is where the time goes: one
    /// file of several hundred megabytes, with no package boundary to break it
    /// up.
    fn provision(&mut self, request: &ProvisionRequest<'_>) -> Result<(), ProvisionError> {
        self.provision_reporting(request, &mut Unbound { request })
    }
}

impl Gentoo {
    /// Binds a [`GentooObserver`] for one call, returning a view that reports
    /// to it.
    ///
    /// A closure is an observer, so a caller that only wants events writes one
    /// and never names the trait; a caller that also wants to *stop* the work
    /// implements [`GentooObserver`] and answers its
    /// [`cancelled`](GentooObserver::cancelled).
    ///
    /// The sink is borrowed for the returned value's lifetime, not the
    /// provisioner's, so a `Gentoo` outlives every observed call and whatever
    /// the sink borrows is free again as soon as the call ends:
    ///
    /// ```no_run
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use ferroday_cage::provision::gentoo::{Gentoo, GentooEvent};
    ///
    /// let mut gentoo = Gentoo::builder("amd64")
    ///     .binhost("x86-64")
    ///     .install(["dev-vcs/git"])
    ///     .build()?;
    /// let mut refused: Vec<String> = Vec::new();
    ///
    /// let mut sink = |event: GentooEvent<'_>| {
    ///     if let GentooEvent::Conflict { atom, blocks, .. } = event {
    ///         refused.push(format!("{atom} blocks {blocks}"));
    ///     }
    /// };
    /// let plan = gentoo.observe(&mut sink).resolve_packages("/var/lib/machines/gentoo");
    /// drop(sink);
    ///
    /// // `refused` is free here, and `gentoo` is still usable.
    /// println!("{} conflicts on the way to {:?}", refused.len(), plan.is_ok());
    /// # Ok(())
    /// # }
    /// ```
    pub fn observe<'o>(&'o mut self, sink: &'o mut dyn GentooObserver) -> Observed<'o> {
        Observed { gentoo: self, sink }
    }

    /// The body of [`Provisioner::provision`], reporting to `to`.
    fn provision_reporting(
        &mut self,
        request: &ProvisionRequest<'_>,
        to: Reporting<'_>,
    ) -> Result<(), ProvisionError> {
        super::preflight::whole_root_preflight(
            self.base_layer.is_some(),
            "provision::ensure",
            "Gentoo::stage_layer",
        )
        .map_err(|reason| ProvisionError::from(GentooError::config(reason)))?;
        let Resolution { stage3, fetched } = self.resolve_reporting(to)?;
        to.progress(GentooEvent::Resolved { stage3: &stage3 });
        // The resolution is two small documents and the download is not, so a
        // caller who cancelled during it should not be committed to the
        // download by having asked what would be downloaded.
        stop_if_cancelled(to)?;

        // The cache is the caller's if they named one, and otherwise a sibling
        // of the tree being built that goes with this frame however it ends: a
        // half-gigabyte download beside a root that was never published is not
        // something a later run would find and clear.
        let cache =
            PackageCache::beside(request.staging(), self.cache_dir.as_deref(), STAGE3_CACHE)?;
        let tarball = cache.path().join(stage3.file_name());
        // The digest document beside the tarball it vouches for, so a later
        // resolution of this build reads it back rather than asking an archive
        // that keeps a build for about five weeks.
        if let Some(document) = &fetched {
            let kept = kept_digests(cache.path(), stage3.file_name());
            super::write_atomically(&kept, document)
                .map_err(GentooError::at("keeping the digest document at", &kept))?;
        }

        // The bytes are verified before the extractor sees them, rather than
        // streamed through it as they arrive: an archive that turns out not to
        // be the one the signed document named would otherwise already have
        // written most of a root filesystem. The size the signed enumeration
        // recorded bounds what the download may spend.
        let suffix = self.url(&stage3.path);
        let verified = cached_or_fetched(
            self.fetcher.as_mut(),
            &self.mirrors,
            &suffix,
            cache::Entry {
                path: &tarball,
                dir: None,
                size: Some(stage3.size),
            },
            to,
            |file, to| {
                to.progress(GentooEvent::Verifying {
                    path: tarball.as_path(),
                });
                verify(file, &tarball, stage3.sha512())
            },
        )?;

        to.progress(GentooEvent::Extracting {
            path: tarball.as_path(),
        });
        // From the descriptor the digest pass read, rather than from the path
        // opened again. The cache is a caller's to share between runs, and
        // another run publishes its download by renaming a file over this name,
        // so a second open reads whatever the name binds by then: bytes nothing
        // verified, after a digest pass that reported success.
        Tarball::from_file(verified, &tarball).provision(request)?;
        // The stage3 is down, and the second wave neither reads the tarball nor
        // keeps its downloads here, so a cache that is the run's own goes now
        // rather than holding half a gigabyte or more through the install.
        drop(cache);

        // The second wave. A run that asked for no package stops here and has
        // done exactly what a stage3 bootstrap does, byte for byte.
        if self.install.is_empty() && self.plan.is_none() {
            return Ok(());
        }
        self.install_wave(request.staging(), None, to)?;
        Ok(())
    }

    /// Stages the configured install as a disposable overlay upper over the
    /// [`base_layer`](GentooBuilder::base_layer).
    ///
    /// A layered build provisions one base and stages each increment over it:
    /// the base is read-only, the increment lives in `upper`, and the
    /// [`BuildLayer`] returned removes the upper when it is dropped. Root a
    /// cage on
    /// [`overlay_rootfs(base, layer.path())`](crate::CageBuilder::overlay_rootfs)
    /// to build against the merged view.
    ///
    /// Resolution reads the merged view — the base's own database and whatever
    /// the upper already holds — so an increment installs what the base is
    /// missing and no more. The entries it writes land in the upper, and
    /// portage reading the merged root sees the base's and the increment's
    /// together.
    ///
    /// `upper` is created where it is absent, and any missing directory above it
    /// owner-only, since what the increment holds is live on the host. A call
    /// that fails and created it removes it, since a failure hands the caller no handle to drop. An
    /// `upper` that already existed is the caller's, and a failure leaves it in
    /// place, holding whatever the call merged into it. A resolution or a plan
    /// that is refused is refused before anything is merged.
    ///
    /// # Errors
    ///
    /// Returns [`ProvisionError`] wrapping [`GentooError::Config`] when no base
    /// layer is set, and the same failures an install wave reports otherwise.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use ferroday_cage::provision::gentoo::Gentoo;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut increment = Gentoo::builder("amd64")
    ///     .binhost("x86-64")
    ///     .install(["dev-vcs/git"])
    ///     .base_layer("/var/lib/machines/gentoo")
    ///     .build()?;
    /// let layer = increment.stage_layer("/var/tmp/build-upper")?;
    /// // Root a cage on the merged view; drop `layer` to revert the increment.
    /// # let _ = layer;
    /// # Ok(())
    /// # }
    /// ```
    pub fn stage_layer(&mut self, upper: impl AsRef<Path>) -> Result<BuildLayer, ProvisionError> {
        self.stage_layer_reporting(upper.as_ref(), &mut Silent)
    }

    /// The body of [`stage_layer`](Self::stage_layer), reporting to `to`.
    fn stage_layer_reporting(
        &mut self,
        upper: &Path,
        to: Reporting<'_>,
    ) -> Result<BuildLayer, ProvisionError> {
        let Some(base) = self.base_layer.clone() else {
            return Err(GentooError::config(
                "no base layer was named; call GentooBuilder::base_layer with the Gentoo root the \
                 increment is staged over",
            )
            .into());
        };
        // The guard is taken as the upper is created, not on the way out, so a
        // failure below disposes of a partly-installed increment instead of
        // orphaning it: there is no handle in an `Err` for the caller to drop.
        // It disposes only of an upper this call created. One that was already
        // there is the caller's, and may hold an earlier increment.
        //
        // Nothing here runs in a sandbox, so the increment was written by the
        // caller under no map but its own, and no delegate established one.
        let staging = Staging::begin(upper, IdentityMap::Single, None)?;
        self.install_wave(upper, Some(&base), to)?;
        Ok(staging.finish())
    }
}

/// Holds a tarball to the SHA-512 the signed document recorded, reading `file`
/// from its start, and returns the descriptor the digest was taken through.
///
/// The descriptor is the result, rather than a yes, because what is verified
/// is the file it reads: the extractor reads it again from the start, and a
/// path opened a second time names whatever the cache holds by then. `tarball`
/// names it in a refusal.
fn verify(mut file: File, tarball: &Path, expected: &Digest) -> Result<File, GentooError> {
    let (actual, _) = digest::stream(expected.algorithm(), &mut file)
        .map_err(GentooError::at("digesting", tarball))?;
    if actual != *expected {
        return Err(GentooError::Digest {
            subject: tarball.display().to_string(),
            expected: expected.clone(),
            actual,
        });
    }
    Ok(file)
}

layer_observer! {
    observer: GentooObserver,
    event: GentooEvent,
    layer: Gentoo,
    field: gentoo,
}

impl Observed<'_> {
    /// Reports what the architecture publishes. See [`Gentoo::variants`].
    pub fn variants(&mut self) -> Result<Variants, GentooError> {
        let pointer = self.gentoo.read_pointer(self.sink)?;
        Ok(Variants {
            published: pointer.published(),
            entries: pointer.entries().to_vec(),
        })
    }

    /// Reports what the binhost publishes. See [`Gentoo::packages`].
    pub fn packages(&mut self) -> Result<Catalogue, GentooError> {
        Ok(self.gentoo.read_index(self.sink)?.into_catalogue())
    }

    /// Resolves the install closure against `root`, reporting every refusal it
    /// met on the way. See [`Gentoo::resolve_packages`].
    pub fn resolve_packages(&mut self, root: impl AsRef<Path>) -> Result<Plan, GentooError> {
        let installed = installed::installed(root)?;
        self.gentoo.resolve_install(&installed, self.sink)
    }

    /// Resolves the configured variant to a build. See [`Gentoo::resolve`].
    pub fn resolve(&mut self) -> Result<Stage3, GentooError> {
        super::preflight::whole_root_preflight(
            self.gentoo.base_layer.is_some(),
            "Gentoo::resolve",
            "Gentoo::resolve_packages",
        )
        .map_err(GentooError::config)?;
        Ok(self.gentoo.resolve_reporting(self.sink)?.stage3)
    }

    /// Stages the configured install over the base layer. See
    /// [`Gentoo::stage_layer`].
    pub fn stage_layer(&mut self, upper: impl AsRef<Path>) -> Result<BuildLayer, ProvisionError> {
        self.gentoo.stage_layer_reporting(upper.as_ref(), self.sink)
    }
}

/// Where a step reports to.
///
/// A step never asks whether anything is listening: [`Silent`] is what an
/// unobserved call passes, [`Unbound`] is what a run through
/// [`provision::ensure`](super::ensure) with no sink bound passes, and a
/// caller's own sink is what [`Gentoo::observe`] passes.
type Reporting<'a> = &'a mut dyn GentooObserver;

/// Stops where the observer has cancelled the work.
///
/// Consulted at the boundaries where stopping is clean: nothing has been
/// published, and the staging tree [`provision::ensure`](super::ensure) removes
/// on any failure is what a partial bootstrap amounts to.
fn stop_if_cancelled(to: Reporting<'_>) -> Result<(), GentooError> {
    if to.cancelled() {
        return Err(GentooError::Cancelled);
    }
    Ok(())
}

/// Reads `bytes` as a gpkg container, for a fuzz target.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise_container(bytes: &[u8]) {
    gpkg::exercise(bytes);
}

/// Reads `text` as a runtime dependency class of an index record or a
/// database entry, for a fuzz target: it may not panic, and a class it reads
/// names no more atoms than its text has bytes.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise_dependencies(text: &[u8]) {
    let Ok(text) = std::str::from_utf8(text) else {
        return;
    };
    if let Ok(class) = index::read_class(text) {
        let atoms: usize = class.iter().map(atom::Dependency::atoms).sum();
        assert!(atoms <= text.len(), "{atoms} atoms from {text:?}");
    }
}

#[cfg(test)]
mod fixture;

#[cfg(test)]
mod tests;
