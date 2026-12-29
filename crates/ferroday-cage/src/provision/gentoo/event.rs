//! What a Gentoo resolution, bootstrap or install reports as it goes
//! ([`GentooEvent`]), and the observer that receives it and may stop the work
//! ([`GentooObserver`]).

use std::path::Path;

use super::plan::Plan;
use super::stage3::Stage3;

/// Something the Gentoo provisioner is doing, reported to a [`GentooObserver`].
///
/// [`Gentoo::observe`] binds the sink that receives these, on a run and on the
/// read-half calls no run drives alike.
///
/// [`Gentoo::observe`]: crate::provision::gentoo::Gentoo::observe
#[derive(Debug)]
#[non_exhaustive]
pub enum GentooEvent<'a> {
    /// A URL is being fetched: a signed document, the stage3 tarball, the
    /// binary-package index, or a binary package.
    #[non_exhaustive]
    Fetching {
        /// The URL.
        url: &'a str,
    },
    /// The install closure has been resolved, carrying the plan the install
    /// wave will merge, or a replayed plan has been held to what the root
    /// already has.
    ///
    /// Emitted by every call that answers with a plan or installs one, once:
    /// [`resolve_packages`], [`stage_layer`] and a bootstrap with packages to
    /// install. An install emits it before the first package is downloaded, so a
    /// consumer sees exactly what a run installs without a separate pass, as the
    /// other layers report theirs. The plan holds what the root is missing rather
    /// than what the request names, since a stage3 already answers most of a
    /// closure, and [`Plan::size`] is what its packages weigh on the wire.
    ///
    /// [`resolve_packages`]: crate::provision::gentoo::Observed::resolve_packages
    /// [`stage_layer`]: crate::provision::gentoo::Observed::stage_layer
    #[non_exhaustive]
    Resolved {
        /// The plan the install wave will merge.
        plan: &'a Plan,
    },
    /// A tarball is being digested and compared against the signed document.
    ///
    /// Reported for a fresh download and a cache hit alike, both going through
    /// the same check: a file in the cache is bytes on a disk this crate does
    /// not own, so it is verified on the read rather than trusted for having
    /// been verified once. A cache hit that does not verify is downloaded
    /// again, so this is followed by a [`Fetching`](Self::Fetching) and a
    /// second `Verifying`.
    #[non_exhaustive]
    Verifying {
        /// The tarball, in the cache.
        path: &'a Path,
    },
    /// A verified tarball is being extracted into the root.
    #[non_exhaustive]
    Extracting {
        /// The tarball, in the cache.
        path: &'a Path,
    },
    /// The binary-package index has been read.
    #[non_exhaustive]
    Index {
        /// How many published builds it names.
        builds: usize,
        /// How many stanzas were read and not kept: a record missing a field a
        /// build needs, or stating one this layer cannot act on or a plan
        /// cannot record. That is a `CPV` it cannot split or a name the
        /// specification does not permit, a path that would not stay inside
        /// the archive, an MD5, build id or size that is not one, dependency
        /// classes it cannot read, an empty slot, a value folded over several
        /// lines, or a field longer than a record may state. A live archive
        /// reports zero.
        skipped: usize,
        /// The epoch the index states it was generated at, where it states one.
        ///
        /// Nothing signs the index, so this is a mirror's claim rather than a
        /// verified fact.
        generated: Option<i64>,
    },
    /// A runtime-dependency cycle was broken to produce an install order.
    ///
    /// Gentoo's runtime graph has them, and portage breaks them too. Each cycle
    /// is reported once. It is broken only once nothing else can merge, and
    /// only where it waits on nothing outside itself. The rule is stable — the
    /// first of its packages in name order merges first — so a cycle broken in
    /// one run is broken the same way in the next.
    #[non_exhaustive]
    DependencyCycle {
        /// The packages that form the cycle, in name order, as
        /// `category/name-version`: each depends on every other, directly or
        /// through the rest.
        packages: &'a [String],
    },
    /// An atom nothing published can satisfy.
    ///
    /// Reported for every such atom before the run fails, so a caller fixing an
    /// install list sees the whole list rather than the first entry of it.
    #[non_exhaustive]
    Unsatisfiable {
        /// The atom, as it was written.
        atom: &'a str,
        /// Who asked for it: the install list, or the package whose dependency
        /// it is.
        required_by: &'a str,
        /// What the wall was, in the sentence "no build ...": the name, the
        /// version, the slot, or a USE flag.
        reason: &'a str,
    },
    /// A verified package is being merged into the root and registered.
    #[non_exhaustive]
    Merging {
        /// The package, as `category/name`.
        package: &'a str,
        /// The version being merged.
        version: &'a str,
    },
    /// A blocker matched something the root has or the resolution chose.
    ///
    /// The blocker is one a chosen build states, or one a package the root
    /// already has states against a chosen build. Portage refuses either.
    #[non_exhaustive]
    Conflict {
        /// The blocker atom, as it was written.
        atom: &'a str,
        /// The package that states it, as `category/name-version`.
        stated_by: &'a str,
        /// Whether the package that states it is already in the root, rather
        /// than a build this same resolution chose.
        ///
        /// The root, and not a base: an install wave resolves against
        /// everything the tree it merges into holds, a layered build's base
        /// and its upper together, where a Debian layer's
        /// `DebianEvent::Conflict` tells the base apart from the increment.
        stated_in_root: bool,
        /// What it matched, as `category/name-version`.
        blocks: &'a str,
        /// Whether what it matched is already in the root, rather than
        /// something this same resolution would install.
        installed: bool,
    },
    /// A build the resolution would have chosen occupies a slot of a package
    /// something already holds.
    ///
    /// Portage keeps one instance per `(package, slot)` and reports a root
    /// holding two as a conflict, so this is refused rather than merged. It is
    /// reached whenever the closure constrains one package from two directions
    /// at once — an atom holding it below a version and another holding it at or
    /// above one — and whenever an atom is answered only by a version later
    /// than the one the root already has in that slot, since merging installs
    /// beside what is there rather than replacing it.
    #[non_exhaustive]
    Occupied {
        /// The package, as `category/name`.
        package: &'a str,
        /// The slot both would occupy, without a sub-slot.
        slot: &'a str,
        /// What holds the slot, as `category/name-version` — and `build N` as
        /// well, where it is a build this same resolution chose.
        held: &'a str,
        /// The build that would have joined it, as `category/name-version
        /// build N`.
        second: &'a str,
        /// Whether what holds the slot is already in the root or would be
        /// installed by this same resolution.
        installed: bool,
        /// The atom that asked for the second, as it was written.
        atom: &'a str,
        /// Who asked for it: the caller, or the package whose dependency it is.
        required_by: &'a str,
    },
    /// The root's own package database has been read, before a resolution or
    /// a replayed plan is held to it.
    #[non_exhaustive]
    Database {
        /// How many installed packages it describes.
        packages: usize,
        /// How many entry directories it holds that name no package, which
        /// were left out as portage leaves them out; see
        /// [`Installed::skipped`]. A root portage built reports zero.
        ///
        /// [`Installed::skipped`]: crate::provision::gentoo::installed::Installed::skipped
        skipped: usize,
    },
    /// A package was merged whose phase functions a binary install runs, and
    /// which this layer does not run.
    ///
    /// Portage runs a binary package's `pkg_setup`, `pkg_preinst` and
    /// `pkg_postinst` as it merges one. Those are bash functions of the
    /// package's ebuild environment, which need the guest's package manager, so
    /// a merge here lays the image down and registers the entry without them.
    /// This names the ones the package defines, from the `DEFINED_PHASES` its
    /// own metadata states, so a caller can tell which merged packages still
    /// want them run, such as an `acct-user` package whose account does not
    /// exist yet. Running them takes portage inside the sandbox, as the
    /// guide's Gentoo chapter sets out.
    #[non_exhaustive]
    PhasesNotRun {
        /// The package, as `category/name`.
        package: &'a str,
        /// The version merged.
        version: &'a str,
        /// The phases it defines that a binary install runs, without their
        /// `pkg_` prefix, in the order portage runs them.
        phases: &'a [&'a str],
    },
    /// A package was merged over paths the root already held something other
    /// than a directory at, which its merge replaced.
    ///
    /// Portage's default `protect-owned` refuses a merge whose files another
    /// package owns. This layer replaces them, as a tar extraction does, and
    /// the entry that owned one keeps its `CONTENTS` line, so two entries claim
    /// it. A plan that merges two packages shipping one file therefore builds a
    /// root whose file is the later one's, and this names the paths.
    #[non_exhaustive]
    Replaced {
        /// The package, as `category/name`.
        package: &'a str,
        /// The version merged.
        version: &'a str,
        /// The paths it replaced, relative to the root, as its image names
        /// them, in the order it laid them down.
        paths: &'a [String],
    },
    /// The variant has been resolved to a build, carrying the stage3 a
    /// bootstrap will install.
    ///
    /// Emitted mid-bootstrap, once the resolution has produced an answer and
    /// before the tarball is downloaded, so a consumer sees exactly what
    /// [`provision::ensure`](crate::provision::ensure) chose without a separate
    /// [`Gentoo::resolve`] pass. Where the caller carried a [`Stage3`] over with
    /// [`GentooBuilder::stage3`] that answer is the one they supplied, and
    /// nothing was fetched or verified to arrive at it.
    ///
    /// [`Gentoo::resolve`]: crate::provision::gentoo::Gentoo::resolve
    /// [`GentooBuilder::stage3`]: crate::provision::gentoo::GentooBuilder::stage3
    #[non_exhaustive]
    Stage3Chosen {
        /// The stage3 the bootstrap will install.
        stage3: &'a Stage3,
    },
    /// The install closure is being resolved, the binary-package index read.
    Resolving,
    /// A package is being downloaded into the package cache.
    #[non_exhaustive]
    Downloading {
        /// The package, as `category/name`.
        package: &'a str,
        /// Its position among the packages being downloaded, from 1.
        index: usize,
        /// How many packages are being downloaded, which is the plan's total
        /// less the packages the cache holds an entry for. An entry that then
        /// fails its check is fetched again, and is not counted.
        total: usize,
    },
}

/// Receives progress from a Gentoo resolution or bootstrap, and decides whether
/// it should stop.
///
/// Bound for one call with [`Gentoo::observe`]. A closure is an observer, so a
/// caller that only wants events writes one and never names the trait; a caller
/// that also wants to *stop* the work implements this and answers its
/// [`cancelled`](GentooObserver::cancelled).
///
/// Every method has a default body, so a later release adding one does not
/// break an implementation.
///
/// [`Gentoo::observe`]: crate::provision::gentoo::Gentoo::observe
pub trait GentooObserver {
    /// Receives one progress event.
    fn progress(&mut self, event: GentooEvent<'_>) {
        let _ = event;
    }

    /// Whether the work should stop.
    ///
    /// Consulted at the boundaries where stopping is clean — a mirror in a
    /// walk, a package boundary, a batch of downloads, either side of a long
    /// download — and on each write of a download's body. Returning
    /// `true` aborts with [`GentooError::Cancelled`], and a run driven through
    /// [`provision::ensure`](crate::provision::ensure) then removes the staging
    /// tree, so a cancelled bootstrap leaves no destination behind.
    ///
    /// The default is `false`: work that is never cancelled.
    ///
    /// [`GentooError::Cancelled`]: crate::provision::gentoo::error::GentooError::Cancelled
    fn cancelled(&mut self) -> bool {
        false
    }
}
