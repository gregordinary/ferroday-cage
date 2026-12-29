//! `/var/db/pkg`: what a Gentoo root already has, read from its own package
//! database.
//!
//! This is where the layer departs from the other two, and the departure is
//! structural rather than a detail. A Debian or Alpine bootstrap starts with an
//! empty root and the archive is the only source of truth, so resolution asks
//! what is *needed*. A Gentoo root arrives as a stage3, which unpacks with some
//! three hundred packages already installed and a database describing them, so
//! resolution here asks what is *missing*.
//!
//! That is load-bearing rather than an optimisation. Of the 292 packages in the
//! `amd64-openrc` stage3 this was measured on, 290 were exact `CPV` matches in
//! the binhost index, and two the binhost does not publish in any version at
//! all. One of the two, `dev-lang/python-exec`, is in `dev-vcs/git`'s runtime
//! closure, so a resolver that read only the index would refuse to install git
//! into a root that already satisfies the dependency. The general case is the
//! same one: the median closure over four hundred sampled packages is three,
//! because everything else is already there.
//!
//! # The layout
//!
//! ```text
//! /var/db/pkg/sys-libs/zlib-1.3.1-r1/
//!             ^^^^^^^^ ^^^^^^^^^^^^^
//!             |        the entry directory, which is the package's `PF`
//!             the category, which is the parent directory
//! ```
//!
//! The category and the version are the directory names; `SLOT` and `USE` are
//! one-line files inside the entry. That is everything an atom is matched
//! against. `RDEPEND` and `PDEPEND` beside them carry the blockers the package
//! states, plain or as an alternative of an any-of group, which bind what a
//! resolution may install into the same root.
//!
//! # The tree is read as an untrusted one
//!
//! Through [`Rooted`], which resolves every path against the root's own
//! descriptor. The tree was written by an extractor from an archive a mirror
//! served, and a root this crate did not build may have had anything run in it,
//! so a symbolic link at `var/db/pkg` is a thing that can be there. Resolved
//! this way it names something inside the tree or nothing at all.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io;
use std::ops::ControlFlow;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use super::atom::{self, Atom, Candidate, Dependency};
use super::error::GentooError;
use super::index::{self, MAX_FLAGS_BYTES, MAX_SLOT_BYTES};
use super::vdb::{BINPKGMD5_FILE, COUNTER_FILE, DB_DIR};
use super::version;
use crate::provision::overlay::{AncestorLink, Merged, merged_lookup};
use crate::provision::rooted::Rooted;

/// The file inside an entry naming its slot.
const SLOT_FILE: &str = "SLOT";

/// The file inside an entry naming the flags it was built with.
const USE_FILE: &str = "USE";

/// The file inside an entry naming every flag the package knows, implicit ones
/// included.
///
/// Preferred over `IUSE` because it is what portage evaluates a USE dependency
/// against: `IUSE` names what the ebuild declared, and this adds the flags the
/// profile makes implicit — the architecture names, `elibc_*`, `kernel_*` —
/// which an atom is entitled to ask about.
const IUSE_EFFECTIVE_FILE: &str = "IUSE_EFFECTIVE";

/// The file naming what the ebuild itself declared, read where an entry carries
/// no `IUSE_EFFECTIVE`.
const IUSE_FILE: &str = "IUSE";

/// The file inside an entry naming the target triple the package was built for.
const CHOST_FILE: &str = "CHOST";

/// The two files holding an entry's runtime dependencies, the classes whose
/// blockers bind for as long as the package is installed.
///
/// The same two the resolver reads of an index record. Portage writes both
/// USE-evaluated, as the index publishes them, so they are read with the same
/// grammar.
const RUNTIME_DEPENDENCY_FILES: [&str; 2] = ["RDEPEND", "PDEPEND"];

/// The prefix portage gives an entry it is part way through merging, and this
/// layer's merge does too ([`vdb::merge`](super::vdb::merge)).
///
/// An interrupted merge leaves one behind, and it describes a package that is
/// not installed. It is skipped rather than read or refused, and is not
/// counted among the entries [`Installed::skipped`] counts: the marker is
/// portage's own and says exactly what the directory is, and a root that has
/// one is a root a merge was interrupted in rather than a malformed one.
pub(super) const MERGING_PREFIX: &str = "-MERGING-";

/// The most reading one root's package database may cost, in bytes.
///
/// Nothing signs a root's database: it is what anything run in the root left
/// there, a sandbox rooted on the overlay an increment is later staged into
/// among them. So what reading it costs is bounded as what an index nothing
/// signs costs is. Each entry is charged as it is listed and read: every name
/// a listing reads, a category's as well, as it reads it, every file read at
/// its length, the entry at what holding one costs, and every blocker
/// it keeps at what a parsed atom costs, which is several times the four bytes
/// `!a/b` takes to write one. Each file is read only to what is left, so the
/// read that would pass the bound is the one refused.
///
/// The files are held to the lengths an index record's are as well, which
/// bounds one entry: [`index::read_class`] its dependency classes,
/// [`MAX_SLOT_BYTES`] its slot and [`MAX_FLAGS_BYTES`] its flag lists. This
/// bounds how many of them there are.
///
/// An `amd64-openrc` stage3's 306 entries cost 264,329 bytes. This is over
/// two hundred and fifty times that, and ten times what a root holding every
/// one of the 7,440 package slots the binhost publishes would cost at the
/// stage3's average.
const MAX_DATABASE_BYTES: u64 = 64 * 1024 * 1024;

/// One package a root already has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledPackage {
    /// `category/name`.
    name: String,
    /// The version, without the category or the name.
    version: String,
    /// The slot, `slot` or `slot/subslot`, as the entry's `SLOT` file spells
    /// it.
    slot: String,
    /// The flags the package was built with, space-separated as its `USE` file
    /// spells them.
    use_flags: String,
    /// Every flag the package knows, whether or not it is enabled, from its
    /// `IUSE_EFFECTIVE` or its `IUSE`.
    ///
    /// Not exposed: what a caller asks of an installed package is what it *is*,
    /// and this is what an atom is matched against. Reading it is what tells
    /// "the package knows this flag and it is off" from "the package has never
    /// heard of it", and the difference decides whether an atom with no
    /// `(+)`/`(-)` default can be answered at all.
    iuse: String,
    /// The blockers its runtime dependencies state: what must not be installed
    /// beside it.
    ///
    /// Not exposed, for the reason [`iuse`](Self::iuse) is not: it is what a
    /// resolution holds its choices to, rather than what a caller asks of an
    /// installed package.
    blockers: Vec<Atom>,
    /// The any-of groups of its runtime dependencies that hold a blocker, each
    /// a list of alternatives.
    ///
    /// A blocker in a group is matched where what it names is not installed
    /// (PMS 8.2.3), so installing that is refused unless another alternative
    /// of the group is matched. A group of nothing but requirements cannot be
    /// unmatched by installing more, and only these can, so only these are
    /// kept. Not exposed, for the reason [`blockers`](Self::blockers) is not.
    guards: Vec<Vec<Vec<Atom>>>,
    /// The ordinal its merge was stamped with, where the entry records one
    /// that parses.
    ///
    /// Not exposed: it is the root's bookkeeping rather than anything about
    /// the package, and the one question asked of it is which is greatest; see
    /// [`Installed::last_counter`].
    counter: Option<u64>,
    /// The target triple the package was built for, from its `CHOST` file,
    /// where the entry carries one.
    ///
    /// Not exposed, for the reason [`iuse`](Self::iuse) is not: it is what a
    /// binary package merged into the root is held to, through
    /// [`Installed::targets`].
    chost: Option<String>,
    /// The MD5 of the binary package it was merged from, lowercase hex, from
    /// its `BINPKGMD5` file, where it was merged from one.
    ///
    /// Not exposed, for the reason [`counter`](Self::counter) is not: the one
    /// question asked of it is whether the root already holds the build a
    /// replayed plan names; see [`resolve::missing`](super::resolve::missing).
    container_md5: Option<String>,
}

impl InstalledPackage {
    /// The package, as `category/name`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The version that is installed.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// The slot it occupies: `slot`, or `slot/subslot` where the package
    /// states a sub-slot.
    ///
    /// Spelled as the entry does, sub-slot included, because that is what an
    /// atom's slot dependency is matched against — `dev-libs/openssl:0/3=`
    /// answers only for a package whose sub-slot is `3`.
    pub fn slot(&self) -> &str {
        &self.slot
    }

    /// The USE flags the package was built with.
    pub fn use_flags(&self) -> impl Iterator<Item = &str> {
        self.use_flags.split_ascii_whitespace()
    }

    /// The MD5 of the binary package it was merged from, where the entry
    /// records one.
    pub(super) fn container_md5(&self) -> Option<&str> {
        self.container_md5.as_deref()
    }

    /// The blockers the package's runtime dependencies state.
    pub(super) fn blockers(&self) -> &[Atom] {
        &self.blockers
    }

    /// The any-of groups the package's runtime dependencies state that hold a
    /// blocker, each a list of alternatives.
    pub(super) fn guards(&self) -> &[Vec<Vec<Atom>>] {
        &self.guards
    }
}

impl Candidate for InstalledPackage {
    fn name(&self) -> &str {
        &self.name
    }

    fn version(&self) -> &str {
        &self.version
    }

    fn slot(&self) -> &str {
        &self.slot
    }

    fn flag_lists(&self) -> (&str, &str) {
        // The index's records answer through the same rule, which is what
        // keeps the two ends of resolution reading one grammar.
        //
        // What is this end's own is which file fills `iuse`. Reading
        // `IUSE_EFFECTIVE` rather than `IUSE` is not a small difference: every
        // `dev-perl` package depends on
        // `>=dev-lang/perl-5.38.2-r3[-perl_features_debug,...]` with no
        // `(+)`/`(-)` default, and a stage3's perl carries none of those flags
        // in its `USE` and all of them in its `IUSE_EFFECTIVE`. Without the
        // second file the atom cannot be answered, and a root that already has
        // perl installs it again.
        (&self.use_flags, &self.iuse)
    }
}

/// What a Gentoo root already has installed.
///
/// Produced by [`installed`], and read from the root's own `/var/db/pkg` rather
/// than from anything this crate recorded when it built the root — so a root
/// this crate never touched reads the same as one it bootstrapped.
#[derive(Debug, Clone, Default)]
pub struct Installed {
    /// The packages, ordered by `category/name` and then by slot, so two reads
    /// of one root are the same read.
    packages: Vec<InstalledPackage>,
    /// How many entry directories named no package and were left out.
    skipped: usize,
}

impl Installed {
    /// Every package the root has, ordered by name and then by slot.
    pub fn packages(&self) -> impl Iterator<Item = &InstalledPackage> {
        self.packages.iter()
    }

    /// How many there are. A stage3 has around three hundred.
    pub fn len(&self) -> usize {
        self.packages.len()
    }

    /// Whether the root has none, which a provisioned Gentoo root never does.
    pub fn is_empty(&self) -> bool {
        self.packages.is_empty()
    }

    /// How many entry directories the database holds that name no package,
    /// and were left out of [`packages`](Self::packages).
    ///
    /// An entry directory's two names, its category's and its own, spell the
    /// package and its version. Where they spell none, the directory is passed
    /// over as portage passes it over, rather than failing the read: no
    /// `name-version` to split, a category or a name the package manager
    /// specification does not permit, or a name that is not UTF-8. portage
    /// reports such an entry as an invalid one and reads on, and never lists
    /// the entries of a category whose name it does not permit. A root portage
    /// built reports zero.
    pub fn skipped(&self) -> usize {
        self.skipped
    }

    /// The target triples the root's packages were built for: every `CHOST`
    /// its database states, which a stage3's states as one.
    ///
    /// What a binary package merged into the root is held to. A root built for
    /// one target holds packages built for it, and a package built for another
    /// is one its programs cannot run beside. Empty for a root whose database
    /// states none.
    pub(super) fn targets(&self) -> BTreeSet<String> {
        self.packages
            .iter()
            .filter_map(|package| package.chost.clone())
            .collect()
    }

    /// Every installed package published under `name`, which is more than one
    /// where the root holds several slots of it.
    ///
    /// Found by halving rather than by a walk, since the packages are held in
    /// name order: the resolver asks this of every atom it meets, and a walk
    /// would make each question cost the whole root.
    pub(super) fn under(&self, name: &str) -> impl Iterator<Item = &InstalledPackage> {
        let first = self
            .packages
            .partition_point(|package| package.name.as_str() < name);
        self.packages[first..]
            .iter()
            .take_while(move |package| package.name == name)
    }

    /// The greatest ordinal any entry records a merge was stamped with, or zero
    /// where none records one.
    ///
    /// Half of where a merge's own ordinal continues from, the root's counter
    /// file being the other: portage takes the greater of the two, because a
    /// counter file that was removed or rolled back would otherwise reissue
    /// ordinals the database already holds. An entry recording none, or one
    /// that does not parse, is passed over, as portage passes it over.
    pub(super) fn last_counter(&self) -> u64 {
        self.packages
            .iter()
            .filter_map(|package| package.counter)
            .max()
            .unwrap_or(0)
    }

    /// A set of packages spelled out, for a test that needs a root without a
    /// tree to read one from.
    ///
    /// Each entry is its name, version, slot, and the flags it was built with —
    /// which stand in for the flags it knows as well, since a fixture that has
    /// to state both twice states neither clearly.
    #[cfg(test)]
    pub(super) fn of(entries: Vec<(String, String, String, String)>) -> Installed {
        Installed::sorted(
            entries
                .into_iter()
                .map(|(name, version, slot, use_flags)| InstalledPackage {
                    name,
                    version,
                    slot,
                    iuse: use_flags.clone(),
                    use_flags,
                    blockers: Vec::new(),
                    guards: Vec::new(),
                    counter: None,
                    chost: None,
                    container_md5: None,
                })
                .collect(),
            0,
        )
    }

    /// The same set, with the package published under `name` recording that
    /// it was merged from the container whose MD5 is `md5`.
    #[cfg(test)]
    pub(super) fn merged_from(mut self, name: &str, md5: &str) -> Installed {
        let package = self
            .packages
            .iter_mut()
            .find(|package| package.name == name)
            .expect("the fixture root holds the package");
        package.container_md5 = Some(md5.to_string());
        self
    }

    /// The same set, with the package published under `name` stating
    /// `blockers` as its runtime dependencies would.
    #[cfg(test)]
    pub(super) fn blocking(mut self, name: &str, blockers: &[&str]) -> Installed {
        let package = self
            .packages
            .iter_mut()
            .find(|package| package.name == name)
            .expect("the fixture root holds the package");
        package.blockers = blockers
            .iter()
            .map(|text| atom::parse(text).expect("a fixture blocker"))
            .collect();
        self
    }

    /// The same set, with the package published under `name` stating the
    /// blocker-holding any-of groups of `class`, a runtime dependency class.
    #[cfg(test)]
    pub(super) fn guarding(mut self, name: &str, class: &str) -> Installed {
        let package = self
            .packages
            .iter_mut()
            .find(|package| package.name == name)
            .expect("the fixture root holds the package");
        package.guards = index::read_class(class)
            .expect("a fixture class")
            .into_iter()
            .filter_map(|dependency| match dependency {
                Dependency::AnyOf(alternatives) => Some(alternatives),
                Dependency::One(_) => None,
            })
            .collect();
        self
    }

    /// Puts the entries in the order the type promises.
    ///
    /// The version is the last tiebreak and is compared as a version rather than
    /// as text, through the layer's own comparator. Only determinism rests on
    /// it — the type promises `category/name` and then slot, and two entries
    /// reaching the third key differ only in version — but a root holding
    /// `1.9` and `1.10` of one package in one slot is a root portage can
    /// produce, and reporting them the wrong way round would be a listing a
    /// reader has to distrust.
    ///
    /// Every version here is one the comparator orders: an entry's version is
    /// what [`version::split_cpv`] split off its directory name, and that split
    /// is made only where what follows parses as a version.
    fn sorted(mut packages: Vec<InstalledPackage>, skipped: usize) -> Installed {
        packages.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.slot.cmp(&b.slot))
                .then_with(|| {
                    version::compare(&a.version, &b.version)
                        .expect("an installed version is one split_cpv found to parse")
                })
        });
        Installed { packages, skipped }
    }
}

/// What the Gentoo root at `root` already has installed.
///
/// A free function rather than a method on [`Gentoo`](super::Gentoo), because
/// the question needs no configured provisioner: any Gentoo root can be asked,
/// including one this crate did not build. It reaches no network and downloads
/// nothing.
///
/// # Errors
///
/// Returns [`GentooError::Database`] for a tree whose `/var/db/pkg` holds an
/// entry that names a package and does not describe one — one carrying no
/// `SLOT`, one whose runtime dependencies do not parse, or one stating a field
/// longer than an index record may — or that costs more to read than any root
/// a binhost could have built, and [`GentooError::Io`] where the tree could
/// not be read. An entry directory that names no package is left out instead,
/// and counted in [`Installed::skipped`]. A root with no `/var/db/pkg` at all
/// reports no packages rather than failing: an empty answer is a true one
/// about a directory that is not there.
///
/// # Example
///
/// ```no_run
/// use ferroday_cage::provision::gentoo;
///
/// # fn main() -> Result<(), ferroday_cage::provision::gentoo::GentooError> {
/// let installed = gentoo::installed("/var/lib/machines/gentoo")?;
/// println!("{} packages", installed.len());
/// for package in installed.packages() {
///     println!("{}-{} :{}", package.name(), package.version(), package.slot());
/// }
/// # Ok(())
/// # }
/// ```
pub fn installed(root: impl AsRef<Path>) -> Result<Installed, GentooError> {
    let root = root.as_ref();
    let rooted = Rooted::open(root).map_err(GentooError::at("opening the root", root))?;
    let mut budget = Budget::new();
    let listing = entries(&rooted, root, &mut budget)?;
    let packages = listing
        .entries
        .iter()
        .map(|entry| read_entry(&[&rooted], root, entry, &mut budget))
        .collect::<Result<_, _>>()?;
    Ok(Installed::sorted(packages, listing.skipped.len()))
}

/// What reading one root's package database may still cost, charged as it
/// is read; see [`MAX_DATABASE_BYTES`].
struct Budget {
    /// The bytes left.
    left: u64,
}

impl Budget {
    /// A whole budget, for one read of a database, both layers of an overlay
    /// included.
    fn new() -> Budget {
        Budget {
            left: MAX_DATABASE_BYTES,
        }
    }

    /// Charges `cost` bytes, or refuses the database read from `at` where
    /// they are more than is left.
    fn charge(&mut self, cost: usize, at: &Path) -> Result<(), GentooError> {
        if self.take(cost) {
            Ok(())
        } else {
            Err(Budget::spent(at))
        }
    }

    /// Takes `cost` bytes, answering whether they were there to take: what
    /// [`charge`](Self::charge) asks, for a caller that reports the refusal
    /// itself.
    fn take(&mut self, cost: usize) -> bool {
        match self.left.checked_sub(cost as u64) {
            Some(left) => {
                self.left = left;
                true
            }
            None => false,
        }
    }

    /// The refusal of a database whose read costs more than
    /// [`MAX_DATABASE_BYTES`], read from `at`.
    fn spent(at: &Path) -> GentooError {
        GentooError::database(
            at,
            format!(
                "reading its package database costs more than the {MAX_DATABASE_BYTES} bytes \
                 this layer reads of one, far past what a root holding every package the \
                 binhost publishes costs"
            ),
        )
    }
}

/// What a database's directories hold: the entries that name a package, and
/// the paths of those that name none.
struct Listing {
    /// Each entry naming a package, in a stable order.
    entries: Vec<Listed>,
    /// Each entry directory naming no package, as its path in the tree, which
    /// [`Installed::skipped`] counts.
    skipped: Vec<PathBuf>,
}

/// One entry directory that names a package: its category and its `PF`, and
/// the package and the version they spell.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Listed {
    /// The category directory's name.
    category: String,
    /// The entry directory's name, `name-version`.
    pf: String,
    /// `category/name`, held to the specification's alphabet.
    name: String,
    /// The version, which [`version::split_cpv`] found to parse.
    version: String,
}

impl Listed {
    /// The entry `category` and `pf` name, or `None` where they spell no
    /// package.
    ///
    /// The two directory names are whatever the tree holds, and the name they
    /// spell is what a resolution reports a package by, bare. Holding it to the
    /// specification's alphabet is what lets it be named so: none of its
    /// characters is a control character. The version is held by the split,
    /// which is what tells the package name from the version: the entry
    /// directory holds both with a hyphen between them and no marker for where
    /// it is.
    fn of(category: &[u8], pf: &[u8]) -> Option<Listed> {
        let category = std::str::from_utf8(category).ok()?;
        let pf = std::str::from_utf8(pf).ok()?;
        let cpv = format!("{category}/{pf}");
        let (name, version) = version::split_cpv(&cpv)?;
        atom::is_package(name).then(|| Listed {
            category: category.to_string(),
            pf: pf.to_string(),
            name: name.to_string(),
            version: version.to_string(),
        })
    }
}

/// Every entry directory the database holds, those that name a package in a
/// stable order and the paths of the rest.
fn entries(rooted: &Rooted, at: &Path, budget: &mut Budget) -> Result<Listing, GentooError> {
    let mut listing = Listing {
        entries: Vec::new(),
        skipped: Vec::new(),
    };
    each_entry(rooted, at, budget, &mut |entry| {
        match entry {
            Ok(entry) => listing.entries.push(entry),
            Err(path) => listing.skipped.push(path),
        }
        ControlFlow::Continue(())
    })?;
    Ok(listing)
}

/// Whether the database of the root at `root` holds an entry that names a
/// package: what [`Installed::is_empty`] denies, for a caller that asks nothing
/// else of it. No entry is read, and nothing past the first is listed.
pub(super) fn holds_any(root: &Path) -> Result<bool, GentooError> {
    let rooted = Rooted::open(root).map_err(GentooError::at("opening the root", root))?;
    let mut held = false;
    each_entry(&rooted, root, &mut Budget::new(), &mut |entry| {
        held = entry.is_ok();
        match held {
            true => ControlFlow::Break(()),
            false => ControlFlow::Continue(()),
        }
    })?;
    Ok(held)
}

/// Hands `take` each entry directory the database holds, in a stable order: the
/// entry it names, or its path in the tree where it names no package. Stops
/// where `take` breaks.
///
/// An interrupted merge's entry is passed over: see [`MERGING_PREFIX`]. Every
/// other one listed is charged to `budget` at what holding its two names costs,
/// whether or not it names a package, so a database of directories naming none
/// is bounded as one naming packages is. Each name a directory lists, a
/// category's and an entry's alike, is charged as it is read, so a directory
/// of more names than the budget holds is refused part way through listing it
/// rather than once it is listed.
fn each_entry(
    rooted: &Rooted,
    at: &Path,
    budget: &mut Budget,
    take: &mut dyn FnMut(Result<Listed, PathBuf>) -> ControlFlow<()>,
) -> Result<(), GentooError> {
    let categories = listed(
        rooted,
        Path::new(DB_DIR),
        at,
        budget,
        "reading the package database",
    )?;
    for category in categories {
        let dir = Path::new(DB_DIR).join(OsStr::from_bytes(&category));
        let entries = listed(
            rooted,
            &dir,
            at,
            budget,
            "reading a package database category",
        )?;
        for pf in entries {
            if pf.starts_with(MERGING_PREFIX.as_bytes()) {
                continue;
            }
            budget.charge(
                size_of::<(String, String)>() + category.len() + pf.len(),
                at,
            )?;
            let entry = Listed::of(&category, &pf).ok_or_else(|| dir.join(OsStr::from_bytes(&pf)));
            if take(entry).is_break() {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// The subdirectories of `dir`, each name charged to `budget` at what holding
/// it costs as it is listed, `op` naming the listing in a failure of the read
/// from `at`.
fn listed(
    rooted: &Rooted,
    dir: &Path,
    at: &Path,
    budget: &mut Budget,
    op: &'static str,
) -> Result<Vec<Vec<u8>>, GentooError> {
    rooted
        .directories(dir, &mut |name| {
            budget.take(size_of::<Vec<u8>>() + name.len())
        })
        .map_err(GentooError::at(op, at))?
        .ok_or_else(|| Budget::spent(at))
}

/// Reads one entry: its name and version from the two directory names, its slot
/// and flags from the files inside, each read from the merged view of `layers`
/// and charged to `budget`.
///
/// A plain root is one layer, holding each entry whole. An overlay's merged view
/// need not: an entry directory the upper holds and the base holds too is the
/// union of the two, because overlayfs copies up only what changes. An entry one
/// file of which a command inside the sandbox rewrote holds that file alone in
/// the upper, and every other file of it in the base. A whiteout in the upper is
/// the file removed, and an entry directory recreated there is marked opaque,
/// so the base's copy beneath either is not read.
fn read_entry(
    layers: &[&Rooted],
    at: &Path,
    entry: &Listed,
    budget: &mut Budget,
) -> Result<InstalledPackage, GentooError> {
    let dir = format!("{DB_DIR}/{}/{}", entry.category, entry.pf);
    budget.charge(size_of::<InstalledPackage>(), at)?;
    // Each file is read only to what the budget has left, so a file past that
    // is refused unread rather than held and then refused.
    let field = |file: &str| -> Result<Option<String>, GentooError> {
        match Rooted::read_merged(
            layers,
            format!("{dir}/{file}"),
            budget.left,
            AncestorLink::Hides,
        ) {
            Ok(bytes) => {
                let bytes = bytes.as_deref();
                budget.charge(bytes.map_or(0, <[u8]>::len), at)?;
                Ok(bytes.map(field_text))
            }
            Err(err) if err.kind() == io::ErrorKind::FileTooLarge => Err(Budget::spent(at)),
            Err(err) => Err(GentooError::io("reading a package database entry", at, err)),
        }
    };
    // What an installed package requires is the state the root arrived in,
    // and not this layer's to hold it to.
    let (package, _) = read_package(entry.name.clone(), &entry.version, field, |unreadable| {
        GentooError::database(
            at,
            match unreadable {
                Unreadable::NoSlot => {
                    format!("{dir:?} names a package but carries no {SLOT_FILE} file")
                }
                Unreadable::Dependencies { file, reason } => {
                    format!("{dir:?} states a {file} that cannot be read: {reason}")
                }
                Unreadable::Overlong {
                    file,
                    length,
                    bound,
                } => format!(
                    "{dir:?} states a {file} of {length} bytes, past the {bound} a package \
                     states one in"
                ),
                Unreadable::Malformed { file, expected } => {
                    format!("{dir:?} states a {file} that is not {expected}")
                }
            },
        )
    })?;
    let guarded: usize = package.guards.iter().flatten().map(Vec::len).sum();
    budget.charge((package.blockers.len() + guarded) * size_of::<Atom>(), at)?;
    Ok(package)
}

impl InstalledPackage {
    /// The package a binary package's own metadata describes: what the root's
    /// database will say of `name` at `version` once the package is merged.
    /// And what it requires of the root it lands in: every dependency of its
    /// runtime and post-merge classes but its blockers, which the package
    /// carries.
    ///
    /// The merge writes a container's metadata files out as the entry
    /// verbatim, so the entry [`installed`] would read back afterwards is these
    /// files read the same way, with no merge ordinal yet. That is what lets a
    /// plan's packages be held to the root before any of them is merged.
    ///
    /// `file` answers a metadata file's bytes by its name. `name` and `version`
    /// are the plan's, which the container's own `CATEGORY` and `PF` were held
    /// to as it was read.
    ///
    /// # Errors
    ///
    /// Returns the reason where the metadata states no `SLOT`, or a runtime
    /// dependency class that does not parse, in the sentence "the package at
    /// `<path>` ..." that [`GentooError::Container`] renders.
    pub(super) fn from_metadata<'f>(
        name: &str,
        version: &str,
        file: impl Fn(&str) -> Option<&'f [u8]>,
    ) -> Result<(InstalledPackage, Vec<Dependency>), String> {
        let field =
            |name: &str| -> Result<Option<String>, String> { Ok(file(name).map(field_text)) };
        read_package(
            name.to_string(),
            version,
            field,
            |unreadable| match unreadable {
                Unreadable::NoSlot => {
                    format!(
                        "states no {SLOT_FILE} in its metadata, so it names no slot to merge into"
                    )
                }
                Unreadable::Dependencies { file, reason } => {
                    format!("states a {file} in its metadata that cannot be read: {reason}")
                }
                Unreadable::Overlong {
                    file,
                    length,
                    bound,
                } => format!(
                    "states a {file} in its metadata of {length} bytes, past the {bound} a \
                     package states one in"
                ),
                Unreadable::Malformed { file, expected } => {
                    format!("states a {file} in its metadata that is not {expected}")
                }
            },
        )
    }
}

/// One file of an entry or of a container's metadata, as the value it holds:
/// its text, with the surrounding whitespace and the trailing newline dropped.
///
/// The one reading of such a file. The merge writes a container's metadata
/// out as the entry, so a container's reader (`gpkg`) and this module's read
/// the same files, and both read them through this.
pub(super) fn field_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_string()
}

/// Why a set of metadata files does not describe a package.
enum Unreadable {
    /// No `SLOT`: what tells an entry from something merely shaped like one.
    NoSlot,
    /// A runtime dependency class that does not parse, or is longer than
    /// [`index::read_class`] reads one.
    Dependencies {
        /// Which of [`RUNTIME_DEPENDENCY_FILES`].
        file: &'static str,
        /// Why it was refused.
        reason: String,
    },
    /// A slot or a flag list longer than an index record may state one.
    Overlong {
        /// The file that states it.
        file: &'static str,
        /// How long it is, in bytes.
        length: usize,
        /// The most it may be.
        bound: usize,
    },
    /// A slot that is not a slot and sub-slot the package manager
    /// specification allows, or a flag list holding a word that is not a flag.
    Malformed {
        /// The file that states it.
        file: &'static str,
        /// What it should have been, as a noun phrase.
        expected: &'static str,
    },
}

/// Reads the package `name` at `version` out of its metadata files, each asked
/// of `field` by name, reporting files that do not describe one through
/// `refuse`. Beside the package, the dependencies it requires: those of its
/// runtime classes that are not the blockers it keeps.
///
/// The one reading of a package's files, whether they sit in a root's database
/// or in a binary package not yet merged: the merge writes the second out as the
/// first, so two readings would be two answers to what one set of files says.
///
/// Each file is held to the length an index record states its field in: the
/// slot to [`MAX_SLOT_BYTES`], the flag lists to [`MAX_FLAGS_BYTES`], and the
/// dependency classes through [`index::read_class`]. A container's metadata
/// states what the index did, and the merge writes it out as the entry, so a
/// longer one is neither a build the index offered nor an entry portage wrote.
fn read_package<E>(
    name: String,
    version: &str,
    mut field: impl FnMut(&str) -> Result<Option<String>, E>,
    refuse: impl Fn(Unreadable) -> E,
) -> Result<(InstalledPackage, Vec<Dependency>), E> {
    let overlong = |file, text: &str, bound| {
        (text.len() > bound).then(|| {
            refuse(Unreadable::Overlong {
                file,
                length: text.len(),
                bound,
            })
        })
    };
    // A missing `SLOT` is what tells an entry directory from something else
    // that happens to be shaped like one: portage writes the file for every
    // package it merges, and so does this layer.
    let Some(slot) = field(SLOT_FILE)? else {
        return Err(refuse(Unreadable::NoSlot));
    };
    if let Some(refused) = overlong(SLOT_FILE, &slot, MAX_SLOT_BYTES) {
        return Err(refused);
    }
    // A package with no runtime dependencies may carry neither file, so their
    // absence is no blockers. One that does not parse is a gap in what the
    // root forbids, and resolving past it could install what it blocks.
    let mut blockers = Vec::new();
    let mut guards = Vec::new();
    let mut requires = Vec::new();
    for file in RUNTIME_DEPENDENCY_FILES {
        let class = field(file)?.unwrap_or_default();
        let parsed = index::read_class(&class)
            .map_err(|reason| refuse(Unreadable::Dependencies { file, reason }))?;
        for dependency in parsed {
            match dependency {
                Dependency::One(atom) if atom.blocker().is_some() => blockers.push(atom),
                Dependency::AnyOf(alternatives) => {
                    if alternatives
                        .iter()
                        .flatten()
                        .any(|atom| atom.blocker().is_some())
                    {
                        guards.push(alternatives.clone());
                    }
                    requires.push(Dependency::AnyOf(alternatives));
                }
                requirement => requires.push(requirement),
            }
        }
    }
    // A package built with no flags writes an empty `USE`, and portage does
    // not always write the file at all, so its absence is no flags rather than
    // a malformed entry.
    let use_flags = field(USE_FILE)?.unwrap_or_default();
    let (iuse_file, iuse) = match field(IUSE_EFFECTIVE_FILE)? {
        Some(effective) => (IUSE_EFFECTIVE_FILE, effective),
        None => (IUSE_FILE, field(IUSE_FILE)?.unwrap_or_default()),
    };
    for (file, flags) in [(USE_FILE, &use_flags), (iuse_file, &iuse)] {
        if let Some(refused) = overlong(file, flags, MAX_FLAGS_BYTES) {
            return Err(refused);
        }
    }
    // Both are named to a caller, as what an installed package is, so each is
    // held to the alphabet the specification gives it, which holds no control
    // character, as an index record's are: a newline in a `SLOT` would forge a
    // line of a listing that prints it.
    let (slot_name, subslot) = slot_parts(&slot);
    if !atom::is_name(slot_name) || !atom::is_name(subslot) {
        return Err(refuse(Unreadable::Malformed {
            file: SLOT_FILE,
            expected: "a slot and a sub-slot",
        }));
    }
    if !use_flags.split_ascii_whitespace().all(atom::is_flag) {
        return Err(refuse(Unreadable::Malformed {
            file: USE_FILE,
            expected: "a list of USE flags",
        }));
    }
    let package = InstalledPackage {
        name,
        version: version.to_string(),
        slot,
        use_flags,
        iuse,
        blockers,
        guards,
        // Read as portage reads it, with Python's `int()`, which takes a sign
        // where `number::digits` would not: a bookkeeping ordinal, written by
        // portage, which this reads only to continue the sequence past it.
        counter: field(COUNTER_FILE)?.and_then(|text| text.parse().ok()),
        chost: field(CHOST_FILE)?.filter(|chost| !chost.is_empty()),
        container_md5: field(BINPKGMD5_FILE)?
            .filter(|md5| !md5.is_empty())
            .map(|md5| md5.to_ascii_lowercase()),
    };
    Ok((package, requires))
}

/// What a base root and an increment staged over it hold together.
///
/// An overlay unions its layers, so what a package manager sees inside the
/// finished sandbox is the merged view and not the upper alone. Resolution has
/// to describe that view: an increment resolving against its own upper would
/// ask the archive for everything the base already has, and would fail on the
/// packages the binhost does not publish at all.
///
/// The upper wins where both describe one package in one slot, which is what an
/// overlay does with two entries of a name. Two *slots* of one package are two
/// installed packages, so an increment that added a second slot has not
/// replaced the first — but a sub-slot is not a slot, so a package rebuilt
/// against a new one replaces what the base had rather than joining it. Matched
/// through [`slot_of`] for that reason.
///
/// A base entry the upper hides is not in the merged view at all. A package
/// removed inside a sandbox rooted on the overlay leaves a whiteout in the
/// upper where its entry was, and an entry or a category recreated there is
/// marked opaque; [`merged_lookup`] reads both the way overlayfs does. A
/// database entry is named rather than resolved, so a symbolic link in the
/// upper at a directory of its path hides what the base holds beneath it.
///
/// An entry both layers hold is read file by file through the two, as
/// [`read_entry`] describes. That is the shape a base entry takes once
/// something in the sandbox has changed one of its files, and the upper's
/// directory alone would read as an entry missing its `SLOT`.
pub(super) fn merged(lower: &Path, upper: &Path) -> Result<Installed, GentooError> {
    let base = Rooted::open(lower).map_err(GentooError::at("opening the root", lower))?;
    let top = Rooted::open(upper).map_err(GentooError::at("opening the overlay upper", upper))?;
    let layers = [&top, &base];
    // Whether the base's entry at this path shows through the upper, which is
    // the base holding the entry the merged view shows there.
    let shows = |path: &Path| {
        merged_lookup(&layers, path, AncestorLink::Hides)
            .map(|merged| matches!(merged, Merged::Entry { layer: 1, .. }))
            .map_err(GentooError::at("reading the overlay upper", upper))
    };
    let mut budget = Budget::new();
    let above = entries(&top, upper, &mut budget)?;
    let below = entries(&base, lower, &mut budget)?;
    let held: BTreeSet<&Listed> = above.entries.iter().collect();

    let mut packages = Vec::new();
    for entry in &below.entries {
        let path = Path::new(DB_DIR).join(&entry.category).join(&entry.pf);
        if held.contains(entry) || !shows(&path)? {
            continue;
        }
        packages.push(read_entry(&[&base], lower, entry, &mut budget)?);
    }
    // By package and slot, so the base is gone through once however many entries
    // the upper holds: a sandbox wrote the upper, and an entry of one byte is
    // cheap to make many of. Of two of the upper's own that name one instance,
    // the later in path order is the one kept.
    let instance =
        |package: &InstalledPackage| (package.name.clone(), slot_of(&package.slot).to_string());
    let mut replacing = BTreeMap::new();
    for entry in &held {
        let package = read_entry(&layers, upper, entry, &mut budget)?;
        replacing.insert(instance(&package), package);
    }
    packages.retain(|below| !replacing.contains_key(&instance(below)));
    packages.extend(replacing.into_values());
    // An entry naming no package is one entry of the merged view where either
    // layer holds it, and the upper's hides the base's as any entry does.
    let mut skipped = above.skipped.len();
    for path in &below.skipped {
        if shows(path)? {
            skipped += 1;
        }
    }
    Ok(Installed::sorted(packages, skipped))
}

/// The slot proper of a `slot` or `slot/subslot` spelling.
///
/// The sub-slot records what a dependent must be rebuilt against and is not part
/// of what a slot *is*: portage installs one instance per `(package, slot)`, and
/// two builds differing only in their sub-slot are two versions of one instance
/// rather than two. Every question about which instance a package *is* asks
/// through this — the merged view above, and the resolver's one-instance-per-slot
/// guard — where a question about what a dependent was built against reads the
/// value whole.
pub(super) fn slot_of(slot: &str) -> &str {
    slot_parts(slot).0
}

/// The slot and the sub-slot a `slot/subslot` value names, the sub-slot being
/// the slot itself where none is stated.
///
/// The format makes an absent sub-slot implicitly the slot, and the archive
/// relies on it: `dev-db/sqlite` publishes `SLOT: 3` and is depended on as
/// `:3/3=`. Every question about the sub-slot asks through this, an atom's
/// slot dependency and a replayed plan's build among them.
pub(super) fn slot_parts(slot: &str) -> (&str, &str) {
    slot.split_once('/').unwrap_or((slot, slot))
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;

    /// Writes a vdb entry into `root`.
    fn entry(root: &Path, category: &str, pf: &str, slot: Option<&str>, use_flags: &str) {
        entry_knowing(root, category, pf, slot, use_flags, use_flags);
    }

    /// Writes a vdb entry whose `IUSE_EFFECTIVE` differs from its `USE`, which
    /// is every real entry: a package knows more flags than it was built with.
    fn entry_knowing(
        root: &Path,
        category: &str,
        pf: &str,
        slot: Option<&str>,
        use_flags: &str,
        iuse: &str,
    ) {
        let dir = root.join(DB_DIR).join(category).join(pf);
        std::fs::create_dir_all(&dir).expect("the entry directory is created");
        if let Some(slot) = slot {
            std::fs::write(dir.join(SLOT_FILE), format!("{slot}\n")).expect("SLOT is written");
        }
        std::fs::write(dir.join(USE_FILE), format!("{use_flags}\n")).expect("USE is written");
        std::fs::write(dir.join(IUSE_EFFECTIVE_FILE), format!("{iuse}\n"))
            .expect("IUSE_EFFECTIVE is written");
    }

    /// A root holding three packages, one of them slotted.
    fn stage3(name: &str) -> Scratch {
        let dir = Scratch::for_test("gentoo-installed", name);
        entry(
            &dir,
            "sys-libs",
            "zlib-1.3.1-r1",
            Some("0/1"),
            "amd64 minizip",
        );
        entry(&dir, "sys-apps", "util-linux-2.41.2", Some("0"), "amd64");
        entry(
            &dir,
            "app-crypt",
            "pinentry-1.3.2-r1",
            Some("0"),
            "amd64 ncurses",
        );
        dir
    }

    #[test]
    fn an_entry_is_its_two_directory_names_and_the_files_inside_it() {
        let root = stage3("read");
        let installed = installed(&*root).expect("the database is read");
        assert_eq!(installed.len(), 3);
        assert!(!installed.is_empty());

        let zlib = installed
            .packages()
            .find(|package| package.name() == "sys-libs/zlib")
            .expect("zlib is installed");
        assert_eq!(zlib.version(), "1.3.1-r1");
        // The sub-slot survives, because an atom's slot dependency is matched
        // against it.
        assert_eq!(zlib.slot(), "0/1");
        assert_eq!(zlib.use_flags().collect::<Vec<_>>(), ["amd64", "minizip"]);

        // A package name whose own hyphen precedes digits still splits at the
        // version rather than inside the name.
        let util = installed
            .packages()
            .find(|package| package.name() == "sys-apps/util-linux")
            .expect("util-linux is installed");
        assert_eq!(util.version(), "2.41.2");
    }

    #[test]
    fn the_packages_come_back_in_one_order_whatever_the_filesystem_says() {
        // Readdir order is the filesystem's, and an install order derived from
        // an unsorted read would differ between two roots holding the same
        // entries.
        let root = stage3("order");
        let installed = installed(&*root).expect("the database is read");
        let names: Vec<&str> = installed.packages().map(InstalledPackage::name).collect();
        assert_eq!(
            names,
            ["app-crypt/pinentry", "sys-apps/util-linux", "sys-libs/zlib"],
        );
    }

    #[test]
    fn a_flag_the_package_knows_and_was_not_built_with_answers_as_disabled() {
        use crate::provision::gentoo::atom;

        // The case that decides whether a root reinstalls what it has. Every
        // `dev-perl` package depends on perl with `[-perl_features_debug]` and
        // no `(+)`/`(-)` default, and a stage3's perl declares the flag and was
        // not built with it. Read from `USE` alone the atom cannot be answered;
        // read with `IUSE_EFFECTIVE` it is satisfied.
        let dir = Scratch::for_test("gentoo-installed", "iuse");
        entry_knowing(
            &dir,
            "dev-lang",
            "perl-5.42.2",
            Some("0/5.42"),
            "amd64 gdbm",
            "amd64 gdbm perl_features_debug perl_features_ithreads perl_features_quadmath",
        );
        let installed = installed(&*dir).expect("the database is read");
        let perl = installed.packages().next().expect("perl is installed");

        let admits = |text: &str| atom::parse(text).expect("a fixture atom").matches(perl);
        assert!(admits("dev-lang/perl[-perl_features_debug]"));
        assert!(!admits("dev-lang/perl[perl_features_debug]"));
        assert!(admits("dev-lang/perl[gdbm]"));
        // A flag in neither file is still only the atom's default to answer.
        assert!(!admits("dev-lang/perl[-bindist]"));
        assert!(admits("dev-lang/perl[-bindist(-)]"));
        // And the whole atom the measurement turned on.
        assert!(admits(
            ">=dev-lang/perl-5.38.2-r3[-perl_features_debug,-perl_features_ithreads,\
             -perl_features_quadmath]",
        ));
    }

    #[test]
    fn a_root_with_no_database_holds_no_packages() {
        // An empty answer is a true one about a directory that is not there,
        // and it is what lets an increment be staged over a base that has none.
        let dir = Scratch::for_test("gentoo-installed", "absent");
        let installed = installed(&*dir).expect("an absent database is not a failure");
        assert!(installed.is_empty());
    }

    #[test]
    fn an_interrupted_merge_is_skipped_and_anything_else_is_refused() {
        let dir = Scratch::for_test("gentoo-installed", "malformed");
        entry(&dir, "sys-libs", "zlib-1.3.1-r1", Some("0/1"), "amd64");
        // Portage's own marker for a merge that did not finish: it describes a
        // package that is not installed.
        entry(
            &dir,
            "sys-libs",
            "-MERGING-zlib-1.3.2",
            Some("0/1"),
            "amd64",
        );
        assert_eq!(installed(&*dir).expect("the marker is skipped").len(), 1);

        // A directory that does name a package and carries no SLOT is not an
        // entry, and is reported rather than passed over.
        entry(&dir, "sys-libs", "ncurses-6.5", None, "amd64");
        let err = installed(&*dir).expect_err("an entry with no SLOT is refused");
        assert!(matches!(err, GentooError::Database { .. }), "{err:?}");
        assert!(err.to_string().contains("SLOT"), "{err}");
    }

    #[test]
    fn an_entry_stating_a_field_longer_than_an_index_record_may_is_refused() {
        // Each file is held to the length an index record states its field in,
        // so one entry cannot make the read parse or hold more than a record
        // could.
        let class = "!a/b ".repeat(index::MAX_CLASS_BYTES / 5 + 1);
        let flags = "f ".repeat(MAX_FLAGS_BYTES / 2 + 1);
        let slot = "s".repeat(MAX_SLOT_BYTES + 1);
        for (file, text, refusal) in [
            ("RDEPEND", class.as_str(), "past the 65536"),
            ("PDEPEND", class.as_str(), "past the 65536"),
            ("USE", flags.as_str(), "past the 16384"),
            (IUSE_EFFECTIVE_FILE, flags.as_str(), "past the 16384"),
            (SLOT_FILE, slot.as_str(), "past the 256"),
        ] {
            let dir = Scratch::for_test("gentoo-installed", "overlong");
            entry(&dir, "sys-apps", "openrc-0.62", Some("0"), "amd64");
            std::fs::write(
                dir.join(DB_DIR).join("sys-apps/openrc-0.62").join(file),
                text,
            )
            .expect("the file is written");
            let err = installed(&*dir).expect_err("the entry is refused");
            assert!(
                matches!(err, GentooError::Database { .. }),
                "{file}: {err:?}"
            );
            assert!(err.to_string().contains(refusal), "{file}: {err}");
        }
    }

    #[test]
    fn an_entry_whose_slot_or_flags_are_not_names_is_refused() {
        // A listing prints both, so a newline in a slot would forge a line of
        // it, and an escape would drive the terminal it is printed to.
        for (file, text, refusal) in [
            (
                SLOT_FILE,
                "0\nsys-apps/forged-9.9",
                "is not a slot and a sub-slot",
            ),
            (SLOT_FILE, "0/", "is not a slot and a sub-slot"),
            (SLOT_FILE, "\u{1b}[31m", "is not a slot and a sub-slot"),
            ("USE", "amd64 \u{1b}[2J", "is not a list of USE flags"),
        ] {
            let dir = Scratch::for_test("gentoo-installed", "unnamed");
            entry(&dir, "sys-apps", "openrc-0.62", Some("0"), "amd64");
            std::fs::write(
                dir.join(DB_DIR).join("sys-apps/openrc-0.62").join(file),
                text,
            )
            .expect("the file is written");
            let err = installed(&*dir).expect_err("the entry is refused");
            assert!(err.to_string().contains(refusal), "{file} {text:?}: {err}");
        }
        // A slot and a sub-slot, and flags, as portage writes them, read.
        let dir = Scratch::for_test("gentoo-installed", "named");
        entry(
            &dir,
            "dev-libs",
            "openssl-3.5.1",
            Some("0/3"),
            "abi_x86_64 amd64 asm",
        );
        installed(&*dir).expect("the entry reads");
    }

    #[test]
    fn a_database_costing_more_than_the_bound_is_refused_before_it_is_held() {
        // Every entry within the bounds of one, and together stating more
        // blockers than a read of the database holds: each blocker is charged
        // what a parsed atom costs rather than the five bytes that state it.
        let class = "!a/b ".repeat(index::MAX_CLASS_BYTES / 5);
        let per_entry = 2 * (class.len() / 5) * size_of::<Atom>();
        let entries = MAX_DATABASE_BYTES as usize / per_entry + 1;
        let dir = Scratch::for_test("gentoo-installed", "costly");
        let add = |at: usize| {
            let pf = format!("pkg{at}-1");
            entry(&dir, "app-misc", &pf, Some("0"), "amd64");
            let path = dir.join(DB_DIR).join("app-misc").join(&pf);
            for file in RUNTIME_DEPENDENCY_FILES {
                std::fs::write(path.join(file), &class).expect("the class is written");
            }
        };

        // One entry fewer than that is read whole.
        for at in 1..entries {
            add(at);
        }
        let read = installed(&*dir).expect("the database is within the bound");
        assert_eq!(read.len(), entries - 1);

        add(0);
        let err = installed(&*dir).expect_err("the database is refused");
        assert!(matches!(err, GentooError::Database { .. }), "{err:?}");
        assert!(
            err.to_string()
                .contains(&format!("costs more than the {MAX_DATABASE_BYTES} bytes")),
            "{err}",
        );
    }

    #[test]
    fn a_root_holds_a_package_where_one_entry_names_one() {
        let root = Scratch::for_test("gentoo-installed", "holds");
        let holds = || holds_any(&root).expect("the database lists");
        assert!(!holds(), "no database");
        // An entry naming no package and an interrupted merge's are none.
        entry(&root, "app-misc", "noversion", Some("0"), "amd64");
        entry(&root, "app-misc", "-MERGING-tool-1.0", Some("0"), "amd64");
        assert!(!holds());
        assert!(installed(&*root).expect("the database reads").is_empty());
        // The entry is not read, so one a read refuses is still held.
        entry(&root, "sys-libs", "zlib-1.3.1", None, "amd64");
        assert!(holds());
        installed(&*root).expect_err("an entry with no SLOT");
    }

    #[test]
    fn an_entry_naming_no_package_is_skipped_and_counted() {
        // The directory names are whatever anything run in the root left
        // there, and a resolution names the package they spell bare. Where
        // they spell none, portage passes the entry over and reads on, and so
        // does this: a category or a name outside the specification's alphabet,
        // control characters included, no version to split off, or a name
        // that is not UTF-8. Each is left out and counted, and the packages
        // beside it are read.
        use std::os::unix::ffi::OsStrExt;
        let hostile = ferroday_cage_testkit::hostile::TEXT;
        let not_utf8 = std::ffi::OsStr::from_bytes(b"zlib\xff-1.3.1");
        let dir = stage3("unnamed");
        entry(&dir, hostile, "zlib-1.3.1", Some("0"), "amd64");
        entry(
            &dir,
            "sys-libs",
            &format!("zlib{hostile}-1.3.1"),
            Some("0"),
            "amd64",
        );
        entry(&dir, "Sys_Libs!", "zlib-1.3.1", Some("0"), "amd64");
        std::fs::create_dir_all(dir.join(DB_DIR).join("sys-libs").join("zlib")).unwrap();
        std::fs::create_dir_all(dir.join(DB_DIR).join("sys-libs").join(not_utf8)).unwrap();
        std::fs::create_dir_all(dir.join(DB_DIR).join(not_utf8).join("zlib-1.3.1")).unwrap();

        let read = installed(&*dir).expect("the database is read");
        assert_eq!(read.skipped(), 6);
        assert_eq!(
            names(&read),
            ["app-crypt/pinentry", "sys-apps/util-linux", "sys-libs/zlib"],
        );
        assert_eq!(installed(&*stage3("named")).unwrap().skipped(), 0);
    }

    #[test]
    fn an_entry_naming_no_package_is_charged_to_the_budget() {
        // Listing one costs what listing an entry naming a package does, so a
        // database of directories that name nothing is bounded as one of
        // packages is.
        let dir = Scratch::for_test("gentoo-installed", "unnamed-budget");
        let name = format!("zlib{}-1.3.1", ferroday_cage_testkit::hostile::TEXT);
        std::fs::create_dir_all(dir.join(DB_DIR).join("sys-libs").join(&name)).unwrap();
        let rooted = Rooted::open(&dir).unwrap();
        let mut budget = Budget::new();
        let listing = entries(&rooted, &dir, &mut budget).expect("the database is listed");
        assert_eq!((listing.entries.len(), listing.skipped.len()), (0, 1));
        let listed = |name: &str| size_of::<Vec<u8>>() + name.len();
        assert_eq!(
            MAX_DATABASE_BYTES - budget.left,
            (listed("sys-libs")
                + listed(&name)
                + size_of::<(String, String)>()
                + "sys-libs".len()
                + name.len()) as u64,
        );
    }

    #[test]
    fn a_directory_is_charged_as_it_is_listed() {
        // Nothing signs a root's database, so how many names a category holds
        // is the tree's choice. Each is charged as it is read, so a listing
        // past the budget stops there rather than being held and sorted first,
        // and a category's own name is charged as an entry's is.
        let dir = Scratch::for_test("gentoo-installed", "listed-budget");
        for category in ["a-b", "c-d"] {
            for at in 0..8 {
                std::fs::create_dir_all(dir.join(DB_DIR).join(category).join(format!("p{at}-1")))
                    .unwrap();
            }
        }
        let rooted = Rooted::open(&dir).unwrap();
        let listed = |name: &str| (size_of::<Vec<u8>>() + name.len()) as u64;
        let mut budget = Budget::new();
        entries(&rooted, &dir, &mut budget).expect("the database is listed");
        let spent = MAX_DATABASE_BYTES - budget.left;
        // Room for both categories' names and the first's eight entries, and
        // none for the second's.
        let room =
            2 * listed("a-b") + 8 * listed("p0-1") + 8 * (size_of::<(String, String)>() + 7) as u64;
        assert!(spent > room, "the fixture spends more than the room left");
        let mut budget = Budget {
            left: room + listed("p0-1"),
        };
        let Err(err) = entries(&rooted, &dir, &mut budget) else {
            panic!("the second category is refused");
        };
        assert!(
            crate::ErrorChain::new(&err)
                .to_string()
                .contains("costs more than"),
            "{err}"
        );
        // Refused at the second of its names, before the rest were held.
        assert!(budget.left < listed("p0-1"), "{}", budget.left);
    }

    #[test]
    fn an_entry_naming_no_package_counts_once_in_the_merged_view() {
        // Where both layers hold it, the upper's hides the base's, as it hides
        // any entry; where the upper hides it outright, it is not counted.
        let lower = stage3("unnamed-lower");
        let upper = Scratch::for_test("gentoo-installed", "unnamed-upper");
        for root in [&*lower, &*upper] {
            std::fs::create_dir_all(root.join(DB_DIR).join("sys-libs").join("both")).unwrap();
        }
        std::fs::create_dir_all(lower.join(DB_DIR).join("sys-libs").join("below")).unwrap();
        std::fs::create_dir_all(upper.join(DB_DIR).join("sys-libs").join("above")).unwrap();
        std::fs::create_dir_all(lower.join(DB_DIR).join("sys-libs").join("hidden")).unwrap();
        std::fs::write(upper.join(DB_DIR).join("sys-libs").join("hidden"), b"").unwrap();
        let merged = merged(&lower, &upper).expect("the merged view is read");
        assert_eq!(merged.skipped(), 3);
        assert_eq!(merged.len(), 3);
    }

    #[test]
    fn an_increment_over_a_base_describes_the_merged_root() {
        // What an overlay shows a package manager inside the sandbox is the
        // union, so that is what resolution has to be given.
        let lower = stage3("merged-lower");
        let upper = Scratch::for_test("gentoo-installed", "merged-upper");
        entry(&upper, "dev-vcs", "git-2.54.0", Some("0"), "amd64 curl");
        // The upper wins where both describe one package in one slot -- and a
        // sub-slot bump is one slot, not two: a package rebuilt against a new
        // sub-slot replaces what the base had rather than joining it, or the
        // merged view would describe a root holding two instances of one slot.
        entry(&upper, "sys-libs", "zlib-1.3.2", Some("0/2"), "amd64");
        // A second slot of a package the lower has is a second package rather
        // than a replacement.
        entry(&upper, "sys-apps", "util-linux-2.42", Some("1"), "amd64");

        let merged = merged(&lower, &upper).expect("the merged view is read");
        assert_eq!(merged.len(), 5);
        assert_eq!(
            merged
                .under("sys-libs/zlib")
                .map(InstalledPackage::version)
                .collect::<Vec<_>>(),
            ["1.3.2"],
        );
        assert_eq!(
            merged
                .under("sys-libs/zlib")
                .map(InstalledPackage::slot)
                .collect::<Vec<_>>(),
            ["0/2"],
            "the sub-slot the upper states is what the merged view carries",
        );
        let util: Vec<&str> = merged
            .under("sys-apps/util-linux")
            .map(InstalledPackage::slot)
            .collect();
        assert_eq!(util, ["0", "1"]);
        assert!(merged.under("dev-vcs/git").next().is_some());
        assert!(merged.under("app-crypt/pinentry").next().is_some());
    }

    #[test]
    fn two_entries_of_the_upper_s_for_one_instance_are_one_package() {
        // Which is no state portage leaves, and one a sandbox's write can: the
        // later entry in path order stands for both, and for the base's.
        let lower = stage3("instance-lower");
        let upper = Scratch::for_test("gentoo-installed", "instance-upper");
        entry(&upper, "sys-libs", "zlib-1.3.2", Some("0"), "amd64");
        entry(&upper, "sys-libs", "zlib-1.3.3", Some("0/3"), "amd64");
        let merged = merged(&lower, &upper).expect("the merged view is read");
        assert_eq!(
            merged
                .under("sys-libs/zlib")
                .map(InstalledPackage::version)
                .collect::<Vec<_>>(),
            ["1.3.3"],
        );
    }

    #[test]
    fn an_entry_carries_the_blockers_its_runtime_dependencies_state() {
        // Plain blockers bind; a group holding one binds as a whole, matched
        // by any alternative; and an atom that requires rather than refuses is
        // no blocker at all.
        let dir = Scratch::for_test("gentoo-installed", "blockers");
        entry(&dir, "sys-apps", "openrc-0.62", Some("0"), "amd64");
        let at = dir.join(DB_DIR).join("sys-apps/openrc-0.62");
        std::fs::write(
            at.join("RDEPEND"),
            "!sys-apps/sysvinit >=sys-libs/glibc-2.40 || ( !app-misc/a app-misc/b )\n",
        )
        .unwrap();
        std::fs::write(at.join("PDEPEND"), "!!<sys-fs/udev-250\n").unwrap();
        let read = installed(&*dir).expect("the database is read");
        let openrc = read.packages().next().expect("openrc is installed");
        let blockers: Vec<String> = openrc.blockers().iter().map(Atom::to_string).collect();
        assert_eq!(blockers, ["!sys-apps/sysvinit", "!!<sys-fs/udev-250"]);
        let guards: Vec<Vec<Vec<String>>> = openrc
            .guards()
            .iter()
            .map(|group| {
                group
                    .iter()
                    .map(|together| together.iter().map(Atom::to_string).collect())
                    .collect()
            })
            .collect();
        assert_eq!(guards, [[["!app-misc/a"], ["app-misc/b"]]]);

        // A class that does not parse is a gap in what the root forbids, and
        // is refused rather than read as forbidding nothing.
        std::fs::write(at.join("RDEPEND"), "|| ( sys-apps/a\n").unwrap();
        let err = installed(&*dir).expect_err("an unreadable class is refused");
        assert!(matches!(err, GentooError::Database { .. }), "{err:?}");
        assert!(err.to_string().contains("RDEPEND"), "{err}");
    }

    /// The names `merged` reports, in its order.
    #[test]
    fn the_last_counter_is_the_greatest_any_entry_records() {
        // Portage continues its merge ordinal from the greater of its counter
        // file and every entry's own, so a counter file that was removed does
        // not reissue an ordinal the database already holds. An entry with no
        // ordinal, or one that does not parse, is passed over.
        let dir = stage3("counter");
        let at = |pf: &str| dir.join(DB_DIR).join(pf);
        std::fs::write(at("sys-libs/zlib-1.3.1-r1").join("COUNTER"), "391").unwrap();
        std::fs::write(at("sys-apps/util-linux-2.41.2").join("COUNTER"), "17").unwrap();
        std::fs::write(at("app-crypt/pinentry-1.3.2-r1").join("COUNTER"), "x").unwrap();
        assert_eq!(installed(&*dir).expect("read").last_counter(), 391);
        assert_eq!(
            installed(&*stage3("no-counter"))
                .expect("read")
                .last_counter(),
            0
        );
    }

    #[test]
    fn a_package_reads_the_same_from_its_metadata_as_from_the_entry_it_becomes() {
        // The merge writes a container's metadata out as the entry, so the two
        // are one reading of one set of files.
        let files: [(&str, &[u8]); 4] = [
            ("SLOT", b"0/1\n"),
            ("USE", b"amd64 minizip\n"),
            ("IUSE", b"minizip static-libs\n"),
            (
                "RDEPEND",
                b"!sys-libs/zlib-ng[compat] >=sys-libs/glibc-2.40\n",
            ),
        ];
        let lookup = |name: &str| {
            files
                .iter()
                .find(|(held, _)| *held == name)
                .map(|(_, b)| *b)
        };
        let (from_metadata, requires) =
            InstalledPackage::from_metadata("sys-libs/zlib", "1.3.2", lookup)
                .expect("the metadata describes a package");
        // The blocker is the package's; what it requires of the root is the
        // rest.
        assert_eq!(
            requires,
            [Dependency::One(
                atom::parse(">=sys-libs/glibc-2.40").expect("an atom")
            )],
        );

        let dir = Scratch::for_test("gentoo-installed", "from-metadata");
        let entry = dir.join(DB_DIR).join("sys-libs/zlib-1.3.2");
        std::fs::create_dir_all(&entry).unwrap();
        for (name, bytes) in files {
            std::fs::write(entry.join(name), bytes).unwrap();
        }
        let from_entry = installed(&*dir)
            .expect("the entry reads")
            .packages()
            .next()
            .expect("one package")
            .clone();
        assert_eq!(from_metadata, from_entry);
        assert_eq!(from_metadata.slot(), "0/1");
        assert_eq!(from_metadata.use_flag("static-libs"), Some(false));
        assert_eq!(from_metadata.blockers().len(), 1);

        // Metadata naming no slot names nothing to merge into.
        let reason = InstalledPackage::from_metadata("sys-libs/zlib", "1.3.2", |_| None)
            .expect_err("no SLOT is refused");
        assert!(reason.contains("SLOT"), "{reason}");
        let reason = InstalledPackage::from_metadata("sys-libs/zlib", "1.3.2", |name| match name {
            "SLOT" => Some(&b"0"[..]),
            "PDEPEND" => Some(&b"|| ( a-b/c"[..]),
            _ => None,
        })
        .expect_err("an unreadable class is refused");
        assert!(reason.contains("PDEPEND"), "{reason}");
    }

    #[test]
    fn the_packages_under_a_name_are_that_name_s_and_no_neighbour_s() {
        // Found by halving the name-ordered list, so the names on either side
        // -- one a prefix of the asked-for name, one extending it -- are what
        // would show a boundary taken one place off.
        let installed = Installed::of(
            [
                ("dev-lang/python", "3.11.14", "3.11"),
                ("dev-lang/python", "3.12.12", "3.12"),
                ("dev-lang/python-exec", "2.4.10", "2"),
                ("dev-lang/pytho", "1", "0"),
                ("dev-lang/perl", "5.42", "0"),
            ]
            .into_iter()
            .map(|(name, version, slot)| {
                (
                    name.to_string(),
                    version.to_string(),
                    slot.to_string(),
                    String::new(),
                )
            })
            .collect(),
        );
        let under = |name: &str| -> Vec<String> {
            installed.under(name).map(|package| package.cpv()).collect()
        };
        assert_eq!(
            under("dev-lang/python"),
            ["dev-lang/python-3.11.14", "dev-lang/python-3.12.12"],
        );
        assert_eq!(
            under("dev-lang/python-exec"),
            ["dev-lang/python-exec-2.4.10"]
        );
        assert_eq!(under("dev-lang/pytho"), ["dev-lang/pytho-1"]);
        assert!(under("dev-lang/pyth").is_empty());
        assert!(under("dev-lang/ruby").is_empty());
        assert!(under("a/a").is_empty());
    }

    fn names(installed: &Installed) -> Vec<&str> {
        installed.packages().map(InstalledPackage::name).collect()
    }

    #[test]
    fn a_base_entry_the_upper_hides_is_not_in_the_merged_view() {
        // What a package manager inside the sandbox removed, the overlay
        // records in the upper: a whiteout where an entry was, or a directory
        // recreated opaque. The merged view holds neither entry, so neither may
        // count as installed.
        let lower = stage3("hidden-lower");
        let upper = Scratch::for_test("gentoo-installed", "hidden-upper");
        assert_eq!(
            names(&merged(&lower, &upper).expect("an empty upper hides nothing")),
            ["app-crypt/pinentry", "sys-apps/util-linux", "sys-libs/zlib"],
        );

        // Anything but a directory at an entry's name hides it. A whiteout is
        // the overlay's own shape for that, where the host lets one be made;
        // a regular file takes the same path through the upper. Made here
        // rather than through the testkit's `overlay::whiteout`, which skips
        // where the kernel refuses one: a regular file shows this case as
        // well, so the test goes on with one rather than skipping the cases
        // after it.
        let zlib = upper.join(DB_DIR).join("sys-libs/zlib-1.3.1-r1");
        std::fs::create_dir_all(zlib.parent().expect("a category")).unwrap();
        let whiteout = rustix::fs::mknodat(
            rustix::fs::CWD,
            &zlib,
            rustix::fs::FileType::CharacterDevice,
            rustix::fs::Mode::empty(),
            0,
        );
        if let Err(errno) = whiteout {
            eprintln!("a whiteout cannot be made here ({errno}); hiding with a regular file");
            std::fs::write(&zlib, b"").unwrap();
        }
        assert_eq!(
            names(&merged(&lower, &upper).expect("the merged view is read")),
            ["app-crypt/pinentry", "sys-apps/util-linux"],
        );

        // A category the upper holds as an ordinary directory merges with the
        // base's, so the base's entries in it still show through.
        std::fs::create_dir_all(upper.join(DB_DIR).join("sys-apps")).unwrap();
        assert!(
            names(&merged(&lower, &upper).expect("the merged view is read"))
                .contains(&"sys-apps/util-linux")
        );

        // An opaque one does not. The marker lives in a `user.` attribute,
        // which some filesystems cannot hold.
        let crypt = upper.join(DB_DIR).join("app-crypt");
        std::fs::create_dir_all(&crypt).unwrap();
        if !ferroday_cage_testkit::require::OVERLAY.holds(
            ferroday_cage_testkit::xattr::set(&crypt, ferroday_cage_testkit::overlay::OPAQUE, b"x"),
            "this filesystem holds no user. attributes",
        ) {
            return;
        }
        // `x` says the directory holds whiteouts of another form, and is not
        // opaque.
        assert!(
            names(&merged(&lower, &upper).expect("the merged view is read"))
                .contains(&"app-crypt/pinentry")
        );
        assert!(ferroday_cage_testkit::overlay::opaque(&crypt));
        assert_eq!(
            names(&merged(&lower, &upper).expect("the merged view is read")),
            ["sys-apps/util-linux"],
        );
    }

    #[test]
    fn a_base_entry_changed_in_the_sandbox_is_read_through_both_layers() {
        // Overlayfs copies up what changes, so a base entry one file of which a
        // command inside the sandbox rewrote holds that file alone in the
        // upper. The merged view's entry is the union: the rewritten file from
        // the upper, every other one from the base.
        let lower = stage3("partial-lower");
        let upper = Scratch::for_test("gentoo-installed", "partial-upper");
        let zlib = upper.join(DB_DIR).join("sys-libs/zlib-1.3.1-r1");
        std::fs::create_dir_all(&zlib).unwrap();
        std::fs::write(zlib.join(USE_FILE), "amd64 minizip static-libs\n").unwrap();

        let view = merged(&lower, &upper).expect("a partly copied-up entry is read");
        assert_eq!(
            names(&view),
            ["app-crypt/pinentry", "sys-apps/util-linux", "sys-libs/zlib"],
        );
        let zlib_read = view
            .under("sys-libs/zlib")
            .next()
            .expect("zlib is installed");
        assert_eq!(zlib_read.slot(), "0/1", "the slot is the base's");
        assert_eq!(
            zlib_read.use_flags().collect::<Vec<_>>(),
            ["amd64", "minizip", "static-libs"],
            "the flags are the upper's",
        );
        assert_eq!(
            zlib_read.use_flag("static-libs"),
            Some(true),
            "a flag the base's IUSE_EFFECTIVE does not know is still answered from USE",
        );

        // A whiteout in the entry is that file removed: the base's copy beneath
        // it is not read. The overlay's own shape, where the host lets one be
        // made.
        let util = upper.join(DB_DIR).join("sys-apps/util-linux-2.41.2");
        std::fs::create_dir_all(&util).unwrap();
        if ferroday_cage_testkit::overlay::whiteout(&util.join(USE_FILE)) {
            let view = merged(&lower, &upper).expect("the merged view is read");
            let util_read = view
                .under("sys-apps/util-linux")
                .next()
                .expect("util-linux is installed");
            assert_eq!(util_read.slot(), "0");
            assert_eq!(
                util_read.use_flags().count(),
                0,
                "the base's USE is removed"
            );
        }

        // An entry recreated opaque in the upper shows nothing of the base's,
        // so the upper's directory is the whole entry, and one without a SLOT is
        // what it reads as. The marker lives in a `user.` attribute.
        let pinentry = upper.join(DB_DIR).join("app-crypt/pinentry-1.3.2-r1");
        std::fs::create_dir_all(&pinentry).unwrap();
        std::fs::write(pinentry.join(USE_FILE), "amd64\n").unwrap();
        assert!(
            merged(&lower, &upper)
                .expect("an entry merged with the base's is whole")
                .under("app-crypt/pinentry")
                .next()
                .is_some()
        );
        if !ferroday_cage_testkit::overlay::opaque(&pinentry) {
            return;
        }
        let err = merged(&lower, &upper).expect_err("an opaque entry is the upper's alone");
        assert!(err.to_string().contains("SLOT"), "{err}");
    }

    #[test]
    fn a_symbolic_link_in_the_upper_hides_the_base_directory_at_its_name() {
        // A layer's link is not followed by overlayfs: at a directory's name it
        // is a non-directory, and the base's directory beneath it is hidden
        // whatever the link points at.
        let lower = stage3("link-lower");
        let upper = Scratch::for_test("gentoo-installed", "link-upper");
        std::fs::create_dir_all(upper.join("var")).unwrap();
        std::os::unix::fs::symlink("/elsewhere", upper.join("var/db")).unwrap();
        assert!(
            merged(&lower, &upper)
                .expect("the merged view is read")
                .is_empty()
        );
    }
}
