//! Dependency resolution: the install closure over a package index.
//!
//! From a seed set the resolver closes over `Depends` and `Pre-Depends`,
//! following `debootstrap`'s discipline: the first satisfiable alternative of
//! an `a | b` group, virtual packages satisfied by preferring an
//! already-selected provider and otherwise the one apt ranks first
//! ([`available_providers`]). The result is the set of real packages to
//! download and install, none of which `Conflicts` with or `Breaks` another.
//!
//! Version constraints are **enforced**, not assumed. A full bootstrap draws
//! from one coherent suite, where a constraint is satisfied almost by
//! construction; a layered resolve ([`resolve_seeded`]) does not, because it
//! closes an increment over a base provisioned earlier and possibly from an
//! older archive. Checking the constraint is what keeps `libc6 (>= 2.43)` from
//! being answered by "the base has a libc6" — an answer that passes the resolve
//! and fails the compile an hour later, naming a library that is present and
//! correct.
//!
//! # The order of the walk
//!
//! A choice depends on what is selected when its group is met, so the order the
//! walk meets groups in is apt's. Every seed is selected before any group is
//! resolved, as apt marks every package its command line names before it marks
//! any dependency. The seeds are then walked in turn, each depth first: its
//! `Pre-Depends` then its `Depends`, and a package a group selects is walked
//! whole before the next group of the package that needed it. A group answered
//! by a package already selected walks nothing, so a seed met as another's
//! dependency waits for its own turn. apt 2.8 marks in that order: where `aa`
//! depends on `mm` and on `bb | cc`, `mm` on `xx`, and `bb` conflicts with
//! `xx`, it marks `xx` before it meets `bb | cc`, and takes `cc`.
//!
//! A group nothing satisfies is an error rather than a silent omission. Leaving
//! it out produces a root that cannot work, and produces it quietly: the
//! post-install check verifies that every *selected* package configured, and a
//! dependency dropped here was never selected, so nothing downstream is in a
//! position to notice.
//!
//! The same holds for a layered resolve's root as a whole. dpkg configures an
//! increment with `--force-depends`, so the resolve is the only step that can
//! notice an upgrade in the increment breaking a package the base keeps, or a
//! dependency the base answered until the upgrade replaced what answered it.
//! [`resolve_seeded`] therefore holds the merged root to every hard dependency
//! it carries before it reports a selection.
//!
//! Every such refusal is collected and reported, and the resolution fails once
//! with all of them named. A caller correcting an install list wants the whole
//! list of what the archive cannot give them; learning them one run at a time
//! turns one correction into as many bootstraps as there are mistakes.
//!
//! # Which version of a name
//!
//! Each name resolves to one version, chosen as apt chooses one. By default
//! that is the index's candidate, ranked by each release's
//! [`ReleasePriority`](super::release::ReleasePriority). An install list entry
//! written `name/release` asks for the name from that release instead, and the
//! versioned dependencies its candidates cannot meet are taken from the same
//! release where that meets them, as apt's `pkgDepCache::SetCandidateRelease`
//! does. A layered resolve takes a name its base has installed at the
//! installed version, and upgrades it only where a dependency needs a newer
//! one, or an upgrade of another package breaks one of its own, and apt would
//! take that newer one over the installed one.
//!
//! A name a [pin](super::DebianBuilder::pin) holds resolves to its pinned
//! version by every one of those routes, since the [`Index`] answers each of
//! them with the pinned version alone. Where the pinned version cannot answer
//! what is asked of it, the resolution refuses the pin as
//! [`Refusal::Pinned`] rather than resolving around it: an entry naming a
//! release that does not offer the pinned version, or a dependency the pinned
//! version does not meet.
//!
//! # Conflicts and Breaks
//!
//! The root a resolution produces holds no two packages one of which
//! `Conflicts` with or `Breaks` the other, as apt holds a resolution to. The
//! two fields keep packages apart alike: they differ in how dpkg orders an
//! unpack, and apt 2.8 resolves around a `Breaks` exactly as around a
//! `Conflicts`. A [`Clash`] says what each entry names.
//!
//! A choice is where a clash is avoided, as apt avoids one. A dependency group
//! takes its first alternative that clashes with nothing the root holds as the
//! walk meets the group: the real package an alternative names, then each of
//! its providers in turn, then the next alternative. A clash in either
//! direction passes a candidate over, whichever of the two states it. Only
//! where every alternative clashes is the first that answers the group taken,
//! and the clash it brings refused.
//!
//! A package selected later can clash with one chosen earlier, before the
//! later one was there to avoid. Where the later one states the clash, and the
//! earlier one was selected for a dependency rather than named by the install
//! list or kept by the base, the earlier one is unselected, as apt 2.8 unmarks
//! it, and every group it answered is answered again
//! ([`Closure::unselect_named`]). Otherwise the walk does not go back on the
//! choice, and the clash is refused. apt does the same: `apt-get install a z`,
//! where `a` depends on `b | c`, `b` conflicts with `x`, and `z` depends on
//! `x`, takes `b` for `a` and then fails on `z`'s `x`.
//!
//! A layered resolution removes nothing from its base, so a package the base
//! keeps stands as apt treats one it may not remove, an essential one. A
//! candidate that clashes with it is passed over, unless the base package has
//! an upgrade apt would take that clashes with nothing. apt upgrades a package
//! in that position, and so does the resolution. Where nothing avoids the
//! clash, the resolution refuses it where apt would remove the base package.
//! A base that already holds two packages that clash is refused too, as apt
//! refuses to act on a broken system.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;

use super::index::{Clash, DepAtom, Dependency, Index, Package, Provided, Qualifier};
use super::layer::{Installed, InstalledSet, Supply};
use super::pin::{UnheldPin, UnheldReason};
use super::version::Constraint;

/// Who asked for something the resolver was not walking a dependency for: the
/// caller's own install list.
///
/// Gentoo's resolver names the same party the same way, so a consumer reading
/// refusals from either layer meets one phrase rather than two.
const THE_INSTALL_LIST: &str = "the install list";

/// A dependency the resolver could not satisfy.
///
/// One refusal, not the whole of a failure. A resolution collects every one it
/// meets into [`Refusals`] and fails once at the end, so a caller fixing an
/// install list sees the whole list rather than the first entry of it.
#[derive(Debug)]
pub(crate) enum Refusal {
    /// A requested package is neither a real package nor a known virtual.
    PackageNotFound {
        /// The requested name.
        name: String,
    },
    /// A caller both requested and excluded the same package.
    ExcludedAndIncluded {
        /// The contradicted name.
        name: String,
    },
    /// A caller asked for a package from a release that does not carry it.
    NotInRelease {
        /// The install list's entry, `name/release`, as written.
        entry: String,
        /// The release named.
        release: String,
    },
    /// An excluded package is the only thing that satisfies a hard dependency
    /// of a selected package, so honoring the exclusion would leave the
    /// dependency unmet. This mirrors apt's refusal of a `pkgname-` deselection
    /// a hard dependency needs.
    ExcludedButRequired {
        /// The excluded package the dependency needed.
        package: String,
        /// The selected package whose dependency it was.
        required_by: String,
    },
    /// No alternative of a hard dependency group can be satisfied: the archive
    /// offers none of the names, or offers them only at versions the declared
    /// constraint rules out, and the base layer supplies none either. Where the
    /// base supplied one until the increment replaced the package supplying it,
    /// the refusal is [`Broken`](Self::Broken) instead.
    ///
    /// Reported rather than dropped. dpkg configures with `--force-depends`, so
    /// installing anyway would succeed and leave a root whose packages cannot
    /// work — and would leave it quietly, since the post-install check looks
    /// only at packages that were selected.
    Unsatisfiable {
        /// The dependency group as declared, alternatives included.
        requirement: String,
        /// The selected package whose dependency it was.
        required_by: String,
        /// What is available for the group's names, when anything is — the
        /// evidence that separates "no such package" from "wrong version".
        available: Option<String>,
    },
    /// The pin holds a name at a version that cannot answer what was asked of
    /// it: an install list entry naming a release that does not offer the
    /// pinned entry, or a dependency group nothing answers, one of whose
    /// alternatives names a pinned package at a version the pinned one does
    /// not meet.
    ///
    /// The resolution fails with [`DebianError::Pin`](super::DebianError::Pin)
    /// where it refuses one of these, since what is in the way is the pin.
    Pinned {
        /// The install list's entry, or the dependency group as declared.
        requirement: String,
        /// The selected package whose dependency it was, or the install list.
        required_by: String,
        /// The pin, and what was asked of it.
        unheld: UnheldPin,
    },
    /// A layered resolution's root leaves a hard dependency unmet: nothing the
    /// base keeps and nothing the increment installs satisfies it.
    ///
    /// The increment replaces each base package it selects another version of,
    /// and everything the replaced version supplied goes with it, its own name
    /// and its `Provides` alike. A dependency the replaced version met is then
    /// met only where what replaces it, or something else in the root, meets
    /// it too. A package the base keeps whose dependency the increment breaks
    /// is upgraded with it where apt would upgrade it, and refused here where
    /// nothing would: a layer installs over its base and removes nothing from
    /// it.
    Broken {
        /// The dependency group as declared, alternatives included.
        requirement: String,
        /// Whose dependency it is: a package the increment selects, a package
        /// the base keeps, or the install list, for an entry the base answered.
        required_by: String,
        /// What the root holds for the group's names, when it holds anything:
        /// what the increment installs, and what the base keeps.
        offered: Option<String>,
        /// The replacements that took away a supply meeting the group, in name
        /// order. Empty where none did, which is a package the base keeps
        /// whose dependency the base itself left unmet.
        replaced: Vec<Replacement>,
    },
}

/// A base package an increment replaces, as [`Refusal::Broken`] names it.
///
/// Each part is named bare. The name and the version taken in its place are
/// the index's, held to policy's alphabet as the index is read; the version
/// replaced is the base's status database's, held to the same alphabet as the
/// database is read, and absent where it states none that alphabet admits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Replacement {
    /// The package.
    pub(crate) package: String,
    /// The version the base has installed, where its status database states
    /// one.
    pub(crate) installed: Option<String>,
    /// The version the increment installs in its place.
    pub(crate) version: String,
}

impl fmt::Display for Replacement {
    /// Writes `libcore 1.0 with 2.0`, or `libcore with 2.0` where the base's
    /// version is unknown, for the clause a refusal composes it into.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.installed {
            Some(installed) => write!(f, "{} {installed} with {}", self.package, self.version),
            None => write!(f, "{} with {}", self.package, self.version),
        }
    }
}

/// Two packages of the root a resolution produces that cannot be installed
/// together: one states a `Conflicts` or `Breaks` entry naming the other.
///
/// Each party is named bare, as `name version`: the name is held to policy's
/// alphabet as the index or the base's status database is read, and so is the
/// version, which a base package states nothing of where its database states
/// none that alphabet admits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Conflict {
    /// The entry, as its field states it: `Breaks: libfoo (<< 2)`.
    pub(crate) relation: String,
    /// The package stating it.
    pub(crate) stated_by: String,
    /// Whether the package stating it is one a layered build's base keeps,
    /// rather than one the resolution selects.
    pub(crate) stated_in_base: bool,
    /// The package it names.
    pub(crate) against: String,
    /// Whether the package it names is one a layered build's base keeps.
    pub(crate) against_in_base: bool,
}

impl fmt::Display for Conflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let which = if self.stated_in_base {
            ", which the base layer keeps,"
        } else {
            ""
        };
        write!(
            f,
            "{}{which} states {:?}, and ",
            self.stated_by, self.relation
        )?;
        match (self.against_in_base, self.stated_in_base) {
            (true, false) => write!(
                f,
                "the base layer keeps {}, which a layer does not remove",
                self.against,
            ),
            (true, true) => write!(f, "the base layer keeps {} too", self.against),
            (false, _) => write!(f, "the resolution selects {} too", self.against),
        }
    }
}

impl Refusal {
    /// What could not be supplied: the dependency group as the archive, or a
    /// base layer's status database, declares it, or the package name where
    /// the caller named one directly.
    pub(crate) fn requirement(&self) -> &str {
        match self {
            Refusal::PackageNotFound { name } | Refusal::ExcludedAndIncluded { name } => name,
            Refusal::NotInRelease { entry, .. } => entry,
            Refusal::ExcludedButRequired { package, .. } => package,
            Refusal::Unsatisfiable { requirement, .. }
            | Refusal::Pinned { requirement, .. }
            | Refusal::Broken { requirement, .. } => requirement,
        }
    }

    /// Who asked for it: the selected package whose dependency it was, a
    /// package the base keeps, or [`THE_INSTALL_LIST`] where the caller asked
    /// directly.
    pub(crate) fn required_by(&self) -> &str {
        match self {
            Refusal::PackageNotFound { .. }
            | Refusal::ExcludedAndIncluded { .. }
            | Refusal::NotInRelease { .. } => THE_INSTALL_LIST,
            Refusal::ExcludedButRequired { required_by, .. }
            | Refusal::Unsatisfiable { required_by, .. }
            | Refusal::Pinned { required_by, .. }
            | Refusal::Broken { required_by, .. } => required_by,
        }
    }

    /// What the wall was, as the clause following "and": the half of the
    /// refusal the other two accessors do not already carry.
    pub(crate) fn reason(&self) -> String {
        match self {
            Refusal::PackageNotFound { .. } => "it is not in the index".to_string(),
            Refusal::ExcludedAndIncluded { .. } => "it is both included and excluded".to_string(),
            Refusal::NotInRelease { release, .. } => {
                format!("no repository publishing {release} offers it")
            }
            Refusal::ExcludedButRequired { .. } => "it is excluded".to_string(),
            Refusal::Unsatisfiable { available, .. } => match available {
                Some(available) => format!("nothing satisfies it (available: {available:?})"),
                None => "no configured archive offers it and no base layer supplies it".to_string(),
            },
            Refusal::Pinned { unheld, .. } => {
                let UnheldPin {
                    package, version, ..
                } = unheld;
                match &unheld.reason {
                    UnheldReason::Release { release, archive } => format!(
                        "the pin holds {package} at {version}, where {release} offers {archive}"
                    ),
                    UnheldReason::Digest { pin, archive } => format!(
                        "the pin holds {package} {version} at the {} digest {}, where that \
                         release records {}",
                        pin.algorithm().name(),
                        pin.hex(),
                        archive.hex(),
                    ),
                    UnheldReason::DigestNotOffered { pin } => format!(
                        "the pin holds {package} {version} at its {} digest, where that release \
                         records no {}",
                        pin.algorithm().name(),
                        pin.algorithm().name(),
                    ),
                    _ => format!("the pin holds {package} at {version}"),
                }
            }
            Refusal::Broken {
                offered, replaced, ..
            } => {
                let offered = offered
                    .as_ref()
                    .map(|offered| format!(" (offered: {offered:?})"))
                    .unwrap_or_default();
                if replaced.is_empty() {
                    format!(
                        "nothing the base layer keeps or the increment installs satisfies \
                         it{offered}"
                    )
                } else {
                    let replaced: Vec<String> = replaced.iter().map(ToString::to_string).collect();
                    format!(
                        "the increment replaces {}, leaving nothing that satisfies it{offered}",
                        replaced.join(" and "),
                    )
                }
            }
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} requires {:?}, and {}",
            self.required_by(),
            self.requirement(),
            self.reason(),
        )
    }
}

/// Everything one resolution refused: every dependency in the order it met
/// them, then every [`Conflict`] in the root it produced.
///
/// Debian's own rather than Gentoo's `Refusals`, which is the same idea under
/// the same name in the same position. The two are deliberately separate: a
/// portage resolution refuses in three shapes — an atom nothing answers, a
/// blocker, and two builds contending for one slot — and the last is a portage
/// concept with no Debian meaning, so a shared type would carry a collection
/// that is always empty here. What the layers share is the discipline, not the
/// vocabulary, and `CONTRIBUTING.md`'s shared-vocabulary table records the
/// split.
#[derive(Debug, Default)]
pub(crate) struct Refusals {
    refused: Vec<Refusal>,
    conflicts: Vec<Conflict>,
}

impl Refusals {
    /// Records one refusal.
    fn push(&mut self, refusal: Refusal) {
        self.refused.push(refusal);
    }

    /// Whether the resolution can be acted on.
    pub(crate) fn is_empty(&self) -> bool {
        self.refused.is_empty() && self.conflicts.is_empty()
    }

    /// Every dependency refused, in the order the resolution met them.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &Refusal> {
        self.refused.iter()
    }

    /// Every conflict the root holds, the selected packages' first, each
    /// party's in name order.
    pub(crate) fn conflicts(&self) -> impl Iterator<Item = &Conflict> {
        self.conflicts.iter()
    }

    /// Every package the pin could not be held to, in name order, and in the
    /// order the resolution met them within one name.
    ///
    /// Empty where nothing the resolution refused is the pin's.
    pub(crate) fn unheld(&self) -> Vec<UnheldPin> {
        let mut unheld: Vec<UnheldPin> = self
            .refused
            .iter()
            .filter_map(|refusal| match refusal {
                Refusal::Pinned { unheld, .. } => Some(unheld.clone()),
                _ => None,
            })
            .collect();
        // The same order `Pins::check` reports in, so the pin's refusals read
        // alike whichever of the two found them.
        unheld.sort_by(|a, b| a.package.cmp(&b.package));
        unheld
    }

    /// The whole refusal as one sentence a caller reads.
    pub(crate) fn describe(&self) -> String {
        self.refused
            .iter()
            .map(Refusal::to_string)
            .chain(self.conflicts.iter().map(Conflict::to_string))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// Resolves the install closure of `base` plus `includes`, honoring
/// `excludes`.
///
/// `base` names (the essential/priority seed and `apt`) are trusted to
/// exist; a missing one is skipped. Each caller `include` must resolve to a
/// real package or a provided virtual, or the resolution fails naming it; one
/// written `name/release` must be a real package that release carries. An
/// excluded package is never selected: it is dropped from the seed, and skipped
/// as a dependency alternative so a later alternative satisfies the group
/// instead. A hard dependency an exclusion leaves unsatisfiable refuses the
/// resolution rather than shipping a broken closure, and a package that is both
/// included and excluded is a contradiction that refuses likewise, as does a
/// closure holding two packages that clash. The returned packages are sorted by
/// name.
pub(crate) fn resolve(
    index: &Index,
    base: &[String],
    includes: &[String],
    excludes: &[String],
) -> (Vec<Package>, Refusals) {
    resolve_seeded(index, base, includes, excludes, &InstalledSet::default())
}

/// Resolves the install closure while treating `assume_installed` as
/// already-satisfied, so only the increment over an existing base is selected.
///
/// This is [`resolve`] with one additive input. `assume_installed` holds the
/// names a base layer already supplies — every package configured in it, plus
/// the virtual packages those packages `Provides` — and what each of its
/// packages depends on. A name in that set is skipped as a seed, satisfies any
/// dependency group naming it at a version the group accepts, and is otherwise
/// re-selected only as an upgrade, so the resolution closes only over what the
/// base does not already carry. A caller `include` the base already supplies is
/// likewise satisfied by the base rather than pulled again, unless it names a
/// release whose version the base does not hold. [`resolve`] passes an empty
/// set, so a full bootstrap is unaffected. Because a configured base is
/// dependency-complete, the transitive dependencies of a package the base keeps
/// are themselves kept, so declining to walk them omits nothing the increment
/// needs.
///
/// # The merged set
///
/// The root a layered resolution produces is the increment *and* what the base
/// keeps of its own. The increment replaces each base package it selects
/// another version of, and everything the replaced version supplied goes with
/// it: its own name, and every name it `Provides`. A dependency answers only to
/// what is left, the increment's packages and the base's supplies that no
/// replacement took away, so a selection made late in the walk can take away
/// what answered a dependency resolved earlier, and can break a package the
/// base keeps.
///
/// So the walk ends with a check of the merged set, which runs until a pass of
/// it selects nothing:
///
/// - Every group of every selected package, and every install list entry the
///   base answered, is resolved again against what is left. One a replacement
///   broke is answered as the walk would have answered it had the replacement
///   come first, which selects what it needs, and the walk closes over that.
/// - Every group of every package the base keeps is held to what is left. A
///   package with a group nothing answers is upgraded where [`Candidates::of`]
///   offers it an upgrade, as apt upgrades an installed package whose
///   dependency an upgrade breaks, and the walk closes over the upgrade, which
///   replaces the package in turn.
///
/// What still has no answer is refused as [`Refusal::Broken`]. The walk and the
/// check select by the same rules, so the order of the install list does not
/// decide what a replacement breaks: a dependency the walk met before the
/// replacement that breaks it is answered by its next alternative, or refused,
/// exactly as one it met after.
///
/// # Refusals
///
/// The walk continues past a refusal rather than returning at it, so the
/// returned [`Refusals`] holds every one the resolution met. A group nothing
/// satisfies contributes nothing to the selection, which is what makes
/// continuing possible: the closure below it was never reachable anyway, and
/// the rest of the walk is unaffected. The caller reports each refusal and then
/// fails; a non-empty `Refusals` means the returned packages are an incomplete
/// closure and must not be installed.
///
/// A refusal cannot cascade here the way it can in a resolver that drops the
/// package that asked. A package whose dependency is refused stays selected and
/// its other groups still resolve, so nothing downstream of it is refused *for
/// that reason*. Two packages needing one absent name produce two refusals,
/// which is the fact rather than noise: both have to change.
///
/// A contradiction in the caller's own arguments — a name that is neither a
/// package nor a virtual, a name both included and excluded, a release that
/// does not carry the name asked of it — is collected alongside the rest rather
/// than returned immediately. It is discovered before the closure walk rather
/// than during it, but a caller correcting an install list of twenty names
/// wants all four mistakes, not the first, and that is the same reason the walk
/// collects.
pub(crate) fn resolve_seeded(
    index: &Index,
    base: &[String],
    includes: &[String],
    excludes: &[String],
    assume_installed: &InstalledSet,
) -> (Vec<Package>, Refusals) {
    let excluded: HashSet<&str> = excludes.iter().map(String::as_str).collect();
    let mut candidates = Candidates {
        index,
        installed: assume_installed,
        targeted: HashMap::new(),
    };
    let mut refusals = Refusals::default();
    // The install list's entries the base answers rather than the increment,
    // which the merged set's check asks about again.
    let mut answered: Vec<String> = Vec::new();

    // The entries naming a release switch their names' candidates before
    // anything is selected, as apt switches them when it reads the command
    // line: a base package one of them needs a newer version of is then seeded
    // at that version rather than at the one it would replace.
    let mut asked: Vec<Option<&str>> = Vec::with_capacity(includes.len());
    for entry in includes {
        let (name, release) = split_release(entry);
        if excluded.contains(name) {
            // Asking for a package and excluding it in the same breath is a
            // contradiction, reported rather than silently resolved either way.
            refusals.push(Refusal::ExcludedAndIncluded {
                name: entry.clone(),
            });
            asked.push(None);
            continue;
        }
        let Some(release) = release else {
            asked.push(Some(name));
            continue;
        };
        let package = match index.in_release(name, release) {
            Ok(Some(package)) => package,
            Ok(None) => {
                refusals.push(Refusal::NotInRelease {
                    entry: entry.clone(),
                    release: release.to_string(),
                });
                asked.push(None);
                continue;
            }
            Err(unheld) => {
                refusals.push(Refusal::Pinned {
                    requirement: entry.clone(),
                    required_by: THE_INSTALL_LIST.to_string(),
                    unheld,
                });
                asked.push(None);
                continue;
            }
        };
        // The base holding that very version answers the entry already.
        if assume_installed
            .installed(name)
            .is_some_and(|version| super::version::compare(version, &package.version).is_eq())
        {
            answered.push(name.to_string());
            asked.push(None);
            continue;
        }
        candidates.target(package, release, &excluded);
        asked.push(Some(name));
    }

    let mut closure = Closure {
        candidates,
        excluded,
        selected: BTreeMap::new(),
        queue: VecDeque::new(),
        refusals,
        refused: HashSet::new(),
        answered,
        seeds: HashSet::new(),
        unselected: HashSet::new(),
    };

    // Seed the whole base set before closing over anything, so a virtual
    // dependency encountered during the closure sees every base package as an
    // already-selected candidate provider. An excluded base package is simply
    // not seeded, and one the layer already carries is left to the base.
    for name in base {
        if closure.excluded.contains(name.as_str()) || assume_installed.contains(name) {
            continue;
        }
        if let Some(package) = closure.candidates.of(name) {
            add(&mut closure.selected, &mut closure.queue, package);
        }
    }
    for (entry, name) in includes.iter().zip(asked) {
        let Some(name) = name else {
            continue;
        };
        // A requested package the base already supplies is satisfied by the
        // base and needs no re-selection into the increment, unless the entry
        // switched it to a version the base does not hold.
        if assume_installed.contains(name) && !closure.candidates.is_targeted(name) {
            closure.answered.push(name.to_string());
            continue;
        }
        if let Some(package) = closure.candidates.of(name) {
            add(&mut closure.selected, &mut closure.queue, package);
        } else if let Some(provider) =
            // A caller `include` names a package, never a constrained version,
            // so it asks the unversioned question.
            first_available_provider(
                &closure.candidates,
                &unversioned(name),
                &closure.excluded,
            )
        {
            let package = closure
                .candidates
                .of(&provider)
                .expect("a provider is a real package");
            add(&mut closure.selected, &mut closure.queue, package);
        } else {
            closure.refusals.push(Refusal::PackageNotFound {
                name: entry.clone(),
            });
        }
    }

    closure.seeds = closure.selected.keys().cloned().collect();
    loop {
        closure.walk();
        if !closure.settle() {
            break;
        }
    }
    closure.sweep();
    (closure.selected.into_values().collect(), closure.refusals)
}

/// The dependency an install list entry naming `name` states: the name, at any
/// version.
fn unversioned(name: &str) -> DepAtom {
    DepAtom {
        name: name.to_string(),
        qualifier: Qualifier::Native,
        constraint: None,
    }
}

/// One resolution under way: what it has selected, what it has still to walk,
/// and what it has refused.
struct Closure<'a> {
    candidates: Candidates<'a>,
    excluded: HashSet<&'a str>,
    selected: BTreeMap<String, Package>,
    /// The selected packages whose groups the walk has still to resolve, in
    /// the order it takes them up: the seeds, and what the merged set's check
    /// upgrades. A package a group selects is walked as it is selected rather
    /// than waiting here; [`walk`](Self::walk) takes it off the back.
    queue: VecDeque<String>,
    refusals: Refusals,
    /// Every group refused so far, by who declares it and its place among
    /// their groups, so the merged set's check does not refuse a group the
    /// walk already refused a second time.
    refused: HashSet<(String, usize)>,
    /// The install list's entries the base answered rather than the
    /// increment, by name.
    answered: Vec<String>,
    /// What was selected before the walk began: the base seed and the install
    /// list's entries, which nothing unselects.
    seeds: HashSet<String>,
    /// Every package a later selection unselected ([`unselect_named`]), which
    /// is unselected once at most and, selected again, unselects nothing.
    ///
    /// [`unselect_named`]: Self::unselect_named
    unselected: HashSet<String>,
}

impl Closure<'_> {
    /// Resolves every group of every package selected since the walk last
    /// ran, and of every package those select in turn, depth first, as the
    /// module's [order of the walk](self#the-order-of-the-walk) describes.
    fn walk(&mut self) {
        while let Some(name) = self.queue.pop_front() {
            // Each entry is a package and the groups it has still to resolve.
            let mut stack: Vec<(String, VecDeque<(usize, Dependency)>)> = Vec::new();
            let groups = relations(&self.selected[&name]).into_iter().enumerate();
            stack.push((name, groups.collect()));
            while let Some((name, groups)) = stack.last_mut() {
                // A package a later selection unselected has nothing left to
                // need.
                let Some((at, group)) = groups
                    .pop_front()
                    .filter(|_| self.selected.contains_key(name.as_str()))
                else {
                    stack.pop();
                    continue;
                };
                let name = name.clone();
                if let Some(chosen) = self.resolve(&name, at, &group) {
                    // Walked here rather than when the queue reaches it.
                    self.queue.retain(|queued| *queued != chosen);
                    let groups = relations(&self.selected[&chosen]).into_iter().enumerate();
                    stack.push((chosen, groups.collect()));
                }
            }
        }
    }

    /// Resolves `group`, the `at`th of the groups `required_by` declares,
    /// and records its refusal, where it is refused, once.
    ///
    /// Returns the package the group selected, where it selected one, which
    /// [`add`] has queued.
    fn resolve(&mut self, required_by: &str, at: usize, group: &Dependency) -> Option<String> {
        let key = (required_by.to_string(), at);
        if self.refused.contains(&key) {
            return None;
        }
        let waiting = self.queue.len();
        if let Some(refusal) = resolve_group(
            &self.candidates,
            group,
            &self.excluded,
            required_by,
            &mut self.selected,
            &mut self.queue,
        ) {
            self.refused.insert(key);
            self.refusals.push(refusal);
        }
        // A group selects one package at most, which `add` queued last.
        let chosen = (self.queue.len() > waiting)
            .then(|| self.queue.back().cloned())
            .flatten()?;
        self.unselect_named(&chosen);
        Some(chosen)
    }

    /// Unselects each package `chosen` states a clash against that a
    /// dependency selected, as apt 2.8 unmarks a package it marked for a
    /// dependency where a package it marks later conflicts with or breaks it.
    ///
    /// Only a package [`resolve_group`] had to take though it clashes reaches
    /// here with a clash: any other is one that fits. Where `aa` depends on
    /// `mm` and on `xx`, `mm` on `bb | cc`, and `xx` conflicts with `bb`, apt
    /// takes `bb` for `mm`, unmarks it when it marks `xx`, and answers `mm`
    /// with `cc` instead; the merged set's check here answers again every group
    /// the unselected package answered. A clash stated against `chosen` rather
    /// than by it unselects nothing, and fails in apt as it is refused here,
    /// and so does one against a seed, a package the base keeps, or a package
    /// unselected once already. A package selected again after it was
    /// unselected unselects nothing, which is what ends two packages that
    /// conflict with each other taking turns.
    fn unselect_named(&mut self, chosen: &str) {
        if self.unselected.contains(chosen) {
            return;
        }
        let Some(package) = self.selected.get(chosen) else {
            return;
        };
        let named: Vec<String> =
            stated(&self.candidates, &self.selected, Member::selected(package))
                .iter()
                .filter(|clash| !clash.against.in_base)
                .map(|clash| clash.against.name.to_string())
                .filter(|name| !self.seeds.contains(name) && !self.unselected.contains(name))
                .collect();
        for name in named {
            self.selected.remove(&name);
            self.queue.retain(|queued| *queued != name);
            self.unselected.insert(name);
        }
    }

    /// Drops what only an unselected package needed, as apt drops what it
    /// marked for a package it later unmarked, and the refusals of groups no
    /// package the root holds declares any more.
    ///
    /// A package stays where the seeds reach it: through any group of a
    /// package already reached, by any alternative the selection answers it
    /// with, by name or by `Provides`. A base package the increment replaces is
    /// reached as a seed is, whatever version the base states for it, and so is
    /// what answers an install list entry the base answered. Nothing is dropped
    /// unless something was unselected: every other selection was made for a
    /// group of a package already reached.
    fn sweep(&mut self) {
        if self.unselected.is_empty() {
            return;
        }
        let installed = self.candidates.installed;
        let index = self.candidates.index;
        let mut reached: HashSet<String> = HashSet::new();
        let mut pending: Vec<String> = Vec::new();
        let answered: Vec<Dependency> = self
            .answered
            .iter()
            .map(|name| vec![unversioned(name)])
            .collect();
        let roots = self
            .selected
            .keys()
            .filter(|name| self.seeds.contains(name.as_str()) || installed.package(name).is_some());
        pending.extend(roots.cloned());
        for group in &answered {
            pending.extend(group_answers(index, &self.selected, group));
        }
        while let Some(name) = pending.pop() {
            if !reached.insert(name.clone()) {
                continue;
            }
            for group in relations(&self.selected[&name]) {
                pending.extend(group_answers(index, &self.selected, &group));
            }
        }
        self.selected.retain(|name, _| reached.contains(name));
        let selected = &self.selected;
        self.refusals.refused.retain(|refusal| {
            let by = refusal.required_by();
            by == THE_INSTALL_LIST || selected.contains_key(by) || installed.package(by).is_some()
        });
    }
    /// One pass of the merged set's check, as [`resolve_seeded`] describes it.
    ///
    /// Returns whether the pass selected anything, which leaves the walk to
    /// close over it and the check to run again. A pass that selected nothing
    /// is the last, and refuses what the base keeps that is still broken, and
    /// every clash the root holds. Only that pass refuses them, since an
    /// earlier pass's selection can answer a group of the base's that a later
    /// one leaves broken, and upgrade a base package out of a clash. The groups
    /// of selected packages are refused as they are met, as the walk refuses
    /// them: nothing selected later answers a group no candidate answers.
    ///
    /// A package the base keeps that clashes with a selected one is upgraded
    /// where the upgrade [`Candidates::upgrade`] offers clashes with nothing,
    /// as apt upgrades a package a candidate's `Breaks` or `Conflicts` names
    /// before it would remove it.
    fn settle(&mut self) -> bool {
        for (at, name) in self.answered.clone().iter().enumerate() {
            self.resolve(THE_INSTALL_LIST, at, &vec![unversioned(name)]);
        }
        // Resolving a group can unselect a package a clash names, one later in
        // this list among them, and an unselected package's groups no longer
        // need answering, so each name is asked of the selection as it comes.
        let names: Vec<String> = self.selected.keys().cloned().collect();
        for name in &names {
            let Some(groups) = self.selected.get(name).map(relations) else {
                continue;
            };
            for (at, group) in groups.iter().enumerate() {
                if !self.selected.contains_key(name) {
                    break;
                }
                self.resolve(name, at, group);
            }
        }
        if !self.queue.is_empty() {
            return true;
        }

        let installed = self.candidates.installed;
        let mut broken = Vec::new();
        for (name, package) in installed.members() {
            if self.selected.contains_key(name) {
                continue;
            }
            for group in &package.relations {
                if group
                    .iter()
                    .any(|atom| merged_satisfies(&self.candidates, &self.selected, atom))
                {
                    continue;
                }
                if let Some(upgrade) = self.candidates.upgrade(name, &self.excluded) {
                    add(&mut self.selected, &mut self.queue, upgrade);
                    break;
                }
                broken.push(Refusal::Broken {
                    requirement: render_group(group),
                    required_by: name.to_string(),
                    offered: describe_merged(&self.candidates, &self.selected, group),
                    replaced: replacements(installed, &self.selected, group),
                });
            }
        }
        if !self.queue.is_empty() {
            return true;
        }
        for (name, package) in installed.members() {
            if self.selected.contains_key(name) {
                continue;
            }
            let kept = Member::kept(name, package);
            let clashes_with_selection = clashes(&self.candidates, &self.selected, kept)
                .iter()
                .any(|clash| !clash.stated_by.in_base || !clash.against.in_base);
            if !clashes_with_selection {
                continue;
            }
            if let Some(upgrade) = self.candidates.upgrade(name, &self.excluded)
                && fits(&self.candidates, &self.excluded, &self.selected, upgrade)
            {
                add(&mut self.selected, &mut self.queue, upgrade);
            }
        }
        if !self.queue.is_empty() {
            return true;
        }
        for refusal in broken {
            self.refusals.push(refusal);
        }
        self.refusals.conflicts = root_conflicts(&self.candidates, &self.selected);
        false
    }
}

/// A package's hard dependency groups, its `Pre-Depends` then its `Depends`,
/// held apart from the package so the selection can change while they are
/// walked.
fn relations(package: &Package) -> Vec<Dependency> {
    package
        .pre_depends
        .iter()
        .chain(package.depends.iter())
        .cloned()
        .collect()
}

/// Splits an install list entry into the package it names and the release it
/// names it from, where it is written `name/release`.
///
/// A Debian package name holds no `/`, so the first one ends the name and
/// everything after it is the release, which may itself name a subtree.
pub(super) fn split_release(entry: &str) -> (&str, Option<&str>) {
    match entry.split_once('/') {
        Some((name, release)) => (name, Some(release)),
        None => (entry, None),
    }
}

/// Which version each name resolves to in one resolution.
///
/// The index's candidate, unless an install list entry named a release for the
/// name or for something that needed it, or the base layer has the name
/// installed, in which case only an upgrade apt would take is a version to
/// select at all. Each of those answers comes from the [`Index`], which answers
/// a name the pin holds with its pinned version alone, so no route selects a
/// pinned name at another version.
struct Candidates<'a> {
    index: &'a Index,
    installed: &'a InstalledSet,
    /// The versions an entry written `name/release` switched to: its own, and
    /// those of the versioned dependencies it switched to the same release.
    targeted: HashMap<String, Package>,
}

impl<'a> Candidates<'a> {
    /// The version `name` resolves to where it has to be selected, or `None`
    /// where no version is to be: a name nothing offers, or one the base has
    /// installed that apt would not upgrade.
    fn of(&self, name: &str) -> Option<&Package> {
        if let Some(package) = self.targeted.get(name) {
            return Some(package);
        }
        match self.installed.installed(name) {
            Some(version) => self.index.upgrade_over(name, version),
            None => self.index.get(name),
        }
    }

    /// Whether an install list entry switched `name` to a release's version.
    fn is_targeted(&self, name: &str) -> bool {
        self.targeted.contains_key(name)
    }

    /// The version a package the base keeps is upgraded to where the merged
    /// set breaks one of its dependencies or clashes with it: the one
    /// [`of`](Self::of) offers, as apt upgrades an installed package an
    /// upgrade breaks.
    ///
    /// `None` for a package the caller excluded, and for one whose installed
    /// version the status database does not state, which is no version to
    /// upgrade from.
    fn upgrade(&self, name: &str, excluded: &HashSet<&str>) -> Option<&Package> {
        if excluded.contains(name) || self.installed.installed(name).is_none() {
            return None;
        }
        self.of(name)
    }

    /// Switches `package`'s name to that version, then each versioned
    /// dependency of it that nothing else meets to the version `release`
    /// offers, where that one meets it, and that version's dependencies the
    /// same way: apt's handling of `name/release`.
    ///
    /// A dependency group is left alone where the base meets it, or a
    /// candidate or a provider does and can itself be installed as things
    /// stand ([`installable`](Self::installable)). So a release is reached
    /// into only as far as the entry needs it, and a candidate that meets the
    /// constraint but needs the release's versions in turn is walked as a
    /// switch would be: a backports kernel metapackage names an image only
    /// backports carries, and that image needs a newer `linux-base`. A switch
    /// can only help a versioned dependency, so the search through a group's
    /// alternatives stops at the first unversioned one, as apt's does. A
    /// version already switched to is not walked again, which is what ends a
    /// cycle.
    ///
    /// A name the pin holds is switched only to its pinned version, where the
    /// release offers that. One the release offers at another version is
    /// passed over like an excluded one, so the group is left to a later
    /// alternative, or to [`resolve_group`] to refuse as the pin's.
    fn target(&mut self, package: &'a Package, release: &str, excluded: &HashSet<&str>) {
        // Depth first, each switched version's groups walked before the next
        // group of the version that switched it, since what a switch changes
        // decides whether a later group is met. On a stack of its own rather
        // than the call stack: a chain of switches is as long as an index
        // makes it.
        let groups = |package: &'a Package| -> Vec<&'a Dependency> {
            package
                .pre_depends
                .iter()
                .chain(package.depends.iter())
                .collect()
        };
        self.targeted.insert(package.name.clone(), package.clone());
        let mut stack = vec![groups(package).into_iter()];
        while let Some(walking) = stack.last_mut() {
            let Some(group) = walking.next() else {
                stack.pop();
                continue;
            };
            if let Some(version) = self.switch_for(group, release, excluded) {
                self.targeted.insert(version.name.clone(), version.clone());
                stack.push(groups(version).into_iter());
            }
        }
    }

    /// The version of `release` that [`target`](Self::target) switches to for
    /// `group`, where the group is not met as things stand and a version the
    /// release offers meets it; `None` otherwise, and where that version is
    /// the one already switched to.
    fn switch_for(
        &self,
        group: &Dependency,
        release: &str,
        excluded: &HashSet<&str>,
    ) -> Option<&'a Package> {
        let met = group.iter().any(|atom| {
            self.base_supplies(atom)
                || self.of(&atom.name).is_some_and(|candidate| {
                    answers_by_name(atom, candidate) && self.installable(candidate, excluded)
                })
                || first_available_provider(self, atom, excluded).is_some_and(|provider| {
                    self.of(&provider)
                        .is_some_and(|candidate| self.installable(candidate, excluded))
                })
        });
        if met {
            return None;
        }
        for atom in group {
            let constraint = atom.constraint.as_ref()?;
            if excluded.contains(atom.name.as_str()) {
                continue;
            }
            let Ok(Some(version)) = self.index.in_release(&atom.name, release) else {
                continue;
            };
            if !constraint.satisfied_by(&version.version)
                || !atom.qualifier.admits(version.multi_arch_allowed)
            {
                continue;
            }
            let switched = self.targeted.get(&atom.name).is_some_and(|held| {
                held.origin == version.origin && held.version == version.version
            });
            return (!switched).then_some(version);
        }
        None
    }

    /// Whether every dependency group of `package` has an answer as things
    /// stand: the base, a candidate at a version the group accepts, or a
    /// provider. One level deep, as the question apt asks before it leaves a
    /// candidate alone is (its `DepCandMin`).
    fn installable(&self, package: &Package, excluded: &HashSet<&str>) -> bool {
        package
            .pre_depends
            .iter()
            .chain(package.depends.iter())
            .all(|group| {
                group.iter().any(|atom| {
                    self.base_supplies(atom)
                        || (!excluded.contains(atom.name.as_str())
                            && self
                                .of(&atom.name)
                                .is_some_and(|candidate| answers_by_name(atom, candidate)))
                        || first_available_provider(self, atom, excluded).is_some()
                })
            })
    }

    /// Whether the base, whole, supplies `atom`.
    ///
    /// The question an install list entry's switch asks: it is asked before
    /// anything is selected, so no replacement has taken a supply away yet.
    fn base_supplies(&self, atom: &DepAtom) -> bool {
        base_satisfies(self.installed, &BTreeMap::new(), atom)
    }
}

/// Satisfies one dependency group (a set of alternatives) of `required_by`.
///
/// If any alternative is already satisfied the group is done. Otherwise the
/// first alternative that resolves to a non-excluded package — a real package,
/// or a virtual with a provider — is selected. Excluding a real package that is
/// also a provided virtual name therefore falls through to a provider rather
/// than failing the group. An alternative whose candidate exists at a version
/// the group's constraint rules out is not an answer either, so the search
/// continues to the next one rather than stopping there.
///
/// A group nothing satisfies is refused, and the refusal returned for the
/// caller to collect. Where the reason is an exclusion,
/// [`Refusal::ExcludedButRequired`] names the excluded package, since that is
/// the actionable fact; otherwise [`Refusal::Unsatisfiable`] names the group
/// and what is actually available for it. Neither is dropped: dpkg runs with
/// `--force-depends`, so installing anyway would succeed and leave a root whose
/// packages cannot work, and the post-install check would not catch it — that
/// check verifies the packages that *were* selected, and a dropped dependency
/// never is.
///
/// A group whose satisfier the base layer already supplies is satisfied by the
/// base and pulls nothing, provided the base supplies it at a version the
/// constraint accepts and the selection has not replaced the package supplying
/// it. Where it does not, the name is upgraded into the increment only as
/// [`Candidates::of`] allows. A group nothing answers where a supply the
/// selection took away would have is refused as [`Refusal::Broken`], naming
/// the replacement, since that is what is in the way.
///
/// A name the pin holds answers only at its pinned version. A group left
/// unsatisfied where an alternative names a pinned package at a version the
/// pinned one does not meet is refused as [`Refusal::Pinned`], naming the
/// first such alternative, since without the pin a version that does meet it
/// may be there to take. An exclusion is reported ahead of a pin: it removes
/// the name whatever version would have answered.
///
/// An answer that clashes with the root as it stands is passed over for the
/// next one that does not ([`fits`]): the real package an alternative names,
/// then each of its providers, then the next alternative, as apt 2.8 passes
/// one over. Where every answer clashes, the first is taken all the same, and
/// the merged set's check refuses the clash it brings, naming both packages
/// and the entry, which says more than refusing the group would.
fn resolve_group(
    candidates: &Candidates<'_>,
    group: &Dependency,
    excluded: &HashSet<&str>,
    required_by: &str,
    selected: &mut BTreeMap<String, Package>,
    queue: &mut VecDeque<String>,
) -> Option<Refusal> {
    let index = candidates.index;
    // An excluded package is never added to `selected`, so a satisfied check
    // over `selected` already ignores exclusions. The base's map carries both
    // its real names and the virtuals those packages provide, so one lookup
    // covers a group the base satisfies either way — and carries the versions,
    // so a constrained group is answered by the version actually there rather
    // than by the name being present.
    if group
        .iter()
        .any(|atom| merged_satisfies(candidates, selected, atom))
    {
        return None;
    }
    // Try each alternative in order, preferring the real package named then a
    // provider — the resolver's existing discipline. Remember an excluded name
    // that would otherwise have satisfied the group, so a group left
    // unsatisfied solely by exclusion can be reported against it.
    let mut blocked: Option<String> = None;
    let mut pinned: Option<UnheldPin> = None;
    // The first answer, where every answer clashes.
    let mut clashing: Option<&Package> = None;
    for atom in group {
        if excluded.contains(atom.name.as_str()) {
            // The real package is excluded. One name can be both a real
            // package and a virtual that others provide, so a provider may
            // still satisfy the group — which is what apt's own deselection
            // does. Fall through to the provider lookup, remembering the
            // exclusion in case nothing else answers.
            if index.get(&atom.name).is_some() {
                blocked.get_or_insert_with(|| atom.name.clone());
            }
        } else if let Some(package) = candidates.of(&atom.name) {
            // The candidate counts only if it actually meets the constraint.
            // When it does not, this alternative is no answer and the search
            // continues — a provider may still supply the name at a version
            // that is, and a later alternative may too.
            if answers_by_name(atom, package) {
                if fits(candidates, excluded, selected, package) {
                    add(selected, queue, package);
                    return None;
                }
                clashing.get_or_insert(package);
            }
        }
        if pinned.is_none() && !excluded.contains(atom.name.as_str()) {
            pinned = index.pins().refuse_requirement(
                &atom.name,
                atom.constraint.as_ref(),
                &render_group(group),
                required_by,
            );
        }
        for provider in available_providers(candidates, atom, excluded) {
            let package = candidates
                .of(provider)
                .expect("a provider is a real package");
            if fits(candidates, excluded, selected, package) {
                add(selected, queue, package);
                return None;
            }
            clashing.get_or_insert(package);
        }
        // A virtual whose every provider is excluded: record the first, so an
        // all-excluded alternative group is reported rather than silently
        // dropped.
        if let Some(provider) = index
            .providers(&atom.name)
            .iter()
            .find(|provider| excluded.contains(provider.as_str()))
        {
            blocked.get_or_insert_with(|| provider.clone());
        }
    }
    if let Some(package) = clashing {
        add(selected, queue, package);
        return None;
    }
    match (blocked, pinned) {
        (Some(package), _) => Some(Refusal::ExcludedButRequired {
            package,
            required_by: required_by.to_string(),
        }),
        (None, Some(unheld)) => Some(Refusal::Pinned {
            requirement: render_group(group),
            required_by: required_by.to_string(),
            unheld,
        }),
        // Nothing was excluded or pinned, and nothing satisfies the group: the
        // archive offers none of these names, or offers them only at versions
        // the constraint rules out, and the base supplies none, or supplied one
        // the selection replaced. Either way the closure is incomplete, and
        // shipping it would produce a root whose packages cannot work.
        (None, None) => {
            let replaced = replacements(candidates.installed, selected, group);
            Some(if replaced.is_empty() {
                Refusal::Unsatisfiable {
                    requirement: render_group(group),
                    required_by: required_by.to_string(),
                    available: describe_available(candidates, selected, group),
                }
            } else {
                Refusal::Broken {
                    requirement: render_group(group),
                    required_by: required_by.to_string(),
                    offered: describe_merged(candidates, selected, group),
                    replaced,
                }
            })
        }
    }
}

/// Whether `package` answers `atom` by its own name: its architecture
/// qualifier admits the package ([`Qualifier::admits`]) and its constraint
/// the package's version.
fn answers_by_name(atom: &DepAtom, package: &Package) -> bool {
    atom.qualifier.admits(package.multi_arch_allowed)
        && meets(atom.constraint.as_ref(), &package.version)
}

/// Whether a base supply answers `atom`: the qualifier admits the package
/// supplying it, and the constraint the version it is supplied at.
fn supply_answers(installed: &InstalledSet, supply: &Supply, atom: &DepAtom) -> bool {
    let multi_arch_allowed = installed
        .package(&supply.provider)
        .is_some_and(|package| package.multi_arch_allowed);
    atom.qualifier.admits(multi_arch_allowed)
        && answers(supply.version.as_deref(), atom.constraint.as_ref())
}

/// Whether `version` meets `constraint`. An absent constraint is met by any
/// version, which is what an unversioned dependency asks.
fn meets(constraint: Option<&Constraint>, version: &str) -> bool {
    constraint.is_none_or(|c| c.satisfied_by(version))
}

/// Whether a name supplied at `version` answers `constraint`: [`meets`] for a
/// supply that states a version.
///
/// A bare `Provides` states none, which supplies only an unversioned
/// dependency: Policy 7.5 gives an unversioned provide no version to compare,
/// so it cannot answer a versioned question.
fn answers(version: Option<&str>, constraint: Option<&Constraint>) -> bool {
    match version {
        Some(version) => meets(constraint, version),
        None => constraint.is_none(),
    }
}

/// Whether the root a resolution produces satisfies `atom`: a package it
/// selected, or one of the base's supplies its selection leaves standing.
fn merged_satisfies(
    candidates: &Candidates<'_>,
    selected: &BTreeMap<String, Package>,
    atom: &DepAtom,
) -> bool {
    base_satisfies(candidates.installed, selected, atom)
        || selected_satisfies(candidates.index, selected, atom)
}

/// The base's supplies of `name` that `selected` leaves standing: every one
/// but those of a package the selection replaces, which takes them away.
fn kept<'s>(
    installed: &'s InstalledSet,
    selected: &'s BTreeMap<String, Package>,
    name: &str,
) -> impl Iterator<Item = &'s Supply> {
    installed
        .supplied(name)
        .iter()
        .filter(|supply| !selected.contains_key(&supply.provider))
}

/// Whether what the base keeps beside `selected` supplies `atom` — the name, at
/// a version its constraint accepts.
fn base_satisfies(
    installed: &InstalledSet,
    selected: &BTreeMap<String, Package>,
    atom: &DepAtom,
) -> bool {
    kept(installed, selected, &atom.name).any(|supply| supply_answers(installed, supply, atom))
}

/// The base packages `selected` replaces that supplied one of `group`'s names
/// at a version its alternative accepts, in name order: what took away an
/// answer the group had in the base.
fn replacements(
    installed: &InstalledSet,
    selected: &BTreeMap<String, Package>,
    group: &Dependency,
) -> Vec<Replacement> {
    let mut replaced: BTreeMap<&str, Replacement> = BTreeMap::new();
    for atom in group {
        for supply in installed.supplied(&atom.name) {
            if !supply_answers(installed, supply, atom) {
                continue;
            }
            let Some(package) = selected.get(&supply.provider) else {
                continue;
            };
            replaced
                .entry(package.name.as_str())
                .or_insert_with(|| Replacement {
                    package: package.name.clone(),
                    installed: installed.installed(&package.name).map(str::to_string),
                    version: package.version.clone(),
                });
        }
    }
    replaced.into_values().collect()
}

/// The selected packages answering any alternative of `group`, by name or by
/// `Provides`.
fn group_answers(
    index: &Index,
    selected: &BTreeMap<String, Package>,
    group: &Dependency,
) -> Vec<String> {
    group
        .iter()
        .flat_map(|atom| selected_answers(index, selected, atom))
        .map(|package| package.name.clone())
        .collect()
}

/// The selected packages answering `atom`: the one of its name, at a version
/// the constraint accepts, then each whose `Provides` answers it.
fn selected_answers<'s>(
    index: &'s Index,
    selected: &'s BTreeMap<String, Package>,
    atom: &'s DepAtom,
) -> impl Iterator<Item = &'s Package> {
    let real = selected
        .get(&atom.name)
        .filter(|package| answers_by_name(atom, package));
    let providers = index
        .providers(&atom.name)
        .iter()
        .filter_map(|provider| selected.get(provider))
        .filter(|package| provides_satisfies(package, atom));
    real.into_iter().chain(providers)
}

/// Whether the already-selected packages satisfy `atom`, by real name or by a
/// selected package's `Provides`.
fn selected_satisfies(index: &Index, selected: &BTreeMap<String, Package>, atom: &DepAtom) -> bool {
    selected_answers(index, selected, atom).next().is_some()
}

/// Whether `package`'s `Provides` supplies `atom`'s name at a version the
/// constraint accepts, the qualifier admitting the package.
fn provides_satisfies(package: &Package, atom: &DepAtom) -> bool {
    atom.qualifier.admits(package.multi_arch_allowed)
        && package
            .provides
            .iter()
            .filter(|provided| provided.name == atom.name)
            .any(|provided| answers(provided.version.as_deref(), atom.constraint.as_ref()))
}

/// Renders a dependency group the way its package declares it, so the error
/// names what was asked for rather than a reconstruction of it.
fn render_group(group: &Dependency) -> String {
    group
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" | ")
}

/// What is actually available for a group's names, for the error's evidence
/// line: what the archives offer, and what the base keeps.
///
/// This is what separates the two failures a reader has to tell apart — a name
/// no archive carries, and a name carried at the wrong version. A version a
/// release other than the candidate's offers is named with its release, since
/// that is the one an install list entry written `name/release` would take.
/// `None` when the group's names are simply absent everywhere.
fn describe_available(
    candidates: &Candidates<'_>,
    selected: &BTreeMap<String, Package>,
    group: &Dependency,
) -> Option<String> {
    let index = candidates.index;
    let mut found: Vec<String> = Vec::new();
    for atom in group {
        let offers = index.offers(&atom.name);
        if let Some((candidate, others)) = offers.split_first() {
            found.push(format!(
                "{} {} in the archive",
                atom.name, candidate.version
            ));
            for other in others
                .iter()
                .filter(|other| other.version != candidate.version)
            {
                found.push(format!(
                    "{} {} in {}",
                    atom.name,
                    other.version,
                    index.suite(other.origin)
                ));
            }
        }
        found.extend(base_kept(candidates.installed, selected, &atom.name));
    }
    (!found.is_empty()).then(|| found.join("; "))
}

/// What the root a layered resolution produces holds for a group's names, for
/// a [`Refusal::Broken`]: what the increment installs, by real name or by
/// `Provides`, and what the base keeps. `None` where it holds none of them.
fn describe_merged(
    candidates: &Candidates<'_>,
    selected: &BTreeMap<String, Package>,
    group: &Dependency,
) -> Option<String> {
    let mut found: Vec<String> = Vec::new();
    for atom in group {
        let mut versions: Vec<&str> = Vec::new();
        if let Some(package) = selected.get(&atom.name) {
            versions.push(&package.version);
        }
        for provider in candidates.index.providers(&atom.name) {
            let Some(package) = selected.get(provider) else {
                continue;
            };
            versions.extend(
                package
                    .provides
                    .iter()
                    .filter(|provided| provided.name == atom.name)
                    .map(|provided| provided.version.as_deref().unwrap_or("no version")),
            );
        }
        if !versions.is_empty() {
            found.push(format!(
                "{} {} in the increment",
                atom.name,
                versions.join(", ")
            ));
        }
        found.extend(base_kept(candidates.installed, selected, &atom.name));
    }
    (!found.is_empty()).then(|| found.join("; "))
}

/// The versions the base keeps `name` at beside `selected`, as an evidence line
/// names them, or `None` where it keeps none.
fn base_kept(
    installed: &InstalledSet,
    selected: &BTreeMap<String, Package>,
    name: &str,
) -> Option<String> {
    let versions: Vec<&str> = kept(installed, selected, name)
        .map(|supply| supply.version.as_deref().unwrap_or("no version"))
        .collect();
    (!versions.is_empty()).then(|| format!("{name} {} in the base layer", versions.join(", ")))
}

/// The first provider of `atom`'s virtual name that is not excluded and whose
/// version supplies it at a version the constraint accepts, or `None` when no
/// provider qualifies: the first [`available_providers`] ranks.
fn first_available_provider(
    candidates: &Candidates<'_>,
    atom: &DepAtom,
    excluded: &HashSet<&str>,
) -> Option<String> {
    available_providers(candidates, atom, excluded)
        .next()
        .cloned()
}

/// Every provider of `atom`'s virtual name that is not excluded and whose
/// version supplies it at a version the constraint accepts, in the order apt
/// 2.8.4 tries them.
///
/// That order, measured with `apt-get --simulate install` against crafted
/// indexes, is an `Essential` provider first, then one `Important` or
/// `Protected`, then the more essential `Priority`
/// ([`Package::priority_rank`]), then the provider whose name the indexes
/// mention for the first time last ([`Index::mentioned`]). A provider's
/// `Section`, its architecture, and the version it provides the name at decide
/// nothing. The last rule is what takes `sopv-gpgv` for `devscripts`'s
/// `sopv | gpgv` in trixie: every other provider of `sopv` is first mentioned
/// by `dpkg-dev`'s `Recommends`, long before `sopv-gpgv`'s own stanza.
fn available_providers<'c>(
    candidates: &'c Candidates<'_>,
    atom: &'c DepAtom,
    excluded: &'c HashSet<&str>,
) -> impl Iterator<Item = &'c String> {
    let index = candidates.index;
    let mut ranked: Vec<(&'c String, &'c Package)> = index
        .providers(&atom.name)
        .iter()
        .filter(|provider| !excluded.contains(provider.as_str()))
        .filter_map(|provider| Some((provider, candidates.of(provider)?)))
        .filter(|(_, package)| provides_satisfies(package, atom))
        .collect();
    ranked.sort_by_key(|(provider, package)| {
        (
            Reverse(package.essential),
            Reverse(package.important),
            package.priority_rank(),
            Reverse(index.mentioned(provider)),
        )
    });
    ranked.into_iter().map(|(provider, _)| provider)
}

/// One package of the root a resolution produces, as a [`Clash`] asks about
/// it: one the resolution selects, or one a layered build's base keeps.
#[derive(Debug, Clone, Copy)]
struct Member<'r> {
    name: &'r str,
    /// The version, which a base package's status database may not state.
    version: Option<&'r str>,
    provides: &'r [Provided],
    clashes: &'r [Clash],
    multi_arch_allowed: bool,
    /// Whether the base keeps it, rather than the resolution selecting it.
    in_base: bool,
}

impl<'r> Member<'r> {
    /// A package the resolution selects.
    fn selected(package: &'r Package) -> Member<'r> {
        Member {
            name: &package.name,
            version: Some(&package.version),
            provides: &package.provides,
            clashes: &package.clashes,
            multi_arch_allowed: package.multi_arch_allowed,
            in_base: false,
        }
    }

    /// The package `name` the base keeps.
    fn kept(name: &'r str, package: &'r Installed) -> Member<'r> {
        Member {
            name,
            version: package.version.as_deref(),
            provides: &package.provides,
            clashes: &package.clashes,
            multi_arch_allowed: package.multi_arch_allowed,
            in_base: true,
        }
    }

    /// Whether `clash`, stated by another package, names this one: by its
    /// own name or by a name it provides, at a version the entry's constraint
    /// accepts, as a dependency on the same name would be answered.
    fn named_by(&self, clash: &Clash) -> bool {
        let atom = &clash.atom;
        let constraint = atom.constraint.as_ref();
        atom.qualifier.admits(self.multi_arch_allowed)
            && ((self.name == atom.name && answers(self.version, constraint))
                || self.provides.iter().any(|provided| {
                    provided.name == atom.name && answers(provided.version.as_deref(), constraint)
                }))
    }

    /// The package as a refusal names it, `name version`.
    fn describe(&self) -> String {
        match self.version {
            Some(version) => format!("{} {version}", self.name),
            None => self.name.to_string(),
        }
    }
}

/// One clash between two members of the root: who states it, the entry, and
/// what it names.
struct Clashing<'r> {
    stated_by: Member<'r>,
    clash: &'r Clash,
    against: Member<'r>,
}

impl Clashing<'_> {
    /// The clash as a refusal reports it.
    fn conflict(&self) -> Conflict {
        Conflict {
            relation: self.clash.to_string(),
            stated_by: self.stated_by.describe(),
            stated_in_base: self.stated_by.in_base,
            against: self.against.describe(),
            against_in_base: self.against.in_base,
        }
    }
}

/// The members of the root that supply `name`, as a clash on it could name
/// them: the selected package of that name and each selected provider of it,
/// then each package the base keeps supplying it. A package is listed once
/// however many ways it supplies the name.
fn supplying<'r>(
    candidates: &'r Candidates<'_>,
    selected: &'r BTreeMap<String, Package>,
    name: &str,
) -> Vec<Member<'r>> {
    let mut members: Vec<Member<'r>> = Vec::new();
    let real = selected.get(name).into_iter();
    let providers = candidates
        .index
        .providers(name)
        .iter()
        .filter_map(|provider| selected.get(provider));
    for package in real.chain(providers) {
        if !members.iter().any(|member| member.name == package.name) {
            members.push(Member::selected(package));
        }
    }
    let installed = candidates.installed;
    for supply in kept(installed, selected, name) {
        if members.iter().any(|member| member.name == supply.provider) {
            continue;
        }
        if let Some(package) = installed.package(&supply.provider) {
            members.push(Member::kept(&supply.provider, package));
        }
    }
    members
}

/// The members of the root stating a clash on `name`: the selected ones, then
/// those the base keeps.
fn stating<'r>(
    candidates: &'r Candidates<'_>,
    selected: &'r BTreeMap<String, Package>,
    name: &str,
) -> Vec<Member<'r>> {
    let installed = candidates.installed;
    let chosen = candidates
        .index
        .clashing(name)
        .iter()
        .filter_map(|stater| selected.get(stater))
        .map(Member::selected);
    let base = installed
        .clashing(name)
        .iter()
        .filter(|stater| !selected.contains_key(stater.as_str()))
        .filter_map(|stater| {
            installed
                .package(stater)
                .map(|package| Member::kept(stater, package))
        });
    chosen.chain(base).collect()
}

/// Every clash `member` states against the rest of the root.
///
/// A member never clashes with a package of its own name, which is itself or
/// the base package it replaces.
fn stated<'r>(
    candidates: &'r Candidates<'_>,
    selected: &'r BTreeMap<String, Package>,
    member: Member<'r>,
) -> Vec<Clashing<'r>> {
    let mut found = Vec::new();
    for clash in member.clashes {
        for against in supplying(candidates, selected, &clash.atom.name) {
            if against.name != member.name && against.named_by(clash) {
                found.push(Clashing {
                    stated_by: member,
                    clash,
                    against,
                });
            }
        }
    }
    found
}

/// Every clash between `member` and the rest of the root, in either direction:
/// those it states, then those stated against it.
fn clashes<'r>(
    candidates: &'r Candidates<'_>,
    selected: &'r BTreeMap<String, Package>,
    member: Member<'r>,
) -> Vec<Clashing<'r>> {
    let mut found = stated(candidates, selected, member);
    let mut names: Vec<&str> = vec![member.name];
    names.extend(
        member
            .provides
            .iter()
            .map(|provided| provided.name.as_str()),
    );
    names.sort_unstable();
    names.dedup();
    for name in names {
        for stated_by in stating(candidates, selected, name) {
            if stated_by.name == member.name {
                continue;
            }
            for clash in stated_by.clashes {
                if clash.atom.name == name && member.named_by(clash) {
                    found.push(Clashing {
                        stated_by,
                        clash,
                        against: member,
                    });
                }
            }
        }
    }
    found
}

/// Whether `package` can join the root as it stands without a clash nothing
/// resolves.
///
/// A clash with a selected package is never resolved: the walk does not go
/// back on what it chose. One with a package the base keeps is resolved where
/// that package's upgrade ([`Candidates::upgrade`]) clashes with `package` in
/// neither direction, since the merged set's check then takes the upgrade, as
/// apt upgrades a package before it would remove it.
fn fits(
    candidates: &Candidates<'_>,
    excluded: &HashSet<&str>,
    selected: &BTreeMap<String, Package>,
    package: &Package,
) -> bool {
    let member = Member::selected(package);
    clashes(candidates, selected, member).iter().all(|clash| {
        let base = if clash.stated_by.in_base {
            clash.stated_by
        } else {
            clash.against
        };
        base.in_base
            && candidates
                .upgrade(base.name, excluded)
                .is_some_and(|upgrade| !clash_between(Member::selected(upgrade), member))
    })
}

/// Whether either of two packages states a clash naming the other.
fn clash_between(one: Member<'_>, other: Member<'_>) -> bool {
    one.name != other.name
        && (one.clashes.iter().any(|clash| other.named_by(clash))
            || other.clashes.iter().any(|clash| one.named_by(clash)))
}

/// Every clash the root holds, as the refusals report them: each stated by a
/// selected package, then each stated by a package the base keeps, every
/// party in name order.
fn root_conflicts(
    candidates: &Candidates<'_>,
    selected: &BTreeMap<String, Package>,
) -> Vec<Conflict> {
    let installed = candidates.installed;
    let chosen = selected.values().map(Member::selected);
    let base = installed
        .members()
        .filter(|(name, _)| !selected.contains_key(*name))
        .map(|(name, package)| Member::kept(name, package));
    let mut conflicts = Vec::new();
    for member in chosen.chain(base) {
        for clashing in stated(candidates, selected, member) {
            // A field naming one package twice, or a package supplying the
            // name twice, is one conflict to report.
            let conflict = clashing.conflict();
            if !conflicts.contains(&conflict) {
                conflicts.push(conflict);
            }
        }
    }
    conflicts
}

/// Adds a package to the selection and the work queue if new.
fn add(selected: &mut BTreeMap<String, Package>, queue: &mut VecDeque<String>, package: &Package) {
    if !selected.contains_key(&package.name) {
        selected.insert(package.name.clone(), package.clone());
        queue.push_back(package.name.clone());
    }
}

#[cfg(test)]
mod tests;
