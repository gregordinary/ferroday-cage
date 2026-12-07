//! What a resolution refuses, and how each refusal reads: a dependency nothing
//! satisfies ([`Refusal`]), a clash the root is left holding ([`Conflict`]),
//! and the collection of both that a resolution fails with once ([`Refusals`]).

use std::fmt;

use super::super::pin::{UnheldPin, UnheldReason};

/// Who asked for something the resolver was not walking a dependency for: the
/// caller's own install list.
///
/// Gentoo's resolver names the same party the same way, so a consumer reading
/// refusals from either layer meets one phrase rather than two.
pub(super) const THE_INSTALL_LIST: &str = "the install list";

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
    /// The resolution fails with
    /// [`DebianError::Pin`](crate::provision::debian::DebianError::Pin) where
    /// it refuses one of these, since what is in the way is the pin.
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
    pub(super) refused: Vec<Refusal>,
    pub(super) conflicts: Vec<Conflict>,
}

impl Refusals {
    /// Records one refusal.
    pub(super) fn push(&mut self, refusal: Refusal) {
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
