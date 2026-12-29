//! Holding a resolution to the versions a plan recorded.
//!
//! A [`Plan`] handed to [`DebianBuilder::pin`](super::DebianBuilder::pin)
//! becomes a set of constraints rather than a manifest: the resolution runs as
//! it always does — every release verified, every index verified, the closure
//! computed over what the archives offer now — and each package the pin names
//! is selected at the pinned version instead of the highest. Everything the pin
//! does not name resolves normally.
//!
//! The constraint is applied where the index is built, in
//! [`Index::merge`](super::index::Index::merge), which makes each pinned name's
//! candidate its pinned version. Where several repositories offer the pinned
//! version, the one recording the pinned bytes is kept, so a repository that
//! rebuilt the version cannot shadow one that still carries the original. A
//! pinned name whose version no repository offers keeps the highest instead, so
//! [`Pins::check`] can report what the archives carry rather than only that
//! something is missing; the check runs before the closure is computed, so the
//! fallback is never resolved against.
//!
//! The candidate is not the only route to a version. An install list entry
//! written `name/release` takes the release's version, the versioned
//! dependencies it switches take that release's too, and a layered build
//! upgrades what its base holds. The index keeps the pin it was merged under,
//! so [`Index::in_release`](super::index::Index::in_release) and
//! [`Index::upgrade_over`](super::index::Index::upgrade_over) answer a pinned
//! name with its pinned version alone. Where that version cannot answer what
//! the resolution asks of it, the resolution refuses the pin rather than
//! resolving around it, and the [`UnheldReason`] says what was asked.

use std::collections::HashMap;
use std::fmt;

use super::digests::Digests;
use super::error::DebianError;
use super::index::{Index, Package};
use super::plan::Plan;
use super::version::{self, Constraint};
use crate::provision::digest::Digest;

/// The versions and digests a pin holds a resolution to, keyed by package name.
#[derive(Debug, Clone, Default)]
pub(super) struct Pins {
    by_name: HashMap<String, Pinned>,
}

/// One package's pin: the version to select, and the bytes it must have.
#[derive(Debug, Clone)]
struct Pinned {
    version: String,
    digest: Digest,
}

impl Pins {
    /// No pin: every name resolves to the highest version offered, as an
    /// unpinned resolution does.
    pub(super) fn none() -> Pins {
        Pins::default()
    }

    /// Reads a plan's packages as pins.
    ///
    /// # Errors
    ///
    /// [`DebianError::Config`] when the plan names one package twice. A pin is
    /// keyed by name, since the index a resolution selects from is, so two
    /// entries for one name state two versions to hold it at and there is no
    /// answer to which governs. A plan this library resolved cannot contain
    /// one; a hand-written document can.
    pub(super) fn of(plan: &Plan) -> Result<Pins, DebianError> {
        if let Some((first, again)) =
            crate::provision::settings::named_twice(&plan.packages, |package| &package.name)
        {
            return Err(DebianError::config(format!(
                "the pin names the package {} twice, at {} and at {}, so there is no \
                     version to hold it at",
                again.name, first.version, again.version,
            )));
        }
        let by_name = plan
            .packages
            .iter()
            .map(|package| {
                let pinned = Pinned {
                    version: package.version.clone(),
                    digest: package.digest.clone(),
                };
                (package.name.clone(), pinned)
            })
            .collect();
        Ok(Pins { by_name })
    }

    /// Whether this pin names `package` at all.
    pub(super) fn names(&self, package: &str) -> bool {
        self.by_name.contains_key(package)
    }

    /// Whether `version` is the one this pin holds `package` to.
    ///
    /// Compared as Debian versions rather than as strings, so a pin written
    /// with an explicit zero epoch matches an index that omits it, and the
    /// reverse. Answers `false` for a package the pin does not name.
    pub(super) fn holds(&self, package: &str, version: &str) -> bool {
        self.by_name
            .get(package)
            .is_some_and(|pinned| version::compare(&pinned.version, version).is_eq())
    }

    /// How closely `package` answers what this pin holds its name to.
    ///
    /// A package whose name the pin does not hold answers
    /// [`PinMatch::Neither`], as one at another version does. The bytes are the
    /// pinned ones where the archive records the pinned digest under its
    /// algorithm.
    pub(super) fn matching(&self, package: &Package) -> PinMatch {
        if !self.holds(&package.name, &package.version) {
            return PinMatch::Neither;
        }
        if self
            .by_name
            .get(&package.name)
            .is_some_and(|pinned| bytes_unheld(&pinned.digest, &package.digests).is_none())
        {
            PinMatch::VersionAndBytes
        } else {
            PinMatch::Version
        }
    }

    /// Holds `offered`, the entry the release an install list entry names
    /// offers closest to this pin, to the pin on its name.
    ///
    /// `None` where the entry answers the pin, at the pinned version with the
    /// pinned bytes, and where the pin does not hold its name. Otherwise the
    /// refusal names what the release offers instead: another version, as
    /// [`UnheldReason::Release`], or the pinned version over other bytes, as
    /// [`UnheldReason::Digest`], or with no digest under the pinned one's
    /// algorithm, as [`UnheldReason::DigestNotOffered`].
    pub(super) fn refuse_release(&self, offered: &Package, release: &str) -> Option<UnheldPin> {
        let pinned = self.by_name.get(&offered.name)?;
        let reason = match self.matching(offered) {
            PinMatch::VersionAndBytes => return None,
            PinMatch::Version => bytes_unheld(&pinned.digest, &offered.digests)?,
            PinMatch::Neither => UnheldReason::Release {
                release: release.to_string(),
                archive: offered.version.clone(),
            },
        };
        Some(UnheldPin {
            package: offered.name.clone(),
            version: pinned.version.clone(),
            reason,
        })
    }

    /// Holds a dependency on `package` to the pin on its name.
    ///
    /// `None` where the pin does not hold `package`, or holds it at a version
    /// that meets `constraint`; an unversioned dependency is met by every
    /// version. Otherwise the refusal names the dependency group as
    /// `required_by` declares it, as [`UnheldReason::Requirement`].
    pub(super) fn refuse_requirement(
        &self,
        package: &str,
        constraint: Option<&Constraint>,
        requirement: &str,
        required_by: &str,
    ) -> Option<UnheldPin> {
        let pinned = self.by_name.get(package)?;
        if constraint.is_none_or(|constraint| constraint.satisfied_by(&pinned.version)) {
            return None;
        }
        Some(UnheldPin {
            package: package.to_string(),
            version: pinned.version.clone(),
            reason: UnheldReason::Requirement {
                requirement: requirement.to_string(),
                required_by: required_by.to_string(),
            },
        })
    }

    /// Checks that the merged index can supply every pinned package at the
    /// version and with the bytes the pin records.
    ///
    /// Run before the closure is computed, so a pin the archives have moved
    /// past refuses the bootstrap rather than quietly resolving to something
    /// else.
    ///
    /// # Errors
    ///
    /// [`DebianError::Pin`] naming every package that could not be held, in
    /// name order, and for each of them what the archives offer instead.
    pub(super) fn check(&self, index: &Index<'_>) -> Result<(), DebianError> {
        let mut unheld: Vec<UnheldPin> = Vec::new();
        for (package, pinned) in &self.by_name {
            let reason = match index.get(package) {
                None => Some(UnheldReason::Absent),
                Some(offered) if !version::compare(&pinned.version, &offered.version).is_eq() => {
                    Some(UnheldReason::Version {
                        archive: offered.version.clone(),
                    })
                }
                Some(offered) => bytes_unheld(&pinned.digest, &offered.digests),
            };
            if let Some(reason) = reason {
                unheld.push(UnheldPin {
                    package: package.clone(),
                    version: pinned.version.clone(),
                    reason,
                });
            }
        }
        if unheld.is_empty() {
            return Ok(());
        }
        // The pins are held in a HashMap, whose iteration order is not
        // reproducible; a caller reading the failures of one archive publish
        // against another needs them in a stable order.
        unheld.sort_by(|a, b| a.package.cmp(&b.package));
        Err(DebianError::Pin { unheld })
    }
}

/// Why the pinned version, offered with `archive`'s digests, does not hold to
/// the pinned digest `pin`, or `None` where it does.
///
/// The pin is compared with the archive's digest under the pin's own
/// algorithm, with a plain `==`, as everywhere else in the crate: both are a
/// [`Digest`], so two spellings of one digest never meet here. Where the
/// archive records no digest under that algorithm, the bytes cannot be compared
/// at all, and that is a refusal of its own rather than a match: an archive
/// that has stopped recording the SHA-256 a pin was taken under has said
/// nothing about whether its bytes are the pinned ones.
fn bytes_unheld(pin: &Digest, archive: &Digests) -> Option<UnheldReason> {
    match archive.under(pin.algorithm()) {
        Some(offered) if offered == pin => None,
        Some(offered) => Some(UnheldReason::Digest {
            pin: pin.clone(),
            archive: offered.clone(),
        }),
        None => Some(UnheldReason::DigestNotOffered { pin: pin.clone() }),
    }
}

/// How closely one index entry answers a pin, ordered from the least to the
/// most: a merge keeps the closest entry a pinned name is offered at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum PinMatch {
    /// Another version, or a name the pin does not hold.
    Neither,
    /// The pinned version, recording other bytes than the pin does.
    Version,
    /// The pinned version and the pinned bytes.
    VersionAndBytes,
}

/// One package a [`pin`](super::DebianBuilder::pin) could not be held to.
///
/// Carried by [`DebianError::Pin`]. Every field describes the pin; what the
/// archives offer instead, or what the resolution asked of the package, is in
/// [`reason`](Self::reason).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UnheldPin {
    /// The package the pin names.
    pub package: String,
    /// The version the pin holds it to.
    pub version: String,
    /// Why the archives could not supply it.
    pub reason: UnheldReason,
}

/// Why a pinned package could not be supplied at its pinned version.
///
/// The first three describe the archives, and are worth telling apart. A
/// [`Version`](Self::Version) is an archive that has published since the pin
/// was taken, which a snapshot mirror resolves; an [`Absent`](Self::Absent) is
/// a package the archives no longer carry at all; and a
/// [`Digest`](Self::Digest) is one version of one package with two sets of
/// bytes, which is the event a recorded digest exists to catch.
///
/// The other two describe the resolution. The archives offer the pinned
/// version, and the resolution asks for the package from a release that does
/// not, as [`Release`](Self::Release), or needs a version the pinned one does
/// not meet, as [`Requirement`](Self::Requirement). Either is resolved by
/// changing the pin or the install list, not the mirror.
///
/// [`DigestNotOffered`](Self::DigestNotOffered) describes the archives again:
/// the pinned version is offered, and its bytes cannot be compared with the
/// pinned ones, because the archive no longer records a digest under the
/// algorithm the pin's is.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnheldReason {
    /// The archives offer the package, but only at another version.
    #[non_exhaustive]
    Version {
        /// The version the archives offer.
        archive: String,
    },
    /// The archives offer no version of the package at all.
    Absent,
    /// The archives offer the pinned version, recording different bytes for it
    /// under the pinned digest's algorithm.
    #[non_exhaustive]
    Digest {
        /// The digest the pin records.
        pin: Digest,
        /// The digest the archives record, under the same algorithm.
        archive: Digest,
    },
    /// An install list entry written `name/release` asks for the package from
    /// a release that offers it only at another version.
    #[non_exhaustive]
    Release {
        /// The release the entry names.
        release: String,
        /// The version that release offers.
        archive: String,
    },
    /// A package the resolution selects declares a dependency on the package
    /// that the pinned version does not meet, and nothing else in the
    /// dependency's alternatives answers it.
    #[non_exhaustive]
    Requirement {
        /// The dependency as the requiring package declares it, alternatives
        /// included.
        requirement: String,
        /// The package that declares it.
        required_by: String,
    },
    /// The archives offer the pinned version and record no digest for it under
    /// the pinned digest's algorithm, so its bytes cannot be compared with the
    /// pinned ones: a pin recording a SHA-256 against an archive that now
    /// records a SHA-512 alone.
    #[non_exhaustive]
    DigestNotOffered {
        /// The digest the pin records.
        pin: Digest,
    },
}

impl fmt::Display for UnheldPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.reason {
            UnheldReason::Version { archive } => write!(
                f,
                "{} is pinned to {} and the archives offer {archive}",
                self.package, self.version,
            ),
            UnheldReason::Absent => write!(
                f,
                "{} is pinned to {} and the archives offer no version of it",
                self.package, self.version,
            ),
            UnheldReason::Digest { pin, archive } => write!(
                f,
                "{} {} is pinned to the {} digest {} and the archives record {}",
                self.package,
                self.version,
                pin.algorithm().name(),
                pin.hex(),
                archive.hex(),
            ),
            UnheldReason::Release { release, archive } => write!(
                f,
                "{} is pinned to {} and the install list asks for it from {release}, which \
                 offers {archive}",
                self.package, self.version,
            ),
            UnheldReason::Requirement {
                requirement,
                required_by,
            } => write!(
                f,
                "{} is pinned to {} and {required_by} requires {requirement:?}",
                self.package, self.version,
            ),
            UnheldReason::DigestNotOffered { pin } => write!(
                f,
                "{} {} is pinned to its {} digest and the archives record no {} for it, so its \
                 bytes cannot be compared with the pinned ones",
                self.package,
                self.version,
                pin.algorithm().name(),
                pin.algorithm().name(),
            ),
        }
    }
}

#[cfg(test)]
impl Pins {
    /// The pin a plan recording exactly `packages` makes, for a test that holds
    /// entries an index offers.
    pub(super) fn holding(packages: &[Package]) -> Pins {
        Pins::of(&Plan::project(
            crate::provision::PlanKind::WholeRoot,
            "trixie",
            "amd64",
            packages,
            &[],
        ))
        .expect("the packages name no package twice")
    }
}

#[cfg(test)]
mod tests {
    use super::super::index::{Package, StatedPriority, fixture, sources};
    use super::*;
    use crate::provision::PlanKind;
    use crate::provision::digest::Algorithm;

    /// A one-package index stanza at `version` with `sha256`.
    fn stanza(name: &str, version: &str, sha256: &str) -> String {
        fixture::stanza(name, version, sha256, "")
    }

    /// A plan holding exactly the given packages, as a pin is read from.
    ///
    /// Built through the projection a resolution uses, so the pin is read from
    /// the same shape a live plan presents.
    fn plan_of(packages: &[(&str, &str, &str)]) -> Plan {
        let resolved: Vec<Package> = packages
            .iter()
            .map(|(name, version, sha256)| Package {
                name: (*name).to_string(),
                version: (*version).to_string(),
                architecture: "amd64".to_string(),
                filename: format!("pool/{name}_{version}_amd64.deb"),
                size: None,
                digests: Digests::new(Some((*sha256).to_string()), None).unwrap(),
                depends: Vec::new(),
                pre_depends: Vec::new(),
                provides: Vec::new(),
                clashes: Vec::new(),
                multi_arch_allowed: false,
                essential: false,
                important: false,
                priority: StatedPriority::Unstated,
                installed_size: None,
                source: None,
                origin: 0,
            })
            .collect();
        Plan::project(PlanKind::WholeRoot, "trixie", "amd64", &resolved, &[])
    }

    const A: &str = "aaaa000000000000000000000000000000000000000000000000000000000000";
    const B: &str = "bbbb000000000000000000000000000000000000000000000000000000000000";

    #[test]
    fn a_pin_is_held_to_the_archive_s_digest_under_its_own_algorithm() {
        let sha512 = |fill: &str| fill.repeat(128 / fill.len());
        let offered = |digests: &str| {
            format!(
                "Package: pp\nVersion: 1.0\nArchitecture: amd64\nFilename: pool/pp.deb\n\
                 {digests}\n\n"
            )
        };
        let check = |pins: &Pins, digests: &str| {
            let text = offered(digests);
            let index = Index::merge(sources([(0, text.as_str())]), "amd64", pins);
            pins.check(&index)
        };

        // A pin taken under SHA-256 is held by an archive recording it, beside
        // a SHA-512 or not.
        let pins = Pins::of(&plan_of(&[("pp", "1.0", A)])).unwrap();
        check(&pins, &format!("SHA256: {A}")).expect("the pinned digest");
        check(&pins, &format!("SHA256: {A}\nSHA512: {}", sha512("c"))).expect("beside another");

        // An archive that now records a SHA-512 alone says nothing about the
        // pinned bytes, and the refusal says so.
        match check(&pins, &format!("SHA512: {}", sha512("c"))) {
            Err(DebianError::Pin { unheld }) => {
                assert_eq!(
                    unheld[0].reason,
                    UnheldReason::DigestNotOffered {
                        pin: Digest::new(Algorithm::Sha256, A).unwrap(),
                    },
                );
                let rendered = unheld[0].to_string();
                assert!(rendered.contains("its SHA-256 digest"), "{rendered}");
                assert!(rendered.contains("record no SHA-256"), "{rendered}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }

        // A pin taken under SHA-512, as against Ubuntu's development series, is
        // compared under SHA-512 whatever else the archive records.
        let mut plan = plan_of(&[("pp", "1.0", A)]);
        plan.packages[0].digest = Digest::new(Algorithm::Sha512, &sha512("c")).unwrap();
        let pins = Pins::of(&plan).unwrap();
        check(&pins, &format!("SHA256: {B}\nSHA512: {}", sha512("c"))).expect("its SHA-512");
        match check(&pins, &format!("SHA256: {A}\nSHA512: {}", sha512("d"))) {
            Err(DebianError::Pin { unheld }) => {
                assert_eq!(
                    unheld[0].reason,
                    UnheldReason::Digest {
                        pin: Digest::new(Algorithm::Sha512, &sha512("c")).unwrap(),
                        archive: Digest::new(Algorithm::Sha512, &sha512("d")).unwrap(),
                    },
                );
                let rendered = unheld[0].to_string();
                assert!(
                    rendered.contains(&format!("the SHA-512 digest {}", sha512("c"))),
                    "{rendered}"
                );
            }
            other => panic!("expected a digest refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_pin_selects_its_version_rather_than_the_highest() {
        // The whole of what a pin does to a resolution: the archive has
        // published 2.0 since the pin was taken, and the pin still resolves 1.0.
        let text = format!("{}{}", stanza("pp", "1.0", A), stanza("pp", "2.0", B));
        let pins = Pins::of(&plan_of(&[("pp", "1.0", A)])).expect("the plan has no duplicate");
        let index = Index::merge(sources([(0, text.as_str())]), "amd64", &pins);

        assert_eq!(index.get("pp").expect("pp is in the index").version, "1.0");
        pins.check(&index).expect("the pinned version is offered");
    }

    #[test]
    fn an_unpinned_name_still_resolves_to_the_highest() {
        let text = format!("{}{}", stanza("pp", "1.0", A), stanza("qq", "2.0", B));
        let higher = stanza("qq", "3.0", A);
        let pins = Pins::of(&plan_of(&[("pp", "1.0", A)])).expect("the plan has no duplicate");
        let index = Index::merge(
            sources([(0, text.as_str()), (1, higher.as_str())]),
            "amd64",
            &pins,
        );

        assert_eq!(index.get("pp").expect("pp is pinned").version, "1.0");
        assert_eq!(index.get("qq").expect("qq is not pinned").version, "3.0");
    }

    #[test]
    fn the_pinned_version_wins_whichever_order_the_repositories_offer_it_in() {
        // The pin selects across the merged union, so it must not depend on
        // whether the pinned version was seen before or after a higher one.
        for order in [["1.0", "2.0"], ["2.0", "1.0"]] {
            let text = format!("{}{}", stanza("pp", order[0], A), stanza("pp", order[1], A));
            let pins = Pins::of(&plan_of(&[("pp", "1.0", A)])).expect("the plan has no duplicate");
            let index = Index::merge(sources([(0, text.as_str())]), "amd64", &pins);
            assert_eq!(
                index.get("pp").expect("pp is in the index").version,
                "1.0",
                "offered in the order {order:?}",
            );
        }
    }

    #[test]
    fn a_version_the_archives_have_moved_past_names_what_they_offer() {
        let text = stanza("pp", "2.0", A);
        let pins = Pins::of(&plan_of(&[("pp", "1.0", A)])).expect("the plan has no duplicate");
        let index = Index::merge(sources([(0, text.as_str())]), "amd64", &pins);

        // The fallback keeps the highest so the failure can say what is there,
        // and the check refuses before anything resolves against it.
        match pins.check(&index) {
            Err(DebianError::Pin { unheld }) => {
                assert_eq!(unheld.len(), 1, "{unheld:?}");
                assert_eq!(unheld[0].package, "pp");
                assert_eq!(unheld[0].version, "1.0");
                assert_eq!(
                    unheld[0].reason,
                    UnheldReason::Version {
                        archive: "2.0".to_string(),
                    },
                );
            }
            other => panic!("expected a pin refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_package_the_archives_dropped_is_reported_as_absent() {
        let text = stanza("qq", "1.0", A);
        let pins = Pins::of(&plan_of(&[("pp", "1.0", A)])).expect("the plan has no duplicate");
        let index = Index::merge(sources([(0, text.as_str())]), "amd64", &pins);

        match pins.check(&index) {
            Err(DebianError::Pin { unheld }) => {
                assert_eq!(unheld.len(), 1, "{unheld:?}");
                assert_eq!(unheld[0].reason, UnheldReason::Absent);
            }
            other => panic!("expected a pin refusal, got {other:?}"),
        }
    }

    #[test]
    fn one_version_with_two_sets_of_bytes_is_refused() {
        // The event a recorded digest exists to catch: the archive republished
        // the same version over different bytes. The version matches, so only
        // the digest says so.
        let text = stanza("pp", "1.0", B);
        let pins = Pins::of(&plan_of(&[("pp", "1.0", A)])).expect("the plan has no duplicate");
        let index = Index::merge(sources([(0, text.as_str())]), "amd64", &pins);

        match pins.check(&index) {
            Err(DebianError::Pin { unheld }) => {
                assert_eq!(
                    unheld[0].reason,
                    UnheldReason::Digest {
                        pin: Digest::new(Algorithm::Sha256, A).unwrap(),
                        archive: Digest::new(Algorithm::Sha256, B).unwrap(),
                    },
                );
                let rendered = unheld[0].to_string();
                assert!(
                    rendered.contains(&format!("pinned to the SHA-256 digest {A}")),
                    "{rendered}"
                );
                assert!(rendered.ends_with(&format!("record {B}")), "{rendered}");
            }
            other => panic!("expected a pin refusal, got {other:?}"),
        }
    }

    #[test]
    fn the_repository_with_the_pinned_bytes_wins_over_an_earlier_one_without_them() {
        // One version in two repositories, rebuilt in the first: an exact tie
        // otherwise resolves to the earlier repository, which would refuse a pin
        // the later repository can hold. Whichever order they are offered in,
        // the entry with the pinned bytes is the one kept.
        let rebuilt = stanza("pp", "1.0", B);
        let original = stanza("pp", "1.0", A);
        let pins = Pins::of(&plan_of(&[("pp", "1.0", A)])).expect("the plan has no duplicate");
        for inputs in [
            [(0, rebuilt.as_str()), (1, original.as_str())],
            [(0, original.as_str()), (1, rebuilt.as_str())],
        ] {
            let index = Index::merge(sources(inputs), "amd64", &pins);
            let kept = index.get("pp").expect("pp is in the index");
            assert_eq!(kept.digests.sha256(), Some(A), "offered as {inputs:?}");
            pins.check(&index)
                .expect("a repository holds the pinned bytes");
        }

        // A pinned version with the pinned bytes nowhere is still the version a
        // merge keeps over a higher one, so the refusal names the digest rather
        // than another version.
        let higher = stanza("pp", "2.0", A);
        let index = Index::merge(
            sources([(0, higher.as_str()), (1, rebuilt.as_str())]),
            "amd64",
            &pins,
        );
        assert!(
            matches!(
                pins.check(&index),
                Err(DebianError::Pin { ref unheld })
                    if matches!(unheld[0].reason, UnheldReason::Digest { .. }),
            ),
            "the pinned version is kept and its bytes refused",
        );
    }

    #[test]
    fn a_digest_that_is_not_lowercase_hex_is_refused_before_it_is_ever_compared() {
        // Where the case question is settled: at the boundary, not at the
        // comparison. A digest spelled any other way cannot be made, so a pin
        // never carries one to be reported as an archive that published past
        // it; a document stating one is refused as it is read, which the plan
        // document's own tests hold.
        assert_eq!(Digest::new(Algorithm::Sha256, &A.to_uppercase()), None);
    }

    #[test]
    fn a_pin_written_with_an_explicit_zero_epoch_matches_an_index_without_one() {
        // Debian version comparison, not string comparison: `0:1.0` and `1.0`
        // are the same version, and a hand-written pin may spell either.
        let text = stanza("pp", "1.0", A);
        let pins = Pins::of(&plan_of(&[("pp", "0:1.0", A)])).expect("the plan has no duplicate");
        let index = Index::merge(sources([(0, text.as_str())]), "amd64", &pins);

        assert_eq!(index.get("pp").expect("pp is in the index").version, "1.0");
        pins.check(&index).expect("the epoch is not a difference");
    }

    #[test]
    fn every_package_that_could_not_be_held_is_reported_at_once_in_name_order() {
        // An archive publish moves many packages together, so reporting one at
        // a time would be a queue of rebuilds rather than one answer.
        let text = format!("{}{}", stanza("bb", "2.0", A), stanza("cc", "1.0", B));
        let pins = Pins::of(&plan_of(&[
            ("cc", "1.0", A),
            ("aa", "1.0", A),
            ("bb", "1.0", A),
        ]))
        .expect("the plan has no duplicate");
        let index = Index::merge(sources([(0, text.as_str())]), "amd64", &pins);

        match pins.check(&index) {
            Err(DebianError::Pin { unheld }) => {
                let names: Vec<_> = unheld.iter().map(|u| u.package.as_str()).collect();
                assert_eq!(names, ["aa", "bb", "cc"]);
                assert_eq!(unheld[0].reason, UnheldReason::Absent);
                assert_eq!(
                    unheld[1].reason,
                    UnheldReason::Version {
                        archive: "2.0".to_string(),
                    },
                );
                assert!(
                    matches!(unheld[2].reason, UnheldReason::Digest { .. }),
                    "{:?}",
                    unheld[2],
                );
            }
            other => panic!("expected a pin refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_plan_naming_one_package_twice_is_refused() {
        match Pins::of(&plan_of(&[("pp", "1.0", A), ("pp", "2.0", A)])) {
            Err(DebianError::Config { reason }) => {
                assert!(reason.contains("twice"), "{reason}");
                assert!(reason.contains("the package pp twice"), "{reason}");
            }
            other => panic!("expected a duplicate refusal, got {other:?}"),
        }
    }

    #[test]
    fn no_pin_leaves_the_resolution_alone() {
        let text = format!("{}{}", stanza("pp", "1.0", A), stanza("pp", "2.0", B));
        let pins = Pins::none();
        let index = Index::merge(sources([(0, text.as_str())]), "amd64", &pins);

        assert_eq!(index.get("pp").expect("pp is in the index").version, "2.0");
        pins.check(&index).expect("an empty pin holds vacuously");
    }
}
