//! Replaying a plan over a root: which of its packages the root does not
//! already hold as the builds named ([`missing`]), and the checks a resolution
//! holds its own choices to, made of the builds a plan names against the root
//! they are about to be merged into ([`admit`]).

use std::collections::BTreeSet;
use std::rc::Rc;

use super::super::atom::{Atom, Candidate, Dependency};
use super::super::installed::{Installed, InstalledPackage, slot_of, slot_parts};
use super::super::plan::PlannedPackage;
use super::super::version;
use super::blockers::{conflicts, group_matched};
use super::refusal::{Occupied, Refusals, Unsatisfied};
use super::{Build, Builds, Comparisons, occupant, written};

/// A build a replayed plan names, as its own verified metadata describes it.
pub(in crate::provision::gentoo) struct Arriving {
    /// What the root's database will say of it once it is merged.
    pub package: InstalledPackage,
    /// Which build of its version it is, so a refusal names it as a
    /// resolution's refusal would.
    pub build_id: u64,
    /// What it requires of the root it lands in: its runtime and post-merge
    /// dependencies, but for the blockers [`package`](Self::package) carries.
    pub requires: Vec<Dependency>,
}

impl Candidate for Arriving {
    fn name(&self) -> &str {
        self.package.name()
    }

    fn version(&self) -> &str {
        self.package.version()
    }

    fn slot(&self) -> &str {
        self.package.slot()
    }

    fn flag_lists(&self) -> (&str, &str) {
        self.package.flag_lists()
    }
}

impl Build for Arriving {
    fn describe(&self) -> String {
        format!("{} build {}", self.cpv(), self.build_id)
    }
}

/// The packages of a plan that replaying it over `installed` would install:
/// every one but those the root already holds as the very build named.
///
/// A plan names the builds a resolution chose against one root, and it is
/// replayed over another -- normally a newer stage3, since the autobuilds tree
/// keeps a build about five weeks. A package the root holds as the plan's own
/// build is skipped, as a resolution would skip it. That is the version named,
/// in the slot and sub-slot named, built with exactly the flags named, and
/// merged from the container named where the entry records which.
///
/// A package the root holds at the version but as another build is kept, so
/// the replay's slot check refuses it as occupied and names both. Skipping it
/// would leave the root holding a build the plan does not record, built with
/// other flags and so depending on other packages, while the replay reported
/// that it had installed the plan.
pub(in crate::provision::gentoo) fn missing(
    installed: &Installed,
    planned: &[PlannedPackage],
) -> Vec<PlannedPackage> {
    planned
        .iter()
        .filter(|planned| {
            !installed
                .under(&planned.name)
                .any(|held| holds_build(held, planned))
        })
        .cloned()
        .collect()
}

/// Whether `held` is the build `planned` names; see [`missing`].
///
/// A slot without a sub-slot has one all the same, the slot itself, as an
/// atom reads it, and flags are compared as sets, whatever order or repetition
/// each spells them in.
fn holds_build(held: &InstalledPackage, planned: &PlannedPackage) -> bool {
    version::compare(held.version(), &planned.version) == Some(std::cmp::Ordering::Equal)
        && slot_parts(held.slot()) == slot_parts(&planned.slot)
        && held.use_flags().collect::<BTreeSet<_>>()
            == planned
                .use_flags
                .split_ascii_whitespace()
                .collect::<BTreeSet<_>>()
        && held
            .container_md5()
            .is_none_or(|md5| md5.eq_ignore_ascii_case(&planned.md5))
}

/// Holds the builds a replayed plan names to the root they are about to be
/// merged into, with the checks a resolution holds its own choices to.
///
/// `arriving` describes each build from its verified metadata, the files a
/// merge writes out as its database entry, which the plan's own record of the
/// build was held to as the container was read. Each is refused where
/// something in the root or earlier in the plan holds its slot. The blockers
/// each states, and those the root states, are held to the rest. And each
/// dependency it requires must be answered by the root or by a build the plan
/// installs, as a resolution requires of every build it chooses, an any-of
/// group by one of its alternatives whole.
///
/// Without this a plan resolved against one stage3 and replayed over a newer
/// one registers its version beside the newer version of the same package in
/// one slot, or installs a package without a dependency the older root
/// supplied and the newer one does not, and reports success.
pub(in crate::provision::gentoo) fn admit(
    installed: &Installed,
    arriving: Vec<Arriving>,
) -> Refusals {
    let mut refusals = Refusals::default();
    let mut admitted = Builds::default();
    let mut blockers = Vec::new();
    // The plan is the caller's own document and the builds' metadata is
    // signed, but the root they are held to is neither: its database is what
    // anything run in it left there, and how many packages it holds under one
    // name, and how many blockers they state, is its to decide. So admitting a
    // plan is bounded as a resolution is, and stops where the bound is reached.
    let mut compared = Comparisons::bounded();
    let plan: Rc<str> = Rc::from("the plan");
    for build in arriving {
        let occupied = occupant(&build, &admitted, installed, &mut compared);
        if compared.spent() {
            break;
        }
        if let Some((held, in_root)) = occupied {
            if refusals.has_room() {
                refusals.record_occupied(Occupied {
                    name: build.name().to_string(),
                    slot: slot_of(build.slot()).to_string(),
                    held,
                    installed: in_root,
                    second: build.describe(),
                    // The atom a plan's entry amounts to: this package, at
                    // exactly this version.
                    atom: format!("={}", build.cpv()),
                    required_by: Rc::clone(&plan),
                });
            }
            continue;
        }
        let stated_by: Rc<str> = Rc::from(build.cpv());
        blockers.extend(
            build
                .package
                .blockers()
                .iter()
                .map(|blocker| (blocker.clone(), Rc::clone(&stated_by))),
        );
        admitted.push(build);
    }
    if !compared.spent() {
        conflicts(
            &blockers,
            &[],
            installed,
            &admitted,
            &mut compared,
            &mut refusals,
        );
    }
    if !compared.spent() {
        requirements(installed, &admitted, &mut compared, &mut refusals);
    }
    if refusals.exceeded.is_none() {
        refusals.exceeded = compared.exceeded();
    }
    refusals
}

/// Records every dependency of `admitted` that neither the root nor another of
/// `admitted` answers.
///
/// What answers is the root and the whole of what the plan installs, whatever
/// order it merges in: a resolution's closure is a set, and its order breaks
/// the cycles the archive's runtime graph has. An any-of group is answered by
/// any one of its alternatives that [`alternative_matched`] finds matched, as
/// [`Resolution::any_of`] reads one: every atom of it that names something to
/// install answered, and every blocker of it matching nothing.
///
/// Each candidate an atom is held against is charged to `compared`, and where
/// that reaches a bound the check stops there, recording nothing for the
/// dependency it was part way through.
///
/// [`Resolution::any_of`]: crate::provision::gentoo::resolve::Resolution::any_of
/// [`alternative_matched`]: crate::provision::gentoo::resolve::blockers::alternative_matched
fn requirements(
    installed: &Installed,
    admitted: &Builds<Arriving>,
    compared: &mut Comparisons,
    refusals: &mut Refusals,
) {
    let answered = |atom: &Atom, compared: &mut Comparisons| {
        installed
            .under(atom.name())
            .any(|package| compared.charge(atom.reads(package)) && atom.matches(package))
            || admitted
                .under(atom.name())
                .any(|(_, build)| compared.charge(atom.reads(build)) && atom.matches(build))
    };
    for build in &admitted.all {
        let required_by: Rc<str> = Rc::from(build.cpv());
        for dependency in &build.requires {
            let (met, atom) = match dependency {
                // A blocker binds through `conflicts`, and answers nothing.
                Dependency::One(atom) if atom.blocker().is_some() => continue,
                Dependency::One(atom) => (answered(atom, compared), atom.to_string()),
                Dependency::AnyOf(alternatives) => (
                    group_matched(alternatives, &required_by, installed, admitted, compared)
                        .unwrap_or(false),
                    written(alternatives),
                ),
            };
            if compared.spent() {
                return;
            }
            if met {
                continue;
            }
            if !refusals.has_room() {
                return;
            }
            refusals.record_unsatisfied(Unsatisfied {
                atom,
                required_by: Rc::clone(&required_by),
                reason: "in the root or in the plan answers it".to_string(),
            });
        }
    }
}
