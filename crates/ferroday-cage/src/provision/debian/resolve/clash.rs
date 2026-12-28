//! `Conflicts` and `Breaks` among the packages of the root a resolution
//! produces: the packages a clash can name ([`Member`]), every clash one of
//! them states or is named by ([`clashes`]), whether a candidate joins the root
//! without one ([`fits`]), and the clashes the root is left holding
//! ([`root_conflicts`]).

use std::collections::{BTreeMap, HashSet};

use super::super::base::Installed;
use super::super::index::{Clash, Package, Provided};
use super::candidates::Candidates;
use super::refusal::Conflict;
use super::satisfy::{answers, kept};

/// One package of the root a resolution produces, as a [`Clash`] asks about
/// it: one the resolution selects, or one a layered build's base keeps.
#[derive(Debug, Clone, Copy)]
pub(super) struct Member<'r> {
    pub(super) name: &'r str,
    /// The version, which a base package's status database may not state.
    version: Option<&'r str>,
    provides: &'r [Provided],
    clashes: &'r [Clash],
    multi_arch_allowed: bool,
    /// Whether the base keeps it, rather than the resolution selecting it.
    pub(super) in_base: bool,
}

impl<'r> Member<'r> {
    /// A package the resolution selects.
    pub(super) fn selected(package: &'r Package) -> Member<'r> {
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
    pub(super) fn kept(name: &'r str, package: &'r Installed) -> Member<'r> {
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
pub(super) struct Clashing<'r> {
    pub(super) stated_by: Member<'r>,
    clash: &'r Clash,
    pub(super) against: Member<'r>,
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
pub(super) fn stated<'r>(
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
pub(super) fn clashes<'r>(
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
pub(super) fn fits(
    candidates: &Candidates<'_>,
    excluded: &HashSet<&str>,
    selected: &BTreeMap<String, Package>,
    package: &Package,
) -> bool {
    fits_once(candidates, excluded, selected, package, |_| false)
}

/// Whether `package` [`fits`] once each selected package that it states a clash
/// against, and that `unselects` accepts, is unselected.
pub(super) fn fits_once(
    candidates: &Candidates<'_>,
    excluded: &HashSet<&str>,
    selected: &BTreeMap<String, Package>,
    package: &Package,
    unselects: impl Fn(&str) -> bool,
) -> bool {
    let member = Member::selected(package);
    clashes(candidates, selected, member).iter().all(|clash| {
        if !clash.against.in_base
            && clash.stated_by.name == member.name
            && unselects(clash.against.name)
        {
            return true;
        }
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
pub(super) fn root_conflicts(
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
