//! What answers a dependency: a package by its own name or by a name it
//! provides, a supply the base keeps beside what a resolution has selected, and
//! the selected packages themselves. An answer is held to the dependency's
//! constraint at the version it is supplied at, and to its architecture
//! qualifier by the package that supplies it.

use std::collections::BTreeMap;

use super::super::index::{DepAtom, Dependency, Index, Package};
use super::super::layer::{InstalledSet, Supply};
use super::super::version::Constraint;

/// Whether `package` answers `atom` by its own name: its architecture
/// qualifier admits the package ([`Qualifier::admits`]) and its constraint
/// the package's version.
///
/// [`Qualifier::admits`]: crate::provision::debian::index::Qualifier::admits
pub(super) fn answers_by_name(atom: &DepAtom, package: &Package) -> bool {
    atom.qualifier.admits(package.multi_arch_allowed)
        && meets(atom.constraint.as_ref(), &package.version)
}

/// Whether a base supply answers `atom`: the qualifier admits the package
/// supplying it, and the constraint the version it is supplied at.
pub(super) fn supply_answers(installed: &InstalledSet, supply: &Supply, atom: &DepAtom) -> bool {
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
pub(super) fn answers(version: Option<&str>, constraint: Option<&Constraint>) -> bool {
    match version {
        Some(version) => meets(constraint, version),
        None => constraint.is_none(),
    }
}

/// The base's supplies of `name` that `selected` leaves standing: every one
/// but those of a package the selection replaces, which takes them away.
pub(super) fn kept<'s>(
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
pub(super) fn base_satisfies(
    installed: &InstalledSet,
    selected: &BTreeMap<String, Package>,
    atom: &DepAtom,
) -> bool {
    kept(installed, selected, &atom.name).any(|supply| supply_answers(installed, supply, atom))
}

/// The selected packages answering any alternative of `group`, by name or by
/// `Provides`.
pub(super) fn group_answers(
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
pub(super) fn selected_satisfies(
    index: &Index,
    selected: &BTreeMap<String, Package>,
    atom: &DepAtom,
) -> bool {
    selected_answers(index, selected, atom).next().is_some()
}

/// Whether `package`'s `Provides` supplies `atom`'s name at a version the
/// constraint accepts, the qualifier admitting the package.
pub(super) fn provides_satisfies(package: &Package, atom: &DepAtom) -> bool {
    atom.qualifier.admits(package.multi_arch_allowed)
        && package
            .provides
            .iter()
            .filter(|provided| provided.name == atom.name)
            .any(|provided| answers(provided.version.as_deref(), atom.constraint.as_ref()))
}
