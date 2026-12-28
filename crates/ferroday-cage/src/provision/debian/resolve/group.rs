//! One dependency group: how it is answered ([`resolve_group`]), by what the
//! root already holds or by the first alternative that can be selected, and
//! what a refusal of it says of the archives, the increment and the base.

use std::collections::{BTreeMap, HashSet, VecDeque};

use super::super::base::InstalledSet;
use super::super::index::{Dependency, Package};
use super::super::pin::UnheldPin;
use super::add;
use super::candidates::{Candidates, available_providers};
use super::clash::fits;
use super::refusal::{Refusal, Replacement};
use super::satisfy::{answers_by_name, base_satisfies, kept, selected_satisfies, supply_answers};

/// Satisfies one dependency group (a set of alternatives) of `required_by`.
///
/// Called for a group nothing the root holds satisfies ([`held`]). The first
/// alternative that resolves to a non-excluded package — a real package,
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
/// one over. So is an answer whose own dependencies had none
/// ([`Candidates::passed_over`]). Where every answer is passed over, the first
/// that `last_resort` accepts is taken all the same. A resolution that reports
/// its refusals accepts any: the merged set's check then refuses the clash the
/// answer brings, naming both packages and the entry, or its own dependency is
/// refused, and either says more than refusing the group would.
pub(super) fn resolve_group(
    candidates: &Candidates<'_>,
    group: &Dependency,
    excluded: &HashSet<&str>,
    required_by: &str,
    selected: &mut BTreeMap<String, Package>,
    queue: &mut VecDeque<String>,
    last_resort: impl Fn(&BTreeMap<String, Package>, &Package) -> bool,
) -> Option<Refusal> {
    let index = candidates.index;
    let stands = |selected: &BTreeMap<String, Package>, package: &Package| {
        !candidates.passed_over.contains(&package.name)
            && fits(candidates, excluded, selected, package)
    };
    // Try each alternative in order, preferring the real package named then a
    // provider — the resolver's existing discipline. Remember an excluded name
    // that would otherwise have satisfied the group, so a group left
    // unsatisfied solely by exclusion can be reported against it.
    let mut blocked: Option<String> = None;
    let mut pinned: Option<UnheldPin> = None;
    // The first answer the last resort accepts, where every answer is passed
    // over.
    let mut fallback: Option<&Package> = None;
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
                if stands(selected, package) {
                    add(selected, queue, package);
                    return None;
                }
                if fallback.is_none() && last_resort(selected, package) {
                    fallback = Some(package);
                }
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
            if stands(selected, package) {
                add(selected, queue, package);
                return None;
            }
            if fallback.is_none() && last_resort(selected, package) {
                fallback = Some(package);
            }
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
    if let Some(package) = fallback {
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

/// Whether an alternative of `group` is already satisfied by the root as it
/// stands, a package selected or one of the base's supplies the selection
/// leaves standing, so the group selects nothing.
///
/// An excluded package is never added to `selected`, so asking `selected`
/// already ignores exclusions. The base's map carries both its real names and
/// the virtuals those packages provide, so one lookup covers a group the base
/// satisfies either way — and carries the versions, so a constrained group is
/// answered by the version actually there rather than by the name being
/// present.
pub(super) fn held(
    candidates: &Candidates<'_>,
    selected: &BTreeMap<String, Package>,
    group: &Dependency,
) -> bool {
    group.iter().any(|atom| {
        base_satisfies(candidates.installed, selected, atom)
            || selected_satisfies(candidates.index, selected, atom)
    })
}

/// The base packages `selected` replaces that supplied one of `group`'s names
/// at a version its alternative accepts, in name order: what took away an
/// answer the group had in the base.
pub(super) fn replacements(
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

/// Renders a dependency group the way its package declares it, so the error
/// names what was asked for rather than a reconstruction of it.
pub(super) fn render_group(group: &Dependency) -> String {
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
pub(super) fn describe_merged(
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
