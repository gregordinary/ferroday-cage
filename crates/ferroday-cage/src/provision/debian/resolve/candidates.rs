//! Which version each name resolves to in one resolution ([`Candidates`]): the
//! index's candidate, the version of a release an install list entry names, or
//! the upgrade apt would take over what the base has installed. The providers
//! of a virtual name are ranked here too, in the order apt tries them
//! ([`available_providers`]).

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};

use super::super::base::InstalledSet;
use super::super::index::{DepAtom, Dependency, Index, Package};
use super::satisfy::{answers_by_name, base_satisfies, provides_satisfies};

/// Which version each name resolves to in one resolution.
///
/// The index's candidate, unless an install list entry named a release for the
/// name or for something that needed it, or the base layer has the name
/// installed, in which case only an upgrade apt would take is a version to
/// select at all. Each of those answers comes from the [`Index`], which answers
/// a name the pin holds with its pinned version alone, so no route selects a
/// pinned name at another version.
pub(super) struct Candidates<'a> {
    pub(super) index: &'a Index,
    pub(super) installed: &'a InstalledSet,
    /// The versions an entry written `name/release` switched to: its own, and
    /// those of the versioned dependencies it switched to the same release.
    pub(super) targeted: HashMap<String, Package>,
    /// The packages one of whose own dependencies had no answer, which answer
    /// a group only where nothing else does ([`resolve_group`]) and upgrade
    /// nothing.
    ///
    /// [`resolve_group`]: crate::provision::debian::resolve::group::resolve_group
    pub(super) passed_over: HashSet<String>,
}

impl<'a> Candidates<'a> {
    /// The version `name` resolves to where it has to be selected, or `None`
    /// where no version is to be: a name nothing offers, or one the base has
    /// installed that apt would not upgrade.
    pub(super) fn of(&self, name: &str) -> Option<&Package> {
        if let Some(package) = self.targeted.get(name) {
            return Some(package);
        }
        match self.installed.installed(name) {
            Some(version) => self.index.upgrade_over(name, version),
            None => self.index.get(name),
        }
    }

    /// Whether an install list entry switched `name` to a release's version.
    pub(super) fn is_targeted(&self, name: &str) -> bool {
        self.targeted.contains_key(name)
    }

    /// The version a package the base keeps is upgraded to where the merged
    /// set breaks one of its dependencies or clashes with it: the one
    /// [`of`](Self::of) offers, as apt upgrades an installed package an
    /// upgrade breaks.
    ///
    /// `None` for a package the caller excluded, for one passed over, and for
    /// one whose installed version the status database does not state, which is
    /// no version to upgrade from.
    pub(super) fn upgrade(&self, name: &str, excluded: &HashSet<&str>) -> Option<&Package> {
        if excluded.contains(name)
            || self.passed_over.contains(name)
            || self.installed.installed(name).is_none()
        {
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
    ///
    /// [`resolve_group`]: crate::provision::debian::resolve::group::resolve_group
    pub(super) fn target(&mut self, package: &'a Package, release: &str, excluded: &HashSet<&str>) {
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
    /// provider, neither one passed over. One level deep, as the question apt
    /// asks before it leaves a candidate alone is (its `DepCandMin`), and the
    /// one it asks before it marks a candidate.
    pub(super) fn installable(&self, package: &Package, excluded: &HashSet<&str>) -> bool {
        package
            .pre_depends
            .iter()
            .chain(package.depends.iter())
            .all(|group| {
                group.iter().any(|atom| {
                    self.base_supplies(atom)
                        || (!excluded.contains(atom.name.as_str())
                            && !self.passed_over.contains(&atom.name)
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

/// The first provider of `atom`'s virtual name that is neither excluded nor
/// passed over and whose version supplies it at a version the constraint
/// accepts, or `None` when no provider qualifies: the first
/// [`available_providers`] ranks.
pub(super) fn first_available_provider(
    candidates: &Candidates<'_>,
    atom: &DepAtom,
    excluded: &HashSet<&str>,
) -> Option<String> {
    available_providers(candidates, atom, excluded)
        .find(|provider| !candidates.passed_over.contains(provider.as_str()))
        .cloned()
}

/// Every provider of `atom`'s virtual name that is not excluded and whose
/// version supplies it at a version the constraint accepts, in the order apt
/// 2.8.4 tries them.
///
/// That order, measured with `apt-get --simulate install` against crafted
/// indexes, is an `Essential` provider first, then one `Important` or
/// `Protected`, then the more essential `Priority`
/// ([`StatedPriority::rank`]), then the provider whose name the indexes
/// mention for the first time last ([`Index::mentioned`]). A provider's
/// `Section`, its architecture, and the version it provides the name at decide
/// nothing. The last rule is what takes `sopv-gpgv` for `devscripts`'s
/// `sopv | gpgv` in trixie: every other provider of `sopv` is first mentioned
/// by `dpkg-dev`'s `Recommends`, long before `sopv-gpgv`'s own stanza.
///
/// [`StatedPriority::rank`]: crate::provision::debian::index::StatedPriority::rank
pub(super) fn available_providers<'c>(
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
            package.priority.rank(),
            Reverse(index.mentioned(provider)),
        )
    });
    ranked.into_iter().map(|(provider, _)| provider)
}
