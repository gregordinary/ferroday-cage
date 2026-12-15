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
//!
//! [`Clash`]: super::index::Clash
//! [`available_providers`]: candidates::available_providers

mod candidates;
mod clash;
mod group;
mod refusal;
mod satisfy;

pub(crate) use refusal::{Refusal, Refusals};

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use super::base::InstalledSet;
use super::index::{DepAtom, Dependency, Index, Package, Qualifier};
use candidates::{Candidates, first_available_provider};
use clash::{Member, clashes, fits, root_conflicts, stated};
use group::{describe_merged, merged_satisfies, render_group, replacements, resolve_group};
use refusal::THE_INSTALL_LIST;
use satisfy::group_answers;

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
    /// marked for a package it later unmarked, and what was refused on its
    /// account: the refusals of groups no package the root holds declares any
    /// more, and the clashes of packages it no longer holds.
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
        self.refusals.conflicts = root_conflicts(&self.candidates, &self.selected);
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

/// Adds a package to the selection and the work queue if new.
fn add(selected: &mut BTreeMap<String, Package>, queue: &mut VecDeque<String>, package: &Package) {
    if !selected.contains_key(&package.name) {
        selected.insert(package.name.clone(), package.clone());
        queue.push_back(package.name.clone());
    }
}

#[cfg(test)]
mod tests;
