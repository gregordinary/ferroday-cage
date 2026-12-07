//! Blockers, and the any-of groups that hold them: what an atom, an alternative
//! and a group match among the root's packages and the builds about to be
//! installed, which a resolution and a replayed plan both ask, and the
//! conflicts ([`conflicts`]) a finished set makes with what it and the root
//! state.

use std::rc::Rc;

use super::super::atom::{Atom, Blocker, Candidate};
use super::super::installed::Installed;
use super::refusal::{Conflict, Refusals};
use super::{Builds, Comparisons, written};

/// Whether `blocker`, which the package `stated_by` states, leaves
/// `candidate` out of what it counts against.
///
/// A weak block on the package version that states it does not count (PMS
/// 8.3.2), which is what lets a package refuse every other version of itself.
/// A strong block counts against anything it matches, its own version
/// included. `stated_by` is a `CPV`, or for the caller's own atoms a name no
/// candidate has.
fn exempt(blocker: &Atom, stated_by: &str, candidate: &impl Candidate) -> bool {
    blocker.blocker() == Some(Blocker::Soft) && candidate.cpv() == stated_by
}

/// The first package the root has, or build of `chosen`, that `atom` matches
/// what it names in, as `(CPV, in the root)`, the root's first; `Some(None)`
/// where none does.
///
/// For a blocker that is what it names, and a weak blocker passes over the
/// package `stated_by` itself ([`exempt`]). Each candidate is charged to
/// `compared`, and where that reaches a bound this answers `None`.
pub(super) fn matching<C: Candidate>(
    atom: &Atom,
    stated_by: &str,
    installed: &Installed,
    chosen: &Builds<C>,
    compared: &mut Comparisons,
) -> Option<Option<(String, bool)>> {
    for package in installed.under(atom.name()) {
        if !compared.charge(atom.reads(package)) {
            return None;
        }
        if atom.matches(package) && !exempt(atom, stated_by, package) {
            return Some(Some((package.cpv(), true)));
        }
    }
    for (_, build) in chosen.under(atom.name()) {
        if !compared.charge(atom.reads(build)) {
            return None;
        }
        if atom.matches(build) && !exempt(atom, stated_by, build) {
            return Some(Some((build.cpv(), false)));
        }
    }
    Some(None)
}

/// Whether `together`, one alternative of an any-of group `stated_by` states,
/// is matched by the root and `chosen`: every atom in it that names something
/// to install matched, and every blocker in it matching nothing, since a
/// blocker is matched where what it names is not (PMS 8.2.3).
///
/// `None` where the comparisons reach a bound.
pub(super) fn alternative_matched<C: Candidate>(
    together: &[Atom],
    stated_by: &str,
    installed: &Installed,
    chosen: &Builds<C>,
    compared: &mut Comparisons,
) -> Option<bool> {
    for atom in together {
        let found = matching(atom, stated_by, installed, chosen, compared)?.is_some();
        if found == atom.blocker().is_some() {
            return Some(false);
        }
    }
    Some(true)
}

/// Whether any alternative of the group `alternatives`, which `stated_by`
/// states, is matched by the root and `chosen`, as [`alternative_matched`]
/// judges one.
pub(super) fn group_matched<C: Candidate>(
    alternatives: &[Vec<Atom>],
    stated_by: &str,
    installed: &Installed,
    chosen: &Builds<C>,
    compared: &mut Comparisons,
) -> Option<bool> {
    for together in alternatives {
        if alternative_matched(together, stated_by, installed, chosen, compared)? {
            return Some(true);
        }
    }
    Some(false)
}

/// The first build of `chosen` that a blocker in `alternatives`, a group
/// `stated_by` states, counts against, as its `CPV`: a build that took the
/// group's last matched alternative away.
fn chosen_blocked<C: Candidate>(
    alternatives: &[Vec<Atom>],
    stated_by: &str,
    chosen: &Builds<C>,
    compared: &mut Comparisons,
) -> Option<Option<String>> {
    let blockers = alternatives
        .iter()
        .flatten()
        .filter(|atom| atom.blocker().is_some());
    for blocker in blockers {
        for (_, build) in chosen.under(blocker.name()) {
            if !compared.charge(blocker.reads(build)) {
                return None;
            }
            if blocker.matches(build) && !exempt(blocker, stated_by, build) {
                return Some(Some(build.cpv()));
            }
        }
    }
    Some(None)
}

/// Records every conflict `blockers`, `groups`, and the root's own, make with
/// the root and with `chosen`.
///
/// `blockers` are the ones the builds being installed state, each with who
/// stated it; they bind against the root and against each other. The root
/// states blockers too, and a build being installed is as blocked by one as by
/// its own: portage will not merge a package an installed one refuses to share
/// the root with. Those are held to `chosen` only, since what the root's own
/// packages say of each other is the state it arrived in rather than something
/// this install did. A weak blocker passes over the package version stating it
/// ([`exempt`]).
///
/// `groups` are the any-of groups holding a blocker that a resolution found
/// matched or settled by an alternative, each with who stated it, and each is
/// matched again against the finished set. The root's packages state such
/// groups too, and one the root alone matches and the root and `chosen`
/// together do not is refused as this install's doing. Either way the
/// conflict names the group whole and the chosen build its blocker counts
/// against.
///
/// Every blocker is held against each candidate under its name, and how many
/// candidates that is, and how many conflicts it finds, is the index's to
/// decide. So the check stops where `compared` reaches a bound or `refusals`
/// has no room left, and the caller reports whichever it was.
pub(super) fn conflicts<C: Candidate>(
    blockers: &[(Atom, Rc<str>)],
    groups: &[(Vec<Vec<Atom>>, Rc<str>)],
    installed: &Installed,
    chosen: &Builds<C>,
    compared: &mut Comparisons,
    refusals: &mut Refusals,
) {
    for (blocker, stated_by) in blockers {
        // Written once the blocker is found to block something, and shared by
        // every conflict it makes.
        let mut written: Option<Rc<str>> = None;
        let mut conflict = |blocks: String, installed: bool| Conflict {
            atom: Rc::clone(written.get_or_insert_with(|| Rc::from(blocker.to_string()))),
            stated_by: Rc::clone(stated_by),
            stated_in_root: false,
            blocks,
            installed,
        };
        for package in installed.under(blocker.name()) {
            if !compared.charge(blocker.reads(package)) {
                return;
            }
            if blocker.matches(package) && !exempt(blocker, stated_by, package) {
                if !refusals.has_room() {
                    return;
                }
                refusals.record_conflict(conflict(package.cpv(), true));
            }
        }
        for (_, build) in chosen.under(blocker.name()) {
            if !compared.charge(blocker.reads(build)) {
                return;
            }
            if blocker.matches(build) && !exempt(blocker, stated_by, build) {
                if !refusals.has_room() {
                    return;
                }
                refusals.record_conflict(conflict(build.cpv(), false));
            }
        }
    }
    for (alternatives, stated_by) in groups {
        match group_matched(alternatives, stated_by, installed, chosen, compared) {
            None => return,
            Some(true) => continue,
            Some(false) => {}
        }
        let Some(blocked) = chosen_blocked(alternatives, stated_by, chosen, compared) else {
            return;
        };
        if let Some(blocks) = blocked {
            if !refusals.has_room() {
                return;
            }
            refusals.record_conflict(Conflict {
                atom: Rc::from(written(alternatives)),
                stated_by: Rc::clone(stated_by),
                stated_in_root: false,
                blocks,
                installed: false,
            });
        }
    }
    let nothing = Builds::<C>::default();
    for package in installed.packages() {
        // Made once the package is found to block something, and shared by
        // every conflict it makes.
        let mut stated_by: Option<Rc<str>> = None;
        let cpv = package.cpv();
        for blocker in package.blockers() {
            let mut written: Option<Rc<str>> = None;
            for (_, build) in chosen.under(blocker.name()) {
                if !compared.charge(blocker.reads(build)) {
                    return;
                }
                if blocker.matches(build) && !exempt(blocker, &cpv, build) {
                    if !refusals.has_room() {
                        return;
                    }
                    refusals.record_conflict(Conflict {
                        atom: Rc::clone(
                            written.get_or_insert_with(|| Rc::from(blocker.to_string())),
                        ),
                        stated_by: Rc::clone(stated_by.get_or_insert_with(|| Rc::from(&*cpv))),
                        stated_in_root: true,
                        blocks: build.cpv(),
                        installed: false,
                    });
                }
            }
        }
        for group in package.guards() {
            // A group the root alone leaves unmatched is the state it arrived
            // in, and not this install's doing.
            match group_matched(group, &cpv, installed, &nothing, compared) {
                None => return,
                Some(false) => continue,
                Some(true) => {}
            }
            match group_matched(group, &cpv, installed, chosen, compared) {
                None => return,
                Some(true) => continue,
                Some(false) => {}
            }
            let Some(blocked) = chosen_blocked(group, &cpv, chosen, compared) else {
                return;
            };
            if let Some(blocks) = blocked {
                if !refusals.has_room() {
                    return;
                }
                refusals.record_conflict(Conflict {
                    atom: Rc::from(written(group)),
                    stated_by: Rc::clone(stated_by.get_or_insert_with(|| Rc::from(&*cpv))),
                    stated_in_root: true,
                    blocks,
                    installed: false,
                });
            }
        }
    }
}
