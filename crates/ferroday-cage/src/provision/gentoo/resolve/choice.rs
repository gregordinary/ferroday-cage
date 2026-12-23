//! Which of the builds an atom admits a resolution takes ([`Choice`]): what the
//! caller prefers, what the root's packages carry, and what the rest of the
//! resolution asks of the build that takes each slot ([`Demands`]).

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use super::super::atom::{Atom, Candidate};
use super::super::index::Record;
use super::super::installed::{Installed, slot_of};
use super::{Comparisons, Preference};

/// What one resolution chooses between builds by.
#[derive(Default)]
pub(super) struct Choice<'a> {
    /// What the caller would rather a build carried.
    prefer: &'a [Preference],
    /// How many of the root's packages carry each USE flag any of them does.
    carried: HashMap<&'a str, usize>,
    /// What earlier passes learned of the build each slot needs.
    demands: Demands,
    /// The builds earlier passes chose and met a refusal by that another build of
    /// the version does not, by `CPV` and build id.
    passed_over: HashSet<(String, u64)>,
}

/// What one pass learned for the next to choose by.
pub(super) enum Lesson {
    /// The build that takes `slot` of the atom's package has to answer `atom`,
    /// which the build `stated_by` names requires.
    Demand {
        slot: String,
        atom: Atom,
        stated_by: Rc<str>,
    },
    /// This build, by `CPV` and build id, meets a refusal another build of its
    /// version does not.
    PassOver(String, u64),
}

/// How good a build is, as [`Choice::rank`] orders it, greater being better.
pub(super) type Rank = (usize, std::cmp::Reverse<usize>, usize, i64, u64);

impl<'a> Choice<'a> {
    /// Chooses by `prefer` and by what the packages of `installed` carry, with
    /// nothing learned yet.
    pub(super) fn new(installed: &'a Installed, prefer: &'a [Preference]) -> Choice<'a> {
        let mut carried = HashMap::new();
        for flag in installed.packages().flat_map(|held| held.use_flags()) {
            *carried.entry(flag).or_default() += 1;
        }
        Choice {
            prefer,
            carried,
            demands: Demands::default(),
            passed_over: HashSet::new(),
        }
    }

    /// Takes in what a pass learned, and answers whether any of it is new.
    ///
    /// Passing over a build takes the atoms it stated out of the resolution, and
    /// what they had installed, so where a pass learned of one, what the slots
    /// need is learned afresh. A build once passed over stays so, which is why
    /// the passes end.
    pub(super) fn learn(&mut self, lessons: Vec<Lesson>) -> bool {
        let mut demands = Vec::new();
        let mut passed_over = false;
        for lesson in lessons {
            match lesson {
                Lesson::Demand {
                    slot,
                    atom,
                    stated_by,
                } => demands.push(Demand {
                    slot,
                    atom,
                    stated_by,
                }),
                Lesson::PassOver(cpv, build) => {
                    passed_over |= self.passed_over.insert((cpv, build));
                }
            }
        }
        if passed_over {
            self.demands = Demands::default();
            return true;
        }
        let mut learned = false;
        for demand in demands {
            learned |= self.demands.learn(demand);
        }
        learned
    }

    /// Whether `atom` is already a demand on `slot` of its package.
    pub(super) fn demands(&self, slot: &str, atom: &Atom) -> bool {
        self.demands.hold(slot, atom)
    }

    /// The demand learned at `at` on the slots of the package `name`: its slot,
    /// and who stated it.
    pub(super) fn demand(&self, name: &str, at: usize) -> Option<(&str, &Rc<str>)> {
        let demand = self.demands.on(name).get(at)?;
        Some((&demand.slot, &demand.stated_by))
    }

    /// Whether an earlier pass found that `build` meets a refusal another build
    /// of its version does not.
    pub(super) fn passes_over(&self, build: &Record) -> bool {
        self.passed_over.contains(&(build.cpv(), build.build_id))
    }

    /// Whether `other` answers every demand on its slot that `build` does, or
    /// `None` where the comparisons reach a bound.
    pub(super) fn answers_as(
        &self,
        other: &Record,
        build: &Record,
        compared: &mut Comparisons,
    ) -> Option<bool> {
        let slot = slot_of(other.slot());
        for demand in self.demands.on(other.name()) {
            if demand.slot != slot {
                continue;
            }
            let reads = demand.atom.reads(build) + demand.atom.reads(other);
            if !compared.charge(reads) {
                return None;
            }
            if demand.atom.matches(build) && !demand.atom.matches(other) {
                return Some(false);
            }
        }
        Some(true)
    }

    /// Those of `admitted` that meet what is demanded of their slots; see
    /// [`Demands::narrow`].
    pub(super) fn narrow<'i>(
        &self,
        name: &str,
        admitted: Vec<&'i Record>,
        compared: &mut Comparisons,
    ) -> Option<Vec<&'i Record>> {
        self.demands.narrow(name, admitted, compared)
    }

    /// How good a build is, greater being better, or `None` where reading its
    /// flags would take `compared` past a bound.
    ///
    /// The keys, in order: how many of the caller's preferences it meets, then
    /// how few USE flags it carries, then how many of the root's packages carry
    /// the flags it does, then how recently it was built, then its build id.
    /// With no preference configured the first key is constant across the
    /// candidates and the rule is the measured default exactly.
    ///
    /// The third settles what the second cannot: the archive builds one version
    /// for each Python it supports, and those builds carry as many flags as
    /// each other.
    ///
    /// The build id is a final key rather than a real preference. Two builds of
    /// one version can share a build time, and a resolution that chose between
    /// them by iteration order would not be the same resolution twice.
    pub(super) fn rank(&self, record: &Record, compared: &mut Comparisons) -> Option<Rank> {
        // Its `USE` is read for its count, for what the root carries of it, and
        // once for every preference.
        let reads = record.use_flags().len();
        if !compared.charge(reads.saturating_mul(self.prefer.len() + 2)) {
            return None;
        }
        let met = self
            .prefer
            .iter()
            .filter(|preference| preference.met_by(record))
            .count();
        let shared = record
            .use_flags()
            .split_ascii_whitespace()
            .filter_map(|flag| self.carried.get(flag))
            .sum();
        Some((
            met,
            std::cmp::Reverse(record.use_count()),
            shared,
            record.build_time,
            record.build_id,
        ))
    }
}

/// What a resolution has learned of the build each slot needs.
///
/// A slot holds one build, and the first atom to ask for a package settles
/// which. Where a later atom needs what that build does not have, the later
/// atom is a demand on the slot: the resolution starts again, and holds every
/// build that would take the slot to it.
#[derive(Default)]
struct Demands {
    /// The demands on each package's slots, in the order they were learned.
    by_name: HashMap<String, Vec<Demand>>,
    /// Every demand held, by its slot and its atom as written.
    known: HashSet<(String, String)>,
}

/// What one atom asks of the build that takes one slot of its package.
struct Demand {
    /// The slot, without a sub-slot.
    slot: String,
    atom: Atom,
    /// The build that requires it, by `CPV`, or the install list.
    stated_by: Rc<str>,
}

impl Demands {
    /// Whether `atom` is already a demand on `slot` of its package.
    fn hold(&self, slot: &str, atom: &Atom) -> bool {
        self.known
            .contains(&(slot.to_string(), atom.text().to_string()))
    }

    /// Adds `demand`, and answers whether it was not one already.
    fn learn(&mut self, demand: Demand) -> bool {
        let known = (demand.slot.clone(), demand.atom.text().to_string());
        if !self.known.insert(known) {
            return false;
        }
        self.by_name
            .entry(demand.atom.name().to_string())
            .or_default()
            .push(demand);
        true
    }

    /// The demands on the slots of the package `name`.
    fn on(&self, name: &str) -> &[Demand] {
        self.by_name.get(name).map_or(&[], Vec::as_slice)
    }

    /// Those of `admitted`, the builds of `name` an atom admits, that also meet
    /// what is demanded of the slots they take, or `None` where the comparisons
    /// reach a bound.
    ///
    /// The demands are met in the order they were learned, and one that would
    /// leave no build is passed over. So where the atoms on a slot contradict
    /// each other, what is refused is the atom that contradicts the ones before
    /// it, and not every atom but the first.
    fn narrow<'i>(
        &self,
        name: &str,
        mut admitted: Vec<&'i Record>,
        compared: &mut Comparisons,
    ) -> Option<Vec<&'i Record>> {
        for demand in self.on(name) {
            let mut meeting = Vec::with_capacity(admitted.len());
            for &record in &admitted {
                if !compared.charge(demand.atom.reads(record)) {
                    return None;
                }
                if slot_of(record.slot()) != demand.slot || demand.atom.matches(record) {
                    meeting.push(record);
                }
            }
            if !meeting.is_empty() {
                admitted = meeting;
            }
        }
        Some(admitted)
    }
}
