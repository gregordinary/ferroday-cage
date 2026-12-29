//! Choosing what to install: which builds answer the caller's atoms, and in
//! what order they merge.
//!
//! The algorithm is deliberately predictable, and its whole value is that a
//! reader can say what it will do:
//!
//! 1. Seed a queue with the caller's atoms.
//! 2. An atom already satisfied — by the root's installed set, or by something
//!    the resolution has already chosen — is done.
//! 3. Otherwise take the index's builds of the atom's package that the atom
//!    admits, keep those at the highest version among them, and rank the rest.
//! 4. Queue the chosen build's `RDEPEND` and `PDEPEND`.
//! 5. An `|| ( ... )` group with a matched alternative is done; otherwise its
//!    first alternative is taken whose every atom is answered, or answered by a
//!    build that takes no slot anything already holds. An alternative is what
//!    the group lists together, so `|| ( a ( b c ) )` takes `b` and `c` both or
//!    neither. A blocker in an alternative is matched where nothing the root
//!    has or the resolution chose matches what it names (PMS 8.2.3), so
//!    `|| ( !a b )` takes `b` where `a` is there. A group holding a blocker is
//!    settled once everything else queued is, so its blockers are judged
//!    against the set as nearly finished as the walk allows.
//! 6. A blocker is checked against the finished set, and a match is a conflict.
//!    That is a blocker a chosen build states against the root or the
//!    resolution, and one a package the root already has states against the
//!    resolution. A weak blocker does not count against the package version
//!    that states it (PMS 8.3.2), and a strong one does. Each group a blocker
//!    helped settle is matched again against the finished set, and so is each
//!    group holding a blocker that a package in the root states and the root
//!    alone matches, and one this resolution leaves unmatched is a conflict.
//! 7. An atom nothing answers is unsatisfiable, and the refusal says which of
//!    the name, the version, the slot or a USE flag was the wall.
//! 8. Where a step refused something, what it teaches is kept and the walk is
//!    made again, until a pass refuses nothing or teaches nothing.
//!
//! # Which build, and why it decides the outcome
//!
//! The archive publishes a version more than once — 3,388 of them, up to
//! thirty-six times — and the builds differ in the USE flags they were
//! compiled with, and so in what they depend on. Choosing among them is
//! therefore not a tie-break. Measured over four hundred sampled package names
//! against an `amd64-openrc` stage3:
//!
//! | Rule | Resolves cleanly | Unsatisfiable atoms | Blockers | Occupied slots | p90 closure |
//! | --- | --- | --- | --- | --- | --- |
//! | newest build time | 270/400 | 239 | 56 | 161 | 165 |
//! | fewest dependencies | 295/400 | 139 | 103 | 112 | 80 |
//! | fewest USE flags | 322/400 | 53 | 78 | 103 | 75 |
//!
//! Fewest USE flags resolves the most, through the smallest closures. Portage
//! makes the same choice from a profile's computed USE; this layer has no
//! profile, so it needs a rule of its own, and the rule is the one the numbers
//! chose.
//!
//! Builds that carry as many flags as each other are told apart by the root:
//! the one whose flags more of the root's packages carry is taken, and the
//! newest of those. The archive builds one version for each Python it supports,
//! and this is what takes the build for the Python the root has.
//!
//! # A preference reorders; it cannot refuse
//!
//! A caller who needs a flag states it in the atom, where it is a constraint:
//! `dev-vcs/git[keyring]` removes every build without the flag, and if none is
//! left the atom is unsatisfiable and says so. A caller who has a taste states
//! it as a preference, which sorts the candidates and removes none, so an atom
//! some build answers stays answerable. What a broad preference costs is a
//! larger closure, which meets more of the archive's own conflicts: preferring
//! `X`, `gtk`, `qt6` and `systemd` together takes the same four hundred names
//! from 322 clean resolutions to 266.
//!
//! # What a refusal teaches
//!
//! The first atom to ask for a package settles which build takes its slot,
//! before anything else that needs the package is known. `x11-libs/cairo` is
//! asked for by one package that is content with any build and later by GTK,
//! which needs `X`. So a refusal is read for what the next pass has to know:
//!
//! - An atom refused because another choice held its slot is a *demand* on the
//!   slot: the next pass takes a build that answers it as well.
//! - Where no build answers it beside the slot's other demands, or the root
//!   holds the slot, or nothing published answers the atom, the build to change
//!   is one that made the requirement. It is *passed over* where another build
//!   of its version does not meet that refusal, and only there.
//!
//! What is taught is only ever a choice between builds the atoms admit. A
//! version is chosen as it always is, but for a demand no build of the highest
//! one answers, and a request the root or the archive cannot answer is refused
//! as it would be in one pass. A request the first pass resolves is that pass's
//! answer. Over every package name the archive publishes, one request at a time,
//! this resolves 6,075 of 7,322, where one pass resolves 4,972 by the flag count
//! and build time alone.
//!
//! Where no pass resolves cleanly, what is reported is the pass that refused
//! least. Most of what is left is a desktop stack asked for in a root built
//! against the other init system, a slot the root holds with a build the atom
//! does not admit, or a package the archive does not publish. A blocker teaches
//! nothing: it is reported, and no other build is tried to avoid it.
//!
//! An any-of group passes over an alternative whose build would take an occupied
//! slot within a pass, since the group offers the choice.
//!
//! # What an index can make it spend
//!
//! Nothing signs the index, so a resolution is bounded in the work it does as
//! well as in what it chooses. It takes at most [`MAX_CLOSURE`] builds, reads
//! at most [`MAX_DEPENDENCIES`] atoms from them, and holds atoms against at
//! most [`MAX_COMPARISONS`] candidates, reading at most
//! [`MAX_COMPARED_BYTES`] of them to do it. It records at most
//! [`MAX_REFUSALS`] refusals. Each is far past what resolving the whole
//! archive takes, and reaching one stops the resolution where it stands. What
//! the index offers for an atom is worked out once per spelling in a pass, so a
//! dependency the archive's builds repeat is paid for once.
//!
//! The atoms and the comparisons are one budget for every pass together, so
//! making more of them costs no more than one could. A pass that would exhaust
//! it is given up, and the answer is one of those before it.
//!
//! The comparisons are bounded in what each one reads, and not only in their
//! number, because the index decides that too. The fields of a record are held
//! to lengths as they are read (see [`index`](super::index)), and an atom to a
//! `CPV`'s length and to 64 USE dependencies (see [`atom`]), so one comparison
//! with a record reads at most about two MiB: a USE dependency is answered by
//! scanning the candidate's flag lists. That is far from what a real one reads,
//! so each comparison is also charged what it reads before it is made, and the
//! one that would take the resolution past [`MAX_COMPARED_BYTES`] is not made.
//! The same field lengths bound what a refusal copies out of a record.

mod blockers;
mod choice;
mod order;
mod refusal;
mod replay;

pub(super) use refusal::Refusals;
pub(super) use replay::{Arriving, admit, missing};

use std::cell::OnceCell;
use std::collections::HashMap;
use std::rc::Rc;

use super::atom::{self, Atom, Candidate, Dependency, Unmet};
use super::index::{Index, Record};
use super::installed::{Installed, InstalledPackage, slot_of};
use super::version;
use blockers::{alternative_matched, conflicts, matching};
use choice::{Choice, Lesson, Rank};
use order::order;
use refusal::{Bound, Occupied, Unsatisfied};

/// A USE flag the caller would rather a build carried, or rather it did not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Preference {
    /// The flag's name.
    flag: String,
    /// Whether the caller prefers it on or off.
    wanted: bool,
}

impl Preference {
    /// Reads one preference, `flag` or `-flag`.
    ///
    /// # Errors
    ///
    /// Returns the reason where the text does not name a flag.
    pub(super) fn parse(text: &str) -> Result<Preference, String> {
        let (wanted, flag) = match text.strip_prefix('-') {
            Some(flag) => (false, flag),
            None => (true, text),
        };
        // The atom grammar's own rule, not a second one: a preference naming a
        // flag an atom could not name would silently never be met.
        if !atom::is_flag(flag) {
            return Err(format!("{text:?} does not name a USE flag"));
        }
        Ok(Preference {
            flag: flag.to_string(),
            wanted,
        })
    }

    /// Whether `record` is the way this preference would have it.
    fn met_by(&self, record: &Record) -> bool {
        record.has_use(&self.flag) == self.wanted
    }
}

/// What a resolution produced.
pub(super) struct Resolved {
    /// The chosen builds, in the order they merge.
    pub packages: Vec<Record>,
    /// Every runtime-dependency cycle the order broke, each naming the
    /// packages that form it, in name order.
    pub cycles: Vec<Vec<String>>,
}

/// One atom waiting to be resolved, and who asked for it.
struct Pending {
    dependency: Dependency,
    /// Who asked for it, shared by every dependency one build states.
    required_by: Rc<str>,
    /// The chosen build whose merge this dependency orders, where it orders
    /// one: a plain atom or an any-of group of that build's `RDEPEND`, which
    /// orders it after whatever answers the atom, or the group's alternative.
    ///
    /// `None` for the caller's own atoms and for a `PDEPEND`.
    orders: Option<usize>,
    /// Whether it was held back until the rest of the queue was settled, which
    /// an any-of group holding a blocker is, once.
    held_back: bool,
}

/// The most builds one resolution chooses before it refuses the index it is
/// resolving against.
///
/// A closure holds at most one build in each slot of each package, and the
/// archive publishes about seven and a half thousand package slots in all
/// (7,484 when this was measured), so a resolution reaching this has chosen
/// more than twice the whole archive. A real closure is far smaller: over the
/// four hundred sampled package names above, the p90 is 75.
///
/// What it bounds is what an index nothing signs can make a run spend before
/// any signature is consulted: a package cache directory created for every
/// chosen build, a download scheduled for each, and a plan and an install
/// order holding them all.
const MAX_CLOSURE: usize = 16_384;

/// The most dependency atoms the builds one resolution chooses may state
/// between them, over all its passes.
///
/// The closure bound counts builds, and a build's dependency classes are what
/// it costs once chosen: each atom is queued to be settled and may be refused,
/// and a parsed atom is several times the four bytes `a/b ` takes to write
/// one. Asking for every package name the live index publishes at once, over
/// an empty root, reads 35,005 in one pass and 140,361 in all of them. The index
/// states 118,296 across all of its builds, and this is more than twice that.
const MAX_DEPENDENCIES: usize = 256 * 1024;

/// The most candidates one resolution holds atoms against.
///
/// Every question asked of an atom is asked of the builds published, chosen or
/// installed under its name, and the index decides how many there are: one
/// name can carry as many builds as the index has room for, and as many slots
/// as the closure. An atom nothing answers is not bounded by the closure, so
/// an index publishing many builds of one name, and many distinct atoms naming
/// it, would cost their product. Counting each candidate bounds how many
/// comparisons that shape can make, and [`MAX_COMPARED_BYTES`] what they read.
/// Two versions compared to choose between builds, a build ranked among those
/// of its version, and a slot compared to find what holds one count as
/// comparisons too.
///
/// Asking for every package name the live index publishes at once, over an
/// empty root, makes 381,269 comparisons. This is eleven times that, and a
/// fraction of a second of comparing versions.
const MAX_COMPARISONS: usize = 4 * 1024 * 1024;

/// The most bytes the comparisons of one resolution may read.
///
/// What one comparison reads is [`Atom::reads`]: the two versions, the slot,
/// and for every USE dependency the candidate's two flag lists. Those are
/// bounded, but by lengths far past what the archive publishes, so one
/// comparison an index shapes can read thousands of times what a real one
/// does: up to two MiB, against the 101 bytes the live index's comparisons
/// average. Each is charged what it reads before it is made, so a resolution
/// reaching this has read no more than this, and the comparison that would
/// have taken it past is the one not made.
///
/// Asking for every package name the live index publishes at once, over an
/// empty root, reads 38,361,578 bytes. This is three and a half times that, and a
/// few seconds of the costliest bytes there are to read: the dependency classes
/// of the builds a refusal could be avoided by, each parsed into its atoms.
/// Versions as long as a `CPV` allows, read again for every comparison, take
/// about a third as long.
const MAX_COMPARED_BYTES: usize = 128 * 1024 * 1024;

/// The most refusals one resolution records.
///
/// Every refusal is recorded and reported rather than only the first, which is
/// what a caller fixing an install list wants. A refusal costs what it names:
/// the atom, the build and the slot, copies of what a record states, each held
/// to a length. And how many there are is the index's to decide. One build can
/// state thousands of atoms nothing answers, and every blocker the chosen
/// builds state is held against every build chosen under its name, so their
/// conflicts grow with the product of the two. A resolution that meets more
/// than this stops where it stands, and reports these.
///
/// Asking for every package name the live index publishes at once, over an
/// empty root, meets 1,141. This is over fourteen times that.
const MAX_REFUSALS: usize = 16 * 1024;

/// The most text the refusals one resolution records may name, in bytes.
///
/// [`MAX_REFUSALS`] bounds how many there are, and what each names is held to
/// a length, but the product is still the index's to decide: every build a
/// blocker matches is a conflict that names the blocker again, and an atom may
/// run to the length of the class it is written in. A refusal is reported in
/// one sentence, and to an observer one event apiece, so this is what bounds
/// both. A refusal commonly names a few hundred bytes, and this is room for
/// more than ten thousand of those.
const MAX_REFUSAL_TEXT: usize = 4 * 1024 * 1024;

/// Resolves `wanted` against `index` and what `installed` already holds.
///
/// Reports every refusal rather than stopping at the first: a caller fixing an
/// install list wants the whole list of what the archive cannot give them, and
/// an atom nothing answers only stops the branch below it. The one exception is
/// a [`Bound`] reached, which stops the resolution where it stands.
pub(super) fn resolve(
    index: &Index,
    installed: &Installed,
    wanted: &[Atom],
    prefer: &[Preference],
) -> (Resolved, Refusals) {
    let run = settle(index, installed, wanted, prefer);
    let (packages, cycles) = order(run.chosen.all, run.needs);
    (Resolved { packages, cycles }, run.refusals)
}

/// Everything [`resolve`] does but order what it chose: makes passes over
/// `wanted` until one refuses nothing, or learns nothing the ones before it had
/// not.
///
/// What a pass learns from a refusal, the next chooses by; see [`Lesson`]. It is
/// drawn from the builds and the atoms the index states and each is learned once
/// between one build passed over and the next, so the passes end. They spend one
/// budget of comparisons and stated atoms between them, and one that would
/// exhaust it, or that reaches any other [`Bound`], is given up.
///
/// Where no pass resolves cleanly, the answer is the one that refused least, and
/// the earliest of those, whose choices are the nearest to the ones the ranking
/// alone would make.
fn settle<'a>(
    index: &'a Index,
    installed: &'a Installed,
    wanted: &[Atom],
    prefer: &'a [Preference],
) -> Resolution<'a> {
    let choice = Choice::new(installed, prefer);
    let mut best = pass(index, installed, wanted, choice, Comparisons::bounded(), 0);
    let mut learned = best.learn();
    let mut choice = std::mem::take(&mut best.choice);
    let (mut compared, mut stated) = (best.compared, best.stated);
    while best.refusals.exceeded.is_none() && choice.learn(learned) {
        let mut next = pass(index, installed, wanted, choice, compared, stated);
        if next.refusals.exceeded.is_some() {
            break;
        }
        learned = next.learn();
        choice = std::mem::take(&mut next.choice);
        (compared, stated) = (next.compared, next.stated);
        if next.refusals.count() < best.refusals.count() {
            best = next;
        }
    }
    best
}

/// One pass over `wanted`: settles every dependency, choosing builds by
/// `choice`, and holds every blocker met to what was chosen.
///
/// `compared` and `stated` are what the passes before it spent.
fn pass<'a>(
    index: &'a Index,
    installed: &'a Installed,
    wanted: &[Atom],
    choice: Choice<'a>,
    compared: Comparisons,
    stated: usize,
) -> Resolution<'a> {
    let caller: Rc<str> = Rc::from("the install list");
    let mut run = Resolution {
        index,
        installed,
        choice,
        queue: wanted
            .iter()
            .map(|atom| Pending {
                dependency: Dependency::One(atom.clone()),
                required_by: Rc::clone(&caller),
                orders: None,
                held_back: false,
            })
            .collect(),
        held_back: Vec::new(),
        chosen: Builds::default(),
        chosen_for: Vec::new(),
        needs: Vec::new(),
        blockers: Vec::new(),
        guarded: Vec::new(),
        offers: HashMap::new(),
        stated,
        compared,
        refusals: Refusals::default(),
        refused: Vec::new(),
    };
    // Reversed so the queue pops in the order the caller wrote them, which is
    // what makes a resolution reproducible from an install list rather than
    // from a set.
    run.queue.reverse();

    while !run.stopped() {
        let Some(pending) = run.queue.pop() else {
            if run.held_back.is_empty() {
                break;
            }
            // Settled in the order they were met, as the queue pops from its
            // end.
            let held_back = std::mem::take(&mut run.held_back);
            run.queue.extend(held_back.into_iter().rev());
            continue;
        };
        let hold = !pending.held_back
            && matches!(&pending.dependency, Dependency::AnyOf(alternatives) if guards(alternatives));
        if hold {
            run.held_back.push(Pending {
                held_back: true,
                ..pending
            });
            continue;
        }
        match &pending.dependency {
            Dependency::One(atom) => run.require(atom, &pending.required_by, pending.orders),
            Dependency::AnyOf(alternatives) => {
                run.any_of(alternatives, &pending.required_by, pending.orders);
            }
        }
    }

    if !run.stopped() {
        conflicts(
            &run.blockers,
            &run.guarded,
            installed,
            &run.chosen,
            &mut run.compared,
            &mut run.refusals,
        );
        run.stopped();
    }
    run
}

/// Whether an any-of group's `alternatives` hold a blocker among several
/// alternatives, which makes the group one installing more can unmatch.
///
/// A group of one alternative asks for exactly that alternative's atoms, so a
/// blocker there binds as a plain one does.
fn guards(alternatives: &[Vec<Atom>]) -> bool {
    alternatives.len() > 1
        && alternatives
            .iter()
            .flatten()
            .any(|atom| atom.blocker().is_some())
}

/// One pass of a resolution part way through.
struct Resolution<'a> {
    index: &'a Index,
    installed: &'a Installed,
    /// What it chooses between builds by.
    choice: Choice<'a>,
    /// The dependencies still to settle, popped from the end.
    queue: Vec<Pending>,
    /// The any-of groups holding a blocker, held back until the queue is
    /// otherwise empty, in the order they were met.
    held_back: Vec<Pending>,
    /// The builds chosen so far, in the order they were chosen.
    chosen: Builds<Record>,
    /// `chosen_for[i]`: who stated the atom `chosen[i]` was chosen to answer.
    chosen_for: Vec<Rc<str>>,
    /// `needs[i]`: the chosen builds `chosen[i]` merges after, which are the
    /// ones that answered its runtime atoms.
    ///
    /// Recorded as each atom is answered rather than worked out again from the
    /// atoms afterwards. The resolution has already said which build answers
    /// an atom, and an order that asked again of every build the atom admits
    /// would hold an edge for each pair of them: a set that grows with the
    /// square of the closure, for an index that publishes many builds an atom
    /// admits.
    needs: Vec<Vec<usize>>,
    /// Every blocker met, and who stated it.
    ///
    /// Collected and checked at the end rather than as they arrive: a blocker
    /// met early would pass against a set the resolution had not finished
    /// choosing, and the package it refuses may be chosen later.
    blockers: Vec<(Atom, Rc<str>)>,
    /// Every any-of group holding a blocker that the walk found matched or
    /// settled by choosing an alternative, and who stated it.
    ///
    /// Matched again against the finished set, for the reason
    /// [`blockers`](Self::blockers) are checked at the end: a choice made
    /// after the group was settled can install what one of its blockers
    /// names.
    guarded: Vec<(Vec<Vec<Atom>>, Rc<str>)>,
    /// What the index offers for each atom asked of it, by the atom as written.
    ///
    /// An offer depends on nothing the pass changes as it goes, only on the
    /// index and the [`Choice`], so it is worked out once per spelling.
    /// The archive's dependencies repeat: thousands of builds state
    /// `dev-libs/glib:2`.
    offers: HashMap<String, Offer<'a>>,
    /// How many dependency atoms the builds chosen so far state, in this pass
    /// and the ones before it.
    stated: usize,
    /// How many candidates atoms have been held against so far, in this pass
    /// and the ones before it.
    compared: Comparisons,
    refusals: Refusals,
    /// What was refused for want of an answer or of a free slot, for the pass to
    /// be [learned](Self::learn) from once it is finished.
    refused: Vec<Refused>,
}

/// What the index offers for one atom.
#[derive(Clone, Copy)]
enum Offer<'a> {
    /// The build to install.
    Build(&'a Record),
    /// No build it publishes under the name answers the atom, and the one
    /// that got furthest failed here.
    Unmet(Unmet),
    /// It publishes nothing under the name.
    Unpublished,
}

/// How many comparisons a resolution has made and what they read, and how
/// many and how much they may.
#[derive(Clone, Copy)]
struct Comparisons {
    /// How many comparisons have been charged.
    made: usize,
    /// How many bytes they read, as [`Atom::reads`] counts them.
    read: usize,
    /// The most comparisons, past which the next is not made.
    most: usize,
    /// The most bytes, past which the next comparison is not made.
    most_read: usize,
}

impl Comparisons {
    /// None made, and at most [`MAX_COMPARISONS`] comparisons reading at most
    /// [`MAX_COMPARED_BYTES`] between them to make.
    fn bounded() -> Comparisons {
        Comparisons::up_to(MAX_COMPARISONS, MAX_COMPARED_BYTES)
    }

    /// None made, and at most `most` comparisons reading at most `most_read`
    /// bytes between them to make.
    fn up_to(most: usize, most_read: usize) -> Comparisons {
        Comparisons {
            made: 0,
            read: 0,
            most,
            most_read,
        }
    }

    /// Charges one comparison reading `bytes`, and answers whether the bounds
    /// allow it to be made.
    ///
    /// Charged before the comparison rather than after, so one the bounds
    /// refuse is never made: a comparison an index makes expensive costs its
    /// charge and nothing more.
    #[must_use]
    fn charge(&mut self, bytes: usize) -> bool {
        self.made = self.made.saturating_add(1);
        self.read = self.read.saturating_add(bytes);
        !self.spent()
    }

    /// Whether the comparisons charged have passed a bound.
    fn spent(&self) -> bool {
        self.exceeded().is_some()
    }

    /// The bound the comparisons charged have passed, where they have.
    fn exceeded(&self) -> Option<Bound> {
        if self.made > self.most {
            Some(Bound::Comparisons)
        } else if self.read > self.most_read {
            Some(Bound::ComparedBytes)
        } else {
            None
        }
    }
}

/// One atom a pass refused, as [`Resolution::learn`] reads it.
struct Refused {
    atom: Atom,
    /// The slot the build that would have answered it takes, where another the
    /// pass chose holds it. `None` where the root holds it, or nothing published
    /// answers the atom.
    slot: Option<String>,
    /// Who asked for it.
    required_by: Rc<str>,
}

/// Where one atom stands against a resolution so far.
enum Answer<'a> {
    /// Answered already: by the root, or by the chosen build at this index.
    Held(Option<usize>),
    /// Answered by this build the index publishes, which takes no slot
    /// anything already holds.
    Free(&'a Record),
    /// The build the index would answer it with takes a slot something already
    /// holds: the build, what holds the slot as a refusal names it, and whether
    /// that is in the root.
    Taken(&'a Record, String, bool),
    /// Nothing the index publishes answers it.
    Unmet,
    /// The comparisons reached a bound before an answer was found, so the
    /// resolution stops here and the atom is neither answered nor refused.
    Stopped,
}

impl<'a> Resolution<'a> {
    /// Whether the resolution has reached a [`Bound`].
    ///
    /// The comparisons are charged wherever an atom meets a candidate, so
    /// their two bounds are noticed here; the others are recorded where they
    /// are reached.
    fn stopped(&mut self) -> bool {
        if self.refusals.exceeded.is_none() {
            self.refusals.exceeded = self.compared.exceeded();
        }
        self.refusals.exceeded.is_some()
    }

    /// What already answers `atom`: the root (`Some(None)`), the chosen build
    /// at an index, or nothing.
    ///
    /// The root first, which is the whole reason resolution here starts from a
    /// populated root.
    ///
    /// Where the comparisons reach a bound part way, this answers nothing, and
    /// the caller, which asks [`stopped`](Self::stopped) before it acts on an
    /// answer, stops.
    fn held(&mut self, atom: &Atom) -> Option<Option<usize>> {
        for package in self.installed.under(atom.name()) {
            if !self.compared.charge(atom.reads(package)) {
                return None;
            }
            if atom.matches(package) {
                return Some(None);
            }
        }
        for (at, build) in self.chosen.under(atom.name()) {
            if !self.compared.charge(atom.reads(build)) {
                return None;
            }
            if atom.matches(build) {
                return Some(Some(at));
            }
        }
        None
    }

    /// What the index offers for `atom`, worked out once per spelling, or
    /// `None` where the comparisons reached a bound before it was.
    ///
    /// An offer cut short is not kept, so nothing later reads one as the
    /// index's answer.
    fn offer(&mut self, atom: &Atom) -> Option<Offer<'a>> {
        if let Some(offer) = self.offers.get(atom.text()) {
            return Some(*offer);
        }
        let offer = offer(self.index, atom, &self.choice, &mut self.compared)?;
        self.offers.insert(atom.text().to_string(), offer);
        Some(offer)
    }

    /// Where `atom` stands: answered, answerable, or not.
    ///
    /// One instance per slot is the invariant portage's own database keeps, so
    /// a build sharing a slot with anything already chosen or installed is not
    /// an answer: the atom is answered by neither -- [`held`](Self::held) asked
    /// that first -- so the two would be two versions of one package in one
    /// slot. Merging both would lay two images down with the second overwriting
    /// the first's shared paths, and leave a `/var/db/pkg` portage reads as a
    /// conflict.
    ///
    /// The root holds a slot as firmly as the resolution does. A merge
    /// registers its entry beside what is already there and unmerges nothing,
    /// so a same-slot upgrade over a stage3 is the same defect reached from the
    /// other side: the caller's answer is a root whose version the atom admits,
    /// not a second copy of the package.
    fn answer(&mut self, atom: &Atom) -> Answer<'a> {
        if let Some(at) = self.held(atom) {
            return Answer::Held(at);
        }
        if self.stopped() {
            return Answer::Stopped;
        }
        let record = match self.offer(atom) {
            Some(Offer::Build(record)) => record,
            Some(Offer::Unmet(_) | Offer::Unpublished) => return Answer::Unmet,
            None => return Answer::Stopped,
        };
        let held = occupant(record, &self.chosen, self.installed, &mut self.compared);
        if self.stopped() {
            return Answer::Stopped;
        }
        match held {
            Some((held, installed)) => Answer::Taken(record, held, installed),
            None => Answer::Free(record),
        }
    }

    /// Settles one plain atom `required_by` asked for: records it as a blocker,
    /// or answers it, choosing a build where nothing chosen or installed
    /// already does.
    ///
    /// `orders` is the chosen build that merges after whatever answers it,
    /// where the atom is one of that build's runtime dependencies.
    ///
    /// A collision with a build this pass chose is learned from, so the next
    /// pass can choose a build that answers both. It is refused all the same,
    /// since where no build does, no pass follows.
    fn require(&mut self, atom: &Atom, required_by: &Rc<str>, orders: Option<usize>) {
        if atom.blocker().is_some() {
            self.blockers.push((atom.clone(), Rc::clone(required_by)));
            return;
        }
        match self.answer(atom) {
            Answer::Held(at) => self.order_after(orders, at),
            Answer::Free(record) => {
                let at = self.choose(record, required_by);
                self.order_after(orders, at);
            }
            Answer::Taken(record, held, installed) => {
                self.refuse(atom, (!installed).then_some(record), required_by);
                self.refuse_occupied(record, held, installed, atom.to_string(), required_by);
            }
            Answer::Unmet => {
                self.refuse(atom, None, required_by);
                if self.refusals.has_room() {
                    let reason = self.wall(&[atom]);
                    self.refusals.record_unsatisfied(Unsatisfied {
                        atom: atom.to_string(),
                        required_by: Rc::clone(required_by),
                        reason,
                    });
                }
            }
            Answer::Stopped => {}
        }
    }

    /// Settles an any-of group `required_by` asked for.
    ///
    /// A group of one alternative asks for exactly that alternative's atoms,
    /// blockers included, which is the plain-atom case. In a group of several,
    /// an alternative is matched where every atom in it that names something
    /// to install is answered and every blocker in it matches nothing the root
    /// has or the resolution chose (PMS 8.2.3).
    ///
    /// A group with a matched alternative is done. Otherwise its first
    /// alternative is taken whose every atom is answered or answerable without
    /// taking an occupied slot, and whose every blocker matches nothing: an
    /// alternative that would collide, or that blocks what is there, is passed
    /// over for the next, which is a choice the group offers rather than
    /// backtracking. A group holding a blocker that is settled either way is
    /// kept, to be matched again once the resolution is finished.
    ///
    /// `required_by` is the `CPV` of the build stating the group, since only a
    /// chosen build's dependencies are any-of groups, and a weak blocker does
    /// not count against it. `orders` is that build where the group is one of
    /// its runtime dependencies: it merges after the chosen builds that answer
    /// the alternative the group is settled by, as after a plain atom's.
    ///
    /// A group can be as long as a dependency class, so the resolution's
    /// bounds are consulted atom by atom rather than only between groups.
    fn any_of(&mut self, alternatives: &[Vec<Atom>], required_by: &Rc<str>, orders: Option<usize>) {
        if let [only] = alternatives {
            for atom in only {
                if self.stopped() {
                    return;
                }
                self.require(atom, required_by, orders);
            }
            return;
        }
        let installs = |atom: &&Atom| atom.blocker().is_none();
        for together in alternatives {
            let matched = alternative_matched(
                together,
                required_by,
                self.installed,
                &self.chosen,
                &mut self.compared,
            );
            match matched {
                None => {
                    self.stopped();
                    return;
                }
                Some(true) => {
                    for atom in together.iter().filter(installs) {
                        let answered = self.held(atom);
                        if self.stopped() {
                            return;
                        }
                        self.order_after(orders, answered.flatten());
                    }
                    self.keep_guarded(alternatives, required_by);
                    return;
                }
                Some(false) => {}
            }
        }
        let mut taken = None;
        let mut collided = None;
        let mut unmet = Vec::new();
        for together in alternatives {
            let mut answerable = true;
            for atom in together {
                if self.stopped() {
                    return;
                }
                if atom.blocker().is_some() {
                    let found = matching(
                        atom,
                        required_by,
                        self.installed,
                        &self.chosen,
                        &mut self.compared,
                    );
                    match found {
                        None => {
                            self.stopped();
                            return;
                        }
                        Some(Some(_)) => answerable = false,
                        Some(None) => {}
                    }
                    continue;
                }
                match self.answer(atom) {
                    Answer::Held(_) | Answer::Free(_) => {}
                    Answer::Taken(record, held, installed) => {
                        answerable = false;
                        let known = installed || self.choice.demands(slot_of(record.slot()), atom);
                        if collided.is_none_or(|(_, _, _, held)| held && !known) {
                            collided = Some((record, atom, installed, known));
                        }
                        taken.get_or_insert((record, held, installed));
                    }
                    Answer::Unmet => {
                        answerable = false;
                        unmet.push(atom);
                    }
                    Answer::Stopped => return,
                }
            }
            if answerable {
                for atom in together.iter().filter(installs) {
                    self.require(atom, required_by, orders);
                }
                self.keep_guarded(alternatives, required_by);
                return;
            }
        }
        // Nothing answers the group. A build that was there and collided is
        // the wall a caller can act on, so it is reported over the atoms
        // nothing publishes, and those over the blockers whose packages are
        // there.
        //
        // One atom is learned from at a time, the first the pass did not
        // already know of: the group needs one alternative, and a demand for
        // each would hold the slots to more than it asks.
        let refused = collided
            .map(|(record, atom, installed, _)| (atom, (!installed).then_some(record)))
            .or_else(|| unmet.first().map(|atom| (*atom, None)));
        if let Some((atom, taken)) = refused {
            self.refuse(atom, taken, required_by);
        }
        let written = written(alternatives);
        match taken {
            Some((record, held, installed)) => {
                self.refuse_occupied(record, held, installed, written, required_by);
            }
            None => {
                if self.refusals.has_room() {
                    let reason = match unmet.is_empty() {
                        true => "in the root or in this resolution answers it".to_string(),
                        false => self.wall(&unmet),
                    };
                    self.refusals.record_unsatisfied(Unsatisfied {
                        atom: written,
                        required_by: Rc::clone(required_by),
                        reason,
                    });
                }
            }
        }
    }

    /// Keeps a settled any-of group to be matched again once the resolution is
    /// finished, where it holds a blocker installing more can unmatch.
    fn keep_guarded(&mut self, alternatives: &[Vec<Atom>], required_by: &Rc<str>) {
        if guards(alternatives) {
            self.guarded
                .push((alternatives.to_vec(), Rc::clone(required_by)));
        }
    }

    /// Chooses `record`, queueing its own dependencies, and returns where it
    /// sits, or `None` where that would take the resolution past
    /// [`MAX_CLOSURE`] or [`MAX_DEPENDENCIES`].
    ///
    /// The build's dependency classes are parsed here, for the builds chosen
    /// and no others, and each dependency is queued once and settled once.
    fn choose(&mut self, record: &Record, chosen_for: &Rc<str>) -> Option<usize> {
        if self.chosen.all.len() >= MAX_CLOSURE {
            self.refusals.exceeded = Some(Bound::Closure);
            return None;
        }
        let runtime = record.runtime();
        let post_merge = record.post_merge();
        self.stated += runtime
            .iter()
            .chain(&post_merge)
            .map(Dependency::atoms)
            .sum::<usize>();
        if self.stated > MAX_DEPENDENCIES {
            self.refusals.exceeded = Some(Bound::Dependencies);
            return None;
        }
        let required_by: Rc<str> = Rc::from(record.cpv());
        let at = self.chosen.push(record.clone());
        self.chosen_for.push(Rc::clone(chosen_for));
        self.needs.push(Vec::new());
        for dependency in runtime {
            self.queue.push(Pending {
                dependency,
                required_by: Rc::clone(&required_by),
                orders: Some(at),
                held_back: false,
            });
        }
        for dependency in post_merge {
            self.queue.push(Pending {
                dependency,
                required_by: Rc::clone(&required_by),
                orders: None,
                held_back: false,
            });
        }
        Some(at)
    }

    /// What stopped `alternatives`, in the sentence "no build ...".
    ///
    /// The four walls are separated because they call for different answers: a
    /// name the archive does not publish is a package to install another way,
    /// a flag no build carries is a build nobody produced, and a slot or a
    /// version is a request the archive has moved past.
    ///
    /// A name the binhost publishes in no version is named with what the root
    /// has of it, where the root has anything. That is the measured case rather
    /// than an edge: the stage3 ships packages the binhost publishes in no
    /// version at all, so an atom on one of them walls on the archive's silence
    /// *and* on the version the root happens to hold, and the second is the
    /// half a caller can act on.
    ///
    /// Each atom's wall is the one its [`offer`](Self::offer) found, so a wall
    /// costs no pass over the index of its own.
    fn wall(&mut self, alternatives: &[&Atom]) -> String {
        let mut furthest: Option<Unmet> = None;
        let mut unpublished = Vec::new();
        for atom in alternatives {
            // Each was answered already, so each offer is one worked out and
            // kept, and asking again compares nothing.
            match self.offer(atom) {
                Some(Offer::Unmet(unmet)) => {
                    if furthest.is_none_or(|held| unmet.ordinal() > held.ordinal()) {
                        furthest = Some(unmet);
                    }
                }
                Some(Offer::Unpublished) => {
                    unpublished.push(unserved(self.installed, atom.name()));
                }
                // Not an atom nothing answers, so not one with a wall.
                Some(Offer::Build(_)) | None => {}
            }
        }
        match furthest {
            Some(unmet) => format!("published for it {}", unmet.describe()),
            None => format!(
                "of {} is published by this binhost at all",
                unpublished.join(" or "),
            ),
        }
    }

    /// Records that the chosen build `dependent` merges after the chosen build
    /// `needed`, where both are chosen builds and they are not one build.
    fn order_after(&mut self, dependent: Option<usize>, needed: Option<usize>) {
        if let (Some(dependent), Some(needed)) = (dependent, needed)
            && dependent != needed
        {
            self.needs[dependent].push(needed);
        }
    }

    /// Keeps `atom`, which `required_by` asked for and nothing could answer, to
    /// be learned from. `taken` is the build that would have, where another this
    /// pass chose holds its slot.
    ///
    /// Only where the refusal is recorded too, so what is kept is bounded as the
    /// refusals are.
    fn refuse(&mut self, atom: &Atom, taken: Option<&Record>, required_by: &Rc<str>) {
        if self.refusals.has_room() {
            self.refused.push(Refused {
                atom: atom.clone(),
                slot: taken.map(|record| slot_of(record.slot()).to_string()),
                required_by: Rc::clone(required_by),
            });
        }
    }

    /// What the next pass is to choose by, from what this one refused.
    ///
    /// An atom refused because another build this pass chose holds the slot is a
    /// demand on whatever is chosen for it. One that was a demand already
    /// contradicts what else is asked of the slot, and what is left to choose is
    /// a build on either side: the one that requires the atom, or one whose own
    /// requirement of the slot rules the atom out. And where the root holds the
    /// slot, or nothing published answers the atom, only another build of what
    /// requires it can do without it.
    ///
    /// Read from the finished pass, since either side of a contradiction may be
    /// chosen after the atom is refused. It is charged to the same comparisons,
    /// and where they run out it learns no more: the pass itself was finished
    /// within them, so that is no refusal of its own.
    fn learn(&mut self) -> Vec<Lesson> {
        let exceeded = self.refusals.exceeded;
        let mut lessons = Vec::new();
        for refused in std::mem::take(&mut self.refused) {
            if self.compared.spent() {
                break;
            }
            match &refused.slot {
                Some(slot) if !self.choice.demands(slot, &refused.atom) => {
                    lessons.push(Lesson::Demand {
                        slot: slot.clone(),
                        atom: refused.atom,
                        stated_by: refused.required_by,
                    });
                }
                _ => lessons.extend(self.way_around(&refused)),
            }
        }
        self.refusals.exceeded = exceeded;
        lessons
    }

    /// The build to pass over so that `refused` is not met again, where there is
    /// one: the one that requires the atom, or one that requires something else
    /// of the slot.
    fn way_around(&mut self, refused: &Refused) -> Option<Lesson> {
        let name = refused.atom.name();
        let answerable = |run: &mut Self, build: &Record| {
            run.requires_of(&Classes::of(build), name, &mut |run, asked| {
                matches!(run.answer(asked), Answer::Held(_) | Answer::Free(_))
            })
        };
        let lesson = self.pass_over(&refused.required_by, &answerable);
        let (None, Some(slot)) = (&lesson, &refused.slot) else {
            return lesson;
        };
        // The builds of the slot that answer the atom, one of which every build
        // that requires anything of the slot has to be content with.
        let mut answering = Vec::new();
        for build in self.index.builds(name) {
            if !self.compared.charge(refused.atom.reads(build)) {
                return None;
            }
            if slot_of(build.slot()) == slot && refused.atom.matches(build) {
                answering.push(build);
            }
        }
        let content = |run: &mut Self, build: &Record| {
            let classes = Classes::of(build);
            answering.iter().any(|answer| {
                run.requires_of(&classes, name, &mut |run, asked| {
                    run.compared.charge(asked.reads(*answer)) && asked.matches(*answer)
                })
            })
        };
        let chosen_for = self
            .chosen
            .under(name)
            .find(|(_, held)| slot_of(held.slot()) == slot)
            .map(|(at, _)| Rc::clone(&self.chosen_for[at]));
        if let Some(lesson) = chosen_for.and_then(|asking| self.pass_over(&asking, &content)) {
            return Some(lesson);
        }
        let mut at = 0;
        while let Some((held, asking)) = self.choice.demand(name, at) {
            if !self.compared.charge(slot.len()) {
                return None;
            }
            if held == slot {
                let asking = Rc::clone(asking);
                if let Some(lesson) = self.pass_over(&asking, &content) {
                    return Some(lesson);
                }
            }
            at += 1;
        }
        None
    }

    /// The lesson to choose another build of the version `cpv` names, where this
    /// pass chose one that `suits` refuses and an alternative it accepts is
    /// published.
    ///
    /// An alternative is a build no pass has passed over and which answers every
    /// demand on its slot that the chosen one does.
    fn pass_over(
        &mut self,
        cpv: &str,
        suits: &dyn Fn(&mut Self, &Record) -> bool,
    ) -> Option<Lesson> {
        let (name, _) = version::split_cpv(cpv)?;
        let (_, chosen) = self
            .chosen
            .under(name)
            .find(|(_, held)| held.cpv() == cpv)?;
        let mut others = Vec::new();
        for other in self.index.builds(name) {
            if !self.compared.charge(cpv.len()) {
                return None;
            }
            if other.build_id != chosen.build_id
                && other.cpv() == cpv
                && !self.choice.passes_over(other)
                && self.choice.answers_as(other, chosen, &mut self.compared)?
            {
                others.push(other);
            }
        }
        if others.is_empty() {
            return None;
        }
        let chosen = chosen.clone();
        let suited = !suits(self, &chosen) && others.into_iter().any(|other| suits(self, other));
        suited.then(|| Lesson::PassOver(cpv.to_string(), chosen.build_id))
    }

    /// Whether everything the build of `classes` requires of the package `name`
    /// is something `met` accepts: each atom of its dependencies that names it,
    /// and of an any-of group those of one alternative.
    fn requires_of(
        &mut self,
        classes: &Classes<'_>,
        name: &str,
        met: &mut dyn FnMut(&mut Self, &Atom) -> bool,
    ) -> bool {
        if !self.compared.charge(classes.bytes()) {
            return false;
        }
        let mut accepts = |run: &mut Self, atom: &Atom| {
            atom.name() != name || atom.blocker().is_some() || met(run, atom)
        };
        classes
            .dependencies()
            .iter()
            .all(|dependency| match dependency {
                Dependency::One(atom) => accepts(self, atom),
                Dependency::AnyOf(alternatives) => alternatives
                    .iter()
                    .any(|together| together.iter().all(|atom| accepts(self, atom))),
            })
    }

    /// Records that `record`, which `atom` asked for on behalf of `required_by`,
    /// would take a slot `held` already holds.
    fn refuse_occupied(
        &mut self,
        record: &Record,
        held: String,
        installed: bool,
        atom: String,
        required_by: &Rc<str>,
    ) {
        if self.refusals.has_room() {
            self.refusals.record_occupied(Occupied {
                name: record.name().to_string(),
                slot: slot_of(record.slot()).to_string(),
                held,
                installed,
                second: record.describe(),
                atom,
                required_by: Rc::clone(required_by),
            });
        }
    }
}

/// A build's two dependency classes, for a question asked of them more than
/// once: they are parsed at the first, and the parsed form kept.
struct Classes<'r> {
    build: &'r Record,
    parsed: OnceCell<Vec<Dependency>>,
}

impl<'r> Classes<'r> {
    /// The classes `build` states, none of them parsed yet.
    fn of(build: &'r Record) -> Classes<'r> {
        Classes {
            build,
            parsed: OnceCell::new(),
        }
    }

    /// How long the two are, which is what a question about them is charged.
    fn bytes(&self) -> usize {
        self.build.rdepend().len() + self.build.pdepend().len()
    }

    /// What the runtime class requires, and then the post-merge one.
    fn dependencies(&self) -> &[Dependency] {
        self.parsed.get_or_init(|| {
            let mut both = self.build.runtime();
            both.append(&mut self.build.post_merge());
            both
        })
    }
}

/// How a refusal names an any-of group: its alternatives, `or` between them,
/// and an alternative of several atoms in parentheses with `and` between
/// those.
fn written(alternatives: &[Vec<Atom>]) -> String {
    alternatives
        .iter()
        .map(|together| match together.as_slice() {
            [one] => one.to_string(),
            several => format!(
                "({})",
                several
                    .iter()
                    .map(Atom::to_string)
                    .collect::<Vec<_>>()
                    .join(" and "),
            ),
        })
        .collect::<Vec<_>>()
        .join(" or ")
}

/// A build a resolution or a replayed plan would install, as a refusal names
/// it.
trait Build: Candidate {
    /// Its `CPV` and which build of it.
    ///
    /// The build id is part of the name here where it is not elsewhere,
    /// because the two builds a slot collision names can be two builds of one
    /// version -- and a message naming them both `dev-vcs/git-2.54.0` would read
    /// as a bug in the refusal rather than as the collision it is.
    fn describe(&self) -> String;
}

impl Build for Record {
    fn describe(&self) -> String {
        format!("{} build {}", self.cpv(), self.build_id)
    }
}

/// Builds about to be installed, found by package name.
///
/// Every question asked of them is about one name -- does anything chosen
/// answer this atom, hold this slot, match this blocker -- so it is asked of
/// that name's builds rather than of every build. Asked of every build, each
/// question costs the whole set, and a closure's cost grows with its square.
struct Builds<C> {
    /// The builds, in the order they arrived.
    all: Vec<C>,
    /// Where each package name's builds sit in [`all`](Self::all).
    by_name: HashMap<String, Vec<usize>>,
}

impl<C> Default for Builds<C> {
    fn default() -> Self {
        Builds {
            all: Vec::new(),
            by_name: HashMap::new(),
        }
    }
}

impl<C: Candidate> Builds<C> {
    /// Adds `build`, returning where it sits.
    fn push(&mut self, build: C) -> usize {
        let at = self.all.len();
        self.by_name
            .entry(build.name().to_string())
            .or_default()
            .push(at);
        self.all.push(build);
        at
    }

    /// Every build published under `name`, with where it sits.
    fn under(&self, name: &str) -> impl Iterator<Item = (usize, &C)> {
        self.by_name
            .get(name)
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .map(|&at| (at, &self.all[at]))
    }
}

/// What already holds the slot `build` would occupy, as a refusal names it,
/// and whether that is in the root rather than among `chosen`.
///
/// The one-instance-per-slot check, asked the same way of a build a resolution
/// would choose and of one a replayed plan names.
///
/// Each slot compared is charged to `compared`, as the two slots' lengths.
/// Where that reaches a bound part way, this answers that nothing holds the
/// slot, and the caller, which asks whether the comparisons are spent before
/// it acts on an answer, stops.
fn occupant<C: Build>(
    build: &impl Candidate,
    chosen: &Builds<C>,
    installed: &Installed,
    compared: &mut Comparisons,
) -> Option<(String, bool)> {
    let slot = slot_of(build.slot());
    for (_, held) in chosen.under(build.name()) {
        if !compared.charge(held.slot().len() + slot.len()) {
            return None;
        }
        if slot_of(held.slot()) == slot {
            return Some((held.describe(), false));
        }
    }
    for held in installed.under(build.name()) {
        if !compared.charge(held.slot().len() + slot.len()) {
            return None;
        }
        if slot_of(held.slot()) == slot {
            return Some((held.cpv(), true));
        }
    }
    None
}

/// What `index` offers for `atom`: the build to install, or how far the build
/// that got furthest got.
///
/// The build is the highest version among the builds the atom admits that meet
/// what `choice` demands of their slots, then the ranking the module
/// documentation defends. The atom's own USE dependencies have already removed
/// what they exclude, since they are part of admitting a build at all.
///
/// One pass over the name's builds answers both halves, so an atom nothing
/// answers costs no second pass to say why.
///
/// Every step is charged to `compared` before it is taken: each build held to
/// the atom and to each demand on its slot, each two versions compared, and
/// each build ranked. Where that reaches a bound, this answers `None`.
fn offer<'i>(
    index: &'i Index,
    atom: &Atom,
    choice: &Choice<'_>,
    compared: &mut Comparisons,
) -> Option<Offer<'i>> {
    let mut admitted: Vec<&Record> = Vec::new();
    let mut furthest: Option<Unmet> = None;
    for record in index.builds(atom.name()) {
        if !compared.charge(atom.reads(record)) {
            return None;
        }
        match atom.unmet_by(record) {
            Unmet::Nothing => admitted.push(record),
            unmet => {
                if furthest.is_none_or(|held| unmet.ordinal() > held.ordinal()) {
                    furthest = Some(unmet);
                }
            }
        }
    }
    let admitted = choice.narrow(atom.name(), admitted, compared)?;
    // Every build of the highest version, compared as versions rather than as
    // text: `1.0` and `1.0-r0` are one version and two spellings, and a build
    // under either is in the running.
    let mut highest: Vec<&Record> = Vec::new();
    for candidate in admitted {
        let Some(best) = highest.first() else {
            highest.push(candidate);
            continue;
        };
        if !compared.charge(candidate.version().len() + best.version().len()) {
            return None;
        }
        match version::compare(candidate.version(), best.version()) {
            Some(std::cmp::Ordering::Greater) => highest = vec![candidate],
            Some(std::cmp::Ordering::Equal) => highest.push(candidate),
            _ => {}
        }
    }
    if highest.is_empty() {
        return Some(furthest.map_or(Offer::Unpublished, Offer::Unmet));
    }
    if highest.iter().any(|build| !choice.passes_over(build)) {
        highest.retain(|build| !choice.passes_over(build));
    }
    // The last of the best-ranked, as `max_by_key` would take it.
    let mut best: Option<(&Record, Rank)> = None;
    for record in highest {
        let ranked = choice.rank(record, compared)?;
        if best.as_ref().is_none_or(|(_, held)| ranked >= *held) {
            best = Some((record, ranked));
        }
    }
    Some(best.map_or(Offer::Unpublished, |(record, _)| Offer::Build(record)))
}

/// How a refusal names a package the binhost publishes in no version: the name,
/// and what the root has of it where the root has anything.
fn unserved(installed: &Installed, name: &str) -> String {
    let held: Vec<&str> = installed
        .under(name)
        .map(InstalledPackage::version)
        .collect();
    match held.is_empty() {
        true => name.to_string(),
        false => format!("{name}, which the root has at {}", held.join(" and ")),
    }
}

#[cfg(test)]
mod tests;
