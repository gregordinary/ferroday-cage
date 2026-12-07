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
//!
//! # Which build, and why it decides the outcome
//!
//! The archive publishes a version more than once — 2,774 of them, up to
//! twenty-four times — and the builds differ in the USE flags they were
//! compiled with, and so in what they depend on. Choosing among them is
//! therefore not a tie-break. Measured over four hundred sampled package names
//! against an `amd64-openrc` stage3:
//!
//! | Rule | Resolves cleanly | Unsatisfiable atoms | Conflicts | p90 closure |
//! | --- | --- | --- | --- | --- |
//! | newest build time | 262/400 | 884 | 129 | 173 |
//! | fewest dependencies | 338/400 | 206 | 74 | 148 |
//! | fewest USE flags | 361/400 | 26 | 50 | 126 |
//!
//! Fewest USE flags wins every column at once, which is the argument for it: it
//! is not a trade. Portage makes the same choice from a profile's computed USE;
//! this layer has no profile, so it needs a rule of its own, and the rule is
//! the one the numbers chose.
//!
//! # A preference reorders; it cannot refuse
//!
//! A caller who needs a flag states it in the atom, where it is a constraint:
//! `dev-vcs/git[keyring]` removes every build without the flag, and if none is
//! left the atom is unsatisfiable and says so. A caller who has a taste states
//! it as a preference, which sorts the candidates and removes none — so it
//! cannot turn a resolvable request into an unresolvable one. Over the same
//! four hundred seeds the unsatisfiable count is 26 with no preference and 26
//! under every preference tried, including one broad enough to halve the clean
//! resolutions. What a broad preference costs is a larger closure, which meets
//! more of the archive's own conflicts.
//!
//! # No backtracking
//!
//! A conflict is reported rather than resolved around, on the evidence: an
//! any-of policy that preferred a non-conflicting alternative changed nothing
//! over the same four hundred seeds, and the conflicts that remain are ones
//! portage refuses too — a desktop stack asked for in a root built against the
//! other init system. Backtracking is additive if measurement later disagrees.
//!
//! An any-of group passing over an alternative whose build would take an
//! occupied slot is not backtracking. The slot is held before the group is
//! read, so the group chooses among its alternatives with that already known,
//! and no choice made earlier is revisited.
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
//! the index offers for an atom is worked out once per spelling, so a
//! dependency the archive's builds repeat is paid for once.
//!
//! The comparisons are bounded in what each one reads, and not only in their
//! number, because the index decides that too. The fields of a record are held
//! to lengths as they are read (see [`index`](super::index)), and an atom to a
//! `CPV`'s length and to 64 USE dependencies (see [`atom`](super::atom)), so
//! one comparison with a record reads at most about two MiB: a USE dependency
//! is answered by scanning the candidate's flag lists. That is far from what a
//! real one reads, so each comparison is also charged what it reads before it
//! is made, and the one that would take the resolution past
//! [`MAX_COMPARED_BYTES`] is not made. The same field lengths bound what a
//! refusal copies out of a record.

use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap, HashMap};
use std::rc::Rc;

use super::atom::{self, Atom, Blocker, Candidate, Dependency, Unmet};
use super::index::{Index, Record};
use super::installed::{Installed, InstalledPackage, slot_of, slot_parts};
use super::plan::PlannedPackage;
use super::version;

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

/// Why an atom could not be satisfied.
///
/// Carried out of the resolver so the wave can report each one before the run
/// fails, rather than a caller learning only that something did not resolve.
pub(super) struct Unsatisfied {
    /// The atom, as it was written.
    pub atom: String,
    /// Who asked for it: the caller, or the package whose dependency it is.
    ///
    /// Shared with every other refusal of a dependency the same package
    /// states, rather than copied into each.
    pub wanted_by: Rc<str>,
    /// What the wall was, in the sentence "no build ...".
    pub reason: String,
}

/// A blocker that matched something the root has or the resolution chose.
pub(super) struct Conflict {
    /// The blocker atom, as it was written, shared with every other conflict
    /// the same blocker makes.
    pub atom: Rc<str>,
    /// The package that states it, as `category/name-version`, shared with
    /// every other conflict a blocker it states makes.
    pub stated_by: Rc<str>,
    /// Whether the package stating it is already in the root, rather than a
    /// build this resolution chose.
    pub stated_in_root: bool,
    /// What it matched, as `category/name-version`.
    pub blocks: String,
    /// Whether what it matched is already in the root or would be installed.
    pub installed: bool,
}

/// A build a resolution chose that would occupy a slot of a package something
/// already holds.
///
/// Portage keeps one instance per `(package, slot)` and refuses to create a
/// second, so a root holding two is a root `emerge` reports as a conflict. A
/// resolution that produced one and merged it anyway would lay both images down
/// with the second overwriting the first's shared paths, and report success.
///
/// The holder is another build this resolution chose, or a package the root
/// already has: a merge registers a database entry beside whatever is there and
/// unmerges nothing, so a same-slot upgrade over the root produces exactly the
/// state two chosen builds would.
pub(super) struct Occupied {
    /// The package, as `category/name`.
    pub name: String,
    /// The slot both would occupy, without a sub-slot.
    pub slot: String,
    /// What already holds the slot, as `category/name-version` — and which
    /// build of it, where it is one this resolution chose. An installed package
    /// has no build to name.
    pub held: String,
    /// Whether what holds the slot is already in the root or would be installed
    /// by this same resolution.
    pub installed: bool,
    /// The build the second atom would have chosen, spelled the same way.
    pub second: String,
    /// The atom that asked for the second, as it was written.
    pub atom: String,
    /// Who asked for it: the caller, or the package whose dependency it is,
    /// shared as [`Unsatisfied::wanted_by`] is.
    pub wanted_by: Rc<str>,
}

/// Everything one resolution refused, in the order it met them, up to
/// [`MAX_REFUSALS`] of them.
#[derive(Default)]
pub(super) struct Refusals {
    pub unsatisfied: Vec<Unsatisfied>,
    pub conflicts: Vec<Conflict>,
    pub occupied: Vec<Occupied>,
    /// The bound the resolution reached, which stopped it where it stood.
    pub exceeded: Option<Bound>,
    /// The bytes of text the refusals recorded name, as
    /// [`describe`](Self::describe) renders them, held to
    /// [`MAX_REFUSAL_TEXT`].
    text: usize,
}

/// A bound one resolution reached.
///
/// Each bounds what an index nothing signs can make a run spend before any
/// signature is consulted, and each is set well past what resolving against
/// the whole archive spends. A resolution reaching one is resolving against an
/// index this layer does not resolve against, so it stops and refuses. The
/// comparison bounds hold a replayed plan's admission too, where what decides
/// their number is the root, whose database nothing signs either.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Bound {
    /// The closure grew past [`MAX_CLOSURE`] builds.
    Closure,
    /// The builds chosen stated more than [`MAX_DEPENDENCIES`] atoms.
    Dependencies,
    /// Atoms were held against more than [`MAX_COMPARISONS`] candidates.
    Comparisons,
    /// Holding atoms against candidates would read more than
    /// [`MAX_COMPARED_BYTES`] of them.
    ComparedBytes,
    /// The resolution met a refusal past the [`MAX_REFUSALS`] it records.
    Refusals,
    /// The refusals the resolution met would name more than
    /// [`MAX_REFUSAL_TEXT`] bytes.
    RefusalText,
}

impl Refusals {
    /// Whether one more refusal may be recorded.
    ///
    /// Where it may not, the resolution has met more than [`MAX_REFUSALS`],
    /// which is recorded as the bound it reached.
    fn has_room(&mut self) -> bool {
        if self.exceeded == Some(Bound::RefusalText) {
            return false;
        }
        let recorded = self.unsatisfied.len() + self.conflicts.len() + self.occupied.len();
        if recorded < MAX_REFUSALS {
            return true;
        }
        self.exceeded.get_or_insert(Bound::Refusals);
        false
    }

    /// Whether `text` more bytes of refusal fit [`MAX_REFUSAL_TEXT`], charging
    /// them where they do. Where they do not, the resolution has met refusals
    /// naming more, which is recorded as the bound it reached, and
    /// [`has_room`](Self::has_room) answers no from then on.
    fn fits(&mut self, text: usize) -> bool {
        match self.text.checked_add(text) {
            Some(total) if total <= MAX_REFUSAL_TEXT => {
                self.text = total;
                true
            }
            _ => {
                self.exceeded.get_or_insert(Bound::RefusalText);
                false
            }
        }
    }

    /// Records an atom nothing answers, where its text fits.
    fn record_unsatisfied(&mut self, refusal: Unsatisfied) {
        if self.fits(refusal.atom.len() + refusal.wanted_by.len() + refusal.reason.len()) {
            self.unsatisfied.push(refusal);
        }
    }

    /// Records a blocker that matched, where its text fits. The blocker and
    /// what states it are shared between conflicts, but each conflict names
    /// them again, so each is charged for them.
    fn record_conflict(&mut self, refusal: Conflict) {
        let text = refusal.atom.len() + refusal.stated_by.len() + 2 * refusal.blocks.len();
        if self.fits(text) {
            self.conflicts.push(refusal);
        }
    }

    /// Records a build contending for a slot, where its text fits.
    fn record_occupied(&mut self, refusal: Occupied) {
        let text = [
            &refusal.name,
            &refusal.slot,
            &refusal.held,
            &refusal.second,
            &refusal.atom,
        ]
        .iter()
        .map(|field| field.len())
        .sum::<usize>()
            + refusal.wanted_by.len();
        if self.fits(text) {
            self.occupied.push(refusal);
        }
    }

    /// Whether the resolution can be acted on.
    pub(super) fn is_empty(&self) -> bool {
        self.unsatisfied.is_empty()
            && self.conflicts.is_empty()
            && self.occupied.is_empty()
            && self.exceeded.is_none()
    }

    /// The whole refusal as one sentence a caller reads.
    pub(super) fn describe(&self) -> String {
        let mut parts = Vec::new();
        match self.exceeded {
            None => {}
            Some(Bound::Closure) => parts.push(format!(
                "the closure grew past {MAX_CLOSURE} builds, more than twice every package slot \
                 the archive publishes, so the index is not one this layer resolves against",
            )),
            Some(Bound::Dependencies) => parts.push(format!(
                "the builds chosen state more than {MAX_DEPENDENCIES} dependency atoms, more \
                 than twice every one the archive publishes, so the index is not one this layer \
                 resolves against",
            )),
            Some(Bound::Comparisons) => parts.push(format!(
                "the resolution held atoms against more than {MAX_COMPARISONS} candidate builds, \
                 far more than resolving the whole archive takes, so the index or the root is \
                 not one this layer resolves against",
            )),
            Some(Bound::ComparedBytes) => parts.push(format!(
                "holding atoms against candidate builds would read more than \
                 {MAX_COMPARED_BYTES} bytes of their versions, slots and USE flags, far more \
                 than resolving the whole archive reads, so the index or the root is not one \
                 this layer resolves against",
            )),
            Some(Bound::Refusals) => parts.push(format!(
                "the resolution stopped after {MAX_REFUSALS} refusals, more than asking for every \
                 package the archive publishes meets, and these are the ones it met",
            )),
            Some(Bound::RefusalText) => parts.push(format!(
                "the resolution stopped once the refusals it met named {MAX_REFUSAL_TEXT} bytes, \
                 far more than asking for every package the archive publishes names, and these \
                 are the ones it met",
            )),
        }
        for unmet in &self.unsatisfied {
            parts.push(format!(
                "{} requires {}, and no build {}",
                unmet.wanted_by, unmet.atom, unmet.reason,
            ));
        }
        for conflict in &self.conflicts {
            parts.push(format!(
                "{}{} blocks {} with {}, and {} would {}",
                conflict.stated_by,
                if conflict.stated_in_root {
                    ", which the root has,"
                } else {
                    ""
                },
                conflict.blocks,
                conflict.atom,
                conflict.blocks,
                if conflict.installed {
                    "have to be removed from the root first"
                } else {
                    "be installed by this same resolution"
                },
            ));
        }
        for taken in &self.occupied {
            parts.push(format!(
                "{} requires {}, and {} would occupy slot {:?} of {}, which {} already takes {}",
                taken.wanted_by,
                taken.atom,
                taken.second,
                taken.slot,
                taken.name,
                taken.held,
                if taken.installed {
                    "in the root"
                } else {
                    "in this same resolution"
                },
            ));
        }
        parts.join("; ")
    }
}

/// One atom waiting to be resolved, and who asked for it.
struct Pending {
    dependency: Dependency,
    /// Who asked for it, shared by every dependency one build states.
    wanted_by: Rc<str>,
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
/// (7,440 when this was measured), so a resolution reaching this has chosen
/// more than twice the whole archive. A real closure is far smaller: over the
/// four hundred sampled package names above, the p90 is 126.
///
/// What it bounds is what an index nothing signs can make a run spend before
/// any signature is consulted: a package cache directory created for every
/// chosen build, a download scheduled for each, and a plan and an install
/// order holding them all.
const MAX_CLOSURE: usize = 16_384;

/// The most dependency atoms the builds one resolution chooses may state
/// between them.
///
/// The closure bound counts builds, and a build's dependency classes are what
/// it costs once chosen: each atom is queued to be settled and may be refused,
/// and a parsed atom is several times the four bytes `a/b ` takes to write
/// one. Asking for every package name the live index publishes at once, over
/// an empty root, reads 35,178. The index states 99,201 across all of its
/// builds, and this is two and a half times that.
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
/// empty root, makes 83,879 comparisons. This is fifty times that, and a
/// fraction of a second of comparing versions.
const MAX_COMPARISONS: usize = 4 * 1024 * 1024;

/// The most bytes the comparisons of one resolution may read.
///
/// What one comparison reads is [`Atom::reads`]: the two versions, the slot,
/// and for every USE dependency the candidate's two flag lists. Those are
/// bounded, but by lengths far past what the archive publishes, so one
/// comparison an index shapes can read thousands of times what a real one
/// does: up to two MiB, against the 89 bytes the live index's comparisons
/// average. Each is charged what it reads before it is made, so a resolution
/// reaching this has read no more than this, and the comparison that would
/// have taken it past is the one not made.
///
/// Asking for every package name the live index publishes at once, over an
/// empty root, reads 7,491,768 bytes. This is nearly eighteen times that, and a
/// fraction of a second of reading even the costliest bytes there are to read:
/// versions as long as a `CPV` allows, each parsed again for every comparison.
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
/// empty root, meets 1,544. This is over ten times that.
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

/// Everything [`resolve`] does but order what it chose: settles every
/// dependency, and holds every blocker met to what was chosen.
fn settle<'a>(
    index: &'a Index,
    installed: &'a Installed,
    wanted: &[Atom],
    prefer: &'a [Preference],
) -> Resolution<'a> {
    let caller: Rc<str> = Rc::from("the install list");
    let mut run = Resolution {
        index,
        installed,
        prefer,
        queue: wanted
            .iter()
            .map(|atom| Pending {
                dependency: Dependency::One(atom.clone()),
                wanted_by: Rc::clone(&caller),
                orders: None,
                held_back: false,
            })
            .collect(),
        held_back: Vec::new(),
        chosen: Builds::default(),
        needs: Vec::new(),
        blockers: Vec::new(),
        guarded: Vec::new(),
        offers: HashMap::new(),
        stated: 0,
        compared: Comparisons::bounded(),
        refusals: Refusals::default(),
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
            Dependency::One(atom) => run.require(atom, &pending.wanted_by, pending.orders),
            Dependency::AnyOf(alternatives) => {
                run.any_of(alternatives, &pending.wanted_by, pending.orders);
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

/// One resolution part way through.
struct Resolution<'a> {
    index: &'a Index,
    installed: &'a Installed,
    prefer: &'a [Preference],
    /// The dependencies still to settle, popped from the end.
    queue: Vec<Pending>,
    /// The any-of groups holding a blocker, held back until the queue is
    /// otherwise empty, in the order they were met.
    held_back: Vec<Pending>,
    /// The builds chosen so far, in the order they were chosen.
    chosen: Builds<Record>,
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
    /// An offer depends on nothing the resolution changes as it goes, only on
    /// the index and the preferences, so it is worked out once per spelling.
    /// The archive's dependencies repeat: thousands of builds state
    /// `dev-libs/glib:2`.
    offers: HashMap<String, Offer<'a>>,
    /// How many dependency atoms the builds chosen so far state.
    stated: usize,
    /// How many candidates atoms have been held against so far.
    compared: Comparisons,
    refusals: Refusals,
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
        let offer = offer(self.index, atom, self.prefer, &mut self.compared)?;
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

    /// Settles one plain atom `wanted_by` asked for: records it as a blocker,
    /// or answers it, choosing a build where nothing chosen or installed
    /// already does.
    ///
    /// `orders` is the chosen build that merges after whatever answers it,
    /// where the atom is one of that build's runtime dependencies.
    ///
    /// A collision with an occupied slot is reported rather than resolved
    /// around, which is the module's stance on a conflict generally: nothing
    /// here backtracks, and the caller's atoms are what would have to change.
    fn require(&mut self, atom: &Atom, wanted_by: &Rc<str>, orders: Option<usize>) {
        if atom.blocker().is_some() {
            self.blockers.push((atom.clone(), Rc::clone(wanted_by)));
            return;
        }
        match self.answer(atom) {
            Answer::Held(at) => self.order_after(orders, at),
            Answer::Free(record) => {
                let at = self.choose(record);
                self.order_after(orders, at);
            }
            Answer::Taken(record, held, installed) => {
                self.refuse_occupied(record, held, installed, atom.to_string(), wanted_by);
            }
            Answer::Unmet => {
                if self.refusals.has_room() {
                    let reason = self.wall(&[atom]);
                    self.refusals.record_unsatisfied(Unsatisfied {
                        atom: atom.to_string(),
                        wanted_by: Rc::clone(wanted_by),
                        reason,
                    });
                }
            }
            Answer::Stopped => {}
        }
    }

    /// Settles an any-of group `wanted_by` asked for.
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
    /// `wanted_by` is the `CPV` of the build stating the group, since only a
    /// chosen build's dependencies are any-of groups, and a weak blocker does
    /// not count against it. `orders` is that build where the group is one of
    /// its runtime dependencies: it merges after the chosen builds that answer
    /// the alternative the group is settled by, as after a plain atom's.
    ///
    /// A group can be as long as a dependency class, so the resolution's
    /// bounds are consulted atom by atom rather than only between groups.
    fn any_of(&mut self, alternatives: &[Vec<Atom>], wanted_by: &Rc<str>, orders: Option<usize>) {
        if let [only] = alternatives {
            for atom in only {
                if self.stopped() {
                    return;
                }
                self.require(atom, wanted_by, orders);
            }
            return;
        }
        let installs = |atom: &&Atom| atom.blocker().is_none();
        for together in alternatives {
            let matched = alternative_matched(
                together,
                wanted_by,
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
                    self.keep_guarded(alternatives, wanted_by);
                    return;
                }
                Some(false) => {}
            }
        }
        let mut taken = None;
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
                        wanted_by,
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
                    self.require(atom, wanted_by, orders);
                }
                self.keep_guarded(alternatives, wanted_by);
                return;
            }
        }
        // Nothing answers the group. A build that was there and collided is
        // the wall a caller can act on, so it is reported over the atoms
        // nothing publishes, and those over the blockers whose packages are
        // there.
        let written = written(alternatives);
        match taken {
            Some((record, held, installed)) => {
                self.refuse_occupied(record, held, installed, written, wanted_by);
            }
            None => {
                if self.refusals.has_room() {
                    let reason = match unmet.is_empty() {
                        true => "in the root or in this resolution answers it".to_string(),
                        false => self.wall(&unmet),
                    };
                    self.refusals.record_unsatisfied(Unsatisfied {
                        atom: written,
                        wanted_by: Rc::clone(wanted_by),
                        reason,
                    });
                }
            }
        }
    }

    /// Keeps a settled any-of group to be matched again once the resolution is
    /// finished, where it holds a blocker installing more can unmatch.
    fn keep_guarded(&mut self, alternatives: &[Vec<Atom>], wanted_by: &Rc<str>) {
        if guards(alternatives) {
            self.guarded
                .push((alternatives.to_vec(), Rc::clone(wanted_by)));
        }
    }

    /// Chooses `record`, queueing its own dependencies, and returns where it
    /// sits, or `None` where that would take the resolution past
    /// [`MAX_CLOSURE`] or [`MAX_DEPENDENCIES`].
    ///
    /// The build's dependency classes are parsed here, for the builds chosen
    /// and no others, and each dependency is queued once and settled once.
    fn choose(&mut self, record: &Record) -> Option<usize> {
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
        let wanted_by: Rc<str> = Rc::from(record.cpv());
        let at = self.chosen.push(record.clone());
        self.needs.push(Vec::new());
        for dependency in runtime {
            self.queue.push(Pending {
                dependency,
                wanted_by: Rc::clone(&wanted_by),
                orders: Some(at),
                held_back: false,
            });
        }
        for dependency in post_merge {
            self.queue.push(Pending {
                dependency,
                wanted_by: Rc::clone(&wanted_by),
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

    /// Records that `record`, which `atom` asked for on behalf of `wanted_by`,
    /// would take a slot `held` already holds.
    fn refuse_occupied(
        &mut self,
        record: &Record,
        held: String,
        installed: bool,
        atom: String,
        wanted_by: &Rc<str>,
    ) {
        if self.refusals.has_room() {
            self.refusals.record_occupied(Occupied {
                name: record.name().to_string(),
                slot: slot_of(record.slot()).to_string(),
                held,
                installed,
                second: record.describe(),
                atom,
                wanted_by: Rc::clone(wanted_by),
            });
        }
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
fn matching<C: Candidate>(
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
fn alternative_matched<C: Candidate>(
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
fn group_matched<C: Candidate>(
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
fn conflicts<C: Candidate>(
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

/// A build a replayed plan names, as its own verified metadata describes it.
pub(super) struct Arriving {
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
pub(super) fn missing(installed: &Installed, planned: &[PlannedPackage]) -> Vec<PlannedPackage> {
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
pub(super) fn admit(installed: &Installed, arriving: Vec<Arriving>) -> Refusals {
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
                    wanted_by: Rc::clone(&plan),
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
        let wanted_by: Rc<str> = Rc::from(build.cpv());
        for dependency in &build.requires {
            let (met, atom) = match dependency {
                // A blocker binds through `conflicts`, and answers nothing.
                Dependency::One(atom) if atom.blocker().is_some() => continue,
                Dependency::One(atom) => (answered(atom, compared), atom.to_string()),
                Dependency::AnyOf(alternatives) => (
                    group_matched(alternatives, &wanted_by, installed, admitted, compared)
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
                wanted_by: Rc::clone(&wanted_by),
                reason: "in the root or in the plan answers it".to_string(),
            });
        }
    }
}

/// What `index` offers for `atom`: the build to install, or how far the build
/// that got furthest got.
///
/// The build is the highest version among the builds the atom admits, then
/// the ranking the module documentation defends. The atom's own USE
/// dependencies have already removed what they exclude, since they are part of
/// admitting a build at all.
///
/// One pass over the name's builds answers both halves, so an atom nothing
/// answers costs no second pass to say why.
///
/// Every step is charged to `compared` before it is taken: each build held to
/// the atom, each two versions compared, and each build ranked, which reads
/// its `USE` once for its count and once for every preference. Where that
/// reaches a bound, this answers `None`.
fn offer<'i>(
    index: &'i Index,
    atom: &Atom,
    prefer: &[Preference],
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
    let mut highest: Option<&Record> = None;
    for &candidate in &admitted {
        highest = match highest {
            None => Some(candidate),
            Some(best) => {
                if !compared.charge(candidate.version().len() + best.version().len()) {
                    return None;
                }
                match version::compare(candidate.version(), best.version()) {
                    Some(std::cmp::Ordering::Greater) => Some(candidate),
                    _ => Some(best),
                }
            }
        };
    }
    let Some(highest) = highest else {
        return Some(furthest.map_or(Offer::Unpublished, Offer::Unmet));
    };
    // The last of the best-ranked, as `max_by_key` would take it.
    let mut best: Option<(&Record, Rank)> = None;
    for record in admitted
        .into_iter()
        .filter(|record| record.version() == highest.version())
    {
        let reads = record.use_flags().len().saturating_mul(prefer.len() + 1);
        if !compared.charge(reads) {
            return None;
        }
        let ranked = rank(record, prefer);
        if best.as_ref().is_none_or(|(_, held)| ranked >= *held) {
            best = Some((record, ranked));
        }
    }
    Some(best.map_or(Offer::Unpublished, |(record, _)| Offer::Build(record)))
}

/// How good a build is, as [`rank`] orders it, greater being better.
type Rank = (usize, std::cmp::Reverse<usize>, i64, u64);

/// How good a build is, greater being better.
///
/// The keys, in order: how many of the caller's preferences it meets, then how
/// few USE flags it carries, then how recently it was built, then its build id.
/// With no preference configured the first key is constant across the
/// candidates and the rule is the measured default exactly.
///
/// The build id is a final key rather than a real preference. Two builds of one
/// version can share a build time, and a resolution that chose between them by
/// iteration order would not be the same resolution twice.
fn rank(record: &Record, prefer: &[Preference]) -> Rank {
    let met = prefer
        .iter()
        .filter(|preference| preference.met_by(record))
        .count();
    (
        met,
        std::cmp::Reverse(record.use_count()),
        record.build_time,
        record.build_id,
    )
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

/// Puts the chosen builds in an order each can be merged in.
///
/// A topological sort over runtime dependencies alone, each build merging after
/// the chosen builds that answered its `RDEPEND` atoms, and the alternative of
/// each of its any-of groups that settled the group (`needs`). `PDEPEND` is
/// left out on purpose: it is what portage satisfies *after* a package is
/// merged, so it belongs to the closure and not to the order, and treating it
/// as an edge would manufacture cycles the archive deliberately avoids.
///
/// Of the builds ready to merge, the first in name order goes next, so the
/// order is the same every time.
///
/// Where a real cycle remains — Gentoo's runtime graph has them, and portage
/// breaks them too — it is broken once nothing else can merge, and only inside
/// a cycle that waits on nothing outside itself: the first of its packages in
/// name order goes next, ahead of what it needs from the rest of the cycle. An
/// edge a cycle does not hold is never broken, so a package that merely
/// depends on a cycle still merges after it.
///
/// A cycle is reported once, naming its members: the packages that depend on
/// each other, directly or through one another, which are the graph's strongly
/// connected components. The whole sort is linear in the closure and its
/// edges, apart from a heap's logarithm.
fn order(chosen: Vec<Record>, mut needs: Vec<Vec<usize>>) -> (Vec<Record>, Vec<Vec<String>>) {
    let count = chosen.len();
    // Two atoms answered by one build are one edge.
    for edges in &mut needs {
        edges.sort_unstable();
        edges.dedup();
    }
    // Each build's place in name order, which is the order the heaps below
    // yield in. The sort is stable, so two builds of one name -- two slots --
    // keep the order they were chosen in.
    let mut by_name: Vec<usize> = (0..count).collect();
    by_name.sort_by(|a, b| chosen[*a].name().cmp(chosen[*b].name()));
    let mut rank = vec![0; count];
    for (place, &at) in by_name.iter().enumerate() {
        rank[at] = place;
    }

    let component = components(&needs);
    let components = component.iter().max().map_or(0, |last| last + 1);
    // Each component's members, in name order.
    let mut members: Vec<Vec<usize>> = vec![Vec::new(); components];
    for &at in &by_name {
        members[component[at]].push(at);
    }

    // What each build still waits on, split by whether the build it waits on
    // is in its own component, and what each component still waits on from
    // outside itself. A cycle may be broken only once that last reaches zero.
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); count];
    let mut inside = vec![0_usize; count];
    let mut outside = vec![0_usize; count];
    let mut waiting = vec![0_usize; components];
    for (at, edges) in needs.iter().enumerate() {
        for &needed in edges {
            dependents[needed].push(at);
            if component[needed] == component[at] {
                inside[at] += 1;
            } else {
                outside[at] += 1;
                waiting[component[at]] += 1;
            }
        }
    }
    let cyclic = |of: usize| members[of].len() > 1;

    // Both heaps hold places in name order, smallest first. `ready` holds the
    // builds waiting on nothing; `breakable` the members of cycles waiting on
    // nothing outside themselves, which may hold builds already merged.
    let mut ready: BinaryHeap<Reverse<usize>> = (0..count)
        .filter(|&at| needs[at].is_empty())
        .map(|at| Reverse(rank[at]))
        .collect();
    let mut breakable: BinaryHeap<Reverse<usize>> = (0..components)
        .filter(|&of| cyclic(of) && waiting[of] == 0)
        .flat_map(|of| members[of].iter().map(|&at| Reverse(rank[at])))
        .collect();

    let mut merged = Vec::with_capacity(count);
    let mut done = vec![false; count];
    let mut reported = vec![false; components];
    let mut cycles = Vec::new();
    while merged.len() < count {
        let next = match ready.pop() {
            Some(Reverse(place)) => by_name[place],
            None => {
                // Nothing is ready and something is left, so something left is
                // in a cycle. Of what is left, the components nothing outside
                // them holds back form at least one cycle -- a graph of
                // components has one waiting on no other -- and their members
                // are what `breakable` holds.
                let next = std::iter::from_fn(|| breakable.pop())
                    .map(|Reverse(place)| by_name[place])
                    .find(|&at| !done[at])
                    .expect("a cycle waiting on nothing outside itself remains");
                let of = component[next];
                if !reported[of] {
                    reported[of] = true;
                    cycles.push(members[of].iter().map(|&at| chosen[at].cpv()).collect());
                }
                next
            }
        };
        done[next] = true;
        merged.push(next);
        for &dependent in &dependents[next] {
            let of = component[dependent];
            if of == component[next] {
                inside[dependent] -= 1;
            } else {
                outside[dependent] -= 1;
                waiting[of] -= 1;
                if waiting[of] == 0 && cyclic(of) {
                    breakable.extend(members[of].iter().map(|&at| Reverse(rank[at])));
                }
            }
            // A member of a cycle broken ahead of it has merged already.
            if !done[dependent] && inside[dependent] == 0 && outside[dependent] == 0 {
                ready.push(Reverse(rank[dependent]));
            }
        }
    }
    let mut chosen: Vec<Option<Record>> = chosen.into_iter().map(Some).collect();
    (
        merged
            .into_iter()
            .filter_map(|at| chosen[at].take())
            .collect(),
        cycles,
    )
}

/// Each node's strongly connected component in the graph `needs` describes:
/// the sets in which every node reaches every other.
///
/// Tarjan's algorithm, with its recursion held in a stack of its own. The
/// depth it recurses to is the length of the longest dependency chain, which
/// an index nothing signs decides, and a chain long enough would overflow the
/// thread's stack, which aborts the process rather than failing the call.
///
/// Components are numbered from zero, in the order they are completed.
fn components(needs: &[Vec<usize>]) -> Vec<usize> {
    const UNSEEN: usize = usize::MAX;
    let count = needs.len();
    // When each node was first reached, and the earliest node still on the
    // stack it reaches.
    let mut reached = vec![UNSEEN; count];
    let mut low = vec![0; count];
    let mut on_stack = vec![false; count];
    let mut stack = Vec::new();
    let mut component = vec![UNSEEN; count];
    let mut next_reached = 0;
    let mut next_component = 0;
    // The walk's own call stack: a node, and how many of its edges it has
    // followed.
    let mut walk: Vec<(usize, usize)> = Vec::new();
    for start in 0..count {
        if reached[start] != UNSEEN {
            continue;
        }
        reached[start] = next_reached;
        low[start] = next_reached;
        next_reached += 1;
        stack.push(start);
        on_stack[start] = true;
        walk.push((start, 0));
        while let Some(&(node, followed)) = walk.last() {
            if let Some(&next) = needs[node].get(followed) {
                let top = walk.len() - 1;
                walk[top].1 += 1;
                if reached[next] == UNSEEN {
                    reached[next] = next_reached;
                    low[next] = next_reached;
                    next_reached += 1;
                    stack.push(next);
                    on_stack[next] = true;
                    walk.push((next, 0));
                } else if on_stack[next] {
                    low[node] = low[node].min(reached[next]);
                }
                continue;
            }
            walk.pop();
            if let Some(&(caller, _)) = walk.last() {
                low[caller] = low[caller].min(low[node]);
            }
            if low[node] == reached[node] {
                while let Some(member) = stack.pop() {
                    on_stack[member] = false;
                    component[member] = next_component;
                    if member == node {
                        break;
                    }
                }
                next_component += 1;
            }
        }
    }
    component
}

#[cfg(test)]
mod tests;
