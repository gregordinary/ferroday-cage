//! What a resolution or a replayed plan refuses ([`Refusals`]): each atom
//! nothing answers, each blocker that matches, and each slot two builds contend
//! for, recorded up to a bound on their number and on the text they name, with
//! the bound a resolution stopped at and how the failure they come to reads.

use std::rc::Rc;

use super::{
    MAX_CLOSURE, MAX_COMPARED_BYTES, MAX_COMPARISONS, MAX_DEPENDENCIES, MAX_REFUSAL_TEXT,
    MAX_REFUSALS,
};

/// Why an atom could not be satisfied.
///
/// Carried out of the resolver so the wave can report each one before the run
/// fails, rather than a caller learning only that something did not resolve.
pub(in crate::provision::gentoo) struct Unsatisfied {
    /// The atom, as it was written.
    pub atom: String,
    /// Who asked for it: the caller, or the package whose dependency it is.
    ///
    /// Shared with every other refusal of a dependency the same package
    /// states, rather than copied into each.
    pub required_by: Rc<str>,
    /// What the wall was, in the sentence "no build ...".
    pub reason: String,
}

/// A blocker that matched something the root has or the resolution chose.
pub(in crate::provision::gentoo) struct Conflict {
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
pub(in crate::provision::gentoo) struct Occupied {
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
    /// shared as [`Unsatisfied::required_by`] is.
    pub required_by: Rc<str>,
}

/// Everything one resolution refused, in the order it met them, up to
/// [`MAX_REFUSALS`] of them.
#[derive(Default)]
pub(in crate::provision::gentoo) struct Refusals {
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
pub(in crate::provision::gentoo) enum Bound {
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
    pub(super) fn has_room(&mut self) -> bool {
        if self.exceeded == Some(Bound::RefusalText) {
            return false;
        }
        if self.count() < MAX_REFUSALS {
            return true;
        }
        self.exceeded.get_or_insert(Bound::Refusals);
        false
    }

    /// How many refusals are recorded.
    pub(super) fn count(&self) -> usize {
        self.unsatisfied.len() + self.conflicts.len() + self.occupied.len()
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
    pub(super) fn record_unsatisfied(&mut self, refusal: Unsatisfied) {
        if self.fits(refusal.atom.len() + refusal.required_by.len() + refusal.reason.len()) {
            self.unsatisfied.push(refusal);
        }
    }

    /// Records a blocker that matched, where its text fits. The blocker and
    /// what states it are shared between conflicts, but each conflict names
    /// them again, so each is charged for them.
    pub(super) fn record_conflict(&mut self, refusal: Conflict) {
        let text = refusal.atom.len() + refusal.stated_by.len() + 2 * refusal.blocks.len();
        if self.fits(text) {
            self.conflicts.push(refusal);
        }
    }

    /// Records a build contending for a slot, where its text fits.
    pub(super) fn record_occupied(&mut self, refusal: Occupied) {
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
            + refusal.required_by.len();
        if self.fits(text) {
            self.occupied.push(refusal);
        }
    }

    /// Whether the resolution can be acted on.
    pub(in crate::provision::gentoo) fn is_empty(&self) -> bool {
        self.unsatisfied.is_empty()
            && self.conflicts.is_empty()
            && self.occupied.is_empty()
            && self.exceeded.is_none()
    }

    /// The whole refusal as one sentence a caller reads.
    pub(in crate::provision::gentoo) fn describe(&self) -> String {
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
                unmet.required_by, unmet.atom, unmet.reason,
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
                taken.required_by,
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
