//! What the command reaches at a path of the mount profile, as the build reads
//! it.
//!
//! The launch resolves each path of the profile to what the command will reach
//! at it: from the mount the path lies in by name, or from the root where no
//! mount covers it, and through every symbolic link on the way, one that leaves
//! the mount included. `/lib/app` in a root whose `lib` is a link to `usr/lib`
//! comes to rest at `/usr/lib/app`, inside a tree bound at `/usr/lib`, and a
//! working tree's `.env` that is a link to `/work/config/env.local` is that
//! file, though neither path says so.
//!
//! [`Landings`] answers the same question before the launch, over the trees the
//! profile is made from: the root's, each bind's source, each overlay's layers,
//! and what the profile itself makes. It is the one answer for what the build
//! decides from where a path leads: whether a hide must find something at
//! launch, whether a mount stands in a tree the command can write, which entries a
//! hide by pattern hides, what a host
//! root must already hold, which targets the launch creates in a tree of the
//! caller's, and whether the profile shows a directory twice, writable and
//! executable. The reading is of the trees as they stand at the build, and a tree
//! changed before the launch outdates it as it outdates every other.

mod alias;
mod matching;

use std::cell::OnceCell;
use std::ffi::{CStr, CString, OsStr};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

pub(super) use matching::{Unmatched, Wanted};

use super::target::{beneath, covers, join_target};
use rustix::mount::MountFlags;

use crate::mechanism::{
    Arrival, MountAction, MountOp, OverlayPlan, RootPlan, frozen_path, latest_cover,
};
use crate::provision::containment::{Follow, Step, names};
use crate::provision::overlay::{AncestorLink, Merged, merged_lookup};
use crate::provision::rooted::Rooted;

/// What a lookup of one of the profile's paths finds.
#[derive(Debug, Clone)]
pub(crate) struct Found {
    /// The root-relative path it ends at, with no link on it.
    path: CString,
    /// The op whose mount holds that path, or `None` for the root's own tree.
    within: Option<usize>,
    /// The part of `path` beneath where that mount rests, empty at the mount's
    /// own root, or the whole of it in the root's tree.
    rest: CString,
    /// What stands there.
    entry: Entry,
}

impl Found {
    /// The op whose mount the path ends in, or `None` for the root's own tree.
    pub(super) fn within(&self) -> Option<usize> {
        self.within
    }

    /// The root-relative path it ends at, with no link on it.
    pub(super) fn path(&self) -> &CStr {
        &self.path
    }

    /// The part of the path beneath where the mount it ends in rests, empty at
    /// the mount's own root, or the whole of it in the root's tree.
    pub(super) fn rest(&self) -> &CStr {
        &self.rest
    }

    /// Whether the path ends at the root of the mount it is in, rather than at
    /// an entry of the mount's tree.
    pub(super) fn is_mount_root(&self) -> bool {
        self.within.is_some() && self.rest.is_empty()
    }

    /// Whether something stands at the path.
    pub(super) fn is_there(&self) -> bool {
        matches!(self.entry, Entry::Directory | Entry::Other | Entry::Link(_))
    }
}

/// What stands at a path.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Entry {
    /// Nothing. Where `whiteout`, an overlay's upper holds a whiteout there,
    /// which an entry created at the path replaces.
    Missing { whiteout: bool },
    /// A symbolic link, and its target.
    Link(Vec<u8>),
    /// A directory.
    Directory,
    /// An entry of any other kind.
    Other,
    /// The tree cannot be read there: a filesystem the build does not see
    /// into, or a layer it may not.
    Unknown,
}

/// Whether a lookup follows a symbolic link at the end of its path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Leaf {
    /// As every mount target is resolved.
    Followed,
    /// The entry itself is asked after, as one the launch creates is.
    Named,
}

/// Why a lookup ends at no path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lost {
    /// The links on the path lead on past what the kernel follows, as those of
    /// a loop do, so nothing is reached through it.
    Loops,
    /// The trees could not be read far enough to say.
    Unread,
}

/// What one op of a profile brings to the sandbox's view.
struct Placed {
    /// What the lookup of the op's target found when its turn came, with the
    /// ops before it in place; `None` where the trees could not be read far
    /// enough to say, or where the op names no target of a mount.
    found: Option<Found>,
    /// Where its mount comes to rest.
    landing: Landing,
    /// What its mount shows.
    tree: Tree,
    /// The link a symlink op makes: its path, with no link on it, and its
    /// target.
    link: Option<(CString, Vec<u8>)>,
}

/// Where one op's mount comes to rest.
#[derive(Debug, PartialEq, Eq)]
enum Landing {
    /// The op brings no mount to rest: a link, a remount, a hide of nothing, or
    /// a path made read-only, which shows the tree it found.
    Nothing,
    /// The root-relative path the mount stands at, with no link on it.
    At(CString),
    /// The trees could not be read far enough to say.
    Unread,
}

impl Landing {
    /// The path the mount stands at, where that is known.
    fn path(&self) -> Option<&CStr> {
        match self {
            Landing::At(path) => Some(path),
            Landing::Nothing | Landing::Unread => None,
        }
    }
}

/// Where the ops of a profile come to rest over a root, in op order, and what
/// each of their paths leads to.
pub(crate) struct Landings {
    /// The root's own tree.
    root: Tree,
    /// One for each op.
    placed: Vec<Placed>,
}

impl Landings {
    /// Reads where each of `ops` comes to rest over `root`.
    pub(crate) fn read(ops: &[MountOp], root: &RootPlan) -> Landings {
        let mut landings = Landings::over(root);
        for (at, op) in ops.iter().enumerate() {
            landings.add(&ops[..at], op);
        }
        landings
    }

    /// Those of no op yet over `root`, for a caller that decides the ops as it
    /// goes and [adds](Self::add) each.
    pub(super) fn over(root: &RootPlan) -> Landings {
        Landings {
            root: Tree::of_root(root),
            placed: Vec::new(),
        }
    }

    /// Reads a plain root through `held`, the directory the caller has open
    /// already. An overlay root is read through its layers, whichever of them
    /// `held` is.
    pub(super) fn hold_root(&mut self, held: OwnedFd) {
        if let Shows::Layers {
            layers,
            merged: false,
            opened,
        } = &self.root.shows
            && let [root] = &layers[..]
        {
            // Unset until a path in the tree is looked up, which none has been.
            let _ = opened.set(Opened {
                layers: vec![Rooted::held(held, root)],
                whole: true,
                upper: false,
            });
        }
    }

    /// Places `op` after those already placed, which are `earlier`.
    pub(super) fn add(&mut self, earlier: &[MountOp], op: &MountOp) {
        let placed = self.place(earlier, op);
        self.placed.push(placed);
    }

    /// Where `op` comes to rest over the ops already placed, which are
    /// `earlier`.
    fn place(&self, earlier: &[MountOp], op: &MountOp) -> Placed {
        let found = self.find(earlier, op.action.anchored_path(), Leaf::Followed);
        let mut placed = Placed {
            landing: Landing::Nothing,
            tree: Tree::own(),
            link: None,
            found: None,
        };
        if let MountAction::Symlink { leaf, content, .. } = &op.action {
            placed.link =
                found.map(|parent| (join_target(&parent.path, leaf), content.to_bytes().to_vec()));
            return placed;
        }
        let brings = !shows_what_it_found(op) && op.action.arrival().is_some();
        // A hide of nothing hides nothing.
        let hides_nothing = matches!(op.action, MountAction::Hide { .. })
            && matches!(&found, Some(found) if matches!(found.entry, Entry::Missing { .. }));
        if brings && !hides_nothing {
            placed.landing = match &found {
                Some(found) => Landing::At(found.path.clone()),
                None => Landing::Unread,
            };
            placed.tree = Tree::of_mount(op, found.as_ref());
        }
        placed.found = found;
        placed
    }

    /// What the target of the `at`th op led to when its turn came, or `None`
    /// where the trees could not be read far enough to say.
    pub(super) fn found(&self, at: usize) -> Option<&Found> {
        self.placed.get(at)?.found.as_ref()
    }

    /// What stands at `path` itself, a path of the `at`th of `ops`, when that
    /// op's turn comes: the name of a link a symlink op makes, or of a target a
    /// file bind has created. A link there is what stands at it, and is not
    /// followed.
    pub(super) fn named(&self, ops: &[MountOp], at: usize, path: &CStr) -> Option<Found> {
        self.find(ops.get(..at)?, path, Leaf::Named)
    }

    /// Whether the mount of the `at`th of `ops` rests inside a tree an earlier
    /// op brought and `writable` takes: the latest earlier mount that stands
    /// above where this one comes to rest. `None` where none stands above it,
    /// so it rests in the root's own tree.
    ///
    /// Where the trees could not be read far enough to place this mount, or an
    /// earlier one `writable` takes, the mount is taken to rest in such a
    /// tree wherever the profile brings one.
    pub(super) fn in_tree(
        &self,
        ops: &[MountOp],
        at: usize,
        writable: impl Fn(&MountOp) -> bool,
    ) -> Option<bool> {
        let earlier = || ops.iter().zip(&self.placed).take(at).rev();
        if earlier().any(|(op, placed)| placed.landing == Landing::Unread && writable(op)) {
            return Some(true);
        }
        let Some(found) = self.found(at) else {
            return earlier().any(|(op, _)| writable(op)).then_some(true);
        };
        earlier().find_map(|(op, placed)| {
            let over = placed.landing.path()?;
            (over != found.path.as_c_str() && covers(over, &found.path)).then(|| writable(op))
        })
    }

    /// Whether the root-relative `path` names an entry inside the mount the
    /// `within`th op brought, once the first `before` of `ops` are in place.
    pub(super) fn is_inside(
        &self,
        ops: &[MountOp],
        before: usize,
        path: &CStr,
        within: usize,
    ) -> bool {
        let over = self
            .placed
            .get(within)
            .and_then(|placed| placed.landing.path());
        match (over, self.named(ops, before, path)) {
            (Some(over), Some(found)) => over != found.path.as_c_str() && covers(over, &found.path),
            _ => false,
        }
    }

    /// The host path of what `found` names, where the tree it is in is one
    /// directory of the host's: the root's, or a bind's source.
    pub(super) fn host_path(&self, found: &Found) -> Option<PathBuf> {
        let Shows::Layers {
            layers,
            merged: false,
            ..
        } = &self.tree(found.within)?.shows
        else {
            return None;
        };
        let layer = layers.first()?;
        Some(match found.rest.to_bytes() {
            [] => layer.clone(),
            rest => layer.join(OsStr::from_bytes(rest)),
        })
    }

    /// Where the launch creates the file target `path` of the `at`th of `ops`,
    /// if it creates one in a tree of the caller's it is to be taken from
    /// again: the directory on the host its writes land in, the path there, and
    /// whether a whiteout stands at it.
    ///
    /// `None` where something stands at the path, which the launch leaves as it
    /// is, where the target is made in a mount of the sandbox's own or in a
    /// bind's source, and where the trees could not be read far enough to say:
    /// what the answer decides is whether an entry may later be unlinked, and
    /// "not sure" must not become "ours to remove".
    pub(crate) fn created_in(
        &self,
        ops: &[MountOp],
        at: usize,
        path: &CStr,
    ) -> Option<(&Path, PathBuf, bool)> {
        let found = self.named(ops, at, path)?;
        let Entry::Missing { whiteout } = found.entry else {
            return None;
        };
        let layer = self.tree(found.within)?.writes.as_deref()?;
        let relative = frozen_path(&found.rest).to_path_buf();
        Some((layer, relative, whiteout))
    }

    /// The tree of the `within`th op's mount, or the root's.
    fn tree(&self, within: Option<usize>) -> Option<&Tree> {
        match within {
            Some(at) => self.placed.get(at).map(|placed| &placed.tree),
            None => Some(&self.root),
        }
    }

    /// What the command reaches at the root-relative `target` with `earlier`,
    /// the first ops placed, in place, or `None` where it cannot be told; see
    /// [`look_up`](Self::look_up).
    fn find(&self, earlier: &[MountOp], target: &CStr, leaf: Leaf) -> Option<Found> {
        self.look_up(earlier, target, leaf).ok()
    }

    /// [`find`](Self::find), saying why where the lookup ends at no path.
    ///
    /// The launch's own walk is `Profile::reach`. A target beneath an earlier
    /// mount's by name is looked up from wherever that mount came to rest, and
    /// any other from the root's top. Links resolve as they do for the command:
    /// an absolute one from the top, where `..` stays, and a relative one from
    /// the directory it is in, out of the mount that holds it where it climbs
    /// past the mount's root. A third walk of links beside that one and
    /// [`real_path`](crate::provision::containment), which names a directory
    /// that exists in one tree: this one reads several trees, and places a path
    /// nothing holds yet.
    ///
    /// Past a name that is missing the rest is what the launch creates, and
    /// past one the build cannot look at it is taken as it is written. A `..`
    /// left in it then is one the walk cannot follow.
    fn look_up(&self, earlier: &[MountOp], target: &CStr, leaf: Leaf) -> Result<Found, Lost> {
        let before = earlier.len();
        let cover = latest_cover(earlier, target, |cover| {
            !matches!(self.placed[cover.at].landing, Landing::Nothing)
        });
        let (over, rest) = match &cover {
            Some(cover) => {
                let over = self.placed[cover.at].landing.path();
                (over.ok_or(Lost::Unread)?, cover.rest)
            }
            None => (c"", target),
        };
        // The names walked so far, with no link among them, and those to come.
        let mut real: Vec<Vec<u8>> = names(over.to_bytes()).map(<[u8]>::to_vec).collect();
        let mut walk = Follow::of(rest.to_bytes());
        // The path the last name walked made and what stands at it, kept for
        // the end of the walk, which is there unless the name was a `..` or a
        // link, or more was taken as written after it.
        let mut last = None;
        while let Some(step) = walk.next() {
            last = None;
            let Step::To(name) = step else {
                real.pop();
                continue;
            };
            real.push(name);
            let path = joined(&real).ok_or(Lost::Unread)?;
            match self.entry(before, &path) {
                Entry::Link(link) if leaf == Leaf::Followed || !walk.is_over() => {
                    if !walk.follow(&link) {
                        return Err(Lost::Loops);
                    }
                    real.pop();
                    if link.first() == Some(&b'/') {
                        real.clear();
                    }
                }
                stands @ (Entry::Directory | Entry::Link(_)) => last = Some((path, stands)),
                stops @ (Entry::Missing { .. } | Entry::Unknown | Entry::Other) => {
                    if walk.climbs() {
                        return Err(Lost::Unread);
                    }
                    if !walk.is_over() {
                        real.extend(walk.rest().map(<[u8]>::to_vec));
                        break;
                    }
                    last = Some((path, stops));
                }
            }
        }
        let (path, entry) = match last {
            Some(last) => last,
            None => {
                let path = joined(&real).ok_or(Lost::Unread)?;
                let entry = self.entry(before, &path);
                (path, entry)
            }
        };
        let within = self.top(before, &path);
        let rest = match within.and_then(|at| self.placed[at].landing.path()) {
            Some(over) => beneath(over, &path).ok_or(Lost::Unread)?.to_owned(),
            None => path.clone(),
        };
        Ok(Found {
            path,
            within,
            rest,
            entry,
        })
    }

    /// The op whose mount is the one in view at `path`, which holds no link,
    /// with the first `before` ops in place: the latest that came to rest at it
    /// or above it.
    fn top(&self, before: usize, path: &CStr) -> Option<usize> {
        (0..before).rev().find(|at| {
            self.placed[*at]
                .landing
                .path()
                .is_some_and(|over| covers(over, path))
        })
    }

    /// The tree in view at `path`, which holds no link, with the first `before`
    /// ops in place, and where in it the path is.
    fn holder<'p>(&self, before: usize, path: &'p CStr) -> (&Tree, &'p CStr) {
        match self.top(before, path) {
            Some(at) => {
                let placed = &self.placed[at];
                let rest = placed
                    .landing
                    .path()
                    .and_then(|over| beneath(over, path))
                    .unwrap_or_default();
                (&placed.tree, rest)
            }
            None => (&self.root, path),
        }
    }

    /// What stands at `path`, whose directories hold no link, with the first
    /// `before` ops in place.
    fn entry(&self, before: usize, path: &CStr) -> Entry {
        let (tree, rest) = self.holder(before, path);
        match tree.entry(rest) {
            // What the launch has made there since the tree came into view: a
            // link of the profile's, or a directory on the way to a mount.
            missing @ Entry::Missing { .. } => {
                let top = self.top(before, path);
                let since = self
                    .placed
                    .iter()
                    .take(before)
                    .skip(top.map_or(0, |at| at + 1));
                since
                    .rev()
                    .find_map(|placed| match (&placed.link, placed.landing.path()) {
                        (Some((link, target)), _) if link.as_c_str() == path => {
                            Some(Entry::Link(target.clone()))
                        }
                        (Some((link, _)), _) if covers(path, link) => Some(Entry::Directory),
                        (_, Some(over)) if covers(path, over) => Some(Entry::Directory),
                        _ => None,
                    })
                    .unwrap_or(missing)
            }
            stands => stands,
        }
    }
}

/// What the command reaches at a path once the whole profile is in place, as
/// an explanation of the path states it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reached {
    /// The root-relative path it ends at, with no link on it.
    pub(crate) path: CString,
    /// The op whose mount holds that path, or `None` for the root's own tree.
    pub(crate) within: Option<usize>,
    /// What stands there.
    pub(crate) stands: Stands,
    /// Where that is on the host, where the tree it is in is made of
    /// directories of the host's: the root's, a bind's source, or the layer of
    /// an overlay that holds the entry. `None` in a tree of the sandbox's own,
    /// in one the build does not see into, and where nothing stands there.
    pub(crate) host: Option<PathBuf>,
}

/// What stands at a path an explanation asks about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stands {
    /// Nothing.
    Nothing,
    /// A directory.
    Directory,
    /// An entry of any other kind.
    Other,
    /// The tree cannot be read there before a launch.
    Unseen,
}

/// Why a path an explanation asks about ends nowhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unreached {
    /// The links on it lead on past what the kernel follows.
    Loops,
    /// The trees could not be read far enough to say.
    Unread,
}

/// What makes the mount a path is in read-only, or keeps it from running a
/// program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Flagged {
    /// The root, as the plan makes it.
    Root,
    /// The op of this index: the one whose mount the path is in, or a later
    /// path made read-only that takes that mount in.
    Op(usize),
}

impl Landings {
    /// What the command reaches at the root-relative `target` with every one
    /// of `ops` in place, every link on the way followed.
    pub(crate) fn reached(&self, ops: &[MountOp], target: &CStr) -> Result<Reached, Unreached> {
        let found = self
            .look_up(ops, target, Leaf::Followed)
            .map_err(|lost| match lost {
                Lost::Loops => Unreached::Loops,
                Lost::Unread => Unreached::Unread,
            })?;
        let stands = match found.entry {
            Entry::Missing { .. } => Stands::Nothing,
            Entry::Directory => Stands::Directory,
            // A link at the end is followed, so none is left standing there.
            Entry::Other | Entry::Link(_) => Stands::Other,
            Entry::Unknown => Stands::Unseen,
        };
        let host = match stands {
            Stands::Directory | Stands::Other => self.host_of(ops, &found),
            Stands::Nothing | Stands::Unseen => None,
        };
        Ok(Reached {
            path: found.path,
            within: found.within,
            stands,
            host,
        })
    }

    /// Where on the host the entry `found` names is: in the one directory the
    /// tree is, in the layer of an overlay that holds it, or the source of a
    /// bind of one file.
    fn host_of(&self, ops: &[MountOp], found: &Found) -> Option<PathBuf> {
        let tree = self.tree(found.within)?;
        let relative = frozen_path(&found.rest);
        let under = |layer: &Path| match found.rest.is_empty() {
            true => layer.to_path_buf(),
            false => layer.join(relative),
        };
        match &tree.shows {
            Shows::Layers {
                layers,
                merged: false,
                ..
            } => layers.first().map(|layer| under(layer)),
            Shows::Layers { merged: true, .. } if found.rest.is_empty() => None,
            Shows::Layers { merged: true, .. } => {
                let opened = tree.opened()?;
                let layers: Vec<&Rooted> = opened.layers.iter().collect();
                match merged_lookup(&layers, relative, AncestorLink::Hides) {
                    Ok(Merged::Entry { layer, .. }) => {
                        // The layers opened are the tree's own, less an upper
                        // that does not exist yet.
                        let Shows::Layers { layers: paths, .. } = &tree.shows else {
                            return None;
                        };
                        let skipped = usize::from(!opened.upper);
                        paths.get(layer + skipped).map(|layer| under(layer))
                    }
                    _ => None,
                }
            }
            Shows::File => match &ops.get(found.within?)?.action {
                MountAction::Bind { source, .. } if found.rest.is_empty() => {
                    Some(frozen_path(source).to_path_buf())
                }
                _ => None,
            },
            Shows::Own | Shows::Unseen => None,
        }
    }

    /// What makes the mount `reached` is in read-only, and what keeps it from
    /// running a program, by the plan alone: the mount's own flags as its op
    /// or `root` states them, and a later path made read-only that takes the
    /// mount in.
    ///
    /// A bind keeps the flags its source has on the host, which no plan
    /// states, and so does a host root. Those are the caller's to read from
    /// the host path.
    pub(crate) fn flagged(
        &self,
        ops: &[MountOp],
        root: &RootPlan,
        reached: &Reached,
    ) -> (Option<Flagged>, Option<Flagged>) {
        let own = match reached.within {
            None => {
                let read_only = match root {
                    RootPlan::Bind { read_only, .. } | RootPlan::Overlay { read_only, .. } => {
                        *read_only
                    }
                    RootPlan::Empty | RootPlan::HostReadOnly => true,
                    RootPlan::Host => false,
                };
                (read_only.then_some(Flagged::Root), None)
            }
            Some(at) => {
                let by = Some(Flagged::Op(at));
                let (read_only, noexec) = match ops.get(at).map(|op| &op.action) {
                    Some(MountAction::Bind {
                        read_only, noexec, ..
                    }) => (*read_only, *noexec),
                    Some(MountAction::Overlay { noexec, .. }) => (false, *noexec),
                    Some(MountAction::Tmpfs { fs, .. } | MountAction::Devpts { fs, .. }) => {
                        let flags = fs.mount_flags();
                        (
                            flags.contains(MountFlags::RDONLY),
                            flags.contains(MountFlags::NOEXEC),
                        )
                    }
                    Some(MountAction::Hide { .. } | MountAction::File { .. }) => (true, true),
                    Some(MountAction::Procfs { .. }) => (false, true),
                    // A raw bind or move keeps the flags of what it brings,
                    // whatever its own say.
                    Some(MountAction::Raw { flags, .. }) => match Arrival::of_raw(*flags) {
                        Some(Arrival::Fresh) => (
                            flags.contains(MountFlags::RDONLY),
                            flags.contains(MountFlags::NOEXEC),
                        ),
                        _ => (false, false),
                    },
                    Some(MountAction::Symlink { .. } | MountAction::ReadOnly { .. }) | None => {
                        (false, false)
                    }
                };
                (
                    read_only.then_some(by).flatten(),
                    noexec.then_some(by).flatten(),
                )
            }
        };
        // A path made read-only takes in every mount an earlier op made at it
        // or beneath it, and none a later op makes there.
        let later = (reached.within.map_or(0, |at| at + 1)..ops.len()).find(|at| {
            matches!(ops[*at].action, MountAction::ReadOnly { .. })
                && self
                    .found(*at)
                    .is_some_and(|made| made.is_there() && covers(&made.path, &reached.path))
        });
        (own.0.or(later.map(Flagged::Op)), own.1)
    }
}

/// What a mount, or the root, shows.
struct Tree {
    shows: Shows,
    /// The directory of the caller's on the host that what the launch makes in
    /// the tree lands in, where the launch takes it away again: a root
    /// filesystem, or an overlay's upper. A bind's source is the caller's own,
    /// and keeps what is made in it.
    writes: Option<PathBuf>,
}

/// What is in a tree.
enum Shows {
    /// Nothing but what the launch makes in it: a tmpfs of the sandbox's own,
    /// or an empty root.
    Own,
    /// A file, with nothing beneath it.
    File,
    /// Directories of the host's: one, or an overlay's layers, in the order the
    /// merged view consults them, the upper first and then the lowers from the
    /// last stacked down to the base.
    Layers {
        layers: Vec<PathBuf>,
        /// Whether the tree is an overlay's merged view.
        merged: bool,
        /// Each layer opened once, when a path in the tree is first looked up.
        opened: OnceCell<Opened>,
    },
    /// A filesystem the build does not see into: a procfs, a devpts, or what a
    /// raw mount brings.
    Unseen,
}

/// The layers of a tree, opened.
struct Opened {
    /// The layers down to the first that does not open.
    layers: Vec<Rooted>,
    /// Whether every layer opened.
    whole: bool,
    /// Whether the first is an overlay's upper. One that does not exist yet
    /// holds nothing, and is left out: the build creates it.
    upper: bool,
}

impl Tree {
    /// A tree that holds nothing but what the launch makes in it.
    fn own() -> Tree {
        Tree {
            shows: Shows::Own,
            writes: None,
        }
    }

    /// The tree of one directory of the host's, which the launch makes nothing
    /// in that it takes away again unless `writes` says so.
    fn directory(path: PathBuf, writes: Option<PathBuf>) -> Tree {
        Tree {
            shows: Shows::Layers {
                layers: vec![path],
                merged: false,
                opened: OnceCell::new(),
            },
            writes,
        }
    }

    /// The merged view of an overlay's layers.
    fn overlay(overlay: &OverlayPlan) -> Tree {
        Tree {
            shows: Shows::Layers {
                layers: std::iter::once(overlay.upper_path().to_path_buf())
                    .chain(overlay.lower_paths().into_iter().rev())
                    .collect(),
                merged: true,
                opened: OnceCell::new(),
            },
            writes: Some(overlay.upper_path().to_path_buf()),
        }
    }

    /// The tree `root` is made of. An empty root holds only what the profile
    /// puts in it, and a restriction mounts nothing.
    fn of_root(root: &RootPlan) -> Tree {
        match root {
            RootPlan::Empty | RootPlan::Host => Tree::own(),
            RootPlan::HostReadOnly => Tree::directory(PathBuf::from("/"), None),
            RootPlan::Bind { rootfs, .. } => {
                let rootfs = frozen_path(rootfs).to_path_buf();
                Tree::directory(rootfs.clone(), Some(rootfs))
            }
            RootPlan::Overlay { overlay, .. } => Tree::overlay(overlay),
        }
    }

    /// The tree the mount of `op` shows, `found` being what its target led to.
    fn of_mount(op: &MountOp, found: Option<&Found>) -> Tree {
        let shows = match &op.action {
            MountAction::Overlay { overlay, .. } => return Tree::overlay(overlay),
            MountAction::Bind { source, .. } => {
                let source = frozen_path(source).to_path_buf();
                if op.create_file.is_none() && source.is_dir() {
                    return Tree::directory(source, None);
                }
                Shows::File
            }
            MountAction::Hide { .. } if found.is_some_and(|found| found.entry == Entry::Other) => {
                Shows::File
            }
            MountAction::Tmpfs { .. } | MountAction::Hide { .. } => Shows::Own,
            MountAction::File { .. } => Shows::File,
            MountAction::Raw { fstype, flags, .. }
                if Arrival::of_raw(*flags) == Some(Arrival::Fresh)
                    && (fstype.as_c_str() == c"tmpfs" || fstype.as_c_str() == c"ramfs") =>
            {
                Shows::Own
            }
            MountAction::Raw { .. }
            | MountAction::Procfs { .. }
            | MountAction::Devpts { .. }
            // Neither brings a tree of its own.
            | MountAction::Symlink { .. }
            | MountAction::ReadOnly { .. } => Shows::Unseen,
        };
        Tree {
            shows,
            writes: None,
        }
    }

    /// The layers of the tree, opened, or `None` where directories of the host's
    /// are not what it shows.
    fn opened(&self) -> Option<&Opened> {
        match &self.shows {
            Shows::Layers {
                layers,
                merged,
                opened,
            } => Some(opened.get_or_init(|| Opened::of(layers, *merged))),
            Shows::Own | Shows::File | Shows::Unseen => None,
        }
    }

    /// What the tree holds at `path`, relative to its top, whose directories
    /// hold no link.
    fn entry(&self, path: &CStr) -> Entry {
        let nothing = Entry::Missing { whiteout: false };
        let merged = match &self.shows {
            Shows::File if path.is_empty() => return Entry::Other,
            _ if path.is_empty() => return Entry::Directory,
            Shows::Own | Shows::File => return nothing,
            Shows::Unseen => return Entry::Unknown,
            Shows::Layers { merged, .. } => *merged,
        };
        let Some(opened) = self.opened() else {
            return Entry::Unknown;
        };
        let relative = frozen_path(path);
        let holder = if merged {
            let layers: Vec<&Rooted> = opened.layers.iter().collect();
            // No link stands at a directory of the path in the merged view, so
            // a layer that holds one there is one the view does not show.
            match merged_lookup(&layers, relative, AncestorLink::Hides) {
                Ok(Merged::Entry { layer, .. }) => layers[layer],
                Ok(Merged::Hidden { layer, whiteout }) => {
                    let whiteout = whiteout && layer == 0 && opened.upper;
                    return Entry::Missing { whiteout };
                }
                Ok(Merged::Absent) if opened.whole => return nothing,
                // The layer that did not open is the one that would have
                // answered.
                Ok(Merged::Absent) | Err(_) => return Entry::Unknown,
            }
        } else {
            match opened.layers.first() {
                Some(layer) => layer,
                None => return Entry::Unknown,
            }
        };
        match holder.stat(relative) {
            Ok(None) => nothing,
            Ok(Some(stat)) if stat.is_directory() => Entry::Directory,
            // A link replaced since the `stat` reads as no link, and is unread.
            Ok(Some(stat)) if stat.is_symlink() => match holder.link_target(relative) {
                Ok(Some(target)) => Entry::Link(target),
                Ok(None) | Err(_) => Entry::Unknown,
            },
            Ok(Some(_)) => Entry::Other,
            Err(_) => Entry::Unknown,
        }
    }
}

impl Opened {
    /// Opens `layers`, an overlay's where `merged`.
    fn of(layers: &[PathBuf], merged: bool) -> Opened {
        let mut opened = Opened {
            layers: Vec::with_capacity(layers.len()),
            whole: true,
            upper: merged,
        };
        for (at, layer) in layers.iter().enumerate() {
            match Rooted::open(layer) {
                Ok(layer) => opened.layers.push(layer),
                Err(err) if merged && at == 0 && err.kind() == std::io::ErrorKind::NotFound => {
                    opened.upper = false;
                }
                Err(_) => {
                    opened.whole = false;
                    break;
                }
            }
        }
        opened
    }
}

/// Whether `op` shows the tree it found rather than bringing one: a path made
/// read-only, which covers nothing a later path is placed beneath.
fn shows_what_it_found(op: &MountOp) -> bool {
    matches!(op.action, MountAction::ReadOnly { .. })
}

/// The root-relative path of `names`, the root's top for none.
fn joined(names: &[Vec<u8>]) -> Option<CString> {
    CString::new(names.join(&b'/')).ok()
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use ferroday_cage_testkit::scratch::Scratch;
    use rustix::io::Errno;

    use super::*;
    use crate::idmap::IdentityMap;
    use crate::mechanism::FreshFs;

    /// A tree holding `usr/lib/app`, and the links a walk meets: `lib`,
    /// relative, `abs`, absolute, `up`, which climbs past the top, `back`,
    /// which climbs out of the directory it enters, and `loop`, which names
    /// itself.
    fn linked_tree(name: &str) -> Scratch {
        let tree = Scratch::new(name);
        std::fs::create_dir_all(tree.join("usr/lib/app")).unwrap();
        symlink("usr/lib", tree.join("lib")).unwrap();
        symlink("/usr/lib/app", tree.join("abs")).unwrap();
        symlink("../../../usr", tree.join("usr/lib/up")).unwrap();
        symlink("usr/lib/app/../app", tree.join("back")).unwrap();
        symlink("loop", tree.join("loop")).unwrap();
        tree
    }

    /// A host path as the plan freezes it.
    fn frozen(path: &Path) -> CString {
        CString::new(path.as_os_str().as_bytes()).unwrap()
    }

    /// A plain root at `tree`.
    fn plain(tree: &Path) -> RootPlan {
        RootPlan::Bind {
            rootfs: frozen(tree),
            read_only: false,
        }
    }

    /// An overlay root writing into `upper` over `lowers`, base first.
    fn overlay_root(upper: &Path, lowers: &[&Path]) -> RootPlan {
        RootPlan::Overlay {
            base: frozen(lowers[0]),
            overlay: OverlayPlan {
                lower: lowers.iter().map(|lower| frozen(lower)).collect(),
                upper: frozen(upper),
                work: frozen(&upper.with_extension("work")),
            },
            read_only: false,
        }
    }

    /// An op with nothing to create, performing `action`.
    fn op(action: MountAction) -> MountOp {
        MountOp {
            dirs: Vec::new(),
            create_file: None,
            action,
        }
    }

    #[test]
    fn what_a_path_reaches_is_named_where_it_is_on_the_host() {
        let scratch = Scratch::new("landing-reached");
        let (lower, upper, other) = (
            scratch.join("lower"),
            scratch.join("upper"),
            scratch.join("other"),
        );
        for directory in [&lower, &upper, &other] {
            fs::create_dir(directory).expect("a directory");
        }
        fs::write(lower.join("below"), b"").expect("a file");
        fs::write(upper.join("above"), b"").expect("a file");
        fs::write(other.join("file"), b"").expect("a file");
        std::os::unix::fs::symlink("below", lower.join("link")).expect("a link");

        // An overlay's entry is in the layer that holds it.
        let root = overlay_root(&upper, &[&lower]);
        let ops = [bind(&other, c"mnt"), tmpfs(c"tmp")];
        let landings = Landings::read(&ops, &root);
        let host = |target: &CStr| {
            let reached = landings.reached(&ops, target).expect("the path is reached");
            (reached.stands, reached.within, reached.host)
        };
        assert_eq!(
            host(c"below"),
            (Stands::Other, None, Some(lower.join("below")))
        );
        assert_eq!(
            host(c"above"),
            (Stands::Other, None, Some(upper.join("above")))
        );
        // A link is followed to what it names.
        assert_eq!(
            host(c"link"),
            (Stands::Other, None, Some(lower.join("below")))
        );
        // A bind's entry is in its source, and a tmpfs's nowhere on the host.
        assert_eq!(
            host(c"mnt/file"),
            (Stands::Other, Some(0), Some(other.join("file")))
        );
        assert_eq!(
            host(c"mnt"),
            (Stands::Directory, Some(0), Some(other.clone()))
        );
        assert_eq!(host(c"tmp"), (Stands::Directory, Some(1), None));
        assert_eq!(host(c"missing"), (Stands::Nothing, None, None));

        // With no upper yet, the layers opened start at the lower.
        fs::remove_file(upper.join("above")).expect("the file goes");
        fs::remove_dir(&upper).expect("the upper goes");
        let landings = Landings::read(&[], &root);
        let reached = landings.reached(&[], c"below").expect("reached");
        assert_eq!(reached.host, Some(lower.join("below")));

        // A bind of one file is its source.
        let ops = [MountOp {
            create_file: Some(c"one".to_owned()),
            ..bind(&other.join("file"), c"one")
        }];
        let landings = Landings::read(&ops, &RootPlan::Empty);
        let reached = landings.reached(&ops, c"one").expect("reached");
        assert_eq!(reached.host, Some(other.join("file")));
        assert_eq!(reached.stands, Stands::Other);

        // A loop leads nowhere.
        std::os::unix::fs::symlink("round", other.join("round")).expect("a link");
        let ops = [bind(&other, c"mnt")];
        let landings = Landings::read(&ops, &RootPlan::Empty);
        assert_eq!(landings.reached(&ops, c"mnt/round"), Err(Unreached::Loops));
    }

    #[test]
    fn a_mount_s_flags_are_its_own_and_a_later_read_only_path_s() {
        let scratch = Scratch::new("landing-flagged");
        let (tree, other) = (scratch.join("tree"), scratch.join("other"));
        fs::create_dir_all(tree.join("sub")).expect("a directory");
        fs::create_dir(&other).expect("a directory");
        fs::write(tree.join("file"), b"").expect("a file");
        let bound = |source: &Path, target: &CStr, read_only, noexec| {
            op(MountAction::Bind {
                source: frozen(source),
                target: target.to_owned(),
                read_only,
                noexec,
            })
        };
        let read_only = |target: &CStr| {
            op(MountAction::ReadOnly {
                target: target.to_owned(),
            })
        };
        let flags = |ops: &[MountOp], root: &RootPlan, target: &CStr| {
            let landings = Landings::read(ops, root);
            let reached = landings.reached(ops, target).expect("reached");
            landings.flagged(ops, root, &reached)
        };
        let empty = RootPlan::Empty;
        let by = |at| Some(Flagged::Op(at));

        // A bind's own flags.
        let ops = [bound(&tree, c"work", true, true)];
        assert_eq!(flags(&ops, &empty, c"work/file"), (by(0), by(0)));
        let ops = [bound(&tree, c"work", false, false)];
        assert_eq!(flags(&ops, &empty, c"work/file"), (None, None));
        // An empty root is read-only, and a named one where it is asked to be.
        assert_eq!(flags(&ops, &empty, c""), (Some(Flagged::Root), None));
        let writable = plain(&tree);
        assert_eq!(flags(&[], &writable, c"file"), (None, None));

        // A path made read-only takes in the mounts made before it at the path
        // or beneath it, and none made after.
        let ops = [
            bound(&tree, c"work", false, false),
            bound(&other, c"work/sub", false, false),
            read_only(c"work"),
            bound(&other, c"work/sub", false, false),
        ];
        assert_eq!(flags(&ops[..3], &empty, c"work/file"), (by(2), None));
        assert_eq!(flags(&ops[..3], &empty, c"work/sub"), (by(2), None));
        assert_eq!(flags(&ops, &empty, c"work/sub"), (None, None));
        assert_eq!(flags(&ops, &empty, c"work/file"), (by(2), None));
        // One beside the path leaves it alone.
        let ops = [bound(&tree, c"work", false, false), read_only(c"work/sub")];
        assert_eq!(flags(&ops, &empty, c"work/file"), (None, None));
        assert_eq!(flags(&ops, &empty, c"work/sub"), (by(1), None));

        // A tmpfs has the flags it is made with, and a hide both.
        let ops = [
            tmpfs(c"tmp"),
            op(MountAction::Hide {
                target: c"tmp".to_owned(),
                required: false,
            }),
        ];
        assert_eq!(flags(&ops[..1], &empty, c"tmp"), (None, None));
        assert_eq!(flags(&ops, &empty, c"tmp"), (by(1), by(1)));
    }

    /// A tmpfs of the sandbox's own at `target`.
    fn tmpfs(target: &CStr) -> MountOp {
        op(MountAction::Tmpfs {
            target: target.to_owned(),
            fs: FreshFs {
                fstype: c"tmpfs",
                params: &[],
                limits: None,
                attributes: rustix::mount::MountAttrFlags::empty(),
            },
        })
    }

    /// `source` bound at `target`.
    fn bind(source: &Path, target: &CStr) -> MountOp {
        op(MountAction::Bind {
            source: frozen(source),
            target: target.to_owned(),
            read_only: false,
            noexec: false,
        })
    }

    /// Where a lookup of `target` ends over `root` with `ops` in place, with
    /// the op whose mount holds it.
    fn led(root: &RootPlan, ops: &[MountOp], target: &CStr) -> Option<(String, Option<usize>)> {
        let found = Landings::read(ops, root).find(ops, target, Leaf::Followed)?;
        Some((found.path.into_string().unwrap(), found.within))
    }

    /// The path alone.
    fn path(root: &RootPlan, ops: &[MountOp], target: &CStr) -> Option<String> {
        led(root, ops, target).map(|(path, _)| path)
    }

    #[test]
    fn a_lookup_follows_the_roots_links_as_the_command_does() {
        let tree = linked_tree("landing-links");
        let root = plain(&tree);
        let at = |target: &CStr| path(&root, &[], target);
        // No link on the path leaves it as it is written.
        assert_eq!(at(c"usr/lib/app").as_deref(), Some("usr/lib/app"));
        // A relative link is read from the directory it is in, and an absolute
        // one from the root's top.
        assert_eq!(at(c"lib/app/f").as_deref(), Some("usr/lib/app/f"));
        assert_eq!(at(c"abs/f").as_deref(), Some("usr/lib/app/f"));
        // A link at the leaf is followed too, as a mount's target is.
        assert_eq!(at(c"lib").as_deref(), Some("usr/lib"));
        // `..` stays at the root's top.
        assert_eq!(at(c"lib/up/lib/app").as_deref(), Some("usr/lib/app"));
        // What the root does not hold is what the launch creates, link-free.
        assert_eq!(at(c"lib/new/dir").as_deref(), Some("usr/lib/new/dir"));
        assert_eq!(at(c"new/lib").as_deref(), Some("new/lib"));
        // A loop is given up, as the kernel gives one up.
        assert_eq!(at(c"loop/f"), None);
    }

    #[test]
    fn a_lookup_reads_the_mount_it_enters_rather_than_what_it_covers() {
        let tree = linked_tree("landing-mounted");
        let root = plain(&tree);
        // The root's `usr/lib/up` is out of view beneath a mount at `usr/lib`,
        // so nothing holds the name there.
        let covered = [tmpfs(c"usr/lib")];
        let up = Some(("usr/lib/up/x".to_string(), Some(0)));
        assert_eq!(led(&root, &covered, c"lib/up/x"), up);
        // A mount named through a link rests where the link leads, and a path
        // beneath it is in it by either name.
        let through = [tmpfs(c"lib/app")];
        for target in [c"lib/app/f", c"usr/lib/app/f", c"abs/f"] {
            let f = Some(("usr/lib/app/f".to_string(), Some(0)));
            assert_eq!(led(&root, &through, target), f, "{target:?}");
        }
        // `..` out of a mount is the directory the mount stands in.
        assert_eq!(
            path(&root, &[tmpfs(c"usr/lib/app")], c"back/f").as_deref(),
            Some("usr/lib/app/f"),
        );
        // A mount elsewhere changes nothing.
        let elsewhere = Some(("usr/lib/app".to_string(), None));
        assert_eq!(led(&root, &[tmpfs(c"usr/share")], c"lib/app"), elsewhere);
        // Past a name the build cannot look at, a `..` is one it cannot follow.
        let procfs = [op(MountAction::Procfs {
            target: c"proc".into(),
        })];
        symlink("/proc/self/../x", tree.join("through-proc")).unwrap();
        assert_eq!(path(&root, &procfs, c"through-proc"), None);
        assert_eq!(path(&root, &procfs, c"proc/a").as_deref(), Some("proc/a"));
    }

    #[test]
    fn a_link_that_leaves_a_bound_tree_is_followed_out_of_it() {
        let tree = Scratch::new("landing-leaves-root");
        for dir in ["work", "data", "deep/er", "real/stand"] {
            std::fs::create_dir_all(tree.join(dir)).unwrap();
        }
        symlink("real/stand", tree.join("alias")).unwrap();
        let bound = Scratch::new("landing-leaves-bound");
        std::fs::create_dir(bound.join("config")).unwrap();
        std::fs::write(bound.join("config/env"), b"").unwrap();
        // Absolute, back into the tree and out of it, and climbing out.
        symlink("/work/config/env", bound.join("env")).unwrap();
        symlink("/data", bound.join("out")).unwrap();
        symlink("../data/x", bound.join("up")).unwrap();
        symlink("../../../data/y", bound.join("past")).unwrap();
        let other = Scratch::new("landing-leaves-other");
        std::fs::write(other.join("x"), b"").unwrap();
        let root = plain(&tree);
        let ops = [bind(&other, c"data"), bind(&bound, c"work")];
        let led = |target: &CStr| led(&root, &ops, target);
        assert_eq!(led(c"work/env"), Some(("work/config/env".into(), Some(1))));
        assert_eq!(led(c"work/out/x"), Some(("data/x".into(), Some(0))));
        assert_eq!(led(c"work/up"), Some(("data/x".into(), Some(0))));
        assert_eq!(led(c"work/past"), Some(("data/y".into(), Some(0))));
        let landings = Landings::read(&ops, &root);
        let there = |target: &CStr| {
            let found = landings.find(&ops, target, Leaf::Followed).unwrap();
            found.is_there()
        };
        assert!(there(c"work/env") && there(c"work/up"));
        assert!(!there(c"work/past"));
        // A mount whose own name runs through a link stands where the link
        // leads, and that is what `..` climbs out into.
        let ops = [bind(&bound, c"alias")];
        assert_eq!(
            path(&root, &ops, c"alias/up").as_deref(),
            Some("real/data/x"),
        );
    }

    #[test]
    fn a_link_the_profile_makes_is_followed_where_it_is_made() {
        let tree = Scratch::new("landing-made-link");
        let link = |parent: &CStr, content: &CStr| {
            op(MountAction::Symlink {
                parent: parent.into(),
                leaf: c"link".into(),
                content: content.into(),
            })
        };
        let root = plain(&tree);
        let ops = [
            tmpfs(c"work"),
            link(c"", c"/work/d"),
            link(c"work/made", c"../e"),
        ];
        let led = |target: &CStr| led(&root, &ops, target);
        assert_eq!(led(c"link/f"), Some(("work/d/f".into(), Some(0))));
        assert_eq!(led(c"work/made/link"), Some(("work/e".into(), Some(0))));
        // The directory the link was made in stands from then on.
        let found = Landings::read(&ops, &root).find(&ops, c"work/made", Leaf::Followed);
        assert_eq!(found.unwrap().entry, Entry::Directory);
        // A tmpfs mounted over the link's directory covers it.
        let covered = [link(c"work", c"/elsewhere"), tmpfs(c"work")];
        let covered = Landings::read(&covered, &root)
            .find(&covered, c"work/link", Leaf::Followed)
            .unwrap();
        assert!(!covered.is_there());
    }

    #[test]
    fn the_hosts_root_is_read_from_the_hosts_own_tree() {
        let scratch = linked_tree("landing-host");
        // The scratch directory's own name, without whatever links the host
        // holds above it, as a root-relative path.
        let real = std::fs::canonicalize(&*scratch).unwrap();
        let relative = |path: &Path| frozen(path.strip_prefix("/").unwrap());
        let target = relative(&scratch.join("lib/app/f"));
        let leads = relative(&real.join("usr/lib/app/f")).into_string().unwrap();
        assert_eq!(path(&RootPlan::HostReadOnly, &[], &target), Some(leads));
    }

    #[test]
    fn a_root_of_the_sandboxes_own_holds_only_what_the_profile_makes() {
        let found = Landings::read(&[], &RootPlan::Empty)
            .find(&[], c"lib/app", Leaf::Followed)
            .unwrap();
        assert_eq!(found.path.as_c_str(), c"lib/app");
        assert!(!found.is_there());
    }

    /// Marks the directory at `path` opaque, as an unprivileged overlay does,
    /// or says why the filesystem cannot. The attribute is the overlay's own,
    /// which `Rooted::is_opaque` reads.
    fn mark_opaque(path: &Path, value: &[u8]) -> Result<(), Errno> {
        rustix::fs::setxattr(
            path,
            c"user.overlay.opaque",
            value,
            rustix::fs::XattrFlags::empty(),
        )
    }

    #[test]
    fn the_merged_view_decides_what_an_overlay_root_already_ships() {
        // Three layers as overlayfs stacks them: the upper over a middle lower
        // over the base. The base ships `etc/x` in every case below; what the
        // layers above do to it decides whether the merged view shows it.
        let scratch = Scratch::new("merged-presence");
        let (upper, middle, base) = (
            scratch.join("upper"),
            scratch.join("middle"),
            scratch.join("base"),
        );
        let reset = || {
            for layer in [&upper, &middle, &base] {
                let _ = crate::provision::remove_tree(layer, &IdentityMap::Single, None);
                std::fs::create_dir_all(layer.join("etc")).unwrap();
            }
            std::fs::write(base.join("etc/x"), b"shipped").unwrap();
        };
        let shown = |path: &CStr| {
            let root = overlay_root(&upper, &[&base, &middle]);
            let found = Landings::read(&[], &root).find(&[], path, Leaf::Named);
            found.expect("every layer can be read").entry
        };
        let presence = || shown(c"etc/x");
        let (absent, whited_out) = (
            Entry::Missing { whiteout: false },
            Entry::Missing { whiteout: true },
        );

        reset();
        assert_eq!(presence(), Entry::Other, "the base shows through");

        // A whiteout in the upper hides the base's entry. Creating the target
        // replaces it, which the removal has to undo, so it is told apart.
        reset();
        if !ferroday_cage_testkit::overlay::whiteout(&upper.join("etc/x")) {
            return;
        }
        assert_eq!(presence(), whited_out);

        // One in a lower hides it too, and stays where it is.
        reset();
        assert!(ferroday_cage_testkit::overlay::whiteout(
            &middle.join("etc/x")
        ));
        assert_eq!(presence(), absent);

        // A whiteout, or a file, where a directory above the target would have
        // to be hides everything beneath it.
        reset();
        std::fs::remove_dir(upper.join("etc")).unwrap();
        assert!(ferroday_cage_testkit::overlay::whiteout(&upper.join("etc")));
        assert_eq!(presence(), absent);
        reset();
        std::fs::remove_dir(middle.join("etc")).unwrap();
        std::fs::write(middle.join("etc"), b"").unwrap();
        assert_eq!(presence(), absent);

        // An entry in a higher layer is what the merged view shows, whatever
        // the layers below it hold.
        reset();
        std::fs::write(upper.join("etc/x"), b"").unwrap();
        assert!(ferroday_cage_testkit::overlay::whiteout(
            &middle.join("etc/x")
        ));
        assert_eq!(presence(), Entry::Other);

        // A directory above the target marked opaque hides what the layers
        // below hold in it. The marker's other value names a directory holding
        // whiteouts of another kind, and is not opaque.
        reset();
        if let Err(errno) = mark_opaque(&middle.join("etc"), b"y") {
            ferroday_cage_testkit::require::OVERLAY
                .skip(format!("this filesystem cannot hold a user xattr: {errno}"));
            return;
        }
        assert_eq!(presence(), absent);
        reset();
        mark_opaque(&middle.join("etc"), b"x").unwrap();
        assert_eq!(presence(), Entry::Other);

        // A symbolic link above the target, as a merged-usr layer carries one,
        // is resolved by the merged view across layers: the question passes to
        // the layers below, which carry the same link.
        reset();
        for layer in [&upper, &base] {
            std::fs::create_dir_all(layer.join("usr/lib")).unwrap();
            std::os::unix::fs::symlink("usr/lib", layer.join("lib")).unwrap();
        }
        crate::provision::remove_tree(&upper.join("usr"), &IdentityMap::Single, None).unwrap();
        std::fs::write(base.join("usr/lib/y"), b"").unwrap();
        assert_eq!(shown(c"lib/y"), Entry::Other);
        assert_eq!(shown(c"lib/z"), absent);
        // An upper that does not exist yet, as before the build creates it,
        // holds nothing, and a lower that cannot be opened leaves the question
        // open where nothing above it answered.
        let unmade = overlay_root(&scratch.join("unmade"), &[&base]);
        let found = Landings::read(&[], &unmade).find(&[], c"etc/x", Leaf::Named);
        assert_eq!(found.map(|found| found.entry), Some(Entry::Other));
        let unread = overlay_root(&upper, &[&scratch.join("gone"), &middle]);
        let found = Landings::read(&[], &unread).find(&[], c"etc/q", Leaf::Named);
        assert_eq!(found.map(|found| found.entry), Some(Entry::Unknown));
    }
}
