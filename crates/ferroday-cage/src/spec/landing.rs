//! Where a mount comes to rest in the sandbox's root, once the links the
//! root's own tree holds are followed.
//!
//! The build reads the profile by its paths ([`covers`]): a target at or
//! beneath an earlier mount's is in that mount, and the launch resolves it from
//! there. A target no earlier mount covers by name is looked up from the root
//! instead, through whatever links the root holds. `/lib/app` in a root whose
//! `lib` is a link to `usr/lib` comes to rest at `/usr/lib/app`, inside a tree
//! bound at `/usr/lib`, and the two paths do not say so.
//!
//! [`Landings`] follows those links as the launch's lookup does, with
//! `RESOLVE_IN_ROOT`'s rules, for the one question that needs it: whether a
//! mount stands in a tree the command can write.

use std::collections::VecDeque;
use std::ffi::{CStr, CString, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rustix::fs::FileType;

use super::target::{beneath, covers, join_target};
use crate::mechanism::{MountAction, MountOp, RootPlan, latest_cover};
use crate::provision::containment::MAX_FOLLOWS;
use crate::provision::rooted::Rooted;

/// Where one op's mount comes to rest.
#[derive(Debug, PartialEq, Eq)]
enum Landing {
    /// The op brings no mount to rest: a link, or a path made read-only, which
    /// shows the tree it found.
    Nothing,
    /// The root-relative path the mount stands at, with no link on it as far
    /// as the root's own tree reaches.
    At(CString),
    /// The root could not be read far enough to say.
    Unread,
}

/// Where each op of a profile comes to rest, in op order.
pub(super) struct Landings(Vec<Landing>);

impl Landings {
    /// Reads where each of `ops` comes to rest over `root`.
    ///
    /// A target beneath an earlier mount's by name rests in that mount, at its
    /// path beneath wherever the mount itself came to rest. Any other is
    /// walked from the root's top through the root's own tree, as it stands
    /// now: the build's reading, which a root changed before the launch
    /// outdates as it outdates every other.
    pub(super) fn read(ops: &[MountOp], root: &RootPlan) -> Landings {
        let tree = Tree::of(root);
        let mut landings: Vec<Landing> = Vec::with_capacity(ops.len());
        for (at, op) in ops.iter().enumerate() {
            let landing = match op.action.arrival() {
                Some((target, _)) if !shows_what_it_found(op) => {
                    match latest_cover(&ops[..at], target, |cover| !shows_what_it_found(cover.op)) {
                        Some(cover) => match &landings[cover.at] {
                            Landing::At(over) => Landing::At(below(over, cover.rest)),
                            Landing::Nothing | Landing::Unread => Landing::Unread,
                        },
                        None => tree
                            .walk(target, &landings)
                            .map_or(Landing::Unread, Landing::At),
                    }
                }
                _ => Landing::Nothing,
            };
            landings.push(landing);
        }
        Landings(landings)
    }

    /// Whether the mount of the `at`th of `ops` rests inside a tree an earlier
    /// op brought and `writable` takes: the latest earlier mount that stands
    /// above where this one comes to rest.
    ///
    /// Where the root could not be read far enough to place this mount, or an
    /// earlier one `writable` takes, the mount is taken to rest in such a
    /// tree wherever the profile brings one.
    pub(super) fn in_tree(
        &self,
        ops: &[MountOp],
        at: usize,
        writable: impl Fn(&MountOp) -> bool,
    ) -> bool {
        let earlier = || {
            (0..at)
                .rev()
                .filter_map(|index| Some((ops.get(index)?, self.0.get(index)?)))
        };
        if earlier().any(|(op, landing)| *landing == Landing::Unread && writable(op)) {
            return true;
        }
        let Some(Landing::At(target)) = self.0.get(at) else {
            return earlier().any(|(op, _)| writable(op));
        };
        earlier()
            .find_map(|(op, landing)| match landing {
                Landing::At(over) => beneath(over, target)
                    .filter(|rest| !rest.is_empty())
                    .map(|_| writable(op)),
                Landing::Nothing | Landing::Unread => None,
            })
            .unwrap_or(false)
    }
}

/// Whether `op` shows the tree it found rather than bringing one: a path made
/// read-only, which covers nothing a later path is placed beneath.
fn shows_what_it_found(op: &MountOp) -> bool {
    matches!(op.action, MountAction::ReadOnly { .. })
}

/// What a root's own tree holds at a path.
enum Entry {
    /// Nothing, so the launch creates what the rest of the path names.
    Missing,
    /// A symbolic link, and its target.
    Link(Vec<u8>),
    /// A directory, or anything else a lookup does not follow.
    Other,
}

/// The directories a root's tree is read from, in the order its view consults
/// them: the root filesystem, or an overlay's upper and then its lowers from
/// the last stacked down to the base.
struct Tree {
    /// The layers, or `None` where one could not be opened, so nothing of the
    /// tree can be read.
    layers: Option<Vec<Rooted>>,
}

impl Tree {
    /// The tree `root` is made of. An empty root holds only what the profile
    /// puts in it, and a restriction mounts nothing, so neither has one.
    fn of(root: &RootPlan) -> Tree {
        let path = |frozen: &CStr| Path::new(OsStr::from_bytes(frozen.to_bytes())).to_path_buf();
        let layers = match root {
            RootPlan::Empty | RootPlan::Host => Vec::new(),
            RootPlan::HostReadOnly => vec![Path::new("/").to_path_buf()],
            RootPlan::Bind(rootfs) => vec![path(rootfs)],
            RootPlan::Overlay { overlay, .. } => {
                std::iter::once(overlay.upper_path().to_path_buf())
                    .chain(overlay.lower_paths().into_iter().rev())
                    .collect()
            }
        };
        Tree {
            layers: layers
                .iter()
                .map(|layer| Rooted::open(layer).ok())
                .collect(),
        }
    }

    /// What the tree holds at the root-relative `path`, whose directories hold
    /// no link, or `None` where it cannot be read.
    ///
    /// The first layer holding an entry decides, and a whiteout there is no
    /// entry. Each layer is read on its own, so a link at a directory of
    /// `path` in a layer beneath the first is followed inside that layer:
    /// right for the links a provisioned root carries, since every layer that
    /// has one has the same one.
    fn entry(&self, path: &CStr) -> Option<Entry> {
        let relative = Path::new(OsStr::from_bytes(path.to_bytes()));
        for layer in self.layers.as_ref()? {
            let Some(stat) = layer.stat(relative).ok()? else {
                continue;
            };
            if Rooted::is_whiteout(&stat) {
                return Some(Entry::Missing);
            }
            if FileType::from_raw_mode(stat.st_mode) != FileType::Symlink {
                return Some(Entry::Other);
            }
            // A link replaced since the `stat` reads as no link, and is unread.
            return layer.link_target(relative).ok()?.map(Entry::Link);
        }
        Some(Entry::Missing)
    }

    /// Where a lookup of the root-relative `target` from the root's top ends,
    /// with the mounts `mounted` records in place, or `None` where the tree
    /// cannot be read far enough to say.
    ///
    /// Links resolve as `RESOLVE_IN_ROOT` resolves them: an absolute one from
    /// the root's top, where `..` stays. A second walk of links beside
    /// [`real_path`](crate::provision::containment), which names a directory
    /// that exists in one tree: this one reads an overlay's layers, places a
    /// path the root does not hold yet, and stops where a mount of the
    /// profile's stands. The walk reads the root's tree only
    /// as far as it is the tree in view. Once a step enters an earlier mount,
    /// what lies beneath is that mount's, and once a name is missing, the rest
    /// is what the launch creates; either way the rest of the path is taken as
    /// it is written, and a `..` left in it then is one the walk cannot follow.
    fn walk(&self, target: &CStr, mounted: &[Landing]) -> Option<CString> {
        // The names walked so far, with no link among them.
        let mut real: Vec<Vec<u8>> = Vec::new();
        let mut pending: VecDeque<Vec<u8>> = names(target.to_bytes()).collect();
        let mut follows = 0u32;
        while let Some(name) = pending.pop_front() {
            if matches!(name.as_slice(), b"..") {
                real.pop();
                continue;
            }
            real.push(name);
            let step = joined(&real)?;
            let entered = mounted
                .iter()
                .any(|landing| matches!(landing, Landing::At(over) if covers(over, &step)));
            let entry = if entered {
                Entry::Missing
            } else {
                self.entry(&step)?
            };
            match entry {
                Entry::Other => {}
                Entry::Link(link) => {
                    follows += 1;
                    if follows > MAX_FOLLOWS {
                        return None;
                    }
                    real.pop();
                    if link.first() == Some(&b'/') {
                        real.clear();
                    }
                    for name in names(&link).rev() {
                        pending.push_front(name);
                    }
                }
                Entry::Missing => {
                    if pending.iter().any(|name| matches!(name.as_slice(), b"..")) {
                        return None;
                    }
                    real.extend(pending);
                    break;
                }
            }
        }
        joined(&real)
    }
}

/// The root-relative path of `names`, the root's top for none.
fn joined(names: &[Vec<u8>]) -> Option<CString> {
    CString::new(names.join(&b'/')).ok()
}

/// The root-relative path `rest` names beneath `over`, which is `over` itself
/// where `rest` is empty.
fn below(over: &CStr, rest: &CStr) -> CString {
    match rest.is_empty() {
        true => over.to_owned(),
        false => join_target(over, rest),
    }
}

/// The names of `path` a lookup steps through: its components, without the
/// empty ones and the `.` ones, which name the directory they stand in. `..`
/// is among them, since a link's target holds one as readily as a name.
fn names(path: &[u8]) -> impl DoubleEndedIterator<Item = Vec<u8>> + '_ {
    path.split(|&byte| byte == b'/')
        .filter(|name| !name.is_empty() && *name != b".")
        .map(<[u8]>::to_vec)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;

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

    /// The tree a plain root at `tree` is read from.
    fn plain(tree: &Scratch) -> Tree {
        let rootfs = CString::new(tree.as_os_str().as_bytes()).unwrap();
        Tree::of(&RootPlan::Bind(rootfs))
    }

    /// Where `tree` places `target` with `mounted` in place.
    fn walked(tree: &Tree, target: &CStr, mounted: &[&CStr]) -> Option<CString> {
        let mounted: Vec<Landing> = mounted
            .iter()
            .map(|over| Landing::At((*over).to_owned()))
            .collect();
        tree.walk(target, &mounted)
    }

    #[test]
    fn a_walk_follows_the_roots_links_as_a_lookup_in_the_root_does() {
        let scratch = linked_tree("landing-links");
        let tree = plain(&scratch);
        let at = |target: &CStr| walked(&tree, target, &[]);
        // No link on the path leaves it as it is written.
        assert_eq!(at(c"usr/lib/app"), Some(c"usr/lib/app".to_owned()));
        // A relative link is read from the directory it is in, and an absolute
        // one from the root's top.
        assert_eq!(at(c"lib/app/f"), Some(c"usr/lib/app/f".to_owned()));
        assert_eq!(at(c"abs/f"), Some(c"usr/lib/app/f".to_owned()));
        // A link at the leaf is followed too, as a mount's target is.
        assert_eq!(at(c"lib"), Some(c"usr/lib".to_owned()));
        // `..` stays at the root's top.
        assert_eq!(at(c"lib/up/lib/app"), Some(c"usr/lib/app".to_owned()));
        // What the root does not hold is what the launch creates, link-free.
        assert_eq!(at(c"lib/new/dir"), Some(c"usr/lib/new/dir".to_owned()));
        assert_eq!(at(c"new/lib"), Some(c"new/lib".to_owned()));
        // A loop is given up, as the kernel gives one up.
        assert_eq!(at(c"loop/f"), None);
    }

    #[test]
    fn a_walk_stops_reading_the_root_where_an_earlier_mount_stands() {
        let scratch = linked_tree("landing-mounted");
        let tree = plain(&scratch);
        // The root's `usr/lib/up` is out of view beneath a mount at `usr/lib`,
        // so the path beneath is taken as it is written.
        assert_eq!(
            walked(&tree, c"lib/app/f", &[c"usr/lib"]),
            Some(c"usr/lib/app/f".to_owned()),
        );
        // A link beneath the mount is the mount's to hold, and is not read.
        assert_eq!(
            walked(&tree, c"lib/up/lib", &[c"usr/lib/up"]),
            Some(c"usr/lib/up/lib".to_owned()),
        );
        // A `..` past where the mount is entered would climb a tree the build
        // does not see.
        assert_eq!(
            walked(&tree, c"back/f", &[]),
            Some(c"usr/lib/app/f".to_owned())
        );
        assert_eq!(walked(&tree, c"back/f", &[c"usr/lib/app"]), None);
        // A mount elsewhere changes nothing.
        assert_eq!(
            walked(&tree, c"lib/app", &[c"usr/share"]),
            Some(c"usr/lib/app".to_owned()),
        );
    }

    #[test]
    fn an_overlays_layers_are_read_upper_first() {
        let base = linked_tree("landing-overlay-base");
        let upper = Scratch::new("landing-overlay-upper");
        let tree = Tree {
            layers: Some(vec![
                Rooted::open(&upper).unwrap(),
                Rooted::open(&base).unwrap(),
            ]),
        };
        // The base's link shows through an upper that says nothing of it.
        assert_eq!(
            walked(&tree, c"lib/app", &[]),
            Some(c"usr/lib/app".to_owned())
        );
        // A directory the upper holds at the name is what the view shows.
        std::fs::create_dir(upper.join("abs")).unwrap();
        assert_eq!(walked(&tree, c"abs/f", &[]), Some(c"abs/f".to_owned()));
        // A tree that cannot be opened is one nothing is read from.
        let unread = Tree { layers: None };
        assert_eq!(walked(&unread, c"lib/app", &[]), None);
    }

    #[test]
    fn the_hosts_root_is_read_from_the_hosts_own_tree() {
        let scratch = linked_tree("landing-host");
        // The scratch directory's own name, without whatever links the host
        // holds above it, as a root-relative path.
        let real = std::fs::canonicalize(&*scratch).unwrap();
        let relative = |path: &Path| {
            let path = path.strip_prefix("/").unwrap();
            CString::new(path.as_os_str().as_bytes()).unwrap()
        };
        let tree = Tree::of(&RootPlan::HostReadOnly);
        assert_eq!(
            walked(&tree, &relative(&scratch.join("lib/app/f")), &[]),
            Some(relative(&real.join("usr/lib/app/f"))),
        );
    }

    #[test]
    fn a_root_of_the_sandboxes_own_has_no_tree_to_read() {
        let tree = Tree::of(&RootPlan::Empty);
        assert_eq!(walked(&tree, c"lib/app", &[]), Some(c"lib/app".to_owned()));
    }
}
