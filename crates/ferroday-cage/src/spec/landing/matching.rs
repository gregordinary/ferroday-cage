//! The entries beneath a directory of the sandbox's whose names match a pattern:
//! what a hide by pattern hides.
//!
//! The walk is over the trees [`Landings`] places the profile's paths in, so it
//! sees what the command will: a bind's source where one stands, an overlay's
//! merged view, and nothing of what an earlier hide or tmpfs covers. A name it
//! could not read is one it could miss, so whatever stops it is an answer of its
//! own, [`Unmatched`], and never an empty one.

use std::collections::{BTreeSet, HashSet};
use std::ffi::{CStr, CString, OsStr};
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::rc::Rc;

use rustix::fs::{FileType, OFlags};
use rustix::io::Errno;

use super::{Entry, Found, Landing, Landings, Leaf, Lost, Opened, Shows, names};
use crate::glob::NamePattern;
use crate::mechanism::{MountAction, MountOp};
use crate::provision::containment::{dir_entries, open_child_dir};
use crate::provision::rooted::Rooted;
use crate::spec::target::{beneath, covers, join_target};

/// Why the entries a pattern names could not all be told.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::spec) enum Unmatched {
    /// A directory of the walk could not be read, and may hold one.
    Unread {
        /// The directory, root-relative.
        directory: CString,
        /// What kept it from being read.
        reason: &'static str,
    },
    /// More match than were asked for.
    TooMany,
}

const NOT_A_DIRECTORY: &str = "it is not a directory";
const NOT_SEARCHABLE: &str = "this process may not list and search it";
const UNPLACED: &str = "where the path or an earlier mount leads cannot be told";
const UNSEEN: &str = "a raw mount brought it, and the build does not look into one";

/// What a walk for names looks for.
pub(in crate::spec) struct Wanted<'a> {
    /// The patterns, any of which a name is to match.
    pub(in crate::spec) names: &'a [NamePattern<'a>],
    /// How many entries may match.
    pub(in crate::spec) most: usize,
    /// Whether the command holds the caller's identity and no other, so that a
    /// directory another user closed to the caller is closed to it too.
    pub(in crate::spec) as_caller: bool,
}

impl Wanted<'_> {
    /// Whether an entry named `name` is one of them.
    fn takes(&self, name: &[u8]) -> bool {
        self.names.iter().any(|pattern| pattern.matches(name))
    }
}

/// The names a directory holds, in order, each with whether the listing says it
/// is a directory.
type Names = Vec<(Vec<u8>, bool)>;

/// A directory of a walk that is still to be listed.
struct Pending {
    /// Its root-relative path, with no link on it.
    path: CString,
    /// How it is reached, where it is known that the profile makes nothing
    /// beneath it.
    alone: Option<Alone>,
}

/// How a walk reaches a directory the profile makes nothing beneath, which is
/// by its path where nothing better is known.
#[derive(Clone, Default)]
struct Alone {
    /// The directory above it, where that one was listed this way and said that
    /// this is a directory.
    above: Option<Above>,
}

/// A directory a walk has listed, for those it found in it.
#[derive(Clone)]
struct Above {
    /// The directory, held open, or `None` deeper than [`MOST_HELD`], where
    /// those in it are reached by their paths.
    dir: Option<Rc<OwnedFd>>,
    /// How many directories the walk has listed from descriptors down to it.
    depth: usize,
}

/// How many directories a walk holds open at once, one at each level it is
/// beneath. The descriptors are the calling program's.
const MOST_HELD: usize = 64;

impl Landings {
    /// The root-relative paths of the entries beneath `directory` that `wanted`
    /// takes, sorted, with all of `ops` in place, which are those placed.
    ///
    /// A path is where the entry is, with no link above it. An entry that is a
    /// link is one where it leads to something, which one that is dangling or
    /// leads round in a loop does not, and two that lead to one entry
    /// are one, as is one an earlier hide stands at. A directory that matches is
    /// an entry like any other, and what is beneath it is not looked at.
    pub(in crate::spec) fn matching(
        &self,
        ops: &[MountOp],
        directory: &CStr,
        wanted: &Wanted<'_>,
    ) -> Result<Vec<CString>, Unmatched> {
        let unread = |directory: &CStr, reason| Unmatched::Unread {
            directory: directory.to_owned(),
            reason,
        };
        if self.placed.iter().any(|p| p.landing == Landing::Unread) {
            return Err(unread(directory, UNPLACED));
        }
        let Some(top) = self.find(ops, directory, Leaf::Followed) else {
            return Err(unread(directory, UNPLACED));
        };
        match top.entry {
            Entry::Missing { .. } => return Ok(Vec::new()),
            Entry::Directory => {}
            Entry::Other => return Err(unread(directory, NOT_A_DIRECTORY)),
            Entry::Link(_) | Entry::Unknown => return Err(unread(directory, NOT_SEARCHABLE)),
        }
        // What the profile itself puts beneath the directory. A directory of the
        // walk with none of it beneath has one tree for all that is beneath it.
        let made: Vec<&CStr> = self
            .made()
            .filter(|made| lies_beneath(made, &top.path))
            .collect();
        let mut matched = Vec::new();
        let mut leads_to = HashSet::new();
        let mut pending = vec![Pending {
            path: top.path,
            alone: None,
        }];
        while let Some(Pending {
            path: directory,
            alone,
        }) = pending.pop()
        {
            let alone = alone.or_else(|| {
                let beneath = |made: &&CStr| lies_beneath(made, &directory);
                (!made.iter().any(beneath)).then(Alone::default)
            });
            let directly = alone
                .as_ref()
                .and_then(|alone| self.listed_directly(ops.len(), &directory, alone, wanted));
            let (listed, beneath) = match directly {
                Some((listed, beneath)) => (listed, Some(beneath)),
                None => {
                    // The directory above said that this is one, and has not
                    // been asked whether it lets this process look.
                    if alone.is_some_and(|alone| alone.above.is_some()) {
                        let above = above(&directory);
                        match self.entry(ops.len(), &directory) {
                            Entry::Directory => {}
                            Entry::Unknown if !self.is_closed(ops, &above, wanted) => {
                                return Err(unread(&above, NOT_SEARCHABLE));
                            }
                            _ => continue,
                        }
                    }
                    match self.listed(ops, &directory, wanted) {
                        Ok(listed) => {
                            (listed.into_iter().map(|name| (name, false)).collect(), None)
                        }
                        Err(NOT_SEARCHABLE) if self.is_closed(ops, &directory, wanted) => continue,
                        Err(reason) => return Err(unread(&directory, reason)),
                    }
                }
            };
            for (name, is_directory) in listed {
                let takes = wanted.takes(&name);
                let name = CString::new(name).expect("a directory entry's name holds no NUL");
                let path = join_target(&directory, &name);
                if is_directory && !takes {
                    pending.push(Pending {
                        path,
                        alone: beneath.clone(),
                    });
                    continue;
                }
                match self.entry(ops.len(), &path) {
                    // Gone since it was listed, or not in the merged view.
                    Entry::Missing { .. } => {}
                    Entry::Directory if !takes => pending.push(Pending { path, alone: None }),
                    Entry::Unknown if self.is_closed(ops, &directory, wanted) => {}
                    Entry::Unknown => return Err(unread(&directory, NOT_SEARCHABLE)),
                    _ if !takes => {}
                    Entry::Directory | Entry::Other | Entry::Link(_) => {
                        // One the build cannot follow is hidden by its name,
                        // which the launch does or fails at.
                        let shows_nothing = match self.look_up(ops, &path, Leaf::Followed) {
                            Ok(led) if matches!(led.entry, Entry::Missing { .. }) => true,
                            Ok(led) => self.is_hidden(ops, &led) || !leads_to.insert(led.path),
                            Err(Lost::Loops) => true,
                            Err(Lost::Unread) => false,
                        };
                        if shows_nothing {
                            continue;
                        }
                        if matched.len() == wanted.most {
                            return Err(Unmatched::TooMany);
                        }
                        matched.push(path);
                    }
                }
            }
        }
        matched.sort();
        Ok(matched)
    }

    /// The paths the profile itself makes something at: each mount's, and each
    /// link's.
    fn made(&self) -> impl Iterator<Item = &CStr> {
        self.placed.iter().flat_map(|placed| {
            let link = placed.link.as_ref().map(|(link, _)| link.as_c_str());
            link.into_iter().chain(placed.landing.path())
        })
    }

    /// [`listed`](Self::listed) for a directory the profile makes nothing
    /// beneath, reached as `alone` says: the names, and how a directory among
    /// them is reached.
    ///
    /// Everything beneath such a directory is in the one tree it is in, so where
    /// that tree is one directory of the host's, the walk can go on from the
    /// directory's own descriptor, and takes an entry to be what its directory
    /// says it is. `None` for any other tree, and where the directory could not
    /// be opened or read, whose reason is `listed`'s to give.
    fn listed_directly(
        &self,
        before: usize,
        directory: &CStr,
        alone: &Alone,
        wanted: &Wanted<'_>,
    ) -> Option<(Names, Alone)> {
        let (tree, rest) = self.holder(before, directory);
        if !matches!(tree.shows, Shows::Layers { merged: false, .. }) {
            return None;
        }
        let dir = match &alone.above {
            Some(Above { dir: Some(dir), .. }) => {
                let name = names(directory.to_bytes()).next_back()?;
                open_child_dir(&**dir, &*name, OFlags::RDONLY).ok()?
            }
            _ => {
                let layer = tree.opened()?.layers.first()?;
                layer.open_to_list(as_path(rest)).ok()?
            }
        };
        let mut listed = Vec::new();
        for entry in dir_entries(dir.as_fd()).ok()? {
            let entry = entry.ok()?;
            let name = entry.file_name().to_bytes();
            let (is, may_be) = match entry.file_type() {
                FileType::Directory => (true, true),
                FileType::Unknown => (false, true),
                _ => (false, false),
            };
            if may_be || wanted.takes(name) {
                listed.push((name.to_vec(), is));
            }
        }
        listed.sort_unstable();
        let depth = alone.above.as_ref().map_or(0, |above| above.depth) + 1;
        let beneath = Alone {
            above: Some(Above {
                dir: (depth <= MOST_HELD).then(|| Rc::new(dir)),
                depth,
            }),
        };
        Some((listed, beneath))
    }

    /// The names in `directory`, a path with no link on it, that may be ones to
    /// hide or directories to walk: a few besides, for the caller to look at,
    /// and none it has to.
    fn listed(
        &self,
        ops: &[MountOp],
        directory: &CStr,
        wanted: &Wanted<'_>,
    ) -> Result<BTreeSet<Vec<u8>>, &'static str> {
        let mut found = BTreeSet::new();
        let (tree, rest) = self.holder(ops.len(), directory);
        match &tree.shows {
            Shows::Own | Shows::File => {}
            // The kernel's own files, which are nobody's to name.
            Shows::Unseen
                if self.top(ops.len(), directory).is_some_and(|at| {
                    matches!(
                        ops[at].action,
                        MountAction::Procfs { .. } | MountAction::Devpts { .. }
                    )
                }) => {}
            Shows::Unseen => return Err(UNSEEN),
            Shows::Layers { .. } => {
                let opened = tree.opened().ok_or(UNSEEN)?;
                if !opened.whole {
                    return Err(NOT_SEARCHABLE);
                }
                for layer in &opened.layers {
                    let names = layer.names_where(as_path(rest), |name, may_be_directory| {
                        may_be_directory || wanted.takes(name)
                    });
                    found.extend(names.map_err(|_| NOT_SEARCHABLE)?);
                }
            }
        }
        // What the profile itself puts there: a mount's target, a link, and the
        // directories on the way to either.
        found.extend(
            self.made()
                .filter(|made| lies_beneath(made, directory))
                .filter_map(|made| match directory.is_empty() {
                    true => Some(made),
                    false => beneath(directory, made),
                })
                .filter_map(|made| names(made.to_bytes()).next()),
        );
        Ok(found)
    }

    /// Whether `directory`, which this process could not read, is one the
    /// command cannot search either: it belongs to another user, who lets the
    /// caller open nothing in it, and the command is the caller.
    ///
    /// The kernel gives a user namespace's root no power over a directory whose
    /// owner the namespace does not map. A directory that can be searched but
    /// not listed is not closed: a name in it can be guessed.
    fn is_closed(&self, ops: &[MountOp], directory: &CStr, wanted: &Wanted<'_>) -> bool {
        let (tree, rest) = self.holder(ops.len(), directory);
        let closed = |layer: &Rooted| match layer.stat(as_path(rest)) {
            Ok(None) => true,
            Ok(Some(stat)) => {
                let probed = CString::new(rest.to_bytes()).map(|rest| join_target(&rest, c"entry"));
                stat.stat().st_uid != rustix::process::geteuid().as_raw()
                    && probed.is_ok_and(|probed| {
                        layer
                            .stat(as_path(&probed))
                            .is_err_and(|err| is_denied(&err))
                    })
            }
            Err(_) => false,
        };
        wanted.as_caller
            && tree
                .opened()
                .is_some_and(|Opened { layers, whole, .. }| *whole && layers.iter().all(closed))
    }

    /// Whether what `led` names is an earlier hide's own.
    fn is_hidden(&self, ops: &[MountOp], led: &Found) -> bool {
        led.is_mount_root()
            && led
                .within()
                .is_some_and(|at| matches!(ops[at].action, MountAction::Hide { .. }))
    }
}

/// Whether `err` is a permission refused.
fn is_denied(err: &io::Error) -> bool {
    Errno::from_io_error(err) == Some(Errno::ACCESS)
}

/// Whether the root-relative `path` is beneath `directory`, whose path is empty
/// where it is the root itself.
fn lies_beneath(path: &CStr, directory: &CStr) -> bool {
    path != directory && (directory.is_empty() || covers(directory, path))
}

/// The root-relative path of the directory `path` is in, empty where that is the
/// root.
fn above(path: &CStr) -> CString {
    let above = as_path(path).parent().unwrap_or(Path::new(""));
    CString::new(above.as_os_str().as_bytes()).expect("a part of a C string holds no NUL")
}

/// A frozen path as the host's calls take one.
fn as_path(path: &CStr) -> &Path {
    Path::new(OsStr::from_bytes(path.to_bytes()))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;
    use crate::mechanism::{OverlayPlan, RootPlan};

    /// The entries of the overlay root of `lowers`, base first, under `upper`
    /// whose name matches `pattern`.
    fn merged(upper: &Path, lowers: &[&Path], pattern: &str) -> Vec<String> {
        let frozen = |path: &Path| CString::new(path.as_os_str().as_bytes()).unwrap();
        let root = RootPlan::Overlay {
            base: frozen(lowers[0]),
            overlay: OverlayPlan {
                lower: lowers.iter().map(|lower| frozen(lower)).collect(),
                upper: frozen(upper),
                work: frozen(&upper.with_extension("work")),
            },
            read_only: false,
        };
        let names = [NamePattern::first(pattern.as_bytes()).0];
        let wanted = Wanted {
            names: &names,
            most: 16,
            as_caller: true,
        };
        let found = Landings::over(&root).matching(&[], c"work", &wanted);
        let found = found.expect("the layers can be read").into_iter();
        found.map(|path| path.into_string().unwrap()).collect()
    }

    /// Over an overlay the names are the merged view's: every layer's, less what
    /// one above hides.
    #[test]
    fn the_names_of_an_overlay_are_those_its_merged_view_shows() {
        let base = Scratch::new("matching-base");
        let second = Scratch::new("matching-second");
        let upper = Scratch::new("matching-upper");
        std::fs::create_dir_all(base.join("work/dir")).unwrap();
        std::fs::create_dir_all(base.join("work/linked")).unwrap();
        for file in ["a.pem", "gone.pem", "dir/b.pem", "linked/c.pem"] {
            std::fs::write(base.join("work").join(file), b"").unwrap();
        }
        std::fs::create_dir_all(second.join("work/dir")).unwrap();
        std::fs::write(second.join("work/dir/d.pem"), b"").unwrap();
        std::fs::create_dir_all(upper.join("work")).unwrap();
        // A link over a directory hides it, and is not walked.
        symlink("dir", upper.join("work/linked")).unwrap();
        if !ferroday_cage_testkit::overlay::whiteout(&upper.join("work/gone.pem")) {
            return;
        }
        assert_eq!(
            merged(&upper, &[&base, &second], "*.pem"),
            ["work/a.pem", "work/dir/b.pem", "work/dir/d.pem"],
        );
        // An upper that does not exist yet holds nothing.
        assert_eq!(
            merged(&upper.join("later"), &[&base], "?.pem"),
            ["work/a.pem", "work/dir/b.pem", "work/linked/c.pem"],
        );
    }

    /// The plan of a root that is `tree`.
    fn plain(tree: &Path) -> RootPlan {
        RootPlan::Bind {
            rootfs: CString::new(tree.as_os_str().as_bytes()).unwrap(),
            read_only: false,
        }
    }

    /// The entries of `tree` named `key`, with `ops` over it.
    fn keys(tree: &Path, ops: &[MountOp]) -> Result<Vec<String>, Unmatched> {
        let root = plain(tree);
        let names = [NamePattern::first(b"key").0];
        let wanted = Wanted {
            names: &names,
            most: 256,
            as_caller: true,
        };
        let found = Landings::read(ops, &root).matching(ops, c"", &wanted)?;
        Ok(found
            .into_iter()
            .map(|path| path.into_string().unwrap())
            .collect())
    }

    /// A walk finds the same names whether a directory is reached from the one
    /// above it, as one the profile makes nothing beneath is, or by its path,
    /// as the directories above a mount are, however deep the tree is.
    #[test]
    fn a_tree_is_walked_to_the_bottom_whatever_is_mounted_in_it() {
        let tree = Scratch::new("matching-deep");
        let deepest = MOST_HELD + 6;
        let mut expected = Vec::new();
        let mut path = String::new();
        for _ in 0..deepest {
            // Two directories at each level, so the walk leaves one behind to
            // come back to.
            for name in ["a", "b"] {
                std::fs::create_dir_all(tree.join(format!("{path}{name}"))).unwrap();
            }
            std::fs::write(tree.join(format!("{path}a/key")), b"").unwrap();
            expected.push(format!("{path}a/key"));
            path.push_str("b/");
        }
        // A link that leads to an entry found already is that entry again, and
        // so is one found before it.
        symlink("key", tree.join("a/also")).unwrap();
        symlink("a/key", tree.join("key")).unwrap();
        expected[0] = "key".to_string();
        expected.sort();
        assert_eq!(keys(&tree, &[]).unwrap(), expected);

        // A mount at the bottom has every directory above it asked what the
        // profile puts in it.
        let over = MountOp {
            dirs: Vec::new(),
            create_file: None,
            action: MountAction::Hide {
                target: CString::new(format!("{path}a")).unwrap(),
                required: false,
            },
        };
        std::fs::create_dir(tree.join(format!("{path}a"))).unwrap();
        assert_eq!(keys(&tree, &[over]).unwrap(), expected);
    }

    /// A walk from the root's own top sees what a mount brings at a name the
    /// root does not hold, as one from any other directory does.
    #[test]
    fn a_mount_at_the_top_of_the_root_is_walked_from_the_root() {
        let tree = Scratch::new("matching-top");
        let source = Scratch::new("matching-top-source");
        std::fs::write(source.join("key"), b"").unwrap();
        let bind = MountOp {
            dirs: Vec::new(),
            create_file: None,
            action: MountAction::Bind {
                source: CString::new(source.as_os_str().as_bytes()).unwrap(),
                target: c"made".to_owned(),
                read_only: true,
                noexec: false,
            },
        };
        assert_eq!(keys(&tree, &[bind]).unwrap(), ["made/key"]);
    }

    /// What keeps the walk from a directory names the directory: the one that
    /// cannot be listed, or the one above it where that cannot be searched.
    #[test]
    fn a_walk_names_the_directory_it_is_kept_from() {
        use ferroday_cage_testkit::require;
        use std::os::unix::fs::PermissionsExt;

        if !require::not_root("a mode keeps nothing from root") {
            return;
        }
        let tree = Scratch::new("matching-kept-out");
        std::fs::create_dir_all(tree.join("a/b/c")).unwrap();
        for (mode, named) in [(0o300, c"a/b"), (0o600, c"a/b"), (0o000, c"a/b")] {
            let closed = tree.join("a/b");
            std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(mode)).unwrap();
            let walked = keys(&tree, &[]);
            std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(
                walked,
                Err(Unmatched::Unread {
                    directory: named.to_owned(),
                    reason: NOT_SEARCHABLE,
                }),
                "{mode:o}",
            );
        }
    }

    /// A directory another user closed to the caller is closed to a command that
    /// is the caller, and to no other, which its user namespace may map the
    /// owner in.
    #[test]
    fn a_directory_closed_to_the_caller_is_passed_over_where_the_command_is_the_caller() {
        // One the host has: root's own, closed to everyone else.
        let closed = Path::new("/root");
        if rustix::process::geteuid().is_root()
            || std::fs::read_dir(closed).is_ok()
            || std::fs::metadata(closed.join(".")).is_ok()
        {
            ferroday_cage_testkit::require::premise_unmet("/root is open to this user");
            return;
        }
        let names = [NamePattern::first(b"*").0];
        let walk = |as_caller| {
            let wanted = Wanted {
                names: &names,
                most: 16,
                as_caller,
            };
            Landings::over(&RootPlan::HostReadOnly).matching(&[], c"root", &wanted)
        };
        assert_eq!(walk(true), Ok(Vec::new()));
        assert_eq!(
            walk(false),
            Err(Unmatched::Unread {
                directory: c"root".to_owned(),
                reason: NOT_SEARCHABLE,
            })
        );
    }
}
