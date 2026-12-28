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
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rustix::io::Errno;

use super::{Entry, Found, Landing, Landings, Leaf, Lost, Opened, Shows, names};
use crate::glob::NamePattern;
use crate::mechanism::{MountAction, MountOp};
use crate::provision::rooted::Rooted;
use crate::spec::target::{beneath, join_target};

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
        let mut matched = Vec::new();
        let mut leads_to = HashSet::new();
        let mut pending = vec![top.path];
        while let Some(directory) = pending.pop() {
            let listed = match self.listed(ops, &directory, wanted) {
                Ok(listed) => listed,
                Err(NOT_SEARCHABLE) if self.is_closed(ops, &directory, wanted) => continue,
                Err(reason) => return Err(unread(&directory, reason)),
            };
            for name in listed {
                let takes = wanted.takes(&name);
                let name = CString::new(name).expect("a directory entry's name holds no NUL");
                let path = join_target(&directory, &name);
                match self.entry(ops.len(), &path) {
                    // Gone since it was listed, or not in the merged view.
                    Entry::Missing { .. } => {}
                    Entry::Directory if !takes => pending.push(path),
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
        for placed in &self.placed {
            let link = placed.link.as_ref().map(|(link, _)| link.as_c_str());
            found.extend(
                link.into_iter()
                    .chain(placed.landing.path())
                    .filter_map(|made| beneath(directory, made))
                    .filter_map(|made| names(made.to_bytes()).next()),
            );
        }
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
            eprintln!("skipping: /root is open to this user");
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
