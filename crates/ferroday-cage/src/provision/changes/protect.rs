//! The paths an apply refuses to change unless its caller says otherwise: where
//! a tool acts on what it finds before the user runs anything of the project's
//! ([`Protected::defaults`]), and those the caller adds.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use super::apply::removes;
use super::{Change, EntryKind};
use crate::path::is_ordinary_component;

/// A path an [`Apply`] refuses to change.
///
/// Either a path from the target's top, which covers what lies beneath it, or
/// a name at any depth, which covers every entry of that name and what lies
/// beneath each. A change touches one where it lies at or beneath it, where it
/// removes or replaces a directory the target holds it in, and where it leaves
/// anything but a directory above a protected path: a symbolic link added at
/// `.github` would have `.github/workflows` resolve wherever it points.
///
/// Names are compared without regard to ASCII case, as a directory whose
/// filesystem looks names up case-insensitively, such as an ext4 directory
/// with casefolding on, resolves `.GIT` to `.git`. The other folds such a
/// directory makes, the long `ſ` to `s` among them, are not.
///
/// A change's path is relative and holds ordinary names alone, so what is
/// protected is read into that form, by [`path`](Self::path) and
/// [`name`](Self::name) where it is made and by [`Apply`] where it is given one
/// made otherwise. What cannot be read into it names nothing a change could
/// touch, and is not passed over for that: it protects everything, so an apply
/// given one refuses every change, naming it.
///
/// [`defaults`](Self::defaults) is the set an apply starts from.
///
/// [`Apply`]: crate::provision::Apply
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Protected {
    /// A path from the target's top, and what lies beneath it.
    Path(PathBuf),
    /// Every entry of this name, at any depth, and what lies beneath each.
    Name(OsString),
}

impl Protected {
    /// A path from the target's top, such as `.github/workflows`.
    ///
    /// A leading `/` is the target's top, and a `.` and a trailing `/` say
    /// nothing. A `..` climbs back over the name before it, as the path's text
    /// has it: an apply follows no link, so the directory it climbs from is the
    /// one named. A path naming the top itself, an empty one, one that climbs
    /// above the top, and one holding a NUL protect the whole target.
    pub fn path(path: impl AsRef<Path>) -> Protected {
        let path = path.as_ref();
        Protected::Path(settled(path).unwrap_or_else(|| path.to_path_buf()))
    }

    /// A name at any depth, such as `.git`.
    ///
    /// A leading or a trailing `/` and a `.` say nothing, so `.git/` is `.git`.
    /// What is then not one name protects the whole target: an empty one, a
    /// `..`, one with a `/` between two names, and one holding a NUL. A path is
    /// protected at the one place it names, by [`path`](Self::path).
    pub fn name(name: impl AsRef<OsStr>) -> Protected {
        let name = name.as_ref();
        let mut components = Path::new(name)
            .components()
            .filter(|component| !matches!(component, Component::RootDir | Component::CurDir));
        match (components.next(), components.next()) {
            (Some(Component::Normal(only)), None) => Protected::Name(only.to_os_string()),
            _ => Protected::Name(name.to_os_string()),
        }
    }

    /// Whether this protects the name `.git`, under which an apply protects what
    /// a repository's `.git` leads to as well ([`super::git::protected`]).
    pub(super) fn is_git(&self) -> bool {
        matches!(self, Protected::Name(name) if same_name(name, OsStr::new(".git")))
    }

    /// This, read into the form a change's path is compared with.
    pub(super) fn settled(self) -> Protected {
        match self {
            Protected::Path(path) => Protected::path(path),
            Protected::Name(name) => Protected::name(name),
        }
    }

    /// Whether this protects everything the target holds: a path that names the
    /// target's top, and whatever is not a relative path of ordinary names, or
    /// one ordinary name.
    fn is_everything(&self) -> bool {
        match self {
            Protected::Path(path) => {
                path.as_os_str().is_empty()
                    || !path.components().all(|component| {
                        matches!(component, Component::Normal(_))
                            && is_ordinary_component(component.as_os_str().as_bytes())
                    })
            }
            Protected::Name(name) => !is_ordinary_component(name.as_bytes()),
        }
    }

    /// The paths where a tool acts on what it finds before the user runs
    /// anything of the project's, which an apply refuses to change unless the
    /// caller says otherwise:
    ///
    /// - `.git`, at any depth: git reads a repository's configuration and runs
    ///   its hooks, and `git status` alone runs `core.fsmonitor`. A run writes
    ///   through a `.git` that is a link, or a gitfile, into the directory it
    ///   leads to, and its changes name that directory, so with `.git` an apply
    ///   protects, in the target and along each change's path: a directory git
    ///   takes for a repository's git directory, whatever its name; the git
    ///   directory a `.git` leads to; the files the repository's configuration
    ///   includes; each hooks directory a `core.hooksPath` names; and what a
    ///   link at the configuration, at the hooks directory, or at a hook in it
    ///   leads to. A git directory outside the target is not read. A directory
    ///   that the changes would make one git takes for a git directory is
    ///   protected too, whether they bring all of it or what the target's lacks:
    ///   git run in it obeys the configuration it holds;
    /// - `.envrc`, at any depth: direnv loads it on entering the directory;
    /// - `.husky`, at any depth: husky points git's `core.hooksPath` into it,
    ///   so git runs what it holds at the next commit;
    /// - mise's `mise.toml`, `.mise.toml`, `mise.local.toml` and
    ///   `.mise.local.toml`, at any depth, and at the top its `mise`, `.mise`
    ///   and `.config/mise` directories and `.config/mise.toml` and
    ///   `.config/mise.local.toml`: mise reads them on entering the directory,
    ///   and runs the hooks and tasks they define;
    /// - lefthook's configuration at the top: `lefthook` and `lefthook-local`
    ///   in each format it reads (`.yml`, `.yaml`, `.toml`, `.json` and
    ///   `.jsonc`), bare, with a leading dot, and under `.config`, and its
    ///   `.lefthook` and `.lefthook-local` script directories, which the hooks
    ///   it installs in git run;
    /// - `.vscode` and `.idea` at the top: an editor runs the tasks they hold
    ///   on opening the project;
    /// - `.github/workflows` and `.gitlab-ci.yml` at the top: a service runs
    ///   them with the repository's secrets;
    /// - the shell's startup files at the top, for a tree that is a home
    ///   directory: `.profile`, bash's `.bashrc`, `.bash_profile`,
    ///   `.bash_login` and `.bash_logout`, zsh's `.zshenv`, `.zprofile`,
    ///   `.zshrc`, `.zlogin` and `.zlogout`, and fish's `.config/fish`;
    /// - what a login or a session acts on at the top of such a tree: `.ssh`,
    ///   whose `authorized_keys` admits a login and whose `config` names
    ///   commands `ssh` runs; the user's systemd units, in
    ///   `.config/systemd/user` and `.local/share/systemd/user`; the desktop's
    ///   `.config/autostart`; and the environment every session is given,
    ///   `.config/environment.d` and `.pam_environment`;
    /// - git's user configuration there, `.gitconfig` and `.config/git`, which
    ///   every git command reads.
    pub fn defaults() -> Vec<Protected> {
        let names = [
            ".git",
            ".envrc",
            ".husky",
            "mise.toml",
            ".mise.toml",
            "mise.local.toml",
            ".mise.local.toml",
        ]
        .map(Protected::name);
        let paths = [
            "mise",
            ".mise",
            ".config/mise",
            ".config/mise.toml",
            ".config/mise.local.toml",
            ".lefthook",
            ".lefthook-local",
            ".vscode",
            ".idea",
            ".github/workflows",
            ".gitlab-ci.yml",
            ".profile",
            ".bashrc",
            ".bash_profile",
            ".bash_login",
            ".bash_logout",
            ".zshenv",
            ".zprofile",
            ".zshrc",
            ".zlogin",
            ".zlogout",
            ".config/fish",
            ".ssh",
            ".config/systemd/user",
            ".local/share/systemd/user",
            ".config/autostart",
            ".config/environment.d",
            ".pam_environment",
            ".gitconfig",
            ".config/git",
        ]
        .map(Protected::path);
        let lefthook = ["lefthook", "lefthook-local"].into_iter().flat_map(|stem| {
            ["yml", "yaml", "toml", "json", "jsonc"]
                .into_iter()
                .flat_map(move |format| {
                    [
                        format!("{stem}.{format}"),
                        format!(".{stem}.{format}"),
                        format!(".config/{stem}.{format}"),
                    ]
                })
                .map(Protected::path)
        });
        names.into_iter().chain(paths).chain(lefthook).collect()
    }

    /// Whether `change` touches this, as far as the paths alone tell: what the
    /// target holds beneath a directory a change removes is looked for there.
    ///
    /// A change above a protected path touches it where it removes what is
    /// there, or leaves anything but a directory: a symbolic link a run adds
    /// at `.github` would have the protected `.github/workflows` resolve into
    /// whatever directory the link names.
    pub(super) fn touched_by(&self, change: &Change) -> bool {
        let path = change.path();
        match self {
            _ if self.is_everything() => true,
            Protected::Path(protected) => {
                lies_within(path, protected)
                    || (lies_within(protected, path)
                        && (removes(change.kind()) || change.now() != Some(EntryKind::Directory)))
            }
            Protected::Name(name) => path
                .components()
                .any(|component| same_name(component.as_os_str(), name)),
        }
    }

    /// Whether the entry at `path`, beneath a directory a change removes, is
    /// this or lies beneath it.
    pub(super) fn holds(&self, path: &Path) -> bool {
        match self {
            _ if self.is_everything() => true,
            Protected::Path(protected) => lies_within(path, protected),
            Protected::Name(name) => path
                .components()
                .any(|component| same_name(component.as_os_str(), name)),
        }
    }
}

/// `path` as a path from the target's top holding ordinary names alone, empty
/// for the top itself, or `None` where it climbs above the top.
///
/// Not [`tree_components`](crate::path::tree_components), which refuses the
/// `..` this climbs by.
fn settled(path: &Path) -> Option<PathBuf> {
    let mut within = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(name) => within.push(name),
            Component::ParentDir => {
                if !within.pop() {
                    return None;
                }
            }
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    Some(within)
}

/// Whether two names name one entry in a directory that looks names up
/// without regard to ASCII case, as [`Protected`] compares them.
pub(super) fn same_name(a: &OsStr, b: &OsStr) -> bool {
    a.as_bytes().eq_ignore_ascii_case(b.as_bytes())
}

/// Whether `path` is `within` or lies beneath it, component by component as
/// [`same_name`] compares them: [`Path::starts_with`] without regard to ASCII
/// case.
fn lies_within(path: &Path, within: &Path) -> bool {
    let mut components = path.components();
    within.components().all(|wanted| {
        components
            .next()
            .is_some_and(|got| same_name(got.as_os_str(), wanted.as_os_str()))
    })
}

impl fmt::Display for Protected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Protected::Path(path) if self.is_everything() => write!(
                f,
                "the path {path:?}, which names no entry beneath the target's top and so \
                 protects everything there"
            ),
            Protected::Path(path) => write!(f, "the path {path:?}"),
            Protected::Name(name) if self.is_everything() => write!(
                f,
                "the name {name:?}, which is not one name and so protects everything"
            ),
            Protected::Name(name) => write!(f, "the name {name:?} at any depth"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provision::changes::apply::fixture::{after_a_tick, layers, write};
    use crate::provision::changes::{ApplyRefusalReason, ChangeSet};

    /// What is protected is read into the form a change's path has: a spelling
    /// of a path or a name that differs in what says nothing is that path or
    /// name, however it was made, and one that names no entry a change could
    /// touch protects everything rather than nothing.
    #[test]
    fn what_is_protected_is_read_as_a_change_spells_its_path() {
        let (_scratch, overlay, lower, upper) = layers("apply-protected-spellings");
        std::fs::create_dir(lower.join("a")).unwrap();
        let since = after_a_tick();
        write(upper.join("a/b"), "run\n");
        write(upper.join("c"), "run\n");
        let changes = ChangeSet::read(&overlay).unwrap();
        let refused = |protected: Protected| {
            let refusals = changes
                .apply(&lower)
                .since(since)
                .protected([protected])
                .check()
                .unwrap();
            let refused: Vec<String> = refusals
                .iter()
                .map(|refusal| refusal.path().display().to_string())
                .collect();
            (refused, refusals)
        };
        let raw = |path: &str| Protected::Path(PathBuf::from(path));

        for spelling in [
            "a/b", "/a/b", "./a/b", "a//b/", "a/./b", "x/../a/b", "a/b/c/..",
        ] {
            assert_eq!(Protected::path(spelling), raw("a/b"), "{spelling:?}");
            for protected in [Protected::path(spelling), raw(spelling)] {
                let (refused, refusals) = refused(protected);
                assert_eq!(refused, ["a/b"], "{spelling:?}");
                assert_eq!(
                    refusals[0].reason(),
                    &ApplyRefusalReason::Protected(raw("a/b")),
                );
            }
        }
        for spelling in ["b", "b/", "/b", "./b", "b/."] {
            assert_eq!(Protected::name(spelling), Protected::name("b"));
            for protected in [Protected::name(spelling), Protected::Name(spelling.into())] {
                assert_eq!(refused(protected).0, ["a/b"], "{spelling:?}");
            }
        }

        // Nothing a change could touch is named, so everything is protected,
        // and the refusal says which was given.
        for everything in ["", "/", ".", "a/..", "..", "../a/b", "a/../../b", "a\0b"] {
            for protected in [Protected::path(everything), raw(everything)] {
                assert!(protected.settled().is_everything(), "{everything:?}");
            }
            let (refused, refusals) = refused(Protected::path(everything));
            assert_eq!(refused, ["a/b", "c"], "{everything:?}");
            assert!(
                refusals[0]
                    .to_string()
                    .ends_with("protects everything there"),
                "{}",
                refusals[0],
            );
        }
        for everything in ["", "/", ".", "..", "a/b", "../b", "a\0b"] {
            let (refused, refusals) = refused(Protected::Name(everything.into()));
            assert_eq!(refused, ["a/b", "c"], "{everything:?}");
            assert!(
                refusals[0].to_string().ends_with("protects everything"),
                "{}",
                refusals[0],
            );
        }
        assert!(Protected::defaults().iter().all(|one| !one.is_everything()));
        assert!(
            Protected::defaults()
                .iter()
                .all(|one| one.clone().settled() == *one)
        );
    }
}
