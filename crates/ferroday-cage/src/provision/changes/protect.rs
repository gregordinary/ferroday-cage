//! The paths an apply refuses to change unless its caller says otherwise: where
//! a tool acts on what it finds before the user runs anything of the project's
//! ([`Protected::defaults`]), and those the caller adds.

use std::collections::{HashMap, HashSet};
use std::ffi::{CString, OsStr, OsString};
use std::fmt;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use rustix::io::Errno;

use super::apply::removes;
use super::git::{self, Git};
use super::places::{self, Places, kind_at};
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
/// A run writes through a symbolic link, so a change is listed where the link
/// leads: with the target's `.bashrc` a link to `dotfiles/bashrc`, an append
/// to `.bashrc` is a change at `dotfiles/bashrc`. An apply protects a path
/// where the target's own links lead it too, with each link on the way, and
/// what each link inside a protected directory leads to; it protects what a
/// link of a protected name leads to where the name lies in the target's top
/// or in a directory on a change's path. See [What is
/// refused](crate::provision::Apply#what-is-refused).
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
    /// a repository's `.git` leads to as well ([`super::git`]).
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
    pub(super) fn is_everything(&self) -> bool {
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
    ///   includes; each hooks directory a `core.hooksPath` names; each file in
    ///   the work tree a program the configuration has git run names, such as
    ///   a `core.fsmonitor`, a filter's `clean` or a diff driver's `textconv`;
    ///   and what a link at the configuration, at the hooks directory, or at a
    ///   hook in it leads to. A git directory outside the target is not read. A
    ///   directory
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
    /// - pre-commit's `.pre-commit-config.yaml` at the top, which the hook it
    ///   installs in git reads at the next commit, running each `local` hook it
    ///   defines; `prek` reads it too;
    /// - `.vscode` and `.idea` at the top: an editor runs the tasks they hold
    ///   on opening the project. `.exrc`, `.nvimrc` and `.nvim.lua` at the top:
    ///   Vim and Neovim run the one they find in the directory they start in,
    ///   where their `exrc` option is set;
    /// - cargo's `.cargo/config.toml` and `.cargo/config` at the top, which name
    ///   the compiler, wrappers and aliases every cargo command in the project
    ///   runs, and in a home directory every one of the user's;
    /// - an agent runtime's project settings at the top, which define the
    ///   commands it runs as hooks or as tool servers when it starts in the
    ///   project: Claude Code's `.claude` and `.mcp.json`, Gemini CLI's
    ///   `.gemini`, Cursor's `.cursor`, and Codex's `.codex`, whose rules also
    ///   say which commands run outside its sandbox, with `.agents`, whose
    ///   skills can carry scripts;
    /// - `.github/workflows` and `.gitlab-ci.yml` at the top: a service runs
    ///   them with the repository's secrets;
    /// - the shell's startup files at the top, for a tree that is a home
    ///   directory: `.profile`, bash's `.bashrc`, `.bash_profile`,
    ///   `.bash_login`, `.bash_logout` and `.bash_aliases`, zsh's `.zshenv`,
    ///   `.zprofile`, `.zshrc`, `.zlogin` and `.zlogout`, and fish's
    ///   `.config/fish`;
    /// - what a login or a session acts on at the top of such a tree: `.ssh`,
    ///   whose `authorized_keys` admits a login and whose `config` names
    ///   commands `ssh` runs; the user's systemd units, in
    ///   `.config/systemd/user` and `.local/share/systemd/user`; the services
    ///   its message bus starts, in `.local/share/dbus-1/services`; what a
    ///   graphical login runs, `.xprofile`, `.xinitrc`, `.xsession` and
    ///   `.xsessionrc`; the desktop's `.config/autostart`; and the environment
    ///   every session is given, `.config/environment.d` and
    ///   `.pam_environment`;
    /// - git's user configuration there, `.gitconfig` and `.config/git`, which
    ///   every git command reads. Where the target holds the caller's own home
    ///   directory, `HOME`, an apply protects what that configuration includes,
    ///   takes hooks from and has git run too, as it does for a repository's,
    ///   where it is named by an absolute path or under `~/`.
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
            ".pre-commit-config.yaml",
            ".vscode",
            ".idea",
            ".claude",
            ".mcp.json",
            ".gemini",
            ".cursor",
            ".codex",
            ".agents",
            ".github/workflows",
            ".gitlab-ci.yml",
            ".exrc",
            ".nvimrc",
            ".nvim.lua",
            ".cargo/config",
            ".cargo/config.toml",
            ".profile",
            ".bashrc",
            ".bash_profile",
            ".bash_login",
            ".bash_logout",
            ".bash_aliases",
            ".zshenv",
            ".zprofile",
            ".zshrc",
            ".zlogin",
            ".zlogout",
            ".config/fish",
            ".ssh",
            ".config/systemd/user",
            ".local/share/systemd/user",
            ".local/share/dbus-1/services",
            ".xprofile",
            ".xinitrc",
            ".xsession",
            ".xsessionrc",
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
}

/// The paths one apply refuses to change, settled so that asking a change of
/// them costs a lookup a name rather than a comparison with each.
///
/// Each answer is the first of them in the order they were given, which is the
/// one a refusal names. Names are compared as [`same_name`] compares them, so
/// each is held in lowercase.
#[derive(Default)]
pub(super) struct ProtectedSet {
    /// Every one, in the order given.
    all: Vec<Protected>,
    /// The first that protects everything.
    everything: Option<usize>,
    /// The first [`Protected::Name`] of each name.
    names: HashMap<Vec<u8>, usize>,
    /// The first [`Protected::Path`] at each path.
    paths: HashMap<Vec<u8>, usize>,
    /// The first [`Protected::Path`] at or beneath each path that one lies at
    /// or beneath.
    above: HashMap<Vec<u8>, usize>,
    /// How many names the longest of `paths` has, past which no path is looked
    /// up in them.
    deepest: usize,
}

impl ProtectedSet {
    /// The paths `protected` names.
    pub(super) fn new(protected: impl IntoIterator<Item = Protected>) -> ProtectedSet {
        let mut set = ProtectedSet::default();
        set.extend(protected);
        set
    }

    /// Adds the paths `protected` names after those the set holds.
    pub(super) fn extend(&mut self, protected: impl IntoIterator<Item = Protected>) {
        for one in protected {
            let at = self.all.len();
            match &one {
                _ if one.is_everything() => {
                    self.everything.get_or_insert(at);
                }
                Protected::Name(name) => {
                    self.names.entry(folded(name)).or_insert(at);
                }
                Protected::Path(path) => {
                    let mut key = Vec::new();
                    let mut depth = 0;
                    for name in path.iter() {
                        push_folded(&mut key, name);
                        depth += 1;
                        self.above.entry(key.clone()).or_insert(at);
                    }
                    self.paths.entry(key).or_insert(at);
                    self.deepest = self.deepest.max(depth);
                }
            }
            self.all.push(one);
        }
    }

    /// Whether one of them is the name `.git` ([`Protected::is_git`]).
    pub(super) fn covers_git(&self) -> bool {
        self.all.iter().any(Protected::is_git)
    }

    /// The first of them `change` touches, as far as the paths alone tell: what
    /// the target holds beneath a directory a change removes is looked for
    /// there.
    ///
    /// A change above a protected path touches it where it removes what is
    /// there, or leaves anything but a directory: a symbolic link a run adds
    /// at `.github` would have the protected `.github/workflows` resolve into
    /// whatever directory the link names.
    pub(super) fn touched_by(&self, change: &Change) -> Option<&Protected> {
        let hides = removes(change.kind()) || change.now() != Some(EntryKind::Directory);
        let above = match hides {
            true => self.key(change.path()),
            false => None,
        }
        .and_then(|key| self.above.get(&key));
        self.first([self.holding(change.path()), above.copied()])
    }

    /// The first of them that is `path`, or that `path` lies beneath.
    pub(super) fn holds(&self, path: &Path) -> Option<&Protected> {
        self.first([self.holding(path)])
    }

    /// [`holds`](Self::holds) of the entry `name` of the directory `dir`, which
    /// the set was asked of and does not hold: only what the entry adds to
    /// that answer, its own name and its own path, is asked.
    pub(super) fn holds_in(&self, dir: &Path, name: &OsStr) -> Option<&Protected> {
        let path = (dir.iter().take(self.deepest).count() < self.deepest)
            .then(|| self.key(&dir.join(name)))
            .flatten()
            .and_then(|key| self.paths.get(&key));
        let name = self.names.get(&folded(name));
        self.first([self.everything, name.copied(), path.copied()])
    }

    /// The place of the first that is `path` or that `path` lies beneath.
    fn holding(&self, path: &Path) -> Option<usize> {
        let mut found = self.everything;
        let mut key = Vec::new();
        for (depth, name) in path.iter().enumerate() {
            let mut held = [self.names.get(&folded(name)), None];
            if depth < self.deepest {
                push_folded(&mut key, name);
                held[1] = self.paths.get(&key);
            }
            found = held.into_iter().flatten().copied().chain(found).min();
        }
        found
    }

    /// The key `path` is held by in `paths` and `above`, or `None` where it has
    /// more names than any of them.
    fn key(&self, path: &Path) -> Option<Vec<u8>> {
        let mut key = Vec::new();
        for (depth, name) in path.iter().enumerate() {
            if depth == self.deepest {
                return None;
            }
            push_folded(&mut key, name);
        }
        Some(key)
    }

    /// The first given of those at `places`.
    fn first<const N: usize>(&self, places: [Option<usize>; N]) -> Option<&Protected> {
        places.into_iter().flatten().min().map(|at| &self.all[at])
    }
}

/// `name` as [`same_name`] compares it: two names are the same where these are.
fn folded(name: &OsStr) -> Vec<u8> {
    name.as_bytes().to_ascii_lowercase()
}

/// Puts `name` at the end of the path `key` holds, both as [`folded`] gives
/// them.
fn push_folded(key: &mut Vec<u8>, name: &OsStr) {
    if !key.is_empty() {
        key.push(b'/');
    }
    key.extend(name.as_bytes().iter().map(u8::to_ascii_lowercase));
}

/// The paths of the target `protected` covers besides those it names, each a
/// [`Protected::Path`]: where the target's own symbolic links lead what it
/// names, and with `.git` among them, what git reads of a repository under
/// other names ([`git`]).
///
/// A run writes through a link, so a write through a link the target holds at
/// a protected path, or above one, is a change at the place the link leads
/// to, and one through a link inside a protected directory is a change
/// wherever that link leads. So:
///
/// - each protected path is resolved through the target's links, and the place
///   it leads to is protected, with each link on the way ([`Places::place`]);
/// - each protected name is looked up where git's own names are, in the
///   target's top and in each directory of the target on a change's path, and
///   where an entry of that name is found, what it leads to is protected;
/// - where git's configuration of the caller's own is protected, what it
///   includes and has git run is protected ([`Git::user`]);
/// - in each directory those lead to, each link is followed in turn, and what
///   it leads to is protected ([`Places::links_within`]).
///
/// A name in a directory no change lies in or beneath is not looked up: a
/// link of that name there is not followed, as git does not read the
/// repository of such a directory either.
pub(super) fn through_target(
    target: BorrowedFd<'_>,
    target_path: &Path,
    protected: &ProtectedSet,
    changes: &[&Change],
) -> Result<Vec<Protected>, (PathBuf, Errno)> {
    let mut places = Places::new(target, target_path).map_err(|errno| (PathBuf::new(), errno))?;
    for one in &protected.all {
        if let Protected::Path(path) = one
            && !one.is_everything()
        {
            let at = |errno| (path.clone(), errno);
            if let Some(led) = places.place(path).map_err(at)? {
                places.links_within(&led).map_err(at)?;
            }
        }
    }
    let names: Vec<CString> = protected
        .all
        .iter()
        .filter(|one| !one.is_everything() && !one.is_git())
        .filter_map(|one| match one {
            Protected::Name(name) => CString::new(name.as_bytes()).ok(),
            Protected::Path(_) => None,
        })
        .collect();
    Git::new().user(&mut places, |path| protected.holds(path).is_some())?;
    let mut git = protected.covers_git().then(Git::new);
    if git.is_some() {
        git::completed(&mut places, changes)?;
    }
    if names.is_empty() && git.is_none() {
        return Ok(places.into_protected());
    }
    let mut unreached: HashSet<PathBuf> = HashSet::new();
    for candidate in places::candidates(changes) {
        if candidate
            .parent()
            .is_some_and(|parent| unreached.contains(parent))
        {
            unreached.insert(candidate);
            continue;
        }
        let failed = |errno| (candidate.clone(), errno);
        let Some(dir) = places.held(&candidate).map_err(failed)? else {
            unreached.insert(candidate);
            continue;
        };
        for name in &names {
            if kind_at(dir.as_fd(), name).map_err(failed)?.is_none() {
                continue;
            }
            let from = rustix::io::fcntl_dupfd_cloexec(&dir, 0).map_err(failed)?;
            let named = Path::new(OsStr::from_bytes(name.to_bytes()));
            if let Some(led) = places
                .place_from(Some(from), candidate.clone(), named)
                .map_err(failed)?
            {
                places.links_within(&led).map_err(failed)?;
            }
        }
        if let Some(git) = &mut git {
            git.directory(&mut places, dir.as_fd(), &candidate)
                .map_err(failed)?;
        }
    }
    Ok(places.into_protected())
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
    use std::os::unix::fs::symlink;

    use rustix::fs::FileType;

    use super::*;
    use crate::provision::changes::apply::fixture::{after_a_tick, layers, write};
    use crate::provision::changes::{ApplyRefusalReason, ChangeSet};

    /// A write through a link the target holds at a protected path, above one,
    /// or inside a protected directory, is a change at the place the link leads
    /// to, and is refused there, naming that place; so is one through a link a
    /// protected name is held under where a change lies. What no link leads to
    /// is not protected for it.
    #[test]
    fn what_the_target_s_links_lead_a_protected_path_to_is_protected() {
        let (scratch, overlay, lower, upper) = layers("apply-protected-links");
        // A home directory whose dotfiles a tool keeps elsewhere: a link at a
        // protected path, one above protected paths, an absolute one, and links
        // inside protected directories, one to a directory holding another.
        write(lower.join("dotfiles/bashrc"), "echo safe\n");
        symlink("dotfiles/bashrc", lower.join(".bashrc")).unwrap();
        std::fs::create_dir_all(lower.join("dotfiles/config/git")).unwrap();
        symlink("dotfiles/config", lower.join(".config")).unwrap();
        // One that leaves the target and comes back.
        symlink("../lower/dotfiles/profile", lower.join(".profile")).unwrap();
        write(lower.join("dotfiles/gitconfig"), "[user]\n");
        symlink(lower.join("dotfiles/gitconfig"), lower.join(".gitconfig")).unwrap();
        std::fs::create_dir(lower.join(".ssh")).unwrap();
        symlink(
            "../keys/authorized_keys",
            lower.join(".ssh/authorized_keys"),
        )
        .unwrap();
        std::fs::create_dir_all(lower.join(".husky")).unwrap();
        symlink("../scripts/pre-commit", lower.join(".husky/pre-commit")).unwrap();
        std::fs::create_dir_all(lower.join("dotfiles/config/fish")).unwrap();
        symlink(
            "../../../fishconf",
            lower.join("dotfiles/config/fish/conf.d"),
        )
        .unwrap();
        std::fs::create_dir(lower.join("fishconf")).unwrap();
        symlink("../tools/prompt.fish", lower.join("fishconf/prompt.fish")).unwrap();
        // A name held under a link, at the top and in a directory a change
        // lies in.
        symlink("shared/envrc", lower.join(".envrc")).unwrap();
        std::fs::create_dir(lower.join("app")).unwrap();
        symlink("../shared/app-envrc", lower.join("app/.envrc")).unwrap();
        // Links a protected path does not lead through.
        write(lower.join("notes/plain"), "notes\n");
        symlink("notes/plain", lower.join("readme")).unwrap();
        let since = after_a_tick();
        for path in [
            "dotfiles/bashrc",
            "dotfiles/config/git/config",
            "dotfiles/config/autostart/run.desktop",
            "dotfiles/gitconfig",
            "dotfiles/profile",
            "keys/authorized_keys",
            "scripts/pre-commit",
            "fishconf/other.fish",
            "tools/prompt.fish",
            "shared/envrc",
            "shared/app-envrc",
            "app/src/main.rs",
            "notes/plain",
            "other",
        ] {
            write(upper.join(path), "run\n");
        }
        let changes = ChangeSet::read(&overlay).unwrap();
        let refused: Vec<(String, ApplyRefusalReason)> = changes
            .apply(&lower)
            .since(since)
            .check()
            .unwrap()
            .into_iter()
            .map(|refusal| {
                (
                    refusal.path().display().to_string(),
                    refusal.reason().clone(),
                )
            })
            .collect();
        let at = |path: &str| ApplyRefusalReason::Protected(Protected::Path(PathBuf::from(path)));
        assert_eq!(
            refused,
            [
                ("dotfiles/bashrc".to_string(), at("dotfiles/bashrc")),
                (
                    "dotfiles/config/autostart".to_string(),
                    at("dotfiles/config/autostart")
                ),
                (
                    "dotfiles/config/autostart/run.desktop".to_string(),
                    at("dotfiles/config/autostart")
                ),
                (
                    "dotfiles/config/git/config".to_string(),
                    at("dotfiles/config/git")
                ),
                ("dotfiles/gitconfig".to_string(), at("dotfiles/gitconfig")),
                ("dotfiles/profile".to_string(), at("dotfiles/profile")),
                ("fishconf/other.fish".to_string(), at("fishconf")),
                (
                    "keys/authorized_keys".to_string(),
                    at("keys/authorized_keys")
                ),
                ("scripts/pre-commit".to_string(), at("scripts/pre-commit")),
                ("shared/app-envrc".to_string(), at("shared/app-envrc")),
                ("shared/envrc".to_string(), at("shared/envrc")),
                ("tools/prompt.fish".to_string(), at("tools/prompt.fish")),
            ],
            "{refused:#?}"
        );
        drop(scratch);
    }

    /// Whether `path` is `within` or lies beneath it, component by component as
    /// [`same_name`] compares them: [`Path::starts_with`] without regard to
    /// ASCII case.
    fn lies_within(path: &Path, within: &Path) -> bool {
        let mut components = path.components();
        within.components().all(|wanted| {
            components
                .next()
                .is_some_and(|got| same_name(got.as_os_str(), wanted.as_os_str()))
        })
    }

    /// Whether `protected` is the entry at `path`, or holds it, asked of it
    /// alone.
    fn holds(protected: &Protected, path: &Path) -> bool {
        match protected {
            _ if protected.is_everything() => true,
            Protected::Path(protected) => lies_within(path, protected),
            Protected::Name(name) => path
                .components()
                .any(|component| same_name(component.as_os_str(), name)),
        }
    }

    /// A set answers what comparing a path with each of what it holds answers,
    /// in the order they were given, for every shape of path and of change: at
    /// one of them, beneath it, above it and beside it, in either case.
    #[test]
    fn a_set_answers_with_the_first_that_each_compared_alone_would() {
        let file = Some(FileType::RegularFile);
        let dir = Some(FileType::Directory);
        let link = Some(FileType::Symlink);
        let change = |path: &str, before, now| Change {
            path: PathBuf::from(path),
            before,
            now,
            size: None,
            differs: Default::default(),
            readable: true,
            upper: None,
            link: None,
        };
        let given = [
            Protected::path("a/b/c"),
            Protected::path("A/b"),
            Protected::name(".GIT"),
            Protected::path("a"),
            Protected::name("x"),
            Protected::path("x/y"),
            Protected::path("a/b"),
            Protected::name(".git"),
        ];
        let paths = [
            "a",
            "A",
            "ab",
            "a/b",
            "a/B/c",
            "a/b/c/d/e",
            "a/bc",
            "x",
            "x/y",
            "X/Y/z",
            "q/x/y",
            ".git",
            "q/.Git/config",
            "q/w/e/r/t/y",
            "q",
        ];
        let everything = Protected::path("");
        // Each run of them, so each is the first of some set, with and without
        // one that protects everything between.
        for from in 0..given.len() {
            for all in [
                given[from..].to_vec(),
                [
                    &given[from..from + 1],
                    std::slice::from_ref(&everything),
                    &given[from + 1..],
                ]
                .concat(),
            ] {
                let set = ProtectedSet::new(all.clone());
                for path in paths {
                    let at = Path::new(path);
                    let first = all.iter().find(|one| holds(one, at));
                    assert_eq!(set.holds(at), first, "{path} in {all:?}");
                    // Asked of an entry whose directory the set does not hold.
                    let parent = at.parent().unwrap();
                    if set.holds(parent).is_none() {
                        let name = at.file_name().unwrap();
                        assert_eq!(set.holds_in(parent, name), first, "{path} in {all:?}");
                    }
                    for (before, now) in [
                        (None, file),
                        (None, dir),
                        (None, link),
                        (dir, dir),
                        (file, None),
                        (dir, None),
                        (dir, link),
                        (file, dir),
                    ] {
                        let change = change(path, before, now);
                        let hides =
                            removes(change.kind()) || change.now() != Some(EntryKind::Directory);
                        let first = all.iter().find(|one| {
                            holds(one, at)
                                || matches!(one, Protected::Path(one)
                                    if hides && lies_within(one, at))
                        });
                        assert_eq!(set.touched_by(&change), first, "{change:?} in {all:?}");
                    }
                }
            }
        }
        assert_eq!(ProtectedSet::default().holds(Path::new("a")), None);
    }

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
