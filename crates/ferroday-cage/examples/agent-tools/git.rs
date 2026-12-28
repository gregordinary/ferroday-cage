//! Git inside the sandbox, and what comes back from it.
//!
//! A working tree a command can write is input a host tool acts on later, and
//! git acts on it without being asked: every git command reads the
//! configuration of the repository it finds, and `git status` runs that
//! configuration's `core.fsmonitor`. A command that could write a gitdir the
//! caller's git reads, or point the caller's git at one of its own, could run
//! code as the caller the next time the caller runs git. So in every mode the
//! command writes no gitdir the caller's git reads:
//!
//! - **Private**, the default. Each gitdir the tree uses, the top level's and
//!   each submodule's, gets a private one in the session directory, bound at
//!   the gitdir's own path. It borrows the caller's objects read-only through
//!   `objects/info/alternates`, and starts from the caller's refs, `HEAD` and
//!   index, so git in the sandbox stages, commits, branches, stashes and
//!   rebases as it does outside. What it writes stays in the session.
//! - **Read-only.** The caller's gitdirs are bound read-only. Git reads history
//!   and reports status, and a command that writes git state fails.
//! - **Isolated.** The command works in a checkout of the caller's `HEAD` in the
//!   session directory, bound at the working tree's path, over private gitdirs
//!   as above. Nothing it does reaches the caller's tree.
//!
//! In both private modes the command's commits come back through an ordinary
//! `git fetch` into the caller's repository, whose sending side, `git
//! upload-pack`, runs in a sandbox over the private gitdir, confined as the
//! command was ([`Import`]), and whose receiving
//! side checks every object (`transfer.fsckObjects`). Git starts the side it
//! fetches from as a command, which here is a relay between git and two named
//! pipes, and this process serves the pipes' other ends from the sandbox. The
//! commits come over the fetch protocol rather than in a bundle the sandbox
//! writes, since git checks a fetched pack's objects and does not check a
//! bundle's. They land under
//! `refs/agent/<session>/`. In place, the branch the caller has checked out then
//! moves to the command's, where that is a fast-forward that adds no submodule
//! and leaves `.gitmodules` as it was. Its index follows, and the working tree is
//! left as the command left it.
//!
//! Paths in the tree that git obeys are bound read-only: each submodule's `.git`
//! file, each unpopulated submodule's directory, a linked working tree's `.git`
//! file, every other repository already in the tree, and the files and the hooks
//! directory the configuration names inside the tree, with what a link among the
//! hooks leads to there. In a tree that is no repository's, the name `.git` at
//! its top is held, so the command can make none there for a later run, or the
//! caller's git, to take for the caller's. A repository the command creates
//! elsewhere in the tree, under any name, is past what a mount can hold, so it
//! is reported after the command.
//!
//! Once a command has run, a private gitdir holds what the command wrote, so the
//! host's git never reads one: everything taken from it comes through the
//! sandboxed `upload-pack`. And the git this module runs on the host over the
//! caller's repository reads none of that repository's configuration but the
//! few settings [`HOST_SETTINGS`] lists, so nothing it names is run here,
//! whoever wrote it.

use std::collections::{BTreeSet, HashMap};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{self, Child, Command, ExitStatus, Output};
use std::time::{Duration, Instant, SystemTime};

use ferroday_cage::{CageBuilder, ErrorChain, Network, Resource, Stdio};

/// How git in the sandbox reaches the caller's repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Private gitdirs over the caller's own tree.
    Private,
    /// The caller's gitdirs, read-only.
    ReadOnly,
    /// Private gitdirs over a checkout in the session directory.
    Isolated,
}

impl Mode {
    /// Reads `--git`'s value.
    pub(crate) fn parse(text: &str) -> Result<Mode, String> {
        match text {
            "private" => Ok(Mode::Private),
            "read-only" => Ok(Mode::ReadOnly),
            "isolated" => Ok(Mode::Isolated),
            _ => Err(format!(
                "--git takes private, read-only or isolated, not {text:?}"
            )),
        }
    }

    /// The mode as `--git` spells it.
    fn name(self) -> &'static str {
        match self {
            Mode::Private => "private",
            Mode::ReadOnly => "read-only",
            Mode::Isolated => "isolated",
        }
    }
}

/// Where an import's refs land: each session's beneath a name of its own.
const NAMESPACE: &str = "refs/agent";

/// The mode of every directory the example creates for a session.
const PRIVATE_DIR: u32 = 0o700;

/// The longest `.git` file or `commondir` file read: one line naming a path.
const MAX_POINTER: u64 = 4096;

/// The settings a private gitdir carries over from the caller's configuration,
/// as each scope of it answers, since the caller's own configuration files are
/// out of the sandbox's view.
const CARRIED: &[&str] = &[
    "user.name",
    "user.email",
    "core.filemode",
    "core.symlinks",
    "core.ignorecase",
    "core.precomposeunicode",
    "core.autocrlf",
    "core.eol",
    "core.safecrlf",
    "core.hookspath",
    "core.sparsecheckout",
    "core.sparsecheckoutcone",
];

/// The settings of the caller's repository that the git this module runs over it
/// on the host is given, besides those that turn a program off: how its objects
/// and refs are kept, how the files it writes are shared, what its index says of
/// the tree, and who its reflog names.
///
/// An allow-list, since git's configuration names programs in more places than a
/// list could keep up with, and a release adds to them: a hook, an alias, a
/// filter, a pager, `core.alternateRefsCommand`. None of the commands run here
/// needs one. See [`host_git`].
const HOST_SETTINGS: &[&str] = &[
    "extensions.objectformat",
    "extensions.refstorage",
    "core.filemode",
    "core.symlinks",
    "core.ignorecase",
    "core.precomposeunicode",
    "core.logallrefupdates",
    "core.sharedrepository",
    "core.sparsecheckout",
    "core.sparsecheckoutcone",
    "user.name",
    "user.email",
];

/// What that git is given whatever the caller's repository says: no hook, no
/// monitor, no look at what an alternate's refs are, which git starts a command
/// for, and no maintenance, which would judge what is in use from this
/// configuration.
const HOST_FIXED: &[(&str, &str)] = &[
    ("core.repositoryformatversion", "1"),
    ("core.bare", "false"),
    ("core.hooksPath", "/dev/null"),
    ("core.fsmonitor", "false"),
    ("core.alternateRefsCommand", "true"),
    ("maintenance.auto", "false"),
    ("gc.auto", "0"),
];

/// The longest of what a sandboxed or a host git says that is read and repeated.
const MAX_SAID: u64 = 2048;

/// How long the host's fetch may go on once the sandbox serving it has ended.
const FETCH_GRACE: Duration = Duration::from_secs(5);

/// The repository extensions a private gitdir can stand in for. Any other is
/// refused, as git refuses a repository whose extension it does not know: the
/// object format is the private gitdir's own from its creation, and the others
/// change nothing a private gitdir copies.
const KNOWN_EXTENSIONS: &[&str] = &[
    "extensions.objectformat",
    "extensions.refstorage",
    "extensions.worktreeconfig",
];

/// A repository the working tree uses, as the caller's host holds it.
struct Repository {
    /// Its working tree, relative to the tree's top; empty for the top level.
    path: PathBuf,
    /// The repository it is a submodule of, by its place in the session's
    /// list; `None` for the top level.
    parent: Option<usize>,
    /// Its gitdir on the host: `.git` itself, a linked working tree's
    /// directory under `worktrees/`, or a submodule's under `modules/`.
    gitdir: PathBuf,
    /// The gitdir its objects, refs and configuration are kept in: the gitdir
    /// itself, or a linked working tree's main gitdir.
    common: PathBuf,
    /// Where git in the sandbox finds its gitdir: the host gitdir's own path in
    /// place, and beneath the checkout's `.git` in an isolated session.
    seen_at: PathBuf,
    /// The private gitdir standing in for it, in the session directory.
    private: PathBuf,
    /// The directory, in the session, the host's git reads this repository's
    /// configuration from; see [`host_git`].
    plain: PathBuf,
    /// The hooks directory of the caller's, where hooks are kept in the gitdir
    /// rather than where `core.hooksPath` names.
    hooks: Option<PathBuf>,
    /// The object directories its own borrows from through the host's
    /// alternates, bound read-only at their own paths so the borrowing holds.
    alternates: Vec<PathBuf>,
}

/// What a run sets up for git before the command, and settles after it.
pub(crate) struct Session {
    mode: Mode,
    /// The session directory: the private gitdirs, and an isolated checkout.
    dir: PathBuf,
    /// Whether the directory is this run's alone, removed once it is settled.
    temporary: bool,
    /// The name an import's refs land under, beneath [`NAMESPACE`].
    name: String,
    /// The caller's working tree, which is also where the command sees its
    /// tree.
    worktree: PathBuf,
    /// The host tree bound at the working tree's path: the caller's own, or
    /// the isolated checkout.
    tree: PathBuf,
    /// The repositories, the top level first and each before its submodules.
    repositories: Vec<Repository>,
    /// Paths relative to the tree that the command may not write, bound
    /// read-only.
    read_only: Vec<PathBuf>,
    /// Paths outside the tree bound read-only at their own paths: a linked
    /// working tree's main gitdir, under the read-only mode.
    revealed: Vec<PathBuf>,
    /// The `.git` entries the tree held before the command, relative to it,
    /// and what the walk that found them read, where a later walk reads it
    /// again.
    walked: Walked,
    /// Each held path in the tree and each directory above it there, on the
    /// host, with the entry it named before the command; see
    /// [`Session::check_held`].
    held: Vec<(PathBuf, Option<Identity>)>,
    /// Whether a repository the command creates is reported.
    report: bool,
    /// Whether the private mode moves the caller's checked-out branches to the
    /// command's; see [`Session::keep_branches`].
    adopt: bool,
    /// The `.git` held at the top of a tree that is no repository's.
    placeholder: Option<Placeholder>,
}

/// An empty directory made at a name of the caller's tree for a mount to hold
/// the name by, and removed again once nothing does.
///
/// Runs over one tree at a time share one. A directory removed from beneath a
/// mount takes the mount with it, so the run that ended first would let the
/// other's command take the name. Each run holds a shared lock on the directory
/// for as long as it stands, and the one that can take the lock alone, the last,
/// removes it.
///
/// A second answer to the library's `provision::staging::lock_exclusive`, which
/// makes a lock file and holds it alone. This locks the directory held, shared,
/// so nothing else is left in the tree.
struct Placeholder {
    path: PathBuf,
    /// Whether the directory held nothing when the run began.
    empty: bool,
    /// The directory, under this run's shared lock, or `None` where it can be
    /// given none, as on a filesystem without locks. It then stays, since
    /// nothing says whether another run holds it.
    locked: Option<fs::File>,
}

impl Placeholder {
    /// Makes the directory at `path`, or takes the one there. An empty one,
    /// which a run that was killed leaves, is taken away like one just made, and
    /// one that holds anything stays.
    fn at(path: PathBuf) -> Result<Placeholder, String> {
        loop {
            if let Err(err) = fs::create_dir(&path)
                && err.kind() != io::ErrorKind::AlreadyExists
            {
                return Err(format!("cannot hold the name {}: {err}", path.display()));
            }
            let opened = fs::OpenOptions::new()
                .read(true)
                .custom_flags(
                    (rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::NOFOLLOW).bits() as i32,
                )
                .open(&path);
            let locked = match opened {
                // Another run removed it since it was made or found.
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                opened => opened.ok().filter(|dir| {
                    let shared = rustix::fs::FlockOperation::LockShared;
                    #[expect(clippy::disallowed_methods)]
                    let locked = rustix::io::retry_on_intr(|| rustix::fs::flock(dir, shared));
                    locked.is_ok()
                }),
            };
            // The lock may have been waited for while a last run removed it.
            if let Some(dir) = &locked
                && dir.metadata().ok().map(|meta| identity_of(&meta)) != identity(&path)
            {
                continue;
            }
            return Ok(Placeholder {
                empty: is_empty(&path),
                path,
                locked,
            });
        }
    }
}

impl Drop for Placeholder {
    fn drop(&mut self) {
        let Some(dir) = &self.locked else {
            return;
        };
        let alone = rustix::fs::FlockOperation::NonBlockingLockExclusive;
        #[expect(clippy::disallowed_methods)]
        let last = rustix::fs::flock(dir, alone).is_ok();
        if last && dir.metadata().ok().map(|meta| identity_of(&meta)) == identity(&self.path) {
            let _ = fs::remove_dir(&self.path);
        }
    }
}

/// Whether the directory at `path` can be read and holds nothing.
fn is_empty(path: &Path) -> bool {
    fs::read_dir(path).is_ok_and(|mut entries| entries.next().is_none())
}

/// What the command's commits are taken in under.
pub(crate) struct Import {
    /// The sandbox each private gitdir is served from, short of the gitdir: the
    /// command's own, so that what it was kept from reading, the git that reads
    /// what it left is kept from too.
    pub(crate) sandbox: CageBuilder,
    /// How long all of it may take. The gitdir is the command's, which can leave
    /// one that git never finishes reading.
    pub(crate) within: Duration,
}

/// What an entry is, whatever its name: its filesystem, its inode number, and
/// when it was made, where the filesystem says. A filesystem can give an entry
/// the inode number of one just removed, as ext4 does.
type Identity = (u64, u64, Option<SystemTime>);

/// The identity of the entry `meta` describes.
fn identity_of(meta: &fs::Metadata) -> Identity {
    (meta.dev(), meta.ino(), meta.created().ok())
}

/// The entry at `path`, not following a link there, or `None` where nothing is.
fn identity(path: &Path) -> Option<Identity> {
    fs::symlink_metadata(path)
        .ok()
        .map(|meta| identity_of(&meta))
}

impl Session {
    /// Sets git up for a command over `worktree` under `mode`, in the session
    /// directory `session`, or in a temporary one where none is given.
    ///
    /// A working tree that is no git repository has no gitdir to stand in for,
    /// and its session holds the name `.git` at its top and the repositories
    /// beneath it, read-only. It has no `HEAD` to check out, so
    /// [`Mode::Isolated`] refuses it. A working tree inside a repository but not
    /// at its top is refused: the repository's gitdir would be outside what the
    /// session sets up.
    pub(crate) fn open(
        worktree: &Path,
        mode: Mode,
        session: Option<&Path>,
        report: bool,
    ) -> Result<Session, String> {
        let top = top_level(worktree)?;
        if top.is_none() && mode == Mode::Isolated {
            return Err(format!(
                "{} is no git repository, so there is no HEAD to check out for --git isolated",
                worktree.display()
            ));
        }
        let (dir, temporary, named) = match session {
            Some(dir) => (session_dir(dir, worktree)?, false, None),
            None => {
                let name = session_name()?;
                (temporary_dir(&name)?, true, Some(name))
            }
        };
        let fresh = !dir.join("name").exists();
        let name = match fresh {
            true => {
                let name = match named {
                    Some(name) => name,
                    None => session_name()?,
                };
                fs::write(dir.join("worktree"), worktree.as_os_str().as_bytes())
                    .and_then(|()| fs::write(dir.join("mode"), mode.name()))
                    .and_then(|()| fs::write(dir.join("name"), &name))
                    .map_err(|err| {
                        format!("cannot record the session in {}: {err}", dir.display())
                    })?;
                name
            }
            false => {
                let recorded = fs::read_to_string(dir.join("mode")).unwrap_or_default();
                if recorded != mode.name() {
                    return Err(format!(
                        "the session {} was made for --git {recorded}, not --git {}",
                        dir.display(),
                        mode.name()
                    ));
                }
                fs::read_to_string(dir.join("name"))
                    .map_err(|err| format!("cannot read the session's name: {err}"))?
            }
        };
        let tree = match mode {
            Mode::Isolated => dir.join("checkout"),
            Mode::Private | Mode::ReadOnly => worktree.to_path_buf(),
        };
        let mut session = Session {
            mode,
            dir,
            temporary,
            name,
            worktree: worktree.to_path_buf(),
            tree,
            repositories: Vec::new(),
            read_only: Vec::new(),
            revealed: Vec::new(),
            walked: Walked::default(),
            held: Vec::new(),
            report,
            adopt: true,
            placeholder: None,
        };
        match session.set_up(top, fresh) {
            Ok(()) => Ok(session),
            Err(err) => {
                session.remove();
                Err(err)
            }
        }
    }

    /// Finds the repositories and what the command may not write, and makes
    /// what the mode needs where `fresh`, a session not yet made.
    fn set_up(&mut self, top: Option<(PathBuf, PathBuf)>, fresh: bool) -> Result<(), String> {
        match top {
            Some((gitdir, common)) => {
                let seen_at = match self.mode {
                    Mode::Isolated => self.worktree.join(".git"),
                    Mode::Private | Mode::ReadOnly => gitdir.clone(),
                };
                self.add(PathBuf::new(), None, (gitdir, common), seen_at)?;
            }
            None => {
                self.placeholder = Some(Placeholder::at(self.worktree.join(".git"))?);
                self.read_only.push(PathBuf::from(".git"));
            }
        }
        let mut at = 0;
        while at < self.repositories.len() {
            self.submodules(at)?;
            at += 1;
        }
        for repository in &mut self.repositories {
            let hooks = hooks_of(repository);
            repository.hooks = hooks;
            repository.alternates = alternates_of(&repository.common.join("objects"))?;
        }

        let worktree = self.worktree.clone();
        let known: BTreeSet<PathBuf> = self
            .repositories
            .iter()
            .map(|repository| repository.path.join(".git"))
            .collect();
        if self.mode != Mode::Isolated {
            for repository in &self.repositories {
                let named = configured_paths(&worktree, repository)?;
                self.read_only.extend(named);
            }
            self.walked = walk(&worktree, None, self.report);
            // Every other repository in the tree is the caller's to run git in.
            // One beneath another is held with it.
            let others: Vec<&PathBuf> = self
                .walked
                .entries
                .iter()
                .filter(|entry| !known.contains(*entry))
                .collect();
            for entry in &others {
                let within = |other: &&&PathBuf| entry != *other && entry.starts_with(other);
                if !others.iter().any(|other| within(&other)) {
                    self.read_only.push(entry.to_path_buf());
                }
            }
            for repository in &self.repositories {
                let entry = repository.path.join(".git");
                let is_file = fs::symlink_metadata(worktree.join(&entry))
                    .is_ok_and(|meta| meta.file_type().is_file());
                if is_file || self.mode == Mode::ReadOnly {
                    self.read_only.push(entry);
                }
            }
            if self.mode == Mode::ReadOnly
                && let Some(top) = self.repositories.first()
                && !top.common.starts_with(&worktree)
            {
                self.revealed.push(top.common.clone());
            }
        }
        if self.mode != Mode::ReadOnly {
            if fresh {
                for at in 0..self.repositories.len() {
                    self.make_private(at)?;
                }
                if self.mode == Mode::Isolated {
                    self.check_out()?;
                }
                for at in 0..self.repositories.len() {
                    self.name_worktree(at)?;
                }
            } else if let Some(missing) = self
                .repositories
                .iter()
                .find(|repository| !repository.private.is_dir())
            {
                // A private gitdir a command has run over is the command's, so
                // nothing is made inside one; a repository new since the
                // session began needs a session of its own.
                return Err(format!(
                    "the session {} was made before {}; start another session",
                    self.dir.display(),
                    described(missing)
                ));
            }
        }
        if self.mode == Mode::Isolated {
            // The checkout's own submodule files point its git at the private
            // gitdirs, and are held as the caller's are in place.
            for repository in &self.repositories[1..] {
                self.read_only.push(repository.path.join(".git"));
            }
        }
        self.read_only.sort();
        self.read_only.dedup();
        self.held = self.held_identities();
        Ok(())
    }

    /// Adds the repository of the working tree at `path`, a submodule of the one
    /// at `parent` where it is one, whose gitdir and main gitdir are `gitdirs`,
    /// with what the host's git is told of it in place of its configuration.
    fn add(
        &mut self,
        path: PathBuf,
        parent: Option<usize>,
        (gitdir, common): (PathBuf, PathBuf),
        seen_at: PathBuf,
    ) -> Result<(), String> {
        let number = self.repositories.len().to_string();
        let repository = Repository {
            path,
            parent,
            seen_at,
            private: self.dir.join("git").join(&number),
            plain: self.dir.join("plain").join(&number),
            hooks: None,
            alternates: Vec::new(),
            gitdir,
            common,
        };
        make_plain(&repository)?;
        self.repositories.push(repository);
        Ok(())
    }

    /// Whether the working tree is no repository's, so the name `.git` at its
    /// top is held empty.
    pub(crate) fn holds_the_name(&self) -> bool {
        self.placeholder.is_some()
    }

    /// Each held path in the tree and each directory above it there, with the
    /// entry it names now.
    fn held_identities(&self) -> Vec<(PathBuf, Option<Identity>)> {
        let mut paths = BTreeSet::new();
        for path in self.protected() {
            let Ok(within) = path.strip_prefix(&self.tree) else {
                continue;
            };
            for above in within.ancestors() {
                if !above.as_os_str().is_empty() {
                    paths.insert(self.tree.join(above));
                }
            }
        }
        paths
            .into_iter()
            .map(|path| {
                let before = identity(&path);
                (path, before)
            })
            .collect()
    }

    /// Refuses a tree in which a held path, or a directory above one, is no
    /// longer the entry it was before the command, or in which the name `.git`,
    /// held empty, holds anything.
    ///
    /// The sandbox holds them all: a held path is a read-only mount point, and
    /// each directory above it is bound onto itself, so the command can rename
    /// or remove none of them. This is the second line, which names what moved
    /// if that ever fails, rather than taking in commits from a tree whose git
    /// may now obey another configuration.
    fn check_held(&self) -> Result<(), String> {
        for (path, before) in &self.held {
            if identity(path) != *before {
                return Err(format!(
                    "{} is not the entry it was before the command, so nothing the command \
                     did is taken in; check what the tree's git obeys there before running \
                     git in it",
                    path.display()
                ));
            }
        }
        if let Some(held) = &self.placeholder
            && held.empty
            && !is_empty(&held.path)
        {
            return Err(format!(
                "{} was empty before the command and is not now; check what it holds before \
                 running git in the tree",
                held.path.display()
            ));
        }
        Ok(())
    }

    /// Adds the submodules of the repository at `at`, and protects the
    /// directory of each one not checked out.
    fn submodules(&mut self, at: usize) -> Result<(), String> {
        let parent = &self.repositories[at];
        let tree = self.worktree.join(&parent.path);
        let listed = run(host_git(parent, Some(&tree)).args(["ls-files", "--stage", "-z"]))?;
        let mut found = Vec::new();
        for entry in listed
            .split(|&byte| byte == 0)
            .filter(|entry| !entry.is_empty())
        {
            let Some(tab) = entry.iter().position(|&byte| byte == b'\t') else {
                continue;
            };
            if !entry.starts_with(b"160000 ") {
                continue;
            }
            found.push(PathBuf::from(OsStr::from_bytes(&entry[tab + 1..])));
        }
        for path in found {
            let parent = &self.repositories[at];
            let relative = parent.path.join(&path);
            let checkout = self.worktree.join(&relative);
            let dotgit = checkout.join(".git");
            match fs::symlink_metadata(&dotgit) {
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    // Not checked out. A `.git` the command made here would
                    // make the caller's git enter it, so the directory is
                    // held, made first where it is missing.
                    fs::create_dir_all(&checkout).map_err(|err| {
                        format!(
                            "cannot make the submodule directory {}: {err}",
                            checkout.display()
                        )
                    })?;
                    self.read_only.push(relative);
                }
                Err(err) => return Err(format!("cannot inspect {}: {err}", dotgit.display())),
                Ok(meta) if meta.file_type().is_dir() => {
                    return Err(format!(
                        "the submodule at {} keeps its gitdir inside the working tree, which a \
                         command could have written; move it out with `git submodule \
                         absorbgitdirs` first",
                        relative.display()
                    ));
                }
                Ok(_) => {
                    let gitdir = pointed_at(&dotgit, &checkout)?;
                    // A submodule's gitdir is its parent's: under the parent's
                    // gitdir or its main one, which the command writes no
                    // more than it writes the parent's.
                    let inside_parent =
                        gitdir.starts_with(&parent.gitdir) || gitdir.starts_with(&parent.common);
                    if !inside_parent {
                        return Err(format!(
                            "the submodule at {} names a gitdir, {}, that is not its \
                             repository's own",
                            relative.display(),
                            gitdir.display()
                        ));
                    }
                    let seen_at = match self.mode {
                        Mode::Isolated => {
                            let within = gitdir
                                .strip_prefix(&parent.gitdir)
                                .or_else(|_| gitdir.strip_prefix(&parent.common))
                                .expect("the gitdir is under one of the two");
                            parent.seen_at.join(within)
                        }
                        Mode::Private | Mode::ReadOnly => gitdir.clone(),
                    };
                    self.add(relative, Some(at), (gitdir.clone(), gitdir), seen_at)?;
                }
            }
        }
        Ok(())
    }
}

/// The settings whose value git runs as a program, lowercased as `git config`
/// lists them, `*` for any subsection or key: those the library's apply reads
/// as programs, which this example cannot reach, since the list is the
/// library's own. A test holds each to an apply.
const PROGRAMS: &[&str] = &[
    "core.fsmonitor",
    "core.pager",
    "core.editor",
    "core.sshcommand",
    "core.askpass",
    "core.alternaterefscommand",
    "core.gitproxy",
    "sequence.editor",
    "pager.*",
    "interactive.difffilter",
    "diff.external",
    "diff.*.textconv",
    "diff.*.command",
    "filter.*.clean",
    "filter.*.smudge",
    "filter.*.process",
    "merge.*.driver",
    "credential.helper",
    "credential.*.helper",
    "hook.*.command",
    "gpg.program",
    "gpg.*.program",
    "gpg.*.defaultkeycommand",
    "remote.*.uploadpack",
    "remote.*.receivepack",
    "trailer.*.command",
    "trailer.*.cmd",
    "difftool.*.cmd",
    "difftool.*.path",
    "mergetool.*.cmd",
    "mergetool.*.path",
    "guitool.*.cmd",
    "browser.*.cmd",
    "browser.*.path",
    "man.*.cmd",
    "man.*.path",
    "instaweb.httpd",
    "tar.*.command",
    "uploadpack.packobjectshook",
    "gc.recentobjectshook",
    "imap.tunnel",
    "sendemail.tocmd",
    "sendemail.*.tocmd",
    "sendemail.cccmd",
    "sendemail.*.cccmd",
    "sendemail.headercmd",
    "sendemail.*.headercmd",
    "sendemail.sendmailcmd",
    "sendemail.*.sendmailcmd",
    "sendemail.smtpserver",
    "sendemail.*.smtpserver",
    "svn.authorsprog",
    "alias.*",
    "submodule.*.update",
];

/// [`PROGRAMS`] as the pattern `git config --get-regexp` takes.
fn programs_pattern() -> String {
    let settings = PROGRAMS.join("|").replace('.', r"\.").replace('*', ".*");
    format!("^({settings})$")
}

/// The words of the program `value` of the setting `key` names, as the shell
/// git runs it through splits them, that can name a file: none for a boolean,
/// an alias or a submodule's `update` only after its `!`, a credential helper
/// after its `!` or where it is a path, and of the rest each word other than an
/// option, a variable's assignment and one the shell expands.
fn program_words(key: &[u8], value: &[u8]) -> Vec<Vec<u8>> {
    let value = match key.split(|&byte| byte == b'.').next() {
        Some(b"alias" | b"submodule") => match value.strip_prefix(b"!") {
            Some(value) => value,
            None => return Vec::new(),
        },
        Some(b"credential") => match value.strip_prefix(b"!") {
            Some(value) => value,
            // Git runs `git credential-NAME` for a helper that is not a path.
            None if value.starts_with(b"/") => value,
            None => return Vec::new(),
        },
        _ => value,
    };
    let boolean = ["true", "false", "yes", "no", "on", "off", "1", "0", ""]
        .iter()
        .any(|word| value.trim_ascii().eq_ignore_ascii_case(word.as_bytes()));
    if boolean {
        return Vec::new();
    }
    let mut words = Vec::new();
    let mut word = Vec::new();
    let mut quote = None;
    let mut started = false;
    // A space after the last byte ends the last word.
    for &byte in value.iter().chain([&b' ']) {
        match (quote, byte) {
            (Some(open), _) if byte == open => quote = None,
            (Some(_), _) => word.push(byte),
            (None, b'\'' | b'"') => {
                quote = Some(byte);
                started = true;
            }
            (None, b' ' | b'\t' | b'\n' | b';' | b'|' | b'&' | b'<' | b'>' | b'(' | b')') => {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            (None, _) => {
                word.push(byte);
                started = true;
            }
        }
    }
    words.retain(|word: &Vec<u8>| {
        let assignment = word
            .iter()
            .position(|&byte| byte == b'=')
            .is_some_and(|at| at > 0 && !word[..at].contains(&b'/'));
        !word.is_empty()
            && !word.starts_with(b"-")
            && !word.starts_with(b"!")
            && !assignment
            && !word
                .iter()
                .any(|byte| matches!(byte, b'$' | b'%' | b'`' | b'*' | b'?' | b'['))
    });
    words
}

/// What the configuration of `repository` names inside the tree at `worktree`,
/// relative to it: the files it includes, its hooks directory, and each file of
/// the tree a program it has git run names ([`PROGRAMS`], [`program_words`]),
/// from the top of the work tree, with what a link at the configuration, at a
/// hook or at such a file leads to there. A missing include or hooks directory
/// is made first, since git reads one the command could otherwise create. A
/// missing program is not: an empty file there would change what git does
/// where the configuration names one the tree lacks. A command bound to the
/// tree can make it, and an apply of an overlay's changes refuses it where it
/// would be.
fn configured_paths(worktree: &Path, repository: &Repository) -> Result<Vec<PathBuf>, String> {
    let mut found = Vec::new();
    let mut linked = vec![repository.common.join("config")];
    let mut hooks = vec![repository.common.join("hooks")];
    {
        let tree = worktree.join(&repository.path);
        let mut command = host_config(&repository.gitdir);
        command.args(["-z", "--get-regexp", &programs_pattern()]);
        let listed = run_allowing(&mut command, &[1])?;
        for setting in listed.split(|&byte| byte == 0) {
            let Some(newline) = setting.iter().position(|&byte| byte == b'\n') else {
                continue;
            };
            let (key, value) = (&setting[..newline], &setting[newline + 1..]);
            for word in program_words(key, value) {
                let named = expand_home(Path::new(OsStr::from_bytes(&word)));
                let target = lexical(&tree.join(&named));
                let Ok(relative) = target.strip_prefix(worktree).map(Path::to_path_buf) else {
                    continue;
                };
                if relative.as_os_str().is_empty() {
                    continue;
                }
                if fs::symlink_metadata(&target).is_err() {
                    continue;
                }
                linked.push(target);
                found.push(relative);
            }
        }
    }
    {
        let tree = worktree.join(&repository.path);
        let mut command = host_config(&repository.gitdir);
        command.args([
            "--show-origin",
            "-z",
            "--get-regexp",
            r"^(include\.path|includeif\..*\.path|core\.hookspath)$",
        ]);
        let listed = run_allowing(&mut command, &[1])?;
        for record in listed
            .split(|&byte| byte == 0)
            .collect::<Vec<_>>()
            .chunks(2)
        {
            let [origin, setting] = record else {
                continue;
            };
            let Some(newline) = setting.iter().position(|&byte| byte == b'\n') else {
                continue;
            };
            let (key, value) = (&setting[..newline], &setting[newline + 1..]);
            let value = expand_home(Path::new(OsStr::from_bytes(value)));
            let (target, directory) = if key == b"core.hookspath" {
                (tree.join(value), true)
            } else {
                let Some(file) = origin.strip_prefix(b"file:") else {
                    continue;
                };
                let base = Path::new(OsStr::from_bytes(file))
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_default();
                (base.join(value), false)
            };
            let Ok(relative) = lexical(&target)
                .strip_prefix(worktree)
                .map(Path::to_path_buf)
            else {
                continue;
            };
            let made = match directory {
                true => fs::create_dir_all(&target),
                false => fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&target)
                    .map(drop),
            };
            made.map_err(|err| format!("cannot make {}: {err}", target.display()))?;
            if directory {
                hooks.push(target);
            }
            found.push(relative);
        }
    }
    for hooks in hooks {
        linked.push(hooks.clone());
        linked.extend(
            fs::read_dir(hooks)
                .into_iter()
                .flatten()
                .flatten()
                .map(|hook| hook.path()),
        );
    }
    for path in linked {
        // A hook is commonly a link to a script the tree holds.
        if fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_symlink())
            && let Ok(target) = fs::canonicalize(&path)
            && let Ok(relative) = target.strip_prefix(worktree)
            && !relative.as_os_str().is_empty()
            && !target.starts_with(&repository.common)
        {
            found.push(relative.to_path_buf());
        }
    }
    Ok(found)
}

impl Session {
    /// Makes the private gitdir of the repository at `at` from the caller's.
    ///
    /// Run only for a fresh session, before any command, while the private
    /// gitdir is still this example's own and git may read it.
    fn make_private(&self, at: usize) -> Result<(), String> {
        let repository = &self.repositories[at];
        let private = &repository.private;
        refuse_extensions(&repository.gitdir)?;
        let format = text(host_git(repository, None).args(["rev-parse", "--show-object-format"]))?;
        make_dir(private.parent().expect("a private gitdir has a parent"))?;
        run(git()
            .args(["init", "--quiet", "--bare"])
            .arg(format!("--object-format={format}"))
            .arg(private))?;
        // The sample hooks and the description are git's, and the directory is
        // where the caller's hooks are bound, where they are the gitdir's.
        if let Ok(samples) = fs::read_dir(private.join("hooks")) {
            for sample in samples.flatten() {
                let _ = fs::remove_file(sample.path());
            }
        }
        let _ = fs::remove_file(private.join("description"));
        make_dir(&private.join("hooks"))?;
        make_dir(&private.join("host-objects"))?;
        fs::write(private.join("objects/info/alternates"), "../host-objects\n")
            .map_err(|err| format!("cannot write {}'s alternates: {err}", private.display()))?;

        let mut settings = vec![
            ("core.bare".to_string(), b"false".to_vec()),
            ("core.logallrefupdates".to_string(), b"true".to_vec()),
        ];
        for key in CARRIED {
            if let Some(value) = setting(&repository.gitdir, key)? {
                settings.push((key.to_string(), value));
            }
        }
        for (key, value) in settings {
            run(private_git(repository)
                .args(["config", &key])
                .arg(OsStr::from_bytes(&value)))?;
        }

        // The caller's refs, borrowing the caller's objects while they are
        // written, since a ref is refused for an object it cannot find.
        let refs =
            run(host_git(repository, None)
                .args(["for-each-ref", "--format=%(objectname) %(refname)"]))?;
        let mut updates = Vec::new();
        for line in refs
            .split(|&byte| byte == b'\n')
            .filter(|line| !line.is_empty())
        {
            let Some(space) = line.iter().position(|&byte| byte == b' ') else {
                continue;
            };
            let (object, name) = (&line[..space], &line[space + 1..]);
            if name.starts_with(format!("{NAMESPACE}/").as_bytes()) {
                continue;
            }
            updates.extend_from_slice(b"create ");
            updates.extend_from_slice(name);
            updates.push(b' ');
            updates.extend_from_slice(object);
            updates.push(b'\n');
        }
        run_with_input(
            private_git(repository).args(["update-ref", "--stdin"]),
            &updates,
        )?;
        let head = run_allowing(
            host_git(repository, None).args(["symbolic-ref", "--quiet", "HEAD"]),
            &[1],
        )?;
        if head.is_empty() {
            let detached =
                text(host_git(repository, None).args(["rev-parse", "--verify", "HEAD"]))?;
            run(private_git(repository).args(["update-ref", "--no-deref", "HEAD", &detached]))?;
        } else {
            let branch = head.strip_suffix(b"\n").unwrap_or(&head);
            run(private_git(repository)
                .args(["symbolic-ref", "HEAD"])
                .arg(OsStr::from_bytes(branch)))?;
        }

        // What the caller's index and the files beside it say of the tree, in
        // place: the staged changes, what is ignored, how much is checked out.
        let mut copied: Vec<(PathBuf, PathBuf)> = vec![
            (
                repository.common.join("info/exclude"),
                private.join("info/exclude"),
            ),
            (
                repository.common.join("info/attributes"),
                private.join("info/attributes"),
            ),
            (
                repository.gitdir.join("info/sparse-checkout"),
                private.join("info/sparse-checkout"),
            ),
            (repository.common.join("shallow"), private.join("shallow")),
        ];
        if self.mode == Mode::Private {
            copied.push((repository.gitdir.join("index"), private.join("index")));
            let shared = fs::read_dir(&repository.gitdir)
                .map_err(|err| format!("cannot read {}: {err}", repository.gitdir.display()))?;
            for entry in shared.flatten() {
                if entry.file_name().as_bytes().starts_with(b"sharedindex.") {
                    copied.push((entry.path(), private.join(entry.file_name())));
                }
            }
        }
        for (from, to) in copied {
            match fs::copy(&from, &to) {
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(format!("cannot copy {}: {err}", from.display())),
            }
        }

        // A submodule's private gitdir is bound beneath an earlier one's, where
        // its own gitdir lies beneath that one's; the mount needs its target.
        for earlier in &self.repositories[..at] {
            if let Ok(within) = repository.seen_at.strip_prefix(&earlier.seen_at) {
                make_dir(&earlier.private.join(within))?;
            }
        }
        Ok(())
    }

    /// Names `repository`'s working tree in its private gitdir, where the
    /// caller's names one, as a submodule's gitdir does.
    ///
    /// Written last, once nothing more is done to the private gitdir on the
    /// host: a relative one names the tree from where the gitdir is seen in the
    /// sandbox, which on the host is nowhere.
    fn name_worktree(&self, at: usize) -> Result<(), String> {
        let repository = &self.repositories[at];
        let mut settings: Vec<(String, Vec<u8>)> = Vec::new();
        match self.mode {
            Mode::Isolated if at > 0 => {
                let checkout = self.worktree.join(&repository.path);
                settings.push((
                    "core.worktree".to_string(),
                    checkout.into_os_string().into_vec(),
                ));
            }
            _ => {
                let mut command = host_config(&repository.gitdir);
                command.args(["--local", "--get", "core.worktree"]);
                let local = run_allowing(&mut command, &[1])?;
                if !local.is_empty() {
                    let value = local.strip_suffix(b"\n").unwrap_or(&local).to_vec();
                    settings.push(("core.worktree".to_string(), value));
                }
            }
        }
        for (key, value) in settings {
            run(private_git(repository)
                .args(["config", &key])
                .arg(OsStr::from_bytes(&value)))?;
        }
        Ok(())
    }

    /// Checks out the caller's `HEAD`, and each submodule at the commit it
    /// records, into the isolated checkout, from the private gitdirs while they
    /// are still this example's own.
    fn check_out(&self) -> Result<(), String> {
        make_dir(&self.tree)?;
        for repository in &self.repositories {
            let checkout = self.tree.join(&repository.path);
            make_dir(&checkout)?;
            if repository.path.as_os_str().is_empty() {
                // An unborn `HEAD` checks out nothing.
                let born = run_allowing(
                    private_git(repository).args(["rev-parse", "--verify", "--quiet", "HEAD"]),
                    &[1],
                )?;
                if !born.is_empty() {
                    self.read_tree(repository, &checkout)?;
                }
            } else {
                let parent =
                    &self.repositories[repository.parent.expect("a submodule has a parent")];
                let within = repository
                    .path
                    .strip_prefix(&parent.path)
                    .expect("a submodule lies within its parent");
                let listed = run(private_git(parent)
                    .args(["ls-tree", "-z", "HEAD", "--"])
                    .arg(within))?;
                let commit = listed
                    .split(|&byte| byte == b' ')
                    .nth(2)
                    .and_then(|field| field.split(|&byte| byte == b'\t').next())
                    .map(|commit| String::from_utf8_lossy(commit).into_owned());
                let Some(commit) = commit.filter(|_| listed.starts_with(b"160000 ")) else {
                    continue;
                };
                run(private_git(repository).args(["update-ref", "--no-deref", "HEAD", &commit]))?;
                self.read_tree(repository, &checkout)?;
                // Relative, so on the host it names the checkout's own `.git`,
                // which holds nothing, and git there finds no gitdir.
                let depth = repository.path.components().count();
                let within = repository
                    .seen_at
                    .strip_prefix(self.worktree.join(".git"))
                    .expect("an isolated submodule's gitdir is under the checkout's");
                let mut pointer = PathBuf::new();
                for _ in 0..depth {
                    pointer.push("..");
                }
                pointer.push(".git");
                pointer.push(within);
                let mut gitfile = b"gitdir: ".to_vec();
                gitfile.extend_from_slice(pointer.as_os_str().as_bytes());
                gitfile.push(b'\n');
                fs::write(checkout.join(".git"), gitfile)
                    .map_err(|err| format!("cannot write {}/.git: {err}", checkout.display()))?;
            }
        }
        // Where the top level's private gitdir is bound.
        make_dir(&self.tree.join(".git"))
    }

    /// Lays `repository`'s `HEAD` into `checkout`, with the index to match.
    fn read_tree(&self, repository: &Repository, checkout: &Path) -> Result<(), String> {
        run(private_git(repository)
            .arg("--work-tree")
            .arg(checkout)
            .args(["read-tree", "--reset", "-u", "HEAD"]))
        .map(drop)
    }

    /// The host tree bound at the working tree's path.
    pub(crate) fn tree(&self) -> &Path {
        &self.tree
    }

    /// Every path the command may not write, on the host, beneath the tree it
    /// writes: what a runtime's own editing tool, which runs outside the
    /// sandbox, refuses as well.
    pub(crate) fn protected(&self) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = self
            .read_only
            .iter()
            .map(|relative| self.tree.join(relative))
            .collect();
        for repository in &self.repositories {
            if let Ok(within) = repository.seen_at.strip_prefix(&self.worktree) {
                paths.push(self.tree.join(within));
            }
        }
        paths.sort();
        paths.dedup();
        paths
    }

    /// The mounts git needs, laid over a builder whose tree is already bound at
    /// the working tree's path.
    pub(crate) fn mount(&self, mut builder: CageBuilder) -> CageBuilder {
        if self.mode != Mode::ReadOnly {
            for repository in &self.repositories {
                builder = builder
                    .bind(&repository.private, &repository.seen_at)
                    .bind_ro(
                        repository.common.join("objects"),
                        repository.seen_at.join("host-objects"),
                    );
                if let Some(hooks) = &repository.hooks {
                    builder = builder.bind_ro(hooks, repository.seen_at.join("hooks"));
                }
                for alternate in &repository.alternates {
                    builder = builder.bind_ro(alternate, alternate);
                }
            }
        }
        for path in &self.revealed {
            builder = builder.bind_ro(path, path);
        }
        for relative in &self.read_only {
            builder = builder.read_only(self.worktree.join(relative));
        }
        builder
    }

    /// Leaves the caller's checked-out branches where they are after the
    /// command, its commits under the session's namespace alone.
    ///
    /// For a tree the command writes through an overlay: the tree on the host
    /// is the one before the command until its changes are applied, and a
    /// branch and index moved to the command's commits would show that tree as
    /// undoing them.
    pub(crate) fn keep_branches(&mut self) {
        self.adopt = false;
    }

    /// Takes the command's commits in under `import`, moves the caller's
    /// checked-out branches on where the mode says, reports what is left, and
    /// removes a temporary session.
    ///
    /// A temporary session whose commits could not be taken in is kept, and
    /// the failure names it, so nothing the command committed is lost.
    pub(crate) fn finish(self, import: &Import) -> Result<(), String> {
        let settled = self.settle(import);
        match &settled {
            Err(_) if self.temporary => {
                eprintln!("agent-tools: the session is kept at {}", self.dir.display());
            }
            _ => self.remove(),
        }
        settled
    }

    fn settle(&self, import: &Import) -> Result<(), String> {
        self.check_held()?;
        let began = Instant::now();
        if self.mode != Mode::ReadOnly {
            // A submodule's commits first, so a superproject commit naming one
            // finds it in the caller's repository.
            for repository in self.repositories.iter().rev() {
                self.import(repository, import, began)?;
            }
            if self.mode == Mode::Private && self.adopt {
                for repository in self.repositories.iter().rev() {
                    self.adopt(repository)?;
                }
            }
            for repository in &self.repositories {
                self.tidy(repository)?;
            }
        }
        if self.report && self.mode != Mode::Isolated {
            let after = walk(&self.worktree, Some(&self.walked), false);
            for entry in after.entries.difference(&self.walked.entries) {
                eprintln!(
                    "agent-tools: the command made a repository at {}: git run there, or in \
                     the tree once it is added as a submodule, obeys the configuration the \
                     command gave it",
                    self.worktree.join(entry).display()
                );
            }
        }
        Ok(())
    }

    /// The refs of this session in the caller's repository.
    fn namespace(&self) -> String {
        format!("{NAMESPACE}/{}", self.name)
    }

    /// Fetches the command's branches, tags and `HEAD` from `repository`'s
    /// private gitdir into the caller's, under the session's namespace, in what
    /// is left of `import`'s time since the first of them `began`.
    fn import(
        &self,
        repository: &Repository,
        import: &Import,
        began: Instant,
    ) -> Result<(), String> {
        let namespace = self.namespace();
        let late = || {
            format!(
                "the command's commits in {} were not taken in within {} seconds",
                described(repository),
                import.within.as_secs()
            )
        };
        let (taken, said) = self
            .fetch(
                repository,
                &[
                    format!("+refs/heads/*:{namespace}/heads/*"),
                    format!("+refs/tags/*:{namespace}/tags/*"),
                ],
                import,
                began,
            )?
            .ok_or_else(late)?;
        if !taken.success() {
            return Err(format!(
                "the command's commits in {} were refused: {said}",
                described(repository)
            ));
        }
        let (head, said) = self
            .fetch(
                repository,
                &[format!("+HEAD:{namespace}/HEAD")],
                import,
                began,
            )?
            .ok_or_else(late)?;
        if !head.success()
            && let Some(said) = head_left(repository, &said)?
        {
            eprintln!("agent-tools: {said}");
        }
        Ok(())
    }

    /// Runs `git fetch` from `repository`'s private gitdir into the caller's
    /// repository with `refspecs`, serving it from `import`'s sandbox, and
    /// answers how the fetch ended and what it said, or `None` where it had not
    /// ended in what was left of `import`'s time since `began`, and was stopped.
    ///
    /// The fetch starts its `upload-pack` as `sh`, copying git's requests into
    /// one named pipe in the session directory and the other's replies back,
    /// until the replies end.
    /// This process opens the pipes' other ends, waiting for the relay to open
    /// its own, and launches `git upload-pack` in a sandbox with them as its
    /// standard input and output: the private gitdir read-only at its own path,
    /// the caller's objects read-only beneath it, and no network.
    fn fetch(
        &self,
        repository: &Repository,
        refspecs: &[String],
        import: &Import,
        began: Instant,
    ) -> Result<Option<(ExitStatus, String)>, String> {
        let left = || import.within.saturating_sub(began.elapsed());
        let pipes = self.dir.join("pipes");
        make_dir(&pipes)?;
        let requests = pipes.join("requests");
        let replies = pipes.join("replies");
        for fifo in [&requests, &replies] {
            let _ = fs::remove_file(fifo);
            rustix::fs::mknodat(
                rustix::fs::CWD,
                fifo,
                rustix::fs::FileType::Fifo,
                rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
                0,
            )
            .map_err(|err| format!("cannot make {}: {}", fifo.display(), io::Error::from(err)))?;
        }
        let said_path = pipes.join("said");
        let said = fs::File::create(&said_path)
            .map_err(|err| format!("cannot make {}: {err}", said_path.display()))?;

        // The replies' end decides when the relay ends: once the sandbox has
        // closed it, the copy of git's requests is stopped, so git sees its
        // answer end however the server ended. A job in the background reads
        // nothing but what it is given, so it is given git's requests by
        // descriptor.
        let mut relay = format!("--upload-pack=sh -c '{RELAY}' ").into_bytes();
        relay.extend_from_slice(&quoted(replies.as_os_str()));
        relay.push(b' ');
        relay.extend_from_slice(&quoted(requests.as_os_str()));
        let mut git = host_git(repository, None);
        // In git's own words, which NO_HEAD is.
        git.env("LC_ALL", "C");
        git.args(["-c", "transfer.fsckObjects=true", "fetch", "--quiet"])
            .args([
                "--no-tags",
                "--no-write-fetch-head",
                "--no-recurse-submodules",
            ])
            .arg(OsString::from_vec(relay))
            .arg(&repository.private)
            .args(refspecs)
            .stdin(process::Stdio::null())
            .stdout(process::Stdio::null())
            .stderr(said);
        let mut fetching = git
            .spawn()
            .map_err(|err| format!("cannot run git: {err}"))?;

        // Each open waits for the relay to open the pipe's other end, which it
        // does once git starts it. Where git ends first, an end opened here
        // releases the wait.
        let reading = std::thread::spawn({
            let path = requests.clone();
            move || fs::File::open(path)
        });
        let writing = std::thread::spawn({
            let path = replies.clone();
            move || fs::OpenOptions::new().write(true).open(path)
        });
        let mut ended = None;
        let mut late = false;
        while !(reading.is_finished() && writing.is_finished()) {
            if ended.is_none() && left().is_zero() {
                late = true;
                let _ = fetching.kill();
            }
            if let Some(status) = fetching
                .try_wait()
                .map_err(|err| format!("cannot wait for git: {err}"))?
            {
                ended = Some(status);
                let _ = fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
                    .open(&requests);
                let _ = fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
                    .open(&replies);
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let ends = (reading.join(), writing.join());
        if ended.is_none()
            && let (Ok(Ok(requests)), Ok(Ok(replies))) = ends
        {
            let ends = (requests.into(), replies.into());
            let served = pipes.join("served");
            late = !serve(repository, &import.sandbox, ends, &served, left());
        }
        let status = match ended {
            Some(status) => status,
            // The replies ended with the sandbox, which ends the fetch once it
            // has checked what it took.
            None => match wait_within(&mut fetching, left().saturating_add(FETCH_GRACE))? {
                Some(status) => status,
                None => {
                    late = true;
                    let _ = fetching.kill();
                    fetching
                        .wait()
                        .map_err(|err| format!("cannot wait for git: {err}"))?
                }
            },
        };
        Ok((!late).then(|| (status, said_in(&said_path))))
    }

    /// Moves what the caller has checked out in `repository` to what the command
    /// left there, where that is a fast-forward the tree can take.
    ///
    /// The branch's ref moves first, guarded by its old value, and the index
    /// follows through `read-tree -m -i`, which keeps the caller's staged changes
    /// and leaves the working tree as the command left it. A staged change the
    /// move would overwrite puts the ref back.
    fn adopt(&self, repository: &Repository) -> Result<(), String> {
        let namespace = self.namespace();
        let worktree = self.worktree.join(&repository.path);
        let host = |args: &[&str]| -> Command {
            let mut command = host_git(repository, Some(&worktree));
            command.args(args);
            command
        };
        let branch = run_allowing(&mut host(&["symbolic-ref", "--quiet", "HEAD"]), &[1])?;
        let branch = String::from_utf8_lossy(&branch).trim().to_string();
        let (moved, theirs) = match branch.strip_prefix("refs/heads/") {
            Some(name) => (branch.clone(), format!("{namespace}/heads/{name}")),
            None => ("HEAD".to_string(), format!("{namespace}/HEAD")),
        };
        let resolve = |name: &str| -> Result<Option<String>, String> {
            let found = run_allowing(&mut host(&["rev-parse", "--verify", "--quiet", name]), &[1])?;
            let found = String::from_utf8_lossy(&found).trim().to_string();
            Ok((!found.is_empty()).then_some(found))
        };
        let (Some(old), Some(new)) = (resolve("HEAD")?, resolve(&theirs)?) else {
            return Ok(());
        };
        if old == new {
            return Ok(());
        }
        let said = |why: &str| {
            eprintln!(
                "agent-tools: {} in {} is left at {}: the command's is under {theirs}, {why}",
                moved,
                described(repository),
                short(&old)
            );
        };
        let forward = host(&["merge-base", "--is-ancestor", &old, &new])
            .status()
            .map_err(|err| format!("cannot run git: {err}"))?;
        if !forward.success() {
            said("which is not a fast-forward");
            return Ok(());
        }
        if let Some(why) = submodule_change(&run(&mut host(&[
            "diff-tree",
            "-r",
            "-z",
            "--no-renames",
            &old,
            &new,
        ]))?) {
            said(why);
            return Ok(());
        }
        let mut guarded = host(&["update-ref", "-m", "agent-tools: the command's commits"]);
        if moved == "HEAD" {
            guarded.arg("--no-deref");
        }
        run(guarded.args([&moved, &new, &old]))?;
        if let Err(err) = run(&mut host(&["read-tree", "-m", "-i", &old, &new])) {
            let mut back = host(&["update-ref"]);
            if moved == "HEAD" {
                back.arg("--no-deref");
            }
            run(back.args([&moved, &old, &new]))?;
            said(&format!("since the index could not follow: {err}"));
            return Ok(());
        }
        eprintln!(
            "agent-tools: {} in {} moved to the command's {}",
            moved,
            described(repository),
            short(&new)
        );
        Ok(())
    }

    /// Removes the session's refs the caller already has, and names those left.
    fn tidy(&self, repository: &Repository) -> Result<(), String> {
        let namespace = self.namespace();
        let listed = run(host_git(repository, None).args([
            "for-each-ref",
            "--format=%(objectname) %(refname)",
            &namespace,
        ]))?;
        let head = run_allowing(
            host_git(repository, None).args(["rev-parse", "--verify", "--quiet", "HEAD"]),
            &[1],
        )?;
        let head = String::from_utf8_lossy(&head).trim().to_string();
        let mut left = Vec::new();
        for line in String::from_utf8_lossy(&listed).lines() {
            let Some((object, name)) = line.split_once(' ') else {
                continue;
            };
            let within = &name[namespace.len() + 1..];
            let theirs = match within {
                "HEAD" => Some(head.clone()),
                _ => {
                    let found = run_allowing(
                        host_git(repository, None).args([
                            "rev-parse",
                            "--verify",
                            "--quiet",
                            &format!("refs/{within}"),
                        ]),
                        &[1],
                    )?;
                    Some(String::from_utf8_lossy(&found).trim().to_string())
                }
            };
            if theirs.as_deref() == Some(object) {
                run(host_git(repository, None).args(["update-ref", "-d", name, object]))?;
            } else {
                left.push(within.to_string());
            }
        }
        if !left.is_empty() {
            eprintln!(
                "agent-tools: the command's {} in {} are under {namespace}/",
                left.join(", "),
                described(repository)
            );
        }
        Ok(())
    }

    /// Ends a session no command ran in, removing a temporary one.
    pub(crate) fn discard(self) {
        self.remove();
    }

    /// Removes a temporary session directory: a tree sandboxes wrote, under
    /// the single-identity map the command ran under.
    fn remove(&self) {
        if self.temporary {
            let _ = ferroday_cage::provision::Remove::new(&self.dir)
                .identity_map(ferroday_cage::IdentityMap::Single)
                .remove_lock(false)
                .run();
        }
    }
}

/// What git says where the repository it fetches `HEAD` from has none that names
/// a commit.
const NO_HEAD: &str = "fatal: couldn't find remote ref HEAD";

/// What to say of the command's `HEAD` in `repository`, which git did not take
/// in, saying `said`, or `None` where that is as it should be: a `HEAD` that
/// names no commit has nothing to take, and a repository with no commit began
/// with one.
///
/// It fails nothing. The command's branches and tags were taken in before it.
fn head_left(repository: &Repository, said: &str) -> Result<Option<String>, String> {
    if said != NO_HEAD {
        return Ok(Some(format!(
            "the command's HEAD in {} was not taken in: {said}",
            described(repository)
        )));
    }
    let own = run_allowing(
        host_git(repository, None).args(["rev-parse", "--verify", "--quiet", "HEAD"]),
        &[1],
    )?;
    Ok((!own.is_empty()).then(|| {
        format!(
            "the command's HEAD in {} names no commit, so there is none to take in from it",
            described(repository)
        )
    }))
}

/// The top level's gitdir and main gitdir, where `worktree` is the top of a
/// git working tree, `None` where it is in no repository, and the reason where
/// it is in one but not at its top, is a git directory itself, or names a gitdir
/// the example will not trust.
///
/// A `.git` directory that is not one git takes for a gitdir makes no repository
/// of the tree: git passes it by, and looks above it.
fn top_level(worktree: &Path) -> Result<Option<(PathBuf, PathBuf)>, String> {
    let dotgit = worktree.join(".git");
    let found = match fs::symlink_metadata(&dotgit) {
        Ok(meta) if meta.file_type().is_dir() && !is_git_directory(&dotgit) => {
            Err(io::Error::from(io::ErrorKind::NotFound))
        }
        found => found,
    };
    match found {
        Ok(meta) if meta.file_type().is_dir() => {
            // A repository's own gitdir has no `commondir`. One that does was
            // written to point git elsewhere.
            if dotgit.join("commondir").exists() {
                return Err(format!(
                    "{} holds a commondir file, which points git at another repository",
                    dotgit.display()
                ));
            }
            Ok(Some((dotgit.clone(), dotgit)))
        }
        Ok(meta) if meta.file_type().is_file() => {
            // A linked working tree: its gitdir and the main one both lie
            // outside the tree, and its gitdir names this tree back.
            let gitdir = pointed_at(&dotgit, worktree)?;
            let common = match read_bounded(&gitdir.join("commondir")) {
                Ok(text) => canonical(&gitdir.join(trimmed(&text)))?,
                Err(_) => gitdir.clone(),
            };
            let back = read_bounded(&gitdir.join("gitdir")).unwrap_or_default();
            let names_this_tree =
                canonical(Path::new(trimmed(&back))).ok().as_deref() == Some(dotgit.as_path());
            if gitdir.starts_with(worktree) || common.starts_with(worktree) || !names_this_tree {
                return Err(format!(
                    "{} names a gitdir, {}, that is not this working tree's",
                    dotgit.display(),
                    gitdir.display()
                ));
            }
            Ok(Some((gitdir, common)))
        }
        Ok(_) => Err(format!(
            "{} is neither a directory nor a file",
            dotgit.display()
        )),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if is_git_directory(worktree) {
                return Err(format!(
                    "the working tree {} is a git directory itself, which the command would \
                     write",
                    worktree.display()
                ));
            }
            let enclosing = worktree.ancestors().skip(1).find(|ancestor| {
                let dotgit = ancestor.join(".git");
                dotgit.is_file() || is_git_directory(&dotgit) || is_git_directory(ancestor)
            });
            match enclosing {
                Some(top) => Err(format!(
                    "the working tree is inside the repository at {}; give that as --worktree",
                    top.display()
                )),
                None => Ok(None),
            }
        }
        Err(err) => Err(format!("cannot inspect {}: {err}", dotgit.display())),
    }
}

/// The gitdir a `.git` file names, resolved against `base` and to its real
/// path.
fn pointed_at(dotgit: &Path, base: &Path) -> Result<PathBuf, String> {
    let text =
        read_bounded(dotgit).map_err(|err| format!("cannot read {}: {err}", dotgit.display()))?;
    let Some(named) = text.strip_prefix("gitdir: ") else {
        return Err(format!("{} names no gitdir", dotgit.display()));
    };
    canonical(&base.join(trimmed(named)))
}

/// The directory `repository`'s hooks are run from in the caller's git, where
/// it is the gitdir's own: none where `core.hooksPath` names another, which the
/// private gitdir carries.
fn hooks_of(repository: &Repository) -> Option<PathBuf> {
    let configured = setting(&repository.gitdir, "core.hookspath").ok().flatten();
    let hooks = repository.common.join("hooks");
    (configured.is_none() && hooks.is_dir()).then_some(hooks)
}

/// The object directories `objects` borrows from through its alternates, and
/// theirs in turn, as git follows them.
fn alternates_of(objects: &Path) -> Result<Vec<PathBuf>, String> {
    let mut found: Vec<PathBuf> = Vec::new();
    let mut pending = vec![objects.to_path_buf()];
    // Git follows alternates five deep.
    for _ in 0..5 {
        let mut next = Vec::new();
        for directory in pending {
            let Ok(text) = read_bounded(&directory.join("info/alternates")) else {
                continue;
            };
            for line in text
                .lines()
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
            {
                let Ok(alternate) = canonical(&directory.join(line)) else {
                    continue;
                };
                if !found.contains(&alternate) {
                    found.push(alternate.clone());
                    next.push(alternate);
                }
            }
        }
        pending = next;
    }
    Ok(found)
}

/// Refuses a repository with an extension a private gitdir cannot stand in
/// for, naming it.
fn refuse_extensions(gitdir: &Path) -> Result<(), String> {
    let mut command = host_config(gitdir);
    command.args(["--get-regexp", r"^extensions\."]);
    let listed = run_allowing(&mut command, &[1])?;
    for line in String::from_utf8_lossy(&listed).lines() {
        let key = line.split(' ').next().unwrap_or_default();
        if !KNOWN_EXTENSIONS.contains(&key) {
            return Err(format!(
                "the repository at {} uses {key}, which a private gitdir cannot stand in for; \
                 run with --git read-only",
                gitdir.display()
            ));
        }
    }
    Ok(())
}

/// The value of `key` in the configuration git reads for `gitdir`, every scope
/// of it, or `None` where it is not set.
fn setting(gitdir: &Path, key: &str) -> Result<Option<Vec<u8>>, String> {
    let mut command = host_config(gitdir);
    command.args(["--get", key]);
    let value = run_allowing(&mut command, &[1])?;
    Ok((!value.is_empty()).then(|| value.strip_suffix(b"\n").unwrap_or(&value).to_vec()))
}

/// Why a fast-forward from `old` to `new` touches what makes the caller's git
/// enter a directory, from `git diff-tree -r -z` between them: a submodule
/// added where none was, or a change to `.gitmodules`.
fn submodule_change(diff: &[u8]) -> Option<&'static str> {
    let mut fields = diff.split(|&byte| byte == 0);
    while let (Some(header), Some(path)) = (fields.next(), fields.next()) {
        let modes: Vec<&[u8]> = header.split(|&byte| byte == b' ').collect();
        let (Some(old), Some(new)) = (modes.first(), modes.get(1)) else {
            continue;
        };
        if path == b".gitmodules" {
            return Some("which changes .gitmodules");
        }
        if *new == b"160000" && *old != b":160000" {
            return Some("which adds a submodule");
        }
    }
    None
}

/// Serves `git upload-pack` over `repository`'s private gitdir from `sandbox`,
/// reading the fetch's requests from the first of `ends` and writing the
/// replies to the second, until it ends or `within` has passed, and answers
/// whether it ended by then.
///
/// The private gitdir is bound read-only at its own path, the caller's objects
/// read-only beneath it where its alternates find them, and the network is
/// none. What fails is said, and the fetch then fails for want of an answer.
/// What the sandboxed git says goes to a file at `said`, since it quotes what it
/// reads, and what it reads is the command's.
fn serve(
    repository: &Repository,
    sandbox: &CageBuilder,
    (requests, replies): (OwnedFd, OwnedFd),
    said: &Path,
    within: Duration,
) -> bool {
    let log = match fs::File::create(said) {
        Ok(log) => log,
        Err(err) => {
            eprintln!("agent-tools: cannot make {}: {err}", said.display());
            return true;
        }
    };
    let private = &repository.private;
    let mut builder = sandbox.clone().bind_ro(private, private).bind_ro(
        repository.common.join("objects"),
        private.join("host-objects"),
    );
    for alternate in &repository.alternates {
        builder = builder.bind_ro(alternate, alternate);
    }
    let served = builder
        .network(Network::None)
        // What it says is all it writes to a file.
        .rlimit(Resource::FileSize, 1 << 20, 1 << 20)
        .stdin(Stdio::from_fd(requests))
        .stdout(Stdio::from_fd(replies))
        .stderr(Stdio::from_fd(log.into()))
        // A submodule's gitdir names its working tree relative to where the
        // gitdir is seen, and here it is seen at its own path, so the
        // `pack-objects` the fetch starts would look for a working tree that is
        // not there and refuse. Neither reads one, so it is named as one that
        // is, through the environment, which git consults before the
        // gitdir's configuration.
        .env("GIT_WORK_TREE", "/")
        .command("git")
        .args([
            OsStr::new("upload-pack"),
            OsStr::new("--strict"),
            private.as_os_str(),
        ])
        .build()
        .and_then(|cage| {
            let mut running = cage.spawn()?;
            let ended = running.wait_timeout(within)?;
            if ended.is_none() {
                running.kill()?;
                running.wait()?;
            }
            Ok(ended)
        });
    match served {
        Ok(None) => return false,
        Ok(Some(status)) if status.success() => {}
        Ok(Some(status)) => eprintln!(
            "agent-tools: the sandboxed upload-pack ended {status}: {}",
            said_in(said)
        ),
        Err(error) => eprintln!(
            "agent-tools: the sandboxed upload-pack: {}",
            ErrorChain::new(&error)
        ),
    }
    true
}

/// How `child` ended, waited for for as long as `within`, or `None` where it had
/// not by then.
fn wait_within(child: &mut Child, within: Duration) -> Result<Option<ExitStatus>, String> {
    let began = Instant::now();
    loop {
        let ended = child
            .try_wait()
            .map_err(|err| format!("cannot wait for git: {err}"))?;
        if ended.is_some() || began.elapsed() >= within {
            return Ok(ended);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// What git said into the file at `path`, as one line to repeat: its beginning,
/// each control character escaped. It can quote what the command wrote.
fn said_in(path: &Path) -> String {
    let mut said = Vec::new();
    if let Ok(file) = fs::File::open(path) {
        let _ = file.take(MAX_SAID).read_to_end(&mut said);
    }
    let mut line = String::new();
    for character in String::from_utf8_lossy(&said).trim().chars() {
        match character.is_control() {
            true => line.extend(character.escape_default()),
            false => line.push(character),
        }
    }
    line
}

/// Which of the names git tells a git directory by a directory holds.
///
/// Git takes a directory for one, whatever its own name, where it holds a `HEAD`
/// and either a `commondir` or both `objects` and `refs`, each of the last two
/// anything git may search, a link or an executable file included. The library
/// asks the same of what an apply would write, where `Protected` protects
/// `.git`. This asks it of a tree the command writes directly, which no change
/// set is read from.
#[derive(Default)]
struct Told {
    head: bool,
    commondir: bool,
    objects: bool,
    refs: bool,
}

impl Told {
    /// Takes in the entry `name` of the directory, of type `kind`.
    fn entry(&mut self, name: &OsStr, kind: fs::FileType) {
        let is = |wanted: &str| name.eq_ignore_ascii_case(wanted);
        self.head |= is("HEAD") && !kind.is_dir();
        self.commondir |= is("commondir") && !kind.is_dir();
        self.objects |= is("objects");
        self.refs |= is("refs");
    }

    /// Whether git takes the directory for a git directory.
    fn is_git_directory(&self) -> bool {
        self.head && (self.commondir || (self.objects && self.refs))
    }
}

/// Whether git takes the directory at `path` for a git directory; see [`Told`].
fn is_git_directory(path: &Path) -> bool {
    let mut told = Told::default();
    for entry in fs::read_dir(path).into_iter().flatten().flatten() {
        if let Ok(kind) = entry.file_type() {
            told.entry(&entry.file_name(), kind);
        }
    }
    told.is_git_directory()
}

/// What a walk of the tree found: every `.git` entry beneath it, and every
/// directory git takes for a git directory under another name, relative to it,
/// and, where the walk kept them, each directory it read with its stamp and its
/// subdirectories.
#[derive(Default)]
struct Walked {
    entries: BTreeSet<PathBuf>,
    directories: HashMap<PathBuf, (Stamp, Vec<PathBuf>)>,
    /// When the walk began, as a change time.
    began: (i64, i64),
}

/// What says a directory's entries are the ones a walk read: its filesystem,
/// its inode number, and its change time in seconds and nanoseconds.
///
/// The change time rather than the modification time, since a process that
/// adds an entry can set the modification time back and cannot set the change
/// time at all: setting a time is itself a change.
type Stamp = (u64, u64, i64, i64);

/// Walks `root` for its `.git` entries and its other git directories, without
/// descending into a `.git` or following a symbolic link, keeping what it read
/// where `keep` says.
///
/// Given `before`, a walk that kept what it read, a directory whose stamp is
/// the one `before` read is not listed again: it holds the entries it held,
/// so no `.git` entry of its own is new, nor is it a git directory that it was
/// not, and its subdirectories are the ones
/// `before` found, each walked in turn. A tree whose bulk does not change
/// while the command runs, a `node_modules` or a `target`, is then stated
/// rather than listed. A directory changed within a second of `before`'s start
/// is listed whatever its stamp, since a change time is only as fine as the
/// clock's tick, and one made in the tick `before` read it in reads as the
/// same.
fn walk(root: &Path, before: Option<&Walked>, keep: bool) -> Walked {
    let mut walked = Walked {
        began: now(),
        ..Walked::default()
    };
    let mut pending = vec![PathBuf::new()];
    while let Some(relative) = pending.pop() {
        let Ok(meta) = fs::symlink_metadata(root.join(&relative)) else {
            continue;
        };
        let stamp = (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec());
        let unchanged = before.and_then(|before| {
            let (read, subdirectories) = before.directories.get(&relative)?;
            let settled = (stamp.2, stamp.3) < (before.began.0 - 1, before.began.1);
            (*read == stamp && settled).then_some(subdirectories)
        });
        if let Some(subdirectories) = unchanged {
            pending.extend(subdirectories.iter().cloned());
            continue;
        }
        let Ok(entries) = fs::read_dir(root.join(&relative)) else {
            continue;
        };
        let mut subdirectories = Vec::new();
        let mut told = Told::default();
        for entry in entries.flatten() {
            let path = relative.join(entry.file_name());
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            told.entry(&entry.file_name(), kind);
            if entry.file_name() == ".git" {
                walked.entries.insert(path);
            } else if kind.is_dir() {
                subdirectories.push(path);
            }
        }
        if told.is_git_directory() {
            walked.entries.insert(relative.clone());
        }
        pending.extend(subdirectories.iter().cloned());
        if keep {
            walked.directories.insert(relative, (stamp, subdirectories));
        }
    }
    walked
}

/// The time now, as a change time is read: seconds and nanoseconds since the
/// epoch.
fn now() -> (i64, i64) {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    (
        i64::try_from(since.as_secs()).unwrap_or(i64::MAX),
        i64::from(since.subsec_nanos()),
    )
}

/// Git on the host, with nothing of the caller's environment that would point
/// it elsewhere.
fn git() -> Command {
    let mut command = Command::new("git");
    for (name, _) in std::env::vars_os() {
        if name.as_bytes().starts_with(b"GIT_") {
            command.env_remove(name);
        }
    }
    command
}

/// What the host's git runs in place of `upload-pack`, as `sh -c` with the
/// replies' pipe and the requests' pipe after it: git's requests copied into
/// the one, and the other's replies copied back to git.
///
/// It ends well whatever the copies did. Git takes this command's status for
/// the fetch's, and the last thing it does is stop the copy of git's requests,
/// which fails where that copy has already ended: where git, with every object
/// taken, closed its requests before the sandbox closed its replies. An answer
/// the server cut short is one git refuses by reading it.
const RELAY: &str = r#"exec 3<&0; cat <&3 >"$1" & cat "$0"; kill $! 2>/dev/null; exit 0"#;

/// Git on the host over the caller's `repository`, and `worktree` where one is
/// given, named explicitly so no `.git` file in the tree is read, and with none
/// of the configuration the repository, the caller or the host gives git, but
/// for [`HOST_SETTINGS`].
///
/// Git reads a repository's configuration from its main gitdir, and
/// `GIT_COMMON_DIR` names that: here a directory of the session's, whose
/// configuration [`make_plain`] wrote. The gitdir is still the caller's, with
/// its `HEAD` and index, and git finds the refs' directory through the gitdir
/// itself. The objects are named through the environment. The caller's own git
/// runs what the configuration names, and these commands need none of it.
fn host_git(repository: &Repository, worktree: Option<&Path>) -> Command {
    let mut command = git();
    command.arg("--git-dir").arg(&repository.gitdir);
    if let Some(worktree) = worktree {
        command.arg("--work-tree").arg(worktree);
    }
    command
        .env("GIT_COMMON_DIR", &repository.plain)
        .env("GIT_OBJECT_DIRECTORY", repository.common.join("objects"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        // A git before 2.32 takes no name for the caller's configuration, and
        // looks for it in these.
        .env("HOME", &repository.plain)
        .env("XDG_CONFIG_HOME", &repository.plain)
        .env("GIT_OPTIONAL_LOCKS", "0");
    command
}

/// Makes the directory the host's git takes for `repository`'s main gitdir
/// ([`host_git`]): a configuration holding [`HOST_FIXED`] and what the
/// repository gives [`HOST_SETTINGS`], and links to what else git looks for
/// there.
///
/// Written again at each run, from the repository as it stands. No sandbox
/// writes it: the session directory is bound nowhere whole.
fn make_plain(repository: &Repository) -> Result<(), String> {
    let plain = &repository.plain;
    make_dir(plain)?;
    for name in ["refs", "packed-refs", "shallow"] {
        match std::os::unix::fs::symlink(repository.common.join(name), plain.join(name)) {
            Err(err) if err.kind() != io::ErrorKind::AlreadyExists => {
                return Err(format!("cannot link {name} in {}: {err}", plain.display()));
            }
            _ => {}
        }
    }
    // In the order git reads them, so the last of a setting given twice stands
    // here as it does there.
    let mut command = host_config(&repository.gitdir);
    command.args(["-z", "--get-regexp"]).arg(format!(
        "^({})$",
        HOST_SETTINGS.join("|").replace('.', r"\.")
    ));
    let listed = run_allowing(&mut command, &[1])?;
    let own = listed.split(|&byte| byte == 0).filter_map(|record| {
        let newline = record.iter().position(|&byte| byte == b'\n')?;
        Some((&record[..newline], &record[newline + 1..]))
    });
    let fixed = HOST_FIXED
        .iter()
        .map(|(key, value)| (key.as_bytes(), value.as_bytes()));
    let mut config = Vec::new();
    for (key, value) in fixed.chain(own) {
        let dot = key
            .iter()
            .position(|&byte| byte == b'.')
            .expect("each setting listed has a section");
        config.push(b'[');
        config.extend_from_slice(&key[..dot]);
        config.extend_from_slice(b"]\n\t");
        config.extend_from_slice(&key[dot + 1..]);
        config.extend_from_slice(b" = \"");
        for &byte in value {
            match byte {
                b'\n' => config.extend_from_slice(b"\\n"),
                b'"' | b'\\' => config.extend_from_slice(&[b'\\', byte]),
                byte => config.push(byte),
            }
        }
        config.extend_from_slice(b"\"\n");
    }
    let path = plain.join("config");
    fs::write(&path, config).map_err(|err| format!("cannot write {}: {err}", path.display()))
}

/// Git on the host over `repository`'s private gitdir, while it is still this
/// example's own: before any command has run.
///
/// The gitdir borrows the caller's objects through `host-objects`, which is
/// bound there only in a sandbox, so on the host they are named through the
/// environment instead. Its configuration holds only what this module wrote, the
/// caller's `core.hooksPath` among it, for the sandbox: the hooks it names are
/// not run here.
fn private_git(repository: &Repository) -> Command {
    let mut command = git();
    command
        .arg("--git-dir")
        .arg(&repository.private)
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
        ])
        .env(
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            repository.common.join("objects"),
        );
    command
}

/// `git config` over the caller's repository at `gitdir`, reading what the
/// caller set rather than what [`host_git`] is given. Reading a setting runs
/// nothing it names.
fn host_config(gitdir: &Path) -> Command {
    let mut command = git();
    command.arg("--git-dir").arg(gitdir).arg("config");
    command
}

/// Runs `command`, answering its standard output, or what it wrote to standard
/// error where it fails.
fn run(command: &mut Command) -> Result<Vec<u8>, String> {
    run_allowing(command, &[])
}

/// [`run`], taking each exit code of `allowed` as an empty answer, as `git
/// config --get` answers a setting that is not set.
fn run_allowing(command: &mut Command, allowed: &[i32]) -> Result<Vec<u8>, String> {
    let output = command
        .output()
        .map_err(|err| format!("cannot run git: {err}"))?;
    answered(command, output, allowed)
}

/// [`run`], with `input` on its standard input.
fn run_with_input(command: &mut Command, input: &[u8]) -> Result<Vec<u8>, String> {
    use std::io::Write;
    let mut child = command
        .stdin(process::Stdio::piped())
        .stdout(process::Stdio::piped())
        .stderr(process::Stdio::piped())
        .spawn()
        .map_err(|err| format!("cannot run git: {err}"))?;
    let written = child
        .stdin
        .take()
        .expect("standard input is piped")
        .write_all(input);
    let output = child
        .wait_with_output()
        .map_err(|err| format!("cannot run git: {err}"))?;
    // A git that refused its input stops reading it, and what it said is the
    // failure to report.
    let answer = answered(command, output, &[])?;
    written.map_err(|err| format!("cannot write to git: {err}"))?;
    Ok(answer)
}

/// What a finished `command` answered.
fn answered(command: &Command, output: Output, allowed: &[i32]) -> Result<Vec<u8>, String> {
    match output.status.code() {
        Some(0) => Ok(output.stdout),
        Some(code) if allowed.contains(&code) => Ok(Vec::new()),
        _ => Err(format!(
            "git {} failed: {}",
            command
                .get_args()
                .map(OsStr::to_string_lossy)
                .collect::<Vec<_>>()
                .join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )),
    }
}

/// [`run`]'s answer as one trimmed line of text.
fn text(command: &mut Command) -> Result<String, String> {
    Ok(String::from_utf8_lossy(&run(command)?).trim().to_string())
}

/// How a report names `repository`.
fn described(repository: &Repository) -> String {
    match repository.path.as_os_str().is_empty() {
        true => "the repository".to_string(),
        false => format!("the submodule at {}", repository.path.display()),
    }
}

/// An object name shortened for a report.
fn short(object: &str) -> &str {
    &object[..object.len().min(12)]
}

/// `text` shell-quoted for the command line git runs an `upload-pack` through.
fn quoted(text: &OsStr) -> Vec<u8> {
    let mut quoted = vec![b'\''];
    for &byte in text.as_bytes() {
        match byte {
            b'\'' => quoted.extend_from_slice(b"'\\''"),
            byte => quoted.push(byte),
        }
    }
    quoted.push(b'\'');
    quoted
}

/// The session directory `dir`, made where it is missing, refused where it is
/// inside the working tree, the tree is inside it, or it was made for another
/// tree.
fn session_dir(dir: &Path, worktree: &Path) -> Result<PathBuf, String> {
    make_dir(dir)?;
    let dir = canonical(dir)?;
    if dir.starts_with(worktree) || worktree.starts_with(&dir) {
        return Err(format!(
            "the session {} and the working tree must lie apart",
            dir.display()
        ));
    }
    if let Ok(recorded) = fs::read(dir.join("worktree"))
        && recorded != worktree.as_os_str().as_bytes()
    {
        return Err(format!(
            "the session {} was made for the working tree {}",
            dir.display(),
            String::from_utf8_lossy(&recorded)
        ));
    }
    Ok(dir)
}

/// A temporary session directory of this run's alone, for the session `name`.
fn temporary_dir(name: &str) -> Result<PathBuf, String> {
    let dir = std::env::temp_dir().join(format!("agent-tools-{name}"));
    fs::DirBuilder::new()
        .mode(PRIVATE_DIR)
        .create(&dir)
        .map_err(|err| format!("cannot make a session directory {}: {err}", dir.display()))?;
    Ok(dir)
}

/// A name for a session: the seconds since the epoch, this process's id, and
/// how many sessions this process began before it, which sort by when the
/// session began and differ between any two at once.
fn session_name() -> Result<String, String> {
    static BEGUN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|err| format!("the clock reads before the epoch: {err}"))?;
    let begun = BEGUN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Ok(format!("{}-{}-{begun}", since.as_secs(), process::id()))
}

/// Makes `dir` and its missing parents, the session's own mode on each.
fn make_dir(dir: &Path) -> Result<(), String> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(PRIVATE_DIR)
        .create(dir)
        .map_err(|err| format!("cannot make {}: {err}", dir.display()))
}

/// Reads a small file a repository keeps a path in, bounded.
fn read_bounded(path: &Path) -> io::Result<String> {
    let mut text = String::new();
    fs::File::open(path)?
        .take(MAX_POINTER)
        .read_to_string(&mut text)?;
    Ok(text)
}

/// `text` without the line ending a pointer file ends in.
fn trimmed(text: &str) -> &str {
    text.trim_end_matches(['\n', '\r'])
}

/// `path` resolved to its real path.
fn canonical(path: &Path) -> Result<PathBuf, String> {
    fs::canonicalize(path).map_err(|err| format!("cannot resolve {}: {err}", path.display()))
}

/// `path` with `.` and `..` resolved by their names, for a path that need not
/// exist yet.
fn lexical(path: &Path) -> PathBuf {
    let mut resolved = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::ParentDir => {
                resolved.pop();
            }
            std::path::Component::CurDir => {}
            other => resolved.push(other),
        }
    }
    resolved
}

/// `path` with a leading `~/` read as the caller's home directory, as git reads
/// one in a path setting.
fn expand_home(path: &Path) -> PathBuf {
    match (path.strip_prefix("~"), std::env::var_os("HOME")) {
        (Ok(rest), Some(home)) => Path::new(&home).join(rest),
        _ => path.to_path_buf(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Git takes its `upload-pack` command's status for the fetch's: a relay
    /// that ends badly fails a fetch that took every object, and `--quiet`
    /// leaves it nothing to say. Which of the relay's two copies ends first is
    /// a matter of timing, so its status is held here in the order that is the
    /// rarer one: git's requests end, and the server's replies after them.
    #[test]
    fn the_relay_ends_well_when_git_s_requests_end_before_the_replies() {
        use std::io::Read;

        let dir = ferroday_cage_testkit::scratch::scratch_dir("agent-tools-relay");
        let (requests, replies) = (dir.join("requests"), dir.join("replies"));
        for fifo in [&requests, &replies] {
            rustix::fs::mknodat(
                rustix::fs::CWD,
                fifo,
                rustix::fs::FileType::Fifo,
                rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
                0,
            )
            .expect("a pipe of the test's");
        }
        let mut relay = Command::new("sh")
            .arg("-c")
            .arg(RELAY)
            .arg(&replies)
            .arg(&requests)
            .stdin(process::Stdio::null())
            .stdout(process::Stdio::null())
            .spawn()
            .expect("the relay starts");
        // Git has nothing to ask: the copy of its requests opens the pipe,
        // finds its input at its end, and ends.
        let mut asked = Vec::new();
        fs::File::open(&requests)
            .and_then(|mut pipe| pipe.read_to_end(&mut asked))
            .expect("the requests' pipe reads to its end");
        assert!(asked.is_empty());
        // The server's replies end later, once the shell has seen that copy end.
        let server = fs::OpenOptions::new()
            .write(true)
            .open(&replies)
            .expect("the replies' pipe opens");
        std::thread::sleep(Duration::from_millis(200));
        drop(server);
        let status = relay.wait().expect("the relay is waited for");
        assert!(status.success(), "the relay ended {status}");
    }

    /// The configuration the host's git is given holds the repository's settings
    /// that are listed, each as the repository has it, and no other.
    #[test]
    fn the_host_s_git_is_given_the_settings_listed_and_no_other() {
        let tree = crate::fixture::repository("plain-settings");
        let name = "a \"quoted\" \\ name # with\na line";
        for (key, value) in [
            ("user.name", "first"),
            ("core.sharedRepository", "group"),
            ("core.sshCommand", "run"),
            ("alias.fetch", "!run"),
        ] {
            crate::fixture::host_git_in(&tree, &["config", key, value]);
        }
        crate::fixture::host_git_in(&tree, &["config", "--replace-all", "user.name", name]);
        let dir = ferroday_cage_testkit::scratch::scratch_dir("agent-tools-plain-session");
        let session =
            Session::open(&tree, Mode::ReadOnly, Some(&dir), false).expect("the session opens");
        let repository = &session.repositories[0];
        let given = |key: &str| {
            run_allowing(host_git(repository, None).args(["config", "-z", key]), &[1]).unwrap()
        };
        assert_eq!(given("user.name"), [name.as_bytes(), b"\0"].concat());
        assert_eq!(given("core.sharedRepository"), b"group\0");
        assert_eq!(given("core.hooksPath"), b"/dev/null\0");
        for key in ["core.sshCommand", "alias.fetch"] {
            assert_eq!(given(key), b"", "{key}");
        }
        assert_eq!(
            text(host_git(repository, None).args(["rev-parse", "HEAD"])).unwrap(),
            crate::fixture::host_git_in(&tree, &["rev-parse", "HEAD"])
        );
    }

    /// A session over a fresh repository of the test's, and the import that
    /// takes its commits in, under the posture of a command run with `flags`.
    fn importing(name: &str, flags: &[&str], within: Duration) -> (Session, Import) {
        let tree = crate::fixture::repository(name);
        let dir =
            ferroday_cage_testkit::scratch::scratch_dir(&format!("agent-tools-{name}-session"));
        let session =
            Session::open(&tree, Mode::Private, Some(&dir), false).expect("the session opens");
        let mut line = flags.to_vec();
        line.push("true");
        let config = crate::fixture::parse_run(&line);
        let sandbox = crate::posture::import_posture(&config.posture(), &tree, None);
        (session, Import { sandbox, within })
    }

    /// Two runs at a time over a tree that is no repository's hold the name
    /// `.git` by one directory, which stays until the last of them ends: taken
    /// away with the first, it would take the other's mount with it.
    #[test]
    fn the_name_git_is_held_until_the_last_run_over_a_tree_ends() {
        let scratch = ferroday_cage_testkit::scratch::Scratch::new("agent-tools-git-shared");
        let tree = canonical(&scratch).unwrap();
        let open = || Session::open(&tree, Mode::Private, None, false).expect("a session opens");
        let (first, second) = (open(), open());
        first.discard();
        second.check_held().expect("the name is still held");
        let third = open();
        second.discard();
        third.check_held().expect("the name is still held");
        third.discard();
        assert!(!tree.join(".git").exists());
    }

    /// An entry removed and made again is another entry, though a filesystem such
    /// as ext4 gives it the inode number of the one removed.
    #[test]
    fn an_entry_made_again_is_another_entry() {
        let scratch = ferroday_cage_testkit::scratch::Scratch::new("agent-tools-identity");
        let entry = scratch.join("entry");
        fs::create_dir(&entry).unwrap();
        if fs::symlink_metadata(&entry).unwrap().created().is_err() {
            ferroday_cage_testkit::require::premise_unmet(
                "the filesystem does not say when an entry was made",
            );
            return;
        }
        let was = identity(&entry);
        fs::remove_dir(&entry).unwrap();
        // Past the tick of the clock a filesystem stamps an entry from.
        std::thread::sleep(Duration::from_millis(20));
        fs::create_dir(&entry).unwrap();
        assert_ne!(identity(&entry), was);
    }

    /// A tree whose held `.git` was taken away and made again, whatever inode
    /// number the new one has, or has something in it that it had not, is
    /// refused after the command.
    #[test]
    fn a_held_name_that_changed_is_refused() {
        let scratch = ferroday_cage_testkit::scratch::Scratch::new("agent-tools-git-replaced");
        let tree = canonical(&scratch).unwrap();
        let held = tree.join(".git");
        let open = || Session::open(&tree, Mode::Private, None, false).expect("a session opens");

        let session = open();
        fs::remove_dir(&held).unwrap();
        fs::create_dir(&held).unwrap();
        let refused = session.check_held().unwrap_err();
        assert!(refused.contains("not the entry it was"), "{refused}");
        session.discard();
        assert!(held.exists(), "a directory the run did not make stays");
        fs::remove_dir(&held).unwrap();

        let session = open();
        fs::write(held.join("config"), "[core]\n").unwrap();
        let refused = session.check_held().unwrap_err();
        assert!(refused.contains("was empty before"), "{refused}");
        session.discard();
        assert!(held.join("config").exists());
        // What the caller's directory held already is the caller's.
        let session = open();
        session.check_held().expect("nothing changed");
        session.discard();
    }

    /// A repository with no commit has no `HEAD` to take in, and nothing is said
    /// of it; one whose `HEAD` the command left naming none is said plainly.
    #[test]
    fn a_head_that_names_no_commit_is_not_a_failure() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        let said_of = |session: &Session, import: &Import| {
            let repository = &session.repositories[0];
            let refspec = [format!("+HEAD:{}/HEAD", session.namespace())];
            let (taken, said) = session
                .fetch(repository, &refspec, import, Instant::now())
                .unwrap()
                .expect("the fetch ends in time");
            assert!(!taken.success());
            head_left(repository, &said).unwrap()
        };
        let within = Duration::from_secs(60);

        let (session, import) = importing("import-headless", &[], within);
        run(private_git(&session.repositories[0]).args([
            "symbolic-ref",
            "HEAD",
            "refs/heads/none",
        ]))
        .unwrap();
        let said = said_of(&session, &import).expect("it is said");
        assert!(said.contains("names no commit"), "{said}");

        let tree = ferroday_cage_testkit::scratch::scratch_dir("agent-tools-import-unborn");
        crate::fixture::host_git_in(&tree, &["init", "--quiet"]);
        let dir = ferroday_cage_testkit::scratch::scratch_dir("agent-tools-unborn-session");
        let unborn = Session::open(&canonical(&tree).unwrap(), Mode::Private, Some(&dir), false)
            .expect("the session opens");
        assert_eq!(said_of(&unborn, &import), None);
        unborn.finish(&import).expect("the run settles");
    }

    /// A gitdir git never finishes reading, as one with a named pipe in place of
    /// a file is, is not waited for past the import's time.
    #[test]
    fn an_import_that_never_ends_is_stopped() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        let (session, import) = importing("import-hangs", &[], Duration::from_secs(2));
        let head = session.repositories[0].private.join("HEAD");
        fs::remove_file(&head).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &head,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )
        .expect("a pipe of the test's");
        let began = Instant::now();
        let refused = session.finish(&import).unwrap_err();
        assert!(
            refused.contains("not taken in within 2 seconds"),
            "{refused}"
        );
        assert!(
            began.elapsed() < Duration::from_secs(30),
            "{:?}",
            began.elapsed()
        );
    }

    /// The git that serves the command's gitdir reads nothing the command was
    /// kept from: a link the command left to a hidden file reads as empty, on
    /// either root, where the same link to a file in view has git quote it.
    #[test]
    fn the_import_sees_no_more_than_the_command_did() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        for (flags, quoted) in [
            (&[][..], true),
            (&["--hide", "/etc/passwd"][..], false),
            (&["--empty-root", "--hide", "/etc/passwd"][..], false),
        ] {
            let (session, import) = importing("import-hides", flags, Duration::from_secs(60));
            std::os::unix::fs::symlink(
                "/etc/passwd",
                session.repositories[0].private.join("packed-refs"),
            )
            .unwrap();
            let served = session.dir.join("pipes/served");
            let outcome = session.finish(&import);
            assert_eq!(outcome.is_err(), quoted, "{flags:?}: {outcome:?}");
            assert_eq!(said_in(&served).contains("root:"), quoted, "{flags:?}");
        }
    }

    /// What git says is repeated on one line, its controls spelled out and its
    /// length bounded: it quotes what the command wrote.
    #[test]
    fn what_git_says_is_repeated_as_one_printable_line() {
        let dir = ferroday_cage_testkit::scratch::scratch_dir("agent-tools-said");
        let said = dir.join("said");
        fs::write(&said, "fatal: \x1b]0;title\x07\nagent-tools: forged\n").unwrap();
        assert_eq!(
            said_in(&said),
            "fatal: \\u{1b}]0;title\\u{7}\\nagent-tools: forged"
        );
        fs::write(&said, vec![b'x'; 1 << 20]).unwrap();
        assert_eq!(said_in(&said).len() as u64, MAX_SAID);
        assert_eq!(said_in(&dir.join("missing")), "");
    }

    /// Each setting taken here for a program, a configured hook's command among
    /// them, has the script it names held in the tree, and is one the library's
    /// apply takes for a program too.
    #[test]
    fn the_programs_held_are_those_an_apply_refuses_to_change() {
        use ferroday_cage::Overlay;
        use ferroday_cage::provision::ChangeSet;

        let scratch = ferroday_cage_testkit::scratch::Scratch::new("agent-tools-programs");
        let (tree, upper) = (scratch.join("tree"), scratch.join("upper"));
        for dir in [&tree, &upper] {
            fs::create_dir_all(dir.join("s")).unwrap();
        }
        let tree = canonical(&tree).unwrap();
        crate::fixture::one_commit(&tree);
        let mut config = fs::read_to_string(tree.join(".git/config")).unwrap();
        let mut expected = BTreeSet::new();
        for (at, setting) in PROGRAMS.iter().enumerate() {
            let setting = setting.replace('*', "x");
            let (section, key) = setting.rsplit_once('.').unwrap();
            let header = match section.split_once('.') {
                Some((section, subsection)) => format!("[{section} \"{subsection}\"]"),
                None => format!("[{section}]"),
            };
            let bang = match section.split('.').next() {
                Some("alias" | "submodule" | "credential") => "!",
                _ => "",
            };
            let script = PathBuf::from(format!("s/{at}"));
            config.push_str(&format!("{header}\n\t{key} = {bang}s/{at}\n"));
            fs::write(tree.join(&script), "#!/bin/sh\n").unwrap();
            expected.insert(script);
        }
        // Written rather than set, so that no git of the test's runs any.
        fs::write(tree.join(".git/config"), config).unwrap();
        let session = Session::open(&tree, Mode::Private, None, false).expect("it opens");
        let held: BTreeSet<PathBuf> = session.read_only.iter().cloned().collect();
        session.discard();
        assert_eq!(held, expected);

        std::thread::sleep(Duration::from_millis(50));
        let since = std::time::SystemTime::now();
        std::thread::sleep(Duration::from_millis(50));
        for script in &expected {
            fs::write(upper.join(script), "run\n").unwrap();
        }
        let changes = ChangeSet::read(&Overlay::new().lower(&tree).upper(&upper)).unwrap();
        let refused: BTreeSet<PathBuf> = changes
            .apply(&tree)
            .since(since)
            .check()
            .unwrap()
            .iter()
            .map(|refusal| refusal.path().to_path_buf())
            .collect();
        assert_eq!(refused, expected);
    }

    /// The walk takes for a git directory what the library's apply takes for
    /// one, so a tree the command writes directly and one it writes through an
    /// overlay are judged alike.
    #[test]
    fn the_walk_and_an_apply_take_the_same_directories_for_git_s() {
        use ferroday_cage::Overlay;
        use ferroday_cage::provision::{ApplyRefusalReason, ChangeSet, Protected};

        let dir = ferroday_cage_testkit::scratch::scratch_dir("agent-tools-git-shapes");
        let (lower, upper) = (dir.join("lower"), dir.join("upper"));
        fs::create_dir(&lower).unwrap();
        for (shape, files, directories) in [
            ("bare", &["HEAD"][..], &["objects", "refs"][..]),
            ("linked", &["HEAD", "commondir"], &[]),
            ("files", &["HEAD", "objects", "refs"], &[]),
            ("folded", &["head"], &["Objects", "REFS"]),
            ("headless", &["config"], &["objects", "refs"]),
            ("head-directory", &[], &["HEAD", "objects", "refs"]),
            ("short", &["HEAD"], &["objects"]),
        ] {
            let top = upper.join("nested").join(shape);
            fs::create_dir_all(&top).unwrap();
            for file in files {
                fs::write(top.join(file), "").unwrap();
            }
            for directory in directories {
                fs::create_dir(top.join(directory)).unwrap();
            }
        }
        let found = walk(&upper, None, false).entries;
        let refusals = ChangeSet::read(&Overlay::new().lower(&lower).upper(&upper))
            .unwrap()
            .apply(&lower)
            .check()
            .unwrap();
        let refused: BTreeSet<PathBuf> = refusals
            .iter()
            .filter_map(|refusal| match refusal.reason() {
                ApplyRefusalReason::Protected(Protected::Path(path)) => Some(path.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(found, refused);
        assert_eq!(
            found,
            ["bare", "files", "folded", "linked"]
                .map(|shape| Path::new("nested").join(shape))
                .into()
        );
    }

    #[test]
    fn a_repository_made_below_unchanged_directories_is_found_however_its_time_is_set() {
        let root = ferroday_cage_testkit::scratch::scratch_dir("agent-tools-walk");
        fs::create_dir_all(root.join("app/.git")).unwrap();
        fs::create_dir_all(root.join("vendor/deep/er")).unwrap();
        fs::create_dir_all(root.join("other")).unwrap();
        for part in [
            "mirror.git/objects",
            "mirror.git/refs",
            "half/objects",
            "half/refs",
        ] {
            fs::create_dir_all(root.join(part)).unwrap();
        }
        fs::write(root.join("mirror.git/HEAD"), "").unwrap();
        // Past the tick the walk trusts a change time from.
        std::thread::sleep(Duration::from_millis(1100));
        let before = walk(&root, None, true);
        assert_eq!(
            before.entries,
            BTreeSet::from(["app/.git", "mirror.git"].map(PathBuf::from))
        );

        // A repository three unchanged directories down, and one whose
        // directory's modification time is set back to hide it.
        fs::create_dir(root.join("vendor/deep/er/.git")).unwrap();
        let other = fs::metadata(root.join("other")).unwrap();
        fs::create_dir(root.join("other/.git")).unwrap();
        fs::File::open(root.join("other"))
            .unwrap()
            .set_modified(other.modified().unwrap())
            .unwrap();

        // The entry that makes a directory of the tree's one git takes for a
        // git directory, under an ordinary name.
        fs::write(root.join("half/HEAD"), "").unwrap();

        let after = walk(&root, Some(&before), false);
        assert_eq!(
            after
                .entries
                .difference(&before.entries)
                .cloned()
                .collect::<Vec<_>>(),
            ["half", "other/.git", "vendor/deep/er/.git"].map(PathBuf::from),
        );
    }
}
