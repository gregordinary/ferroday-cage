//! Where git reads a repository of the target besides at the name `.git`: the
//! git directory a `.git` link or gitfile leads to, a directory git takes for a
//! repository's whatever its name, the configuration a repository includes, and
//! each hooks directory it runs hooks from. An apply that protects `.git`
//! protects each of these too, with what a link among them leads to, and a
//! directory the changes themselves would make one git takes for a repository's
//! ([`protected`]).
//!
//! A run's changes are read from its upper, where the overlay resolved every
//! link the run wrote through, so a hook the run wrote through a `.git` link
//! is listed under the name the link leads to, and the name `.git` alone
//! protects none of it.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::ffi::{CStr, CString, OsStr};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::{self, AtFlags, FileType};
use rustix::io::Errno;

use super::super::containment::{self, MAX_FOLLOWS, splice};
use super::super::read_within;
use super::apply::creates_dir;
use super::entry::{resolve, split};
use super::protect::{Protected, same_name};
use super::{Change, EntryKind, file_type};
use crate::mechanism::bounds::LINK_BUF;

/// The most a gitfile or a configuration file is read of. Git's own are a few
/// hundred bytes.
const LIMIT: u64 = 1 << 20;

/// How deep one configuration file's includes are followed: git's own bound.
const MAX_INCLUDE_DEPTH: usize = 10;

/// How many configuration files are read for one repository, its includes
/// among them, so a file that includes several others at each level costs a
/// bounded number of reads.
const MAX_CONFIG_FILES: usize = 64;

/// The paths of the target, from its top, that git reads as a repository's own
/// along the paths `changes` lie at, or would once they are applied, each a
/// [`Protected::Path`].
///
/// Each directory the target holds on a change's path is asked, the top and the
/// change's own path included, reached without following a link:
///
/// - whether git takes it for a git directory, whatever its name, as
///   [`is_git_directory`] tells one. The directory is protected, with what its
///   configuration names;
/// - whether it holds a `.git`, which makes it the work tree of a repository.
///   The git directory that `.git` is, or leads to as a link or a gitfile
///   (`gitdir: PATH`), is protected where it lies in the target, with the
///   common directory a linked work tree's `commondir` names. Its
///   configuration is read, and each file an `include.path` or an
///   `includeIf.*.path` names in the target is protected, as is each
///   directory a `core.hooksPath` names there.
///
/// Each directory the changes put one of git's own names in is asked whether
/// it would be a git directory once they are applied ([`completed`]).
///
/// A path a link, a gitfile or a setting names is resolved in the target as git
/// resolves it: relative to the directory it lies in, or for a hooks path to
/// the work tree, and through every link on the way. Each link it passes is
/// protected with the place it ends at, and so is what a link at a
/// repository's configuration, its hooks directory, or a hook in one leads to.
/// An absolute path, or one a setting gives under `~/`, counts where it lies in
/// the target. A git directory outside the target is not read, so what its
/// configuration names is not protected. Nothing beyond what lies on a change's
/// path is asked: the repository of a directory no change lies in or beneath is
/// not read.
pub(super) fn protected(
    target: BorrowedFd<'_>,
    target_path: &Path,
    changes: &[&Change],
) -> Result<Vec<Protected>, (PathBuf, Errno)> {
    let mut candidates: BTreeSet<PathBuf> = BTreeSet::new();
    for change in changes {
        let mut path = PathBuf::new();
        candidates.insert(path.clone());
        for component in change.path().components() {
            path.push(component);
            candidates.insert(path.clone());
        }
    }
    let mut reader = Reader {
        target,
        top: std::fs::canonicalize(target_path).ok(),
        home: std::env::var_os("HOME").map(PathBuf::from),
        read: HashSet::new(),
        found: completed(target, changes)?,
    };
    let mut unreached: HashSet<PathBuf> = HashSet::new();
    for candidate in candidates {
        if candidate
            .parent()
            .is_some_and(|parent| unreached.contains(parent))
        {
            unreached.insert(candidate);
            continue;
        }
        let Some(dir) = reader
            .held(&candidate)
            .map_err(|errno| (candidate.clone(), errno))?
        else {
            unreached.insert(candidate);
            continue;
        };
        reader
            .directory(dir.as_fd(), &candidate)
            .map_err(|errno| (candidate, errno))?;
    }
    // A path beneath another found says nothing the other does not.
    let mut found: Vec<PathBuf> = Vec::new();
    for path in reader.found {
        if !found.last().is_some_and(|above| path.starts_with(above)) {
            found.push(path);
        }
    }
    Ok(found.into_iter().map(Protected::Path).collect())
}

/// The names git tells a git directory by.
const TELLING: [&CStr; 4] = [c"HEAD", c"commondir", c"objects", c"refs"];

/// Whether the directory `dir` is one git takes for a repository's git
/// directory: it holds a `HEAD`, and `objects` and `refs`, or a `commondir`,
/// which a linked work tree's git directory holds in their place.
pub(super) fn is_git_directory(dir: BorrowedFd<'_>) -> Result<bool, Errno> {
    tells(|name| kind_at(dir, name))
}

/// Whether a directory whose entry at each of [`TELLING`] is what `kind`
/// answers is one git takes for a git directory.
///
/// Told by which entries are there and not by what they hold, so a directory is
/// taken for one wherever git takes it for one, and in some places where git
/// does not. Git asks whether it may search `objects` and `refs`, which a link
/// to a directory passes, as an executable file does, so anything there counts.
/// A `HEAD` or a `commondir` is a file, or a link, and git reads it. What it
/// holds is not asked here: a change of that alone can make the directory one.
fn tells(mut kind: impl FnMut(&CStr) -> Result<Option<FileType>, Errno>) -> Result<bool, Errno> {
    let file = |kind| matches!(kind, Some(FileType::RegularFile | FileType::Symlink));
    let [head, commondir, objects, refs] = TELLING;
    Ok(file(kind(head)?)
        && (file(kind(commondir)?) || (kind(objects)?.is_some() && kind(refs)?.is_some())))
}

/// The type of the entry `name` of `dir`, or `None` where there is none, or the
/// caller cannot tell: git, run by the caller, cannot either.
fn kind_at(dir: BorrowedFd<'_>, name: &CStr) -> Result<Option<FileType>, Errno> {
    match fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(file_type(&stat))),
        Err(Errno::NOENT | Errno::NOTDIR | Errno::ACCESS) => Ok(None),
        Err(errno) => Err(errno),
    }
}

/// The directories, from the target's top, that git would take for git
/// directories once `changes` are applied, among those the changes put one of
/// git's own names in ([`TELLING`]): one the run composed under an ordinary
/// name, and one the target held part of.
///
/// Each is judged by what it would hold: what a change leaves at the name, and
/// otherwise what the target holds there, which is nothing beneath a directory
/// the changes make. So changes a caller applies a part at a time are refused
/// at the part that completes one. An entry an apply does not write leaves what
/// the target holds where it is.
fn completed(
    target: BorrowedFd<'_>,
    changes: &[&Change],
) -> Result<BTreeSet<PathBuf>, (PathBuf, Errno)> {
    let mut telling: BTreeMap<&Path, Vec<(&OsStr, Option<FileType>)>> = BTreeMap::new();
    for change in changes {
        let (Some(dir), Some(leaf)) = (change.path().parent(), change.path().file_name()) else {
            continue;
        };
        if change.now() != Some(EntryKind::Other)
            && TELLING
                .iter()
                .any(|name| same_name(leaf, OsStr::from_bytes(name.to_bytes())))
        {
            telling.entry(dir).or_default().push((leaf, change.now));
        }
    }
    let made: HashSet<&Path> = changes
        .iter()
        .filter(|change| creates_dir(change))
        .map(|change| change.path())
        .collect();
    let mut completed = BTreeSet::new();
    for (path, left) in telling {
        let failed = |errno| (path.to_path_buf(), errno);
        let held = match path.ancestors().any(|above| made.contains(above)) {
            true => None,
            false => held(target, path).map_err(failed)?,
        };
        let tells = tells(|name| {
            let named = OsStr::from_bytes(name.to_bytes());
            let mut left = left.iter().filter(|(leaf, _)| same_name(leaf, named));
            match (left.clone().find_map(|(_, now)| *now), left.next(), &held) {
                (Some(now), _, _) => Ok(Some(now)),
                // Removed, so nothing is there.
                (None, Some(_), _) | (None, None, None) => Ok(None),
                (None, None, Some(dir)) => kind_at(dir.as_fd(), name),
            }
        })
        .map_err(failed)?;
        if tells {
            completed.insert(path.to_path_buf());
        }
    }
    Ok(completed)
}

/// The directory `path` of the target, reached without following a link, or
/// `None` where there is none the caller can reach.
fn held(target: BorrowedFd<'_>, path: &Path) -> Result<Option<OwnedFd>, Errno> {
    match resolve(target, path) {
        Ok(dir) => Ok(Some(dir)),
        Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::ACCESS) => Ok(None),
        Err(errno) => Err(errno),
    }
}

/// What one search of a target reads it through, and the paths it found.
struct Reader<'a> {
    /// The target's top.
    target: BorrowedFd<'a>,
    /// The target's top as the host names it, links resolved, against which an
    /// absolute path is read; `None` where it cannot be told.
    top: Option<PathBuf>,
    /// The caller's home directory, which `~/` names.
    home: Option<PathBuf>,
    /// The git directories read, each with the work tree it was read for.
    read: HashSet<(PathBuf, PathBuf)>,
    /// The paths found, from the target's top.
    found: BTreeSet<PathBuf>,
}

impl Reader<'_> {
    /// [`held`] of this reader's target.
    fn held(&self, path: &Path) -> Result<Option<OwnedFd>, Errno> {
        held(self.target, path)
    }

    /// Asks the directory `dir`, at `path`, what [`protected`] asks of each.
    fn directory(&mut self, dir: BorrowedFd<'_>, path: &Path) -> Result<(), Errno> {
        if is_git_directory(dir)? {
            self.repository(path, path)?;
        }
        if kind_at(dir, c".git")?.is_none() {
            return Ok(());
        }
        let Some(named) = self.place(&path.join(".git"))? else {
            return Ok(());
        };
        let git_dir = match self.file(&named)? {
            Some(text) => text
                .strip_prefix(b"gitdir: ")
                .and_then(|gitdir| self.from(path, first_line(gitdir))),
            None => Some(named),
        };
        match git_dir {
            Some(git_dir) => self.repository(&git_dir, path),
            None => Ok(()),
        }
    }

    /// Protects the git directory at `git_dir`, of the work tree at
    /// `work_tree`, with its common directory, and what its configuration
    /// and its hooks lead to.
    fn repository(&mut self, git_dir: &Path, work_tree: &Path) -> Result<(), Errno> {
        let Some(git_dir) = self.place(git_dir)? else {
            return Ok(());
        };
        if !self.read.insert((git_dir.clone(), work_tree.to_path_buf())) {
            return Ok(());
        }
        let mut directories = vec![git_dir.clone()];
        if let Some(commondir) = self.place(&git_dir.join("commondir"))?
            && let Some(text) = self.file(&commondir)?
            && let Some(common) = self.from(&git_dir, first_line(&text))
            && let Some(common) = self.place(&common)?
        {
            directories.push(common);
        }
        let mut settings = Settings::default();
        let mut read = HashSet::new();
        for dir in &directories {
            for config in ["config", "config.worktree"] {
                self.config(&dir.join(config), 0, &mut read, &mut settings)?;
            }
        }
        // Git runs a hook from the top of the work tree, which a setting can
        // name, and reads a relative hooks path from there.
        let mut work_trees = vec![work_tree.to_path_buf()];
        for value in &settings.work_trees {
            work_trees.extend(self.from(&git_dir, value));
        }
        let mut hooks: Vec<PathBuf> = directories.iter().map(|dir| dir.join("hooks")).collect();
        for value in &settings.hooks_paths {
            for work_tree in &work_trees {
                hooks.extend(self.setting(work_tree, value));
            }
        }
        for hooks in hooks {
            self.hooks(&hooks)?;
        }
        Ok(())
    }

    /// Protects the hooks directory `path` names, and what each link in it
    /// leads to: a hook is commonly a link to a script the tree holds.
    fn hooks(&mut self, path: &Path) -> Result<(), Errno> {
        let Some(hooks) = self.place(path)? else {
            return Ok(());
        };
        let Some(dir) = self.held(&hooks)? else {
            return Ok(());
        };
        let names = match containment::dir_entries(dir.as_fd()) {
            Ok(entries) => entries
                .map(|entry| entry.map(|entry| entry.file_name().to_owned()))
                .collect::<Result<Vec<CString>, Errno>>()?,
            // Git cannot read a directory the caller cannot, but runs a hook of
            // it by its name; the names are not to be had.
            Err(Errno::ACCESS) => return Ok(()),
            Err(errno) => return Err(errno),
        };
        for name in names {
            if kind_at(dir.as_fd(), &name)? == Some(FileType::Symlink) {
                self.place(&hooks.join(OsStr::from_bytes(name.to_bytes())))?;
            }
        }
        Ok(())
    }

    /// Reads the configuration file `path` names, included `depth` levels deep,
    /// into `settings`, and protects it and each file it includes in the
    /// target, reading that in turn.
    fn config(
        &mut self,
        path: &Path,
        depth: usize,
        read: &mut HashSet<PathBuf>,
        settings: &mut Settings,
    ) -> Result<(), Errno> {
        let Some(place) = self.place(path)? else {
            return Ok(());
        };
        if depth > MAX_INCLUDE_DEPTH
            || read.len() >= MAX_CONFIG_FILES
            || !read.insert(place.clone())
        {
            return Ok(());
        }
        let Some(text) = self.file(&place)? else {
            return Ok(());
        };
        let parsed = Settings::parse(&text);
        settings.hooks_paths.extend(parsed.hooks_paths);
        settings.work_trees.extend(parsed.work_trees);
        // An include is read from the directory the file is named in, which is
        // not the one a link at that name leads to.
        let base = path.parent().unwrap_or(Path::new(""));
        for include in parsed.includes {
            if let Some(included) = self.setting(base, &include) {
                self.config(&included, depth + 1, read, settings)?;
            }
        }
        Ok(())
    }

    /// The regular file at `path` in the target, reached without following a
    /// link and read whole up to [`LIMIT`], or `None` where there is none, it is
    /// something else, it holds more, or it cannot be read: git cannot read it
    /// either.
    fn file(&self, path: &Path) -> Result<Option<Vec<u8>>, Errno> {
        let Ok((parent, name)) = split(path) else {
            return Ok(None);
        };
        let Some(dir) = self.held(parent)? else {
            return Ok(None);
        };
        let stat = match fs::statat(&dir, &name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT | Errno::ACCESS) => return Ok(None),
            Err(errno) => return Err(errno),
        };
        if file_type(&stat) != FileType::RegularFile {
            return Ok(None);
        }
        let file = match containment::open_typed_file(dir.as_fd(), &name, &stat, fs::OFlags::RDONLY)
        {
            Ok(file) => file,
            Err(Errno::ACCESS | Errno::STALE | Errno::NOENT) => return Ok(None),
            Err(errno) => return Err(errno),
        };
        match read_within(std::fs::File::from(file), LIMIT) {
            Ok(text) => Ok(text),
            Err(err) => Err(err
                .raw_os_error()
                .map_or(Errno::IO, Errno::from_raw_os_error)),
        }
    }

    /// Protects the place `path`, from the target's top, leads to, and each
    /// link it is reached through, and returns the place, with no link on it, or
    /// `None` where it lies outside the target or at no place at all.
    ///
    /// The links resolve as the kernel resolves them for the caller's git, so a
    /// `..` after a link climbs from where the link leads, and an absolute one
    /// is read against the host ([`inside`](Self::inside)). What is not there
    /// yet is protected where it would be, since git reads it once it is.
    fn place(&mut self, path: &Path) -> Result<Option<PathBuf>, Errno> {
        let mut pending: VecDeque<Vec<u8>> = VecDeque::new();
        splice(path.as_os_str().as_bytes(), &mut pending);
        let mut at = PathBuf::new();
        let mut dir = self.held(&at)?;
        let mut follows = 0;
        let mut buffer = [0u8; LINK_BUF];
        while let Some(name) = pending.pop_front() {
            match name.as_slice() {
                b"" | b"." => continue,
                b".." => {
                    if !at.pop() {
                        return Ok(None);
                    }
                    dir = self.held(&at)?;
                    continue;
                }
                _ => {}
            }
            let Ok(leaf) = CString::new(name) else {
                return Ok(None);
            };
            let next = at.join(OsStr::from_bytes(leaf.to_bytes()));
            let kind = match &dir {
                Some(dir) => match kind_at(dir.as_fd(), &leaf) {
                    // A name no directory can hold.
                    Err(Errno::NAMETOOLONG) => return Ok(None),
                    kind => kind?,
                },
                None => None,
            };
            match (kind, &dir) {
                (Some(FileType::Symlink), Some(held)) => {
                    self.found.insert(next);
                    follows += 1;
                    if follows > MAX_FOLLOWS {
                        return Ok(None);
                    }
                    let target = match containment::read_link(held.as_fd(), &leaf, &mut buffer) {
                        Ok(Some(target)) => target,
                        Ok(None) | Err(Errno::NOENT | Errno::INVAL) => return Ok(None),
                        Err(errno) => return Err(errno),
                    };
                    if target.first() == Some(&b'/') {
                        let Some(inside) = self.inside(Path::new(OsStr::from_bytes(target))) else {
                            return Ok(None);
                        };
                        at = PathBuf::new();
                        dir = self.held(&at)?;
                        splice(inside.as_os_str().as_bytes(), &mut pending);
                    } else {
                        splice(target, &mut pending);
                    }
                }
                (Some(FileType::Directory), Some(held)) => {
                    dir = match containment::open_child_dir(held, &leaf, fs::OFlags::PATH) {
                        Ok(dir) => Some(dir),
                        Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::ACCESS) => None,
                        Err(errno) => return Err(errno),
                    };
                    at = next;
                }
                _ => {
                    dir = None;
                    at = next;
                }
            }
        }
        self.found.insert(at.clone());
        Ok(Some(at))
    }

    /// `value`, a path a gitfile or a repository's own file at `base` names, as
    /// one from the target's top, its links not resolved, or `None` where it is
    /// absolute and lies outside the target.
    fn from(&self, base: &Path, value: &[u8]) -> Option<PathBuf> {
        let named = Path::new(OsStr::from_bytes(value));
        match named.is_absolute() {
            true => self.inside(named),
            false => Some(base.join(named)),
        }
    }

    /// `value`, a path a setting at `base` gives, as [`from`](Self::from) reads
    /// one, with `~/` the caller's home directory, as git expands it in one.
    fn setting(&self, base: &Path, value: &[u8]) -> Option<PathBuf> {
        match value.strip_prefix(b"~/") {
            Some(rest) => self.inside(&self.home.as_ref()?.join(OsStr::from_bytes(rest))),
            None => self.from(base, value),
        }
    }

    /// The host's `absolute` path as one from the target's top, or `None` where
    /// it leads elsewhere.
    ///
    /// The host resolves it up to the first directory that lies in the target,
    /// whatever links name it, and what follows is left for
    /// [`place`](Self::place) to resolve there.
    fn inside(&self, absolute: &Path) -> Option<PathBuf> {
        let top = self.top.as_ref()?;
        let above: Vec<&Path> = absolute.ancestors().collect();
        for prefix in above.into_iter().rev() {
            let real = std::fs::canonicalize(prefix).ok()?;
            if let Ok(within) = real.strip_prefix(top) {
                return Some(within.join(absolute.strip_prefix(prefix).ok()?));
            }
        }
        None
    }
}

/// `text` up to its first line's end, without the whitespace that ends it.
fn first_line(text: &[u8]) -> &[u8] {
    let line = text.split(|byte| *byte == b'\n').next().unwrap_or(&[]);
    line.trim_ascii_end()
}

/// What git's configuration says of where a repository's hooks, its work tree
/// and further configuration are.
#[derive(Default)]
struct Settings {
    /// Each `core.hooksPath` set. Git takes the last one set, by an order of
    /// the files that a linked work tree's settings change, and each is
    /// protected rather than one chosen by an order that could be read wrong.
    hooks_paths: Vec<Vec<u8>>,
    /// Each `core.worktree` set, for the reason each hooks path is kept.
    work_trees: Vec<Vec<u8>>,
    /// Each `include.path` and `includeIf.*.path`, in order. Every condition of
    /// an `includeIf` is taken to hold.
    includes: Vec<Vec<u8>>,
}

impl Settings {
    /// What the configuration file `text` sets, read as git reads one: past a
    /// UTF-8 byte order mark at its start, section and key names without regard
    /// to case, a value's quotes and escapes, a line continued by a backslash,
    /// and a comment from `#` or `;` outside quotes.
    fn parse(text: &[u8]) -> Settings {
        let mut settings = Settings::default();
        // The section, lowercased, and whether it names a subsection.
        let mut section: (Vec<u8>, bool) = (Vec::new(), false);
        let mut rest = text.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(text);
        while !rest.is_empty() {
            rest = rest.trim_ascii_start();
            match rest.first() {
                None => break,
                Some(b'#' | b';') => rest = skip_line(rest),
                Some(b'[') => match header(&rest[1..]) {
                    Some((name, subsection, after)) => {
                        section = (name, subsection);
                        rest = after;
                    }
                    None => rest = skip_line(rest),
                },
                Some(_) => {
                    let (key, value, after) = entry(rest);
                    rest = after;
                    let Some(value) = value else { continue };
                    match (section.0.as_slice(), section.1, key.as_slice()) {
                        (b"core", false, b"hookspath") => settings.hooks_paths.push(value),
                        (b"core", false, b"worktree") => settings.work_trees.push(value),
                        (b"include", false, b"path") | (b"includeif", true, b"path") => {
                            settings.includes.push(value)
                        }
                        _ => {}
                    }
                }
            }
        }
        settings
    }
}

/// `text` past its first line's end.
fn skip_line(text: &[u8]) -> &[u8] {
    match text.iter().position(|byte| *byte == b'\n') {
        Some(end) => &text[end + 1..],
        None => &[],
    }
}

/// A section header from just past its `[`: its section's name, lowercased,
/// whether it names a subsection, and what follows its `]`; `None` for one git
/// refuses. The legacy form `[section.subsection]` names one too.
fn header(text: &[u8]) -> Option<(Vec<u8>, bool, &[u8])> {
    let name_end = text
        .iter()
        .position(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.')))?;
    let name = &text[..name_end];
    let mut rest = &text[name_end..];
    let subsection = if rest.first() == Some(&b']') {
        name.contains(&b'.')
    } else {
        // `[section "subsection"]`: the subsection is quoted, and may hold an
        // escaped quote, or a `]`.
        while let Some(b' ' | b'\t') = rest.first() {
            rest = &rest[1..];
        }
        rest = rest.strip_prefix(b"\"")?;
        let mut at = 0;
        loop {
            match rest.get(at)? {
                b'\\' => at += 2,
                b'"' => break,
                b'\n' => return None,
                _ => at += 1,
            }
        }
        rest = &rest[at + 1..];
        if rest.first() != Some(&b']') {
            return None;
        }
        true
    };
    let section = name.split(|byte| *byte == b'.').next().unwrap_or(name);
    Some((section.to_ascii_lowercase(), subsection, &rest[1..]))
}

/// One `key = value` line from its key: the key, lowercased, the value as git
/// reads it, or `None` for a key set without one, and what follows the line,
/// continuations included.
fn entry(text: &[u8]) -> (Vec<u8>, Option<Vec<u8>>, &[u8]) {
    let key_end = text
        .iter()
        .position(|byte| !(byte.is_ascii_alphanumeric() || *byte == b'-'))
        .unwrap_or(text.len());
    let key = text[..key_end].to_ascii_lowercase();
    let mut rest = &text[key_end..];
    while let Some(b' ' | b'\t') = rest.first() {
        rest = &rest[1..];
    }
    // A key alone on its line is a boolean, which names no path.
    let Some(mut rest) = rest.strip_prefix(b"=") else {
        return (key, None, skip_line(rest));
    };
    let mut value = Vec::new();
    // Whitespace outside quotes, kept only where something follows it.
    let mut pending = Vec::new();
    let mut quoted = false;
    let mut started = false;
    while let Some((&byte, after)) = rest.split_first() {
        rest = after;
        match byte {
            b'\n' => break,
            b'#' | b';' if !quoted => {
                rest = skip_line(rest);
                break;
            }
            b'\\' => {
                let Some((&next, after)) = rest.split_first() else {
                    break;
                };
                rest = after;
                let escaped = match next {
                    // A line continued.
                    b'\n' => continue,
                    b'n' => b'\n',
                    b't' => b'\t',
                    b'b' => 0x08,
                    b'\\' | b'"' => next,
                    // Git refuses the file; nothing more of the value is read.
                    _ => {
                        rest = skip_line(rest);
                        break;
                    }
                };
                value.append(&mut pending);
                value.push(escaped);
                started = true;
            }
            b'"' => {
                value.append(&mut pending);
                quoted = !quoted;
                started = true;
            }
            b' ' | b'\t' | b'\r' if !quoted => {
                if started {
                    pending.push(byte);
                }
            }
            _ => {
                value.append(&mut pending);
                value.push(byte);
                started = true;
            }
        }
    }
    (key, Some(value), rest)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::process::Command;

    use ferroday_cage_testkit::require;
    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;
    use crate::Overlay;
    use crate::provision::changes::apply::fixture::{after_a_tick, layers, write};
    use crate::provision::changes::{ApplyRefusalReason, ChangeSet};

    /// The directories of the target the default-protected apply of the chosen
    /// changes names as protected, each once, sorted.
    fn refused(
        overlay: &Overlay,
        lower: &Path,
        since: std::time::SystemTime,
        chosen: impl Fn(&Change) -> bool + Send + Sync,
    ) -> Vec<String> {
        let changes = ChangeSet::read(overlay).unwrap();
        let refusals = changes
            .apply(lower)
            .since(since)
            .filter(chosen)
            .check()
            .unwrap();
        let mut named: Vec<String> = refusals
            .iter()
            .map(|refusal| match refusal.reason() {
                ApplyRefusalReason::Protected(Protected::Path(path)) => path.display().to_string(),
                other => panic!("{refusal}: {other:?}"),
            })
            .collect();
        named.sort();
        named.dedup();
        named
    }

    /// Every directory git takes for a git directory is one here, whatever
    /// shape each of the names it tells one by has: the git on the host is
    /// asked of each, with no configuration but its own.
    #[test]
    fn every_directory_git_takes_for_a_git_directory_is_one() {
        let scratch = Scratch::new("git-shapes");
        let head = |dir: &Path| write(dir.join("HEAD"), "ref: refs/heads/main\n");
        let dirs = |dir: &Path, names: &[&str]| {
            for name in names {
                std::fs::create_dir_all(dir.join(name)).unwrap();
            }
        };
        type Lay<'a> = &'a dyn Fn(&Path);
        let shapes: [(&str, Lay<'_>, bool); 9] = [
            (
                "plain",
                &|d| (head(d), dirs(d, &["objects", "refs"])).1,
                true,
            ),
            (
                "linked",
                &|d| {
                    head(d);
                    dirs(d, &["o", "r"]);
                    symlink("o", d.join("objects")).unwrap();
                    symlink("r", d.join("refs")).unwrap();
                },
                true,
            ),
            (
                "executable",
                &|d| {
                    head(d);
                    for name in ["objects", "refs"] {
                        write(d.join(name), "");
                        std::fs::set_permissions(d.join(name), PermissionsExt::from_mode(0o755))
                            .unwrap();
                    }
                },
                true,
            ),
            (
                "head-link",
                &|d| {
                    symlink("refs/heads/main", d.join("HEAD")).unwrap();
                    dirs(d, &["objects", "refs"]);
                },
                true,
            ),
            (
                "commondir",
                &|d| {
                    head(d);
                    dirs(d, &["c/objects", "c/refs"]);
                    write(d.join("commondir"), "c\n");
                },
                true,
            ),
            (
                "commondir-link",
                &|d| {
                    head(d);
                    dirs(d, &["c/objects", "c/refs"]);
                    write(d.join("named"), "c\n");
                    symlink("named", d.join("commondir")).unwrap();
                },
                true,
            ),
            ("no-refs", &|d| (head(d), dirs(d, &["objects"])).1, false),
            ("no-head", &|d| dirs(d, &["objects", "refs"]), false),
            (
                "head-directory",
                &|d| dirs(d, &["HEAD", "objects", "refs"]),
                false,
            ),
        ];
        let mut asked = true;
        for (name, lay, is_one) in shapes {
            let dir = scratch.join(name);
            std::fs::create_dir(&dir).unwrap();
            lay(&dir);
            let held = std::fs::File::open(&dir).unwrap();
            assert_eq!(is_git_directory(held.as_fd()), Ok(is_one), "{name}");
            match Command::new("git")
                .args(["rev-parse", "--git-dir"])
                .current_dir(&dir)
                .env_clear()
                .env("PATH", std::env::var_os("PATH").unwrap_or_default())
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CEILING_DIRECTORIES", &*scratch)
                .output()
            {
                Ok(output) => assert_eq!(output.status.success(), is_one, "{name}: {output:?}"),
                Err(_) => asked = false,
            }
        }
        if !asked {
            require::premise_unmet("no `git` on the host to ask");
        }
    }

    /// Changes that would make a directory one git takes for a git directory
    /// are refused, naming it: one the run composed whole, one whose other
    /// entries the target holds, and one a link or a commondir completes. A
    /// choice of the changes that leaves the directory short of one is not, and
    /// the rest is then refused against what the first choice left.
    #[test]
    fn changes_that_complete_a_git_directory_are_refused() {
        let (_scratch, overlay, lower, upper) = layers("apply-composed-git");
        for dir in ["held/objects", "held/refs", "parts/o", "short/objects"] {
            std::fs::create_dir_all(lower.join(dir)).unwrap();
        }
        write(lower.join("plain/HEAD"), "notes\n");
        let since = after_a_tick();

        let config = "[core]\n\tworktree = wt\n\tfsmonitor = run\n";
        // Composed whole, two directories down.
        write(upper.join("docs/assets/HEAD"), "ref: refs/heads/main\n");
        write(upper.join("docs/assets/config"), config);
        std::fs::create_dir(upper.join("docs/assets/objects")).unwrap();
        std::fs::create_dir(upper.join("docs/assets/refs")).unwrap();
        std::fs::create_dir(upper.join("docs/assets/wt")).unwrap();
        // The entries the target lacks of one.
        write(upper.join("held/head"), "ref: refs/heads/main\n");
        write(upper.join("held/config"), config);
        // Completed by a link and a file in place of the directories.
        write(upper.join("parts/HEAD"), "ref: refs/heads/main\n");
        symlink("o", upper.join("parts/objects")).unwrap();
        write(upper.join("parts/refs"), "");
        // As a linked work tree's.
        write(upper.join("tree/HEAD"), "ref: refs/heads/main\n");
        write(upper.join("tree/commondir"), "../elsewhere\n");
        // Short of one: no `refs` here, no `objects` nor `refs` there.
        write(upper.join("short/HEAD"), "ref: refs/heads/main\n");
        write(upper.join("plain/HEAD"), "more notes\n");
        write(upper.join("src/lib.rs"), "run\n");

        assert_eq!(
            refused(&overlay, &lower, since, |_| true),
            ["docs/assets", "held", "parts", "tree"]
        );
        // A part of one at a time.
        let first = |change: &Change| {
            change.path().starts_with("docs") && !change.path().ends_with("docs/assets/HEAD")
        };
        assert!(refused(&overlay, &lower, since, first).is_empty());
        let changes = ChangeSet::read(&overlay).unwrap();
        changes
            .apply(&lower)
            .since(since)
            .filter(first)
            .run()
            .unwrap();
        assert_eq!(
            refused(&overlay, &lower, since, |change| change
                .path()
                .ends_with("docs/assets/HEAD")),
            ["docs/assets"]
        );

        // A directory that became the file git reads completes one too.
        let (_scratch, overlay, lower, upper) = layers("apply-composed-git-typed");
        for dir in ["typed/HEAD", "typed/objects", "typed/refs"] {
            std::fs::create_dir_all(lower.join(dir)).unwrap();
        }
        let since = after_a_tick();
        write(upper.join("typed/HEAD"), "ref: refs/heads/main\n");
        assert_eq!(refused(&overlay, &lower, since, |_| true), ["typed"]);
    }

    /// What a repository's configuration, its hooks directory and its hooks
    /// lead to through links is protected, as what a setting names is, however
    /// the link, or the path a setting gives, reaches it.
    #[test]
    fn what_a_git_directory_s_links_lead_to_is_protected() {
        let (scratch, overlay, lower, upper) = layers("apply-git-links");
        let repository = |dir: &str, config: Option<&str>| {
            let dir = lower.join(dir);
            write(dir.join("HEAD"), "ref: refs/heads/main\n");
            std::fs::create_dir_all(dir.join("objects")).unwrap();
            std::fs::create_dir_all(dir.join("refs")).unwrap();
            if let Some(config) = config {
                write(dir.join("config"), config);
            }
        };
        // A hooks directory, a hook and the configuration, each a link, the
        // last including a file named beside the link and not beside its
        // target.
        repository("a/.git", None);
        symlink("../githooks", lower.join("a/.git/hooks")).unwrap();
        symlink("../cfg/gitconfig", lower.join("a/.git/config")).unwrap();
        write(
            lower.join("a/cfg/gitconfig"),
            "[include]\n\tpath = ../x.inc\n",
        );
        write(lower.join("a/x.inc"), "[core]\n\thooksPath = via/../more\n");
        std::fs::create_dir_all(lower.join("a/deep/in")).unwrap();
        symlink("deep/in", lower.join("a/via")).unwrap();
        repository("b/.git", None);
        std::fs::create_dir(lower.join("b/.git/hooks")).unwrap();
        symlink("../../scripts/check", lower.join("b/.git/hooks/pre-commit")).unwrap();
        // A git directory reached through two links, one of them absolute and
        // by another name of the target.
        repository(
            "store/real.git",
            Some("[core]\n\tworktree = ../../elsewhere\n\thooksPath = h\n"),
        );
        symlink(&lower, scratch.join("alias")).unwrap();
        symlink(scratch.join("alias/hop"), {
            std::fs::create_dir(lower.join("c")).unwrap();
            lower.join("c/.git")
        })
        .unwrap();
        symlink("store/real.git", lower.join("hop")).unwrap();
        let since = after_a_tick();

        for path in [
            "a/githooks/pre-commit",
            "a/cfg/gitconfig",
            "a/cfg/x.inc",
            "a/x.inc",
            "a/more/pre-commit",
            "a/deep/more/pre-commit",
            "b/scripts/check",
            "b/scripts/other",
            "c/h/pre-commit",
            "elsewhere/h/pre-commit",
            "store/real.git/hooks/pre-commit",
        ] {
            write(upper.join(path), "run\n");
        }
        std::fs::create_dir(upper.join("d")).unwrap();
        symlink("d", upper.join("hop")).unwrap();
        assert_eq!(
            refused(&overlay, &lower, since, |_| true),
            [
                "a/cfg/gitconfig",
                "a/deep/more",
                "a/githooks",
                "a/x.inc",
                "b/scripts/check",
                "c/h",
                "elsewhere/h",
                "hop",
                "store/real.git",
            ]
        );
    }

    /// A configuration that opens with a byte order mark names its hooks
    /// directory to git, so what the run writes there is refused.
    #[test]
    fn a_configuration_opening_with_a_byte_order_mark_is_read() {
        let (_scratch, overlay, lower, upper) = layers("apply-git-bom");
        write(lower.join(".git/HEAD"), "ref: refs/heads/main\n");
        std::fs::create_dir_all(lower.join(".git/objects")).unwrap();
        std::fs::create_dir_all(lower.join(".git/refs")).unwrap();
        write(
            lower.join(".git/config"),
            "\u{FEFF}[core]\n\thooksPath = .githooks\n",
        );
        let since = after_a_tick();
        write(upper.join(".githooks/pre-commit"), "run\n");
        assert_eq!(refused(&overlay, &lower, since, |_| true), [".githooks"]);
    }

    fn parsed(text: &str) -> (Vec<String>, Vec<String>) {
        let settings = Settings::parse(text.as_bytes());
        (
            settings
                .hooks_paths
                .into_iter()
                .map(|value| String::from_utf8(value).unwrap())
                .collect(),
            settings
                .includes
                .into_iter()
                .map(|value| String::from_utf8(value).unwrap())
                .collect(),
        )
    }

    /// The settings are read as git reads them: names without regard to case,
    /// every `core.hooksPath` set, every include whatever its condition,
    /// quotes, escapes, continuations and comments, and nothing from another
    /// section or a subsection of `core`.
    #[test]
    fn the_settings_are_read_as_git_reads_them() {
        assert_eq!(
            parsed("[core]\n\thooksPath = .githooks\n"),
            (vec![".githooks".into()], vec![])
        );
        assert_eq!(
            parsed("[CORE]\nHOOKSPATH=first\n[core]\nhookspath = \"sec\\\"ond\" # a comment\n"),
            (vec!["first".into(), "sec\"ond".into()], vec![])
        );
        assert_eq!(
            parsed("[core] hooksPath = inline\n"),
            (vec!["inline".into()], vec![])
        );
        // Whitespace after a continued line's break is kept, as git keeps
        // whitespace that something follows.
        assert_eq!(
            parsed("[core]\nhooksPath = sp\\\n lit ; comment\n"),
            (vec!["sp lit".into()], vec![])
        );
        assert_eq!(
            parsed("[core \"sub\"]\nhooksPath = no\n[other]\nhooksPath = no\n"),
            (vec![], vec![])
        );
        assert_eq!(
            parsed(
                "[include]\npath = a.inc\n[includeIf \"gitdir:~/x]/\"]\n\tpath = \"b c.inc\"\n\
                 [includeIf.legacy]\npath=d.inc\n"
            ),
            (
                vec![],
                vec!["a.inc".into(), "b c.inc".into(), "d.inc".into()]
            )
        );
        assert_eq!(
            parsed("# [core]\n; hooksPath = no\n[core]\nbare\nhooksPath = yes   \n"),
            (vec!["yes".into()], vec![])
        );
        // A byte order mark at the start is passed over, as git passes it.
        assert_eq!(
            parsed("\u{FEFF}[core]\n\thooksPath = .githooks\n"),
            (vec![".githooks".into()], vec![])
        );
    }
}
