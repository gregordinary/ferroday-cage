//! Where git reads a repository of the target besides at the name `.git`: the
//! git directory a `.git` link or gitfile leads to, a directory git takes for a
//! repository's whatever its name, the configuration a repository includes, and
//! each hooks directory a `core.hooksPath` names. An apply that protects
//! `.git` protects each of these too ([`protected`]).
//!
//! A run's changes are read from its upper, where the overlay resolved every
//! link the run wrote through, so a hook the run wrote through a `.git` link
//! is listed under the name the link leads to, and the name `.git` alone
//! protects none of it.

use std::collections::{BTreeSet, HashSet};
use std::ffi::{CStr, OsStr};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{self, AtFlags, FileType};
use rustix::io::Errno;

use super::super::{containment, read_within};
use super::entry::{resolve, split};
use super::protect::{Protected, settled};
use super::{Change, file_type};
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
/// along the paths `changes` lie at, each a [`Protected::Path`].
///
/// Each directory the target holds on a change's path is asked, the top and the
/// change's own path included, reached without following a link:
///
/// - whether git takes it for a git directory, whatever its name: it holds a
///   `HEAD`, and `objects` and `refs` directories or a `commondir` file, as git
///   tells one. The directory is protected;
/// - whether it holds a `.git`, which makes it the work tree of a repository.
///   The git directory that `.git` is, or leads to as a link or a gitfile
///   (`gitdir: PATH`), is protected where it lies in the target, with the
///   common directory a linked work tree's `commondir` names. Its
///   configuration is read, and each file an `include.path` or an
///   `includeIf.*.path` names in the target is protected, as is each
///   directory a `core.hooksPath` names there.
///
/// A path a link, a gitfile or a setting names is read from its text: relative
/// to the directory it lies in, or for a hooks path to the work tree, `..`
/// climbing back over the name before it; an absolute one, or one under `~/`,
/// counts where it names a place in the target's own path. A git directory
/// outside the target is not read, so what its configuration names is not
/// protected. Nothing beyond what lies on a change's path is asked: the
/// repository of a directory no change lies in or beneath is not read.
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
        found: BTreeSet::new(),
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
        let dir = match resolve(target, &candidate) {
            Ok(dir) => dir,
            Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::ACCESS) => {
                unreached.insert(candidate);
                continue;
            }
            Err(errno) => return Err((candidate, errno)),
        };
        reader
            .directory(dir.as_fd(), &candidate)
            .map_err(|errno| (candidate, errno))?;
    }
    Ok(reader.found.into_iter().map(Protected::Path).collect())
}

/// Whether the directory `dir` is one git takes for a repository's git
/// directory: it holds a `HEAD`, and `objects` and `refs` directories, or a
/// `commondir` file, which a linked work tree's git directory holds in their
/// place.
pub(super) fn is_git_directory(dir: BorrowedFd<'_>) -> Result<bool, Errno> {
    let kind = |name: &CStr| match fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(file_type(&stat))),
        Err(Errno::NOENT | Errno::NOTDIR | Errno::ACCESS) => Ok(None),
        Err(errno) => Err(errno),
    };
    if !matches!(
        kind(c"HEAD")?,
        Some(FileType::RegularFile | FileType::Symlink)
    ) {
        return Ok(false);
    }
    Ok(kind(c"commondir")? == Some(FileType::RegularFile)
        || (kind(c"objects")? == Some(FileType::Directory)
            && kind(c"refs")? == Some(FileType::Directory)))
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
    /// The paths found, from the target's top.
    found: BTreeSet<PathBuf>,
}

impl Reader<'_> {
    /// Asks the directory `dir`, at `path`, what [`protected`] asks of each.
    fn directory(&mut self, dir: BorrowedFd<'_>, path: &Path) -> Result<(), Errno> {
        if is_git_directory(dir)? {
            self.found.insert(path.to_path_buf());
        }
        let stat = match fs::statat(dir, c".git", AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT | Errno::ACCESS) => return Ok(()),
            Err(errno) => return Err(errno),
        };
        let git_dir = match file_type(&stat) {
            FileType::Directory => Some(path.join(".git")),
            FileType::Symlink => {
                let mut buffer = [0u8; LINK_BUF];
                match containment::read_link(dir, c".git", &mut buffer) {
                    Ok(Some(target)) => self.in_tree(path, target),
                    Ok(None) | Err(Errno::NOENT | Errno::INVAL) => None,
                    Err(errno) => return Err(errno),
                }
            }
            FileType::RegularFile => self
                .file(dir, c".git", &stat)?
                .as_deref()
                .and_then(|text| text.strip_prefix(b"gitdir: "))
                .and_then(|gitdir| self.in_tree(path, first_line(gitdir))),
            _ => None,
        };
        if let Some(git_dir) = git_dir {
            self.repository(&git_dir, path)?;
        }
        Ok(())
    }

    /// Protects the git directory at `git_dir`, of the work tree at
    /// `work_tree`, with its common directory, and what its configuration
    /// names.
    fn repository(&mut self, git_dir: &Path, work_tree: &Path) -> Result<(), Errno> {
        self.found.insert(git_dir.to_path_buf());
        let mut configs = vec![git_dir.join("config"), git_dir.join("config.worktree")];
        if let Some(common) = self
            .read(&git_dir.join("commondir"))?
            .and_then(|text| self.in_tree(git_dir, first_line(&text)))
        {
            configs.push(common.join("config"));
            self.found.insert(common);
        }
        let mut settings = Settings::default();
        let mut read = HashSet::new();
        for config in configs {
            self.config(&config, 0, &mut read, &mut settings)?;
        }
        for hooks in settings.hooks_paths {
            if let Some(hooks) = self.in_tree(work_tree, &hooks) {
                self.found.insert(hooks);
            }
        }
        Ok(())
    }

    /// Reads the configuration file at `path`, included `depth` levels deep,
    /// into `settings`, and protects each file it includes in the target,
    /// reading that in turn.
    fn config(
        &mut self,
        path: &Path,
        depth: usize,
        read: &mut HashSet<PathBuf>,
        settings: &mut Settings,
    ) -> Result<(), Errno> {
        if read.len() >= MAX_CONFIG_FILES || !read.insert(path.to_path_buf()) {
            return Ok(());
        }
        let Some(text) = self.read(path)? else {
            return Ok(());
        };
        let parsed = Settings::parse(&text);
        settings.hooks_paths.extend(parsed.hooks_paths);
        let base = path.parent().unwrap_or(Path::new(""));
        for include in parsed.includes {
            let Some(included) = self.in_tree(base, &include) else {
                continue;
            };
            self.found.insert(included.clone());
            if depth < MAX_INCLUDE_DEPTH {
                self.config(&included, depth + 1, read, settings)?;
            }
        }
        Ok(())
    }

    /// The regular file at `path` in the target, reached without following a
    /// link, or `None` where there is none, it is something else, or it cannot
    /// be read: git cannot read it either.
    fn read(&self, path: &Path) -> Result<Option<Vec<u8>>, Errno> {
        let Ok((parent, leaf)) = split(path) else {
            return Ok(None);
        };
        let dir: OwnedFd = match resolve(self.target, parent) {
            Ok(dir) => dir,
            Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::ACCESS) => return Ok(None),
            Err(errno) => return Err(errno),
        };
        let stat = match fs::statat(&dir, &leaf, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT | Errno::ACCESS) => return Ok(None),
            Err(errno) => return Err(errno),
        };
        self.file(dir.as_fd(), &leaf, &stat)
    }

    /// The regular file `name` of `dir`, which `stat` described, read whole up
    /// to [`LIMIT`], or `None` where it is no regular file, cannot be read, or
    /// holds more.
    fn file(
        &self,
        dir: BorrowedFd<'_>,
        name: &CStr,
        stat: &fs::Stat,
    ) -> Result<Option<Vec<u8>>, Errno> {
        if file_type(stat) != FileType::RegularFile {
            return Ok(None);
        }
        let file = match containment::open_typed_file(dir, name, stat, fs::OFlags::RDONLY) {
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

    /// Where `value`, a path a link, a gitfile or a setting at `base` names,
    /// lies in the target, from its top, or `None` where it lies outside it.
    fn in_tree(&self, base: &Path, value: &[u8]) -> Option<PathBuf> {
        let named = Path::new(OsStr::from_bytes(value));
        let absolute = match value.strip_prefix(b"~/") {
            Some(rest) => Some(self.home.as_ref()?.join(OsStr::from_bytes(rest))),
            None if named.is_absolute() => Some(named.to_path_buf()),
            None => None,
        };
        match absolute {
            Some(absolute) => {
                let absolute = settled(&absolute)?;
                let top = settled(self.top.as_ref()?)?;
                absolute.strip_prefix(&top).ok().map(Path::to_path_buf)
            }
            None => settled(&base.join(named)),
        }
        .filter(|path| {
            path.components()
                .all(|component| matches!(component, Component::Normal(_)))
        })
    }
}

/// `text` up to its first line's end, without the whitespace that ends it.
fn first_line(text: &[u8]) -> &[u8] {
    let line = text.split(|byte| *byte == b'\n').next().unwrap_or(&[]);
    line.trim_ascii_end()
}

/// What git's configuration says of where a repository's hooks and further
/// configuration are.
#[derive(Default)]
struct Settings {
    /// Each `core.hooksPath` set. Git takes the last one set, by an order of
    /// the files that a linked work tree's settings change, and each is
    /// protected rather than one chosen by an order that could be read wrong.
    hooks_paths: Vec<Vec<u8>>,
    /// Each `include.path` and `includeIf.*.path`, in order. Every condition of
    /// an `includeIf` is taken to hold.
    includes: Vec<Vec<u8>>,
}

impl Settings {
    /// What the configuration file `text` sets, read as git reads one: section
    /// and key names without regard to case, a value's quotes and escapes, a
    /// line continued by a backslash, and a comment from `#` or `;` outside
    /// quotes.
    fn parse(text: &[u8]) -> Settings {
        let mut settings = Settings::default();
        // The section, lowercased, and whether it names a subsection.
        let mut section: (Vec<u8>, bool) = (Vec::new(), false);
        let mut rest = text;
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
    use super::*;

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
    }
}
