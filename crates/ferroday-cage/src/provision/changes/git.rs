//! Where git reads a repository of the target besides at the name `.git`: the
//! git directory a `.git` link or gitfile leads to, a directory git takes for a
//! repository's whatever its name, the configuration a repository includes,
//! each hooks directory it runs hooks from, and each program in the work tree
//! its configuration has git run. An apply that protects `.git`
//! protects each of these too, with what a link among them leads to, and a
//! directory the changes themselves would make one git takes for a repository's
//! ([`Git::directory`], [`completed`]). In a target that holds the caller's home
//! directory, what the caller's own configuration names is read as a
//! repository's is ([`Git::user`]).
//!
//! A run's changes are read from its upper, where the overlay resolved every
//! link the run wrote through, so a hook the run wrote through a `.git` link
//! is listed under the name the link leads to, and the name `.git` alone
//! protects none of it. Each path is resolved through the target's links as
//! every protected path is ([`Places::place`]).

use std::collections::{BTreeMap, HashSet};
use std::ffi::{CStr, OsStr};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::{self, FileType};
use rustix::io::Errno;

use super::super::containment;
use super::super::read_within;
use super::apply::beneath_created;
use super::entry::split;
use super::places::{Places, kind_at};
use super::protect::same_name;
use super::{Change, EntryKind, file_type};

/// The most a gitfile or a configuration file is read of. Git's own are a few
/// hundred bytes.
const LIMIT: u64 = 1 << 20;

/// How deep one configuration file's includes are followed: git's own bound.
const MAX_INCLUDE_DEPTH: usize = 10;

/// How many configuration files are read for one repository, its includes
/// among them, so a file that includes several others at each level costs a
/// bounded number of reads.
const MAX_CONFIG_FILES: usize = 64;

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

/// Records in `places` the directories, from the target's top, that git would
/// take for git directories once `changes` are applied, among those the
/// changes put one of git's own names in ([`TELLING`]): one the run composed
/// under an ordinary name, and one the target held part of.
///
/// Each is judged by what it would hold: what a change leaves at the name, and
/// otherwise what the target holds there, which is nothing beneath a directory
/// the changes make. So changes a caller applies a part at a time are refused
/// at the part that completes one. An entry an apply does not write leaves what
/// the target holds where it is.
pub(super) fn completed(places: &mut Places, changes: &[&Change]) -> Result<(), (PathBuf, Errno)> {
    // Each directory a telling name lies in, with whether it lies in a
    // directory the changes make.
    type Left<'c> = (bool, Vec<(&'c OsStr, Option<FileType>)>);
    let mut telling: BTreeMap<&Path, Left<'_>> = BTreeMap::new();
    for (change, made) in changes.iter().zip(beneath_created(changes)) {
        let (Some(dir), Some(leaf)) = (change.path().parent(), change.path().file_name()) else {
            continue;
        };
        if change.now() != Some(EntryKind::Other)
            && TELLING
                .iter()
                .any(|name| same_name(leaf, OsStr::from_bytes(name.to_bytes())))
        {
            let entry = telling.entry(dir).or_insert((made, Vec::new()));
            entry.1.push((leaf, change.now));
        }
    }
    for (path, (made, left)) in telling {
        let failed = |errno| (path.to_path_buf(), errno);
        let held = match made {
            true => None,
            false => places.held(path).map_err(failed)?,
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
            places.insert(path.to_path_buf());
        }
    }
    Ok(())
}

/// What one search of a target for what git reads has read so far.
#[derive(Default)]
pub(super) struct Git {
    /// The caller's home directory, which `~/` names.
    home: Option<PathBuf>,
    /// The git directories read, each with the work tree it was read for.
    read: HashSet<(PathBuf, PathBuf)>,
}

impl Git {
    /// A search that has read nothing yet.
    pub(super) fn new() -> Git {
        Git {
            home: std::env::var_os("HOME").map(PathBuf::from),
            read: HashSet::new(),
        }
    }

    /// Asks the directory `dir` of the target, at `path`, reached without
    /// following a link, what git reads there, and records it in `places`:
    ///
    /// - whether git takes it for a git directory, whatever its name, as
    ///   [`is_git_directory`] tells one. The directory is protected, with what
    ///   its configuration names;
    /// - whether it holds a `.git`, which makes it the work tree of a
    ///   repository. The git directory that `.git` is, or leads to as a link or
    ///   a gitfile (`gitdir: PATH`), is protected where it lies in the target,
    ///   with the common directory a linked work tree's `commondir` names. Its
    ///   configuration is read, and each file an `include.path` or an
    ///   `includeIf.*.path` names in the target is protected, as is each
    ///   directory a `core.hooksPath` names there, and each file a word of a
    ///   program git runs names in the work tree ([`PROGRAMS`],
    ///   [`program_words`]).
    ///
    /// A path a link, a gitfile or a setting names is resolved in the target as
    /// git resolves it: relative to the directory it lies in, or for a hooks
    /// path to the work tree, and through every link on the way
    /// ([`Places::place`]). Each link it passes is protected with the place it
    /// ends at, and so is what a link at a repository's configuration, in its
    /// hooks directory, or beneath that leads to. An absolute path, or one a
    /// setting gives under `~/`, counts where it lies in the target. A git
    /// directory outside the target is not read, so what its configuration
    /// names is not protected.
    pub(super) fn directory(
        &mut self,
        places: &mut Places,
        dir: BorrowedFd<'_>,
        path: &Path,
    ) -> Result<(), Errno> {
        Reader { places, git: self }.directory(dir, path)
    }

    /// Asks each file of the caller's own configuration the target holds, where
    /// it holds the caller's home directory and `protected` answers for the
    /// file, what git reads and runs by it, and records it in `places`: each
    /// file it includes, each hooks directory, and each file a word of a program
    /// names, as a repository's configuration is read.
    ///
    /// Every repository of the caller's reads this configuration, so a path in
    /// it that is relative to a work tree names a file in each, and none here:
    /// only an absolute path, and one under `~/`, is protected, but for an
    /// include, which is relative to the file.
    pub(super) fn user(
        &mut self,
        places: &mut Places,
        protected: impl Fn(&Path) -> bool,
    ) -> Result<(), (PathBuf, Errno)> {
        let Some(home) = self.home.as_ref().and_then(|home| places.inside(home)) else {
            return Ok(());
        };
        let mut reader = Reader { places, git: self };
        let mut settings = Settings::default();
        let mut read = HashSet::new();
        let mut work = |reader: &mut Reader<'_>| {
            for config in USER_CONFIGURATION {
                let config = home.join(config);
                if protected(&config) {
                    reader.config(&config, 0, &mut read, &mut settings)?;
                }
            }
            reader.obeyed(Vec::new(), &[], &settings)
        };
        work(&mut reader).map_err(|errno| (home.clone(), errno))
    }
}

/// The files, from the caller's home directory, git reads the caller's own
/// configuration from.
const USER_CONFIGURATION: [&str; 2] = [".gitconfig", ".config/git/config"];

/// What one search of a target reads it through: the places it records, and
/// what it has read so far.
struct Reader<'r> {
    places: &'r mut Places,
    git: &'r mut Git,
}

impl Reader<'_> {
    /// [`Git::directory`].
    fn directory(&mut self, dir: BorrowedFd<'_>, path: &Path) -> Result<(), Errno> {
        if is_git_directory(dir)? {
            self.repository(path, path)?;
        }
        if kind_at(dir, c".git")?.is_none() {
            return Ok(());
        }
        let Some(named) = self.places.place(&path.join(".git"))? else {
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
        let Some(git_dir) = self.places.place(git_dir)? else {
            return Ok(());
        };
        if !self
            .git
            .read
            .insert((git_dir.clone(), work_tree.to_path_buf()))
        {
            return Ok(());
        }
        let mut directories = vec![git_dir.clone()];
        if let Some(commondir) = self.places.place(&git_dir.join("commondir"))?
            && let Some(text) = self.file(&commondir)?
            && let Some(common) = self.from(&git_dir, first_line(&text))
            && let Some(common) = self.places.place(&common)?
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
        let hooks = directories.iter().map(|dir| dir.join("hooks")).collect();
        self.obeyed(hooks, &work_trees, &settings)
    }

    /// Protects each of the directories `hooks` and each hooks directory
    /// `settings` name, with what the hooks lead to, and each file a program they
    /// have git run names, a relative path read from each of `work_trees`.
    fn obeyed(
        &mut self,
        mut hooks: Vec<PathBuf>,
        work_trees: &[PathBuf],
        settings: &Settings,
    ) -> Result<(), Errno> {
        for value in &settings.hooks_paths {
            hooks.extend(self.named(work_trees, value));
        }
        for hooks in hooks {
            // A hook is commonly a link to a script the tree holds.
            if let Some(hooks) = self.places.place(&hooks)? {
                self.places.links_within(&hooks)?;
            }
        }
        // A program git runs from the top of the work tree, and a file a word
        // of its command names there.
        for value in &settings.programs {
            for word in program_words(value) {
                for path in self.named(work_trees, &word) {
                    self.places.place(&path)?;
                }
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
        let Some(place) = self.places.place(path)? else {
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
        settings.programs.extend(parsed.programs);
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
    fn file(&mut self, path: &Path) -> Result<Option<Vec<u8>>, Errno> {
        let Ok((parent, name)) = split(path) else {
            return Ok(None);
        };
        let Some(dir) = self.places.held(parent)? else {
            return Ok(None);
        };
        let stat = match fs::statat(&dir, &name, fs::AtFlags::SYMLINK_NOFOLLOW) {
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

    /// The paths `value`, a path a setting gives, names, as
    /// [`setting`](Self::setting) reads it: one from each of `work_trees` where
    /// it is relative.
    fn named(&self, work_trees: &[PathBuf], value: &[u8]) -> Vec<PathBuf> {
        if value.starts_with(b"/") || value.starts_with(b"~/") {
            return self.setting(Path::new(""), value).into_iter().collect();
        }
        work_trees
            .iter()
            .filter_map(|work_tree| self.setting(work_tree, value))
            .collect()
    }

    /// `value`, a path a gitfile or a repository's own file at `base` names, as
    /// one from the target's top, its links not resolved, or `None` where it is
    /// absolute and lies outside the target.
    fn from(&self, base: &Path, value: &[u8]) -> Option<PathBuf> {
        let named = Path::new(OsStr::from_bytes(value));
        match named.is_absolute() {
            true => self.places.inside(named),
            false => Some(base.join(named)),
        }
    }

    /// `value`, a path a setting at `base` gives, as [`from`](Self::from) reads
    /// one, with `~/` the caller's home directory, as git expands it in one.
    fn setting(&self, base: &Path, value: &[u8]) -> Option<PathBuf> {
        match value.strip_prefix(b"~/") {
            Some(rest) => self
                .places
                .inside(&self.git.home.as_ref()?.join(OsStr::from_bytes(rest))),
            None => self.from(base, value),
        }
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
    /// Each value of a setting git runs as a program ([`PROGRAMS`]), an
    /// alias's or a submodule's update command without the `!` that makes it
    /// one.
    programs: Vec<Vec<u8>>,
}

/// The settings whose value git runs as a program, each as its section, whether
/// it names a subsection, and its key, `*` for any key: what git runs on its
/// own while it works, such as `core.fsmonitor` at `git status`, a configured
/// hook at `git commit`, a filter's `clean` at `git add`, and a diff driver's
/// `textconv` at `git diff`, and the tools it runs where a command of its asks
/// for one. An alias and a submodule's `update` are programs where their value
/// begins with `!`.
///
/// Read from the configuration git 2.98 documents (`READ_AGAINST`), and from
/// what `git send-email` and `git svn` read besides. Git adds to them, so a
/// test holds the list to the settings the host's git names. The `agent-tools`
/// example holds what it can name of the same settings read-only, in a list of
/// its own.
const PROGRAMS: &[(&[u8], bool, &[u8])] = &[
    (b"core", false, b"fsmonitor"),
    (b"core", false, b"pager"),
    (b"core", false, b"editor"),
    (b"core", false, b"sshcommand"),
    (b"core", false, b"askpass"),
    (b"core", false, b"alternaterefscommand"),
    (b"core", false, b"gitproxy"),
    (b"sequence", false, b"editor"),
    (b"pager", false, b"*"),
    (b"interactive", false, b"difffilter"),
    (b"diff", false, b"external"),
    (b"diff", true, b"textconv"),
    (b"diff", true, b"command"),
    (b"filter", true, b"clean"),
    (b"filter", true, b"smudge"),
    (b"filter", true, b"process"),
    (b"merge", true, b"driver"),
    (b"credential", false, b"helper"),
    (b"credential", true, b"helper"),
    (b"hook", true, b"command"),
    (b"gpg", false, b"program"),
    (b"gpg", true, b"program"),
    (b"gpg", true, b"defaultkeycommand"),
    (b"remote", true, b"uploadpack"),
    (b"remote", true, b"receivepack"),
    (b"trailer", true, b"command"),
    (b"trailer", true, b"cmd"),
    (b"difftool", true, b"cmd"),
    (b"difftool", true, b"path"),
    (b"mergetool", true, b"cmd"),
    (b"mergetool", true, b"path"),
    (b"guitool", true, b"cmd"),
    (b"browser", true, b"cmd"),
    (b"browser", true, b"path"),
    (b"man", true, b"cmd"),
    (b"man", true, b"path"),
    (b"instaweb", false, b"httpd"),
    (b"tar", true, b"command"),
    (b"uploadpack", false, b"packobjectshook"),
    (b"gc", false, b"recentobjectshook"),
    (b"imap", false, b"tunnel"),
    (b"sendemail", false, b"tocmd"),
    (b"sendemail", true, b"tocmd"),
    (b"sendemail", false, b"cccmd"),
    (b"sendemail", true, b"cccmd"),
    (b"sendemail", false, b"headercmd"),
    (b"sendemail", true, b"headercmd"),
    (b"sendemail", false, b"sendmailcmd"),
    (b"sendemail", true, b"sendmailcmd"),
    (b"sendemail", false, b"smtpserver"),
    (b"sendemail", true, b"smtpserver"),
    (b"svn", false, b"authorsprog"),
    (b"alias", false, b"*"),
    (b"alias", true, b"*"),
    (b"submodule", true, b"update"),
];

/// The release of git whose documented settings [`PROGRAMS`] was read from.
#[cfg(test)]
const READ_AGAINST: (u32, u32) = (2, 98);

/// Whether git runs the value of the setting `key` in `section`, which names a
/// subsection where `subsection`, as a program.
fn is_program(section: &[u8], subsection: bool, key: &[u8]) -> bool {
    PROGRAMS.iter().any(|(name, sub, wanted)| {
        *name == section && *sub == subsection && (*wanted == b"*" || *wanted == key)
    })
}

/// The value of the setting `key` in `section`, which names a subsection where
/// `subsection`, as the program git runs, or `None` where git runs none.
///
/// A boolean names none, as `core.fsmonitor = true` asks for git's own
/// monitor; an alias and a submodule's `update` name one only after a `!`, and
/// a credential helper after a `!` or where it is a path.
fn program(section: &[u8], subsection: bool, key: &[u8], value: Vec<u8>) -> Option<Vec<u8>> {
    if !is_program(section, subsection, key) {
        return None;
    }
    match section {
        b"alias" | b"submodule" => Some(value.strip_prefix(b"!")?.to_vec()),
        // Git runs `git credential-NAME` for a helper that is not a path.
        b"credential" => match value.strip_prefix(b"!") {
            Some(command) => Some(command.to_vec()),
            None => value.starts_with(b"/").then_some(value),
        },
        _ if is_boolean(&value) => None,
        _ => Some(value),
    }
}

/// Whether `value` is one git reads as a boolean.
fn is_boolean(value: &[u8]) -> bool {
    let value = value.trim_ascii();
    [
        &b"true"[..],
        b"false",
        b"yes",
        b"no",
        b"on",
        b"off",
        b"1",
        b"0",
        b"",
    ]
    .iter()
    .any(|boolean| value.eq_ignore_ascii_case(boolean))
}

/// The words of the command `value`, as the shell git runs it through splits
/// it, that can name a file: each word between unquoted whitespace and the
/// shell's operators, its quotes taken off, other than an option, a variable's
/// assignment, and one the shell expands, such as `$HOME/x` or `%f`, which a
/// filter's placeholder is.
///
/// A program git runs from the work tree, or a script one runs, can lie in the
/// tree: `core.fsmonitor = ./tools/fsmonitor` or `bash watch.sh`. Every word is
/// taken for a path, so a word that names a program on the `PATH`, such as
/// `git-lfs`, names a path at the work tree's top as well, which is protected
/// for nothing; one that the shell would read otherwise than these words are
/// read here is the configuration's owner's to write plainly.
fn program_words(value: &[u8]) -> Vec<Vec<u8>> {
    let mut words = Vec::new();
    let mut word: Vec<u8> = Vec::new();
    let mut quote: Option<u8> = None;
    let mut started = false;
    let mut end = |word: &mut Vec<u8>, started: &mut bool| {
        if *started {
            words.push(std::mem::take(word));
        }
        *started = false;
    };
    for &byte in value {
        match (quote, byte) {
            (Some(open), _) if byte == open => quote = None,
            (Some(_), _) => word.push(byte),
            (None, b'\'' | b'"') => {
                quote = Some(byte);
                started = true;
            }
            (None, b' ' | b'\t' | b'\n' | b';' | b'|' | b'&' | b'<' | b'>' | b'(' | b')') => {
                end(&mut word, &mut started)
            }
            (None, _) => {
                word.push(byte);
                started = true;
            }
        }
    }
    end(&mut word, &mut started);
    words.retain(|word| {
        let assignment = word
            .iter()
            .position(|byte| *byte == b'=')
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
                        (name, subsection, key) => {
                            settings
                                .programs
                                .extend(program(name, subsection, key, value));
                        }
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
    use crate::provision::changes::{ApplyRefusalReason, ChangeSet, Protected};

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

    /// A program a repository's configuration has git run, and a script a
    /// word of its command names, are protected where they lie in the work
    /// tree, however the configuration spells them; a boolean, a plain alias
    /// and a word the shell expands name none.
    #[test]
    fn what_a_program_git_runs_names_in_the_work_tree_is_protected() {
        let (_scratch, overlay, lower, upper) = layers("apply-git-programs");
        write(lower.join(".git/HEAD"), "ref: refs/heads/main\n");
        std::fs::create_dir_all(lower.join(".git/objects")).unwrap();
        std::fs::create_dir_all(lower.join(".git/refs")).unwrap();
        write(
            lower.join(".git/config"),
            "[core]\n\tfsmonitor = tools/fsmonitor\n\tpager = less\n             [filter \"crlf\"]\n\tclean = bash 'scripts/clean.sh' %f\n             [diff \"img\"]\n\ttextconv = ./bin/conv --flag\n             [alias]\n\tst = !./bin/st | cat\n\tco = checkout\n             [pager]\n\tlog = false\n",
        );
        let since = after_a_tick();
        for path in [
            "tools/fsmonitor",
            "scripts/clean.sh",
            "bin/conv",
            "bin/st",
            "checkout",
            "false",
            "src/lib.rs",
        ] {
            write(upper.join(path), "run\n");
        }
        assert_eq!(
            refused(&overlay, &lower, since, |_| true),
            ["bin/conv", "bin/st", "scripts/clean.sh", "tools/fsmonitor"]
        );
    }

    /// In a target that holds the caller's home directory, at its top or below
    /// it, what the caller's own configuration includes, takes hooks from and
    /// runs is protected where it is named absolutely or under `~/`. A relative
    /// program is each repository's own, and a file nothing protects is not read.
    #[test]
    fn what_the_caller_s_own_configuration_names_is_protected() {
        for (top, below) in [("home", ""), ("", "home")] {
            let scratch = Scratch::new("git-user");
            let home = scratch.join("home");
            write(
                home.join(".gitconfig"),
                &format!(
                    "[include]\n\tpath = more.inc\n[core]\n\thooksPath = ~/githooks\n\
                     \teditor = tools/edit\n\tpager = {}/bin/page --flag\n",
                    home.display()
                ),
            );
            write(home.join("more.inc"), "[alias]\n\tst = !~/bin/st\n");
            write(
                home.join(".config/git/config"),
                "[core]\n\tsshCommand = ~/bin/ssh\n",
            );
            std::fs::create_dir(home.join("githooks")).unwrap();
            symlink("../scripts/check", home.join("githooks/pre-commit")).unwrap();
            let target_path = scratch.join(top);
            let target = std::fs::File::open(&target_path).unwrap();
            let named = |home_dir: &Path, protected: fn(&Path) -> bool| -> Vec<String> {
                let mut places = Places::new(target.as_fd(), &target_path).unwrap();
                let mut git = Git {
                    home: Some(home_dir.to_path_buf()),
                    read: HashSet::new(),
                };
                git.user(&mut places, protected).unwrap();
                places
                    .into_protected()
                    .into_iter()
                    .map(|one| match one {
                        Protected::Path(path) => path.display().to_string(),
                        other => panic!("{other}"),
                    })
                    .collect()
            };
            let at = |paths: &[&str]| -> Vec<String> {
                let at = |path: &&str| Path::new(below).join(path).display().to_string();
                paths.iter().map(at).collect()
            };
            assert_eq!(
                named(&home, |_| true),
                at(&[
                    ".config/git/config",
                    ".gitconfig",
                    "bin/page",
                    "bin/ssh",
                    "bin/st",
                    "githooks",
                    "more.inc",
                    "scripts/check",
                ])
            );
            assert_eq!(
                named(&home, |path| path.ends_with(".config/git/config")),
                at(&[".config/git/config", "bin/ssh"])
            );
            assert!(named(&home, |_| false).is_empty());
            assert!(named(Path::new("/nonexistent/home"), |_| true).is_empty());
        }
    }

    /// The settings of every shape that name a program each protect the script
    /// they name: one a configured hook runs, one an alias of either form runs,
    /// and one that a command of git's own configuration runs.
    #[test]
    fn every_kind_of_setting_that_names_a_program_is_read() {
        let (_scratch, overlay, lower, upper) = layers("apply-git-program-kinds");
        write(lower.join(".git/HEAD"), "ref: refs/heads/main\n");
        std::fs::create_dir_all(lower.join(".git/objects")).unwrap();
        std::fs::create_dir_all(lower.join(".git/refs")).unwrap();
        // Every entry of the list, as a configuration writes it.
        let mut config = String::new();
        let mut scripts = Vec::new();
        for (section, subsection, key) in PROGRAMS {
            let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
            let (section, key) = (text(section), text(key).replace('*', "any"));
            let script = format!("s/{section}-{subsection}-{key}");
            let (sub, bang) = (
                if *subsection { " \"x\"" } else { "" },
                match section.as_str() {
                    "alias" | "submodule" | "credential" => "!",
                    _ => "",
                },
            );
            config.push_str(&format!("[{section}{sub}]\n\t{key} = \"{bang}{script}\"\n"));
            scripts.push(script);
        }
        write(lower.join(".git/config"), &config);
        let since = after_a_tick();
        for script in &scripts {
            write(upper.join(script), "run\n");
        }
        scripts.sort();
        assert_eq!(refused(&overlay, &lower, since, |_| true), scripts);
    }

    /// Every setting the host's git lists that by its name could be a program is
    /// one read as a program, or one known not to be. A git newer than the list
    /// was read against can name more, which is said rather than failed.
    #[test]
    fn the_settings_that_name_programs_are_those_git_lists() {
        // By its name a program, and not one: a boolean, or a word git compares.
        const NOT_PROGRAMS: [&str; 6] = [
            "color.pager",
            "column.clean",
            "diff.<driver>.cachetextconv",
            "gitcvs.dbdriver",
            "http.receivepack",
            "http.uploadpack",
        ];
        const TELLING: [&str; 21] = [
            "askpass",
            "clean",
            "cmd",
            "command",
            "driver",
            "editor",
            "external",
            "fsmonitor",
            "gitproxy",
            "helper",
            "hook",
            "httpd",
            "pager",
            "process",
            "prog",
            "program",
            "smudge",
            "textconv",
            "tunnel",
            "uploadpack",
            "receivepack",
        ];
        let answer = |args: &[&str]| {
            Command::new("git")
                .args(args)
                .output()
                .ok()
                .filter(|output| output.status.success())
                .map(|output| String::from_utf8(output.stdout).unwrap())
        };
        let (Some(version), Some(listed)) = (answer(&["version"]), answer(&["help", "-c"])) else {
            require::premise_unmet("no `git` on the host that lists its settings");
            return;
        };
        let mut unknown = Vec::new();
        let mut known = 0;
        for setting in listed.lines().map(|line| line.trim().to_ascii_lowercase()) {
            let mut parts = setting.split('.');
            let (Some(section), Some(key)) = (parts.next(), parts.next_back()) else {
                continue;
            };
            let subsection = parts.next().is_some();
            let telling = TELLING.iter().any(|word| key.ends_with(word))
                || (key == "path" && setting.contains("<tool>"));
            // Whether git gives a piece of advice is never a program.
            if !telling || section == "advice" || NOT_PROGRAMS.contains(&setting.as_str()) {
                continue;
            }
            match is_program(section.as_bytes(), subsection, key.as_bytes()) {
                true => known += 1,
                false => unknown.push(setting),
            }
        }
        assert!(known > 10, "the listing is git's: {listed}");
        if unknown.is_empty() {
            return;
        }
        let number = |at: usize| -> u32 {
            let number = version.split_whitespace().nth(2).unwrap_or_default();
            let part = number.split('.').nth(at).unwrap_or_default();
            part.parse().unwrap_or_default()
        };
        if (number(0), number(1)) > READ_AGAINST {
            require::premise_unmet(format!(
                "a git newer than the settings were read against lists {unknown:?}"
            ));
            return;
        }
        panic!("{} lists {unknown:?}", version.trim());
    }

    /// A command's words are split as the shell splits them, and only those
    /// that can name a file are kept.
    #[test]
    fn a_command_s_words_are_split_as_the_shell_splits_them() {
        let words = |value: &str| -> Vec<String> {
            program_words(value.as_bytes())
                .into_iter()
                .map(|word| String::from_utf8(word).unwrap())
                .collect()
        };
        assert_eq!(words("./tools/fsmonitor"), ["./tools/fsmonitor"]);
        assert_eq!(
            words("FOO=1 bash 'my script.sh' --quiet \"%f\" $HOME/x"),
            ["bash", "my script.sh"]
        );
        assert_eq!(
            words("a;b|c&&d>e<f (g)"),
            ["a", "b", "c", "d", "e", "f", "g"]
        );
        assert_eq!(words("dir/a=b"), ["dir/a=b"]);
        let program = |section: &str, sub: bool, key: &str, value: &str| {
            program(section.as_bytes(), sub, key.as_bytes(), value.into())
                .map(|value| String::from_utf8(value).unwrap())
        };
        assert_eq!(program("core", false, "fsmonitor", "TRUE"), None);
        assert_eq!(
            program("core", false, "fsmonitor", "hook"),
            Some("hook".into())
        );
        assert_eq!(program("core", true, "fsmonitor", "hook"), None);
        assert_eq!(program("alias", false, "co", "checkout"), None);
        assert_eq!(program("alias", false, "st", "!st"), Some("st".into()));
        assert_eq!(program("diff", false, "textconv", "conv"), None);
        assert_eq!(
            program("diff", true, "textconv", "conv"),
            Some("conv".into())
        );
        assert_eq!(program("credential", true, "helper", "store"), None);
        assert_eq!(
            program("credential", false, "helper", "!/usr/bin/gh auth"),
            Some("/usr/bin/gh auth".into())
        );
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
