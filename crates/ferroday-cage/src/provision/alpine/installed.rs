//! `/lib/apk/db`: the state a finished root hands back to `apk`.
//!
//! Three files, all written here, because all three are one walk over the
//! packages as their files are laid down:
//!
//! | File | Holds |
//! | --- | --- |
//! | `installed` | one record per package: its index fields, then its file tree |
//! | `triggers` | one line per package that watches paths for changes |
//! | `scripts.tar` | every install script, named so `apk` can find it again |
//!
//! # The record is the index record, plus what only the package knows
//!
//! An installed record opens with exactly the fields an index record carries,
//! in exactly that order, because that is literally what `apk` writes: it
//! resolves a package from an index and copies that object into the database.
//! What it adds is `r:`/`q:` — read from `.PKGINFO`, which no index publishes —
//! and the file lines below.
//!
//! This layer builds the whole record from `.PKGINFO` instead, for the reason
//! [`pkginfo`](super::pkginfo) gives: a bootstrap from a [`Plan`](super::Plan)
//! fetches no index, and the two modes must produce one root. The architecture
//! is the exception and comes from the resolution, since a package built for
//! every architecture says `noarch` while the index — and so the record `apk`
//! writes — says the repository's.
//!
//! For the 27 packages of `alpine-base`, this writer reproduces the 33 KB
//! `installed` that `apk.static` writes byte for byte, with one deliberate
//! difference recorded in [`Record::header`].
//!
//! # The file lines
//!
//! ```text
//! F:etc/crontabs        a directory, path relative to the root
//! M:0:0:700             its uid, gid and octal mode, when not 0:0:755
//! R:root                a file in the directory above it
//! a:0:0:600             its uid, gid and octal mode, when not 0:0:644
//! Z:Q1vfk1apUWI4yLJ…    its content digest, from the package's own archive
//! ```
//!
//! A letter `apk` does not know is fatal to the whole database rather than
//! skipped — the reader treats an unknown field in `installed` as "this
//! apk-tools is too old" and refuses to read any of it — so this writer emits
//! the documented set and nothing else.

use std::collections::{HashMap, HashSet};
use std::io;
use std::ops::Range;

use ferrata::dependency::Dependency;

use super::DIALECT;
use super::apk::ScriptKind;
use super::pkginfo::PkgInfo;
use super::sign;
use crate::number;
use ferrotape::{Header, Timestamp, Writer};

/// The uid, gid and mode a directory has when its record states none.
const DEFAULT_DIR_ACL: OwnerMode = OwnerMode {
    uid: 0,
    gid: 0,
    mode: 0o755,
};

/// The uid, gid and mode a file has when its record states none.
const DEFAULT_FILE_ACL: OwnerMode = OwnerMode {
    uid: 0,
    gid: 0,
    mode: 0o644,
};

/// Where the database lives inside the root.
pub(super) const DB_DIR: &str = "lib/apk/db";

/// Where `apk` writes a script before running it, and where this layer does
/// too.
pub(super) const EXEC_DIR: &str = "lib/apk/exec";

/// One package as the database records it.
///
/// Assembled over the package's extraction: the header is rendered once when
/// the record opens, and each entry adds its own line as it is laid down, so
/// the file tree is recorded in the order the archive states it — which is the
/// order `apk` records it in too.
pub(super) struct Record {
    /// The package name, which the collision policy and the script names read.
    pub(super) name: String,
    /// The version, which the script names read.
    version: String,
    /// The source package, which the collision policy reads.
    origin: Option<String>,
    /// What this package may take a file from.
    replaces: Vec<Dependency>,
    /// Which of two packages that each replace the other wins.
    replaces_priority: u32,
    /// `Q1` and the base64 of the SHA-1 of the control segment.
    control_identity: String,
    /// The same digest in hexadecimal, which names the package's scripts.
    control_identity_hex: String,
    /// When the package was built, which stamps its archived scripts.
    build_time: Option<u64>,
    /// The paths whose contents changing runs this package's trigger.
    triggers: Vec<String>,
    /// The scripts to archive, in [`ScriptKind::ALL`] order.
    scripts: Vec<(ScriptKind, Vec<u8>)>,
    /// Everything before the file lines, already rendered.
    header: Vec<u8>,
    /// Directories in the order the archive states them.
    directories: Vec<DirectoryLines>,
    /// Where each directory sits in the list above.
    at: HashMap<Vec<u8>, usize>,
}

/// One directory of a record: its path, what it says about itself, and what it
/// holds.
///
/// The ACL is kept beside the file lines rather than among them because it has
/// to be rendered first whenever it arrives, and because an archive that
/// describes a directory twice states one ACL for it rather than two.
struct DirectoryLines {
    path: Vec<u8>,
    /// The ownership and mode the directory's own entry stated, or `None` for
    /// a directory only its contents named.
    acl: Option<OwnerMode>,
    files: Vec<FileLines>,
}

/// One file of a record: the name it is recorded under, and what describes it.
///
/// Held as fields rather than as rendered lines, because two things change after
/// the file is laid down. A file can be taken away again: a package that takes a
/// path over from an earlier one leaves that earlier record still claiming it
/// otherwise, and the finished root would list one path under two packages with
/// two `Z:` digests — of which at most one can match what is on disk. And its
/// owner is recorded once the package's pre-install has created the accounts the
/// owner is named by. Keeping the name apart is also what makes one package
/// shipping a path twice record it once, which is the entry the extraction
/// leaves behind.
struct FileLines {
    /// The entry name, within its directory, which is what a later claim finds
    /// it by.
    name: Vec<u8>,
    /// Its ownership and mode, which the `a:` line states where they are not
    /// the default.
    acl: OwnerMode,
    /// The SHA-1 the package's archive states for it, which the `Z:` line
    /// carries.
    digest: Option<[u8; 20]>,
}

/// An entry's owner and mode, as the database records them.
///
/// What `apk` calls an entry's acl, on its `a:` and `M:` lines, and named for
/// what it holds instead: it is no access control list, which is what
/// `file_acl::Acl` is.
#[derive(Clone, Copy, PartialEq, Eq)]
struct OwnerMode {
    uid: u32,
    gid: u32,
    mode: u32,
}

impl Record {
    /// Opens a record for a package whose files are about to be laid down.
    ///
    /// `architecture` is the resolution's rather than `.PKGINFO`'s, and `size`
    /// is the length of the `.apk` as the index states it, or the fetched
    /// file's where the index states none.
    ///
    /// # The header, field by field
    ///
    /// The order is `apk`'s own writer's and is not alphabetical, so it is
    /// spelled out rather than derived. A field the package does not state is
    /// omitted, except `S:` and `I:`, and `T:`, `U:` and `L:`, which `apk`
    /// always writes, the last three empty where the package states none, as
    /// 3.0.6 and 3.0.11 were measured.
    ///
    /// The one place this diverges from what `apk` produces: `apk` records no
    /// `r:` for a package that ships nothing, as 3.0.11 was measured. A meta
    /// package that replaces something
    /// therefore loses that fact in `apk`'s own database and keeps it here.
    /// Keeping it costs nothing — such a package ships no files, so no
    /// collision can ever consult it — and dropping it would mean reproducing
    /// an omission rather than a rule.
    pub(super) fn open(
        info: &PkgInfo,
        architecture: &str,
        size: u64,
        control_identity: String,
        control_identity_hex: String,
    ) -> Record {
        let header = header(&fields(info, architecture, size, &control_identity));
        Record {
            name: info.name.clone(),
            version: info.version.clone(),
            origin: info.origin.clone(),
            replaces: info.replaces.clone(),
            replaces_priority: info.replaces_priority.unwrap_or(0),
            control_identity,
            control_identity_hex,
            build_time: info.build_time,
            triggers: info.triggers.clone(),
            scripts: Vec::new(),
            header,
            directories: Vec::new(),
            at: HashMap::new(),
        }
    }

    /// Records the scripts the package's control segment carried.
    pub(super) fn with_scripts(mut self, scripts: Vec<(ScriptKind, Vec<u8>)>) -> Record {
        self.scripts = scripts;
        self
    }

    /// What the collision policy reads of the package.
    fn standing(&self) -> Standing<'_> {
        Standing {
            name: &self.name,
            version: &self.version,
            origin: self.origin.as_deref().map(str::as_bytes),
            replaces: &self.replaces,
            replaces_priority: self.replaces_priority,
        }
    }

    /// The directory `path`, opening it where it is new.
    ///
    /// A directory is opened by whichever entry mentions it first, which is its
    /// own entry in every archive `abuild` produces and a file's entry in one
    /// that omits it. Opening it either way is what keeps a file from being
    /// recorded under a directory the record never named — which `apk` treats
    /// as a broken package rather than reading on.
    fn directory_at(&mut self, path: &[u8]) -> &mut DirectoryLines {
        // Asked first, since a file's entry finds its directory open and has no
        // use for a copy of the path.
        let at = self.at.get(path).copied().unwrap_or_else(|| {
            self.directories.push(DirectoryLines {
                path: path.to_vec(),
                acl: None,
                files: Vec::new(),
            });
            let at = self.directories.len() - 1;
            self.at.insert(path.to_vec(), at);
            at
        });
        &mut self.directories[at]
    }

    /// Records a directory the package ships.
    ///
    /// An archive that describes one directory twice leaves the later
    /// description standing, which is the extraction's own rule and so
    /// describes the directory that survived.
    pub(super) fn directory(&mut self, path: &[u8], uid: u32, gid: u32, mode: u32) {
        self.directory_at(path).acl = Some(OwnerMode { uid, gid, mode });
    }

    /// Records a file, symbolic link or hard link the package ships, at the
    /// root-relative `path`.
    ///
    /// `digest` is the SHA-1 the package's own archive states for it — over the
    /// contents of a file, over the target of a link. A symbolic link whose
    /// package states none is recorded with no `Z:` line, exactly as `apk` does,
    /// and an audit of the finished root then has nothing to check it against.
    /// A regular file stating none is refused before it gets here, as `apk`
    /// refuses one.
    ///
    /// `path` is one this record does not hold, as [`Database::claim`] says of
    /// it: [`file_again`](Self::file_again) describes one it does.
    pub(super) fn file(
        &mut self,
        path: &[u8],
        uid: u32,
        gid: u32,
        mode: u32,
        digest: Option<[u8; 20]>,
    ) {
        let (directory, name) = split_leaf(path);
        self.directory_at(directory).files.push(FileLines {
            name: name.to_vec(),
            acl: OwnerMode { uid, gid, mode },
            digest,
        });
    }

    /// Records the later of two entries one archive carries at `path`, which is
    /// the one that survives on disk, in the place of the earlier.
    pub(super) fn file_again(
        &mut self,
        path: &[u8],
        uid: u32,
        gid: u32,
        mode: u32,
        digest: Option<[u8; 20]>,
    ) {
        if let Some(file) = self.held_mut(path) {
            file.acl = OwnerMode { uid, gid, mode };
            file.digest = digest;
        }
    }

    /// The digest this record holds for the file or link at `path`, where it
    /// holds one.
    pub(super) fn digest(&self, path: &[u8]) -> Option<[u8; 20]> {
        let (directory, name) = split_leaf(path);
        let directory = &self.directories[*self.at.get(directory)?];
        directory
            .files
            .iter()
            .find(|file| file.name == name)?
            .digest
    }

    /// The file or link this record holds at `path`, to change what it says.
    fn held_mut(&mut self, path: &[u8]) -> Option<&mut FileLines> {
        let (directory, name) = split_leaf(path);
        let directory = &mut self.directories[*self.at.get(directory)?];
        directory.files.iter_mut().find(|file| file.name == name)
    }

    /// Records `uid` and `gid` as the owner of the entry at `path`, a directory
    /// or a file this record already holds, keeping its mode.
    ///
    /// What a bootstrap records once the entry has been given its owner, which
    /// happens after the package's pre-install rather than as the entry is laid
    /// down. An entry the record no longer holds, because a later package took
    /// it, is not this record's to describe, and nothing changes.
    pub(super) fn own(&mut self, path: &[u8], directory: bool, uid: u32, gid: u32) {
        let acl = if directory {
            self.at
                .get(path)
                .and_then(|at| self.directories[*at].acl.as_mut())
        } else {
            self.held_mut(path).map(|file| &mut file.acl)
        };
        if let Some(acl) = acl {
            acl.uid = uid;
            acl.gid = gid;
        }
    }

    /// Stops this record from claiming `path`, where it claimed it.
    ///
    /// What a package taking a path over from an earlier one leaves behind. The
    /// directory itself stays: both packages ship it, which is what makes
    /// directories shared by construction rather than contested.
    pub(super) fn remove_file(&mut self, path: &[u8]) {
        let (directory, name) = split_leaf(path);
        if let Some(at) = self.at.get(directory) {
            self.directories[*at].files.retain(|file| file.name != name);
        }
    }

    /// The record as the database holds it: the header, then each directory
    /// and its contents.
    fn render(&self) -> Vec<u8> {
        let mut out = self.header.clone();
        for directory in &self.directories {
            out.extend_from_slice(b"F:");
            out.extend_from_slice(&directory.path);
            out.push(b'\n');
            if let Some(acl) = directory
                .acl
                .and_then(|acl| acl_line(b'M', acl, DEFAULT_DIR_ACL))
            {
                out.extend_from_slice(&acl);
            }
            for file in &directory.files {
                out.extend_from_slice(b"R:");
                out.extend_from_slice(&file.name);
                out.push(b'\n');
                if let Some(acl) = acl_line(b'a', file.acl, DEFAULT_FILE_ACL) {
                    out.extend_from_slice(&acl);
                }
                if let Some(digest) = file.digest {
                    out.extend_from_slice(b"Z:");
                    out.extend_from_slice(sign::identity(&digest).as_bytes());
                    out.push(b'\n');
                }
            }
        }
        out
    }
}

/// The fields an installed record opens with, in order, each a letter and its
/// value: the index record `.PKGINFO` describes, as [`Record::open`] sets out
/// field by field.
///
/// Also what a package is ordered by where no index was read: a bootstrap from
/// a [`Plan`](super::Plan) makes the record apk would order of these fields
/// ([`ferrata::record::Record::from_fields`]), so the order and the database
/// are drawn from one list.
pub(super) fn fields(
    info: &PkgInfo,
    architecture: &str,
    size: u64,
    control_identity: &str,
) -> Vec<(u8, Vec<u8>)> {
    let mut fields: Vec<(u8, Vec<u8>)> = vec![
        (b'C', control_identity.into()),
        (b'P', info.name.clone().into_bytes()),
        (b'V', info.version.clone().into_bytes()),
        (b'A', architecture.into()),
        (b'S', size.to_string().into_bytes()),
        (
            b'I',
            info.installed_size.unwrap_or(0).to_string().into_bytes(),
        ),
    ];
    // Written whether or not the package states them, empty where it does
    // not, as apk writes them.
    for (field, value) in [
        (b'T', &info.description),
        (b'U', &info.url),
        (b'L', &info.license),
    ] {
        fields.push((field, value.clone().unwrap_or_default().into_bytes()));
    }
    for (field, value) in [(b'o', &info.origin), (b'm', &info.maintainer)] {
        if let Some(value) = value {
            fields.push((field, value.clone().into_bytes()));
        }
    }
    if let Some(built) = info.build_time {
        fields.push((b't', built.to_string().into_bytes()));
    }
    if let Some(commit) = &info.commit {
        fields.push((b'c', commit.clone().into_bytes()));
    }
    if let Some(priority) = info.provider_priority {
        fields.push((b'k', priority.to_string().into_bytes()));
    }
    for (field, entries) in [
        (b'D', &info.depends),
        (b'p', &info.provides),
        (b'i', &info.install_if),
    ] {
        if !entries.is_empty() {
            fields.push((field, entries.join(" ").into_bytes()));
        }
    }
    if !info.replaces.is_empty() {
        // Each entry as the bytes apk reads back as it.
        let replaces: Vec<Vec<u8>> = info.replaces.iter().map(Dependency::to_bytes).collect();
        fields.push((b'r', replaces.join(&b' ')));
    }
    if let Some(priority) = info.replaces_priority {
        fields.push((b'q', priority.to_string().into_bytes()));
    }
    fields
}

/// `fields`, rendered one to a line, as the database records them.
fn header(fields: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut header = Vec::new();
    for (field, value) in fields {
        header.push(*field);
        header.push(b':');
        header.extend_from_slice(value);
        header.push(b'\n');
    }
    header
}

/// Splits a root-relative path into the directory that holds it and the name
/// within it, which is how the database records a file: an `R:` line under the
/// `F:` line naming its directory.
///
/// A path with no separator sits in the record's root directory, which is the
/// empty path — the `F:` line `apk` writes for the top of the tree.
fn split_leaf(path: &[u8]) -> (&[u8], &[u8]) {
    path.iter()
        .rposition(|byte| *byte == b'/')
        .map_or((&[][..], path), |slash| {
            (&path[..slash], &path[slash + 1..])
        })
}

/// The `<uid>:<gid>:<octal mode>` line for an entry whose ownership or mode
/// differs from the default, `None` where it does not.
///
/// The omission is not a space saving: `apk` writes the line only for a
/// difference, and a record that stated every default would be a record `apk`
/// did not write, which is the thing this writer is measured against.
fn acl_line(field: u8, acl: OwnerMode, default: OwnerMode) -> Option<Vec<u8>> {
    if acl == default {
        return None;
    }
    let OwnerMode { uid, gid, mode } = acl;
    Some(format!("{}:{uid}:{gid}:{mode:o}\n", field as char).into_bytes())
}

/// One package as a tree's database already records it, read back.
///
/// What a layered build needs of a base: the record's package fields, read as
/// apk reads them, and the record itself so the increment's database can carry
/// it forward without re-rendering it.
pub(super) struct Existing {
    /// The record's package fields, read back as the record they are.
    pub(super) record: ferrata::record::Record,
    /// The whole record, as the increment's database carries it.
    pub(super) carried: CarriedRecord,
}

/// One of a base's records, as an increment's database carries it: the bytes
/// the base's database holds, and what the collision policy reads of them.
#[derive(Debug, Clone)]
pub(super) struct CarriedRecord {
    /// The package name.
    name: String,
    /// The version.
    version: String,
    /// The source package, the record's `o:`.
    origin: Option<Vec<u8>>,
    /// What the package may take a file from, the record's `r:`.
    replaces: Vec<Dependency>,
    /// Which of two packages that each replace the other wins, the record's
    /// `q:`.
    replaces_priority: u32,
    /// The whole record as the database holds it — its fields and the file
    /// lines among them — through the line feed of its last line.
    raw: Vec<u8>,
    /// The lines of [`raw`](Self::raw) that list a file a package of the
    /// increment has taken over, which the increment's database leaves out.
    taken: Vec<Range<usize>>,
}

impl CarriedRecord {
    /// The record `raw` holds, whose package fields are `record`.
    ///
    /// # Errors
    ///
    /// The reason the record's `r:`, `q:` or file lines do not read, where apk
    /// itself refuses the database that holds them.
    fn read(record: &ferrata::record::Record, raw: Vec<u8>) -> Result<CarriedRecord, String> {
        let name = record.name().to_string();
        // Each `r:` adds to the one before it, its entries separated by spaces
        // alone, and the last `q:` is the one that counts, read as far as its
        // digits go: as apk 3.0.9 was measured to read them. The fields are
        // `.PKGINFO`'s and never an index's, so ferrata carries them as written.
        let mut replaces = Vec::new();
        for (_, value) in record.fields().filter(|(letter, _)| *letter == b'r') {
            for entry in value.split(|byte| *byte == b' ').filter(|e| !e.is_empty()) {
                replaces.push(DIALECT.dependency(entry).map_err(|err| {
                    format!(
                        "the record of {name:?} replaces {:?}, which does not read: {err}",
                        String::from_utf8_lossy(entry),
                    )
                })?);
            }
        }
        let stated = record.field(b'q').unwrap_or_default();
        let digits = stated.iter().take_while(|byte| byte.is_ascii_digit());
        let replaces_priority = match digits.count() {
            0 => 0,
            length => number::digits(&stated[..length]).ok_or_else(|| {
                format!(
                    "the record of {name:?} states the priority {:?}, which is past what one may be",
                    String::from_utf8_lossy(stated),
                )
            })?,
        };
        let record = CarriedRecord {
            version: record.version().to_string(),
            origin: record.origin().map(<[u8]>::to_vec),
            replaces,
            replaces_priority,
            raw,
            taken: Vec::new(),
            name,
        };
        record.listing()?;
        Ok(record)
    }

    /// What the record's file lines list, in the order they list it.
    ///
    /// ferrata's reader passes over the file lines, which no resolution reads,
    /// so this is where they are read. A path is a directory's, an `F:` line's
    /// value, or a file's, its `R:` line's under the directory above it, each
    /// spelled as the record spells it, which is how apk tells one path from
    /// another.
    ///
    /// # Errors
    ///
    /// The line apk refuses the database for: an `R:` or an `M:` before any
    /// directory, or an `a:` or a `Z:` before any file of its directory.
    fn listing(&self) -> Result<Vec<Listed<'_>>, String> {
        let mut listed = Vec::new();
        let mut directory: Option<&[u8]> = None;
        let mut file: Option<&[u8]> = None;
        let mut start = 0;
        for line in self.raw.split_inclusive(|byte| *byte == b'\n') {
            let at = start..start + line.len();
            start = at.end;
            let text = line.strip_suffix(b"\n").unwrap_or(line);
            let Some((&letter, value)) = text.split_first() else {
                continue;
            };
            // The colon ferrata's reader held every line of the record to.
            let value = value.strip_prefix(b":").unwrap_or(value);
            let misplaced = || {
                format!(
                    "the record of {:?} holds the line {:?} before what it describes",
                    self.name,
                    String::from_utf8_lossy(text),
                )
            };
            match letter {
                b'F' => {
                    directory = Some(value);
                    file = None;
                    listed.push(Listed::Directory(value));
                }
                b'M' => {
                    directory.ok_or_else(misplaced)?;
                }
                b'R' => {
                    file = Some(value);
                    listed.push(Listed::File {
                        directory: directory.ok_or_else(misplaced)?,
                        name: value,
                        line: at,
                    });
                }
                b'a' | b'Z' => listed.push(Listed::File {
                    directory: directory.ok_or_else(misplaced)?,
                    name: file.ok_or_else(misplaced)?,
                    line: at,
                }),
                _ => {}
            }
        }
        Ok(listed)
    }

    /// What the collision policy reads of the package.
    fn standing(&self) -> Standing<'_> {
        Standing {
            name: &self.name,
            version: &self.version,
            origin: self.origin.as_deref(),
            replaces: &self.replaces,
            replaces_priority: self.replaces_priority,
        }
    }

    /// The record as the increment's database holds it: the base's bytes, less
    /// the lines of each file a package of the increment has taken over. The
    /// `F:` line of the file's directory stays, as apk leaves it: both packages
    /// ship the directory.
    pub(super) fn render(&self) -> Vec<u8> {
        let mut taken = self.taken.clone();
        taken.sort_unstable_by_key(|lines| lines.start);
        let mut out = Vec::with_capacity(self.raw.len());
        let mut kept = 0;
        for lines in taken {
            out.extend_from_slice(&self.raw[kept..lines.start]);
            kept = lines.end;
        }
        out.extend_from_slice(&self.raw[kept..]);
        out
    }
}

/// One of a carried record's file lines, and what it lists.
enum Listed<'a> {
    /// A directory, by its path.
    Directory(&'a [u8]),
    /// A file, a link or a pipe, by its name in the directory above it: the
    /// `R:` line that lists it, or the `a:` or `Z:` line that describes it.
    File {
        directory: &'a [u8],
        name: &'a [u8],
        /// Where the line is in the record, its line feed included.
        line: Range<usize>,
    },
}

/// What the collision policy reads of a package: one of the install's own
/// ([`Record`]) or one of its base's ([`CarriedRecord`]).
struct Standing<'a> {
    name: &'a str,
    version: &'a str,
    origin: Option<&'a [u8]>,
    replaces: &'a [Dependency],
    replaces_priority: u32,
}

/// Reads a tree's `installed` database.
///
/// The database is bytes, as apk reads it: a package may ship a path that is
/// not UTF-8, which this layer's own writer records as it found it, and apk
/// holds no field to UTF-8 either. So each record is carried as the bytes it
/// was read from, split where ferrata's reader
/// ([`ferrata::index::read_installed`]) ends one. What this layer names of a
/// record is held to what this layer carries afterwards, by
/// [`index::unrecordable`]. A database ending without a line feed is refused
/// ([`index::unterminated`]): apk drops the record its last line ends, and an
/// increment carrying the database without it would write a root's database
/// missing a package the root holds.
///
/// Reports the reason a database cannot be read rather than an error, so the
/// caller names what it was reading; a database is not an index, and a refusal
/// that called it one would name the wrong thing.
///
/// [`index::unrecordable`]: super::index::unrecordable
/// [`index::unterminated`]: super::index::unterminated
pub(super) fn parse(database: &[u8]) -> Result<Vec<Existing>, String> {
    if let Some(reason) = super::index::unterminated(database) {
        return Err(reason.to_string());
    }
    ferrata::index::read_installed(DIALECT, database)
        .map(|located| {
            let located = located.map_err(|err| err.to_string())?;
            let raw = database[located.span()].to_vec();
            let record = located.into_record();
            let carried = CarriedRecord::read(&record, raw)?;
            Ok(Existing { record, carried })
        })
        .collect()
}

/// What a base layer's database holds, carried into the one an increment writes.
///
/// An increment's database is written into the overlay upper, where it shadows
/// the base's copy in the read-only lower — a merged root sees one file, not
/// two. So the file the increment writes has to describe the whole root, and
/// what the base contributed is carried through byte for byte rather than
/// rebuilt: these are records this layer may not have written, and re-rendering
/// them would make the increment's database a re-encoding of the base's rather
/// than the base's. What it leaves out of one is the lines of a file a package
/// of the increment takes over, since two records would otherwise claim it.
#[derive(Default)]
pub(super) struct Carried {
    /// The base's records, in the order its database holds them.
    pub(super) records: Vec<CarriedRecord>,
    /// The base's `triggers` file.
    pub(super) triggers: Vec<u8>,
    /// The base's `scripts.tar`.
    pub(super) scripts: Vec<u8>,
}

/// Every package a bootstrap installed, and which of them owns each path.
#[derive(Default)]
pub(super) struct Database {
    records: Vec<Record>,
    /// What holds each path laid down as an entry that is not a directory, for
    /// the collision policy.
    owner: HashMap<Vec<u8>, Owner>,
    /// The package that describes each path laid down as a directory. A
    /// directory is shared, so this names the one of the packages that ship it
    /// whose statement of it holds ([`share`](Self::share)), which is the one a
    /// collision with it is reported against.
    directory: HashMap<Vec<u8>, Holder>,
    /// What a base layer already held, for a database an increment writes.
    /// Empty for a full bootstrap, which has no base.
    carried: Carried,
}

/// A package that holds a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Holder {
    /// The install's own, by its record's number.
    Own(usize),
    /// One of the base's, by its place among the carried records.
    Base(usize),
}

/// What holds a path as an entry that is not a directory.
enum Owner {
    /// A package of the install, by its record's number, and the kind of entry
    /// it laid.
    Own(usize, Shape),
    /// The base, by every line of its records that lists or describes the
    /// path: the carried record, and the line in it. The package of the first
    /// owns the path.
    ///
    /// apk lists a path in one record, and a database that lists one in two is
    /// read by it as the first listing it, which is measured. What the base's
    /// database does not say is the kind of entry.
    Base(Vec<(usize, Range<usize>)>),
}

impl Owner {
    /// The package that owns the path.
    fn holder(&self) -> Holder {
        match self {
            Owner::Own(at, _) => Holder::Own(*at),
            Owner::Base(lines) => Holder::Base(lines[0].0),
        }
    }
}

/// The kind of entry a package lays a path down as, as far as the collision
/// policy tells kinds apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Shape {
    /// A directory, which every package writing into it ships, so it is
    /// shared rather than contested.
    Directory,
    /// A symbolic link, which a later directory entry may resolve through.
    Link,
    /// Anything else: a file, a hard link, or a named pipe.
    File,
}

/// What a package may do with a path another package has already laid down.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Claim {
    /// Nothing has this path, or a directory shares it with this one, which
    /// describes it: lay it down.
    Free,
    /// A directory another package of the install describes: record it, and
    /// leave it as that package states it.
    Shared,
    /// This package has laid it down already, which tar permits: its later entry
    /// is the one on disk, so its record of the path is described again.
    Again,
    /// The later package's metadata says it may take it.
    Replaces,
    /// The earlier package's metadata says it keeps it.
    Kept,
    /// Neither says anything, so the two disagree about who owns the file.
    Contested {
        /// The package that laid the path down first.
        owner: String,
    },
    /// One of the two lays the path down as a directory and the other as an
    /// entry that is not one, which no `replaces` settles.
    Unlike {
        /// The package that laid the path down first.
        owner: String,
        /// Whichever of the two laid it down as a directory.
        directory: String,
    },
    /// A directory where an earlier package laid a link, which the link
    /// satisfies where it resolves to a directory. Only the tree can say
    /// whether it does, so the caller asks it once the entry is laid down.
    ///
    /// Also a directory where the base's database records an entry that is not
    /// one, which may be a link, since the database does not say.
    Through {
        /// The package that laid the link down.
        owner: String,
    },
}

impl Database {
    /// Opens a database that carries a base layer's state forward, for the
    /// increment of a layered build.
    ///
    /// Everything below then describes the merged root: the base's packages and
    /// the increment's, in one file each. What the base's packages hold is held
    /// against the increment's claims as what an earlier package of one install
    /// would be, so staging an increment and installing both packages into one
    /// root come to one answer about a path they both ship.
    pub(super) fn carrying(carried: Carried) -> Database {
        let mut listing: HashMap<Vec<u8>, Vec<(usize, Range<usize>)>> = HashMap::new();
        let mut directory = HashMap::new();
        for (at, record) in carried.records.iter().enumerate() {
            // Every line was read as the base's database was, so none is
            // refused here.
            for listed in record.listing().unwrap_or_default() {
                match listed {
                    Listed::Directory(path) => {
                        directory.entry(path.to_vec()).or_insert(Holder::Base(at));
                    }
                    Listed::File {
                        directory,
                        name,
                        line,
                    } => {
                        let mut path = directory.to_vec();
                        if !path.is_empty() {
                            path.push(b'/');
                        }
                        path.extend_from_slice(name);
                        listing.entry(path).or_default().push((at, line));
                    }
                }
            }
        }
        // A path the base's packages ship both as a link and as a directory is
        // the link, which the directory was satisfied by: a root holds one or
        // the other, and the directory would have refused the link.
        directory.retain(|path, _| !listing.contains_key(path));
        Database {
            owner: listing
                .into_iter()
                .map(|(path, lines)| (path, Owner::Base(lines)))
                .collect(),
            directory,
            carried,
            ..Database::default()
        }
    }

    /// Opens a record and returns its number.
    pub(super) fn add(&mut self, record: Record) -> usize {
        self.records.push(record);
        self.records.len() - 1
    }

    /// The record numbered `at`.
    pub(super) fn record(&mut self, at: usize) -> &mut Record {
        &mut self.records[at]
    }

    /// The SHA-1 the package that owns `path` is recorded with for it, the
    /// base's or an earlier one of the install, or `None` where no package owns
    /// the path or its record states none this reads.
    ///
    /// Asked before [`claim`](Self::claim), which passes the path on.
    pub(super) fn recorded(&self, path: &[u8]) -> Option<[u8; 20]> {
        match self.owner.get(path)? {
            Owner::Own(at, _) => self.records[*at].digest(path),
            Owner::Base(lines) => lines.iter().find_map(|(record, line)| {
                let line = &self.carried.records[*record].raw[line.clone()];
                let stated = line.strip_prefix(b"Z:")?.strip_suffix(b"\n")?;
                sign::identity_digest(std::str::from_utf8(stated).ok()?)
            }),
        }
    }

    /// Whether the package numbered `at` may lay `path` down as an entry of
    /// kind `shape`, and records it as the owner where it may.
    ///
    /// A directory and an entry that is not one never share a path, whichever
    /// is laid down first and whatever either package's `replaces` says: that
    /// is [`Claim::Unlike`], one package shipping both included. `apk` cannot
    /// lay the second of them down either, and fails the package. The one
    /// exception is a directory laid where a link is, which is
    /// [`Claim::Through`]: a link that resolves to a directory satisfies a
    /// directory entry, as it does for `apk` and for the extraction, and a link
    /// laid where a directory is stays [`Claim::Unlike`]. Two directories share
    /// a path freely, since every package writing into one ships it.
    ///
    /// Two entries that are not directories follow `apk`'s own rule, checked in
    /// `apk`'s order, with the cases a bootstrap cannot reach removed: nothing
    /// is being upgraded, so no two records share a name, and nothing is being
    /// removed. What is left is where the two packages came from and what their
    /// `replaces` say about each other:
    ///
    /// - they were built from one source package: the later takes the file,
    ///   whatever either one's `replaces` says, since one build shipping a path
    ///   twice is its own business;
    /// - the earlier package names the later one *more strongly* than the later
    ///   names it back — including where the later names it not at all: the
    ///   earlier keeps the file;
    /// - otherwise, the later package names the earlier one: it takes the file.
    ///   Equal priorities fall here, so two packages that name each other at the
    ///   same strength are settled by install order, as `apk` settles them;
    /// - otherwise the two disagree, and that is [`Claim::Contested`].
    ///
    /// `apk` warns about that last case, skips the file, and marks the package
    /// broken. This layer refuses the bootstrap instead: a root is a thing a
    /// caller goes on to build on, and one assembled from packages that
    /// disagree about its contents should not be published quietly.
    ///
    /// A base's package is an earlier one throughout, by what its record states
    /// of itself: measured against `apk` 3.0.9, a second package added to a root
    /// holding the first comes to the files and the records one install of both
    /// comes to.
    ///
    /// A replacement also takes the path out of the earlier record, a base's
    /// included. One path recorded under two packages would carry two `Z:`
    /// digests, and only one file can be on disk — `apk audit` reports the other
    /// as modified. Which of the two `apk` would read is a function of the order
    /// it happens to walk the records in, which is not a thing a finished root
    /// should depend on.
    pub(super) fn claim(&mut self, at: usize, path: &[u8], shape: Shape) -> Claim {
        let name = |holder: Holder| self.standing(holder).name.to_string();
        if shape == Shape::Directory {
            return match self.owner.get(path) {
                Some(owner @ (Owner::Own(_, Shape::Link) | Owner::Base(_))) => Claim::Through {
                    owner: name(owner.holder()),
                },
                Some(owner) => Claim::Unlike {
                    owner: name(owner.holder()),
                    directory: name(Holder::Own(at)),
                },
                None => self.share(at, path),
            };
        }
        if let Some(&holder) = self.directory.get(path) {
            return Claim::Unlike {
                owner: name(holder),
                directory: name(holder),
            };
        }
        let Some(owner) = self.owner.get(path).map(Owner::holder) else {
            self.owner.insert(path.to_vec(), Owner::Own(at, shape));
            return Claim::Free;
        };
        if owner == Holder::Own(at) {
            self.owner.insert(path.to_vec(), Owner::Own(at, shape));
            return Claim::Again;
        }

        let (earlier, later) = (self.standing(owner), self.standing(Holder::Own(at)));
        let claim = if earlier.origin.is_some() && earlier.origin == later.origin {
            Claim::Replaces
        } else {
            let earlier_claims = replaces(&earlier, &later).then_some(earlier.replaces_priority);
            let later_claims = replaces(&later, &earlier).then_some(later.replaces_priority);
            match (earlier_claims, later_claims) {
                (Some(earlier_priority), later) if Some(earlier_priority) > later => Claim::Kept,
                (_, Some(_)) => Claim::Replaces,
                _ => Claim::Contested {
                    owner: earlier.name.to_string(),
                },
            }
        };
        if claim == Claim::Replaces {
            match self
                .owner
                .insert(path.to_vec(), Owner::Own(at, shape))
                .expect("the path has an owner")
            {
                Owner::Own(owner, _) => self.records[owner].remove_file(path),
                Owner::Base(lines) => {
                    for (record, line) in lines {
                        self.carried.records[record].taken.push(line);
                    }
                }
            }
        }
        claim
    }

    /// What the package numbered `at` may do with a directory at `path`, which
    /// it describes where it outranks whatever describes it already.
    ///
    /// Every package that ships a directory records the owner and the mode it
    /// states for it, and the directory has one of each: those of the package
    /// with the highest `replaces_priority`, and among packages with one
    /// priority, of the one whose name sorts first. Neither `replaces` nor the
    /// order the packages are installed in has a say. So `foo`, which keeps its
    /// state to itself in a directory of its own, is not overruled by
    /// `foo-plugin`, which ships the directory only to hold a file in it. That is
    /// what apk 3.0.9 does with the packages of one transaction, as measured.
    ///
    /// What a base holds is not the database's to say: apk leaves a directory a
    /// root already holds as it finds it, whoever put it there and whatever the
    /// package states, so the caller asks the base's tree.
    fn share(&mut self, at: usize, path: &[u8]) -> Claim {
        let rank = |record: &Record| std::cmp::Reverse(record.replaces_priority);
        match self.directory.get(path) {
            Some(&Holder::Own(held)) if held != at => {
                let (held, mine) = (&self.records[held], &self.records[at]);
                if (rank(held), &held.name) < (rank(mine), &mine.name) {
                    return Claim::Shared;
                }
            }
            Some(Holder::Base(_)) => return Claim::Free,
            Some(Holder::Own(_)) | None => {}
        }
        self.directory.insert(path.to_vec(), Holder::Own(at));
        Claim::Free
    }

    /// What the collision policy reads of the package `holder` names.
    fn standing(&self, holder: Holder) -> Standing<'_> {
        match holder {
            Holder::Own(at) => self.records[at].standing(),
            Holder::Base(at) => self.carried.records[at].standing(),
        }
    }

    /// Every directory the root's packages describe, root-relative and without a
    /// leading slash, each once, with whether a package of this install is one
    /// of those that do. One that only a layered build's base describes is not.
    ///
    /// What a trigger's patterns are matched against. The database is the right
    /// source rather than a walk of the finished tree: these are the
    /// directories the *packages* laid down, as `apk` keeps them.
    pub(super) fn directories(&self) -> impl Iterator<Item = (&[u8], bool)> {
        let installed: HashSet<&[u8]> = self
            .records
            .iter()
            .flat_map(|record| record.directories.iter().map(|entry| entry.path.as_slice()))
            .collect();
        let held: Vec<&[u8]> = self
            .directory
            .iter()
            .filter(|(path, holder)| {
                matches!(holder, Holder::Base(_)) && !installed.contains(path.as_slice())
            })
            .map(|(path, _)| path.as_slice())
            .collect();
        let installed = installed.into_iter().map(|path| (path, true));
        installed.chain(held.into_iter().map(|path| (path, false)))
    }

    /// The `installed` file: every record, in package-name order, each followed
    /// by a blank line.
    ///
    /// Name order rather than install order, which is both what `apk` writes
    /// and what makes the file a function of the closure rather than of the
    /// order it happened to be laid down in. `apk` reads the records into a
    /// hash table, so the order is ours to choose.
    ///
    /// A [carried](Self::carrying) base's records sort in among this database's
    /// own, so the merged root's file is in one name order rather than in two.
    pub(super) fn installed(&self) -> Vec<u8> {
        let carried = self
            .carried
            .records
            .iter()
            .map(|record| (record.name.as_str(), record.render()));
        let own = self
            .records
            .iter()
            .map(|record| (record.name.as_str(), record.render()));
        let mut order: Vec<(&str, Vec<u8>)> = carried.chain(own).collect();
        order.sort_by(|a, b| a.0.cmp(b.0));

        let mut out = Vec::new();
        for (_, raw) in order {
            // Each record ends in a line feed: a carried one is the base's
            // bytes through its last, and a base's database that ends without
            // one is refused as it is read ([`parse`]).
            out.extend_from_slice(&raw);
            out.push(b'\n');
        }
        out
    }

    /// The `triggers` file: the control identity of each package that watches
    /// paths, and the paths it watches.
    ///
    /// Empty when nothing does, which is a file `apk` reads as no triggers
    /// rather than one it refuses. A [carried](Self::carrying) base's lines come
    /// first, since its packages were installed first; `apk` reads the file into
    /// a table keyed by the identity each line opens with, so what the order has
    /// to be is reproducible rather than anything in particular.
    pub(super) fn triggers(&self) -> Vec<u8> {
        let mut order: Vec<&Record> = self
            .records
            .iter()
            .filter(|record| !record.triggers.is_empty())
            .collect();
        order.sort_by(|a, b| a.name.cmp(&b.name));
        let mut out = self.carried.triggers.clone();
        // The seam the carried bytes make with this layer's lines, guarded as
        // `installed` guards its own: `apk` reads this file line by line, and a
        // base whose copy did not end in a newline would have its last line
        // glued to the first written here — two packages' watches read as one
        // package's. Neither this layer nor `apk` writes such a file; what makes
        // the check worth its line is that the base is a directory a caller
        // named.
        if !out.is_empty() && !out.ends_with(b"\n") {
            out.push(b'\n');
        }
        for record in order {
            out.extend_from_slice(record.control_identity.as_bytes());
            out.push(b' ');
            out.extend_from_slice(record.triggers.join(" ").as_bytes());
            out.push(b'\n');
        }
        out
    }

    /// The `scripts.tar` archive: one member per script.
    ///
    /// The name is the format's rather than a choice —
    /// `<package>-<version>.<X1 and the control segment's SHA-1>.<script>` —
    /// because `apk` reads the package back out of it, matching the digest
    /// against the record it has already read.
    ///
    /// Written uncompressed. `apk` looks for `scripts.tar` before
    /// `scripts.tar.gz` and keeps using whichever it found, so this is a name
    /// it maintains rather than one it replaces; what it costs is a few
    /// kilobytes of shell script left uncompressed, and what it saves is a
    /// compressor this crate would otherwise carry only for this file.
    ///
    /// A name longer than a ustar header's name field, which a package whose
    /// name and version run past forty-odd bytes has, is carried in a pax
    /// `path` record ahead of its header, the field holding a truncated form.
    /// `apk` reads the record, and the name is the whole of how it finds the
    /// script.
    ///
    /// A [carried](Self::carrying) base's archive is appended whole, so its
    /// terminator ends the file and its members are carried byte for byte. That
    /// is why this database's own members are written first: the base's archive
    /// is not this layer's to re-encode.
    pub(super) fn scripts(&self) -> io::Result<Vec<u8>> {
        let mut order: Vec<&Record> = self.records.iter().collect();
        order.sort_by(|a, b| a.name.cmp(&b.name));
        let mut out = Vec::new();
        let mut archive = Writer::new(&mut out);
        for record in order {
            for (kind, body) in &record.scripts {
                let name = script_name(record, *kind);
                let mut header = Header::file(name, body.len() as u64);
                header
                    .set_mode(0o755)
                    .set_mtime(Timestamp::from_secs(record.build_time.unwrap_or(0) as i64));
                archive
                    .append(&header, body.as_slice())
                    .map_err(io::Error::from)?;
            }
        }
        if self.carried.scripts.is_empty() {
            // The end marker, which `apk`'s reader stops at. A carried archive
            // brings its own.
            archive.finish().map_err(io::Error::from)?;
        } else {
            drop(archive);
            out.extend_from_slice(&self.carried.scripts);
        }
        Ok(out)
    }
}

/// The name a script is archived under.
fn script_name(record: &Record, kind: ScriptKind) -> String {
    format!(
        "{}-{}.{}.{}",
        record.name,
        record.version,
        record.control_identity_hex,
        kind.name(),
    )
}

/// Whether `claimant`'s `replaces` names `other`.
///
/// An entry names the package by its name and admits it at its version; a `!`
/// entry names it where the version is one the entry does not admit.
fn replaces(claimant: &Standing<'_>, other: &Standing<'_>) -> bool {
    let version = DIALECT.version(other.version).ok();
    claimant.replaces.iter().any(|entry| {
        let admits = version
            .as_ref()
            .is_some_and(|version| entry.admits(version));
        entry.name() == other.name && admits != entry.is_conflict()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A package stating `fields` on top of a minimal `.PKGINFO`.
    fn info(name: &str, version: &str, fields: &str) -> PkgInfo {
        let member = format!(
            "pkgname = {name}\npkgver = {version}\narch = noarch\n\
             pkgdesc = a package\nurl = https://example.invalid/\nlicense = MIT\n\
             size = 4096\n{fields}",
        );
        PkgInfo::parse("the package", member.as_bytes()).expect("the member parses")
    }

    /// A record over that package.
    fn record(info: &PkgInfo) -> Record {
        Record::open(
            info,
            "x86_64",
            1024,
            "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
            "X1".to_string() + &"0".repeat(40),
        )
    }

    /// The records a base whose database is `database` carries.
    fn carried(database: &str) -> Vec<CarriedRecord> {
        parse(database.as_bytes())
            .expect("the base's database reads")
            .into_iter()
            .map(|existing| existing.carried)
            .collect()
    }

    #[test]
    fn a_carried_triggers_file_is_terminated_before_this_layers_lines() {
        // apk reads the file line by line, so a base whose copy did not end in
        // a newline would have its last line glued to the first written here --
        // two packages' watched paths read as one package's. The record
        // rendering beside this guards its own seam for the same reason.
        let info = info("busybox", "1.37.0-r30", "triggers = /bin /usr/bin\n");
        let mut database = Database::carrying(Carried {
            triggers: b"Q1BASE= /etc/init.d".to_vec(),
            ..Carried::default()
        });
        database.add(record(&info));
        let triggers = String::from_utf8(database.triggers()).expect("the file is text");
        assert_eq!(
            triggers.lines().count(),
            2,
            "the base's line and this layer's are two lines: {triggers:?}",
        );
        assert!(
            triggers.starts_with("Q1BASE= /etc/init.d\n"),
            "{triggers:?}"
        );

        // A base whose file is terminated already gains no second newline, and
        // an absent one contributes nothing at all.
        let mut database = Database::carrying(Carried {
            triggers: b"Q1BASE= /etc/init.d\n".to_vec(),
            ..Carried::default()
        });
        database.add(record(&info));
        assert_eq!(
            String::from_utf8(database.triggers())
                .expect("the file is text")
                .lines()
                .count(),
            2,
        );
        let mut database = Database::default();
        database.add(record(&info));
        assert_eq!(
            String::from_utf8(database.triggers())
                .expect("the file is text")
                .lines()
                .count(),
            1,
        );
    }

    #[test]
    fn a_header_carries_the_fields_apk_writes_in_the_order_it_writes_them() {
        // The order is apk's writer's and is not alphabetical; a record that
        // reordered them would still be read, but it would stop being the file
        // this writer is measured against.
        let info = info(
            "busybox",
            "1.37.0-r30",
            "origin = busybox\nmaintainer = Someone <a@b.invalid>\n\
             builddate = 1765894768\ncommit = 1e823a60\nprovider_priority = 100\n\
             depend = so:libc.musl-x86_64.so.1\nprovides = cmd:busybox=1.37.0-r30\n\
             replaces = busybox-initscripts\nreplaces_priority = 1000\n",
        );
        let rendered = String::from_utf8(record(&info).render()).expect("the record is text");
        assert_eq!(
            rendered,
            "C:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\
             P:busybox\n\
             V:1.37.0-r30\n\
             A:x86_64\n\
             S:1024\n\
             I:4096\n\
             T:a package\n\
             U:https://example.invalid/\n\
             L:MIT\n\
             o:busybox\n\
             m:Someone <a@b.invalid>\n\
             t:1765894768\n\
             c:1e823a60\n\
             k:100\n\
             D:so:libc.musl-x86_64.so.1\n\
             p:cmd:busybox=1.37.0-r30\n\
             r:busybox-initscripts\n\
             q:1000\n",
        );
    }

    #[test]
    fn a_description_url_and_license_are_written_empty_where_none_is_stated() {
        // apk 3.0.6 and 3.0.11 write all three for a package stating none of
        // them, each empty, and nothing for an origin or a maintainer.
        let info = PkgInfo::parse(
            "the package",
            b"pkgname = bare\npkgver = 1.0-r0\narch = x86_64\nsize = 10\n",
        )
        .expect("the member parses");
        let rendered = String::from_utf8(record(&info).render()).expect("the record is text");
        assert_eq!(
            rendered,
            "C:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\nP:bare\nV:1.0-r0\nA:x86_64\nS:1024\nI:10\n\
             T:\nU:\nL:\n",
        );
    }

    #[test]
    fn the_architecture_is_the_resolutions_rather_than_the_packages() {
        // A package built for every architecture says `noarch`; the index it is
        // published in records the repository's, and that is what apk's own
        // record carries. Every one of the 6,264 records the two committed
        // index fixtures hold states an architecture, and none states `noarch`.
        let info = info("alpine-base", "3.23.5-r0", "");
        assert!(info.is_noarch());
        let rendered = String::from_utf8(record(&info).render()).expect("the record is text");
        assert!(rendered.contains("\nA:x86_64\n"), "{rendered}");
        assert!(!rendered.contains("noarch"), "{rendered}");
    }

    #[test]
    fn a_file_line_states_only_what_differs_from_the_default() {
        let info = info("a", "1-r0", "");
        let mut record = record(&info);
        record.directory(b"etc", 0, 0, 0o755);
        record.file(b"etc/plain", 0, 0, 0o644, None);
        record.file(b"etc/script", 0, 0, 0o755, Some([0xab; 20]));
        record.directory(b"root", 0, 0, 0o700);
        let rendered = String::from_utf8(record.render()).expect("the record is text");
        let (_, files) = rendered
            .split_once("F:etc\n")
            .expect("the directory is there");
        assert_eq!(
            files,
            "R:plain\n\
             R:script\n\
             a:0:0:755\n\
             Z:Q1q6urq6urq6urq6urq6urq6urq6s=\n\
             F:root\n\
             M:0:0:700\n",
        );
    }

    #[test]
    fn an_owner_recorded_after_the_entry_is_laid_down_is_the_one_written() {
        // An entry is recorded as root when it is laid down, and given its
        // package's owner once the accounts it names exist; the record states
        // the owner it was given, mode and digest kept.
        let info = info("dbus-daemon-launch-helper", "1-r0", "");
        let mut record = record(&info);
        record.directory(b"usr/libexec", 0, 0, 0o755);
        record.file(b"usr/libexec/helper", 0, 0, 0o4750, Some([0xab; 20]));
        record.directory(b"var/lib/dbus", 0, 0, 0o750);
        record.own(b"usr/libexec/helper", false, 0, 101);
        record.own(b"var/lib/dbus", true, 100, 101);
        // An entry the record does not hold is not this record's to describe.
        record.own(b"usr/libexec/other", false, 7, 7);
        record.own(b"usr/share", true, 7, 7);
        let rendered = String::from_utf8(record.render()).expect("the record is text");
        let (_, files) = rendered
            .split_once("F:usr/libexec\n")
            .expect("the directory is there");
        assert_eq!(
            files,
            "R:helper\n\
             a:0:101:4750\n\
             Z:Q1q6urq6urq6urq6urq6urq6urq6s=\n\
             F:var/lib/dbus\n\
             M:100:101:750\n",
        );
    }

    #[test]
    fn a_directory_named_by_its_contents_first_still_carries_its_own_mode() {
        // An archive may list a file before the directory holding it. The
        // directory has to be opened by the file, or the record would name a
        // file under a directory it never declared — which apk reads as a
        // broken package rather than reading on — and its own entry, when it
        // arrives, still has to place the mode above the file lines.
        let info = info("a", "1-r0", "");
        let mut record = record(&info);
        record.file(b"var/empty/keep", 0, 0, 0o644, None);
        record.directory(b"var/empty", 0, 0, 0o555);
        let rendered = String::from_utf8(record.render()).expect("the record is text");
        assert!(
            rendered.ends_with("F:var/empty\nM:0:0:555\nR:keep\n"),
            "{rendered}",
        );
    }

    #[test]
    fn records_are_written_in_name_order_whatever_order_they_were_installed_in() {
        let mut database = Database::default();
        for name in ["zlib", "musl", "busybox"] {
            let info = info(name, "1-r0", "");
            database.add(record(&info));
        }
        let installed = String::from_utf8(database.installed()).expect("the database is text");
        let names: Vec<&str> = installed
            .lines()
            .filter_map(|line| line.strip_prefix("P:"))
            .collect();
        assert_eq!(names, ["busybox", "musl", "zlib"]);
        assert!(
            installed.ends_with("\n\n"),
            "a record ends with a blank line"
        );
    }

    #[test]
    fn a_trigger_line_names_the_package_by_the_digest_the_record_carries() {
        // apk reads the triggers file by looking each digest up among the
        // records it has already read, so the two have to agree.
        let mut database = Database::default();
        database.add(record(&info(
            "busybox",
            "1-r0",
            "triggers = /bin /usr/bin\n",
        )));
        database.add(record(&info("musl", "1-r0", "")));
        assert_eq!(
            String::from_utf8(database.triggers()).expect("the file is text"),
            "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA= /bin /usr/bin\n",
            "and nothing for the package that watches nothing",
        );
    }

    #[test]
    fn a_database_reads_back_as_the_records_it_holds() {
        // The two records `apk` itself wrote, read back through the grammar the
        // writer above emits them in.
        let existing =
            parse(super::super::fixtures::MINIROOTFS_INSTALLED).expect("the database reads");
        let names: Vec<&ferrata::Name> = existing.iter().map(|one| one.record.name()).collect();
        assert_eq!(names, ["alpine-baselayout", "musl"]);
        // A record's file lines travel with it even though nothing parses them:
        // what is carried into a layered build's database is the record as the
        // base holds it, not a re-rendering of the fields this reader kept.
        assert!(
            existing[0].carried.raw.windows(2).any(|pair| pair == b"F:"),
            "the file lines are in the raw record",
        );
        // Split where the reader ends a record: the two raw records are the
        // database, but for the blank line between them.
        let whole = super::super::fixtures::MINIROOTFS_INSTALLED;
        assert_eq!(
            [
                &existing[0].carried.raw[..],
                b"\n",
                &existing[1].carried.raw[..]
            ]
            .concat(),
            whole.strip_suffix(b"\n").unwrap_or(whole),
        );

        // A record whose header is not one is refused rather than skipped.
        assert!(parse(b"P:nameless\n\n").is_err(), "no version, no record");
    }

    #[test]
    fn bytes_that_are_not_utf8_are_read_and_carried_byte_for_byte() {
        // A file name is the package's bytes, and so is a description: apk
        // holds neither to UTF-8, and the record carries them as the database
        // holds them while its fields are still read.
        let mut database = b"C:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\nP:a\nV:1.0-r0\nA:x86_64\n\
                             T:caf\xe9\nF:usr\nR:caf\xe9\nZ:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\n"
            .to_vec();
        database.extend_from_slice(b"C:Q1BBBBBBBBBBBBBBBBBBBBBBBBBBB=\nP:b\nV:2.0-r0\nA:x86_64\n");
        let existing = parse(&database).expect("the database reads");
        let names: Vec<&ferrata::Name> = existing.iter().map(|one| one.record.name()).collect();
        assert_eq!(names, ["a", "b"]);
        assert_eq!(existing[0].record.field(b'T'), Some(b"caf\xe9".as_slice()));
        assert!(
            existing[0]
                .carried
                .raw
                .ends_with(b"R:caf\xe9\nZ:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\n")
        );
        assert_eq!(
            [
                &existing[0].carried.raw[..],
                b"\n",
                &existing[1].carried.raw[..]
            ]
            .concat(),
            database,
        );
    }

    #[test]
    fn a_carried_base_is_folded_into_every_file_the_database_writes() {
        // An increment's database describes the merged root: its own records
        // sort in among the base's, and the base's triggers and archived scripts
        // are carried whole.
        let mut database = Database::carrying(Carried {
            records: carried(
                "C:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\nP:busybox\nV:1-r0\n\n\
                 C:Q1BBBBBBBBBBBBBBBBBBBBBBBBBBA=\nP:zlib\nV:1-r0\n",
            ),
            triggers: b"Q1carried= /bin\n".to_vec(),
            scripts: b"a carried archive, terminator and all".to_vec(),
        });
        database.add(record(&info("musl", "1-r0", "triggers = /lib\n")));

        let installed = String::from_utf8(database.installed()).expect("the database is text");
        let names: Vec<&str> = installed
            .lines()
            .filter_map(|line| line.strip_prefix("P:"))
            .collect();
        assert_eq!(
            names,
            ["busybox", "musl", "zlib"],
            "one name order, not two"
        );
        assert!(
            installed.starts_with("C:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\nP:busybox\nV:1-r0\n\n"),
            "a carried record is terminated as its own: {installed}",
        );

        let triggers = String::from_utf8(database.triggers()).expect("the file is text");
        assert!(
            triggers.starts_with("Q1carried= /bin\n") && triggers.contains(" /lib\n"),
            "the base's line, then this install's: {triggers}",
        );

        let scripts = database.scripts().expect("the archive is written");
        assert!(
            scripts.ends_with(b"a carried archive, terminator and all"),
            "the carried archive ends the file, so its terminator is the file's",
        );
    }

    #[test]
    fn a_directory_is_changed_where_a_package_of_the_install_describes_it() {
        // What a trigger is matched against: every directory of the merged
        // root, and which of them the increment's own packages ship.
        let mut database = Database::carrying(Carried {
            records: carried(&recorded("", "F:usr\nF:usr/share\nF:usr/share/man\n")),
            ..Carried::default()
        });
        let mut page = record(&info("page", "1-r0", ""));
        for path in ["usr", "usr/share", "usr/share/doc"] {
            page.directory(path.as_bytes(), 0, 0, 0o755);
        }
        database.add(page);
        let mut directories: Vec<(String, bool)> = database
            .directories()
            .map(|(path, changed)| (String::from_utf8_lossy(path).into_owned(), changed))
            .collect();
        directories.sort();
        assert_eq!(
            directories,
            [
                ("usr".to_string(), true),
                ("usr/share".to_string(), true),
                ("usr/share/doc".to_string(), true),
                ("usr/share/man".to_string(), false),
            ],
        );
    }

    /// A base's record of `aa`, with `fields` and then `lines` after the fields
    /// every record has.
    fn recorded(fields: &str, lines: &str) -> String {
        format!("C:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\nP:aa\nV:1.0-r0\nA:x86_64\no:aa\n{fields}{lines}")
    }

    /// The file lines of a record listing one file among others.
    const LINES: &str = "F:usr\nM:0:0:700\nR:a\nF:usr/only\nR:x\na:0:0:755\n\
                         Z:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\nR:z\n";

    /// What a package of an increment, stating `later`, may do with
    /// `usr/only/x` over the base `database` describes, and the database that
    /// leaves.
    fn over(database: &str, later: &str) -> (Claim, String) {
        let mut merged = Database::carrying(Carried {
            records: carried(database),
            ..Carried::default()
        });
        let at = merged.add(record(&info("bb", "1.0-r0", later)));
        let claim = merged.claim(at, b"usr/only/x", Shape::File);
        let installed = String::from_utf8(merged.installed()).expect("the database is text");
        (claim, installed)
    }

    #[test]
    fn what_a_base_s_record_states_settles_a_claim_as_apk_reads_it() {
        let contested = || Claim::Contested {
            owner: "aa".to_string(),
        };
        // Each measured against apk 3.0.9 over a database written by hand.
        for (fields, later, want) in [
            ("", "", contested()),
            ("", "replaces = aa\n", Claim::Replaces),
            ("r:bb\n", "", Claim::Kept),
            // Entries are separated by spaces, and a tab is part of a name.
            ("r:zz bb\n", "", Claim::Kept),
            ("r:zz\tbb\n", "", contested()),
            // A second `r:` adds to the first, after the file lines or before.
            ("r:bb\nr:zz\n", "", Claim::Kept),
            // A priority is its leading digits, the last `q:` counting.
            (
                "r:bb\nq:5\n",
                "replaces = aa\nreplaces_priority = 3\n",
                Claim::Kept,
            ),
            (
                "r:bb\nq:5x\n",
                "replaces = aa\nreplaces_priority = 3\n",
                Claim::Kept,
            ),
            (
                "r:bb\nq:5\n",
                "replaces = aa\nreplaces_priority = 7\n",
                Claim::Replaces,
            ),
            (
                "r:bb\nq:5\nq:\n",
                "replaces = aa\nreplaces_priority = 3\n",
                Claim::Replaces,
            ),
            (
                "r:bb\nq:xx\n",
                "replaces = aa\nreplaces_priority = 3\n",
                Claim::Replaces,
            ),
            // The version the base records is the one an entry is held to.
            ("", "replaces = aa<1.0\n", contested()),
            ("", "replaces = aa=1.0-r0\n", Claim::Replaces),
            ("", "origin = aa\n", Claim::Replaces),
        ] {
            assert_eq!(
                over(&recorded(fields, LINES), later).0,
                want,
                "{fields:?} {later:?}"
            );
        }
        let after = format!("{}r:bb\n", recorded("", LINES));
        assert_eq!(over(&after, "").0, Claim::Kept, "an r: after the lines");

        // A path is told from another by how it is spelled.
        for spelled in ["F:usr/only/\nR:x\n", "F:/usr/only\nR:x\n"] {
            assert_eq!(over(&recorded("", spelled), "").0, Claim::Free, "{spelled}");
        }
        // One in the root's own directory is listed under an empty one.
        let mut top = Database::carrying(Carried {
            records: carried(&recorded("", "F:\nR:x\n")),
            ..Carried::default()
        });
        let at = top.add(record(&info("bb", "1.0-r0", "")));
        assert_eq!(top.claim(at, b"x", Shape::File), contested());
    }

    #[test]
    fn a_base_s_link_another_of_its_packages_lies_through_is_still_a_link() {
        // `aa` ships the link and `cc` a directory there, which the link
        // satisfied. apk takes the link over for a package replacing `aa`, and
        // refuses a directory nothing of the base's is a link at.
        let through = format!(
            "{}\n{}",
            recorded("", "F:usr\nR:only\na:0:0:777\n"),
            recorded("", "F:usr\nF:usr/only\nR:y\n")
                .replace("P:aa", "P:cc")
                .replace("Q1AAAA", "Q1BBBB"),
        );
        let mut merged = Database::carrying(Carried {
            records: carried(&through),
            ..Carried::default()
        });
        let at = merged.add(record(&info("bb", "1.0-r0", "replaces = aa\n")));
        assert_eq!(
            merged.claim(at, b"usr/only", Shape::Link),
            Claim::Replaces,
            "the link is aa's to lose"
        );
        assert_eq!(
            merged.claim(at, b"usr", Shape::Link),
            Claim::Unlike {
                owner: "aa".to_string(),
                directory: "aa".to_string(),
            },
        );
    }

    #[test]
    fn a_path_taken_from_a_base_leaves_every_other_byte_of_its_record() {
        let base = recorded("T:caf\u{e9}\nr:zz\n", LINES);
        let (claim, installed) = over(&base, "replaces = aa\n");
        assert_eq!(claim, Claim::Replaces);
        let without = base.replace("R:x\na:0:0:755\nZ:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\n", "");
        assert_ne!(without, base);
        assert!(
            installed.starts_with(&format!("{without}\n")),
            "{installed}"
        );
        // Untouched where the path is not taken.
        let (claim, installed) = over(&recorded("r:bb\n", LINES), "");
        assert_eq!(claim, Claim::Kept);
        assert!(
            installed.starts_with(&format!("{}\n", recorded("r:bb\n", LINES))),
            "{installed}"
        );

        // A database listing one path in two records is read as the first
        // listing it, and a package taking it takes it from both.
        let cc = recorded("", LINES)
            .replace("P:aa", "P:cc")
            .replace("o:aa", "o:cc")
            .replace("Q1AAAA", "Q1BBBB");
        let both = format!("{}\n{cc}", recorded("", LINES));
        let (claim, installed) = over(&both, "replaces = aa\n");
        assert_eq!(claim, Claim::Replaces);
        assert_eq!(installed.matches("R:x\n").count(), 0, "{installed}");
        assert_eq!(installed.matches("R:z\n").count(), 2, "{installed}");
        assert_eq!(
            over(&both, "replaces = cc\n").0,
            Claim::Contested {
                owner: "aa".to_string()
            },
        );
    }

    #[test]
    fn a_record_apk_would_not_read_is_refused_as_the_database_is_read() {
        // Each of these apk 3.0.9 refuses the whole database for.
        for (fields, lines, why) in [
            ("r:bb<<<\n", LINES, "replaces \"bb<<<\""),
            ("r:zz bb<<< bb\n", LINES, "replaces \"bb<<<\""),
            ("q:99999999999999999999\n", LINES, "priority"),
            ("", "R:x\nF:usr\n", "before what it describes"),
            ("", "M:0:0:700\nF:usr\n", "before what it describes"),
            ("", "F:usr\na:0:0:600\nR:x\n", "before what it describes"),
            (
                "",
                "F:usr\nR:x\nF:usr/lib\nZ:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
                "before what it describes",
            ),
        ] {
            let reason = parse(recorded(fields, lines).as_bytes())
                .err()
                .unwrap_or_else(|| panic!("{fields:?} {lines:?} is refused"));
            assert!(reason.contains(why), "{reason}");
            assert!(reason.contains("\"aa\""), "it names the record: {reason}");
        }
    }

    #[test]
    fn a_database_whose_last_record_apk_would_drop_is_refused() {
        // apk drops the record whose last line ends the text without a line
        // feed, so an increment carrying the rest would lose its package.
        let whole = recorded("", LINES);
        assert_eq!(parse(whole.as_bytes()).map(|read| read.len()), Ok(1));
        let reason = parse(whole.trim_end().as_bytes())
            .err()
            .expect("the cut database is refused");
        assert!(reason.contains("without a line feed"), "{reason}");
    }

    #[test]
    fn a_script_name_past_the_header_field_is_carried_whole() {
        // `apk` looks a script up by exactly the name it is archived under, so a
        // truncated one is a script the finished root holds and cannot run.
        let long = "a".repeat(60);
        let mut database = Database::default();
        database.add(
            record(&info(&long, "1.0.0-r0", ""))
                .with_scripts(vec![(ScriptKind::PostInstall, b"#!/bin/sh\n".to_vec())]),
        );
        let archive = database.scripts().expect("the archive is written");
        let mut reader = crate::provision::tar::TarReader::in_memory(&archive[..]);
        let entry = reader
            .next_entry()
            .expect("the archive parses")
            .expect("the script is there");
        let name = format!("{long}-1.0.0-r0.X1{}.post-install", "0".repeat(40));
        // Past the 100 bytes a ustar header's name field holds.
        assert!(name.len() > 100);
        assert_eq!(entry.path(), name.as_bytes());
        let mut body = vec![0; 16];
        let read = reader.read_data(&mut body).expect("the body reads");
        assert_eq!(&body[..read], b"#!/bin/sh\n");
        assert!(reader.next_entry().expect("the archive parses").is_none());
    }

    #[test]
    fn a_script_is_archived_under_the_name_apk_looks_it_up_by() {
        let mut database = Database::default();
        let at = database.add(
            record(&info("busybox", "1.37.0-r30", "")).with_scripts(vec![
                (ScriptKind::PostInstall, b"#!/bin/sh\nexit 0\n".to_vec()),
                (ScriptKind::Trigger, b"#!/bin/sh\n".to_vec()),
            ]),
        );
        let _ = at;
        let archive = database.scripts().expect("the archive is written");

        // Read back through this crate's own tar reader, which is the reader
        // apk's is symmetric with.
        let mut reader = crate::provision::tar::TarReader::in_memory(&archive[..]);
        let mut names = Vec::new();
        while let Some(entry) = reader.next_entry().expect("the archive parses") {
            assert_eq!(entry.mode(), 0o755, "a script is executable");
            names.push(String::from_utf8(entry.path().to_vec()).expect("the name is text"));
        }
        assert_eq!(
            names,
            [
                format!("busybox-1.37.0-r30.X1{}.post-install", "0".repeat(40)),
                format!("busybox-1.37.0-r30.X1{}.trigger", "0".repeat(40)),
            ],
        );
    }

    /// Two packages, the second claiming a path the first laid down.
    fn contest(earlier: &str, later: &str) -> Claim {
        let mut database = Database::default();
        let first = database.add(record(&info("first", "1-r0", earlier)));
        let second = database.add(record(&info("second", "2-r0", later)));
        assert_eq!(
            database.claim(first, b"usr/bin/tool", Shape::File),
            Claim::Free
        );
        database.claim(second, b"usr/bin/tool", Shape::File)
    }

    #[test]
    fn two_packages_shipping_one_path_are_settled_by_what_they_replace() {
        // The later package names the earlier: it takes the file.
        assert_eq!(contest("", "replaces = first\n"), Claim::Replaces);
        // The earlier names the later: it keeps it.
        assert_eq!(contest("replaces = second\n", ""), Claim::Kept);
        // Both name each other at the same priority: the later takes it, which
        // is how a package split in two hands its files over.
        assert_eq!(
            contest("replaces = second\n", "replaces = first\n"),
            Claim::Replaces,
        );
        // The earlier's claim is stronger.
        assert_eq!(
            contest(
                "replaces = second\nreplaces_priority = 1000\n",
                "replaces = first\n",
            ),
            Claim::Kept,
        );
        // A version the replaces entry does not accept is no claim at all.
        assert_eq!(
            contest("", "replaces = first<1-r0\n"),
            Claim::Contested {
                owner: "first".to_string()
            },
        );
    }

    #[test]
    fn two_packages_of_one_source_may_share_a_path_without_saying_so() {
        assert_eq!(
            contest("origin = shared\n", "origin = shared\n"),
            Claim::Replaces,
        );
        // The source is asked first, as apk asks it: the later package takes
        // the file even where the earlier names it more strongly, which would
        // otherwise keep the file with the earlier.
        assert_eq!(
            contest(
                "origin = shared\nreplaces = second\nreplaces_priority = 1000\n",
                "origin = shared\n",
            ),
            Claim::Replaces,
        );
        // And without a shared source the same `replaces` keeps it.
        assert_eq!(
            contest(
                "origin = one\nreplaces = second\nreplaces_priority = 1000\n",
                "origin = other\n",
            ),
            Claim::Kept,
        );
    }

    #[test]
    fn two_unrelated_packages_shipping_one_path_are_contested() {
        assert_eq!(
            contest("", ""),
            Claim::Contested {
                owner: "first".to_string()
            },
        );
    }

    #[test]
    fn one_package_shipping_a_path_twice_is_not_a_contest() {
        // tar permits it, and the extraction's rule is that the later entry is
        // the file that survives.
        let mut database = Database::default();
        let only = database.add(record(&info("a", "1-r0", "")));
        assert_eq!(
            database.claim(only, b"usr/bin/tool", Shape::File),
            Claim::Free
        );
        assert_eq!(
            database.claim(only, b"usr/bin/tool", Shape::Link),
            Claim::Again
        );
    }

    /// The claim the second of two packages makes on one path, the first
    /// having laid it down as `first` and the second laying it as `second`.
    fn kinds(first: Shape, second: Shape, earlier: &str, later: &str) -> Claim {
        let mut database = Database::default();
        let one = database.add(record(&info("first", "1-r0", earlier)));
        let two = database.add(record(&info("second", "2-r0", later)));
        assert_eq!(database.claim(one, b"usr/lib/thing", first), Claim::Free);
        database.claim(two, b"usr/lib/thing", second)
    }

    #[test]
    fn a_directory_and_an_entry_that_is_not_one_never_share_a_path() {
        // Whichever is laid down first, and whatever `replaces` says: apk
        // cannot lay the second down either.
        for replaces in ["", "replaces = first\n"] {
            for other in [Shape::File, Shape::Link] {
                assert_eq!(
                    kinds(Shape::Directory, other, "", replaces),
                    Claim::Unlike {
                        owner: "first".to_string(),
                        directory: "first".to_string(),
                    },
                    "{other:?} over a directory, {replaces:?}",
                );
            }
            assert_eq!(
                kinds(Shape::File, Shape::Directory, "", replaces),
                Claim::Unlike {
                    owner: "first".to_string(),
                    directory: "second".to_string(),
                },
                "a directory over a file, {replaces:?}",
            );
        }
    }

    #[test]
    fn a_directory_over_a_link_is_the_tree_s_to_settle() {
        assert_eq!(
            kinds(Shape::Link, Shape::Directory, "", ""),
            Claim::Through {
                owner: "first".to_string()
            },
        );
    }

    #[test]
    fn directories_share_a_path_and_a_file_beside_them_is_still_contested() {
        assert_eq!(
            kinds(Shape::Directory, Shape::Directory, "", ""),
            Claim::Shared
        );
        assert_eq!(
            kinds(Shape::File, Shape::Link, "", ""),
            Claim::Contested {
                owner: "first".to_string()
            },
        );
    }

    #[test]
    fn a_directory_s_owner_and_mode_are_the_highest_ranked_package_s() {
        // apk 3.0.9, the packages of one transaction, in whichever order it
        // installs them: the highest `replaces_priority`, then the name that
        // sorts first as bytes.
        let described_by = |packages: &[(&'static str, &str)]| {
            let mut database = Database::default();
            let mut last = None;
            for (name, extra) in packages {
                let at = database.add(record(&info(name, "1.0-r0", extra)));
                match database.claim(at, b"srv/shared", Shape::Directory) {
                    Claim::Free => last = Some(*name),
                    Claim::Shared => {}
                    other => panic!("{name}: {other:?}"),
                }
                // Describing it again is the package's to do, or not, as it was.
                let again = database.claim(at, b"srv/shared", Shape::Directory);
                assert_eq!(again == Claim::Free, last == Some(*name), "{name}");
            }
            last.expect("some package describes it")
        };
        let priority = "replaces_priority = 5\n";
        for (want, packages) in [
            ("aa", &[("aa", ""), ("bb", "")][..]),
            ("aa", &[("bb", ""), ("aa", "")]),
            ("bb", &[("aa", ""), ("bb", priority)]),
            ("bb", &[("bb", priority), ("aa", "")]),
            ("bb", &[("cc", priority), ("aa", ""), ("bb", priority)]),
            ("a", &[("a-b", ""), ("a", ""), ("a0", "")]),
            ("a-b", &[("a0", ""), ("a-b", "")]),
            ("a0", &[("ab", ""), ("a0", "")]),
            // `replaces` has no say, and nor has a shared source.
            ("aa", &[("aa", ""), ("bb", "replaces = aa\n")]),
            ("aa", &[("aa", "origin = s\n"), ("bb", "origin = s\n")]),
        ] {
            assert_eq!(described_by(packages), want, "{packages:?}");
        }

        // A base's is the tree's to answer for, whatever its record states.
        let mut merged = Database::carrying(Carried {
            records: carried(&recorded("", "F:srv/shared\nM:0:0:700\n")),
            ..Carried::default()
        });
        let at = merged.add(record(&info("bb", "1.0-r0", "")));
        assert_eq!(
            merged.claim(at, b"srv/shared", Shape::Directory),
            Claim::Free
        );
    }

    #[test]
    fn one_package_shipping_a_path_as_a_directory_and_a_file_is_refused() {
        let mut database = Database::default();
        let only = database.add(record(&info("a", "1-r0", "")));
        assert_eq!(
            database.claim(only, b"usr/lib/thing", Shape::File),
            Claim::Free
        );
        assert_eq!(
            database.claim(only, b"usr/lib/thing", Shape::Directory),
            Claim::Unlike {
                owner: "a".to_string(),
                directory: "a".to_string(),
            },
        );
    }
}
