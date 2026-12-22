//! A closure laid into the staging tree ([`lay_down`]): each package's file
//! tree extracted from the cache entry the plan was held to, and the installed
//! database written beside it, with what a package claims of a path settled
//! against the packages laid before it and the base beneath.

use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::Seek as _;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use ferrotape::{Entry, EntryKind};
use rustix::fs::{FileType, Stat};

use super::super::error::ProvisionError;
use super::super::extract::{Cancelled, Extraction, Placement};
use super::super::identity::Ownership;
use super::super::overlay::{AncestorLink, Merged, merged_lookup};
use super::super::rooted::Rooted;
use super::super::stated::StatedOwner;
use super::super::tar::TarReader;
use super::super::{cache, digest};
use super::archive::{Acquired, read_acquired};
use super::bootstrap::{Declared, Laid, ScriptSubject};
use super::error::AlpineError;
use super::event::{AlpineEvent, AlpineObserver};
#[cfg(test)]
use super::fixtures;
use super::installed::{Carried, Claim, Database, Shape};
use super::{apk, installed, sign};
use crate::path::{LeadingSlash, tree_components};

/// The mode a bootstrapped rootfs's own root directory takes.
///
/// Alpine's packages ship no entry for the root, so nothing in the closure
/// states it; `0755` is what `alpine-baselayout` gives every top-level directory
/// and what the published minirootfs unpacks to. Stating it keeps the published
/// directory independent of the caller's umask.
const ROOTFS_ROOT_MODE: u32 = 0o755;

/// Lays every package's file tree into the staging tree, building the installed
/// database as it goes.
///
/// One pass per package, in `order`. Each package's cache entry is opened again
/// here and read through [`read_acquired`] again, as the cache pass read it: its
/// control identity against the plan's, its name, version and architecture, and
/// `datahash` over its file tree. The file tree is then decoded from that same
/// descriptor, so what is laid down is what that check read, whatever the
/// cache's name held in between, and the record, the scripts and the triggers
/// are that read's too. One package's descriptor is open at a time; `acquired`
/// is what the cache pass found, which says which entry to open and what it
/// must be. The check costs a second digest of each file before it is
/// decoded, which a file the cache pass has just read serves from memory.
///
/// `architecture` is the one the bootstrap targets, which a package is held to
/// as it was in the cache.
///
/// `over` is the base a layered build's staging tree is an overlay upper over,
/// which the extraction places every entry through ([`Extraction::over`]), so a
/// link the base holds is never hidden by a directory of the increment's. It
/// comes with the identity map the staging tree is owned through, which a
/// directory carried up from the base is given the base's ownership through.
/// The database records each path as the package spells it, as `apk` does.
///
/// Every entry is laid down as the calling user, whom the root's identity map
/// presents as root, and the database records root as each one's owner. An
/// entry whose package states another owner is returned among its subject's
/// [`declared`](ScriptSubject::declared), with the device and inode it was laid
/// down as, for the configure wave to give it that owner once the package's
/// pre-install has run.
///
/// A directory several packages ship has the mode and the owner one of them
/// states ([`Database::claim`]), and one the base holds keeps the base's, since
/// `apk add` leaves a directory a root already holds as it finds it. Each
/// package's record states what the package does, whichever the directory has,
/// so an owner a package states for a directory it does not describe is returned
/// among its subject's declarations as well, with nothing laid down to give it.
pub(super) fn lay_down(
    staging: &Path,
    over: Option<(&Path, Ownership)>,
    carried: Carried,
    acquired: &[Acquired],
    architecture: &str,
    order: &[usize],
    observer: &mut dyn AlpineObserver,
) -> Result<(Database, Vec<ScriptSubject<'static>>), ProvisionError> {
    let (over, ownership) = over.unzip();
    let below = over
        .map(|base| Rooted::open(base).map_err(ProvisionError::at("opening the base", base)))
        .transpose()?;
    let mut extraction = Extraction::new(staging)?
        .root_mode(ROOTFS_ROOT_MODE)
        .over(over)?
        .owned_through(ownership.unwrap_or_default());
    let mut database = Database::carrying(carried);
    let mut subjects = Vec::with_capacity(order.len());
    // The entries that state an owner other than root, by path: the last entry
    // written at a path is the one on disk, so it is the one whose owner holds,
    // and an entry stating root clears an earlier one's.
    let mut stated: HashMap<Vec<u8>, Declared> = HashMap::new();
    // The directories a package states an owner for and another describes.
    let mut unapplied: Vec<Declared> = Vec::new();
    let tree = Rooted::open(staging).map_err(ProvisionError::at("opening", staging))?;
    let beneath = Beneath {
        upper: &tree,
        base: below.as_ref(),
    };

    for at in order {
        // A package boundary again. A whole root's staging tree is removed when
        // this returns an error, and an increment's upper, which its caller may
        // keep, has its directories settled as the extraction is dropped.
        if observer.cancelled() {
            return Err(ProvisionError::Cancelled);
        }
        let found = &acquired[*at];
        let (held, mut file) = cache::open_own_entry(&found.path)
            .map_err(AlpineError::at("reading a package", &found.path))
            .and_then(|file| read_acquired(file, &found.path, &found.planned, architecture))
            .map_err(ProvisionError::from)?;
        observer.progress(AlpineEvent::Extracting {
            package: &held.package.info.name,
        });

        let record = installed::Record::open(
            &held.package.info,
            // The plan's rather than `.PKGINFO`'s, since a package built for
            // every architecture says `noarch` where the index — and so the
            // record apk writes — says the repository's.
            &held.planned.architecture,
            held.size,
            held.package.control_identity.clone(),
            held.package.control_identity_hex.clone(),
        )
        .with_scripts(held.package.scripts.clone());
        let at = database.add(record);

        // Rewound rather than reopened: the check left this descriptor at the
        // end of the file it authenticated.
        file.seek(std::io::SeekFrom::Start(held.package.data_at))
            .map_err(ProvisionError::at("reading the package", &held.path))?;
        let mut archive = TarReader::new(apk::data_reader(&mut file), &held.path);
        lay_package(
            &mut extraction,
            &tree,
            &mut database,
            at,
            &mut archive,
            beneath,
            &mut |entry, path, placement| {
                let declared = stated_owner(at, entry, &path);
                if placement != Placement::Write {
                    unapplied.extend(declared);
                    return;
                }
                let superseded = match declared {
                    Some(declared) => stated.insert(path, declared),
                    None => stated.remove(&path),
                };
                // A directory an earlier package described until this one did:
                // its record still holds it, and states the owner it stated.
                unapplied
                    .extend(superseded.filter(|earlier| earlier.directory && earlier.record != at));
            },
            &mut || observer.cancelled(),
        )?;

        subjects.push(ScriptSubject {
            name: held.package.info.name.clone(),
            version: held.package.info.version.clone(),
            scripts: held
                .package
                .scripts
                .iter()
                .map(|(kind, body)| (*kind, Cow::Owned(body.clone())))
                .collect(),
            triggers: held
                .package
                .info
                .triggers
                .iter()
                .cloned()
                .map(Cow::Owned)
                .collect(),
            declared: Vec::new(),
        });
    }

    // Each entry's device and inode as it was laid down, read through the same
    // in-root resolution the extraction placed it by. They are what the
    // configure wave tells the entry apart from a replacement by. Read before
    // the directories are given their modes, one of which may deny its owner
    // the way to what is in it.
    let mut stated: Vec<Declared> = stated.into_values().collect();
    stated.sort_by(|a, b| a.path.cmp(&b.path));
    for mut declared in stated {
        let relative = Path::new(OsStr::from_bytes(&declared.path));
        let Some(stat) = tree
            .stat(relative)
            .map_err(ProvisionError::at("inspecting", tree.path(relative)))?
        else {
            continue;
        };
        declared.laid = Some(Laid::of(&stat));
        // A subject was pushed for every record added, in the same pass, so a
        // record's number is its subject's place.
        subjects[declared.record].declared.push(declared);
    }
    for declared in unapplied {
        subjects[declared.record].declared.push(declared);
    }

    extraction.finalize()?;
    Ok((database, subjects))
}

/// The directory whose contents apk protects: a package's file never replaces
/// one there that no package owns, such as a setting an administrator wrote.
///
/// It is the default apk 3.0.11 was measured to have. A root can name others,
/// and except some of these, in `/etc/apk/protected_paths.d`, which is not read
/// here.
const PROTECTED: &[u8] = b"etc";

/// What apk adds to the name of a package's entry it writes beside the one it
/// keeps.
const APK_NEW: &[u8] = b".apk-new";

/// A layered build's base, as the packages of an increment find it. A whole
/// root has none, and finds nothing.
#[derive(Clone, Copy)]
struct Beneath<'a> {
    /// The upper the packages are laid into, which decides what of the base the
    /// merged view shows.
    upper: &'a Rooted,
    /// The base.
    base: Option<&'a Rooted>,
}

impl Beneath<'_> {
    /// What the base holds at `path` that the merged view of it and the upper
    /// shows.
    fn shown(&self, path: &[u8]) -> Result<Option<(&Rooted, Stat)>, ProvisionError> {
        let Some(base) = self.base else {
            return Ok(None);
        };
        let relative = Path::new(OsStr::from_bytes(path));
        let inspecting = ProvisionError::at("inspecting", base.path(relative));
        let layers = [self.upper, base];
        let held =
            merged_lookup(&layers, relative, AncestorLink::PassesDown).and_then(
                |shown| match shown {
                    Merged::Entry { .. } => base.stat(relative),
                    _ => Ok(None),
                },
            );
        Ok(held.map_err(inspecting)?.map(|stat| (base, stat)))
    }

    /// Whether the base holds a directory at `path` that the merged view shows,
    /// on its own or beneath one the upper holds: a directory carried up, to
    /// hold what an earlier entry wrote in it, is the base's all the same.
    fn holds_directory(&self, path: &[u8]) -> Result<bool, ProvisionError> {
        Ok(self
            .shown(path)?
            .is_some_and(|(_, stat)| file_type(&stat).is_dir()))
    }

    /// Where `entry` goes, which no package holds the `path` of, where the base
    /// holds something there all the same.
    ///
    /// Beneath [`PROTECTED`] what the base holds stays. The entry is written
    /// beside it under apk's `.apk-new` suffix, or not at all where the two are
    /// one file's content or one link's target, whatever the mode of either.
    /// Anywhere else the entry replaces it. `digest` is the SHA-1 the package
    /// states for the entry.
    fn placement(
        &self,
        entry: &Entry,
        path: &[u8],
        digest: Option<[u8; 20]>,
    ) -> Result<Placement, ProvisionError> {
        let protected = path
            .strip_prefix(PROTECTED)
            .is_some_and(|rest| rest.starts_with(b"/"));
        if !protected {
            return Ok(Placement::Write);
        }
        let Some((base, stat)) = self.shown(path)? else {
            return Ok(Placement::Write);
        };
        let relative = Path::new(OsStr::from_bytes(path));
        // Read only where the sizes agree, so what is held is what the package's
        // own file takes.
        let held = match (entry.kind(), file_type(&stat)) {
            (EntryKind::File, FileType::RegularFile)
                if u64::try_from(stat.st_size) == Ok(entry.size()) =>
            {
                base.read(relative, entry.size()).map(Some)
            }
            (EntryKind::Symlink, FileType::Symlink) => base.link_target(relative),
            _ => Ok(None),
        };
        let held = match held {
            Ok(held) => held,
            // Another id's file, which a range-mapped base can hold and only
            // that id may read: not known to be the same.
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => None,
            Err(err) => return Err(ProvisionError::at("reading", base.path(relative))(err)),
        };
        let same = held.is_some_and(|held| digest == Some(sign::sha1(&held)));
        Ok(match same {
            true => Placement::Skip,
            false => Placement::Beside(APK_NEW),
        })
    }
}

/// The type of the entry `stat` is of.
fn file_type(stat: &Stat) -> FileType {
    FileType::from_raw_mode(stat.st_mode)
}

/// The owner `entry` states, where it is anyone but root, as a [`Declared`]
/// for the record numbered `at`, not yet read as it was laid down.
fn stated_owner(at: usize, entry: &Entry, path: &[u8]) -> Option<Declared> {
    Some(Declared {
        record: at,
        path: path.to_vec(),
        directory: entry.kind() == EntryKind::Directory,
        owner: StatedOwner::of(entry)?,
        laid: None,
    })
}

/// Lays one package's file tree into `tree` through the collision policy,
/// recording each entry against the package numbered `at`.
///
/// `laid` hears each entry the record of it took, with its root-relative path
/// and where the extraction writes it. A directory the record holds and another
/// package describes, or the base holds, is left as it is. Anything else no
/// package holds goes where [`Beneath::placement`] says. `cancelled` is asked
/// as [`Extraction::extract`] asks it.
///
/// A directory laid where an earlier package's link is
/// ([`Claim::Through`]) is the one claim the record cannot settle alone,
/// because whether the link resolves to a directory is a fact about the tree.
/// The extraction keeps a link that does and replaces one that does not, so
/// once the package is laid down a path that holds a real directory where a
/// link was is a link replaced, and refused as `apk` refuses it. Asking the
/// tree afterwards rather than resolving the link here keeps that rule in one
/// place, the extraction's.
///
/// The extraction and the tree it writes come apart, as do the database and the
/// package's number in it, so this takes one argument more than the lint allows
/// rather than a bundle gathered for this call alone.
#[expect(clippy::too_many_arguments)]
fn lay_package<R: std::io::Read>(
    extraction: &mut Extraction,
    tree: &Rooted,
    database: &mut Database,
    at: usize,
    archive: &mut TarReader<R>,
    beneath: Beneath<'_>,
    laid: &mut dyn FnMut(&Entry, Vec<u8>, Placement),
    cancelled: &mut Cancelled<'_>,
) -> Result<(), ProvisionError> {
    let mut through = Vec::new();
    extraction.extract(
        archive,
        &mut |entry, components| {
            let recorded = record_entry(database, at, entry, components, &mut through)?;
            let path = components.join(&b'/');
            let placement = match recorded {
                Recorded::Kept => return Ok(Placement::Skip),
                Recorded::Shared => Placement::Skip,
                Recorded::Replaced => Placement::Write,
                Recorded::Taken { .. } if entry.kind() == EntryKind::Directory => {
                    match beneath.holds_directory(&path)? {
                        true => Placement::Skip,
                        false => Placement::Write,
                    }
                }
                Recorded::Taken { digest } => beneath.placement(entry, &path, digest)?,
            };
            laid(entry, path, placement);
            Ok(placement)
        },
        cancelled,
    )?;
    for (path, owner) in through {
        let relative = Path::new(OsStr::from_bytes(&path));
        let stat = tree
            .stat(relative)
            .map_err(ProvisionError::at("inspecting", tree.path(relative)))?;
        if stat.is_some_and(|stat| file_type(&stat).is_dir()) {
            let claimant = database.record(at).name.clone();
            return Err(ProvisionError::from(AlpineError::Collision {
                owner,
                directory: Some(claimant.clone()),
                claimant,
                path: String::from_utf8_lossy(&path).into_owned(),
            }));
        }
    }
    Ok(())
}

/// What became of an entry the collision policy was asked about.
#[derive(Debug, PartialEq, Eq)]
enum Recorded {
    /// The record took it, and no package held it: lay it down, unless the base
    /// holds something there that no package does.
    Taken {
        /// The SHA-1 recorded for it, where one was.
        digest: Option<[u8; 20]>,
    },
    /// The record took it from a package that held it: lay it down.
    Replaced,
    /// The record took a directory that another package describes.
    Shared,
    /// The earlier package keeps the path, and the record does not hold it.
    Kept,
}

/// Records one archive entry against the package laying it down, and decides
/// whether it may.
///
/// A kept claim skips the entry rather than failing it: returning an error would
/// abandon the package, and what the policy says is that *this file* stays as the
/// earlier package left it. The extractor is told so through
/// [`Placement::Skip`], which is the only way to say it — the record and the tree
/// have to agree, and a
/// record saying the earlier package still owns the path while the later
/// package's bytes sat on disk would leave the finished root disagreeing with its
/// own `Z:` digest.
///
/// A contested claim is a collision, returned before the entry is written, so
/// the extraction stops at the entry boundary and nothing of it reaches the
/// tree. A directory over an earlier package's link is pushed onto `through`,
/// with the package that laid the link, for [`lay_package`] to settle against
/// the tree.
///
/// A path holding a newline is refused the same way. The database is read a
/// line at a time, so such a path would be recorded as more lines than one,
/// and what the archive spelled after the newline would be read back as fields
/// of the record, or as a record of its own: a package the root does not hold,
/// at a version the archive chose.
fn record_entry(
    database: &mut Database,
    at: usize,
    entry: &Entry,
    components: &[Vec<u8>],
    through: &mut Vec<(Vec<u8>, String)>,
) -> Result<Recorded, ProvisionError> {
    let path = components.join(&b'/');
    if path.contains(&b'\n') {
        return Err(ProvisionError::EntryRefused {
            path: PathBuf::from(OsStr::from_bytes(&path)),
            reason: "holds a newline, which the installed database cannot record".to_string(),
        });
    }
    // Read on every entry, whatever its kind, though only a file's and a
    // link's is recorded: a package whose record is garbled anywhere is one
    // apk wrote no such record into.
    let mut checksum = stated_checksum(entry)?;
    // apk 3 refuses a regular file whose package states no checksum for it,
    // as a format it calls obsolete, and marks the package broken: 3.0.6 and
    // 3.0.11 were measured to, an empty file included. A symbolic link stating
    // none it lays down with no `Z:` line, and a hard link takes its target's.
    if checksum.is_none() && entry.kind() == EntryKind::File {
        return Err(ProvisionError::EntryRefused {
            path: PathBuf::from(OsStr::from_bytes(&path)),
            reason: "its package states no apk file checksum for it, a format apk refuses as \
                     obsolete"
                .to_string(),
        });
    }
    // A hard link's content is its target's, and apk records the target's digest
    // for it, whether or not the archive states one for the link.
    // A target the extraction will refuse is no file of the record's.
    if checksum.is_none()
        && entry.kind() == EntryKind::HardLink
        && let Ok(target) = tree_components(entry.link_target(), LeadingSlash::Refused)
    {
        checksum = database.record(at).digest(&target.join(&b'/'));
    }
    // Root, which is what the extraction leaves every entry owned by. An entry
    // whose package states another owner is given it, and the record told so,
    // in the configure wave.
    let (uid, gid) = (0, 0);
    let shape = match entry.kind() {
        EntryKind::Directory => Shape::Directory,
        EntryKind::Symlink => Shape::Link,
        _ => Shape::File,
    };
    let collision = |database: &mut Database, owner, directory| {
        ProvisionError::from(AlpineError::Collision {
            owner,
            claimant: database.record(at).name.clone(),
            path: String::from_utf8_lossy(&path).into_owned(),
            directory,
        })
    };

    let mut recorded = Recorded::Taken { digest: checksum };
    match database.claim(at, &path, shape) {
        Claim::Free => {}
        Claim::Replaces => recorded = Recorded::Replaced,
        Claim::Shared => recorded = Recorded::Shared,
        Claim::Kept => return Ok(Recorded::Kept),
        Claim::Through { owner } => through.push((path.clone(), owner)),
        Claim::Contested { owner } => return Err(collision(database, owner, None)),
        Claim::Unlike { owner, directory } => {
            return Err(collision(database, owner, Some(directory)));
        }
    }

    match shape {
        // Directories are shared by construction — every package ships the
        // ones it writes into — so every package that ships one records it.
        Shape::Directory => database.record(at).directory(&path, uid, gid, entry.mode()),
        Shape::Link | Shape::File => {
            database
                .record(at)
                .file(&path, uid, gid, entry.mode(), checksum);
        }
    }
    Ok(recorded)
}

/// The SHA-1 an `APK-TOOLS.checksum.SHA1` pax record states for `entry`, where
/// it carries one.
///
/// apk writes the record for every file and symbolic link of a package's data
/// segment -- over the contents of a file, over the target of a link -- and it
/// is what an installed-database record carries as its `Z:` field, so it is
/// read here rather than by digesting a tree just written. The record reaches
/// the layer as the archive spells it, a vendor's keyword the tar reader passes
/// through. A value that is not a SHA-1 in lowercase hex refuses the entry: the
/// record is the package's own statement of what the file holds, and a
/// database written from a garbled one would disagree with the file.
fn stated_checksum(entry: &Entry) -> Result<Option<[u8; 20]>, ProvisionError> {
    let Some(value) = entry.pax_records().get(b"APK-TOOLS.checksum.SHA1") else {
        return Ok(None);
    };
    digest::unhex(value)
        .map(Some)
        .ok_or_else(|| ProvisionError::EntryRefused {
            path: PathBuf::from(OsStr::from_bytes(entry.path())),
            reason: "its apk file checksum record is not a SHA-1 in lowercase hex".to_string(),
        })
}

#[cfg(test)]
mod tests;
