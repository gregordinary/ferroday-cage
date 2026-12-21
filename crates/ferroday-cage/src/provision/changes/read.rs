//! Reading what an upper changed ([`ChangeSet::read`]): a walk of the upper in
//! step with its lowers, each entry held to what the lowers alone show at its
//! name.

use std::ffi::{CStr, CString, OsStr};
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use rustix::fs::{self, AtFlags, FileType, OFlags, Stat};
use rustix::io::Errno;

use super::super::containment;
use super::super::error::ProvisionError;
use super::super::overlay::{self, misread_record};
use super::super::walk::{by_path, read_names};
use super::super::xattr::{self, Holder};
use super::entry::{climb, held_to, open_dir};
use super::reference;
use super::{Change, ChangeSet, Differs, UpperEntry, file_type};
use crate::mechanism::bounds::{LINK_BUF, NAME_MAX};
use crate::mechanism::frame;
use crate::{Overlay, OverlayLayer};

impl ChangeSet {
    /// Reads what `overlay`'s upper changed against its lowers.
    ///
    /// The overlay names at least one lower and an upper, as one a sandbox
    /// mounts does; one that names neither is refused with
    /// [`ProvisionError::OverlayLayerMissing`]. Every layer must be a directory
    /// the caller can open.
    ///
    /// # Errors
    ///
    /// [`ProvisionError::OverlayLayerMissing`] for a layer the overlay does not
    /// name, [`ProvisionError::EntryRefused`] for a layer holding a record the
    /// reader would read otherwise than the kernel, and
    /// [`ProvisionError::Io`] for a layer or an entry the walk could not read
    /// where it had to.
    pub fn read(overlay: &Overlay) -> Result<ChangeSet, ProvisionError> {
        let upper = overlay
            .get_upper()
            .ok_or(ProvisionError::OverlayLayerMissing {
                layer: OverlayLayer::Upper,
            })?;
        if overlay.get_lowers().is_empty() {
            return Err(ProvisionError::OverlayLayerMissing {
                layer: OverlayLayer::Lower,
            });
        }
        let upper_fd = open_layer(upper)?;
        let born = birth_time(upper_fd.as_fd()).map_err(ProvisionError::at("reading", upper))?;
        // A fork's upper was created when it was forked, after the run its
        // changes are of began, and records when that was. A recorded time
        // later than the upper's own birth is no truer than the birth.
        let born = match reference::recorded(upper_fd.as_fd()) {
            Ok(None) => born,
            Ok(Some(recorded)) => recorded.map(|at| born.map_or(at, |born| at.min(born))),
            Err(Errno::INVAL) => {
                return Err(ProvisionError::EntryRefused {
                    path: upper.to_path_buf(),
                    reason: "the reference time recorded on it is not one a fork writes"
                        .to_string(),
                });
            }
            Err(errno) => return Err(ProvisionError::io("reading", upper, errno.into())),
        };
        // The lowers in the order the kernel consults them: the last stacked
        // first, the base last.
        let lower_fds = overlay
            .get_lowers()
            .iter()
            .rev()
            .enumerate()
            .map(|(index, lower)| {
                open_layer(lower).map(|fd| Lower {
                    fd,
                    layer: lower,
                    index,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut reader = Reader {
            changes: Vec::new(),
        };
        reader.walk(upper_fd, lower_fds)?;
        Ok(ChangeSet {
            upper: upper.to_path_buf(),
            lowers: overlay.get_lowers().to_vec(),
            changes: reader.changes,
            born,
        })
    }
}

/// The longest path, in bytes, the reader lists an entry of the upper at: twice
/// the longest the kernel takes in one call.
///
/// A change set holds each change's path, and a nest of directories holds a
/// path at each level as long as its depth, so the paths of a nest together
/// grow with the square of its depth: a run that nests ten thousand
/// directories in under a second would cost the reader hundreds of megabytes,
/// and twenty thousand nearly a gigabyte. A directory whose entries could lie
/// beyond the bound is listed as not readable whole, and not descended into,
/// so one entry costs the reader at most this however deep it lies, and a
/// path past `PATH_MAX` is still listed and applied. An apply walks each
/// change's path from the target's top as it writes it, which the bound holds
/// too: the deepest nest the reader lists, about four thousand levels, applies
/// in about a second.
pub(super) const MAX_CHANGE_PATH: usize = 8 * 1024;

/// One lower layer the walk descends: a directory of it, the layer's path,
/// which names it in a failure, and the layer's place among the lowers, in the
/// order the kernel consults them.
struct Lower<'a> {
    fd: OwnedFd,
    layer: &'a Path,
    index: usize,
}

/// One directory of the upper the walk is inside.
struct Level<'a> {
    /// The directories the walk reads the level through, while it is in the
    /// level itself. The walk lets go of them while it is beneath the level,
    /// and opens them again on its way back up, so it holds the descriptors of
    /// one level rather than one a level from the top.
    held: Option<Dirs<'a>>,
    /// The upper's directory's device and inode, which the walk holds the
    /// directory it opens again to.
    upper_id: (u64, u64),
    /// Each lower's directory, by its layer's place among the lowers, with its
    /// device and inode.
    lower_ids: Vec<(usize, (u64, u64))>,
    /// The path, relative to the top of the overlay.
    path: PathBuf,
    /// Whether the merged view shows nothing of the lowers here: the upper's
    /// directory, or one above it, is opaque.
    opaque: bool,
    /// The names still to visit, sorted.
    items: std::vec::IntoIter<Item>,
}

/// The directories of one level of the walk.
struct Dirs<'a> {
    /// The upper's directory.
    upper: OwnedFd,
    /// The lowers' directories at the same path, in the order the kernel
    /// consults them, as the lowers alone show the path: each lower holding a
    /// directory there that no lower above it hides.
    lowers: Vec<Lower<'a>>,
}

impl<'a> Level<'a> {
    /// The directories of the level the walk is in.
    fn dirs(&self) -> &Dirs<'a> {
        self.held
            .as_ref()
            .expect("the walk holds the directories of the level it is in")
    }

    /// Opens again the directories of this level, which the walk let go of
    /// while it was beneath it, on its way back up from `below`, the level it
    /// descended into from here: the upper's by climbing from `below`'s, and
    /// each lower's from the top of its layer, `tops` holding each layer's,
    /// since a level below need not hold every layer this one does. Each is
    /// held to the directory the level first opened.
    fn reopen(&mut self, below: &Dirs<'a>, tops: &[Lower<'a>]) -> Result<(), ProvisionError> {
        let upper = climb(below.upper.as_fd(), self.upper_id, OFlags::RDONLY)
            .map_err(ProvisionError::at("reading", &self.path))?;
        let mut lowers = Vec::with_capacity(self.lower_ids.len());
        for &(index, id) in &self.lower_ids {
            let top = &tops[index];
            let fd = open_dir(top.fd.as_fd(), &self.path, OFlags::RDONLY)
                .map_err(io::Error::from)
                .and_then(|fd| held_to(fd, id))
                .map_err(ProvisionError::at("reading", top.layer.join(&self.path)))?;
            lowers.push(Lower {
                fd,
                layer: top.layer,
                index,
            });
        }
        self.held = Some(Dirs { upper, lowers });
        Ok(())
    }
}

/// One name a directory of the walk holds.
enum Item {
    /// A name the upper holds.
    Upper(CString),
    /// A name only the lowers hold, beneath an opaque directory of the upper,
    /// where the merged view no longer shows it.
    Hidden(CString, FileType),
}

impl Item {
    fn name(&self) -> &CStr {
        match self {
            Item::Upper(name) | Item::Hidden(name, _) => name,
        }
    }
}

/// What the lowers alone show at a name, and the layer holding it.
struct Before {
    /// The entry's own `stat`.
    stat: Stat,
    /// Its index among the level's lowers.
    at: usize,
}

/// The state one read carries.
struct Reader {
    changes: Vec<Change>,
}

impl Reader {
    /// Walks the upper from its top, `upper`, against the lowers' tops,
    /// `tops`.
    ///
    /// The walk carries its own stack rather than recursing, and holds the
    /// directories of the level it is in and not those above it, which it
    /// climbs back to ([`Level::reopen`]). A deep upper costs heap rather than
    /// call frames or descriptors, and the heap each entry costs is held to
    /// [`MAX_CHANGE_PATH`]: a directory nested deeper is listed as not readable
    /// whole, and the rest of the upper is read.
    fn walk<'a>(&mut self, upper: OwnedFd, tops: Vec<Lower<'a>>) -> Result<(), ProvisionError> {
        let top = Path::new("");
        refuse_records(upper.as_fd(), top, Layer::Upper)?;
        let mut lowers = Vec::with_capacity(tops.len());
        for lower in &tops {
            refuse_records(lower.fd.as_fd(), top, Layer::Lower(lower.layer))?;
            lowers.push(Lower {
                fd: containment::open_child_dir(&lower.fd, c".", OFlags::RDONLY)
                    .map_err(ProvisionError::at("reading", lower.layer))?,
                layer: lower.layer,
                index: lower.index,
            });
        }
        let opaque =
            overlay::is_opaque(upper.as_fd()).map_err(ProvisionError::at("reading", top))?;
        let mut stack = vec![open_level(upper, lowers, PathBuf::new(), opaque)?];
        while let Some(at) = stack.len().checked_sub(1) {
            let Some(item) = stack[at].items.next() else {
                let left = stack
                    .pop()
                    .expect("the stack holds the level the walk is in");
                if let Some(above) = stack.last_mut() {
                    above.reopen(left.dirs(), &tops)?;
                }
                continue;
            };
            let level = &stack[at];
            let path = level.path.join(OsStr::from_bytes(item.name().to_bytes()));
            let (entry, name) = match item {
                Item::Hidden(_, kind) => {
                    self.removed(path, kind);
                    continue;
                }
                Item::Upper(name) => (level, name),
            };
            if let Some(next) = self.entry(entry, &name, path)? {
                stack[at].held = None;
                stack.push(next);
            }
        }
        Ok(())
    }

    /// Lists what the upper holds at `name` in `level`, against what the lowers
    /// hold there, and returns the level to descend into where it is a
    /// directory whose entries the walk reads.
    fn entry<'a>(
        &mut self,
        level: &Level<'a>,
        name: &CStr,
        path: PathBuf,
    ) -> Result<Option<Level<'a>>, ProvisionError> {
        let dirs = level.dirs();
        let stat = fs::statat(&dirs.upper, name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(ProvisionError::at("reading", &path))?;
        let before = lookup(&dirs.lowers, name, &path)?;
        if overlay::is_whiteout(&stat) {
            if let Some(before) = before {
                self.removed(path, file_type(&before.stat));
            }
            return Ok(None);
        }
        let now = file_type(&stat);
        let mut change = Change {
            path,
            before: before.as_ref().map(|before| file_type(&before.stat)),
            now: Some(now),
            size: (now == FileType::RegularFile).then_some(stat.st_size as u64),
            differs: Differs::default(),
            readable: true,
            upper: Some(UpperEntry::of(&stat)),
            link: None,
        };

        // A directory is opened before anything else is asked of it, so the
        // directory compared and descended into is the one typed. One the
        // caller cannot both list and search is not descended into at all,
        // since its entries could be named and not read, nor is one whose
        // entries' paths could pass the reader's bound.
        let within = change.path.as_os_str().len() + 1 + NAME_MAX <= MAX_CHANGE_PATH;
        let dir = match now {
            FileType::Directory if within && listable(dirs.upper.as_fd(), name) => Some(
                containment::open_child_dir(&dirs.upper, name, OFlags::RDONLY)
                    .map_err(ProvisionError::at("reading", &change.path))?,
            ),
            FileType::Directory => {
                change.readable = false;
                None
            }
            _ => None,
        };
        let held = Held {
            dir: dirs.upper.as_fd(),
            name,
            stat: &stat,
            opened: dir.as_ref().map(AsFd::as_fd),
        };
        let attributes = held.attributes(&change.path, Layer::Upper)?;
        if now == FileType::Symlink {
            change.link = Some(link_target(&held, &change.path)?);
        }
        let opaque = match &dir {
            Some(dir) => {
                level.opaque
                    || overlay::is_opaque(dir.as_fd())
                        .map_err(ProvisionError::at("reading", &change.path))?
            }
            None => false,
        };

        match &before {
            Some(before) if change.before == change.now => {
                compare(
                    &mut change,
                    &held,
                    attributes.as_ref(),
                    &dirs.lowers[before.at],
                    before,
                )?;
            }
            _ => change.readable &= attributes.is_some(),
        }

        let next = match dir {
            Some(dir) => {
                let lowers = match &before {
                    Some(before) if change.before == change.now => {
                        descend(&dirs.lowers, before.at, name, &change.path)?
                    }
                    _ => Vec::new(),
                };
                Some(open_level(dir, lowers, change.path.clone(), opaque)?)
            }
            None => None,
        };
        if change.before.is_none()
            || change.before != change.now
            || change.differs.any()
            || !change.readable
        {
            self.changes.push(change);
        }
        Ok(next)
    }

    /// Lists the removal of what the lowers held at `path`.
    fn removed(&mut self, path: PathBuf, before: FileType) {
        self.changes.push(Change {
            path,
            before: Some(before),
            now: None,
            size: None,
            differs: Differs::default(),
            readable: true,
            upper: None,
            link: None,
        });
    }
}

/// The level for the upper's directory `upper` at `path`: the names it holds,
/// and beneath an opaque directory the names only the lowers hold, sorted
/// together.
fn open_level<'a>(
    upper: OwnedFd,
    lowers: Vec<Lower<'a>>,
    path: PathBuf,
    opaque: bool,
) -> Result<Level<'a>, ProvisionError> {
    let mut names = read_names(upper.as_fd(), &path)?;
    names.sort();
    let mut items: Vec<Item> = Vec::with_capacity(names.len());
    if opaque && !lowers.is_empty() {
        let hidden: Vec<(CString, FileType)> = lower_names(&lowers, &path)?
            .into_iter()
            .filter(|(name, _)| names.binary_search(name).is_err())
            .collect();
        let mut hidden = hidden.into_iter().peekable();
        for name in names {
            while let Some((other, kind)) = hidden.next_if(|(other, _)| *other < name) {
                items.push(Item::Hidden(other, kind));
            }
            items.push(Item::Upper(name));
        }
        items.extend(hidden.map(|(name, kind)| Item::Hidden(name, kind)));
    } else {
        items.extend(names.into_iter().map(Item::Upper));
    }
    let id = |dir: BorrowedFd<'_>, named: &Path| {
        fs::fstat(dir)
            .map(|stat| (stat.st_dev, stat.st_ino))
            .map_err(ProvisionError::at("reading", named))
    };
    let upper_id = id(upper.as_fd(), &path)?;
    let lower_ids = lowers
        .iter()
        .map(|lower| Ok((lower.index, id(lower.fd.as_fd(), &lower.layer.join(&path))?)))
        .collect::<Result<_, ProvisionError>>()?;
    Ok(Level {
        held: Some(Dirs { upper, lowers }),
        upper_id,
        lower_ids,
        path,
        opaque,
        items: items.into_iter(),
    })
}

/// Every name the lowers alone show in the directory they hold at `path`, with
/// its type, sorted: the first lower holding a name decides it, and a whiteout
/// there hides it from those below.
fn lower_names(
    lowers: &[Lower<'_>],
    path: &Path,
) -> Result<Vec<(CString, FileType)>, ProvisionError> {
    let mut seen: std::collections::BTreeMap<CString, Option<FileType>> =
        std::collections::BTreeMap::new();
    for lower in lowers {
        for name in read_names(lower.fd.as_fd(), path)? {
            if seen.contains_key(&name) {
                continue;
            }
            let entry = path.join(OsStr::from_bytes(name.to_bytes()));
            let stat = fs::statat(&lower.fd, &name, AtFlags::SYMLINK_NOFOLLOW)
                .map_err(ProvisionError::at("reading", lower.layer.join(&entry)))?;
            let kind = (!overlay::is_whiteout(&stat)).then(|| file_type(&stat));
            seen.insert(name, kind);
        }
    }
    Ok(seen
        .into_iter()
        .filter_map(|(name, kind)| kind.map(|kind| (name, kind)))
        .collect())
}

/// What the lowers alone show at `name` in their directories `lowers`: the
/// first lower holding an entry there decides, a whiteout hiding it, or `None`
/// where none holds one.
///
/// The question [`merged_lookup`](crate::provision::overlay::merged_lookup)
/// answers for a path, answered here for one name in directories the walk holds
/// open. That lookup resolves the path's directories through `Rooted`, which
/// follows a symbolic link inside a layer; the merged view resolves a name, and
/// the reader descends each layer only through the directories it holds, so a
/// lower's link at a directory's name is a link, as it is to the kernel's
/// lookup, and not the directory it points at.
fn lookup(
    lowers: &[Lower<'_>],
    name: &CStr,
    path: &Path,
) -> Result<Option<Before>, ProvisionError> {
    for (at, lower) in lowers.iter().enumerate() {
        match fs::statat(&lower.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if overlay::is_whiteout(&stat) => return Ok(None),
            Ok(stat) => return Ok(Some(Before { stat, at })),
            Err(Errno::NOENT) => {}
            Err(errno) => {
                return Err(ProvisionError::io(
                    "reading",
                    lower.layer.join(path),
                    errno.into(),
                ));
            }
        }
    }
    Ok(None)
}

/// The lowers' directories at `name`, from the lower at `from`, which holds
/// the directory the lowers show there, down through each lower below it that
/// also holds a directory there, stopping at an opaque one, a whiteout, or an
/// entry of another kind, as the kernel merges a directory.
fn descend<'a>(
    lowers: &[Lower<'a>],
    from: usize,
    name: &CStr,
    path: &Path,
) -> Result<Vec<Lower<'a>>, ProvisionError> {
    let mut found = Vec::new();
    for lower in &lowers[from..] {
        let fd = match containment::open_child_dir(&lower.fd, name, OFlags::RDONLY) {
            Ok(fd) => fd,
            Err(Errno::NOENT) if !found.is_empty() => continue,
            // A whiteout, a file, or a link holding the name: the lowers below
            // do not show through.
            Err(Errno::NOTDIR | Errno::LOOP | Errno::NXIO) if !found.is_empty() => break,
            Err(errno) => {
                return Err(ProvisionError::io(
                    "reading",
                    lower.layer.join(path),
                    errno.into(),
                ));
            }
        };
        refuse_records(fd.as_fd(), path, Layer::Lower(lower.layer))?;
        let opaque = overlay::is_opaque(fd.as_fd())
            .map_err(ProvisionError::at("reading", lower.layer.join(path)))?;
        found.push(Lower {
            fd,
            layer: lower.layer,
            index: lower.index,
        });
        if opaque {
            break;
        }
    }
    Ok(found)
}

/// Which layer an entry the reader examines belongs to, for its failures.
#[derive(Clone, Copy)]
enum Layer<'a> {
    /// The upper, whose entries are named by their path in the overlay.
    Upper,
    /// A lower at this path, whose entries are named by their host path.
    Lower(&'a Path),
}

impl Layer<'_> {
    /// The path a failure names an entry at `path` by.
    fn name(&self, path: &Path) -> PathBuf {
        match self {
            Layer::Upper => path.to_path_buf(),
            Layer::Lower(layer) => layer.join(path),
        }
    }
}

/// An entry a layer holds: its directory, its name there, the `stat` the walk
/// took of it, and, for a directory, the descriptor the walk opened.
struct Held<'a> {
    dir: BorrowedFd<'a>,
    name: &'a CStr,
    stat: &'a Stat,
    opened: Option<BorrowedFd<'a>>,
}

impl Held<'_> {
    /// The entry's extended attributes, those the host assigns left out, or
    /// `None` where the caller cannot read them. Refuses an entry carrying a
    /// record the reader would read otherwise than the kernel.
    fn attributes(
        &self,
        path: &Path,
        layer: Layer<'_>,
    ) -> Result<Option<xattr::Named>, ProvisionError> {
        let read = match file_type(self.stat) {
            FileType::Directory => match self.opened {
                Some(dir) => xattr::read_all(Holder::Fd(dir)),
                None => match containment::open_child_dir(self.dir, self.name, OFlags::RDONLY) {
                    Ok(dir) => xattr::read_all(Holder::Fd(dir.as_fd())),
                    Err(errno) => Err(errno),
                },
            },
            FileType::RegularFile => {
                match containment::open_typed_file(self.dir, self.name, self.stat, OFlags::RDONLY) {
                    Ok(file) => xattr::read_all(Holder::Fd(file.as_fd())),
                    Err(errno) => Err(errno),
                }
            }
            // A link, a pipe, a socket or a device is asked by path, without
            // following the link or opening the pipe.
            _ => {
                let named = by_path(self.dir, self.name);
                xattr::read_all(Holder::Path(&named))
            }
        };
        let named = match read {
            Ok(named) => named,
            Err(Errno::ACCESS) => return Ok(None),
            Err(Errno::STALE) => {
                return Err(ProvisionError::SourceChanged {
                    path: layer.name(path),
                    recorded: self.stat.st_size as u64,
                });
            }
            Err(errno) => {
                return Err(ProvisionError::io(
                    "reading",
                    layer.name(path),
                    errno.into(),
                ));
            }
        };
        if let Some(record) = named
            .iter()
            .find_map(|(name, value)| misread_record(name, value))
        {
            return Err(ProvisionError::EntryRefused {
                path: layer.name(path),
                reason: format!(
                    "it carries the overlay record {record}, which no overlay this library \
                     mounts writes, and which the reader would read otherwise than the kernel"
                ),
            });
        }
        Ok(Some(
            named
                .into_iter()
                .filter(|(name, _)| !containment::host_assigned_xattr(name))
                .collect(),
        ))
    }
}

/// Refuses a layer's directory `dir`, at `path`, carrying a record the reader
/// would read otherwise than the kernel. A directory the caller cannot read the
/// attributes of is left to the walk, which reports it unreadable.
fn refuse_records(
    dir: BorrowedFd<'_>,
    path: &Path,
    layer: Layer<'_>,
) -> Result<(), ProvisionError> {
    let named = match xattr::read_all(Holder::Fd(dir)) {
        Ok(named) => named,
        Err(Errno::ACCESS) => return Ok(()),
        Err(errno) => {
            return Err(ProvisionError::io(
                "reading",
                layer.name(path),
                errno.into(),
            ));
        }
    };
    match named
        .iter()
        .find_map(|(name, value)| misread_record(name, value))
    {
        Some(record) => Err(ProvisionError::EntryRefused {
            path: layer.name(path),
            reason: format!(
                "it carries the overlay record {record}, which no overlay this library mounts \
                 writes, and which the reader would read otherwise than the kernel"
            ),
        }),
        None => Ok(()),
    }
}

/// Whether the caller can both list the directory `name` in `dir` and search
/// it, which reading the entries beneath it takes.
fn listable(dir: BorrowedFd<'_>, name: &CStr) -> bool {
    fs::accessat(
        dir,
        name,
        fs::Access::READ_OK | fs::Access::EXEC_OK,
        AtFlags::EACCESS | AtFlags::SYMLINK_NOFOLLOW,
    )
    .is_ok()
}

/// The target of the symbolic link `held`, refusing one too long to read whole.
fn link_target(held: &Held<'_>, path: &Path) -> Result<Vec<u8>, ProvisionError> {
    let mut buffer = [0u8; LINK_BUF];
    let Some(target) = containment::read_link(held.dir, held.name, &mut buffer)
        .map_err(ProvisionError::at("reading", path))?
    else {
        return Err(ProvisionError::EntryRefused {
            path: path.to_path_buf(),
            reason: "the symlink target is longer than the reader reads".to_string(),
        });
    };
    Ok(target.to_vec())
}

/// Compares the upper's entry `held`, listed as `change`, with `before`, the
/// entry of the same type the lower `lower` holds at its path, and records in
/// `change` how the two differ. `attributes` are those the walk read of
/// `held`. Where the caller cannot read all the comparison needs, the change
/// is marked unreadable.
fn compare(
    change: &mut Change,
    held: &Held<'_>,
    attributes: Option<&xattr::Named>,
    lower: &Lower<'_>,
    before: &Before,
) -> Result<(), ProvisionError> {
    let (stat, now) = (held.stat, file_type(held.stat));
    let theirs = Held {
        dir: lower.fd.as_fd(),
        name: held.name,
        stat: &before.stat,
        opened: None,
    };
    let lower_attributes = theirs.attributes(&change.path, Layer::Lower(lower.layer))?;
    // `None` where the caller could not read what the comparison
    // needs.
    let content = match now {
        FileType::RegularFile if stat.st_size != before.stat.st_size => Some(true),
        FileType::RegularFile => {
            same_bytes(held, &theirs, &change.path, lower.layer)?.map(|same| !same)
        }
        FileType::Symlink => Some(
            change.link.as_deref()
                != Some(&*link_target(&theirs, &lower.layer.join(&change.path))?),
        ),
        FileType::CharacterDevice | FileType::BlockDevice => {
            Some(stat.st_rdev != before.stat.st_rdev)
        }
        _ => Some(false),
    };
    let attributes_differ = match (attributes, &lower_attributes) {
        (Some(ours), Some(theirs)) => Some(ours != theirs),
        _ => None,
    };
    change.readable &= content.is_some() && attributes_differ.is_some();
    change.differs = Differs {
        // Content that could not be compared is counted as
        // differing: what it holds is not known to match.
        content: content.unwrap_or(true),
        mode: stat.st_mode & 0o7777 != before.stat.st_mode & 0o7777,
        owner: (stat.st_uid, stat.st_gid) != (before.stat.st_uid, before.stat.st_gid),
        attributes: attributes_differ.unwrap_or(false),
    };
    Ok(())
}

/// Whether the files `ours` and `theirs`, of one length, hold the same bytes,
/// or `None` where the caller cannot read one of them.
fn same_bytes(
    ours: &Held<'_>,
    theirs: &Held<'_>,
    path: &Path,
    lower: &Path,
) -> Result<Option<bool>, ProvisionError> {
    let open = |held: &Held<'_>, named: PathBuf| match containment::open_typed_file(
        held.dir,
        held.name,
        held.stat,
        OFlags::RDONLY,
    ) {
        Ok(file) => Ok(Some(file)),
        Err(Errno::ACCESS) => Ok(None),
        Err(Errno::STALE) => Err(ProvisionError::SourceChanged {
            path: named,
            recorded: held.stat.st_size as u64,
        }),
        Err(errno) => Err(ProvisionError::io("reading", named, errno.into())),
    };
    let (Some(a), Some(b)) = (
        open(ours, path.to_path_buf())?,
        open(theirs, lower.join(path))?,
    ) else {
        return Ok(None);
    };
    let mut left = vec![0u8; COMPARE_CHUNK];
    let mut right = vec![0u8; COMPARE_CHUNK];
    loop {
        let read_a = frame::read_full_or_short(a.as_fd(), &mut left)
            .map_err(ProvisionError::at("reading", path))?;
        let read_b = frame::read_full_or_short(b.as_fd(), &mut right)
            .map_err(ProvisionError::at("reading", lower.join(path)))?;
        if read_a != read_b || left[..read_a] != right[..read_b] {
            return Ok(Some(false));
        }
        if read_a < COMPARE_CHUNK {
            return Ok(Some(true));
        }
    }
}

/// How much of each file [`same_bytes`] compares at a time.
const COMPARE_CHUNK: usize = 64 * 1024;

/// When the directory `dir` was created, or `None` where its filesystem does
/// not record it.
fn birth_time(dir: BorrowedFd<'_>) -> Result<Option<SystemTime>, Errno> {
    let statx = fs::statx(dir, c"", AtFlags::EMPTY_PATH, fs::StatxFlags::BTIME)?;
    if statx.stx_mask & fs::StatxFlags::BTIME.bits() == 0 {
        return Ok(None);
    }
    let since_epoch = Duration::new(
        u64::try_from(statx.stx_btime.tv_sec).unwrap_or(0),
        statx.stx_btime.tv_nsec,
    );
    Ok(SystemTime::UNIX_EPOCH.checked_add(since_epoch))
}

/// Opens a layer's top directory, following the path the caller named.
fn open_layer(layer: &Path) -> Result<OwnedFd, ProvisionError> {
    fs::open(
        layer,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        fs::Mode::empty(),
    )
    .map_err(ProvisionError::at("reading", layer))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use ferroday_cage_testkit::scratch::Scratch;
    use ferroday_cage_testkit::{overlay, xattr};

    use super::*;
    use crate::provision::changes::{ChangeKind, EntryKind};

    /// A scratch tree with an upper and the lowers named, each created empty,
    /// and the overlay of them, base first.
    fn layers(name: &str, lowers: &[&str]) -> (Scratch, Overlay) {
        let scratch = Scratch::new(name);
        let mut overlay = Overlay::new();
        for lower in lowers {
            std::fs::create_dir(scratch.join(lower)).unwrap();
            overlay = overlay.lower(scratch.join(lower));
        }
        std::fs::create_dir(scratch.join("upper")).unwrap();
        let overlay = overlay.upper(scratch.join("upper"));
        (scratch, overlay)
    }

    /// The changes, as their paths and kinds.
    fn listed(overlay: &Overlay) -> Vec<(String, ChangeKind)> {
        ChangeSet::read(overlay)
            .expect("the change set reads")
            .changes()
            .iter()
            .map(|change| (change.path().display().to_string(), change.kind()))
            .collect()
    }

    fn write(path: PathBuf, content: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    /// Makes a named pipe or a socket at `path`, at a mode no umask narrows.
    fn special(path: PathBuf, kind: FileType) {
        fs::mknodat(fs::CWD, path, kind, fs::Mode::RUSR | fs::Mode::WUSR, 0).unwrap();
    }

    /// A named pipe become a socket is replaced, though one kind names both,
    /// and one still a named pipe is no change.
    #[test]
    fn a_special_file_become_one_of_another_type_is_replaced() {
        let (scratch, overlay) = layers("changes-special", &["base"]);
        special(scratch.join("base/becomes-socket"), FileType::Fifo);
        special(scratch.join("upper/becomes-socket"), FileType::Socket);
        special(scratch.join("base/stays"), FileType::Fifo);
        special(scratch.join("upper/stays"), FileType::Fifo);
        write(scratch.join("base/file"), "base\n");
        special(scratch.join("upper/file"), FileType::Fifo);

        let changes = ChangeSet::read(&overlay).unwrap();
        let listed: Vec<_> = changes
            .changes()
            .iter()
            .map(|change| {
                (
                    change.path().to_str().unwrap(),
                    change.kind(),
                    change.before(),
                    change.now(),
                )
            })
            .collect();
        let other = Some(EntryKind::Other);
        assert_eq!(
            listed,
            [
                ("becomes-socket", ChangeKind::Replaced, other, other),
                ("file", ChangeKind::Replaced, Some(EntryKind::File), other),
            ]
        );
        assert!(changes.changes().iter().all(|change| {
            !change.content_differs() && !change.mode_differs() && change.is_readable()
        }));
    }

    /// A lower stacked over the base hides what its own whiteouts and opaque
    /// directories hide, and the lowers together are what a run's change is
    /// against.
    #[test]
    fn stacked_lowers_are_read_as_the_kernel_stacks_them() {
        let (scratch, overlay) = layers("changes-stacked", &["base", "patch"]);
        write(scratch.join("base/gone-in-patch"), "base\n");
        write(scratch.join("base/dir/hidden"), "base\n");
        write(scratch.join("base/dir/kept"), "base\n");
        write(scratch.join("base/shown"), "base\n");
        if !overlay::whiteout(&scratch.join("patch/gone-in-patch")) {
            return;
        }
        std::fs::create_dir(scratch.join("patch/dir")).unwrap();
        assert!(xattr::set(
            &scratch.join("patch/dir"),
            "user.overlay.opaque",
            b"y"
        ));
        write(scratch.join("patch/dir/patched"), "patch\n");

        // The run writes the name the patch had deleted, deletes the patch's
        // file, writes the name the patch's opaque directory hid, and deletes
        // a base file the patch left showing.
        write(scratch.join("upper/gone-in-patch"), "run\n");
        std::fs::create_dir(scratch.join("upper/dir")).unwrap();
        assert!(overlay::whiteout(&scratch.join("upper/dir/patched")));
        write(scratch.join("upper/dir/hidden"), "run\n");
        assert!(overlay::whiteout(&scratch.join("upper/shown")));
        // A whiteout of a name no lower shows is no change.
        assert!(overlay::whiteout(&scratch.join("upper/dir/kept")));

        assert_eq!(
            listed(&overlay),
            [
                ("dir/hidden".to_string(), ChangeKind::Added),
                ("dir/patched".to_string(), ChangeKind::Removed),
                ("gone-in-patch".to_string(), ChangeKind::Added),
                ("shown".to_string(), ChangeKind::Removed),
            ]
        );
    }

    /// An entry the upper holds again is compared with the lower that holds
    /// it, wherever that lower stands in the stack.
    #[test]
    fn an_entry_is_compared_with_the_lower_that_holds_it() {
        let (scratch, overlay) = layers("changes-stacked-compare", &["base", "patch"]);
        write(scratch.join("base/same"), "base\n");
        write(scratch.join("base/modified"), "base\n");
        write(scratch.join("upper/same"), "base\n");
        write(scratch.join("upper/modified"), "the run's\n");
        assert_eq!(
            listed(&overlay),
            [("modified".to_string(), ChangeKind::Modified)]
        );
    }

    /// An opaque directory removes each name the lowers held beneath it that
    /// the upper does not hold again, down through directories the upper holds
    /// again, and the removals are listed in path order among the rest.
    #[test]
    fn an_opaque_directory_lists_what_it_removed() {
        let (scratch, overlay) = layers("changes-opaque", &["base"]);
        for path in ["d/a", "d/c", "d/sub/x", "d/sub/y", "d/zz/deep"] {
            write(scratch.join("base").join(path), "base\n");
        }
        std::fs::create_dir_all(scratch.join("upper/d/sub")).unwrap();
        assert!(xattr::set(
            &scratch.join("upper/d"),
            "user.overlay.opaque",
            b"y"
        ));
        write(scratch.join("upper/d/b"), "run\n");
        write(scratch.join("upper/d/sub/x"), "base\n");
        let base = std::fs::metadata(scratch.join("base/d")).unwrap();
        std::fs::set_permissions(scratch.join("upper/d"), base.permissions()).unwrap();
        let sub = std::fs::metadata(scratch.join("base/d/sub")).unwrap();
        std::fs::set_permissions(scratch.join("upper/d/sub"), sub.permissions()).unwrap();

        assert_eq!(
            listed(&overlay),
            [
                ("d/a".to_string(), ChangeKind::Removed),
                ("d/b".to_string(), ChangeKind::Added),
                ("d/c".to_string(), ChangeKind::Removed),
                ("d/sub/y".to_string(), ChangeKind::Removed),
                ("d/zz".to_string(), ChangeKind::Removed),
            ]
        );
    }

    /// A record no overlay the library mounts writes is refused, on an upper
    /// entry or a lower directory, while a command's own attribute the overlay
    /// kept escaped is neither a record nor a difference.
    #[test]
    fn a_record_the_kernel_would_read_otherwise_is_refused() {
        for (record, value) in [
            ("user.overlay.redirect", &b"/elsewhere"[..]),
            ("user.overlay.metacopy", b""),
            ("user.overlay.whiteout", b""),
            ("user.overlay.opaque", b"x"),
        ] {
            let (scratch, overlay) = layers("changes-record", &["base"]);
            std::fs::create_dir(scratch.join("upper/d")).unwrap();
            if !xattr::set(&scratch.join("upper/d"), record, value) {
                return;
            }
            match ChangeSet::read(&overlay) {
                Err(ProvisionError::EntryRefused { path, reason }) => {
                    assert_eq!(path, Path::new("d"));
                    assert!(reason.contains(record), "{reason}");
                }
                other => panic!("{record}: {other:?}"),
            }
        }

        let (scratch, overlay) = layers("changes-record-lower", &["base"]);
        std::fs::create_dir(scratch.join("base/d")).unwrap();
        std::fs::create_dir(scratch.join("upper/d")).unwrap();
        write(scratch.join("upper/d/f"), "run\n");
        assert!(xattr::set(
            &scratch.join("base/d"),
            "user.overlay.opaque",
            b"x"
        ));
        assert!(matches!(
            ChangeSet::read(&overlay),
            Err(ProvisionError::EntryRefused { path, .. }) if path == scratch.join("base/d")
        ));

        let (scratch, overlay) = layers("changes-escaped", &["base"]);
        write(scratch.join("base/f"), "same\n");
        write(scratch.join("upper/f"), "same\n");
        assert!(xattr::set(
            &scratch.join("upper/f"),
            "user.overlay.overlay.opaque",
            b"y"
        ));
        assert!(listed(&overlay).is_empty(), "an escaped attribute is none");
    }

    /// The longest target Linux stores, `PATH_MAX` less its terminator, is
    /// read whole in the upper and in the lower it is compared with: a target
    /// that differs from the lower's in its last byte alone is a modification.
    #[test]
    fn the_longest_link_target_is_read_whole() {
        let (scratch, overlay) = layers("changes-longest-link", &["base"]);
        let longest = "l".repeat(4095);
        let differs = format!("{}m", "l".repeat(4094));
        for name in ["same", "moved"] {
            std::os::unix::fs::symlink(&longest, scratch.join("base").join(name)).unwrap();
        }
        std::os::unix::fs::symlink(&longest, scratch.join("upper/same")).unwrap();
        std::os::unix::fs::symlink(&differs, scratch.join("upper/moved")).unwrap();
        std::os::unix::fs::symlink(&longest, scratch.join("upper/new")).unwrap();

        let changes = ChangeSet::read(&overlay).unwrap();
        let listed: Vec<_> = changes
            .changes()
            .iter()
            .map(|change| {
                (
                    change.path().to_str().unwrap(),
                    change.kind(),
                    change.link(),
                )
            })
            .collect();
        assert_eq!(
            listed,
            [
                ("moved", ChangeKind::Modified, Some(differs.as_bytes())),
                ("new", ChangeKind::Added, Some(longest.as_bytes())),
            ]
        );
    }

    /// A link is read as a link wherever it stands, in the upper or a lower,
    /// and nothing beneath one is looked through it.
    #[test]
    fn a_link_is_never_followed() {
        let (scratch, overlay) = layers("changes-links", &["base"]);
        write(scratch.join("base/real/f"), "base\n");
        std::os::unix::fs::symlink("real", scratch.join("base/link")).unwrap();
        write(scratch.join("base/dir/f"), "base\n");
        // The run replaced the lower's link with a directory holding a file
        // the link's target also holds, and the lower's directory with a link
        // to a host directory.
        std::fs::create_dir(scratch.join("upper/link")).unwrap();
        write(scratch.join("upper/link/f"), "base\n");
        std::os::unix::fs::symlink("/etc", scratch.join("upper/dir")).unwrap();

        let changes = ChangeSet::read(&overlay).unwrap();
        let listed: Vec<_> = changes
            .changes()
            .iter()
            .map(|change| {
                (
                    change.path().display().to_string(),
                    change.before(),
                    change.now(),
                )
            })
            .collect();
        assert_eq!(
            listed,
            [
                (
                    "dir".to_string(),
                    Some(EntryKind::Directory),
                    Some(EntryKind::Symlink)
                ),
                (
                    "link".to_string(),
                    Some(EntryKind::Symlink),
                    Some(EntryKind::Directory)
                ),
                ("link/f".to_string(), None, Some(EntryKind::File)),
            ]
        );
    }

    /// A file the run left unreadable to the caller is listed, its content
    /// counted as differing, and the change says it is incomplete.
    #[test]
    fn an_unreadable_entry_is_listed_as_incomplete() {
        if rustix::process::geteuid().is_root() {
            ferroday_cage_testkit::require::premise_unmet(
                "root reads a file of mode 000, so nothing is unreadable to it",
            );
            return;
        }
        let (scratch, overlay) = layers("changes-unreadable", &["base"]);
        write(scratch.join("base/f"), "same\n");
        write(scratch.join("upper/f"), "same\n");
        std::fs::create_dir(scratch.join("upper/d")).unwrap();
        write(scratch.join("upper/d/inside"), "run\n");
        for path in ["upper/f", "upper/d"] {
            std::fs::set_permissions(scratch.join(path), std::fs::Permissions::from_mode(0o000))
                .unwrap();
        }
        let changes = ChangeSet::read(&overlay).unwrap();
        for path in ["upper/f", "upper/d"] {
            std::fs::set_permissions(scratch.join(path), std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        let listed: Vec<_> = changes
            .changes()
            .iter()
            .map(|change| {
                (
                    change.path().display().to_string(),
                    change.kind(),
                    change.content_differs(),
                    change.is_readable(),
                )
            })
            .collect();
        assert_eq!(
            listed,
            [
                ("d".to_string(), ChangeKind::Added, false, false),
                ("f".to_string(), ChangeKind::Modified, true, false),
            ]
        );
    }

    /// A change is incomplete wherever the caller cannot read a part of what
    /// it is compared by: the attributes of an entry no lower holds, those of
    /// a file whose content differs by its length alone, or the entries of a
    /// directory it can read but not search.
    #[test]
    fn a_change_is_incomplete_wherever_a_part_of_it_cannot_be_read() {
        if rustix::process::geteuid().is_root() {
            ferroday_cage_testkit::require::premise_unmet(
                "root reads a file of mode 000, so nothing is unreadable to it",
            );
            return;
        }
        let (scratch, overlay) = layers("changes-unreadable-parts", &["base"]);
        write(scratch.join("upper/added"), "run\n");
        write(scratch.join("base/longer"), "base\n");
        write(scratch.join("upper/longer"), "the run's\n");
        std::fs::create_dir(scratch.join("base/d")).unwrap();
        std::fs::create_dir(scratch.join("upper/d")).unwrap();
        let modes = [
            ("upper/added", 0o000),
            ("upper/longer", 0o000),
            ("upper/d", 0o400),
        ];
        for (path, mode) in modes {
            std::fs::set_permissions(scratch.join(path), std::fs::Permissions::from_mode(mode))
                .unwrap();
        }
        let changes = ChangeSet::read(&overlay).unwrap();
        for (path, _) in modes {
            std::fs::set_permissions(scratch.join(path), std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        let listed: Vec<_> = changes
            .changes()
            .iter()
            .map(|change| {
                (
                    change.path().display().to_string(),
                    change.kind(),
                    change.content_differs(),
                    change.attributes_differ(),
                    change.is_readable(),
                )
            })
            .collect();
        assert_eq!(
            listed,
            [
                ("added".to_string(), ChangeKind::Added, false, false, false),
                ("d".to_string(), ChangeKind::Modified, false, false, false),
                (
                    "longer".to_string(),
                    ChangeKind::Modified,
                    true,
                    false,
                    false
                ),
            ]
        );
    }

    /// A directory nested so deep that its entries' paths could pass the
    /// reader's bound is listed as not readable whole, and nothing beneath it
    /// is listed; the rest of the upper is.
    #[test]
    fn a_directory_past_the_bound_is_listed_unread() {
        let (scratch, overlay) = layers("changes-past-the-bound", &["base"]);
        // Each level adds `/` and the name `level`, and the first level the
        // reader does not descend into holds one more.
        let levels = (MAX_CHANGE_PATH - NAME_MAX) / 6 + 1;
        crate::provision::removal::fixture::deep_chain(&scratch.join("upper"), levels + 1);
        write(scratch.join("upper/beside"), "run\n");
        let changes = ChangeSet::read(&overlay).unwrap();
        let last = changes
            .changes()
            .iter()
            .rfind(|change| change.path().starts_with("level"))
            .unwrap();
        assert!(!last.is_readable());
        assert!(last.path().as_os_str().len() + 1 + NAME_MAX > MAX_CHANGE_PATH);
        assert_eq!(last.path().components().count(), levels);
        assert!(
            changes
                .changes()
                .iter()
                .filter(|change| change.path() != last.path())
                .all(Change::is_readable)
        );
        assert_eq!(changes.changes().len(), levels + 1);
    }

    /// Nesting carries no limit of the reader's own short of its bound.
    #[test]
    fn a_deep_upper_reads_whole() {
        let (scratch, overlay) = layers("changes-deep", &["base"]);
        let mut deep = scratch.join("upper");
        for _ in 0..300 {
            deep.push("d");
        }
        write(deep.join("f"), "deep\n");
        let changes = ChangeSet::read(&overlay).unwrap();
        assert_eq!(changes.changes().len(), 301);
        assert!(
            changes
                .changes()
                .windows(2)
                .all(|pair| pair[0].path() < pair[1].path())
        );
    }

    /// A reference time recorded on the upper that no fork writes is refused,
    /// rather than read as some other time.
    #[test]
    fn a_reference_no_fork_writes_is_refused() {
        let (scratch, overlay) = layers("changes-bad-reference", &["base"]);
        assert!(xattr::set(
            &scratch.join("upper"),
            "user.overlay.ferroday-cage.reference",
            b"soon",
        ));
        assert!(matches!(
            ChangeSet::read(&overlay),
            Err(ProvisionError::EntryRefused { .. })
        ));
    }

    #[test]
    fn an_overlay_without_an_upper_or_a_lower_is_refused() {
        assert!(matches!(
            ChangeSet::read(&Overlay::new().lower("/srv/base")),
            Err(ProvisionError::OverlayLayerMissing {
                layer: OverlayLayer::Upper
            })
        ));
        assert!(matches!(
            ChangeSet::read(&Overlay::new().upper("/srv/upper")),
            Err(ProvisionError::OverlayLayerMissing {
                layer: OverlayLayer::Lower
            })
        ));
    }
}
