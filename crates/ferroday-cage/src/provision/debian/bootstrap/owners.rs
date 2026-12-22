//! The owners a range map gives the entries the extraction laid down.
//!
//! The extraction lays every package's files as the calling user, who is root
//! inside the map, and `dpkg` lays them again in its waves, as root of the map,
//! giving each file the owner its package states. Two kinds of entry keep the
//! owner they were found with: a directory that exists already, and a conffile
//! whose content is the package's. The extraction made both, so
//! [`OwedOwners::give`] gives them the owner `dpkg` would have made them with.
//!
//! Under the single-identity map root is the only owner there is, and the
//! statoverride is what reconciles the rest; see [`StatOverride`].
//!
//! [`StatOverride`]: super::StatOverride

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use ferrotape::Entry;
use rustix::fs::Stat;

use super::super::error::DebianError;
use crate::provision::accounts;
use crate::provision::identity::Ownership;
use crate::provision::reown::{self, Owner};
use crate::provision::rooted::Rooted;
use crate::provision::stated::StatedOwner;

/// The owners the packages of one extraction state, by path, gathered as their
/// entries go past.
///
/// The last entry at a path is the one whose owner holds, as it is the one
/// whose content and mode do, and one stating root clears an earlier one's.
#[derive(Default)]
pub(crate) struct StatedOwners {
    owners: BTreeMap<Vec<u8>, StatedOwner>,
}

impl StatedOwners {
    /// Takes in one entry, whose validated path is `components`.
    pub(crate) fn record(&mut self, entry: &Entry, components: &[Vec<u8>]) {
        let path = components.join(&b'/');
        match StatedOwner::of(entry) {
            Some(owner) => {
                self.owners.insert(path, owner);
            }
            None => {
                self.owners.remove(&path);
            }
        }
    }

    /// What each entry was laid down as in `tree`, read once every entry is
    /// written.
    ///
    /// `beneath` is a layered build's base. A directory the base holds is the
    /// base's, at the owner the base gives it, and is left out.
    pub(crate) fn laid(
        self,
        tree: &Rooted,
        beneath: Option<&Rooted>,
    ) -> Result<OwedOwners, DebianError> {
        let inspect = |tree: &Rooted, path: &Path| {
            tree.stat(path)
                .map_err(DebianError::at("inspecting an entry", tree.path(path)))
        };
        let mut entries = Vec::with_capacity(self.owners.len());
        for (path, owner) in self.owners {
            let relative = Path::new(OsStr::from_bytes(&path));
            let Some(stat) = inspect(tree, relative)? else {
                continue;
            };
            if is_directory(&stat)
                && let Some(beneath) = beneath
                && inspect(beneath, relative)?.is_some_and(|held| is_directory(&held))
            {
                continue;
            }
            entries.push(Laid {
                path,
                owner,
                found: Found::of(&stat),
            });
        }
        Ok(OwedOwners { entries })
    }
}

/// Whether `stat` is of a directory.
fn is_directory(stat: &Stat) -> bool {
    rustix::fs::FileType::from_raw_mode(stat.st_mode).is_dir()
}

/// The entries of one extraction that are owed an owner other than root.
#[derive(Default)]
pub(crate) struct OwedOwners {
    /// In path order, so a run gives them in one order.
    entries: Vec<Laid>,
}

/// An entry a package laid down, and the owner the package states for it.
struct Laid {
    /// Its path, as the package spells it.
    path: Vec<u8>,
    /// The owner its package states.
    owner: StatedOwner,
    /// What it was laid down as.
    found: Found,
}

/// What an entry was found as: which entry it is, and whose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Found {
    /// The device it is on.
    dev: u64,
    /// Its inode number.
    ino: u64,
    /// The host id that owns it.
    uid: u32,
    /// The host id of its group.
    gid: u32,
}

impl Found {
    /// The entry `stat` is of.
    fn of(stat: &Stat) -> Found {
        Found {
            dev: stat.st_dev,
            ino: stat.st_ino,
            uid: stat.st_uid,
            gid: stat.st_gid,
        }
    }
}

impl OwedOwners {
    /// Gives each entry the owner its package states, in the tree `into`, which
    /// `tree` holds open over a layered build's `beneath`.
    ///
    /// The names are looked up in the root's accounts as they stand, which the
    /// caller asks for once the packages are unpacked: a `preinst` can create
    /// the account its own package's files name, as `dpkg` looks it up after
    /// that script has run. An id the map does not hold is refused, naming the
    /// entry.
    ///
    /// An entry is given its owner only while its name still holds what the
    /// extraction laid down, still the owner's it was laid down as. `dpkg` has
    /// laid every file but an unchanged conffile again, the caller's overlay
    /// replaces what it lays a file over, and a maintainer script may have given
    /// an entry an owner of its own, and none of those is the entry the owner
    /// was stated for.
    pub(super) fn give(
        &self,
        into: &Path,
        tree: &Rooted,
        beneath: Option<&Rooted>,
        ownership: &Ownership,
    ) -> Result<(), DebianError> {
        if self.entries.is_empty() {
            return Ok(());
        }
        let [passwd, group] = accounts::ACCOUNTS;
        let users = accounts::ids(tree, beneath, passwd).map_err(DebianError::from)?;
        let groups = accounts::ids(tree, beneath, group).map_err(DebianError::from)?;
        let mut owed = Vec::new();
        for entry in &self.entries {
            let (uid, gid) = entry.owner.ids(&users, &groups);
            if (uid, gid) == (0, 0) {
                continue;
            }
            let relative = Path::new(OsStr::from_bytes(&entry.path));
            let held = tree
                .stat(relative)
                .map_err(DebianError::at("inspecting an entry", tree.path(relative)))?;
            if held.is_none_or(|stat| Found::of(&stat) != entry.found) {
                continue;
            }
            owed.push(reown::Owed {
                path: entry.path.clone(),
                owner: Owner::Tree { uid, gid },
                dev: entry.found.dev,
                ino: entry.found.ino,
            });
        }
        reown::reown(into, &owed, ownership).map_err(DebianError::Ownership)
    }
}
