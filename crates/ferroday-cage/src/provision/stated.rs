//! The owner a package's archive states for an entry it ships, by name and by
//! id ([`StatedOwner`]), and the giving of it under a range map.
//!
//! An extraction lays every entry down as the calling user, whom the root's
//! identity map presents as root. It gathers what the entries state as they go
//! past ([`StatedOwners`]), reads what each was laid down as once they are all
//! written ([`StatedOwners::laid`]), and later, once the packages' scripts may
//! have created the accounts the owners are named by, gives each entry its owner
//! ([`give`]). When that is, and which entries are left to the package manager,
//! are the format's.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use ferrotape::Entry;

use super::accounts::{self, Failure};
use super::error::ProvisionError;
use super::identity::Ownership;
use super::reown::{Owed, Owner, Reown};
use super::rooted::Rooted;
use super::status::{EntryId, Status};

/// The owner a package's archive states for an entry, where it is anyone but
/// root: the names, and the ids that stand where the root has no account of the
/// name.
///
/// `dpkg` and `apk` both give an entry its owner this way, by the names first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StatedOwner {
    /// The owning user's name, as the archive records it.
    pub(super) uname: Vec<u8>,
    /// The owning group's name.
    pub(super) gname: Vec<u8>,
    /// The owning user's id, which stands where the root has no account named
    /// [`uname`](Self::uname).
    pub(super) uid: u32,
    /// The owning group's id, which stands where the root has no group named
    /// [`gname`](Self::gname).
    pub(super) gid: u32,
}

impl StatedOwner {
    /// The owner `entry` states, or `None` where it is root.
    ///
    /// An owner is root where its name is `root` or absent and its id is 0,
    /// which is how nearly every entry of every package is owned. The name
    /// `root` is not looked up: a root whose `/etc/passwd` gave it another id
    /// would be no root.
    pub(super) fn of(entry: &Entry) -> Option<StatedOwner> {
        let root = |name: &[u8], id: u32| (name.is_empty() || name == b"root") && id == 0;
        if root(entry.uname(), entry.uid()) && root(entry.gname(), entry.gid()) {
            return None;
        }
        Some(StatedOwner {
            uname: entry.uname().to_vec(),
            gname: entry.gname().to_vec(),
            uid: entry.uid(),
            gid: entry.gid(),
        })
    }

    /// The ids the owner is in a root whose [`accounts::ids`] of users and of
    /// groups these are.
    ///
    /// [`accounts::ids`]: super::accounts::ids
    pub(super) fn ids(
        &self,
        users: &HashMap<Vec<u8>, u32>,
        groups: &HashMap<Vec<u8>, u32>,
    ) -> (u32, u32) {
        (
            users.get(&self.uname).copied().unwrap_or(self.uid),
            groups.get(&self.gname).copied().unwrap_or(self.gid),
        )
    }
}

/// The owners the packages of one extraction state, by path, gathered as their
/// entries go past, each with an `N` the caller notes of its entry.
///
/// The last entry written at a path is the one whose owner holds, as it is the
/// one whose content and mode do, and one stating root clears an earlier one's.
pub(super) struct StatedOwners<N> {
    owners: BTreeMap<Vec<u8>, (StatedOwner, N)>,
}

impl<N> StatedOwners<N> {
    /// No owner yet.
    pub(super) fn new() -> StatedOwners<N> {
        StatedOwners {
            owners: BTreeMap::new(),
        }
    }

    /// Takes in one entry written at `path`, slash-joined from the tree's root,
    /// and the owner [`StatedOwner::of`] reads of it. Returns the path and what
    /// the entry it supersedes there stated, where one did.
    pub(super) fn record(
        &mut self,
        path: Vec<u8>,
        owner: Option<StatedOwner>,
        note: N,
    ) -> Option<(Vec<u8>, StatedOwner, N)> {
        let superseded = self.owners.remove_entry(&path);
        if let Some(owner) = owner {
            self.owners.insert(path, (owner, note));
        }
        superseded.map(|(path, (owner, note))| (path, owner, note))
    }

    /// What each entry was laid down as in `tree`, in path order, read once
    /// every entry is written. One that is no longer there is left out.
    ///
    /// `beneath` is a layered build's base, for a caller that recorded the
    /// directories the base holds as well. Such a directory is the base's, at
    /// the owner the base gives it, and is left out.
    pub(super) fn laid(
        self,
        tree: &Rooted,
        beneath: Option<&Rooted>,
    ) -> Result<Vec<(Stated, N)>, Failure> {
        let mut entries = Vec::with_capacity(self.owners.len());
        for (path, (owner, note)) in self.owners {
            let Some(stat) = inspect(tree, &path)? else {
                continue;
            };
            if stat.is_directory()
                && let Some(beneath) = beneath
                && inspect(beneath, &path)?.is_some_and(|held| held.is_directory())
            {
                continue;
            }
            let laid = Some(Found::of(&stat));
            entries.push((Stated { path, owner, laid }, note));
        }
        Ok(entries)
    }
}

/// An entry a package ships, and the owner the package states for it.
#[derive(Debug, Clone)]
pub(super) struct Stated {
    /// Its path, as the package spells it.
    pub(super) path: Vec<u8>,
    /// The owner its package states.
    pub(super) owner: StatedOwner,
    /// What it was laid down as, or `None` for an entry nothing was laid down
    /// for: a directory whose owner another package states, or a base holds.
    pub(super) laid: Option<Found>,
}

/// What an entry was found as: which entry it is, and whose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Found {
    /// The entry.
    id: EntryId,
    /// The host ids that own it, its user's and its group's.
    owner: (u32, u32),
}

impl Found {
    /// The entry `stat` is of.
    pub(super) fn of(stat: &Status) -> Found {
        Found {
            id: stat.id(),
            owner: stat.host_owner(),
        }
    }
}

/// Gives each of `entries` the owner its package states, in the tree `into`,
/// which `tree` holds open over a layered build's `beneath`, and returns the ids
/// each owner is in the root, in the order of `entries`. `None` is an entry that
/// keeps the owner it has.
///
/// The names are looked up in the root's accounts as they stand, which the
/// caller asks for once a script may have created the account its own package's
/// files name. An owner that resolves to root is the one the entry already has.
/// An id the map does not hold is refused, naming the entry.
///
/// An entry is given its owner only while its name still holds what the
/// extraction laid down, still the owner's it was laid down as, which is checked
/// here, and which entry it is once more by the child that applies it
/// ([`Reown`]). The package manager may have laid the file again, the caller's
/// overlay replaces what it lays a file over, and a script may have given an
/// entry an owner of its own, and none of those is the entry the owner was
/// stated for. An entry nothing was laid down for is given nothing, and its ids
/// are answered all the same.
///
/// # Errors
///
/// Returns an accounts file that does not read and an entry that cannot be
/// inspected as the layer's own host failure, and what `refused` makes of a
/// re-owning that failed.
pub(super) fn give<'a, E: From<Failure>>(
    entries: impl IntoIterator<Item = &'a Stated>,
    into: &Path,
    tree: &Rooted,
    beneath: Option<&Rooted>,
    ownership: &Ownership,
    refused: impl FnOnce(ProvisionError) -> E,
) -> Result<Vec<Option<(u32, u32)>>, E> {
    let mut entries = entries.into_iter().peekable();
    if entries.peek().is_none() {
        return Ok(Vec::new());
    }
    let [passwd, group] = accounts::ACCOUNTS;
    let users = accounts::ids(tree, beneath, passwd)?;
    let groups = accounts::ids(tree, beneath, group)?;
    let mut owed = Vec::new();
    let mut given = Vec::new();
    for entry in entries {
        let (uid, gid) = entry.owner.ids(&users, &groups);
        let root = (uid, gid) == (0, 0);
        if let Some(laid) = entry.laid.filter(|_| !root) {
            if inspect(tree, &entry.path)?.is_none_or(|stat| Found::of(&stat) != laid) {
                given.push(None);
                continue;
            }
            owed.push(Owed::new(
                entry.path.clone(),
                Owner::Tree { uid, gid },
                laid.id,
            ));
        }
        given.push((!root).then_some((uid, gid)));
    }
    Reown::new(into, ownership).run(&owed).map_err(refused)?;
    Ok(given)
}

/// What holds `path`, slash-joined from the root of `tree`.
fn inspect(tree: &Rooted, path: &[u8]) -> Result<Option<Status>, Failure> {
    let relative = Path::new(OsStr::from_bytes(path));
    tree.stat(relative).map_err(|source| Failure {
        op: "inspecting an entry",
        path: tree.path(relative),
        source,
    })
}
