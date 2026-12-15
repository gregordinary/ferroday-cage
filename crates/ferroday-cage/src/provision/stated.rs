//! The owner a package's archive states for an entry it ships, by name and by
//! id, and the ids it is in a root ([`StatedOwner`]).

use std::collections::HashMap;

use ferrotape::Entry;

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
