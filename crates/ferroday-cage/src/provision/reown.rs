//! Giving entries a tree already holds the owner only the identity map it is
//! owned through can express.
//!
//! A provisioner lays a tree down as the calling user, and records what it owes
//! ([`Owed`]): the entries a layered build carried up from its base, and those a
//! package states another owner for. [`Reown`] pays it, from the child a copy
//! into a root works in.

use std::ffi::{CString, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use super::copyin::{cut_short, failure, put, put_header};
use super::error::ProvisionError;
use super::identity::{Ownership, Translation};
use super::status::EntryId;
use crate::mechanism::bounds::{DATA_BUF, LINK_BUF};
use crate::mechanism::frame::{self, Gathered, OWN_LEN, OwnFrame};
use crate::mechanism::{COPY_END, COPY_OWN, start_copy_in};

/// An entry a tree already holds, and the owner it is owed: what [`Reown`]
/// gives it.
///
/// A provisioner lays a tree down as the calling user, who can create an entry
/// owned by nobody else, so an owner only the tree's identity map can express is
/// recorded here and given afterwards. Two steps owe one. A layered build
/// carries a base's directory or link up into its upper, where the base holds
/// it at the owner its packages and scripts gave it, as the overlay's own
/// copy-up would have kept. And an entry its package states another owner for
/// is given that owner once a script may have created the account: after an
/// apk's pre-install, after the `dpkg` wave that unpacks a `.deb`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Owed {
    /// Where the entry is, slash-joined from the tree's root, which the in-map
    /// child resolves as the root does, following every link but the last.
    path: Vec<u8>,
    /// The owner and group it is owed.
    owner: Owner,
    /// Which entry held the path when it was recorded. Anything else that has
    /// taken its name since is left alone by [`Reown`].
    entry: EntryId,
}

impl Owed {
    /// `owner`, owed to `entry`, which `path` holds now: slash-joined from the
    /// tree's root.
    pub(crate) fn new(path: Vec<u8>, owner: Owner, entry: EntryId) -> Owed {
        Owed { path, owner, entry }
    }
}

/// The ids an [`Owed`] entry is owed, and the side of the tree's identity map
/// they are stated on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum Owner {
    /// As the host stores them, which is how a carried entry's base holds it.
    /// Read back through the map to the ids they mean inside the tree, as a
    /// copy reads a source tree's (see [`Translation`]). An id the map has no
    /// inside id for cannot be set from inside it either, so the entry keeps
    /// the owner it has: under the single-identity map, that is every id but
    /// the caller's own.
    Host {
        /// The owner.
        uid: u32,
        /// The group.
        gid: u32,
    },
    /// As the tree means them, which is how a package names its owner through
    /// the root's own accounts. An id the map does not hold is refused, naming
    /// the entry, since nothing else could give the entry the owner it states.
    Tree {
        /// The owner.
        uid: u32,
        /// The group.
        gid: u32,
    },
}

/// A re-owning of entries inside the tree at `root`, each given the owner
/// recorded for it, from a child re-entered into the map the tree is owned
/// through.
///
/// The counterpart of a copy for a tree laid down already: nothing is created,
/// and an entry is given the ids its owner names as the tree means them, which
/// a process outside the map cannot do for the reason a copy cannot create such
/// an entry. The child resolves each path from the root, changes nothing but
/// the entry's owner and group, and leaves alone a name that no longer holds
/// the entry recorded; see the copy-in child's `COPY_OWN` frame. Nothing is
/// forked when nothing is left to give.
///
/// `root` is opened by its host path, so a link at any of its components is
/// followed on the host. Every caller passes the root of the tree it is laying
/// down, and never a directory beneath a root that sandboxed code has written.
pub(crate) struct Reown<'a> {
    root: &'a Path,
    ownership: &'a Ownership,
}

impl<'a> Reown<'a> {
    /// A re-owning in the tree at `root`, which is owned through `ownership`.
    pub(crate) fn new(root: &'a Path, ownership: &'a Ownership) -> Reown<'a> {
        Reown { root, ownership }
    }

    /// Gives each entry `owed` names its owner.
    ///
    /// # Errors
    ///
    /// [`ProvisionError::CopyUnprivileged`] where the map cannot be established,
    /// [`ProvisionError::EntryRefused`] for a path longer than a frame carries, and
    /// [`ProvisionError::Io`] for a failure of the child, naming `root`. A
    /// [`Owner::Tree`] id the map does not hold is an
    /// [`EntryRefused`](ProvisionError::EntryRefused) naming the entry.
    pub(crate) fn run(self, owed: &[Owed]) -> Result<(), ProvisionError> {
        let Reown { root, ownership } = self;
        if owed.is_empty() {
            return Ok(());
        }
        let map_source =
            ownership
                .child_map()
                .map_err(|reason| ProvisionError::CopyUnprivileged {
                    path: root.to_path_buf(),
                    reason,
                })?;
        map_source.ensure_writable(root)?;
        let child_map = map_source.child_map();
        let translation = Translation::of(&child_map);

        let mut owing = Vec::new();
        for record in owed {
            let path = root.join(OsStr::from_bytes(&record.path));
            let (uid, gid) = match record.owner {
                Owner::Host { uid, gid } => {
                    let (Some(uid), Some(gid)) =
                        (translation.maps_uid(uid), translation.maps_gid(gid))
                    else {
                        continue;
                    };
                    (uid, gid)
                }
                Owner::Tree { uid, gid } => {
                    if !translation.holds_uid(uid) || !translation.holds_gid(gid) {
                        return Err(ProvisionError::entry_refused(
                            path,
                            format!(
                                "its owner {uid}:{gid} is an id the identity map does not hold"
                            ),
                        ));
                    }
                    (uid, gid)
                }
            };
            // The child resolves the path into a fixed buffer, as it does a hard
            // link's anchor.
            if record.path.len() > LINK_BUF {
                return Err(ProvisionError::entry_refused(
                    path,
                    "the path of an entry to own is longer than a frame can carry",
                ));
            }
            owing.push((record, uid, gid));
        }
        if owing.is_empty() {
            return Ok(());
        }

        let root_c = CString::new(root.as_os_str().as_bytes())
            .map_err(ProvisionError::at("re-owning in", root))?;
        let child = start_copy_in(&root_c, child_map).map_err(|err| failure(err, root))?;
        let mut buffer = vec![0; DATA_BUF];
        let stream = Gathered::new(child.stream(), &mut buffer);
        let mut header = [0u8; frame::header_len(LINK_BUF, OWN_LEN)];
        let sent = owing
            .iter()
            .try_for_each(|(record, uid, gid)| {
                let owner = OwnFrame {
                    uid: *uid,
                    gid: *gid,
                    dev: record.entry.device(),
                    ino: record.entry.inode(),
                }
                .encode();
                put_header(
                    &stream,
                    &mut header,
                    COPY_OWN,
                    &record.path,
                    &[&owner],
                    root,
                )
            })
            .and_then(|()| put(&stream, &[COPY_END], root))
            .and_then(|()| {
                stream
                    .flush()
                    .map_err(ProvisionError::at("re-owning in", root))
            });
        if let Err(err) = sent {
            return Err(cut_short(child, err, root));
        }
        child.finish().map_err(|err| failure(err, root))
    }
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;

    /// An entry to owe an owner, where none is ever looked for.
    fn some_entry() -> EntryId {
        EntryId::of(&rustix::fs::lstat("/").expect("the root directory stats"))
    }

    #[test]
    fn an_owner_the_map_cannot_express_is_passed_over_or_refused_by_where_it_came_from() {
        // Under the single-identity map only root exists. A base's host id the
        // map has no inside id for leaves the entry as its carry left it, which
        // is that map's documented limit; an id a package states for the tree
        // is refused, naming the entry, since nothing else could give it. Both
        // are settled before anything is forked.
        let root = Scratch::new("copyin-reown-unheld");
        let owed = |owner| Owed::new(b"usr/libexec/helper".to_vec(), owner, some_entry());
        let host = owed(Owner::Host {
            uid: u32::MAX - 1,
            gid: u32::MAX - 1,
        });
        assert!(
            Reown::new(&root, &Ownership::default())
                .run(&[host])
                .is_ok()
        );

        let tree = owed(Owner::Tree { uid: 0, gid: 101 });
        match Reown::new(&root, &Ownership::default()).run(&[tree]) {
            Err(ProvisionError::EntryRefused { path, reason }) => {
                assert_eq!(path, root.join("usr/libexec/helper"));
                assert!(reason.contains("0:101"), "{reason}");
            }
            other => panic!("expected the entry refused, got {other:?}"),
        }
    }

    #[test]
    fn a_root_holding_a_nul_is_refused_naming_the_nul() {
        let root = Path::new("/root\0beside");
        let owner = Owner::Tree { uid: 0, gid: 0 };
        let owed = Owed::new(b"etc".to_vec(), owner, some_entry());
        let err = Reown::new(root, &Ownership::default())
            .run(&[owed])
            .expect_err("no path holds a NUL");
        assert!(
            matches!(
                &err,
                ProvisionError::Io { op: "re-owning in", path, source }
                    if path == root
                        && source.kind() == std::io::ErrorKind::InvalidInput
                        && source.to_string().contains("nul byte")
            ),
            "{err:?}",
        );
    }
}
