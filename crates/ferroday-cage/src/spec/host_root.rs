//! A sandbox rooted on the host's own tree: the paths it hides by default,
//! and its mount targets held to what that root allows, since the launch
//! creates nothing in the host's tree.

use std::ffi::{CStr, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use super::landing::{Found, Landings};
use super::target::{join_target, sandbox_path};
use crate::error::{ConfigError, Error};
use crate::mechanism::{Arrival, MountAction, MountOp, RootPlan};

/// The paths the [host's own root](crate::spec::CageBuilder::host_rootfs) hides
/// by default: where the host keeps its users' credentials and its live
/// sockets, which a read-only mount does not stop a `connect` to.
///
/// `/proc`, `/dev` and `/tmp` are not here because the managed profile
/// replaces each with one of the sandbox's own; [`HOST_ROOT_REPLACED`] hides
/// the host's where it does not. A [`ConfigError::RevealUnhidden`] names both
/// lists as they stand.
pub(crate) const HOST_ROOT_HIDDEN: [&str; 5] = ["/home", "/root", "/run", "/var/run", "/var/tmp"];

/// The paths the managed profile mounts a filesystem of the sandbox's own at,
/// which the [host's own root](crate::spec::CageBuilder::host_rootfs) hides by
/// default where the profile is in place but the mount is turned off: the
/// host's own `/dev` carries its devices, `/dev/shm` among them, its `/tmp` the
/// sockets a desktop session listens on, and its `/proc` every host process.
pub(crate) const HOST_ROOT_REPLACED: [&str; 3] = ["/proc", "/dev", "/tmp"];

/// Holds a host-rooted sandbox's ops to what that root allows: the launch
/// creates nothing in the host's tree.
///
/// Each op's target is placed where the launch will find it, as [`Landings`]
/// reads it: with every link on its path followed, in the mount of an earlier op
/// or in the host's own tree. Inside a fresh filesystem of the sandbox's
/// own, a hidden directory or the managed `/tmp` for instance, or inside an
/// overlay mounted at a path, whose upper is the caller's, the directories and
/// the file the target needs below that mount are created as on any root, and
/// those above it are already there. Anywhere else the target is in
/// the host's tree, or in a tree a mount brought, which is the host's too, so
/// nothing is created and the target must exist: it is looked up on the host,
/// through a bind's source where a bind brought the tree, and refused with
/// [`ConfigError::MountTargetMissing`] when it is not there. A symbolic link
/// there could only be made in the host's tree, so it is refused, with
/// [`ConfigError::SymlinkInHostRoot`], unless the same link already stands,
/// which the launch leaves as it is. A tree a raw mount brought is not looked
/// into; the launch fails at the target if it is missing.
///
/// A hidden path and a read-only one create nothing. A hidden path that leads
/// to nothing hides nothing at launch, so it covers nothing beneath it here
/// either: a target beneath it is wherever it would be with no hide.
pub(super) fn settle_host_root_targets(ops: &mut [MountOp]) -> Result<(), Error> {
    let landings = Landings::read(ops, &RootPlan::HostReadOnly);
    for at in 0..ops.len() {
        let (target, found) = match &ops[at].action {
            MountAction::ReadOnly { .. } | MountAction::Hide { .. } => continue,
            MountAction::Symlink { parent, leaf, .. } => {
                let path = join_target(parent, leaf);
                let found = landings.named(ops, at, &path);
                (path, found)
            }
            MountAction::Tmpfs { target, .. }
            | MountAction::Procfs { target }
            | MountAction::Devpts { target, .. }
            | MountAction::Bind { target, .. }
            | MountAction::Raw { target, .. }
            | MountAction::Overlay { target, .. }
            | MountAction::File { target, .. } => (target.clone(), landings.found(at).cloned()),
        };
        // A fresh filesystem is the sandbox's own, and what is created beneath
        // an overlay lands in its upper, a directory of the caller's: neither
        // is the host's tree.
        let within = found.as_ref().and_then(Found::within).filter(|within| {
            matches!(
                ops[*within].action.arrival(),
                Some((_, Arrival::Fresh | Arrival::Overlay))
            )
        });
        if let Some(within) = within {
            let inside = |path: &CStr| landings.is_inside(ops, at, path, within);
            let dirs: Vec<bool> = ops[at]
                .dirs
                .iter()
                .map(|dir| inside(&join_target(&dir.parent, &dir.leaf)))
                .collect();
            let creates = ops[at].create_file.as_deref().is_some_and(inside);
            let op = &mut ops[at];
            let mut keep = dirs.into_iter();
            op.dirs.retain(|_| keep.next().unwrap_or(false));
            op.create_file = op.create_file.take().filter(|_| creates);
            continue;
        }
        let named = sandbox_path(&target);
        // What the trees could not be read far enough to place is looked up on
        // the host by its own name.
        let host_path = match &found {
            Some(found) => landings.host_path(found),
            None => Some(named.clone()),
        };
        let op = &mut ops[at];
        op.dirs.clear();
        op.create_file = None;
        let Some(host_path) = host_path else {
            continue;
        };
        match &op.action {
            MountAction::Symlink { content, .. } => {
                let standing = std::fs::read_link(&host_path)
                    .is_ok_and(|link| link.as_os_str().as_bytes() == content.as_bytes());
                if !standing {
                    return Err(ConfigError::SymlinkInHostRoot {
                        path: named,
                        target: PathBuf::from(OsStr::from_bytes(content.as_bytes())),
                    }
                    .into());
                }
            }
            _ => {
                std::fs::metadata(&host_path).map_err(|source| {
                    ConfigError::MountTargetMissing {
                        target: named,
                        source,
                    }
                })?;
            }
        }
    }
    Ok(())
}
