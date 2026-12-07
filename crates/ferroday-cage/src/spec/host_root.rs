//! A sandbox rooted on the host's own tree: the paths it hides by default,
//! and its mount targets held to what that root allows, since the launch
//! creates nothing in the host's tree.

use std::ffi::{CStr, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use super::target::{covers, join_target, sandbox_path};
use crate::error::{ConfigError, Error};
use crate::mechanism::{Arrival, Cover, MountAction, MountOp, latest_cover};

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
/// Each op's target is placed by the latest op before it whose arrival covers
/// it, as the launch will find it. Inside a fresh filesystem of the sandbox's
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
/// which the launch leaves as it is. A tree a raw
/// mount or a read-only path brought is not looked into; the launch fails at
/// the target if it is missing.
///
/// A hidden path and a read-only one create nothing. A hidden path is looked up
/// as a target is, and one missing there hides nothing at launch, so it covers
/// nothing beneath it here either: a target beneath it is the host's to hold.
pub(super) fn settle_host_root_targets(ops: &mut [MountOp]) -> Result<(), Error> {
    // The ops that bring nothing to rest at launch: a hide of a missing path.
    let mut hides_nothing = vec![false; ops.len()];
    for at in 0..ops.len() {
        let target = match &ops[at].action {
            MountAction::ReadOnly { .. } => continue,
            MountAction::Symlink { parent, leaf, .. } => join_target(parent, leaf),
            MountAction::Hide { target, .. }
            | MountAction::Tmpfs { target, .. }
            | MountAction::Procfs { target }
            | MountAction::Devpts { target, .. }
            | MountAction::Bind { target, .. }
            | MountAction::Raw { target, .. }
            | MountAction::Overlay { target, .. }
            | MountAction::File { target, .. } => target.clone(),
        };
        let cover = latest_cover(&ops[..at], &target, |cover| !hides_nothing[cover.at]);
        let host_path = match cover {
            // A fresh filesystem is the sandbox's own, and what is created
            // beneath an overlay lands in its upper, a directory of the
            // caller's: neither is the host's tree.
            Some(Cover {
                over,
                arrival: Arrival::Fresh | Arrival::Overlay,
                ..
            }) => {
                let over = over.to_owned();
                let inside = |path: &CStr| path != over.as_c_str() && covers(&over, path);
                let op = &mut ops[at];
                op.dirs
                    .retain(|dir| inside(&join_target(&dir.parent, &dir.leaf)));
                if op.create_file.as_deref().is_some_and(|file| !inside(file)) {
                    op.create_file = None;
                }
                continue;
            }
            Some(Cover {
                op:
                    MountOp {
                        action: MountAction::Bind { source, .. },
                        ..
                    },
                arrival: Arrival::Tree,
                rest,
                ..
            }) => {
                let source = Path::new(OsStr::from_bytes(source.as_bytes()));
                Some(match rest.to_bytes() {
                    [] => source.to_path_buf(),
                    rest => source.join(OsStr::from_bytes(rest)),
                })
            }
            Some(Cover {
                arrival: Arrival::Tree,
                ..
            }) => None,
            None => Some(sandbox_path(&target)),
        };
        // A hide follows a link at its path, as the launch's lookup does, and
        // what is not found hides nothing. Anything else found, or a lookup
        // that fails otherwise, is left for the launch to hide or fail on.
        if let MountAction::Hide { .. } = ops[at].action {
            hides_nothing[at] = host_path.is_some_and(|path| {
                std::fs::metadata(path).is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound)
            });
            continue;
        }
        let op = &mut ops[at];
        op.dirs.clear();
        op.create_file = None;
        let Some(host_path) = host_path else {
            continue;
        };
        let named = sandbox_path(&target);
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
