//! The mount targets a launch creates as placeholders.
//!
//! A file bind needs its target to exist, so where the root ships none the
//! launch creates an empty file for it: the managed `/etc/resolv.conf` bind of
//! host networking, or a file bind a caller configures. The file is the
//! sandbox's contribution, not the root's, and goes once the sandbox is gone.
//! [`created_file_targets`] decides, as a cage is built, which targets those
//! are and where each lands on the host: in a plain root, in an overlay root's
//! upper, or in the upper of an overlay mount. A name the upper had whited out
//! is recorded as such, so that the whiteout can be put back.
//!
//! [`PlaceholderGuard`] removes them once the sandbox that bound onto them is
//! gone: only the files the launch reports creating, only after its supervisor
//! has exited, and none another sandbox still holds. A whiteout a target
//! replaced is put back.

use std::ffi::OsStr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::FlockOperation;

use crate::mechanism::{
    self, CreatedTarget, LaunchPlan, ManagedPlaceholders, ManagedTarget, MountOp,
};
use crate::provision::rooted::Rooted;
use crate::provision::status::Status;
use crate::spec::Landings;

/// The host paths of the mount targets `ops` has to create as empty files.
///
/// A file bind needs its target to exist, so the launch creates one where the
/// root ships none — the managed `/etc/resolv.conf` bind of host networking,
/// and any file bind a caller configures. That file is the sandbox's own
/// contribution, not part of the root, so it is reported here for the caller
/// side to remove once the sandbox is gone.
///
/// Where each lands is [`Landings`]' answer, with every link on its path
/// followed as the launch follows it: in the root, in the upper of an overlay
/// root or of an overlay mounted at a path, or in another mount of the
/// profile's. The path recorded is the one it has there, with no link on it.
///
/// Two targets are deliberately left out, because neither is a file in a layer
/// of the caller's at a path this can name:
///
/// - one already present in the root, which the root ships and the launch
///   therefore does not create. Presence is any entry at the path, a symbolic
///   link included: the launch creates the target with `O_EXCL`, so an entry of
///   any kind is one it leaves alone. For an overlay, presence is what the
///   merged view shows;
/// - one in the mount of an earlier op other than an overlay, which is
///   created inside that mount — a tmpfs that vanishes with the namespace, or a
///   caller's own bind source — rather than in a layer on the host. A hide
///   mounts nothing over a path with nothing at it, so a hidden path counts only
///   where the tree it is in holds an entry there when this asks. A root that
///   changes between the build and the launch can make that answer wrong either
///   way, and neither way removes what the launch did not create: a target
///   counted as covered is not removed, and one counted as a layer's is removed
///   only where the name still holds the file the launch reported creating.
///
/// Directories the launch creates are not placeholders: a mount point directory
/// is part of what a launch contributes to a tree, created at the mode of the
/// directory it stands for, and is left in place.
pub(crate) fn created_file_targets(ops: &[MountOp], landings: &Landings) -> ManagedPlaceholders {
    let targets = ops
        .iter()
        .enumerate()
        .filter_map(|(at, op)| {
            let file = op.create_file.as_deref()?;
            let (layer, path, whiteout) = landings.created_in(ops, at, file)?;
            Some(ManagedTarget {
                file: PathBuf::from(OsStr::from_bytes(file.to_bytes())),
                layer: layer.to_path_buf(),
                path,
                whiteout,
            })
        })
        .collect();
    ManagedPlaceholders { targets }
}

/// Removes the file-bind targets a launch created in the root, once the
/// sandbox that bound onto them is gone.
///
/// A guard of its own, rather than a [`Drop`] on the handles that carry it,
/// because a type implementing `Drop` keeps every borrow it holds live until
/// the end of its scope. [`Running`] borrows the caller's observer, so a `Drop`
/// there would stop a caller from reading its own observer after waiting — the
/// ordinary way to collect captured output. The guard borrows nothing, so
/// dropping it observes nothing.
///
/// What it removes is what the setup reported creating, and only once the
/// supervisor has exited. A bind holds the name it was made over, not only the
/// file: unlinking the name unmounts every mount on it, in every mount
/// namespace, the sandbox's nested one included. Removed while the sandbox
/// runs, a target would take the sandbox's bind with it: its
/// `/etc/resolv.conf`, or a writable file bind whose later writes would land in
/// the root instead. With a PID namespace the supervisor's exit is the whole
/// sandbox's. Without one it is the command's, and a descendant that outlives
/// the command is beyond the library's reach here as everywhere.
///
/// Two sandboxes on one root can share a target: the first creates it, and the
/// second finds it already there. Each holds a shared lock on it, and a removal
/// takes an exclusive one first, so the first's teardown leaves a target the
/// second still holds; see [`remove_placeholder`]. That target then stays in
/// the root for good, since the second did not create it and removes nothing
/// it did not create. Without a PID namespace the second holds its lock only
/// until its command executes, and from then on the first's teardown can
/// unmount the second's bind.
///
/// [`Running`]: crate::Running
#[derive(Default)]
pub(crate) struct PlaceholderGuard {
    /// The targets the launch created and the caller side can name.
    created: Vec<Placeholder>,
    /// The supervisor, whose exit frees them; `None` where no process of the
    /// launch is left.
    supervisor: Option<OwnedFd>,
}

/// One target a launch created: where it is, which file it is, and whether
/// creating it replaced an overlay whiteout that removing it puts back.
struct Placeholder {
    /// The writable layer it was created in, which [`path`](Self::path) is
    /// relative to.
    layer: PathBuf,
    /// The path, relative to its layer.
    path: PathBuf,
    /// The created file's inode number; see [`CreatedTarget`].
    ino: u64,
    /// Whether the upper held a whiteout at the path before the launch.
    whiteout: bool,
}

impl PlaceholderGuard {
    /// The guard for the targets `created` reports of a launch of `plan`,
    /// freed by the exit of `supervisor`, or at once where there is none.
    pub(crate) fn new(
        plan: &LaunchPlan,
        created: &[CreatedTarget],
        supervisor: Option<BorrowedFd<'_>>,
    ) -> PlaceholderGuard {
        PlaceholderGuard::of(&plan.managed_placeholders, &plan.ops, created, supervisor)
    }

    /// [`new`](Self::new), from the two parts of the plan it reads.
    ///
    /// A report names the mount op that created a target, and `managed` says
    /// which of those the caller side can name in the root's writable layer: a
    /// target under an earlier mount is that mount's, not the root's. A
    /// supervisor whose pidfd cannot be duplicated cannot be watched, so its
    /// targets are kept rather than removed early.
    pub(crate) fn of(
        managed: &ManagedPlaceholders,
        ops: &[MountOp],
        created: &[CreatedTarget],
        supervisor: Option<BorrowedFd<'_>>,
    ) -> PlaceholderGuard {
        let supervisor = match supervisor.map(|fd| fd.try_clone_to_owned()) {
            None => None,
            Some(Ok(fd)) => Some(fd),
            Some(Err(_)) => return PlaceholderGuard::default(),
        };
        let created = created
            .iter()
            .filter_map(|target| {
                let file = ops.get(target.op)?.create_file.as_ref()?;
                let file = Path::new(OsStr::from_bytes(file.to_bytes()));
                let managed = managed
                    .targets
                    .iter()
                    .find(|managed| managed.file == file)?;
                Some(Placeholder {
                    layer: managed.layer.clone(),
                    path: managed.path.clone(),
                    whiteout: managed.whiteout,
                    ino: target.ino,
                })
            })
            .collect();
        PlaceholderGuard {
            created,
            supervisor,
        }
    }
}

impl Drop for PlaceholderGuard {
    fn drop(&mut self) {
        if self.created.is_empty() {
            return;
        }
        if let Some(supervisor) = &self.supervisor
            && !mechanism::has_exited(supervisor.as_fd())
        {
            return;
        }
        // One descriptor for each layer, which every path in it is resolved
        // against; nothing here walks the host's own tree.
        let mut layers: Vec<(&Path, Option<Rooted>)> = Vec::new();
        for placeholder in &self.created {
            let at = match layers
                .iter()
                .position(|(layer, _)| *layer == placeholder.layer)
            {
                Some(at) => at,
                None => {
                    let layer = placeholder.layer.as_path();
                    layers.push((layer, Rooted::open(layer).ok()));
                    layers.len() - 1
                }
            };
            let Some(root) = &layers[at].1 else {
                continue;
            };
            remove_placeholder(root, placeholder);
            // A target created over an overlay whiteout replaced it; the
            // whiteout goes back once the target is gone. A name still
            // occupied, by a target that was not removed, refuses the
            // whiteout, and is left as it is.
            if placeholder.whiteout {
                let _ = root.whiteout(&placeholder.path);
            }
        }
    }
}

/// Removes one target the launch created in the root, if the name still holds
/// the file it created and no other sandbox is bound onto it.
///
/// The path is relative to `root` and is resolved against it by [`Rooted`],
/// with `openat2` and `RESOLVE_IN_ROOT` — the containment the sandbox stage
/// gives every mount target, for the same reason. A root filesystem is entitled
/// to hold an absolute symbolic link (`./etc -> /etc` in an unpacked tarball, an
/// `/etc/resolv.conf` pointing into a resolver's runtime directory), and
/// joining the two into one host path would have that link resolve against the
/// *host's* root on this side of the fork, which is where the unlink would
/// then land.
///
/// Only an empty regular file with the inode number the setup reported is
/// removed.
/// The target a launch creates is empty and stays that way: the bind covers it
/// for the sandbox's whole life, and the mount is confined to the sandbox's own
/// namespace, so nothing can write through it. Anything else at the name
/// arrived from elsewhere and belongs to whoever put it there.
///
/// The file is opened and locked before it is removed. Every sandbox that binds
/// onto a regular file holds a shared lock on it: the init for the sandbox's
/// whole life, and, without a PID namespace, the command process only until it
/// executes. On a root two sandboxes share, a target this launch created and
/// the other then bound onto refuses the exclusive lock here while the other
/// holds it, and stays in the root rather than unmounting the other's bind.
///
/// On an overlay the other sandbox's lock is on its overlay's own file, and the
/// lock here, on the upper's, does not meet it: the file is removed from the
/// upper. The other sandbox's bind stands on its overlay's entry, which that
/// removal does not unmount, so it keeps the bind regardless.
///
/// Best-effort, like the teardown around it. A failure leaves a file the rootfs
/// did not ship, which is untidy but not a failure of the launch itself.
fn remove_placeholder(root: &Rooted, placeholder: &Placeholder) {
    let ours = |stat: &Status| stat.is_empty_file() && stat.id().inode() == placeholder.ino;
    let Ok(file) = root.reader(&placeholder.path) else {
        return;
    };
    match rustix::fs::fstat(&file) {
        Ok(stat) if ours(&Status::of(stat)) => {}
        _ => return,
    }
    // A lock on the target itself rather than a lock file, so not
    // `provision::staging::lock_exclusive`'s to take: it is only tried, through the
    // descriptor whose inode was just checked, and a refusal is an answer.
    #[expect(clippy::disallowed_methods)]
    let unheld = rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive);
    if unheld.is_err() {
        return;
    }
    let _ = root.remove_if(&placeholder.path, ours);
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;
    use crate::mechanism::MountAction;
    use crate::running::fixture::pidfd_of;

    #[test]
    fn a_placeholder_goes_once_its_sandbox_is_gone_and_no_other_holds_it() {
        // Unlinking a name unmounts every bind onto it, in every mount
        // namespace, so a target goes only once the supervisor has exited and
        // no other sandbox holds the shared lock a bind onto it takes, and only
        // while the name still holds the file the launch created.
        let dir = Scratch::new("placeholder-guard");
        std::fs::create_dir(dir.join("etc")).expect("the scratch tree is writable");
        let target = dir.join("etc/target");
        let managed = ManagedPlaceholders {
            targets: vec![ManagedTarget {
                file: PathBuf::from("etc/target"),
                layer: dir.path().to_path_buf(),
                path: PathBuf::from("etc/target"),
                whiteout: false,
            }],
        };
        let ops = [MountOp {
            dirs: Vec::new(),
            create_file: Some(c"etc/target".to_owned()),
            action: MountAction::Bind {
                source: c"/etc/hostname".to_owned(),
                target: c"etc/target".to_owned(),
                read_only: true,
                noexec: false,
            },
        }];
        let created_now = |path: &std::path::Path| {
            let file = rustix::fs::stat(path).expect("the target exists");
            [CreatedTarget {
                op: 0,
                ino: file.st_ino,
            }]
        };
        std::fs::write(&target, b"").expect("the target is creatable");
        let created = created_now(&target);

        // The supervisor still runs.
        let mut supervisor = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("a process to stand for the supervisor");
        let pidfd = pidfd_of(&supervisor);
        drop(PlaceholderGuard::of(
            &managed,
            &ops,
            &created,
            Some(pidfd.as_fd()),
        ));
        assert!(target.exists(), "removed while the supervisor ran");

        // The supervisor is gone, and another sandbox is bound onto the target.
        supervisor.kill().expect("the stand-in is killed");
        supervisor.wait().expect("the stand-in is reaped");
        let other = std::fs::File::open(&target).expect("the target opens");
        // The shared lock a sandbox bound onto the target holds, which is
        // what is under test rather than a lock file.
        #[expect(clippy::disallowed_methods)]
        let shared = rustix::fs::flock(&other, FlockOperation::LockShared);
        shared.expect("the lock is taken");
        drop(PlaceholderGuard::of(
            &managed,
            &ops,
            &created,
            Some(pidfd.as_fd()),
        ));
        assert!(target.exists(), "removed while another sandbox held it");
        drop(other);

        // Another file has taken the name: created before the old one went, so
        // it cannot reuse its inode.
        std::fs::write(dir.join("etc/replacement"), b"").expect("the scratch tree is writable");
        std::fs::rename(dir.join("etc/replacement"), &target).expect("the rename succeeds");
        drop(PlaceholderGuard::of(
            &managed,
            &ops,
            &created,
            Some(pidfd.as_fd()),
        ));
        assert!(target.exists(), "removed a file the launch did not create");

        // The file the launch created, its sandbox gone and nobody holding it.
        let created = created_now(&target);
        drop(PlaceholderGuard::of(
            &managed,
            &ops,
            &created,
            Some(pidfd.as_fd()),
        ));
        assert!(!target.exists(), "the launch's own target was left behind");
    }
}
