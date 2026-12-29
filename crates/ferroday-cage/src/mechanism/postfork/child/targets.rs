//! What the setup makes for a mount to land on, or to cover a path with.
//!
//! A mount target the root does not ship is created at exactly its mode,
//! whatever the umask, and an entry the root ships is left as it is
//! ([`create_mount_dir`], [`create_mount_file`]). A file bind's target is
//! reported to the caller, which removes it with the sandbox, and held under a
//! shared lock so that a teardown removing it and a launch binding onto it
//! cannot cross ([`hold_file_target`]). A path is hidden under an empty tmpfs
//! or an empty file of the launch's own, and contents are placed over a file
//! from a file of the launch's own ([`hide`], [`place_file`], [`own_file`]).

use std::ffi::CStr;
use std::os::fd::{AsFd, BorrowedFd, IntoRawFd, OwnedFd};

use rustix::fs::{self, Mode, OFlags};
use rustix::io::Errno;
use rustix::mount::{self, UnmountFlags};
use rustix::thread;

use super::super::frame;
use super::mount::{Setattr, attach, attach_read_only, empty_tmpfs, open_in_root_with};
use super::stack::fd_path;
use crate::error::SetupStep;
use crate::mechanism::protocol::report_created;

/// Creates one mount-target directory at exactly `mode`, leaving an existing
/// entry — directory or symlink — untouched.
///
/// The mode is set again after the `mkdir` because `mkdir` narrows it by the
/// process umask, and the mount point outlives the sandbox: a launch under
/// `umask 077` would otherwise leave a `0700` `/tmp` in the rootfs for a
/// provisioned tree to carry forward. Setting it only on the directory this
/// call just created keeps the rootfs's own modes intact — the tree owns what
/// it ships, the sandbox owns what it creates.
///
/// It is set through a descriptor rather than by name, for the reason
/// [`create_mount_file`] uses `fchmod`: a path-wise `chmodat` follows a symlink
/// at the leaf, so a host process racing the window between the `mkdir` and the
/// mode would have a path of its choosing chmod-ed instead. `O_NOFOLLOW` refuses
/// a leaf replaced by a symlink outright, and `O_DIRECTORY` refuses one replaced
/// by anything that is not a directory.
pub(super) fn create_mount_dir(dir: BorrowedFd<'_>, leaf: &CStr, mode: Mode) -> Result<(), Errno> {
    match fs::mkdirat(dir, leaf, mode) {
        Ok(()) => {
            let created = crate::provision::containment::open_child_dir(dir, leaf, OFlags::RDONLY)?;
            fs::fchmod(&created, mode)
        }
        Err(Errno::EXIST) => Ok(()),
        Err(errno) => Err(errno),
    }
}

/// The mode a file bind's created target carries. It exists for its mount to
/// cover and is taken away with the sandbox, so the value matters only for the
/// window before the mount and for a caller inspecting the tree in between.
const FILE_TARGET_MODE: fs::RawMode = 0o644;

/// Creates a file bind's target, empty and at exactly `mode`, leaving an entry
/// the root already ships — of any kind — untouched. Returns the created file,
/// or `None` where an entry was already there.
///
/// `O_EXCL` is what keeps the created file at the path the caller side
/// recorded. `RESOLVE_IN_ROOT` scopes symlink resolution to the root but does
/// not suppress it, so a plain `O_CREAT` on a root that ships this target as a
/// symlink would create the file at the link's destination instead — a path the
/// caller side does not know, so a file the root never had would be left behind
/// when the sandbox is gone (see [`LaunchPlan::managed_placeholders`]). With
/// `O_EXCL` an entry already at the path, symbolic link included, answers
/// `EEXIST`: there is nothing to create, and the bind that follows resolves the
/// path as the root intends.
///
/// The mode is set again after the create for the reason
/// [`create_mount_dir`] sets it again after the `mkdir`: `O_CREAT` narrows it by
/// the process umask. Only a file this call just created is chmod-ed, so a mode
/// the root ships is never rewritten.
///
/// The file is opened for reading, though it is created: nothing is written to
/// it, and the descriptor [`hold_file_target`] keeps open for its lock must not
/// count as a writer, which would refuse an
/// [empty root](crate::CageBuilder::empty_rootfs)'s read-only remount with
/// `EBUSY`.
///
/// [`LaunchPlan::managed_placeholders`]: crate::mechanism::LaunchPlan::managed_placeholders
fn create_mount_file(
    root: BorrowedFd<'_>,
    path: &CStr,
    mode: Mode,
) -> Result<Option<OwnedFd>, Errno> {
    match open_in_root_with(
        root,
        path,
        OFlags::CREATE | OFlags::EXCL | OFlags::RDONLY | OFlags::CLOEXEC,
        mode,
    ) {
        Ok(file) => {
            fs::fchmod(&file, mode)?;
            Ok(Some(file))
        }
        Err(Errno::EXIST) => Ok(None),
        Err(errno) => Err(errno),
    }
}

/// How long, in all, [`hold_file_target`] waits for another sandbox's teardown
/// to finish removing a target before it binds without a lock.
///
/// A teardown holds its lock for an open, a `stat` and an unlink, so a wait
/// this long is one the teardown's process spent descheduled on a loaded host.
/// The bound keeps a lock held for longer, which only a process sharing the
/// root and taking one of its own holds, from stalling the launch.
const TARGET_PATIENCE: std::time::Duration = std::time::Duration::from_secs(1);

/// How long [`hold_file_target`] sleeps between looks at a target whose lock
/// a teardown holds.
const TARGET_INTERVAL: std::time::Duration = std::time::Duration::from_millis(1);

/// The most looks [`hold_file_target`] takes at a target: one per
/// [`TARGET_INTERVAL`] of [`TARGET_PATIENCE`], which also bounds a name that
/// keeps vanishing between a create and a look.
const TARGET_ATTEMPTS: u128 = TARGET_PATIENCE.as_nanos() / TARGET_INTERVAL.as_nanos();

/// Makes sure a file bind's target exists, reports it to the caller side if
/// this call created it, and holds a shared lock on a regular-file target for
/// as long as this process keeps its descriptors. `name` is the target in
/// `directory`, and `reach` opens what it leads to, a link at the name
/// followed as the command follows it.
///
/// A target this call creates is the launch's own, and the caller side removes
/// it once the sandbox is gone; see
/// [`LaunchPlan::managed_placeholders`](crate::mechanism::LaunchPlan::managed_placeholders).
/// Its identity goes back with it, so the removal can tell this file from one
/// that later took its name. With no `report_fd` the directory is in a mount
/// that is the launch's alone: a target created there goes with the mount, so
/// it is neither reported nor locked.
///
/// A target already at the path is the root's own, or another sandbox's on a
/// root two of them share: the first to bind creates it, the second finds it,
/// and the first's teardown must not remove it while the second can still be
/// running, since unlinking a name unmounts every bind onto it. The shared lock
/// is how the second says so. A teardown takes an exclusive lock before it
/// removes anything and leaves a target any sandbox still holds. One whose lock
/// is refused here holds an exclusive one and is removing the target, so the
/// target is created anew once it is gone, looked at again every
/// [`TARGET_INTERVAL`] for up to [`TARGET_PATIENCE`] before the bind goes ahead
/// without a lock.
///
/// Through an overlay, a root or one mounted at a path, the lock is taken on
/// the overlay's own file, which a teardown does not meet: it removes the file
/// from the upper, under a lock of the upper's file. Another sandbox's bind
/// onto that target stands on its own overlay's entry, which removing the
/// upper's file does not unmount, so it keeps its bind all the same.
///
/// The lock lasts as long as a descriptor for the file in this process, so the
/// descriptor is left open. The init keeps it for the sandbox's whole life. The
/// command process, which sets the sandbox up where there is no PID namespace,
/// keeps it until it executes: every descriptor here closes on exec, and none
/// may reach the command.
///
/// Post-fork safe: raw syscalls only.
pub(super) fn hold_file_target(
    directory: BorrowedFd<'_>,
    name: &CStr,
    op: usize,
    report_fd: Option<BorrowedFd<'_>>,
    reach: impl Fn() -> Result<OwnedFd, Errno>,
) -> Result<(), Errno> {
    let interval = thread::Timespec {
        tv_sec: i64::try_from(TARGET_INTERVAL.as_secs()).unwrap_or(0),
        tv_nsec: TARGET_INTERVAL.subsec_nanos().into(),
    };
    for _ in 0..TARGET_ATTEMPTS {
        if let Some(file) =
            create_mount_file(directory, name, Mode::from_raw_mode(FILE_TARGET_MODE))?
        {
            let Some(report_fd) = report_fd else {
                return Ok(());
            };
            // A file nobody else has opened yet: the lock cannot be refused.
            let _ = share_target(&file);
            report_created(report_fd, op, &fs::fstat(&file)?);
            let _ = file.into_raw_fd();
            return Ok(());
        }
        let found = match reach() {
            Ok(found) => found,
            // A name that leads nowhere: removed since the create found it,
            // to be created again, or a link to nothing, which is the root's.
            Err(Errno::NOENT) => {
                let entry = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
                match fs::openat(directory, name, entry, Mode::empty()) {
                    Err(Errno::NOENT) => continue,
                    _ => return Ok(()),
                }
            }
            Err(errno) => return Err(errno),
        };
        if fs::FileType::from_raw_mode(fs::fstat(&found)?.st_mode) != fs::FileType::RegularFile {
            // Not a file a launch creates, so not one a teardown removes.
            return Ok(());
        }
        // Reopened through the descriptor rather than the path, so the file
        // locked is the file found; an `O_PATH` descriptor takes no lock. A
        // file this stage cannot open for reading is no placeholder, which a
        // launch creates readable: it is the root's own, as a root-shipped
        // `/etc/shadow` is, which no teardown removes, so the bind goes ahead
        // without a lock, as it does where the lock is refused.
        let Ok(file) = fs::open(
            fd_path(&found).as_cstr(),
            OFlags::RDONLY | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return Ok(());
        };
        match share_target(&file) {
            // Granted after a teardown let go of it, the file may be unlinked
            // already, and the name then holds nothing of this lock's.
            Ok(()) if fs::fstat(&file)?.st_nlink == 0 => continue,
            Ok(()) => {
                let _ = file.into_raw_fd();
                return Ok(());
            }
            Err(Errno::WOULDBLOCK) => {
                let _ = thread::nanosleep(&interval);
            }
            Err(_) => return Ok(()),
        }
    }
    Ok(())
}

/// Takes a shared lock on a file-bind target, without waiting.
///
/// A lock on the file a bind covers rather than a lock file, so not
/// `provision::staging::lock_exclusive`'s to take: it is shared among the sandboxes
/// bound onto the file, never waited for, and taken after the fork, where that
/// helper's path handling cannot run.
fn share_target(file: &OwnedFd) -> Result<(), Errno> {
    #[expect(clippy::disallowed_methods)]
    let taken = fs::flock(file, fs::FlockOperation::NonBlockingLockShared);
    taken
}

/// Hides what `target` names, a directory where `directory` says so: an empty
/// tmpfs over a directory, and an empty read-only file of the launch's own over
/// anything else.
///
/// Returns what it mounted there: a hidden directory's tmpfs, writable, so that
/// a later op can still make a mount point in it, which the setup makes
/// read-only once the profile is in place, or the file. A hidden file is
/// read-only from the start: nothing is made in a file. `root` is the new root,
/// which the file is made beside; see [`own_file`].
pub(super) fn hide(
    root: BorrowedFd<'_>,
    target: BorrowedFd<'_>,
    directory: bool,
    setattr: Setattr,
) -> Result<OwnedFd, (SetupStep, Errno)> {
    let failed = |errno| (SetupStep::HidePath, errno);
    if directory {
        let tmpfs = empty_tmpfs(OWN_TMPFS_ATTRIBUTES).map_err(failed)?;
        attach(tmpfs.as_fd(), target).map_err(failed)?;
        return Ok(tmpfs);
    }
    let file = own_file(root, &[]).map_err(failed)?;
    attach_read_only(file, target, SetupStep::HidePath, setattr)
}

/// Places a read-only file of the launch's own, holding `contents`, over the
/// file `target` names, which must exist: the build has the launch create it
/// where the tree holds nothing there. Returns the file's mount. `root` is the
/// new root, which the file is made beside; see [`own_file`].
pub(super) fn place_file(
    root: BorrowedFd<'_>,
    target: BorrowedFd<'_>,
    contents: &[u8],
    setattr: Setattr,
) -> Result<OwnedFd, (SetupStep, Errno)> {
    let file = own_file(root, contents).map_err(|errno| (SetupStep::PlaceFile, errno))?;
    attach_read_only(file, target, SetupStep::PlaceFile, setattr)
}

/// A regular file holding `contents`, as a detached mount of its own ready to
/// attach over a target: what a hidden file and a placed one are bound from.
///
/// The file is created in a tmpfs of its own, so the command sees a regular
/// file, not a device, and nothing of the host's holds it. A clone of a path is
/// taken only of a mount attached in the caller's mount namespace, so that
/// tmpfs is attached for the moment the clone takes, stacked on the root mount
/// `root` names, where no lookup crosses it, and detached again at once: a
/// lookup that starts at a mount's root does not cross a mount stacked on that
/// root.
fn own_file(root: BorrowedFd<'_>, contents: &[u8]) -> Result<OwnedFd, Errno> {
    let tmpfs = empty_tmpfs(OWN_TMPFS_ATTRIBUTES)?;
    let file = fs::openat(
        &tmpfs,
        OWN_FILE,
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC,
        Mode::from_raw_mode(OWN_FILE_MODE),
    )?;
    frame::write_plain(file.as_fd(), contents)?;
    drop(file);
    attach(tmpfs.as_fd(), root)?;
    let clone = mount::open_tree(
        &tmpfs,
        OWN_FILE,
        mount::OpenTreeFlags::OPEN_TREE_CLONE | mount::OpenTreeFlags::OPEN_TREE_CLOEXEC,
    );
    let detached = mount::unmount(fd_path(&tmpfs).as_cstr(), UnmountFlags::DETACH);
    let clone = clone?;
    detached?;
    Ok(clone)
}

/// What a tmpfs of the launch's own carries: nothing in it is a device, set-id
/// or executable.
const OWN_TMPFS_ATTRIBUTES: mount::MountAttrFlags = mount::MountAttrFlags::MOUNT_ATTR_NOSUID
    .union(mount::MountAttrFlags::MOUNT_ATTR_NODEV)
    .union(mount::MountAttrFlags::MOUNT_ATTR_NOEXEC);

/// The name of a file of the launch's own, inside its own tmpfs.
const OWN_FILE: &CStr = c"file";

/// The mode of a file of the launch's own: an ordinary file's.
const OWN_FILE_MODE: u32 = 0o644;

#[cfg(test)]
mod tests {
    use rustix::pipe::PipeFlags;

    use super::*;
    use crate::mechanism::postfork::child::fixture::open_root;
    use crate::mechanism::postfork::child::mount::open_in_root;
    use ferroday_cage_testkit::scratch::Scratch;
    use ferroday_cage_testkit::scratch::mode_of;

    #[test]
    fn a_mount_point_is_created_at_exactly_its_mode() {
        // The umask must not decide a mode the sandbox contributes: the mount
        // point outlives the sandbox, so a launch under `umask 077` would leave
        // a 0700 `/tmp` behind for a provisioned tree to carry forward. 0777 is
        // the value that shows it, since a umask conventionally clears write
        // bits and `mkdir` would otherwise land on 0755.
        let dir = Scratch::new("mount-dir-mode");
        let root = open_root(dir.path());

        create_mount_dir(root.as_fd(), c"created", Mode::from_raw_mode(0o777))
            .expect("a mount point the root does not ship is created");

        assert_eq!(mode_of(dir.join("created")), 0o777);
        assert!(dir.join("created").is_dir());
    }

    #[test]
    fn a_mount_point_the_root_ships_is_left_exactly_as_it_is() {
        // The tree owns what it ships and the sandbox owns what it creates, so
        // an existing directory keeps its mode however the profile spells the
        // mount point's.
        use std::os::unix::fs::PermissionsExt;

        let dir = Scratch::new("mount-dir-shipped");
        let root = open_root(dir.path());
        std::fs::create_dir(dir.join("shipped")).expect("the directory is creatable");
        std::fs::write(dir.join("shipped/kept"), b"the root's own").expect("the file is writable");
        std::fs::set_permissions(dir.join("shipped"), std::fs::Permissions::from_mode(0o700))
            .expect("the directory's mode is settable");

        create_mount_dir(root.as_fd(), c"shipped", Mode::from_raw_mode(0o777))
            .expect("a mount point the root ships is not an error");

        assert_eq!(mode_of(dir.join("shipped")), 0o700);
        assert_eq!(
            std::fs::read(dir.join("shipped/kept")).expect("the entry is readable"),
            b"the root's own",
        );
    }

    #[test]
    fn a_mount_point_the_root_ships_as_a_symlink_is_left_alone() {
        // A symbolic link to a directory is a mount point the root arranged
        // that way — the merged-`/usr` layout is the common case — so it is
        // satisfied rather than replaced, and its mode is never rewritten
        // through it.
        let dir = Scratch::new("mount-dir-symlink");
        let root = open_root(dir.path());
        std::fs::create_dir(dir.join("real")).expect("the directory is creatable");
        std::os::unix::fs::symlink("real", dir.join("linked"))
            .expect("the symbolic link is creatable");

        create_mount_dir(root.as_fd(), c"linked", Mode::from_raw_mode(0o777))
            .expect("an entry the root ships is not an error, whatever kind it is");

        assert!(
            std::fs::symlink_metadata(dir.join("linked"))
                .expect("the link is still there")
                .is_symlink(),
            "the root's own symbolic link was replaced",
        );
        assert_ne!(
            mode_of(dir.join("real")),
            0o777,
            "the mode was set through the link",
        );
    }

    #[test]
    fn a_file_bind_target_is_created_at_exactly_its_mode() {
        // The umask must not decide a mode the sandbox contributes, for the
        // reason a mount point's mode is set again after the `mkdir`. 0666 is
        // the value that shows it: a umask conventionally clears write bits, so
        // an `O_CREAT` left to decide the mode lands on 0644 under the usual
        // `022` and on 0664 under the `002` of a user-private-group host.
        let dir = Scratch::new("mount-file-mode");
        let root = open_root(dir.path());

        create_mount_file(root.as_fd(), c"created", Mode::from_raw_mode(0o666))
            .expect("a target the root does not ship is created");

        assert_eq!(mode_of(dir.join("created")), 0o666);
        assert_eq!(
            std::fs::read(dir.join("created")).expect("the target is readable"),
            b"",
            "a bind's target is created empty"
        );
    }

    #[test]
    fn a_file_bind_target_the_root_ships_is_left_exactly_as_it_is() {
        // The root owns what it ships. A target already present is one the
        // caller side never recorded for removal, so rewriting its mode here
        // would change a tree the launch has no claim on.
        use std::os::unix::fs::PermissionsExt;

        let dir = Scratch::new("mount-file-shipped");
        let root = open_root(dir.path());
        std::fs::write(dir.join("shipped"), b"the root's own").expect("the entry is writable");
        std::fs::set_permissions(dir.join("shipped"), std::fs::Permissions::from_mode(0o600))
            .expect("the entry's mode is settable");

        create_mount_file(root.as_fd(), c"shipped", Mode::from_raw_mode(0o666))
            .expect("a target the root ships is not an error");

        assert_eq!(mode_of(dir.join("shipped")), 0o600);
        assert_eq!(
            std::fs::read(dir.join("shipped")).expect("the entry is readable"),
            b"the root's own",
        );
    }

    #[test]
    fn a_file_bind_target_the_root_ships_as_a_symlink_is_not_created_through() {
        // `RESOLVE_IN_ROOT` scopes symlink resolution to the root but does not
        // suppress it, so a plain `O_CREAT` would create the file at the link's
        // destination — a path the caller side does not record and therefore
        // never takes away, leaving the root holding content it never shipped.
        // `O_EXCL` refuses the link instead.
        let dir = Scratch::new("mount-file-symlink");
        let root = open_root(dir.path());
        std::os::unix::fs::symlink("../absent", dir.join("linked"))
            .expect("the symbolic link is creatable");

        create_mount_file(root.as_fd(), c"linked", Mode::from_raw_mode(0o644))
            .expect("an entry the root ships is not an error, whatever kind it is");

        assert!(
            std::fs::symlink_metadata(dir.join("linked"))
                .expect("the link is still there")
                .is_symlink(),
            "the root's own symbolic link was replaced",
        );
        // `..` is clamped to the root, so the destination the link names is
        // inside it. Nothing was created there.
        assert!(
            !dir.join("absent").exists(),
            "a file was created through the link",
        );
    }

    #[test]
    fn a_target_a_teardown_is_removing_is_waited_for_and_created_anew() {
        // A teardown holds the target's exclusive lock while it removes it. A
        // launch that finds the lock refused waits, and creates the target
        // anew once it is gone, rather than bind onto a name about to go. The
        // teardown here is held for longer than a burst of yields lasts.
        let dir = Scratch::new("target-teardown");
        let root = open_root(dir.path());
        let target = dir.join("target");
        std::fs::write(&target, b"").unwrap();
        let removing = std::fs::File::open(&target).unwrap();
        removing.lock().expect("the teardown's lock is taken");
        let teardown = {
            let target = target.clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(50));
                std::fs::remove_file(&target).unwrap();
                drop(removing);
            })
        };
        let (read, write) =
            rustix::pipe::pipe_with(PipeFlags::CLOEXEC).expect("the report pipe opens");

        let reach = || open_in_root(root.as_fd(), c"target", OFlags::PATH);
        hold_file_target(root.as_fd(), c"target", 7, Some(write.as_fd()), reach)
            .expect("the target is held");
        drop(write);
        teardown.join().unwrap();

        // The created record: the tag, the op, and the inode of the file
        // the launch made.
        let mut record = [0u8; crate::mechanism::protocol::REPORT_CREATED_LEN];
        assert_eq!(
            rustix::io::read(&read, &mut record),
            Ok(record.len()),
            "the target was not created anew",
        );
        assert_eq!(
            record[0..4],
            crate::mechanism::protocol::REPORT_CREATED.to_le_bytes()
        );
        assert_eq!(record[4..8], 7u32.to_le_bytes());
        let made = std::fs::metadata(&target).expect("the target was created anew");
        assert_eq!(
            record[8..16],
            std::os::unix::fs::MetadataExt::ino(&made).to_le_bytes(),
        );
    }
}
