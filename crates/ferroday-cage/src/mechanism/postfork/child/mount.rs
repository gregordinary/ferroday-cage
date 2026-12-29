//! The mount calls the sandbox setup is written in, each acting on a
//! descriptor so that no path is resolved twice.
//!
//! A mount target is opened by
//! [`Profile::reach`](super::profile::Profile::reach), over [`open_in_root`]
//! where no earlier mount holds it, and a host path the build froze with
//! [`open_frozen`]. What a step mounts is made detached and then attached onto
//! its target's descriptor: a filesystem of the sandbox's own ([`fresh_mount`],
//! [`empty_tmpfs`]), a clone of a host tree ([`bind`]), an overlay
//! ([`mount_overlay_at`]), and the root itself ([`mount_empty_root`],
//! [`mount_host_root`]). A restriction, read-only or `nosuid`, is added with
//! `mount_setattr`, and below Linux 5.12 by a remount of the one mount the
//! descriptor names, carrying the flags the namespace holds locked
//! ([`remount_flags`]).

use std::ffi::CStr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

use rustix::fs::{self, Mode, OFlags, ResolveFlags, StatVfsMountFlags};
use rustix::io::Errno;
use rustix::mount::{self, MountFlags, MountPropagationFlags};
use syscalls::Sysno;

use super::super::{resolve, sys};
use super::stack::fd_path;
use crate::error::SetupStep;
use crate::mechanism::bounds::LINK_BUF;
use crate::mechanism::overlay::{OverlayLayers, mount_overlay};
use crate::mechanism::{FreshFs, FsParam, OverlayPlan, TmpfsLimits};
use crate::provision::containment;

/// Makes every mount of this process's mount namespace private, so that nothing
/// done in it afterwards propagates to the mounts it was copied from.
pub(in crate::mechanism::postfork) fn privatize_mounts() -> Result<(), Errno> {
    mount::mount_change(
        c"/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
}

/// Mounts the filesystem instance `fs` describes onto the directory `target`
/// names, reporting a failure of the mount as `step`, and returns the mount.
pub(super) fn mount_fresh(
    target: BorrowedFd<'_>,
    fs: &FreshFs,
    step: SetupStep,
) -> Result<OwnedFd, (SetupStep, Errno)> {
    let mount = fresh_mount(fs).map_err(|errno| (step, errno))?;
    attach(mount.as_fd(), target).map_err(|errno| (step, errno))?;
    Ok(mount)
}

/// Makes the tree at `target` read-only where it stands: a clone of it, every
/// mount beneath it included, read-only, bound onto it. Returns the clone.
pub(super) fn read_only_in_place(
    target: BorrowedFd<'_>,
    setattr: Setattr,
) -> Result<OwnedFd, (SetupStep, Errno)> {
    let tree = clone_tree(target).map_err(|errno| (SetupStep::ReadOnlyPath, errno))?;
    attach_read_only(tree, target, SetupStep::ReadOnlyPath, setattr)
}

/// Clones the tree `at` names, every mount beneath it included, detached.
pub(super) fn clone_tree(at: BorrowedFd<'_>) -> Result<OwnedFd, Errno> {
    mount::open_tree(
        at,
        c"",
        mount::OpenTreeFlags::OPEN_TREE_CLONE
            | mount::OpenTreeFlags::OPEN_TREE_CLOEXEC
            | mount::OpenTreeFlags::AT_RECURSIVE
            | mount::OpenTreeFlags::AT_EMPTY_PATH,
    )
}

/// Opens a host path the build froze canonical, for a mount to act on the
/// descriptor, refusing a symbolic link at any component of it.
///
/// The build resolves the rootfs, the overlay's base and every bind source to
/// its canonical path, which holds no link, and a launch reaches the path again
/// only here. A link met there was put in place since, by whatever can write a
/// directory the path runs through: a sandbox an earlier launch of the same
/// plan bound such a directory into writable, for one. Followed, it would mount
/// whatever it names, `~/.ssh` as readily as the tree the plan named. The
/// kernel refuses it instead, with `ELOOP`, and the launch fails at the mount
/// the path was for. The mount then acts on the descriptor, so nothing
/// resolves the path a second time.
pub(in crate::mechanism) fn open_frozen(path: &CStr, oflags: OFlags) -> Result<OwnedFd, Errno> {
    resolve::openat2(
        fs::CWD,
        path,
        OFlags::PATH | OFlags::CLOEXEC | oflags,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )
}

/// Attaches the detached mount `mount` names onto the mount target `target`
/// names.
pub(in crate::mechanism) fn attach(
    mount: BorrowedFd<'_>,
    target: BorrowedFd<'_>,
) -> Result<(), Errno> {
    mount::move_mount(
        mount,
        c"",
        target,
        c"",
        mount::MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH
            | mount::MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
    )
}

/// Whether the entry `leaf` names in `dir` is a symbolic link to `content`.
///
/// Read into a buffer on the stack, since this runs after the fork. The build
/// refused a `content` that does not fit it, so a target too long to read
/// whole is a longer one, and not `content`.
pub(super) fn links_to(dir: BorrowedFd<'_>, leaf: &CStr, content: &CStr) -> bool {
    let mut buffer = [0u8; LINK_BUF];
    matches!(
        containment::read_link(dir, leaf, &mut buffer),
        Ok(Some(target)) if target == content.to_bytes()
    )
}

/// Binds the host tree at `source`, with every mount beneath it, onto the
/// mount target `target` names, read-only throughout when `read_only` asks.
///
/// The source is opened without following a link; see [`open_frozen`]. The
/// tree is cloned detached from that descriptor (`open_tree` with
/// `OPEN_TREE_CLONE`), made read-only while detached, and only then attached
/// (`move_mount`) onto the descriptor the target was resolved to. Nothing
/// between the bind and its restriction resolves a path again. Remounting by
/// path after an ordinary
/// bind would: a sandbox sharing a writable root could rename and symlink in
/// that window, and land the read-only flag on a mount of its choosing while
/// this bind stayed writable. Restricted before it is attached, the bind is
/// never anything but read-only where a path can reach it.
///
/// `mount_setattr` with `AT_RECURSIVE` marks the whole tree in one call and
/// needs no locked-flag handling, because it only adds a restriction, so a
/// read-only bind of a tree that carries its own submounts leaves them
/// read-only too. A kernel without it (before 5.12) has the restriction made
/// after the attach instead, as a remount of the mount the tree's descriptor
/// names, which by then is the bind. No path is resolved again, but the bind
/// is writable for that moment, and only the bind itself is covered: its
/// submounts keep their own flags. A later kernel's `ENOSYS` fails the bind
/// instead; see [`Setattr`].
///
/// Where `noexec` asks, the clone is made `noexec` in the same way, submounts
/// included, and has no fallback; see [`noexec_throughout`].
pub(super) fn bind(
    source: &CStr,
    target: BorrowedFd<'_>,
    read_only: bool,
    noexec: bool,
    setattr: Setattr,
) -> Result<OwnedFd, (SetupStep, Errno)> {
    let failed = |errno| (SetupStep::BindMount, errno);
    let source = open_frozen(source, OFlags::empty()).map_err(failed)?;
    let tree = clone_tree(source.as_fd()).map_err(failed)?;
    if noexec {
        noexec_throughout(tree.as_fd())?;
    }
    match read_only {
        true => attach_read_only(tree, target, SetupStep::BindMount, setattr),
        false => attach_tree(tree, target, SetupStep::BindMount),
    }
}

/// Makes the detached mount `tree` names `noexec`, with every mount beneath it.
///
/// There is no fallback below Linux 5.12, as [`mount_host_root`] has none: a
/// remount would leave a mount beneath the top one to run what is written there.
fn noexec_throughout(tree: BorrowedFd<'_>) -> Result<(), (SetupStep, Errno)> {
    mount_setattr(tree, MOUNT_ATTR_NOEXEC, 0, true).map_err(|errno| (SetupStep::NoexecMount, errno))
}

/// Mounts the overlay `overlay` onto the mount target `target` names, its
/// layers opened as the overlay root's are, without following a link, and
/// through [`mount_overlay`] as that root is mounted, `nosuid` included, and
/// `noexec` where that is asked. Returns the overlay's mount.
pub(super) fn mount_overlay_at(
    overlay: &OverlayPlan,
    target: BorrowedFd<'_>,
    noexec: bool,
) -> Result<OwnedFd, (SetupStep, Errno)> {
    let failed = |errno| (SetupStep::MountOverlay, errno);
    let (base, stacked) = overlay
        .lower
        .split_first()
        .ok_or((SetupStep::MountOverlay, Errno::INVAL))?;
    let base = open_frozen(base, OFlags::DIRECTORY).map_err(failed)?;
    let layers = OverlayLayers {
        base: base.as_fd(),
        stacked,
        upper: &overlay.upper,
        work: &overlay.work,
    };
    let mount = mount_overlay(&layers).map_err(failed)?;
    if noexec {
        noexec_throughout(mount.as_fd())?;
    }
    attach_tree(mount, target, SetupStep::MountOverlay)
}

/// Attaches a detached clone, `tree`, onto the mount target `target` names,
/// and returns it, attached. A failure of the attach is reported as `step`,
/// the operation the clone serves.
fn attach_tree(
    tree: OwnedFd,
    target: BorrowedFd<'_>,
    step: SetupStep,
) -> Result<OwnedFd, (SetupStep, Errno)> {
    attach(tree.as_fd(), target).map_err(|errno| (step, errno))?;
    Ok(tree)
}

/// [`attach_tree`], with the clone made read-only throughout before the
/// attach, as [`bind`] sets out. Where the kernel predates `mount_setattr`, as
/// `setattr` says, the clone's top mount is remounted read-only once attached
/// instead; see [`Setattr`].
pub(super) fn attach_read_only(
    tree: OwnedFd,
    target: BorrowedFd<'_>,
    step: SetupStep,
    setattr: Setattr,
) -> Result<OwnedFd, (SetupStep, Errno)> {
    let set = set_attributes(tree.as_fd(), MOUNT_ATTR_RDONLY, true, setattr)
        .map_err(|errno| (SetupStep::RemountReadOnly, errno))?;
    let tree = attach_tree(tree, target, step)?;
    if !set {
        remount_top(tree.as_fd(), MountFlags::RDONLY)
            .map_err(|errno| (SetupStep::RemountReadOnly, errno))?;
    }
    Ok(tree)
}

/// Whether the running kernel offers `mount_setattr`, which Linux 5.12 added,
/// as its release says: what an `ENOSYS` from the call means, settled in the
/// caller before the fork.
///
/// Before 5.12 the call does not exist, and a remount by path is how a mount is
/// made read-only or `nosuid` there. A remount reaches the mount it names and
/// none beneath it, which is all that kernel allows. From 5.12 on every kernel
/// has the call, so an `ENOSYS` from it is a seccomp policy's answer, as a
/// container runtime's default policy gives for a call it does not list.
/// Taken there for an old kernel, the fallback would leave every mount beneath
/// a read-only bind or path writable, and the nested user namespace would lock
/// it so. The launch fails at the step instead, as a read-only host root
/// fails without the call at all.
///
/// A release that does not read as `MAJOR.MINOR` is taken for a kernel that
/// has the call, so that an unreadable release fails a launch rather than
/// weakens one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::mechanism) enum Setattr {
    /// The kernel predates the call: its `ENOSYS` is the kernel's own, and a
    /// remount by path stands in for it.
    Predated,
    /// The kernel has the call, or the launch takes nothing less: an `ENOSYS`
    /// from it fails the step.
    Offered,
}

impl Setattr {
    /// The running kernel's answer, from its release.
    pub(in crate::mechanism) fn of_running_kernel() -> Setattr {
        Setattr::of_release(rustix::system::uname().release().to_bytes())
    }

    /// The answer for a kernel whose release is `release`, as `uname` gives
    /// it: `5.11.0-49-generic`, say, which predates the call.
    fn of_release(release: &[u8]) -> Setattr {
        let mut parts = release.split(|&byte| byte == b'.');
        let major = parts.next().and_then(crate::number::digits::<u32>);
        let minor = parts.next().and_then(|minor| {
            let end = minor
                .iter()
                .position(|byte| !byte.is_ascii_digit())
                .unwrap_or(minor.len());
            minor.get(..end).and_then(crate::number::digits::<u32>)
        });
        match (major, minor) {
            (Some(major), Some(minor)) if (major, minor) < (5, 12) => Setattr::Predated,
            _ => Setattr::Offered,
        }
    }
}

/// Sets `attributes` on the mount `target` names, and on every mount beneath
/// it where `recursive` asks, through `mount_setattr`. Answers `false` where
/// the kernel predates the call, as `setattr` says, for the caller to remount
/// by path instead; an `ENOSYS` from a kernel that has the call is an error
/// like any other.
fn set_attributes(
    target: BorrowedFd<'_>,
    attributes: u64,
    recursive: bool,
    setattr: Setattr,
) -> Result<bool, Errno> {
    match mount_setattr(target, attributes, 0, recursive) {
        Ok(()) => Ok(true),
        Err(Errno::NOSYS) if setattr == Setattr::Predated => Ok(false),
        Err(errno) => Err(errno),
    }
}

/// Marks the sandbox's root mount, and every mount the rootfs bind carried
/// with it, `nosuid`.
///
/// The root is bound from a host tree and inherits that mount's flags, and the
/// provisioners apply a tree's permission bits verbatim, so a Debian or Alpine
/// rootfs inside the sandbox ships set-user-ID binaries owned by in-namespace
/// uid 0 and file capabilities to match. Without the flag a non-root
/// [`run_as`](crate::CageBuilder::run_as) command executes one of them and is
/// root inside again — and the flag is only worth setting because the nested
/// user namespace locks it, where before the command could have cleared it as
/// readily as it cleared a read-only bind.
///
/// Scoped to the root. A caller's own bind keeps inheriting its source's flags:
/// a caller who binds a host tree in order to run what is in it is entitled to
/// a different answer than the rootfs gets.
///
/// Below Linux 5.12 there is no `mount_setattr`, and the fallback remounts the
/// root mount alone: a mount the rootfs bind carried along beneath it keeps its
/// source's flags there. No-new-privileges, which every non-root command runs
/// with, is what still disarms a set-user-ID binary on one; see
/// `switch_identity`. A kernel that has the call takes no fallback; see
/// [`Setattr`].
pub(super) fn nosuid_root(root: BorrowedFd<'_>, setattr: Setattr) -> Result<(), Errno> {
    match set_attributes(root, MOUNT_ATTR_NOSUID, true, setattr)? {
        true => Ok(()),
        false => remount_top(root, MountFlags::NOSUID),
    }
}

/// Mounts the tmpfs an empty root is made of, and returns a descriptor of it.
///
/// The mount profile names its bind sources as host paths, which resolve by
/// path until the pivot, so the root cannot be mounted over a host directory:
/// a source beneath that directory would be hidden. The tmpfs is created
/// detached instead, and attached on top of `/` itself. A path lookup starts at
/// the process's root, the mount beneath, and does not cross a mount stacked on
/// its starting point, so every host path resolves as it did before. The
/// descriptor is what reaches the new root, for the mount targets and the
/// pivot.
///
/// `nosuid` and `nodev` from the start: nothing in it is executable or a
/// device, and a mount the profile makes beneath it carries its own flags.
pub(super) fn mount_empty_root() -> Result<OwnedFd, Errno> {
    let root = empty_tmpfs(
        mount::MountAttrFlags::MOUNT_ATTR_NOSUID | mount::MountAttrFlags::MOUNT_ATTR_NODEV,
    )?;
    attach_over_root(root.as_fd())?;
    Ok(root)
}

/// Clones the host's mount tree, makes every mount of the clone read-only,
/// `nosuid` and `nodev`, and attaches it on top of `/`, returning a descriptor
/// of it.
///
/// The clone is taken in the sandbox's own mount namespace, after the
/// inherited tree was made private, so nothing done to it reaches the host.
/// The mounts the namespace copied are locked, which the clone keeps: a lock
/// refuses lifting a restriction, and this only adds them. Attached on top of
/// `/`, as the empty root is, every host path a bind of the profile names still
/// resolves on the host until the pivot.
///
/// `nodev` has a device node of the host's open only where a bind names it. A
/// bind's source resolves in the tree beneath the clone, whose mounts keep
/// their own flags, so the managed `/dev`'s devices and the caller's work as
/// before, while a device the host's tree holds elsewhere in view does not
/// open: the host's own `/dev` where the managed one is off, for one, and a
/// device such as `/dev/vhost-vsock` that reaches past the sandbox's network.
///
/// There is no fallback below Linux 5.12. A remount by path reaches only the
/// top mount of a tree, and a root whose submounts stayed writable is not the
/// read-only host it is configured as, so `ENOSYS` fails the launch.
pub(super) fn mount_host_root() -> Result<OwnedFd, Errno> {
    let tree = mount::open_tree(
        fs::CWD,
        c"/",
        mount::OpenTreeFlags::OPEN_TREE_CLONE
            | mount::OpenTreeFlags::OPEN_TREE_CLOEXEC
            | mount::OpenTreeFlags::AT_RECURSIVE,
    )?;
    mount_setattr(
        tree.as_fd(),
        MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV,
        0,
        true,
    )?;
    attach_over_root(tree.as_fd())?;
    Ok(tree)
}

/// Creates a tmpfs of the sandbox's own, mode `0755`, detached, carrying
/// `attributes`, and returns a descriptor of it.
pub(in crate::mechanism) fn empty_tmpfs(
    attributes: mount::MountAttrFlags,
) -> Result<OwnedFd, Errno> {
    fresh_mount(&FreshFs {
        fstype: c"tmpfs",
        params: &[FsParam::String(c"mode", c"0755")],
        limits: None,
        attributes,
    })
}

/// Creates the filesystem instance `fs` describes, detached, and returns a
/// descriptor of its mount: how the launch makes every filesystem of the
/// sandbox's own, a raw mount's aside.
///
/// The instance belongs to the namespaces of the process that opens its
/// context, so a procfs made here presents this process's PID namespace. The
/// source is the type's name, as a `mount(2)` naming it would record, so the
/// sandbox's mount table reads as before. The mount is attached to nothing: the
/// caller attaches it onto a target's descriptor with [`attach`], and keeps the
/// descriptor of the mount where a later step reaches into it.
pub(in crate::mechanism) fn fresh_mount(fs: &FreshFs) -> Result<OwnedFd, Errno> {
    let context = mount::fsopen(fs.fstype, mount::FsOpenFlags::FSOPEN_CLOEXEC)?;
    mount::fsconfig_set_string(&context, c"source", fs.fstype)?;
    for param in fs.params {
        match *param {
            FsParam::Flag(key) => mount::fsconfig_set_flag(&context, key)?,
            FsParam::String(key, value) => mount::fsconfig_set_string(&context, key, value)?,
        }
    }
    for (key, value) in fs.limits.iter().flat_map(TmpfsLimits::params) {
        mount::fsconfig_set_string(&context, key, value)?;
    }
    mount::fsconfig_create(&context)?;
    mount::fsmount(
        &context,
        mount::FsMountFlags::FSMOUNT_CLOEXEC,
        fs.attributes,
    )
}

/// Attaches the detached mount `root` names on top of `/`, as a root the
/// sandbox pivots into.
pub(in crate::mechanism) fn attach_over_root(root: BorrowedFd<'_>) -> Result<(), Errno> {
    mount::move_mount(
        root,
        c"",
        fs::CWD,
        c"/",
        mount::MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
    )
}

/// Makes the mount `target` names read-only, and only it: every mount made
/// beneath it keeps its own flags. That is a root once the profile is in
/// place, where a writable bind and the managed `/tmp` stay writable, and a
/// hidden directory, where a working tree bound back in stays writable. Where
/// the kernel predates `mount_setattr`, a remount by path does the same.
pub(super) fn read_only_mount(target: BorrowedFd<'_>, setattr: Setattr) -> Result<(), Errno> {
    match set_attributes(target, MOUNT_ATTR_RDONLY, false, setattr)? {
        true => Ok(()),
        false => remount_top(target, MountFlags::RDONLY),
    }
}

/// Makes every mount beneath `root` read-only, and leaves `root` as it is: the
/// mounts a read-only root's tree carries, before the profile's own are made
/// over them, which keep their flags. The root itself stays writable until the
/// profile is in place, for the mount points made in it, and
/// [`read_only_mount`] then makes it read-only.
///
/// `mount_setattr` reaches a tree from its top, so the top is made read-only
/// with the rest and then writable again, unless it was read-only to begin with.
/// Below Linux 5.12 nothing reaches the mounts beneath, which keep their flags
/// as they do under a read-only bind; see [`Setattr`].
pub(super) fn read_only_beneath(root: BorrowedFd<'_>, setattr: Setattr) -> Result<(), Errno> {
    let writable = !fs::fstatvfs(root)?
        .f_flag
        .contains(StatVfsMountFlags::RDONLY);
    if set_attributes(root, MOUNT_ATTR_RDONLY, true, setattr)? && writable {
        mount_setattr(root, 0, MOUNT_ATTR_RDONLY, false)?;
    }
    Ok(())
}

/// `MOUNT_ATTR_RDONLY`: with `mount_setattr`, mark the mount read-only.
const MOUNT_ATTR_RDONLY: u64 = 0x0000_0001;
/// `MOUNT_ATTR_NOSUID`: with `mount_setattr`, ignore set-user-ID and set-group-ID
/// bits and file capabilities on the mount.
const MOUNT_ATTR_NOSUID: u64 = 0x0000_0002;
/// `MOUNT_ATTR_NODEV`: with `mount_setattr`, refuse opening a device node
/// through the mount.
const MOUNT_ATTR_NODEV: u64 = 0x0000_0004;
/// `MOUNT_ATTR_NOEXEC`: with `mount_setattr`, refuse executing a file through
/// the mount, and mapping one executable.
const MOUNT_ATTR_NOEXEC: u64 = 0x0000_0008;
/// `AT_RECURSIVE`: apply a `mount_setattr` change to the whole mount subtree.
const AT_RECURSIVE: usize = 0x8000;
/// `AT_EMPTY_PATH`: operate on the mount the descriptor itself names.
const AT_EMPTY_PATH: usize = 0x1000;

/// The kernel's `struct mount_attr`, the fifth `mount_setattr` argument. Only
/// `attr_set` and `attr_clr` are used here; the rest are zero.
#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

// The layout must match the kernel's, or the attribute would be misread.
// The compiler evaluates the check, so it cannot panic after a fork.
#[expect(clippy::disallowed_macros)]
const _: () = assert!(size_of::<MountAttr>() == 32);

/// Sets `attr_set` and clears `attr_clr` on the mount `target` names, and with
/// `recursive` on every mount beneath it, through `mount_setattr`.
///
/// A recursive call only ever *adds* a restriction, which is what makes the
/// recursion safe to apply without locked-flag handling: it clears no flag the
/// namespace holds locked. [`read_only_beneath`] alone clears one, which it has
/// just set itself.
///
/// Returns `Errno::NOSYS` on a kernel that predates `mount_setattr` (before
/// 5.12), which each caller answers with a top-level remount.
fn mount_setattr(
    target: BorrowedFd<'_>,
    attr_set: u64,
    attr_clr: u64,
    recursive: bool,
) -> Result<(), Errno> {
    let attr = MountAttr {
        attr_set,
        attr_clr,
        propagation: 0,
        userns_fd: 0,
    };
    let scope = if recursive { AT_RECURSIVE } else { 0 };
    // SAFETY: `target` is a descriptor naming a mount: the root, or a detached
    // tree. With AT_EMPTY_PATH and an empty path the call operates on that
    // mount, and with AT_RECURSIVE on its submounts too. The attr pointer and
    // its size describe a valid `struct mount_attr` for the duration of the
    // call.
    unsafe {
        syscalls::syscall!(
            Sysno::mount_setattr,
            target.as_raw_fd(),
            c"".as_ptr(),
            scope | AT_EMPTY_PATH,
            &attr as *const MountAttr,
            size_of::<MountAttr>()
        )
    }
    .map(|_| ())
    .map_err(sys::errno)
}

/// Remounts only the mount `target` names with `added` set, the fallback for a
/// kernel without `mount_setattr`. Submounts keep their own flags.
fn remount_top(target: BorrowedFd<'_>, added: MountFlags) -> Result<(), Errno> {
    let flags = remount_flags(fs::fstatvfs(target)?.f_flag, added);
    mount::mount_remount(fd_path(&target).as_cstr(), flags, c"")
}

/// Translates the flags `fstatvfs` observed on a mount into the flags a remount
/// of it must carry, `added` being the restriction the remount is for.
///
/// A remount in a user namespace must not clear the mount flags the namespace
/// holds locked (`nosuid`, `nodev`, ...), so the observed flags are carried
/// into the remount alongside the one being added. Atime flags are left
/// unspecified — the kernel preserves the existing atime settings on a remount
/// that names none — because `fstatvfs` reports raw `ST_*` bits, and
/// `ST_RELATIME` does not share `MS_RELATIME`'s value; the flags copied here
/// all have coinciding `ST_*` and `MS_*` values.
///
/// Split out from its callers because it is pure logic on a path no current
/// kernel takes: the fallback runs only below Linux 5.12, so the table is
/// testable where the remount around it is not.
fn remount_flags(observed: StatVfsMountFlags, added: MountFlags) -> MountFlags {
    let mut flags = MountFlags::BIND | added;
    for (statvfs_flag, mount_flag) in [
        (StatVfsMountFlags::RDONLY, MountFlags::RDONLY),
        (StatVfsMountFlags::NOSUID, MountFlags::NOSUID),
        (StatVfsMountFlags::NODEV, MountFlags::NODEV),
        (StatVfsMountFlags::NOEXEC, MountFlags::NOEXEC),
        (StatVfsMountFlags::SYNCHRONOUS, MountFlags::SYNCHRONOUS),
        (
            StatVfsMountFlags::MANDLOCK,
            MountFlags::PERMIT_MANDATORY_FILE_LOCKING,
        ),
    ] {
        if observed.contains(statvfs_flag) {
            flags |= mount_flag;
        }
    }
    flags
}

/// Opens a rootfs-relative path against the new-root descriptor, confining
/// symlink resolution to the rootfs.
pub(super) fn open_in_root(
    root: BorrowedFd<'_>,
    path: &CStr,
    oflags: OFlags,
) -> Result<OwnedFd, Errno> {
    open_in_root_with(root, path, oflags | OFlags::CLOEXEC, Mode::empty())
}

/// [`open_in_root`] with an explicit creation mode.
///
/// The post-fork stage's own opener, rather than
/// `provision::containment::open_dir`: a mount target is whatever the caller
/// named, a file as readily as a directory, and the stage creates where asked
/// to, so the `O_DIRECTORY` that helper folds in would refuse half of them. The
/// lookup goes through [`resolve::openat2`] all the same, so a rename or a mount
/// elsewhere on the host racing a `..` step of the walk is retried rather than
/// failing the launch. It refuses a magic link by name, as that helper does: a
/// `/proc/*/fd/*` entry reopens whatever it names, from anywhere on the host,
/// and no mount target has a use for one. `RESOLVE_IN_ROOT` refuses one too on
/// every kernel so far, and the kernel documents that as subject to change.
pub(super) fn open_in_root_with(
    root: BorrowedFd<'_>,
    path: &CStr,
    oflags: OFlags,
    mode: Mode,
) -> Result<OwnedFd, Errno> {
    resolve::openat2(
        root,
        path,
        oflags,
        mode,
        ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mechanism::postfork::child::fixture::open_root;

    #[test]
    fn a_release_before_5_12_predates_the_call_and_any_later_one_offers_it() {
        for release in [&b"5.11.0-49-generic"[..], b"5.6.19", b"4.19.0", b"5.11"] {
            assert_eq!(
                Setattr::of_release(release),
                Setattr::Predated,
                "{}",
                String::from_utf8_lossy(release)
            );
        }
        for release in [
            &b"5.12.0"[..],
            b"5.15.0-91-generic",
            b"6.1.0-rc3",
            b"7.2.15-76070215-generic",
            b"10.0",
        ] {
            assert_eq!(
                Setattr::of_release(release),
                Setattr::Offered,
                "{}",
                String::from_utf8_lossy(release)
            );
        }
    }

    #[test]
    fn a_release_that_does_not_read_as_major_and_minor_offers_the_call() {
        // Taken for a kernel with the call, so an ENOSYS fails the launch
        // rather than weakening it.
        for release in [&b""[..], b"5", b"linux-5.4", b"5.x", b".11", b"+5.11"] {
            assert_eq!(
                Setattr::of_release(release),
                Setattr::Offered,
                "{}",
                String::from_utf8_lossy(release)
            );
        }
    }

    #[test]
    fn a_remount_carries_the_locked_flags_forward() {
        // Every remount is a bind remount adding one restriction, and each
        // locked flag the kernel reported must come back with it: a user
        // namespace refuses a remount that would clear one.
        assert_eq!(
            remount_flags(StatVfsMountFlags::empty(), MountFlags::RDONLY),
            MountFlags::BIND | MountFlags::RDONLY,
        );
        for (observed, expected) in [
            (StatVfsMountFlags::RDONLY, MountFlags::RDONLY),
            (StatVfsMountFlags::NOSUID, MountFlags::NOSUID),
            (StatVfsMountFlags::NODEV, MountFlags::NODEV),
            (StatVfsMountFlags::NOEXEC, MountFlags::NOEXEC),
            (StatVfsMountFlags::SYNCHRONOUS, MountFlags::SYNCHRONOUS),
            (
                StatVfsMountFlags::MANDLOCK,
                MountFlags::PERMIT_MANDATORY_FILE_LOCKING,
            ),
        ] {
            assert_eq!(
                remount_flags(observed, MountFlags::RDONLY),
                MountFlags::BIND | MountFlags::RDONLY | expected,
                "{observed:?}",
            );
        }
        // The rootfs's `nosuid` remount is the other user of the table, and it
        // must not make the root read-only along the way: only the restriction
        // it was asked for is added, and a read-only source is still carried
        // forward because clearing it is what a user namespace refuses.
        assert_eq!(
            remount_flags(StatVfsMountFlags::empty(), MountFlags::NOSUID),
            MountFlags::BIND | MountFlags::NOSUID,
        );
        assert_eq!(
            remount_flags(StatVfsMountFlags::RDONLY, MountFlags::NOSUID),
            MountFlags::BIND | MountFlags::NOSUID | MountFlags::RDONLY,
        );
    }

    #[test]
    fn a_mount_target_through_a_magic_link_is_refused_by_name() {
        // A procfs inside the root holds magic links, and a target named
        // through one is refused. `RESOLVE_IN_ROOT` alone refuses the jump with
        // `EXDEV`, a refusal the kernel reserves the right to lift; refused by
        // name, it is `ELOOP`.
        let root = open_root(std::path::Path::new("/"));
        let held =
            fs::open(c"/", OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).expect("the root opens");
        let path = std::ffi::CString::new(format!("proc/self/fd/{}", held.as_raw_fd()))
            .expect("the path holds no NUL");

        assert_eq!(
            open_in_root(root.as_fd(), &path, OFlags::PATH).map(drop),
            Err(Errno::LOOP),
        );
    }

    #[test]
    fn a_read_only_remount_leaves_the_atime_flags_unspecified() {
        // `ST_RELATIME` and `MS_RELATIME` do not share a value, so translating
        // the atime bits would set the wrong mount flag. The remount names none
        // and the kernel preserves what the mount already had.
        let atime = StatVfsMountFlags::RELATIME
            | StatVfsMountFlags::NOATIME
            | StatVfsMountFlags::NODIRATIME;
        assert_eq!(
            remount_flags(atime, MountFlags::RDONLY),
            MountFlags::BIND | MountFlags::RDONLY,
            "an atime bit reached the remount flags",
        );
    }
}
