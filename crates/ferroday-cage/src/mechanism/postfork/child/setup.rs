//! The sandbox setup: what the first process of the sandbox builds around
//! itself once its identity map is in force.
//!
//! [`setup_sandbox`] runs the sequence in order: the host name, the loopback
//! interface, the inherited mount tree made private, the new root, the mount
//! profile over it, each read-only restriction once the profile is in place,
//! the swap into the root, and the working directory.

use std::cell::Cell;
use std::os::fd::{AsFd, OwnedFd};

use rustix::fs::OFlags;
use rustix::io::Errno;
use rustix::mount::{self, MountPropagationFlags, UnmountFlags};
use rustix::net::{AddressFamily, SocketFlags, SocketType};
use rustix::process;

use super::mount::{
    attach, clone_tree, mount_empty_root, mount_host_root, nosuid_root, open_frozen,
    read_only_beneath, read_only_mount,
};
use super::profile::{Profile, execute_op, hold_name, is_directory, last_led};
use super::userns::{ensure_procfs, nested_procfs_op};
use super::{Context, Failure, detail};
use crate::error::SetupStep;
use crate::mechanism::overlay::{OverlayLayers, mount_overlay};
use crate::mechanism::{MountAction, RootPlan};

/// The sandbox setup sequence: the identity-dependent namespace
/// configuration through the root swap. The identity map itself is already
/// established — by stage A, before this stage was forked.
///
/// Returns a descriptor for the sandbox's procfs when this stage is the
/// delegate for the command's nested identity map, and `None` otherwise. It is
/// the descriptor of the procfs the mount profile made, which the setup keeps
/// from the moment it is mounted, so nothing put at the procfs's path later,
/// within the launch or by a process sharing the root, stands in for it. A
/// procfs a raw mount made is opened again by name once it is mounted, as
/// every raw mount the setup needs again is; see [`execute_op`].
pub(super) fn setup_sandbox(context: &Context<'_>) -> Result<Option<OwnedFd>, Failure> {
    let plan = context.plan;

    // The UTS namespace is always new; the hostname changes only when one
    // was configured.
    if let Some(hostname) = &plan.hostname {
        rustix::system::sethostname(hostname.to_bytes())
            .map_err(|errno| (SetupStep::SetHostname, errno, 0))?;
    }

    // In an isolated network namespace the only interface is loopback,
    // which starts down; bring it up so the sandbox can talk to itself.
    if plan.configure_loopback {
        bring_up_loopback().map_err(|errno| (SetupStep::ConfigureLoopback, errno, 0))?;
    }

    // Make the inherited mount tree recursively private: nothing done below
    // propagates back to the host, and pivot_root refuses shared parents.
    mount::mount_change(
        c"/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .map_err(|errno| (SetupStep::PrivatizeMounts, errno, 0))?;

    // pivot_root requires the new root to be a mount point. A plain cage binds
    // the rootfs onto itself; an overlay-rooted cage mounts an overlay over the
    // rootfs, whose own directory is the overlay's read-only lower, so writes
    // land in the disposable upper and the base stays pristine. Either way the
    // canonical path frozen at build time is opened here, inside the new
    // namespace, without following a link (see `open_frozen`): a mount refuses
    // sources and targets whose mounts are not attached in the caller's
    // namespace, so a descriptor opened before `unshare` cannot anchor this
    // step. The overlay mounts as root inside the now-established identity
    // map, so its copy-up ownership resolves against that map. An empty root
    // has no path; see `mount_empty_root`.
    //
    // Each root carries `nosuid`; see `nosuid_root`. An overlay and an empty
    // root take it at their own mount, where the flag applies directly and no
    // fallback is needed; a bind inherits its source's flags instead and has
    // the attribute added once there is a descriptor for the mount to add it
    // to, before the profile's own mounts, so the recursion covers the root
    // bind and whatever it carried along and nothing the caller went on to
    // mount: a caller's bind keeps its source's flags.
    //
    // The root is mounted detached and attached onto the descriptor of the
    // path, and the descriptor of the mount itself anchors both the
    // mount-target resolution below and the pivot, so no path names the root
    // again.
    let newroot = match &plan.root {
        RootPlan::Bind { rootfs, read_only } => {
            let failed = |errno| (SetupStep::BindRootfs, errno, 0);
            let rootfs = open_frozen(rootfs, OFlags::DIRECTORY).map_err(failed)?;
            let newroot = clone_tree(rootfs.as_fd()).map_err(failed)?;
            attach(newroot.as_fd(), rootfs.as_fd()).map_err(failed)?;
            nosuid_root(newroot.as_fd(), context.setattr)
                .map_err(|errno| (SetupStep::NosuidRootfs, errno, 0))?;
            if *read_only {
                read_only_beneath(newroot.as_fd(), context.setattr)
                    .map_err(|errno| (SetupStep::ReadOnlyRoot, errno, 0))?;
            }
            newroot
        }
        RootPlan::Overlay { base, overlay, .. } => {
            let failed = |errno| (SetupStep::MountOverlayRoot, errno, 0);
            let base = open_frozen(base, OFlags::DIRECTORY).map_err(failed)?;
            let layers = OverlayLayers {
                base: base.as_fd(),
                stacked: overlay.lower.get(1..).unwrap_or_default(),
                upper: &overlay.upper,
                work: &overlay.work,
            };
            let newroot = mount_overlay(&layers).map_err(failed)?;
            attach(newroot.as_fd(), base.as_fd()).map_err(failed)?;
            newroot
        }
        RootPlan::Empty => {
            mount_empty_root().map_err(|errno| (SetupStep::MountEmptyRoot, errno, 0))?
        }
        RootPlan::HostReadOnly => {
            mount_host_root().map_err(|errno| (SetupStep::MountHostRoot, errno, 0))?
        }
        // A sandbox's plan always names a root to pivot into, and a
        // restriction's never reaches this stage.
        RootPlan::Host => return Err((SetupStep::EnterRootfs, Errno::INVAL, 0)),
    };

    // The mount profile: host bind sources are still resolvable (the host
    // tree is mounted until the pivot), and every target resolves inside
    // the new root, from the mount it lies beneath (see `Profile`). What an op
    // mounted is kept, in the slot the caller allocated for it, while a later
    // step still resolves beneath it, and a hidden directory's tmpfs until
    // nothing more is made in it.
    let procfs_op = nested_procfs_op(context);
    let profile = Profile {
        root: newroot.as_fd(),
        ops: &plan.ops,
        slots: context.mounts,
        procfs: procfs_op,
        setattr: context.setattr,
        last_led: last_led(&plan.ops),
        led_into_procfs: Cell::new(false),
    };
    for index in 0..plan.ops.len() {
        execute_op(&profile, index, context.report_fd)
            .map_err(|(step, errno)| (step, errno, detail(index)))?;
    }

    // The procfs the command's nested identity map will be written through,
    // taken only where this stage is the delegate for it. The mount profile
    // has just established it, and the build refused a profile that establishes
    // none for a configuration that reaches here.
    let procfs = match procfs_op {
        Some(op) => {
            let procfs = context
                .mounts
                .get(op)
                .and_then(|slot| slot.mount.take())
                .ok_or((SetupStep::OpenSandboxProcfs, Errno::BADF, 0))?;
            ensure_procfs(procfs.as_fd())
                .map_err(|errno| (SetupStep::OpenSandboxProcfs, errno, 0))?;
            Some(procfs)
        }
        None => None,
    };

    let read_only_root = match &plan.root {
        RootPlan::Empty => Some(SetupStep::ReadOnlyEmptyRoot),
        RootPlan::Bind { read_only, .. } | RootPlan::Overlay { read_only, .. } => {
            read_only.then_some(SetupStep::ReadOnlyRoot)
        }
        // The host's root is made read-only as it is cloned.
        RootPlan::HostReadOnly | RootPlan::Host => None,
    };
    finish_profile(&profile, read_only_root)?;

    // Nothing past the profile resolves beneath a mount it kept.
    for slot in context.mounts {
        drop(slot.mount.take());
    }

    process::fchdir(&newroot).map_err(|errno| (SetupStep::EnterRootfs, errno, 0))?;

    // The pivot-into-self idiom: with new_root and put_old both `.`, the old
    // root is stacked on the same mount point, where it can be lazily
    // detached — no put_old directory is imposed on the rootfs.
    process::pivot_root(c".", c".").map_err(|errno| (SetupStep::PivotRoot, errno, 0))?;
    mount::unmount(c".", UnmountFlags::DETACH)
        .map_err(|errno| (SetupStep::DetachOldRoot, errno, 0))?;
    process::chdir(c"/").map_err(|errno| (SetupStep::ChdirNewRoot, errno, 0))?;

    // The working directory, resolved inside the sandbox after the pivot.
    if let Some(workdir) = &plan.workdir {
        process::chdir(workdir.as_c_str()).map_err(|errno| (SetupStep::ChdirWorkdir, errno, 0))?;
    }

    Ok(procfs)
}

/// What the setup does once every op of `profile` has run: makes every hidden
/// directory read-only, and the root where `read_only_root` names the step that
/// is, then holds the name of every path made read-only.
pub(super) fn finish_profile(
    profile: &Profile<'_>,
    read_only_root: Option<SetupStep>,
) -> Result<(), Failure> {
    // Last of all, once nothing more is made in them: every hidden
    // directory, and the root.
    for (index, op) in profile.ops.iter().enumerate() {
        // The slot of any other op keeps its mount: a path made read-only has
        // its name held from the mount it lies in, below.
        if !matches!(op.action, MountAction::Hide { .. }) {
            continue;
        }
        let Some(slot) = profile.slots.get(index) else {
            continue;
        };
        if let Some(hidden) = slot.mount.take() {
            let made = is_directory(hidden.as_fd())
                .and_then(|directory| match directory {
                    true => read_only_mount(hidden.as_fd(), profile.setattr),
                    false => Ok(()),
                })
                .map_err(|errno| (SetupStep::HidePath, errno, detail(index)));
            slot.mount.set(Some(hidden));
            made?;
        }
    }
    if let Some(step) = read_only_root {
        read_only_mount(profile.root, profile.setattr).map_err(|errno| (step, errno, 0))?;
    }

    // Then the name of every path made read-only, now that each mount a hold
    // clones carries the flags it ends with.
    for (index, op) in profile.ops.iter().enumerate() {
        if let MountAction::ReadOnly { target } = &op.action {
            hold_name(profile, index, target)
                .map_err(|(step, errno)| (step, errno, detail(index)))?;
        }
    }
    Ok(())
}

/// Brings up the loopback interface in this process's network namespace,
/// through a throwaway datagram socket of it.
fn bring_up_loopback() -> Result<(), Errno> {
    let socket = rustix::net::socket_with(
        AddressFamily::INET,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    crate::mechanism::netns::raise_interface(socket.as_fd(), *b"lo\0\0\0\0\0\0\0\0\0\0\0\0\0\0")
        .map_err(|(_, errno)| errno)
}
