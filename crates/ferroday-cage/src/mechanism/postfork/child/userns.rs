//! A forked child's entry into a user namespace of its own, with its
//! identity map in force.
//!
//! [`enter_mapped_namespace`] is the whole entry, which every provisioning
//! child and every probe that needs a mapped namespace performs, and
//! [`establish_map`] the map alone: written in process for the single-identity
//! map, awaited at the map gate where a delegate outside writes a range map.
//! Each reports the [`MapStep`] it reached and leaves the naming of it to its
//! caller. A launch enters two such namespaces: stage A's, and the command's
//! nested one, which locks the flags of the mounts the setup made
//! ([`enter_nested_namespace`]) and whose range map the process that forked
//! the command writes ([`delegate_nested_map`]). Every map file is reached
//! through a descriptor of a procfs checked to be one ([`open_procfs`]).

use std::ffi::CStr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};

use rustix::fs::{self, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketFlags, SocketType};
use rustix::process::Pid;
use rustix::thread;

use super::super::sys::SigSet;
use super::super::{frame, resolve};
use super::descriptors::sweep_fds_keeping;
use super::signals::{ignore_sigpipe, reset_signals};
use super::stack::StackPath;
use super::{Context, Failure};
use crate::error::SetupStep;
use crate::mechanism::IdentityPlan;

/// The child's side of the identity-map protocol: what a process that has
/// just unshared must do to have a map in force.
///
/// The caller's side is [`ChildMap`](crate::mechanism::ChildMap), which also
/// names the delegate a range map is applied by. That delegate runs in the
/// caller, so the child never sees it, and this is the whole of what the child
/// does.
pub(in crate::mechanism) enum MapDuty<'a> {
    /// Write the single-identity map in process.
    Write {
        /// The procfs the writing process reaches its own map files through,
        /// by `self`: the host's at [`HOST_PROCFS`], or, for the nested user
        /// namespace a command enters after the root swap, wherever the mount
        /// profile put one.
        procfs: &'a CStr,
        /// The `uid_map` line.
        uid_line: &'a [u8],
        /// The `gid_map` line.
        gid_line: &'a [u8],
    },
    /// Signal ready on the map gate and block until the delegate has written a
    /// range map from outside.
    Await,
}

/// The host's procfs, where a process that has not swapped its root reaches
/// its own map files.
pub(in crate::mechanism) const HOST_PROCFS: &CStr = c"/proc";

/// A step of a child's entry into a user namespace of its own.
///
/// Each caller names these steps in its own vocabulary — a launch reports a
/// [`SetupStep`], the provisioning children report their own — so the shared
/// sequence reports the step it reached and leaves the naming to them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::mechanism) enum MapStep {
    /// Resetting the inherited signal dispositions.
    ResetSignals,
    /// Closing the inherited descriptors.
    SweepFds,
    /// Unsharing the user namespace.
    Unshare,
    /// Writing `deny` to `/proc/self/setgroups`.
    DenySetgroups,
    /// Writing the gid map.
    WriteGidMap,
    /// Writing the uid map.
    WriteUidMap,
    /// Signalling ready at the map gate, or waiting there.
    AwaitMap,
}

/// Why a child did not reach its mapped user namespace.
pub(in crate::mechanism) enum MapFailure {
    /// A step failed with an OS error.
    Step(MapStep, Errno),
    /// The caller closed the map gate without applying the map: it abandoned
    /// this child, and its own error is the diagnostic. Nothing is reported
    /// back, because the gate that would carry the report is the thing that
    /// closed.
    Abandoned,
}

/// Takes a freshly forked child into a user namespace of its own, with the
/// identity map in force: the sequence every provisioning child performs
/// before it touches the tree it was forked for, and every probe that asks the
/// kernel something only a mapped user namespace can ask.
///
/// `keep` is the descriptors the child needs — its channels to the caller;
/// everything else the fork copied is closed. The sweep matters beyond
/// hygiene: a provisioning child runs for as long as the tree is large, and
/// an inherited copy of a live sandbox's control socket would hold that
/// sandbox's supervisor open for all of it, since hangup detection — the
/// whole of [`stop_with_caller`](crate::CageBuilder::stop_with_caller) —
/// waits on the last copy closing.
///
/// `SIGPIPE` is put back to ignored after the scrub, whose default for it is
/// termination: a child killed the instant the caller stopped reading could
/// neither report the failure nor exit on its own terms. A probe writes to no
/// pipe, and the ignored signal changes nothing for it.
///
/// `also` is what is unshared beside the user namespace, in the same call, so
/// the user namespace owns it: a mount namespace for a probe that mounts, and
/// a PID namespace for one whose next child must be that namespace's first
/// process. A provisioning child unshares nothing else, and its work runs on
/// the caller's own mount view, through real paths, as root of the mapped
/// namespace.
///
/// Post-fork safe: no allocation, no locking, and no panic.
pub(in crate::mechanism) fn enter_mapped_namespace(
    keep: &[RawFd],
    also: thread::UnshareFlags,
    duty: MapDuty<'_>,
    gate: Option<BorrowedFd<'_>>,
) -> Result<(), MapFailure> {
    reset_signals(&SigSet::empty())
        .map_err(|errno| MapFailure::Step(MapStep::ResetSignals, errno))?;
    ignore_sigpipe().map_err(|errno| MapFailure::Step(MapStep::ResetSignals, errno))?;
    sweep_fds_keeping(keep).map_err(|errno| MapFailure::Step(MapStep::SweepFds, errno))?;
    // SAFETY: the callers never ask for the descriptor table, and this process
    // is a freshly forked single-threaded child besides.
    unsafe { thread::unshare_unsafe(thread::UnshareFlags::NEWUSER | also) }
        .map_err(|errno| MapFailure::Step(MapStep::Unshare, errno))?;
    establish_map(duty, gate)
}

/// Establishes a freshly unshared user namespace's identity map.
///
/// The single-identity map is written in process: denying `setgroups` first
/// is what permits an unprivileged process to write its own gid map, and the
/// one-id exception permits nothing more. Any range map is written from
/// outside by the caller's delegate — a process that has just unshared cannot
/// write its own range map even if it was privileged before, because
/// capabilities extend to a namespace's descendants and never to its
/// ancestors — so the child signals ready on the map gate and blocks until
/// the caller releases it.
///
/// For a range map `setgroups` stays at `allow`: that is what makes
/// supplementary groups (and a later `setgroups` inside) possible, and a
/// privileged delegate's gid-map write does not need the denial.
///
/// The gate is left open. What it is worth keeping differs by caller — a
/// launch closes it so no sandbox stage inherits it, a provisioning child
/// carries its outcome back over the same descriptor — so the decision stays
/// with them.
///
/// Post-fork safe: no allocation, no locking, and no panic.
pub(super) fn establish_map(
    duty: MapDuty<'_>,
    gate: Option<BorrowedFd<'_>>,
) -> Result<(), MapFailure> {
    match duty {
        MapDuty::Write {
            procfs,
            uid_line,
            gid_line,
        } => {
            let procfs = open_procfs(procfs)
                .map_err(|errno| MapFailure::Step(MapStep::DenySetgroups, errno))?;
            write_in_procfs(procfs.as_fd(), c"self/setgroups", b"deny")
                .map_err(|errno| MapFailure::Step(MapStep::DenySetgroups, errno))?;
            write_in_procfs(procfs.as_fd(), c"self/gid_map", gid_line)
                .map_err(|errno| MapFailure::Step(MapStep::WriteGidMap, errno))?;
            write_in_procfs(procfs.as_fd(), c"self/uid_map", uid_line)
                .map_err(|errno| MapFailure::Step(MapStep::WriteUidMap, errno))?;
        }
        MapDuty::Await => {
            let Some(gate) = gate else {
                // Every caller pairs a delegated map with a gate; a missing
                // one is a defect reported as a bad descriptor, since this
                // process must not panic.
                return Err(MapFailure::Step(MapStep::AwaitMap, Errno::BADF));
            };
            frame::retry_on_intr!(rustix::io::write(
                gate,
                &[crate::mechanism::protocol::MAP_READY_BYTE]
            ))
            .map_err(|errno| MapFailure::Step(MapStep::AwaitMap, errno))?;
            let mut byte = [0u8; 1];
            match frame::retry_on_intr!(rustix::io::read(gate, &mut byte)) {
                Ok(0) => return Err(MapFailure::Abandoned),
                Ok(_) => {}
                Err(errno) => return Err(MapFailure::Step(MapStep::AwaitMap, errno)),
            }
        }
    }
    Ok(())
}

/// Establishes the new user namespace's identity map, from stage A.
///
/// End-of-file on the gate means the caller abandoned the launch (its
/// delegate failed); the failure is reported for form, though the caller
/// prefers the delegate's own error. The gate descriptor is closed before the
/// stage forks, so no sandbox stage inherits it.
pub(super) fn establish_identity_map(context: &Context<'_>) -> Result<(), Failure> {
    let ranged = matches!(context.plan.identity, IdentityPlan::Ranged { .. });
    let duty = if ranged {
        MapDuty::Await
    } else {
        // Stage A has not swapped its root, so the host's `/proc` is the one
        // its own map files are under.
        MapDuty::Write {
            procfs: HOST_PROCFS,
            uid_line: context.uid_line,
            gid_line: context.gid_line,
        }
    };
    let outcome = establish_map(duty, context.map_gate_fd);
    if let (true, Some(gate)) = (ranged, context.map_gate_fd) {
        // SAFETY: the raw descriptor is this process's own gate end, closed
        // exactly once here and never used again in this process.
        unsafe { rustix::io::close(gate.as_raw_fd()) };
    }
    outcome.map_err(|failure| match failure {
        MapFailure::Abandoned => (SetupStep::AwaitIdentityMap, Errno::CANCELED, 0),
        MapFailure::Step(step, errno) => (setup_step(step), errno, 0),
    })
}

/// Enters the nested user namespace that locks the sandbox's mount flags, and
/// establishes its identity map.
///
/// A read-only bind is established by the sandbox setup inside the user
/// namespace that setup created, and the kernel locks a mount's flags only as
/// it copies the tree into a *new* user namespace. Root of the namespace that
/// owns a mount may lift any restriction on it, so before this call the command
/// could remount its own read-only bind read-write and write through to the
/// host. `CLONE_NEWUSER | CLONE_NEWNS` has the kernel perform the copy, and
/// every mount the command inherits comes across locked.
///
/// The map is the identity reflection of the sandbox's own, frozen at build
/// time, so nothing about the command's view of itself changes: it is the same
/// uid, with the same ids reachable, one namespace deeper. The single-identity
/// tier writes its own map under the kernel's one-id exception; a range map is
/// written by the sandbox's own delegate, because a process that has just
/// unshared cannot write its own range map and neither can anything outside the
/// namespace it unshared *from*.
///
/// `gate` is this process's end of the delegate's gate, closed as this returns.
///
/// Post-fork safe: no allocation, no locking, and no panic.
pub(super) fn enter_nested_namespace(
    context: &Context<'_>,
    gate: Option<OwnedFd>,
) -> Result<(), Failure> {
    // A restriction creates no user namespace, so it has none to nest inside.
    let Some(nested) = &context.plan.nested else {
        return Ok(());
    };

    // SAFETY: as at every unshare here, the flags never include the descriptor
    // table, and this process is a single-threaded forked child besides.
    unsafe { thread::unshare_unsafe(thread::UnshareFlags::NEWUSER | thread::UnshareFlags::NEWNS) }
        .map_err(|errno| (SetupStep::NestedUnshare, errno, 0))?;

    let duty = match &nested.map {
        crate::mechanism::NestedMap::SelfWritten { procfs } => MapDuty::Write {
            // The root was swapped before this stage ran, or the stage joined a
            // sandbox whose root is, so the map files are reached through the
            // procfs the mount profile established.
            procfs,
            uid_line: &nested.uid_lines,
            gid_line: &nested.gid_lines,
        },
        crate::mechanism::NestedMap::Delegated { .. } => MapDuty::Await,
    };
    establish_map(duty, gate.as_ref().map(AsFd::as_fd)).map_err(|failure| match failure {
        // The delegate closed the gate without writing: it failed, and reports
        // its own error over the report pipe. Named for form.
        MapFailure::Abandoned => (SetupStep::AwaitNestedIdentityMap, Errno::CANCELED, 0),
        MapFailure::Step(step, errno) => (nested_setup_step(step), errno, 0),
    })
    // `gate` drops here, which closes this end: the delegate is done with it,
    // and nothing past this point may hold a descriptor the command did not
    // ask for.
}

/// The [`SetupStep`] a launch reports for a map step performed against the
/// nested user namespace.
///
/// Named apart from the outer namespace's steps so a failure says which of the
/// two the launch was establishing. The two steps this sequence never performs
/// keep the outer names: the signal scrub and the descriptor sweep happened in
/// the launch stage, before the command existed.
fn nested_setup_step(step: MapStep) -> SetupStep {
    match step {
        MapStep::ResetSignals => SetupStep::ResetSignals,
        MapStep::SweepFds => SetupStep::SweepFds,
        MapStep::Unshare => SetupStep::NestedUnshare,
        MapStep::DenySetgroups => SetupStep::NestedDenySetgroups,
        MapStep::WriteGidMap => SetupStep::NestedWriteGidMap,
        MapStep::WriteUidMap => SetupStep::NestedWriteUidMap,
        MapStep::AwaitMap => SetupStep::AwaitNestedIdentityMap,
    }
}

/// The sandbox's side of the nested identity map: the procfs the command's map
/// files are reached through, and the gate the command waits at.
///
/// Created by the process that forks the command — the init inside the PID
/// namespace, or the launch stage where there is none — immediately before that
/// fork. Immediately, and by that process, for a reason the launch's own map
/// gate has to work around: a gate created before the caller's fork can be
/// inherited by any process the *consumer* forked in that window, so its
/// abandoned-child path cannot close the gate and must `SIGKILL` instead. This
/// one is created inside the sandbox and after the descriptor sweep, so it has
/// exactly two holders and end-of-file means what it says.
pub(super) struct NestedSeam {
    /// The procfs the delegate writes the command's map files through.
    pub(super) procfs: OwnedFd,
    /// The delegate's end of the gate.
    pub(super) delegate: OwnedFd,
    /// The command's end of the gate.
    pub(super) command: OwnedFd,
}

impl NestedSeam {
    /// The command's end of the gate, in the command's own process: the
    /// delegate's side of the seam is not its to hold, and closes.
    pub(super) fn into_command(self) -> OwnedFd {
        self.command
    }

    /// Establishes the map of the nested user namespace `command` enters, in the
    /// process that forked it. The seam closes with it, so neither the procfs
    /// nor the gate outlives the step that needed them.
    ///
    /// The command's end closes first, so the command alone holds it, and one
    /// that dies leaves the gate at its end.
    pub(super) fn delegate(self, context: &Context<'_>, command: Pid) -> Result<(), Failure> {
        drop(self.command);
        delegate_nested_map(context, self.procfs.as_fd(), self.delegate.as_fd(), command)
    }
}

/// Creates the nested identity-map seam, when this process is the delegate for
/// one.
///
/// `procfs` is the descriptor the map files are reached through, already open:
/// the sandbox's own for the init, which opened it during setup through the
/// new-root descriptor, and the host's `/proc` for the launch stage, which
/// opened it before the pivot that would have changed what the path names.
/// `None` when the map needs no delegate — the single-identity tier, whose
/// command writes its own — or when there is no nested namespace at all.
pub(super) fn nested_seam(procfs: Option<OwnedFd>) -> Result<Option<NestedSeam>, Failure> {
    let Some(procfs) = procfs else {
        return Ok(None);
    };
    let (delegate, command) = rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|errno| (SetupStep::NestedMapGate, errno, 0))?;
    Ok(Some(NestedSeam {
        procfs,
        delegate,
        command,
    }))
}

/// Whether this process is the delegate for the command's nested identity map,
/// and so must open a procfs to write it through.
pub(super) fn delegates_nested_map(context: &Context<'_>) -> bool {
    matches!(
        &context.plan.nested,
        Some(nested) if matches!(nested.map, crate::mechanism::NestedMap::Delegated { .. })
    )
}

/// The mount op whose procfs a delegate inside the sandbox writes the command's
/// map files through, or `None` where this stage is not that delegate.
///
/// Only a delegated map inside a PID namespace has its delegate in here; a
/// self-written map has no delegate at all, and a delegated map without a PID
/// namespace is written by the launch stage, outside, through the host's own
/// `/proc`. The build names an op for that one case and for no other, so a
/// `None` here is the same condition as the build having required no procfs.
pub(super) fn nested_procfs_op(context: &Context<'_>) -> Option<usize> {
    if !context.plan.pid_namespace {
        return None;
    }
    match &context.plan.nested.as_ref()?.map {
        crate::mechanism::NestedMap::Delegated { procfs_op } => *procfs_op,
        crate::mechanism::NestedMap::SelfWritten { .. } => None,
    }
}

/// Writes the command's nested identity map from inside the sandbox, releasing
/// the command once it is in force.
///
/// The kernel accepts a range map only from a process that is root of the
/// namespace the new one is a child of. The command cannot write its own, and
/// neither can the host caller, which owns the sandbox's user namespace but is
/// not inside it: this process is, and is its root, which is what qualifies it.
///
/// Nothing about the command is transmitted. The pid `fork` returned here
/// already indexes the same procfs both processes see — in-namespace pid 2
/// where the sandbox has a PID namespace, the host pid where it has none — so
/// the map files are named from what this process already knows.
///
/// End-of-file at the gate means the command died before it unshared. It
/// reported its own failure over the report pipe, so there is nothing to add
/// and nothing to write: supervision proceeds and collects its exit.
///
/// Post-fork safe: no allocation, no locking, and no panic.
pub(super) fn delegate_nested_map(
    context: &Context<'_>,
    procfs: BorrowedFd<'_>,
    gate: BorrowedFd<'_>,
    command: Pid,
) -> Result<(), Failure> {
    let Some(nested) = &context.plan.nested else {
        return Ok(());
    };

    // The command is unshared and waiting.
    let mut byte = [0u8; 1];
    match frame::retry_on_intr!(rustix::io::read(gate, &mut byte)) {
        Ok(0) => return Ok(()),
        Ok(_) => {}
        Err(errno) => return Err((SetupStep::NestedMapGate, errno, 0)),
    }

    // The gid map, then the uid map, the order `establish_map` writes them in.
    // Neither order is forced for a privileged writer, and the caller's
    // delegates for the launch's own map write the uid map first. `setgroups`
    // is left at `allow` — a privileged writer needs no denial, and denying it
    // would cost the supplementary groups a run-as identity sets.
    let pid = command.as_raw_nonzero().get() as u32;
    for (file, lines, step) in [
        (
            &b"gid_map"[..],
            &nested.gid_lines,
            SetupStep::NestedWriteGidMap,
        ),
        (
            &b"uid_map"[..],
            &nested.uid_lines,
            SetupStep::NestedWriteUidMap,
        ),
    ] {
        write_map_in_procfs(procfs, pid, file, lines).map_err(|errno| (step, errno, 0))?;
    }

    // Release the command.
    frame::retry_on_intr!(rustix::io::write(
        gate,
        &[crate::mechanism::protocol::MAP_GO_BYTE]
    ))
    .map(|_| ())
    .map_err(|errno| (SetupStep::NestedMapGate, errno, 0))
}

/// Writes one of another process's identity-map files, addressed relative to a
/// descriptor for the procfs that indexes it.
fn write_map_in_procfs(
    procfs: BorrowedFd<'_>,
    pid: u32,
    file: &[u8],
    data: &[u8],
) -> Result<(), Errno> {
    write_in_procfs(procfs, map_file_path(pid, file).as_cstr(), data)
}

/// Opens the procfs at `path`, refusing anything that is not one: what an
/// identity map is written through.
///
/// A map file the kernel does not provide accepts the map's bytes as readily as
/// a real one, and the map is then not in force: a directory of a root two
/// sandboxes share, put where the procfs was mounted, holds whatever another
/// process wrote there. The descriptor is checked to be a procfs, and every
/// file is opened beneath it with [`write_in_procfs`]. `EMEDIUMTYPE` refuses
/// another filesystem.
pub(super) fn open_procfs(path: &CStr) -> Result<OwnedFd, Errno> {
    let procfs = fs::open(
        path,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    ensure_procfs(procfs.as_fd())?;
    Ok(procfs)
}

/// Refuses, with `EMEDIUMTYPE`, a descriptor that is not of a procfs.
pub(super) fn ensure_procfs(procfs: BorrowedFd<'_>) -> Result<(), Errno> {
    match fs::fstatfs(procfs)?.f_type == fs::PROC_SUPER_MAGIC {
        true => Ok(()),
        false => Err(Errno::MEDIUMTYPE),
    }
}

/// Opens `path` beneath the procfs `procfs` names and writes `data` in a
/// single `write`, on the terms [`frame::write_whole`] states for the
/// identity-map files.
///
/// The open stays beneath the procfs (`RESOLVE_BENEATH`), crosses no mount
/// (`RESOLVE_NO_XDEV`), so no file bound over a map file stands in for it, and
/// follows no magic link (`RESOLVE_NO_MAGICLINKS`). An ordinary link is
/// followed, since a process's own files are reached through `self`, which in
/// a procfs is the kernel's link to the reader's own entry.
fn write_in_procfs(procfs: BorrowedFd<'_>, path: &CStr, data: &[u8]) -> Result<(), Errno> {
    let file = resolve::openat2(
        procfs,
        path,
        OFlags::WRONLY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_XDEV | ResolveFlags::NO_MAGICLINKS,
    )?;
    frame::write_whole(file.as_fd(), data)
}

/// The [`SetupStep`] a launch reports for a shared map step.
fn setup_step(step: MapStep) -> SetupStep {
    match step {
        MapStep::ResetSignals => SetupStep::ResetSignals,
        MapStep::SweepFds => SetupStep::SweepFds,
        MapStep::Unshare => SetupStep::Unshare,
        MapStep::DenySetgroups => SetupStep::DenySetgroups,
        MapStep::WriteGidMap => SetupStep::WriteGidMap,
        MapStep::WriteUidMap => SetupStep::WriteUidMap,
        MapStep::AwaitMap => SetupStep::AwaitIdentityMap,
    }
}

/// Formats the `<pid>/<file>` path of one identity-map file, relative to a
/// descriptor for the procfs it lives in.
///
/// The delegate that writes another process's map addresses it this way rather
/// than through an absolute path, because the procfs that indexes the process
/// differs by launch shape: the sandbox's own where there is a PID namespace,
/// the host's where there is not.
fn map_file_path(pid: u32, file: &[u8]) -> StackPath {
    let mut path = StackPath::new();
    path.push_decimal(pid);
    path.push(b"/");
    path.push(file);
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_map_is_written_only_through_a_procfs_and_beneath_it() {
        // Anything else is refused before a byte is written.
        assert_eq!(open_procfs(c"/").map(drop), Err(Errno::MEDIUMTYPE));
        let procfs = open_procfs(HOST_PROCFS).expect("the host's procfs opens");
        // `self` is a link of the procfs's own, and is followed; `root` beneath
        // it is a magic link, refused by name.
        assert_eq!(
            write_in_procfs(procfs.as_fd(), c"self/root/tmp/x", b""),
            Err(Errno::LOOP),
        );
        assert_eq!(
            write_in_procfs(procfs.as_fd(), c"../tmp/x", b""),
            Err(Errno::XDEV),
        );
    }
}
