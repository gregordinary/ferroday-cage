//! The map gate, from the caller's side: how a forked child's identity map is
//! established where a delegate outside the child writes it.
//!
//! [`ChildMap`] says how a helper child's map comes about, and yields the duty
//! the child performs. [`release`] is the caller's half of the handshake: it
//! waits for the child's ready byte, has the delegate write the map, and
//! releases the child, or ends a child whose map could not be established.

use std::os::fd::BorrowedFd;

use rustix::io::Errno;

use super::channel;
use super::frame;
use super::frame::RECORD_LEN;
use super::postfork::child;
use super::postfork::process::Forked;
use super::protocol::{MAP_GO_BYTE, MAP_READY_BYTE};
use crate::idmap::{IdMapper, ResolvedMap};

/// How a forked helper child's identity map is established.
///
/// Shared by the export child, which reads a tree as root of the mapped
/// namespace, and the copy-in child, which writes one: both need to be inside
/// the map the tree's ownership is expressed in, and neither can establish a
/// range map on its own.
pub(crate) enum ChildMap<'a> {
    /// The single-identity map, which the child writes itself under the
    /// kernel's unprivileged one-id exception. The lines are formatted by the
    /// caller before the fork, as a launch formats its own.
    SelfMap {
        /// The `uid_map` line: `0 <euid> 1\n`.
        uid_line: &'a [u8],
        /// The `gid_map` line: `0 <egid> 1\n`.
        gid_line: &'a [u8],
    },
    /// A range map, written from outside the new namespace by the resolved
    /// delegate while the child blocks at the map gate.
    Delegated {
        /// The delegate that applies the map.
        mapper: &'a dyn IdMapper,
        /// The extents, resolved by the caller.
        map: &'a ResolvedMap,
    },
}

impl ChildMap<'_> {
    /// The child's half of this map: what the forked process itself must do.
    ///
    /// The delegate a range map is applied by runs in the caller, so it does
    /// not cross the fork.
    ///
    /// The forked child asks it after its fork, and it borrows the map without
    /// allocating.
    pub(in crate::mechanism) fn duty(&self) -> child::MapDuty<'_> {
        match self {
            // A provisioning child runs on the caller's own mount view, so its
            // map files are under the host's `/proc`.
            ChildMap::SelfMap { uid_line, gid_line } => child::MapDuty::Write {
                procfs: child::HOST_PROCFS,
                uid_line,
                gid_line,
            },
            ChildMap::Delegated { .. } => child::MapDuty::Await,
        }
    }
}

/// Why a map gate did not release its child.
///
/// Each caller translates this into its own error, in a function of its own:
/// the four step vocabularies differ, and the launch and the export read their
/// child's diagnostic from another channel.
pub(super) enum Unreleased {
    /// The child reported a failure before it signalled ready, so it never
    /// reached the gate. The record is the caller's to decode, since only the
    /// caller knows which step vocabulary it names.
    EarlyRecord([u8; RECORD_LEN]),
    /// The child is gone, or said something that is neither a ready byte nor a
    /// failure record. Nothing was applied and nothing was released.
    ChildLost,
    /// A read or write on the gate itself failed.
    Io(Errno),
    /// The delegate refused to establish the map; its own error is the
    /// diagnostic.
    Map(crate::idmap::IdMapError),
}

/// The caller's half of a map gate: waits for the child's ready byte, has the
/// delegate establish the child's identity map, and releases the child; or,
/// where any of that fails, ends the child and reaps it.
///
/// Every child that takes a delegated map is driven through this: the launch
/// stage, and the export, the copy-in, and the removal. The child's side of the
/// same handshake is `child::userns::establish_map`, which is why the two byte
/// constants are `protocol`'s, shared rather than restated.
///
/// A child the gate does not release is ended here, whatever the reason. One
/// that reported a failure before ready has exited or is about to. One whose
/// map the delegate could not establish is waiting for a go byte that will
/// never come; it holds nothing but its own descriptors and has touched no
/// tree, so killing it is a clean end, and it is the only end available.
///
/// Killed rather than released by closing the gate. A fork copies the
/// whole descriptor table, so any process this caller forked concurrently holds
/// its own copy of this gate's caller end and keeps the child's peer open
/// however promptly this one closes. The library's own children sweep their
/// inherited descriptors, but each only once its own fork has returned in it,
/// and a child the *consumer* forked never sweeps at all. The end of input the
/// blocked child is waiting for is therefore not something this caller can make
/// arrive, and a reap would block on it forever.
///
/// The kill and the reap both go through the child's pidfd, so a caller whose
/// own path reaps again afterwards meets `ECHILD` rather than collecting
/// another child of this process.
///
/// The fork that produces the child stays in each helper's own module even
/// though the three read alike. The child branch runs a different
/// never-returning function each time, and the `unsafe` block's SAFETY comment
/// has to vouch for *that* function's post-fork discipline by name; a shared
/// harness would leave the comment vouching for a closure whose body is
/// somewhere else.
pub(super) fn release(
    gate: BorrowedFd<'_>,
    child: &Forked,
    mapper: &dyn crate::idmap::IdMapper,
    map: &crate::idmap::ResolvedMap,
) -> Result<(), Unreleased> {
    drive_map_gate(gate, child, mapper, map).inspect_err(|_| {
        child.kill();
        let _ = child.reap();
    })
}

/// The handshake [`release`] drives: the ready byte, the delegate's map, and
/// the go byte.
///
/// The gate is a seqpacket socket, so one read receives one whole message and
/// its length distinguishes the two things a child may send: one byte is
/// [`MAP_READY_BYTE`], and [`RECORD_LEN`] bytes is a failure the child hit
/// before it ever reached the gate — it could not sweep its descriptors, or
/// could not unshare. Reading the record here is what lets that failure name
/// its step instead of surfacing as a child that vanished. A child that sends
/// neither and exits is lost, whoever else holds its end of the gate; see
/// [`channel`](super::channel).
///
/// The delegate is given the child's pid because the delegate names it that way; see
/// [`Forked`].
fn drive_map_gate(
    gate: BorrowedFd<'_>,
    child: &Forked,
    mapper: &dyn crate::idmap::IdMapper,
    map: &crate::idmap::ResolvedMap,
) -> Result<(), Unreleased> {
    let mut record = [0u8; RECORD_LEN];
    let received = channel::receive(gate, child, |gate| {
        frame::retry_on_intr!(rustix::io::read(gate, &mut record))
    })
    .map_err(Unreleased::Io)?;
    match received {
        Some(1) if record[0] == MAP_READY_BYTE => {}
        Some(RECORD_LEN) => return Err(Unreleased::EarlyRecord(record)),
        _ => return Err(Unreleased::ChildLost),
    }

    let pid = child.pid().as_raw_nonzero().get() as u32;
    mapper.apply(pid, map).map_err(Unreleased::Map)?;

    // A failed write means the child is already gone. Whatever it was going to
    // report, it reports through its own channel or not at all; that is not a
    // failure of the gate.
    let _ = frame::write_full(gate, &[MAP_GO_BYTE]);
    Ok(())
}
