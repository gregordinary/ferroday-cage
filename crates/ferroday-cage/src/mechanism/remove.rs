//! Map-assisted tree removal: delete a tree whose files a range-mapped
//! sandbox chowned to subordinate ids.
//!
//! A range-mapped sandbox writes real ownership, so a rootfs it built can
//! hold files the plain calling user cannot delete. From inside the same
//! map, though, those ids are the caller's own: this module forks a child
//! that unshares a user namespace, establishes the identity map — the same
//! protocol the launch uses, the child writing a single map itself and
//! holding at the gate for a range map the caller applies — and then removes
//! the tree as root of the mapped namespace, where `CAP_FOWNER` and
//! `CAP_DAC_OVERRIDE` cover every mapped id. Those capabilities are why even
//! a single-identity map is worth re-entering: the ids are the caller's own
//! either way, but a directory whose mode denies the search or write the
//! deletion needs yields to them. No rootfs, no mounts, no `execve`: the
//! child performs the deletion itself, under the post-fork rule
//! [`postfork`](super::postfork) states (no allocation, no locks, no panic,
//! rustix syscalls only).
//!
//! The deletion walks the tree with a few open descriptors and constant
//! memory, and never climbs: entries are unlinked from a rescanning pass over
//! the top of the tree, a non-empty directory there is emptied in place, and a
//! non-empty directory inside that one is renamed up to the top, for a later
//! pass to reach. Where the filesystem has no room for the rename, that
//! directory is emptied where it is. Symlinks are never followed and the walk refuses to open one
//! as a directory, so nothing the tree itself holds can redirect the walk out
//! of it, and every directory the walk acts on is the top or one it opened by
//! name from there, so a concurrent writer renaming a directory out of the tree
//! takes none of the walk's reach with it. [`delete_tree`] is that walk, and the
//! caller's own first attempt at a removal runs it too, in process, before
//! anything here is forked.

pub(crate) use super::postfork::remove::delete_tree;

use std::ffi::CStr;
use std::os::fd::{AsFd, OwnedFd};

use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketFlags, SocketType};

use super::channel;
use super::frame;
use super::gate::ChildMap;
use super::postfork::process::Forked;
use super::postfork::remove::removal_child;
use super::sys::{self, PidfdFork};
use crate::idmap::IdMapError;
use crate::wire::wire_enum;

wire_enum! {
    /// What a failed map-assisted removal was doing, for the caller's error.
    ///
    /// The explicit discriminants are the result record's wire encoding, which
    /// both ends of a single build write and read. They are not a stable
    /// protocol and they are not declaration order: a step added in a later
    /// release takes the next free value rather than renumbering the ones it
    /// was declared among.
    pub(crate) enum RemoveStep {
        map {
            ResetSignals = 1 => "resetting the removal process's signal dispositions",
            SweepFds = 2 => "closing the removal process's inherited descriptors",
            Unshare = 3 => "unsharing the removal namespace",
            DenySetgroups = 7 => "denying setgroups in the removal namespace",
            WriteGidMap = 8 => "writing the removal gid map",
            WriteUidMap = 9 => "writing the removal uid map",
            AwaitMap = 4 => "establishing the removal identity map",
        }
        /// Forking the removal process or speaking to it. Reported by the
        /// caller alone: the child has no channel to report it on.
        Spawn = 6 => "spawning the removal process",
        /// The deletion itself failed inside the mapped namespace.
        Delete = 5 => "deleting the tree inside the mapped namespace",
    }
}

/// A failed map-assisted removal: the step, and the errno when the failure
/// carried one.
#[derive(Debug)]
pub(crate) enum RemoveFailure {
    /// A step failed with an OS error.
    Step {
        /// What the removal was doing.
        step: RemoveStep,
        /// The raw OS error.
        errno: i32,
    },
    /// The delegate failed to apply the map; its own error is the
    /// diagnostic.
    Map(IdMapError),
    /// The child's result record named no step this build carries, so the
    /// record is malformed.
    Malformed,
}

/// Removes `leaf` under the directory `parent`, as root of a freshly
/// mapped user namespace.
///
/// The map is established exactly as a launch establishes a sandbox's — the
/// child writes a single-identity map itself, and a range map is applied from
/// outside while it holds at the gate — and the child then deletes the tree
/// with the mapped ids as its own. Both paths must be NUL-terminated; the
/// caller resolves and freezes them before the fork.
pub(crate) fn remove_tree_mapped(
    parent: &CStr,
    leaf: &CStr,
    map: ChildMap<'_>,
) -> Result<(), RemoveFailure> {
    let spawn_failure = |errno: Errno| RemoveFailure::Step {
        step: RemoveStep::Spawn,
        errno: errno.raw_os_error(),
    };

    // One seqpacket pair carries the whole conversation: ready out, go
    // back, then the 8-byte result record.
    let (caller, child_end) = rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(spawn_failure)?;

    // SAFETY: the child branch runs `removal_child`, which performs raw
    // rustix syscalls over the frozen paths and descriptors — no
    // allocation, no locking, no panic — and never returns: every path
    // ends in `exit_group`.
    match unsafe { sys::fork_with_pidfd() } {
        Err(errno) => Err(spawn_failure(errno)),
        Ok(PidfdFork::Child) => sys::in_child(|| {
            // The fork duplicated the caller's end of the gate into this
            // process; close it, so this child pins nothing it does not use.
            // Closing an owned descriptor is a bare `close`, which the
            // post-fork discipline permits.
            drop(caller);
            removal_child(child_end.as_fd(), parent, leaf, map.duty())
        }),
        Ok(PidfdFork::ParentOf(child)) => {
            drop(child_end);
            // `drive_removal` owns the gate, so returning closes the caller's
            // end before the reap below, and it ends the child before giving
            // up on it. The reap is therefore always reachable.
            let result = drive_removal(caller, &child, &map);
            let _ = child.reap();
            result
        }
    }
}

/// The caller's half: for a delegated map, waits for ready, applies the map
/// and sends go; then reads the child's result record either way.
///
/// A child that writes its own single-identity map needs nothing from this
/// side and never signals ready, so there is no handshake to drive: the gate
/// carries the result record alone.
///
/// Takes the gate by value so that returning closes it. The child blocks on the
/// gate until the go byte arrives, and a caller that simply stopped writing
/// would strand it there and hang the wait that follows — which is why a caller
/// that gives up on the child kills it rather than closing the gate, as
/// [`release`](super::gate::release) explains.
///
/// The result record that follows the go byte is this removal's own: past the
/// gate the child is deleting rather than waiting, and it exits when it is done
/// either way, so a failure reading it needs no signal: the reap still
/// returns. The wait for it watches the child as well as the gate, through
/// [`channel::receive`]: a child killed before it reports leaves a gate that
/// another process may hold open, and its exit ends the wait all the same, as
/// a deletion that failed with `EPROTO`.
fn drive_removal(gate: OwnedFd, child: &Forked, map: &ChildMap<'_>) -> Result<(), RemoveFailure> {
    let io_failure = |step: RemoveStep, errno: Errno| RemoveFailure::Step {
        step,
        errno: errno.raw_os_error(),
    };

    if let ChildMap::Delegated { mapper, map } = map
        && let Err(failure) = super::gate::release(gate.as_fd(), child, *mapper, map)
    {
        return Err(unreleased(failure));
    }

    let record = channel::receive(gate.as_fd(), child, frame::read_record)
        .map_err(|errno| io_failure(RemoveStep::Delete, errno))?
        .flatten()
        .ok_or_else(|| io_failure(RemoveStep::Delete, Errno::PROTO))?;
    match frame::decode_record(record) {
        (frame::RECORD_DONE, _) => Ok(()),
        _ => Err(decode_record(record)),
    }
}

/// The removal's failure where the map gate did not release its child.
fn unreleased(failure: super::gate::Unreleased) -> RemoveFailure {
    match failure {
        // A record before ready names the step the child reached.
        super::gate::Unreleased::EarlyRecord(record) => decode_record(record),
        super::gate::Unreleased::ChildLost => RemoveFailure::Step {
            step: RemoveStep::Spawn,
            errno: Errno::PROTO.raw_os_error(),
        },
        super::gate::Unreleased::Io(errno) => RemoveFailure::Step {
            step: RemoveStep::Spawn,
            errno: errno.raw_os_error(),
        },
        super::gate::Unreleased::Map(err) => RemoveFailure::Map(err),
    }
}

/// Names the failure the child's outcome record reports.
fn decode_record(record: [u8; frame::RECORD_LEN]) -> RemoveFailure {
    let (wire, errno) = frame::decode_record(record);
    match RemoveStep::from_wire(wire) {
        Some(step) => RemoveFailure::Step { step, errno },
        None => RemoveFailure::Malformed,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use ferroday_cage_testkit::scratch::Scratch;

    use crate::idmap::{IdMapper, IdRange, IdentityMap, ResolvedMap};

    use super::*;

    /// Every step decodes back to itself, and every step names itself in prose.
    ///
    /// The round trip is structural now — the decoder's match arms are the same
    /// literals the variants are declared with, so a value used twice is a
    /// duplicate discriminant and a duplicate pattern, both of which the
    /// compiler refuses. What this still checks is that the list of steps and
    /// the encoding agree about which values exist, and that no step was left
    /// without a description.
    #[test]
    fn remove_step_wire_round_trip() {
        for &step in RemoveStep::ALL {
            assert_eq!(RemoveStep::from_wire(step.wire()), Some(step));
            assert!(!step.describe().is_empty(), "{step:?} describes itself");
        }
    }

    /// No step may claim `frame::RECORD_DONE`, the finished record's wire
    /// value; zero and anything past the last step are not steps either.
    #[test]
    fn unknown_wire_values_are_rejected() {
        assert_eq!(RemoveStep::from_wire(0), None);
        assert_eq!(RemoveStep::from_wire(RemoveStep::past_the_last()), None);
        assert_eq!(RemoveStep::from_wire(u32::MAX), None);
        assert!(matches!(
            decode_record([0xFFu8; 8]),
            RemoveFailure::Malformed
        ));
    }

    /// A removal child the map gate did not release fails at the step a record
    /// before ready names, at the spawn where the child or the gate is lost,
    /// and with the delegate's own error where it refused the map.
    #[test]
    fn a_child_the_gate_did_not_release_fails_by_how_the_gate_ended() {
        use super::super::gate::Unreleased;

        let early = |wire: u32| {
            unreleased(Unreleased::EarlyRecord(frame::encode_record(
                wire,
                Errno::PERM.raw_os_error(),
            )))
        };
        assert!(matches!(
            early(RemoveStep::Unshare.wire()),
            RemoveFailure::Step { step: RemoveStep::Unshare, errno }
                if errno == Errno::PERM.raw_os_error()
        ));
        // A child sends no success record before ready, and a step this build
        // does not carry is no step.
        assert!(matches!(
            early(frame::RECORD_DONE),
            RemoveFailure::Malformed
        ));
        assert!(matches!(
            early(RemoveStep::past_the_last()),
            RemoveFailure::Malformed
        ));

        assert!(matches!(
            unreleased(Unreleased::ChildLost),
            RemoveFailure::Step { step: RemoveStep::Spawn, errno }
                if errno == Errno::PROTO.raw_os_error()
        ));
        assert!(matches!(
            unreleased(Unreleased::Io(Errno::CONNRESET)),
            RemoveFailure::Step { step: RemoveStep::Spawn, errno }
                if errno == Errno::CONNRESET.raw_os_error()
        ));
        assert!(matches!(
            unreleased(Unreleased::Map(IdMapError::unsatisfiable("refused"))),
            RemoveFailure::Map(err) if err.to_string() == "refused"
        ));
    }

    /// A delegate that resolves the map, forks a bystander process, and then
    /// refuses to apply.
    ///
    /// The bystander stands in for any process this caller forked concurrently
    /// — one of the library's own children before it has swept, or one the
    /// consumer forked and that never sweeps at all. A fork copies the
    /// whole descriptor table, so the bystander holds its own copy of the
    /// caller's end of the removal gate and keeps the peer open no matter how
    /// promptly the caller closes its own. A caller that abandoned the removal
    /// child by closing the gate alone would therefore leave it blocked for as
    /// long as the bystander lives.
    #[derive(Debug, Default)]
    struct ForksThenRefuses {
        /// The bystander, for the test to collect.
        bystander: Mutex<Option<Forked>>,
    }

    impl IdMapper for ForksThenRefuses {
        fn resolve(&self, _request: &IdentityMap) -> Result<ResolvedMap, IdMapError> {
            let uid = rustix::process::getuid().as_raw();
            let gid = rustix::process::getgid().as_raw();
            Ok(ResolvedMap::new(
                vec![IdRange {
                    inside: 0,
                    outside: uid,
                    count: 1,
                }],
                vec![IdRange {
                    inside: 0,
                    outside: gid,
                    count: 1,
                }],
            ))
        }

        fn apply(&self, _pid: u32, _map: &ResolvedMap) -> Result<(), IdMapError> {
            // SAFETY: the child branch sleeps through one rustix syscall and
            // then exits — no allocation, no locking, no panic — and never
            // returns.
            match unsafe { sys::fork_with_pidfd() } {
                Ok(PidfdFork::Child) => sys::in_child(|| {
                    // Outlast the caller's abandonment; the test collects this
                    // process rather than waiting the sleep out.
                    let _ = rustix::thread::nanosleep(&rustix::thread::Timespec {
                        tv_sec: 300,
                        tv_nsec: 0,
                    });
                    sys::exit_group(0)
                }),
                Ok(PidfdFork::ParentOf(bystander)) => {
                    *self
                        .bystander
                        .lock()
                        .expect("the test holds no poisoned lock") = Some(bystander);
                }
                Err(_) => {}
            }
            Err(IdMapError::unsatisfiable(
                "refused after forking a bystander",
            ))
        }
    }

    impl ForksThenRefuses {
        /// Collects the bystander, so the test leaves no process behind.
        fn collect(&self) {
            if let Some(bystander) = self
                .bystander
                .lock()
                .expect("the test holds no poisoned lock")
                .take()
            {
                bystander.kill();
                let _ = bystander.reap();
            }
        }
    }

    /// A delegate that fails to apply the map releases the removal child, even
    /// while a sibling process holds the gate open.
    ///
    /// This test hangs rather than fails if the release regresses to closing
    /// the gate and waiting for the child to notice: the bystander's inherited
    /// copy means the end-of-file never arrives.
    #[test]
    fn an_abandoned_child_is_released_while_a_sibling_holds_the_gate() {
        if !ferroday_cage_testkit::require::userns() {
            // Without a user namespace the child fails before reaching the
            // gate, so there would be nothing to abandon.
            return;
        }

        // A real directory, so a regression in the other direction — the
        // removal proceeding without a map — has somewhere harmless to land.
        let dir = Scratch::new("abandon");
        std::fs::create_dir_all(dir.join("tree")).expect("the scratch tree is creatable");
        let parent = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()).unwrap();
        let leaf = c"tree";

        let delegate = ForksThenRefuses::default();
        let map = delegate
            .resolve(&IdentityMap::Single)
            .expect("the stub resolves");
        let result = remove_tree_mapped(
            &parent,
            leaf,
            ChildMap::Delegated {
                mapper: &delegate,
                map: &map,
            },
        );

        delegate.collect();
        assert!(
            matches!(result, Err(RemoveFailure::Map(_))),
            "the delegate's own error is the diagnostic: {result:?}"
        );
        assert!(dir.join("tree").is_dir(), "nothing was removed");
    }

    /// A removal child killed before it reports ends the caller's wait, at the
    /// record and at the map gate, while another process holds its end of the
    /// gate.
    #[test]
    fn a_child_gone_without_a_word_is_a_failed_removal_while_a_sibling_holds_the_gate() {
        use super::channel::testing::{ends, gone};

        let failed = |delegated: bool| {
            let (caller, held) = rustix::net::socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .expect("the pair is made");
            let removed = ends(move || {
                let child = gone();
                let delegate = ForksThenRefuses::default();
                let map = delegate
                    .resolve(&IdentityMap::Single)
                    .expect("the stub resolves");
                let map = if delegated {
                    ChildMap::Delegated {
                        mapper: &delegate,
                        map: &map,
                    }
                } else {
                    ChildMap::SelfMap {
                        uid_line: b"",
                        gid_line: b"",
                    }
                };
                drive_removal(caller, &child, &map)
            });
            drop(held);
            removed
        };
        assert!(matches!(
            failed(false),
            Err(RemoveFailure::Step { step: RemoveStep::Delete, errno })
                if errno == Errno::PROTO.raw_os_error()
        ));
        assert!(matches!(
            failed(true),
            Err(RemoveFailure::Step { step: RemoveStep::Spawn, errno })
                if errno == Errno::PROTO.raw_os_error()
        ));
    }
}
