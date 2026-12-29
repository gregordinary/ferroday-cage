//! How a child forked into an identity map did not finish its work, as its
//! caller learns it.
//!
//! The copy-in, the export and the removal each fork a child that takes the map
//! first and then works on a tree, and each reports the step it failed at in a
//! [`wire_enum`](crate::wire::wire_enum) of its own. What can go wrong between
//! the two processes is the same for all three, so [`ChildFailure`] states it
//! once, over the step enum, which [`MappedStep`] names what it needs of.
//!
//! A child that ends without a word is one answer, [`ChildFailure::Lost`],
//! wherever it was lost: it names what the child was doing, the wait for the map
//! before the gate and the work after it. No errno describes it, since no call
//! failed.

use std::io;

use rustix::io::Errno;

use super::frame;
use super::gate::Unreleased;
use crate::idmap::IdMapError;

/// The step enum of a child that is forked into an identity map, which
/// [`wire_enum`](crate::wire::wire_enum) implements for every enum with a `map`
/// block.
pub(crate) trait MappedStep: Copy {
    /// Forking the child or speaking to it, which the caller alone reports.
    const SPAWN: Self;
    /// Waiting for the map to be applied, which a child lost before the gate
    /// released it was doing.
    const AWAIT_MAP: Self;

    /// Decodes a wire value, or `None` for one no step carries.
    fn from_wire(value: u32) -> Option<Self>;

    /// The step as prose: what the child was doing.
    fn describe(self) -> &'static str;
}

/// Why a child forked into an identity map did not finish its work.
#[derive(Debug)]
pub(crate) enum ChildFailure<S> {
    /// A step failed with an OS error.
    Step {
        /// What was being done.
        step: S,
        /// The raw OS error.
        errno: i32,
        /// The path, from the top of the tree, of the entry it was done to, or
        /// empty where it was done to none.
        entry: Vec<u8>,
    },
    /// The child ended without saying why, as one killed from outside does.
    Lost {
        /// What it was doing.
        during: S,
    },
    /// The delegate could not apply the identity map; its own error is the
    /// diagnostic.
    Map(IdMapError),
    /// The child's outcome record named no step this build carries, so the
    /// record is malformed.
    Malformed,
}

impl<S: MappedStep> ChildFailure<S> {
    /// `step` failed with `errno`, on no entry of the tree.
    pub(super) fn at(step: S, errno: Errno) -> ChildFailure<S> {
        ChildFailure::Step {
            step,
            errno: errno.raw_os_error(),
            entry: Vec::new(),
        }
    }

    /// The child could not be started, or the channel to it failed with
    /// `errno`.
    pub(super) fn spawn(errno: Errno) -> ChildFailure<S> {
        ChildFailure::at(S::SPAWN, errno)
    }

    /// The failure where the map gate did not release the child.
    pub(super) fn unreleased(failure: Unreleased) -> ChildFailure<S> {
        match failure {
            // A record before ready is a failure the child hit on the way to
            // the gate, its sweep or its unshare, and names the step it
            // reached. A success record there is not something a child sends.
            Unreleased::EarlyRecord(record) => ChildFailure::judge(record, Vec::new())
                .err()
                .unwrap_or(ChildFailure::Malformed),
            Unreleased::ChildLost => ChildFailure::Lost {
                during: S::AWAIT_MAP,
            },
            Unreleased::Io(errno) => ChildFailure::spawn(errno),
            Unreleased::Map(err) => ChildFailure::Map(err),
        }
    }

    /// Reads the child's outcome record: its work finished, or the step that
    /// failed and its errno, met on `entry` where that is not empty.
    pub(super) fn judge(
        record: [u8; frame::RECORD_LEN],
        entry: Vec<u8>,
    ) -> Result<(), ChildFailure<S>> {
        let (wire, errno) = frame::decode_record(record);
        if wire == frame::RECORD_DONE {
            return Ok(());
        }
        Err(match S::from_wire(wire) {
            Some(step) => ChildFailure::Step { step, errno, entry },
            None => ChildFailure::Malformed,
        })
    }

    /// The failure as an I/O error of what was being done, for the caller to
    /// name the tree in; `reading` is what a malformed record is a failure of.
    /// A map the delegate could not apply is no such failure, and its own error
    /// is handed back.
    pub(crate) fn into_io(self, reading: &'static str) -> Result<FailedWork, IdMapError> {
        let (op, entry, source) = match self {
            ChildFailure::Step { step, errno, entry } => {
                (step.describe(), entry, io::Error::from_raw_os_error(errno))
            }
            ChildFailure::Lost { during } => (during.describe(), Vec::new(), lost()),
            ChildFailure::Malformed => (reading, Vec::new(), Errno::PROTO.into()),
            ChildFailure::Map(err) => return Err(err),
        };
        Ok(FailedWork { op, entry, source })
    }
}

/// What stands in for the OS error of a child that ended without a word, for a
/// caller that learns of it from the child's own stream.
pub(crate) fn lost() -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "the process doing it ended without saying why",
    )
}

/// What a child failed at, in the terms a caller's own error states it.
#[derive(Debug)]
pub(crate) struct FailedWork {
    /// What was being done, as prose.
    pub(crate) op: &'static str,
    /// The path, from the top of the tree, of the entry it was done to, or
    /// empty where it was done to none.
    pub(crate) entry: Vec<u8>,
    /// The OS error, or what stands in for one.
    pub(crate) source: io::Error,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mechanism::copyin::CopyStep;

    type Failure = ChildFailure<CopyStep>;

    /// A child the map gate did not release fails by how the gate ended: at
    /// the step a record before ready names, lost while it waited for the map
    /// where it is gone, at the spawn where the gate failed, and with the
    /// delegate's own error where it refused the map.
    #[test]
    fn a_child_the_gate_did_not_release_fails_by_how_the_gate_ended() {
        let early = |wire: u32| {
            Failure::unreleased(Unreleased::EarlyRecord(frame::encode_record(
                wire,
                Errno::PERM.raw_os_error(),
            )))
        };
        assert!(matches!(
            early(CopyStep::Unshare.wire()),
            Failure::Step { step: CopyStep::Unshare, errno, entry }
                if errno == Errno::PERM.raw_os_error() && entry.is_empty()
        ));
        // A child sends no success record before ready, and a step this build
        // does not carry is no step.
        assert!(matches!(early(frame::RECORD_DONE), Failure::Malformed));
        assert!(matches!(
            early(CopyStep::past_the_last()),
            Failure::Malformed
        ));

        assert!(matches!(
            Failure::unreleased(Unreleased::ChildLost),
            Failure::Lost {
                during: CopyStep::AwaitMap
            }
        ));
        assert!(matches!(
            Failure::unreleased(Unreleased::Io(Errno::CONNRESET)),
            Failure::Step { step: CopyStep::Spawn, errno, entry }
                if errno == Errno::CONNRESET.raw_os_error() && entry.is_empty()
        ));
        assert!(matches!(
            Failure::unreleased(Unreleased::Map(IdMapError::unsatisfiable("refused"))),
            Failure::Map(err) if err.to_string() == "refused"
        ));
    }

    /// A record naming no step at all is not read as a step: the success
    /// record decodes as success, and anything else as a malformed record.
    #[test]
    fn an_outcome_record_naming_no_step_is_malformed() {
        let judged = |wire| Failure::judge(frame::encode_record(wire, 0), Vec::new());
        assert!(judged(frame::RECORD_DONE).is_ok());
        assert!(matches!(
            judged(CopyStep::past_the_last()),
            Err(Failure::Malformed),
        ));
    }

    /// Each failure names what was being done, and a lost child's names what
    /// the child was doing, with no errno of a call that did not fail.
    #[test]
    fn a_failure_names_what_was_being_done() {
        let of = |failure: Failure| {
            failure
                .into_io("reading its outcome")
                .expect("no map error")
        };
        let step = of(Failure::Step {
            step: CopyStep::Mkdir,
            errno: Errno::ACCESS.raw_os_error(),
            entry: b"etc".to_vec(),
        });
        assert_eq!(
            (step.op, &step.entry[..]),
            ("creating a directory", &b"etc"[..])
        );
        assert_eq!(step.source.kind(), io::ErrorKind::PermissionDenied);

        let lost = of(Failure::Lost {
            during: CopyStep::Copy,
        });
        assert_eq!(lost.op, "copying the tree");
        assert_eq!(lost.source.raw_os_error(), None);
        assert_eq!(
            lost.source.to_string(),
            "the process doing it ended without saying why"
        );

        let malformed = of(Failure::Malformed);
        assert_eq!(malformed.op, "reading its outcome");
        assert_eq!(
            malformed.source.raw_os_error(),
            Some(Errno::PROTO.raw_os_error())
        );
        let refused = Failure::Map(IdMapError::unsatisfiable("refused")).into_io("unused");
        assert_eq!(refused.expect_err("the map's").to_string(), "refused");
    }
}
