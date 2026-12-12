//! When the run a change set is of began, where its upper's own birth time does
//! not say: an upper a fork made, created when it was forked, holds the changes
//! of a run that began before. The fork records the reference of the change set
//! it was forked from on the upper it makes ([`record`]), and the reader takes it
//! from there ([`recorded`]).

use std::ffi::CStr;
use std::os::fd::BorrowedFd;
use std::time::{Duration, SystemTime};

use rustix::fs;
use rustix::io::Errno;

use crate::number::digits;

/// The extended attribute on an upper's top directory that records the
/// reference time of the change set the upper was forked from.
///
/// It is in the overlay's own namespace, `user.overlay.`, for who can write it
/// there: the caller, whose directory the upper is, and not a sandbox the upper
/// is mounted for. The kernel keeps that namespace for itself on an overlay
/// mounted with `userxattr`, as every one this library mounts is: an attribute
/// a command sets under that name on the overlay's root is kept as
/// `user.overlay.overlay.` instead, or refused before Linux 6.7. So a sandbox
/// cannot move the reference later, which would hold the target to a time
/// after edits its run never saw, nor take it away. The kernel reads no record
/// of its own under this name, and the reader and a fork leave every attribute
/// of the namespace out of what they compare and copy.
const NAME: &CStr = c"user.overlay.ferroday-cage.reference";

/// What [`NAME`] holds where the change set forked from knew no reference:
/// its upper's filesystem records no birth time.
const UNKNOWN: &[u8] = b"unknown";

/// Records `reference`, the reference time of the change set an upper is
/// forked from, on the top `dir` of the upper the fork makes: seconds since the
/// epoch, a dot and nine digits of nanoseconds, or `unknown`.
pub(super) fn record(dir: BorrowedFd<'_>, reference: Option<SystemTime>) -> Result<(), Errno> {
    let value = match reference.map(|at| at.duration_since(SystemTime::UNIX_EPOCH)) {
        Some(Ok(since)) => format!("{}.{:09}", since.as_secs(), since.subsec_nanos()).into_bytes(),
        // A time before the epoch is no birth time a filesystem records.
        Some(Err(_)) | None => UNKNOWN.to_vec(),
    };
    fs::fsetxattr(dir, NAME, &value, fs::XattrFlags::empty())
}

/// What the upper top `dir` records of the reference time of the change set it
/// was forked from: `None` where it records nothing, being no fork's, and
/// `Some` of the reference otherwise, itself `None` where that change set knew
/// none. `EINVAL` for a value [`record`] does not write.
pub(super) fn recorded(dir: BorrowedFd<'_>) -> Result<Option<Option<SystemTime>>, Errno> {
    // Twenty digits of seconds, a dot and nine of nanoseconds at most.
    let mut value = [0u8; 32];
    let read = match fs::fgetxattr(dir, NAME, &mut value) {
        Ok(read) => read,
        Err(Errno::NODATA | Errno::NOTSUP) => return Ok(None),
        Err(Errno::RANGE) => return Err(Errno::INVAL),
        Err(errno) => return Err(errno),
    };
    let value = &value[..read];
    if value == UNKNOWN {
        return Ok(Some(None));
    }
    let parsed = value
        .iter()
        .position(|byte| *byte == b'.')
        .map(|dot| (&value[..dot], &value[dot + 1..]))
        .filter(|(_, nanos)| nanos.len() == 9)
        .and_then(|(secs, nanos)| Some((digits::<u64>(secs)?, digits::<u32>(nanos)?)))
        .and_then(|(secs, nanos)| SystemTime::UNIX_EPOCH.checked_add(Duration::new(secs, nanos)));
    match parsed {
        Some(at) => Ok(Some(Some(at))),
        None => Err(Errno::INVAL),
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;

    use ferroday_cage_testkit::scratch::Scratch;
    use rustix::fs::{Mode, OFlags};

    use super::*;

    /// A reference reads back as it was recorded, an unknown one as unknown,
    /// and a value the fork does not write is refused rather than read as
    /// some other time.
    #[test]
    fn a_recorded_reference_reads_back_and_nothing_else_does() {
        let scratch = Scratch::new("changes-reference");
        let dir = fs::open(
            &*scratch,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        assert_eq!(recorded(dir.as_fd()), Ok(None));
        let at = SystemTime::UNIX_EPOCH + Duration::new(1_765_400_000, 123_456_789);
        record(dir.as_fd(), Some(at)).unwrap();
        assert_eq!(recorded(dir.as_fd()), Ok(Some(Some(at))));
        record(dir.as_fd(), None).unwrap();
        assert_eq!(recorded(dir.as_fd()), Ok(Some(None)));
        for value in [
            &b""[..],
            b"1765400000",
            b"1765400000.12345678",
            b"1765400000.1234567890",
            b"-1.000000000",
            b"1765400000.123456789.0",
            b"99999999999999999999999.000000000",
        ] {
            fs::fsetxattr(&dir, NAME, value, fs::XattrFlags::empty()).unwrap();
            assert_eq!(
                recorded(dir.as_fd()),
                Err(Errno::INVAL),
                "{:?}",
                String::from_utf8_lossy(value)
            );
        }
    }
}
