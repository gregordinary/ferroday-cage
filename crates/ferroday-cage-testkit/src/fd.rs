//! Descriptors a test waits on, and the standard descriptors a probe closes.

use std::os::fd::{AsFd, BorrowedFd, RawFd};
use std::time::Instant;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;

/// Waits until `fd` is readable, and reports whether it became so before
/// `deadline`.
///
/// A test that waits on a descriptor waits against a deadline, so a channel
/// that never becomes ready fails the test rather than hanging the run. An
/// interrupted wait is resumed with what remains of the deadline.
///
/// # Panics
///
/// Where the wait fails for any reason but an interruption, which is a broken
/// test rather than an answer.
pub fn readable_by(fd: impl AsFd, deadline: Instant) -> bool {
    !polled_by(fd.as_fd(), PollFlags::IN, deadline).is_empty()
}

/// Waits until the pipe whose write end is `fd` has no reader left, and
/// reports whether that happened before `deadline`.
///
/// Dropping a pipe's read end does not by itself leave the pipe without a
/// reader: a process another test forks meanwhile holds a copy of the
/// descriptor until it execs or exits. A test that needs a write to find its
/// reader gone waits here first. A write end with no reader reports `POLLERR`,
/// which `poll` reports whatever was asked for, so asking for nothing waits for
/// that alone.
///
/// # Panics
///
/// As [`readable_by`].
pub fn readerless_by(fd: impl AsFd, deadline: Instant) -> bool {
    polled_by(fd.as_fd(), PollFlags::empty(), deadline).contains(PollFlags::ERR)
}

/// Waits until the connection of the socket `fd` has failed, as a peer's reset
/// fails it, and reports whether that happened before `deadline`.
///
/// A reset sent over the loopback has not always arrived when the call that
/// sent it returns: on a busy host the kernel delivers it later. What the peer
/// sent ahead of it arrives ahead of it, so both are there once this returns
/// `true`. The failure is left for the code under test to find.
///
/// # Panics
///
/// As [`readable_by`].
pub fn failed_by(fd: impl AsFd, deadline: Instant) -> bool {
    polled_by(fd.as_fd(), PollFlags::empty(), deadline).contains(PollFlags::ERR)
}

/// Waits until `fd` can be written, and reports whether it became so before
/// `deadline`.
///
/// A socket whose connect was started without waiting can be written once the
/// connection is there, which over the loopback can trail the peer's own view
/// of it. One whose connect failed reports itself writable too.
///
/// # Panics
///
/// As [`readable_by`].
pub fn writable_by(fd: impl AsFd, deadline: Instant) -> bool {
    polled_by(fd.as_fd(), PollFlags::OUT, deadline).contains(PollFlags::OUT)
}

/// Waits until the peer of the socket `fd` has finished sending, and reports
/// whether that happened before `deadline`.
///
/// What the peer sent arrives ahead of its end of stream, so all of it is there
/// to read once this returns `true`.
///
/// # Panics
///
/// As [`readable_by`].
pub fn finished_by(fd: impl AsFd, deadline: Instant) -> bool {
    polled_by(fd.as_fd(), PollFlags::RDHUP, deadline).contains(PollFlags::RDHUP)
}

/// What `poll` reports of `fd` for `events`, or nothing where `deadline`
/// passes first. An interrupted wait is resumed with what remains of the
/// deadline.
fn polled_by(fd: BorrowedFd<'_>, events: PollFlags, deadline: Instant) -> PollFlags {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let timeout = Timespec {
            tv_sec: i64::try_from(remaining.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(remaining.subsec_nanos()),
        };
        let mut slots = [PollFd::new(&fd, events)];
        match poll(&mut slots, Some(&timeout)) {
            Ok(0) => return PollFlags::empty(),
            Ok(_) => return slots[0].revents(),
            Err(Errno::INTR) => {}
            Err(errno) => panic!("waiting on a descriptor failed: {errno}"),
        }
    }
}

/// Runs `run` with the standard descriptors `closed` closed in this process,
/// and puts them back before returning what `run` returned.
///
/// For a probe running as a process of its own, a copy of its test binary
/// started for the purpose: a standard descriptor is the whole process's, and
/// closing one in the test harness's process would take the harness's output
/// and every test running beside it. `run` asserts nothing and prints nothing,
/// since a failed assertion reports through standard error, so it returns what
/// it found for the probe to assert once the streams are back.
///
/// The one other `unsafe` block in this crate, beside
/// `pty::spawn_controlled`'s.
///
/// # Panics
///
/// Where `closed` names a descriptor other than 0, 1 and 2, or one of them
/// cannot be copied aside or put back.
#[expect(unsafe_code)]
pub fn with_standard_streams_closed<T>(closed: &[RawFd], run: impl FnOnce() -> T) -> T {
    let saved = [
        rustix::stdio::stdin(),
        rustix::stdio::stdout(),
        rustix::stdio::stderr(),
    ]
    .map(|fd| rustix::io::fcntl_dupfd_cloexec(fd, 3).expect("a standard descriptor copies"));
    for &fd in closed {
        assert!((0..3).contains(&fd), "{fd} is not a standard descriptor");
        // SAFETY: a standard descriptor is held by no owned descriptor in this
        // process, and nothing reads or writes it until a copy from `saved` is
        // back in its place.
        unsafe { rustix::io::close(fd) };
    }
    let found = run();
    rustix::stdio::dup2_stdin(&saved[0]).expect("standard input is put back");
    rustix::stdio::dup2_stdout(&saved[1]).expect("standard output is put back");
    rustix::stdio::dup2_stderr(&saved[2]).expect("standard error is put back");
    found
}

/// Whether `fd` is open in this process, asked without opening a descriptor
/// that could take a closed number: `lstat` of its `/proc/self/fd` entry.
pub fn is_open(fd: RawFd) -> bool {
    std::fs::symlink_metadata(format!("/proc/self/fd/{fd}")).is_ok()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_pipe_is_readerless_once_its_last_read_end_closes() {
        let (reader, writer) = std::io::pipe().expect("a pipe");
        let soon = Instant::now() + Duration::from_millis(50);
        assert!(!readerless_by(&writer, soon), "the reader is still open");
        let copy = reader.try_clone().expect("the read end is copied");
        drop(reader);
        let soon = Instant::now() + Duration::from_millis(50);
        assert!(!readerless_by(&writer, soon), "a copy still reads");
        drop(copy);
        let later = Instant::now() + Duration::from_secs(10);
        assert!(readerless_by(&writer, later), "no reader is left");
    }

    #[test]
    fn a_connection_has_failed_once_its_peer_resets_it() {
        use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
        let near = TcpStream::connect(listener.local_addr().expect("an address"))
            .expect("the connection opens");
        let (far, _) = listener.accept().expect("the connection arrives");
        far.shutdown(Shutdown::Write).expect("the peer finishes");
        let soon = Instant::now() + Duration::from_millis(50);
        assert!(!failed_by(&near, soon), "an end of stream is no failure");
        rustix::net::sockopt::set_socket_linger(&far, Some(Duration::ZERO))
            .expect("the linger is settable");
        drop(far);
        let later = Instant::now() + Duration::from_secs(10);
        assert!(failed_by(&near, later), "the peer reset it");
    }

    #[test]
    fn a_peer_has_finished_once_its_end_of_stream_is_there() {
        use std::io::Write as _;
        use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
        let near = TcpStream::connect(listener.local_addr().expect("an address"))
            .expect("the connection opens");
        let (mut far, _) = listener.accept().expect("the connection arrives");
        let later = Instant::now() + Duration::from_secs(10);
        assert!(writable_by(&near, later), "the connection is there");
        far.write_all(b"bytes").expect("the peer sends");
        assert!(readable_by(&near, later), "the bytes arrive");
        let soon = Instant::now() + Duration::from_millis(50);
        assert!(!finished_by(&near, soon), "bytes are no end of stream");
        far.shutdown(Shutdown::Write).expect("the peer finishes");
        let later = Instant::now() + Duration::from_secs(10);
        assert!(finished_by(&near, later), "the peer finished");
    }
}
