//! A fetch's deadline: what is left of it, and the reads of a connection held
//! to it ([`DeadlineReader`]).

use std::io::{self, Read};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use super::super::fetch::FetchError;

/// A connection's reader, holding each read to the fetch's wall-clock deadline
/// as well as to the per-read timeout.
///
/// The per-read timeout alone does not bound a response: a mirror that trickles
/// bytes just inside it keeps every read alive. So each read waits at most
/// whichever is nearer, the timeout or what is left of the deadline, and one
/// started after the deadline fails at once. Total time is therefore bounded
/// by the deadline, with or without a timeout of the read's own. `None` for
/// either removes that bound.
#[derive(Debug)]
pub(super) struct DeadlineReader {
    pub(super) inner: TcpStream,
    pub(super) deadline: Option<Instant>,
    pub(super) io_timeout: Option<Duration>,
    /// The timeout the socket was last given, or `None` before the first read.
    /// A read whose own timeout is the nearer waits as long as the one before
    /// it, so most reads of a body have nothing to set.
    set: Option<Option<Duration>>,
}

impl DeadlineReader {
    /// A reader of `inner`, whose timeouts nothing else sets.
    pub(super) fn new(
        inner: TcpStream,
        deadline: Option<Instant>,
        io_timeout: Option<Duration>,
    ) -> DeadlineReader {
        DeadlineReader {
            inner,
            deadline,
            io_timeout,
            set: None,
        }
    }
}

impl Read for DeadlineReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let timeout = step_timeout(self.io_timeout, self.deadline)?;
        if self.set != Some(timeout) {
            self.inner.set_read_timeout(timeout)?;
            self.set = Some(timeout);
        }
        match self.inner.read(buf) {
            // A read the deadline cut short reports the deadline, in the words
            // every other step it bounds uses, and one its own timeout ended
            // reports that, each rather than the bare `EAGAIN` a socket timeout
            // reads as. The fetch's error names the URL around either.
            Err(err) if is_timeout(&err) && expired(self.deadline) => {
                Err(io::Error::new(io::ErrorKind::TimedOut, DEADLINE_ELAPSED))
            }
            Err(err) if is_timeout(&err) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "no data arrived within the read timeout{}",
                    timeout.map_or(String::new(), |timeout| format!(" of {timeout:?}")),
                ),
            )),
            read => read,
        }
    }
}

/// Whether a socket operation failed because its timeout ran out, which Linux
/// reports as `EAGAIN` for a read and `std` may report as either kind.
fn is_timeout(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// How long one step of a fetch may wait: its own timeout or what is left of
/// the fetch's deadline, whichever is nearer, or `None` where neither bounds
/// it.
///
/// A deadline already reached fails the step before it starts, since it could
/// not finish inside it. The failure is the one [`deadline_elapsed`] reports.
pub(super) fn step_timeout(
    own: Option<Duration>,
    deadline: Option<Instant>,
) -> io::Result<Option<Duration>> {
    match (own, remaining(deadline)) {
        (_, Some(Duration::ZERO)) => Err(io::Error::new(io::ErrorKind::TimedOut, DEADLINE_ELAPSED)),
        (Some(own), Some(left)) => Ok(Some(own.min(left))),
        (own, left) => Ok(own.or(left)),
    }
}

/// What a fetch reports when its whole-request deadline has passed. One wording
/// for every step it bounds, so a caller reads the same sentence whether the
/// deadline was reached before the connection or part way through the body.
pub(super) const DEADLINE_ELAPSED: &str = "the overall fetch deadline elapsed";

/// How much of `deadline` is left, or `None` where there is no deadline at all.
/// A deadline already reached leaves [`Duration::ZERO`].
fn remaining(deadline: Option<Instant>) -> Option<Duration> {
    deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()))
}

/// Whether `deadline` is set and has passed.
pub(super) fn expired(deadline: Option<Instant>) -> bool {
    remaining(deadline) == Some(Duration::ZERO)
}

/// The deadline failure, named for the step that could not be started.
///
/// A transport failure rather than a `Url` one, because a deadline reached is
/// what this exchange did rather than how the caller spelled it, and a walk over
/// interchangeable mirrors is right to ask the next.
pub(super) fn deadline_elapsed(op: &'static str, url: &str) -> FetchError {
    FetchError::io(
        op,
        url,
        io::Error::new(io::ErrorKind::TimedOut, DEADLINE_ELAPSED),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_passed_deadline_fails_the_read() {
        // A reader whose deadline is already in the past fails before touching
        // the inner stream, so a trickling body cannot outlast the deadline.
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .expect("a loopback listener binds");
        let stream = TcpStream::connect(listener.local_addr().expect("the listener is bound"))
            .expect("the loopback connection is made");
        let passed = Instant::now() - Duration::from_secs(1);
        let mut reader = DeadlineReader::new(stream, Some(passed), None);
        let mut buf = [0u8; 8];
        let err = reader.read(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }
}
