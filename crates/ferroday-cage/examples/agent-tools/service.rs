//! The stand-in service a command reaches on its loopback port while it runs,
//! answered from this process, a bounded number of requests at a time, each
//! held to a deadline.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ferroday_cage::relay::Escalation;
use ferroday_cage::{ExitStatus, Running};
use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::io::Errno;

use crate::Failure;

/// The most of a request the stand-in service reads: its request line and its
/// headers.
const REQUEST_HEAD_MAX: usize = 16 << 10;

/// How long the stand-in service waits for a request on a connection the
/// command opened, in all: a command trickling a byte at a time cannot hold a
/// connection past it.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The most connections the stand-in service answers at once.
///
/// The service runs in this process, so what it holds for the command, a
/// thread and a request head per connection, is bounded by none of the
/// command's limits. A connection past this waits in the listener's backlog
/// until one in hand is answered.
const MAX_CONNECTIONS: usize = 16;

/// How often a wait whose service is answering all it may checks whether a
/// connection has been answered since.
const SATURATED_RECHECK: Duration = Duration::from_millis(50);

/// Answers the command's connections on `listener` until its outcome is known,
/// asking it to stop, and then killing it, as its timeout runs out.
///
/// One `poll` waits on the handle's readiness descriptor, the listener, and
/// the escalation's next deadline. An event loop registers the same two
/// descriptors. Each connection is answered on a thread of its own, at most
/// [`MAX_CONNECTIONS`] at once: while that many are in hand the listener is
/// left out of the wait, which looks again every [`SATURATED_RECHECK`].
pub(crate) fn serve_until_exit(
    running: &mut Running<'_>,
    listener: &TcpListener,
    escalation: &mut Escalation,
) -> Result<ExitStatus, Failure> {
    let mut serving = true;
    let answering = Arc::new(AtomicUsize::new(0));
    loop {
        if let Some(status) = running.try_wait()? {
            return Ok(status);
        }
        if escalation.passed() {
            escalation.expire(running)?;
            continue;
        }
        // A service answering all it may leaves the listener out of the wait,
        // and looks again shortly for a connection answered since.
        let accepting = serving && answering.load(Ordering::Acquire) < MAX_CONNECTIONS;
        let left = escalation
            .deadline()
            .map(|deadline| deadline.saturating_duration_since(Instant::now()));
        let wait = match (left, serving && !accepting) {
            (Some(left), true) => Some(left.min(SATURATED_RECHECK)),
            (None, true) => Some(SATURATED_RECHECK),
            (left, false) => left,
        };
        let timeout = wait.and_then(|wait| Timespec::try_from(wait).ok());
        let connection = {
            let mut fds = vec![PollFd::new(&*running, PollFlags::IN)];
            if accepting {
                fds.push(PollFd::new(listener, PollFlags::IN));
            }
            match rustix::event::poll(&mut fds, timeout.as_ref()) {
                Ok(_) | Err(Errno::INTR) => {}
                Err(errno) => {
                    return Err(Failure::Own(format!(
                        "cannot wait for the command: {}",
                        io::Error::from(errno)
                    )));
                }
            }
            fds.get(1).is_some_and(|fd| !fd.revents().is_empty())
        };
        if !connection {
            continue;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                answering.fetch_add(1, Ordering::AcqRel);
                let answered = Answered(Arc::clone(&answering));
                if let Err(err) = std::thread::Builder::new()
                    .name("agent-tools-service".to_string())
                    .spawn(move || {
                        let _answered = answered;
                        answer(stream);
                    })
                {
                    eprintln!("agent-tools: cannot start the service's thread: {err}");
                }
            }
            // A connection the command gave up before it was taken included: the
            // next one is still there to take.
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::Interrupted
                        | io::ErrorKind::ConnectionAborted
                ) => {}
            // A listener that fails leaves the polled set, and the wait goes on.
            Err(err) => {
                eprintln!("agent-tools: the service stopped accepting: {err}");
                serving = false;
            }
        }
    }
}

/// A connection the service has in hand, counted while it is: dropping it,
/// when the answer is done or its thread could not start, frees its place.
struct Answered(Arc<AtomicUsize>);

impl Drop for Answered {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Answers one connection: reads its request head, within
/// [`REQUEST_HEAD_MAX`] bytes and [`REQUEST_TIMEOUT`] in all, and replies with
/// its request line.
fn answer(connection: TcpStream) {
    answer_within(connection, REQUEST_TIMEOUT);
}

/// [`answer`], with `timeout` for the whole of the request head.
fn answer_within(mut connection: TcpStream, timeout: Duration) {
    // A deadline the clock cannot express is no deadline, and each read is
    // then held to the timeout alone.
    let deadline = Instant::now().checked_add(timeout);
    let _ = connection.set_write_timeout(Some(timeout));
    let mut head = Vec::new();
    let mut chunk = [0; 1024];
    while !head.windows(4).any(|window| window == b"\r\n\r\n") && head.len() < REQUEST_HEAD_MAX {
        let left = deadline.map_or(timeout, |deadline| {
            deadline.saturating_duration_since(Instant::now())
        });
        if left.is_zero() || connection.set_read_timeout(Some(left)).is_err() {
            break;
        }
        match connection.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => head.extend_from_slice(&chunk[..read]),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    let line = head.split(|&byte| byte == b'\n').next().unwrap_or_default();
    let request = String::from_utf8_lossy(line).trim_end().to_string();
    // The request is the sandbox's text, so it is quoted with its control
    // characters escaped.
    eprintln!("agent-tools: the service answered {request:?}");
    let body = format!("stand-in service: {request}\n");
    let _ = write!(
        connection,
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn a_request_trickled_a_byte_at_a_time_is_held_to_its_deadline() {
        // A command can keep a connection's thread only as long as the whole
        // request head is allowed, however it spaces its bytes.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let trickle = std::thread::spawn(move || {
            let mut client = TcpStream::connect(address).unwrap();
            for byte in b"GET / HTTP/1.1\r\nHost: x\r\n".iter().cycle().take(200) {
                if client.write_all(&[*byte]).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let (connection, _) = listener.accept().unwrap();
        let started = Instant::now();
        answer_within(connection, Duration::from_millis(300));
        let took = started.elapsed();
        assert!(took < Duration::from_secs(2), "the answer took {took:?}");
        trickle.join().unwrap();
    }
}
