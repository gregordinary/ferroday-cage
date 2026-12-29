//! A forked child's channel, waited on from the caller's side: a wait for the
//! child to say something that ends as well once the child is gone.
//!
//! The end of a channel is not enough to end it. A fork copies the whole
//! descriptor table, so a process another thread of the caller forks between
//! the creation of a channel and the caller's close of the child's end holds a
//! copy of that end. The library's own children sweep theirs first of all, and
//! a program the caller runs loses it at its `execve`. A child of the
//! consumer's own that does neither, such as a worker it forks and keeps, holds
//! it for as long as it lives. Until then the channel of a child that has died
//! neither ends nor breaks: a read of it waits, and so does a write to it once
//! its buffer is full.
//!
//! The child's pidfd does not depend on who else holds what, so every wait here
//! watches it beside the channel. [`receive`] and [`Incoming`] read what a child
//! sends, [`Outgoing`] writes what it reads, and [`wait`] is the wait under
//! them, for a caller with a deadline of its own.
//!
//! The caller alone waits here. A child waiting on its caller is ended by the
//! caller, as [`gate::release`](super::gate::release) explains.

use std::os::fd::{BorrowedFd, OwnedFd};
use std::time::Instant;

use rustix::event::{PollFd, PollFlags};
use rustix::io::Errno;
use rustix::net::{AddressFamily, SendFlags, SocketFlags, SocketType};

use super::frame;
use super::postfork::process::{Forked, above_stdio};
use crate::poll;

/// A seqpacket socket pair, on which one message is one read: a gate, a
/// record's way back, and what carries a descriptor across.
///
/// This and the other two makers here are where a channel between the caller
/// and a child it forks is made. Both ends are close-on-exec, and neither is on
/// a standard stream's number, whatever the caller left closed; see
/// [`above_stdio`].
pub(super) fn seqpacket_pair() -> Result<(OwnedFd, OwnedFd), Errno> {
    socket_pair(SocketType::SEQPACKET)
}

/// A stream socket pair, for a stream the caller writes: a send on a socket can
/// be told not to raise `SIGPIPE`, whose default action would end a caller
/// writing to a child that had just died.
pub(super) fn stream_pair() -> Result<(OwnedFd, OwnedFd), Errno> {
    socket_pair(SocketType::STREAM)
}

/// A pipe, its read end first, for a stream a child writes.
#[cfg(any(test, feature = "tarball", feature = "subid"))]
pub(super) fn pipe() -> Result<(OwnedFd, OwnedFd), Errno> {
    above(rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?)
}

fn socket_pair(kind: SocketType) -> Result<(OwnedFd, OwnedFd), Errno> {
    above(rustix::net::socketpair(
        AddressFamily::UNIX,
        kind,
        SocketFlags::CLOEXEC,
        None,
    )?)
}

/// Both ends of a channel, kept off the standard streams' numbers.
fn above((mut first, mut second): (OwnedFd, OwnedFd)) -> Result<(OwnedFd, OwnedFd), Errno> {
    above_stdio(&mut first)?;
    above_stdio(&mut second)?;
    Ok((first, second))
}

/// What ended a [`wait`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Waited {
    /// The channel is ready, or has hung up: a call on it does not wait.
    Ready,
    /// The child has exited, and the channel holds nothing it left there.
    Exited,
    /// The deadline passed.
    TimedOut,
}

/// Waits until `channel` is ready for `events`, until `child` has exited with
/// the channel not ready, or until `deadline`, where there is one, passes.
///
/// What a child sent before it exited is received rather than passed over. A
/// poll asks its descriptors one after another, so a child can send and exit
/// between the two answers. The exit is therefore taken for the answer only by
/// a second look at the channel, made once the exit is known.
pub(super) fn wait(
    channel: BorrowedFd<'_>,
    events: PollFlags,
    child: &Forked,
    deadline: Option<Instant>,
) -> Result<Waited, Errno> {
    let mut exited = false;
    loop {
        let mut fds = [
            PollFd::from_borrowed_fd(channel, events),
            PollFd::from_borrowed_fd(child.pidfd(), PollFlags::IN),
        ];
        let timeout = deadline.map(poll::until);
        match rustix::event::poll(&mut fds, timeout.as_ref()) {
            Ok(0) => return Ok(Waited::TimedOut),
            Ok(_) if !fds[0].revents().is_empty() => return Ok(Waited::Ready),
            Ok(_) if exited => return Ok(Waited::Exited),
            Ok(_) => exited = true,
            Err(Errno::INTR) => {}
            Err(errno) => return Err(errno),
        }
    }
}

/// Runs `receive` on `channel` once it has something to receive, or has hung
/// up, and answers `None` where `child` exited and left nothing on it.
///
/// `receive` makes one call, which does not wait: the caller is the channel's
/// only reader.
pub(super) fn receive<T>(
    channel: BorrowedFd<'_>,
    child: &Forked,
    receive: impl FnOnce(BorrowedFd<'_>) -> Result<T, Errno>,
) -> Result<Option<T>, Errno> {
    match wait(channel, PollFlags::IN, child, None)? {
        Waited::Ready => receive(channel).map(Some),
        Waited::Exited | Waited::TimedOut => Ok(None),
    }
}

/// The stream a child writes to its caller, read to its end: every writer has
/// closed it, or the child has exited and all it wrote has been read.
///
/// The caller's end does not block, so a read answers at once with what the
/// stream holds, and waits, watching the child, only where it holds nothing.
#[cfg(feature = "tarball")]
#[derive(Debug, Clone, Copy)]
pub(crate) struct Incoming<'a> {
    /// The caller's end of the stream, set `O_NONBLOCK`.
    pub(super) stream: BorrowedFd<'a>,
    /// The child that writes it.
    pub(super) child: &'a Forked,
}

#[cfg(feature = "tarball")]
impl std::io::Read for Incoming<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            match frame::retry_on_intr!(rustix::io::read(self.stream, &mut *buf)) {
                Err(Errno::AGAIN) => match wait(self.stream, PollFlags::IN, self.child, None)? {
                    Waited::Ready => {}
                    Waited::Exited | Waited::TimedOut => return Ok(0),
                },
                read => return Ok(read?),
            }
        }
    }
}

/// The stream socket a caller writes a child's frames on: a write to a child
/// that has exited is `EPIPE`, whoever else holds the child's end.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Outgoing<'a> {
    /// The caller's end of the stream.
    pub(super) stream: BorrowedFd<'a>,
    /// The child that reads it.
    pub(super) child: &'a Forked,
}

impl frame::Sink for Outgoing<'_> {
    fn write_full(self, data: &[u8]) -> Result<(), Errno> {
        frame::write_each(data, |rest| {
            loop {
                // Sent without waiting, since a wait inside the call watches
                // the socket alone.
                match rustix::net::send(
                    self.stream,
                    rest,
                    SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
                ) {
                    Err(Errno::AGAIN) => {
                        match wait(self.stream, PollFlags::OUT, self.child, None)? {
                            Waited::Ready => {}
                            Waited::Exited | Waited::TimedOut => return Err(Errno::PIPE),
                        }
                    }
                    sent => return sent,
                }
            }
        })
    }
}

/// What the tests of each helper's wait share: a child that is gone, and a
/// bound on a wait that might not end.
#[cfg(test)]
pub(super) mod testing {
    use std::time::Duration;

    use super::Forked;
    use crate::mechanism::sys::{self, PidfdFork};

    /// A child that exited without a word on any channel.
    pub(in crate::mechanism) fn gone() -> Forked {
        // SAFETY: the child only exits.
        match unsafe { sys::fork_with_pidfd() }.expect("the fork succeeds") {
            PidfdFork::Child => sys::in_child(|| sys::exit_group(0)),
            PidfdFork::ParentOf(child) => {
                child.reap().expect("the child is reaped");
                child
            }
        }
    }

    /// What `work` answers, on a thread of its own, so that a wait that never
    /// ends fails the test rather than hanging it.
    pub(in crate::mechanism) fn ends<T: Send + 'static>(
        work: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        let (sender, answer) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(work());
        });
        answer
            .recv_timeout(Duration::from_secs(10))
            .expect("the wait ends once the child is gone")
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;

    use super::testing::{ends, gone};
    use super::*;

    /// No end of a channel is left on a standard stream's number in a process
    /// that closed its own, asked in a child of this one that closes all three.
    #[test]
    fn a_channel_stays_off_the_standard_streams() {
        use std::os::fd::AsRawFd;

        use crate::mechanism::{STDERR_FILENO, sys};

        type Maker = fn() -> Result<(OwnedFd, OwnedFd), Errno>;
        let makers: [Maker; 3] = [seqpacket_pair, stream_pair, pipe];
        for (index, make) in makers.into_iter().enumerate() {
            // SAFETY: the child closes three descriptors, makes a pair and
            // exits: raw syscalls alone.
            let ended = unsafe {
                sys::probe(|| {
                    for number in 0..=STDERR_FILENO {
                        // SAFETY: the process is this child's own, and nothing
                        // in it uses the stream after this.
                        rustix::io::close(number);
                    }
                    match make() {
                        Ok((first, second)) => i32::from(
                            first.as_raw_fd() <= STDERR_FILENO
                                || second.as_raw_fd() <= STDERR_FILENO,
                        ),
                        Err(_) => 2,
                    }
                })
            };
            assert_eq!(ended, Ok(Some(0)), "maker {index}");
        }
    }

    /// Each test holds the child's end of the channel itself, as a process the
    /// caller forked at the wrong moment does.
    #[test]
    fn what_a_child_left_is_received_and_then_its_exit() {
        let (ours, held) = seqpacket_pair().expect("the pair is made");
        frame::write_full(held.as_fd(), b"word").expect("the message is sent");
        let received = ends(move || {
            let child = gone();
            let take = || {
                let mut buf = [0u8; 8];
                receive(ours.as_fd(), &child, |ours| {
                    rustix::io::read(ours, &mut buf)
                })
            };
            [take(), take()]
        });
        assert_eq!(received, [Ok(Some(4)), Ok(None)]);
        drop(held);
    }

    #[cfg(feature = "tarball")]
    #[test]
    fn a_stream_ends_once_the_child_that_wrote_it_is_gone() {
        use std::io::Read;

        let (ours, held) = pipe().expect("a pipe is made");
        rustix::fs::fcntl_setfl(&ours, rustix::fs::OFlags::NONBLOCK)
            .expect("the caller's end is set not to block");
        frame::write_full(held.as_fd(), b"frames").expect("the frames are written");
        let read = ends(move || {
            let mut read = Vec::new();
            Incoming {
                stream: ours.as_fd(),
                child: &gone(),
            }
            .read_to_end(&mut read)
            .map(|_| read)
        });
        assert_eq!(read.expect("the stream reads"), b"frames");
        drop(held);
    }

    #[test]
    fn a_write_breaks_once_the_child_that_read_it_is_gone() {
        let (ours, held) = stream_pair().expect("the pair is made");
        let written = ends(move || {
            // More than the socket's buffer holds.
            let outgoing = Outgoing {
                stream: ours.as_fd(),
                child: &gone(),
            };
            frame::Sink::write_full(outgoing, &vec![0u8; 4 << 20])
        });
        assert_eq!(written, Err(Errno::PIPE));
        drop(held);
    }
}
