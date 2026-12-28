//! A session connection's messages on the wire: one JSON object a line, with
//! descriptors only on a message's first byte.
//!
//! [`Reader`] reads a connection's messages, peeking ahead for each one's end
//! so that it never reads into the next, and refuses a descriptor anywhere
//! but a message's first byte, or more than a message may carry.
//! [`send_message`] writes one, its descriptors attached to its first byte,
//! and [`send_now`] as much of one as the socket takes without waiting. The
//! server reads its clients' requests this way and writes what it answers
//! them, and a client, `fcage --exec` or `fcage --approve`, writes its own and
//! reads the server's.

use std::io::{self, IoSlice, IoSliceMut, Write as _};
use std::mem::MaybeUninit;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;

use rustix::io::Errno;
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags,
};

/// The longest message a client may send, its newline included, and so the
/// most of one that is ever held. An `exec` carrying a command line as long as
/// the kernel takes, `ARG_MAX`'s two mebibytes, written as base64, fits with
/// room for its environment.
const MAX_MESSAGE: usize = 8 << 20;

/// Written out as eight mebibytes in the session module's documentation.
const _: () = assert!(MAX_MESSAGE == 8 * 1024 * 1024);

/// How much of a connection's input one peek looks at for a message's end.
const PEEK: usize = 64 << 10;

/// The most descriptors a message carries: an exec's three streams. A
/// session's own messages carry one at most, the terminal a terminal exec's
/// `started` hands its client.
const MAX_DESCRIPTORS: usize = 3;

/// A connection's reading of the messages its other end sends: one JSON object
/// a line, descriptors only with a message's first byte. The server reads its
/// clients' requests through it, and a client what the server sends.
#[derive(Default)]
pub struct Reader {
    /// The message read so far.
    partial: Vec<u8>,
    /// The descriptors that came with its first byte.
    fds: Vec<OwnedFd>,
    /// The buffer a peek looks ahead into.
    ahead: Vec<u8>,
}

/// What a connection's input holds next.
pub enum Framed {
    /// A whole message, without its newline, and the descriptors its first
    /// byte carried.
    Message(Vec<u8>, Vec<OwnedFd>),
    /// Nothing whole yet.
    Pending,
    /// The end of what the other end sends.
    Closed,
    /// A message the protocol refuses, which closes the connection.
    Refused(&'static str),
}

impl Reader {
    /// Reads what the other end has sent without waiting, up to the end of the
    /// next whole message.
    pub fn next(&mut self, stream: &UnixStream) -> io::Result<Framed> {
        self.ahead.resize(PEEK, 0);
        loop {
            let peeked = match rustix::net::recv(
                stream,
                &mut self.ahead[..],
                RecvFlags::PEEK | RecvFlags::DONTWAIT,
            ) {
                Ok((peeked, _)) => peeked,
                Err(Errno::AGAIN) => return Ok(Framed::Pending),
                Err(Errno::INTR) => continue,
                Err(errno) => return Err(errno.into()),
            };
            if peeked == 0 {
                // A message cut off by the end is dropped with its
                // descriptors: nothing it asked for can be read whole.
                self.partial.clear();
                self.fds.clear();
                return Ok(Framed::Closed);
            }
            let newline = self.ahead[..peeked].iter().position(|&byte| byte == b'\n');
            let mut wanted = newline.map_or(peeked, |at| at + 1);
            // Refused before it is read, rather than held to be refused.
            if self.partial.len() + wanted > MAX_MESSAGE {
                return Ok(Framed::Refused(
                    "a message was longer than the server reads",
                ));
            }
            if self.partial.is_empty() {
                // The first byte alone, so the descriptors that come with it
                // are the ones sent with this message's first byte.
                let (fds, truncated) = receive(stream, &mut self.partial, 1)?;
                // The control buffer's alignment leaves room for more than
                // three, so what arrived is counted as well as what the kernel
                // had no room for.
                if truncated || fds.len() > MAX_DESCRIPTORS {
                    return Ok(Framed::Refused(
                        "a message carried more descriptors than an exec's three streams",
                    ));
                }
                self.fds = fds;
                wanted -= 1;
            }
            if wanted > 0 {
                let (fds, truncated) = receive(stream, &mut self.partial, wanted)?;
                if truncated || !fds.is_empty() {
                    return Ok(Framed::Refused(
                        "descriptors arrived inside a message rather than with its first byte",
                    ));
                }
            }
            if newline.is_some() {
                let mut message = std::mem::take(&mut self.partial);
                message.pop();
                return Ok(Framed::Message(message, std::mem::take(&mut self.fds)));
            }
        }
    }
}

/// Reads exactly `len` bytes the other end has sent, which a peek has seen,
/// onto `into`, with the descriptors they carry, and whether it sent more
/// descriptors than a message may carry.
fn receive(
    stream: &UnixStream,
    into: &mut Vec<u8>,
    len: usize,
) -> io::Result<(Vec<OwnedFd>, bool)> {
    let mut fds = Vec::new();
    let mut truncated = false;
    let start = into.len();
    into.resize(start + len, 0);
    let mut filled = 0;
    while filled < len {
        let mut space =
            [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(MAX_DESCRIPTORS))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let received = match rustix::net::recvmsg(
            stream,
            &mut [IoSliceMut::new(&mut into[start + filled..])],
            &mut control,
            RecvFlags::CMSG_CLOEXEC | RecvFlags::DONTWAIT,
        ) {
            Ok(received) => received,
            Err(Errno::INTR) => continue,
            Err(errno) => {
                into.truncate(start + filled);
                return Err(errno.into());
            }
        };
        for message in control.drain() {
            if let RecvAncillaryMessage::ScmRights(rights) = message {
                fds.extend(rights);
            }
        }
        truncated |= received.flags.contains(ReturnFlags::CTRUNC);
        if received.bytes == 0 {
            into.truncate(start + filled);
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        filled += received.bytes;
    }
    Ok((fds, truncated))
}

/// Writes one message, `line`, with `fds` attached to its first byte, as the
/// protocol has a message carry descriptors; see the module documentation.
///
/// The descriptors go with the first `sendmsg`, whose data begins the message,
/// and whatever of a long message it leaves follows without any.
pub fn send_message(stream: &UnixStream, line: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<()> {
    let sent = loop {
        match send_carrying(stream, line, fds, SendFlags::NOSIGNAL) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            sent => break sent?,
        }
    };
    let mut rest = stream;
    rest.write_all(&line[sent..])
}

/// Writes as much of `line` as the socket takes without waiting, `fds`
/// attached to its first byte, and answers how much that was. A socket that
/// takes nothing fails with [`io::ErrorKind::WouldBlock`] and has taken no
/// descriptor either, so the descriptors have gone exactly where the answer is
/// not zero, and what is left of the line follows without them.
pub(super) fn send_now(
    stream: &UnixStream,
    line: &[u8],
    fds: &[BorrowedFd<'_>],
) -> io::Result<usize> {
    send_carrying(stream, line, fds, SendFlags::DONTWAIT | SendFlags::NOSIGNAL)
}

/// One `sendmsg` of `bytes` under `flags`, with `fds` attached, which the
/// kernel delivers with the first byte of what it takes.
fn send_carrying(
    stream: &UnixStream,
    bytes: &[u8],
    fds: &[BorrowedFd<'_>],
    flags: SendFlags,
) -> io::Result<usize> {
    let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(MAX_DESCRIPTORS))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() && !control.push(SendAncillaryMessage::ScmRights(fds)) {
        return Err(io::Error::other(
            "a message carries no more descriptors than an exec's three streams",
        ));
    }
    Ok(rustix::net::sendmsg(
        stream,
        &[IoSlice::new(bytes)],
        &mut control,
        flags,
    )?)
}

#[cfg(test)]
mod tests {
    use std::net::Shutdown;
    use std::os::fd::AsFd;

    use super::*;
    use crate::session::fixture::descriptor;

    /// Sends `bytes` on `stream` in one message, with `fds` attached to its
    /// first byte.
    fn send(stream: &UnixStream, bytes: &[u8], fds: &[BorrowedFd<'_>]) {
        let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(4))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        if !fds.is_empty() {
            assert!(control.push(SendAncillaryMessage::ScmRights(fds)));
        }
        let sent = rustix::net::sendmsg(
            stream,
            &[IoSlice::new(bytes)],
            &mut control,
            SendFlags::empty(),
        )
        .expect("the message is sent");
        assert_eq!(sent, bytes.len());
    }

    /// What `reader` makes of `stream` next.
    fn next(reader: &mut Reader, stream: &UnixStream) -> Framed {
        reader.next(stream).expect("the stream reads")
    }

    #[test]
    fn a_messages_descriptors_are_the_ones_its_first_byte_carried() {
        let (client, server) = UnixStream::pair().expect("a socket pair");
        let mut reader = Reader::default();
        let passed = descriptor();
        // Two messages queued before the server reads either: the first with
        // no descriptor, the second with one.
        send(&client, b"{\"id\":1}\n", &[]);
        send(&client, b"{\"id\":2}\n", &[passed.as_fd()]);
        match next(&mut reader, &server) {
            Framed::Message(message, fds) => {
                assert_eq!(message, b"{\"id\":1}");
                assert!(fds.is_empty(), "the second message's descriptor came early");
            }
            _ => panic!("the first message"),
        }
        match next(&mut reader, &server) {
            Framed::Message(message, fds) => {
                assert_eq!(message, b"{\"id\":2}");
                assert_eq!(fds.len(), 1);
            }
            _ => panic!("the second message"),
        }
        assert!(matches!(next(&mut reader, &server), Framed::Pending));
        // Shut rather than dropped: a test beside this one that forks copies
        // the descriptor into its child until the child executes, and the
        // input ends only once no copy is left, where a shutdown ends it at
        // once.
        client
            .shutdown(Shutdown::Write)
            .expect("the client's side shuts");
        assert!(matches!(next(&mut reader, &server), Framed::Closed));
    }

    #[test]
    fn a_descriptor_inside_a_message_is_refused_however_it_is_queued() {
        // The message's two parts queued together, and with a read between
        // them: either way the descriptor came with its second part.
        for read_between in [false, true] {
            let (client, server) = UnixStream::pair().expect("a socket pair");
            let mut reader = Reader::default();
            let passed = descriptor();
            send(&client, b"{\"id\":", &[]);
            if read_between {
                assert!(matches!(next(&mut reader, &server), Framed::Pending));
            }
            send(&client, b"1}\n", &[passed.as_fd()]);
            assert!(
                matches!(next(&mut reader, &server), Framed::Refused(_)),
                "read between: {read_between}"
            );
        }
    }

    #[test]
    fn a_message_whole_only_across_reads_is_read_whole() {
        let (client, server) = UnixStream::pair().expect("a socket pair");
        let mut reader = Reader::default();
        let passed = descriptor();
        send(&client, b"{\"id\":", &[passed.as_fd()]);
        assert!(matches!(next(&mut reader, &server), Framed::Pending));
        send(&client, b"1}", &[]);
        assert!(matches!(next(&mut reader, &server), Framed::Pending));
        send(&client, b"\n", &[]);
        match next(&mut reader, &server) {
            Framed::Message(message, fds) => {
                assert_eq!(message, b"{\"id\":1}");
                assert_eq!(fds.len(), 1, "the first byte's descriptor is kept");
            }
            _ => panic!("the message"),
        }
    }

    #[test]
    fn a_message_longer_than_the_bound_is_refused_before_it_is_held() {
        // The longest message there may be is read, and one byte more is not.
        for (len, taken) in [(MAX_MESSAGE, true), (MAX_MESSAGE + 1, false)] {
            let (client, server) = UnixStream::pair().expect("a socket pair");
            let sender = std::thread::spawn(move || {
                let mut message = vec![b'x'; len];
                message[len - 1] = b'\n';
                // The reader may have gone with the message unread.
                let _ = (&client).write_all(&message);
                client
            });
            let mut reader = Reader::default();
            let read = loop {
                match next(&mut reader, &server) {
                    Framed::Pending => {
                        let mut fds = [rustix::event::PollFd::new(
                            &server,
                            rustix::event::PollFlags::IN,
                        )];
                        rustix::event::poll(&mut fds, None).expect("the stream is waited on");
                    }
                    Framed::Message(message, _) => {
                        assert_eq!(message.len(), len - 1);
                        break true;
                    }
                    Framed::Refused(_) => break false,
                    Framed::Closed => panic!("the message was cut off"),
                }
            };
            assert_eq!(read, taken, "{len} bytes");
            assert!(reader.partial.len() <= MAX_MESSAGE, "{len} bytes");
            drop(server);
            sender.join().expect("the sender ends");
        }
    }

    #[test]
    fn more_descriptors_than_three_streams_are_refused() {
        let (client, server) = UnixStream::pair().expect("a socket pair");
        let mut reader = Reader::default();
        let passed: Vec<OwnedFd> = (0..4).map(|_| descriptor()).collect();
        let borrowed: Vec<BorrowedFd<'_>> = passed.iter().map(AsFd::as_fd).collect();
        send(&client, b"{\"id\":1}\n", &borrowed);
        assert!(matches!(next(&mut reader, &server), Framed::Refused(_)));
    }
}
