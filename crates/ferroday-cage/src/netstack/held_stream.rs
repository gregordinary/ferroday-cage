//! The guest's side of a held flow, read for each server it asks for.
//!
//! Under name rules a flow's first bytes are held until the server they ask
//! for is read and decided ([`server_name`]). A ClientHello asks for one server,
//! and what follows it is encrypted. An HTTP/1 connection asks again with each
//! request it carries, so a stream whose first bytes are a request is read for
//! as long as it lasts: each request's head is held, read and decided as the
//! first was, and the body after it is forwarded as it comes, up to where the
//! next head begins.
//!
//! [`HeldStream`] is that reading, apart from the sockets it reads for. The
//! flow hands it the bytes that wait from the guest and forwards as many as it
//! clears, and shows it the bytes the host sends as they pass to the guest.
//! What it decides depends on the bytes alone, not on the segments they arrive
//! in.
//!
//! # Where a body ends
//!
//! A server that frames a body differently than the stack does reads a request
//! from bytes the stack carried as a body, so a body two servers could frame
//! differently is refused: at its head ([`server_name`]), and in its chunks. A
//! chunk's size is a plain hexadecimal number, with at most an extension that
//! holds no control byte, and each line of the framing ends in a carriage
//! return and a line feed. Trailers are held to a head's rules.
//!
//! # Leaving HTTP
//!
//! Two requests ask the connection to leave HTTP: a `CONNECT`, which a proxy
//! makes a tunnel of, and one that asks to upgrade to WebSocket. What follows
//! either is the host's to say. A host that refuses, or that knows neither,
//! answers as it answers any request, and reads the next one after it. So
//! nothing the guest sends behind such a request is carried until the host's
//! answer has begun. The answer that grants the request, a `2xx` to a
//! `CONNECT` and a `101` to an upgrade, ends the reading, and any other leaves
//! the stream HTTP's.
//!
//! A server that gives a `CONNECT` no meaning of its own may answer one `200` as
//! it answers any method, as Go's does, and read the next request behind it. So
//! what opens a tunnel is read once more as the first bytes are: where it begins
//! a request the stream stays HTTP's, and where it begins anything else, a
//! ClientHello among them, it is carried as it stands.
//!
//! To know an answer, the stack frames the answers before it, so such a request
//! is accepted only as a connection's first, or behind others of its kind, as a
//! client a proxy asks for credentials repeats its `CONNECT`. Answers to other
//! requests are not read. Where the host sends what the stack does not frame,
//! it finds no answer, and nothing the guest sends behind the request is
//! carried.
//!
//! # Reading without holding
//!
//! A flow the rules do not hold can be read for its reports alone. A
//! [`WatchedStream`] is given the bytes as the host takes them, keeps a copy of
//! what is unfinished, and reads it as a held flow's is read. Nothing waits on
//! it, so it changes neither what the flow carries nor when, and where it does
//! not read what the guest sent it stops reading. Nor does the guest wait: one
//! that sends several requests to leave HTTP at once can be answered several
//! times at once, and where one segment of the host's holds the end of one
//! answer and the start of the next, the second is not found, and the reading
//! stops there.
//!
//! [`server_name`]: super::server_name

use crate::number;

use super::report::FlowRefusal;
use super::server_name::{
    self, Body, Follows, Framing, HeadLines, HeadReader, Host, MAX_HEAD, Protocol, Reading,
    Request, Switch,
};

/// The longest line that gives a chunk's size, its extension included.
const MAX_CHUNK_LINE: usize = 256;

/// The most digits a chunk's size is read from, and the largest it may be: what
/// a signed 32-bit number holds, past which a server that reads one into such
/// a number reads another size.
const MAX_CHUNK_DIGITS: usize = 8;
const MAX_CHUNK: u32 = i32::MAX as u32;

/// Written out in [`chunk_size`]'s refusals, as eight digits and 2 GiB.
const _: () = assert!(MAX_CHUNK_DIGITS == 8 && MAX_CHUNK as u64 + 1 == 2 << 30);

/// Why a request that asks to leave HTTP is refused where the stack could not
/// find the host's answer to it: behind a request whose answer it does not
/// read, or on a connection whose host spoke where no answer was due.
const ANSWER_UNREAD: &str = "it is a CONNECT or a WebSocket upgrade whose answer the stack cannot \
                             tell from what the host sent before it";

/// How a held stream stands once the bytes that had arrived are read.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Standing {
    /// Each of the bytes is cleared.
    Read,
    /// The bytes not cleared begin a ClientHello, a request head, or a line of
    /// a body's framing, and do not finish it.
    Unfinished,
    /// The bytes not cleared wait on the host's answer to the request ahead of
    /// them.
    Awaiting,
    /// The stream is carried as it stands, and is read no further.
    Released,
    /// The bytes not cleared are refused.
    Refused {
        /// The protocol to answer the guest in, where the bytes refused are
        /// the stream's first. Behind a request the host is answering, an
        /// answer of the stack's own would be read as a part of the host's.
        answer: Option<Protocol>,
        /// Why.
        refusal: FlowRefusal,
    },
}

/// Where in the guest's stream its reading stands.
#[derive(Debug)]
enum State {
    /// At the stream's first bytes.
    First(HeadReader),
    /// Between two requests, or in the head of the second.
    Head(HeadReader),
    /// In the body of a request.
    Body(BodyReader),
    /// Past an HTTP/0.9 request, which nothing follows.
    Ended,
    /// Past a request whose answer says what the next bytes are.
    Awaiting(Switch),
    /// At the first bytes of a tunnel the host opened.
    Tunnel(HeadReader),
    /// Read no further.
    Released,
}

impl State {
    /// Between two requests, with nothing of the second read.
    fn at_head() -> State {
        State::Head(HeadReader::of_request())
    }
}

/// The guest's stream on a held flow, as far as it has been read.
#[derive(Debug)]
pub(super) struct HeldStream {
    state: State,
    /// The host's answers, read while each request before was one whose answer
    /// decides what follows it, and `None` from the first other request on.
    answers: Option<Answers>,
}

impl HeldStream {
    /// A stream at its first bytes.
    pub(super) fn new() -> HeldStream {
        HeldStream {
            state: State::First(HeadReader::of_stream()),
            answers: Some(Answers::new()),
        }
    }

    /// Reads on through `bytes`, the guest's bytes from the first one not
    /// cleared, as far as they have arrived, holding the servers each request
    /// asks for to `decide`, and giving `note` those of each request it clears.
    /// Returns how many of the bytes are cleared to be forwarded, and how the
    /// stream stands. The bytes not cleared are handed in again, with whatever
    /// has arrived behind them.
    pub(super) fn read(
        &mut self,
        bytes: &[u8],
        mut decide: impl FnMut(&[Host]) -> Result<(), FlowRefusal>,
        mut note: impl FnMut(&[Host]),
    ) -> (usize, Standing) {
        let mut cleared = 0;
        loop {
            let rest = &bytes[cleared..];
            let first = matches!(self.state, State::First(_));
            let refuse = |refusal| Standing::Refused {
                answer: None,
                refusal,
            };
            let unreadable = |reason| refuse(FlowRefusal::ServerNameUnreadable { reason });
            match &mut self.state {
                State::Released => return (cleared, Standing::Released),
                _ if rest.is_empty() => return (cleared, Standing::Read),
                // An empty line ends nothing and asks for nothing. Clearing
                // it at once holds no client that writes one behind a body
                // to the deadline of a head it has not begun.
                State::Head(head) if empty_line(rest) > 0 => {
                    cleared += empty_line(rest);
                    *head = HeadReader::of_request();
                }
                State::Ended if empty_line(rest) > 0 => cleared += empty_line(rest),
                State::Ended if rest == b"\r" => return (cleared, Standing::Unfinished),
                State::Ended => {
                    return (
                        cleared,
                        unreadable("bytes follow an HTTP/0.9 request, which nothing follows"),
                    );
                }
                State::First(head) | State::Head(head) | State::Tunnel(head) => {
                    let (protocol, refusal) = match head.read(rest) {
                        Reading::Incomplete => return (cleared, Standing::Unfinished),
                        Reading::Other if matches!(self.state, State::Head(_)) => {
                            return (
                                cleared,
                                unreadable("bytes behind a request on its connection begin none"),
                            );
                        }
                        Reading::Other => {
                            self.state = State::Released;
                            continue;
                        }
                        Reading::Hello { host } => match decide(host.as_slice()) {
                            Ok(()) => {
                                note(host.as_slice());
                                self.state = State::Released;
                                continue;
                            }
                            Err(refusal) => (Protocol::Tls, refusal),
                        },
                        Reading::Request(request) => match self.enter(&request, &mut decide) {
                            Ok(()) => {
                                note(&request.hosts);
                                cleared += request.length;
                                continue;
                            }
                            Err(refusal) => (Protocol::Http, refusal),
                        },
                        Reading::Unreadable { protocol, reason } => {
                            (protocol, FlowRefusal::ServerNameUnreadable { reason })
                        }
                    };
                    let answer = first.then_some(protocol);
                    return (cleared, Standing::Refused { answer, refusal });
                }
                State::Body(body) => {
                    let (taken, part) = body.read(rest);
                    cleared += taken;
                    match part {
                        Part::Whole => self.state = State::at_head(),
                        Part::More => {}
                        Part::Unfinished => return (cleared, Standing::Unfinished),
                        Part::Flawed(reason) => return (cleared, unreadable(reason)),
                    }
                }
                State::Awaiting(_) if self.answers.as_ref().is_some_and(Answers::is_lost) => {
                    return (
                        cleared,
                        unreadable(
                            "the stack does not read the host's answer to the request ahead",
                        ),
                    );
                }
                State::Awaiting(_) => return (cleared, Standing::Awaiting),
            }
        }
    }

    /// Moves past `request`, whose head has been read, to what follows it,
    /// where `decide` admits the servers it asks for.
    fn enter(
        &mut self,
        request: &Request,
        decide: &mut impl FnMut(&[Host]) -> Result<(), FlowRefusal>,
    ) -> Result<(), FlowRefusal> {
        decide(&request.hosts)?;
        self.state = match request.follows {
            Follows::Answer(switch) => {
                let expected = self
                    .answers
                    .as_mut()
                    .is_some_and(|answers| answers.expect(switch));
                if !expected {
                    return Err(FlowRefusal::ServerNameUnreadable {
                        reason: ANSWER_UNREAD,
                    });
                }
                State::Awaiting(switch)
            }
            Follows::Body(body) => {
                self.answers = None;
                State::Body(BodyReader::new(body))
            }
            Follows::Nothing => {
                self.answers = None;
                State::Ended
            }
        };
        Ok(())
    }

    /// Reads `bytes`, the next the host has sent, for its answer to a request
    /// that awaits one. Returns whether the bytes that waited on it may now be
    /// read on.
    pub(super) fn observe(&mut self, bytes: &[u8]) -> bool {
        let Some(answers) = &mut self.answers else {
            return false;
        };
        let State::Awaiting(switch) = self.state else {
            answers.read(bytes);
            return false;
        };
        match answers.read(bytes) {
            Some(Answer::Granted) => {
                self.state = match switch {
                    Switch::Tunnel => State::Tunnel(HeadReader::of_request()),
                    Switch::WebSocket => State::Released,
                };
                true
            }
            Some(Answer::Withheld) => {
                self.state = State::at_head();
                true
            }
            None => answers.is_lost(),
        }
    }

    /// Notes that the host has ended its side of the flow, so that no answer
    /// comes. Returns whether bytes that waited on one may now be read on.
    pub(super) fn host_ended(&mut self) -> bool {
        match &mut self.answers {
            Some(answers) => {
                answers.state = AnswerState::Lost;
                matches!(self.state, State::Awaiting(_))
            }
            None => false,
        }
    }
}

/// The guest's stream on a flow nothing holds, read for each server it asks for
/// as its bytes are forwarded.
///
/// The reading is a [`HeldStream`]'s that every server is admitted by. What a
/// held flow leaves in its receive buffer until it is finished has gone on to
/// the host here, so a copy of it is kept, at most [`MAX_HEAD`] bytes.
#[derive(Debug)]
pub(super) struct WatchedStream {
    stream: HeldStream,
    /// The bytes forwarded and not read past: the start of a ClientHello, a
    /// head, or a line of a body's framing, or what follows a request that
    /// awaits the host's answer.
    unread: Vec<u8>,
}

impl WatchedStream {
    /// A stream at its first bytes.
    pub(super) fn new() -> WatchedStream {
        WatchedStream {
            stream: HeldStream::new(),
            unread: Vec::new(),
        }
    }

    /// Reads on through `bytes`, the next the guest has sent, giving `note` the
    /// servers each request asks for. Returns whether there is more to read:
    /// not once the stream is one a held flow releases, or one the stack does
    /// not read, which a held flow is refused for.
    ///
    /// Nor is there where a client sends more than [`MAX_HEAD`] bytes behind a
    /// request that asks to leave HTTP, ahead of the host's answer to it. A held
    /// flow's client waits there, and this one's does not.
    pub(super) fn read(&mut self, bytes: &[u8], mut note: impl FnMut(&[Host])) -> bool {
        // Noted as each is decided, and not as its request is cleared: the
        // request has gone to the host, whether a held flow would clear it.
        let mut admit = |hosts: &[Host]| {
            note(hosts);
            Ok(())
        };
        let standing = match self.unread.is_empty() {
            // A body passes through here, and none of it is copied.
            true => {
                let (read, standing) = self.stream.read(bytes, &mut admit, |_| {});
                self.unread.extend_from_slice(&bytes[read..]);
                standing
            }
            false => {
                self.unread.extend_from_slice(bytes);
                let (read, standing) = self.stream.read(&self.unread, &mut admit, |_| {});
                // The copy grew by as much as the flow's buffer holds, so what
                // is left of it is moved out rather than the rest drained.
                if read > 0 {
                    self.unread = self.unread[read..].to_vec();
                }
                standing
            }
        };
        match standing {
            Standing::Read | Standing::Unfinished | Standing::Awaiting => {
                self.unread.len() <= MAX_HEAD
            }
            Standing::Released | Standing::Refused { .. } => false,
        }
    }

    /// Reads `bytes`, the next the host has sent, and an end of the host's
    /// stream where there are none, for an answer the guest's bytes wait on, and
    /// then reads those. Returns as [`read`](Self::read) does.
    pub(super) fn observe(&mut self, bytes: &[u8], note: impl FnMut(&[Host])) -> bool {
        let answered = match bytes {
            [] => self.stream.host_ended(),
            bytes => self.stream.observe(bytes),
        };
        !answered || self.read(&[], note)
    }
}

/// How many bytes the empty line `bytes` begin with takes, and none where they
/// begin with no whole one.
fn empty_line(bytes: &[u8]) -> usize {
    match bytes {
        [b'\n', ..] => 1,
        [b'\r', b'\n', ..] => 2,
        _ => 0,
    }
}

/// What a [`BodyReader`] finds in the bytes it reads.
#[derive(Debug, PartialEq, Eq)]
enum Part {
    /// The rest of the body.
    Whole,
    /// More of the body, and none of it unfinished.
    More,
    /// A line of the body's framing that has not ended, behind what was taken.
    Unfinished,
    /// What is no part of a body framed as it says, behind what was taken, and
    /// why.
    Flawed(&'static str),
}

/// The body of an HTTP/1 message, as far as it has been read (RFC 9112,
/// sections 6.2 and 7.1).
///
/// `provision::http` reads a body too, off a connection it waits on. This reads
/// one as its bytes come, and takes none of a line of its framing until the
/// line is whole. It is as strict as [`Framing`], for the same reason.
#[derive(Debug)]
enum BodyReader {
    /// So many bytes are left.
    Length(u64),
    /// At the line that gives a chunk's size.
    Size,
    /// So many bytes of a chunk are left.
    Chunk(u32),
    /// At the line end behind a chunk's bytes.
    ChunkEnd,
    /// At a line of the trailers, behind so many bytes of them.
    Trailers(usize),
}

impl BodyReader {
    /// A body framed as `body` says, at its start.
    fn new(body: Body) -> BodyReader {
        match body {
            Body::Length(length) => BodyReader::Length(length),
            Body::Chunked => BodyReader::Size,
        }
    }

    /// Reads on through `bytes`, and returns how many of them are the body's
    /// and what stands behind those.
    fn read(&mut self, bytes: &[u8]) -> (usize, Part) {
        let mut at = 0;
        loop {
            match self.read_part(&bytes[at..]) {
                Ok((taken, None)) => at += taken,
                Ok((taken, Some(part))) => return (at + taken, part),
                Err(reason) => return (at, Part::Flawed(reason)),
            }
        }
    }

    /// Reads one part of the body from the start of `bytes`: a piece of its
    /// bytes, or a line of its framing. Returns how many bytes it takes, and
    /// what it finds where nothing more is to be read.
    fn read_part(&mut self, bytes: &[u8]) -> Result<(usize, Option<Part>), &'static str> {
        let unfinished = Ok((0, Some(Part::Unfinished)));
        match self {
            BodyReader::Length(left) => {
                let taken = bytes
                    .len()
                    .min(usize::try_from(*left).unwrap_or(usize::MAX));
                *left -= u64::try_from(taken).expect("a length in memory fits 64 bits");
                let part = match left {
                    0 => Part::Whole,
                    _ => Part::More,
                };
                Ok((taken, Some(part)))
            }
            _ if bytes.is_empty() => Ok((0, Some(Part::More))),
            BodyReader::Size => {
                let Some(line) = framing_line(bytes, MAX_CHUNK_LINE)? else {
                    return unfinished;
                };
                *self = match chunk_size(line)? {
                    0 => BodyReader::Trailers(0),
                    size => BodyReader::Chunk(size),
                };
                Ok((line.len() + 2, None))
            }
            BodyReader::Chunk(left) => {
                let taken = bytes
                    .len()
                    .min(usize::try_from(*left).unwrap_or(usize::MAX));
                *left -= u32::try_from(taken).expect("no more than a chunk's size is taken");
                if *left == 0 {
                    *self = BodyReader::ChunkEnd;
                }
                Ok((taken, None))
            }
            BodyReader::ChunkEnd => match bytes {
                [b'\r', b'\n', ..] => {
                    *self = BodyReader::Size;
                    Ok((2, None))
                }
                [b'\r'] => unfinished,
                _ => Err("a chunk does not end where its size says"),
            },
            BodyReader::Trailers(read) => {
                let Some(line) = framing_line(bytes, MAX_HEAD - *read)? else {
                    return unfinished;
                };
                let length = line.len() + 2;
                if line.is_empty() {
                    return Ok((length, Some(Part::Whole)));
                }
                trailer(line)?;
                *read += length;
                Ok((length, None))
            }
        }
    }
}

/// The line `bytes` begin with, without the carriage return and the line feed
/// that end it, and `None` where it has not ended. It is refused where either
/// stands in it alone, and where it does not end within `limit` bytes.
fn framing_line(bytes: &[u8], limit: usize) -> Result<Option<&[u8]>, &'static str> {
    const LINE_END: &str = "a line of its body's framing does not end in a carriage return and a \
                            line feed";
    let bytes = &bytes[..bytes.len().min(limit)];
    match bytes.iter().position(|byte| b"\r\n".contains(byte)) {
        Some(end) => match &bytes[end..] {
            [b'\r', b'\n', ..] => Ok(Some(&bytes[..end])),
            [b'\r'] if bytes.len() < limit => Ok(None),
            [b'\r'] => Err("a line of its body's framing is longer than the stack reads"),
            _ => Err(LINE_END),
        },
        None if bytes.len() < limit => Ok(None),
        None => Err("a line of its body's framing is longer than the stack reads"),
    }
}

/// The size `line` gives its chunk, or why it is not read as one: at most
/// [`MAX_CHUNK_DIGITS`] hexadecimal digits, of no more than [`MAX_CHUNK`], and
/// at most an extension right behind them, from a semicolon on, of printable
/// ASCII characters and spaces alone.
///
/// HTTP lets a sender write whitespace before an extension's semicolon, zeros
/// before the digits however many, and a quoted value holding a tab or a byte
/// outside ASCII (RFC 9112, section 7.1.1). Each is refused here, since servers
/// differ in what they make of it, and no client measured writes one.
fn chunk_size(line: &[u8]) -> Result<u32, &'static str> {
    let digits = line.iter().take_while(|b| b.is_ascii_hexdigit()).count();
    let (size, extension) = line.split_at(digits);
    if digits == 0 {
        return Err("a chunk's size is not a hexadecimal number");
    }
    if digits > MAX_CHUNK_DIGITS {
        return Err("a chunk's size is written in more than eight digits");
    }
    match extension.first() {
        None | Some(b';') => {}
        Some(b' ' | b'\t') => return Err("whitespace follows a chunk's size"),
        Some(_) => return Err("a chunk's size is followed by bytes that begin no extension"),
    }
    let plain = |byte: &u8| *byte == b' ' || byte.is_ascii_graphic();
    if !extension.iter().all(plain) {
        return Err(
            "a chunk's extension holds a byte other than a printable ASCII character or a space",
        );
    }
    number::digits_in(size, 16)
        .filter(|&size| size <= MAX_CHUNK)
        .ok_or("a chunk's size is 2 GiB or more")
}

/// Holds `line`, a trailer's, to the rules of a head's, and to not being a
/// header a server routes the request or frames its body by, which a server
/// that reads trailers into the request's headers would take it for.
fn trailer(line: &[u8]) -> Result<(), &'static str> {
    const ROUTES: &str = "a trailer is a Host, Content-Length or Transfer-Encoding header";
    let (name, value) = server_name::header(line)?;
    let mut framing = Framing::default();
    framing.take(name, value).map_err(|_| ROUTES)?;
    match framing.body() {
        Ok(None) if !name.eq_ignore_ascii_case(b"host") => Ok(()),
        _ => Err(ROUTES),
    }
}

/// What the host answers a request that asks to leave HTTP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// The protocol the request asks for.
    Granted,
    /// Anything else, as it answers any request.
    Withheld,
}

/// Where in the host's answers their reading stands.
#[derive(Debug)]
enum AnswerState {
    /// Between two answers, with none due.
    Idle,
    /// In the head of the answer to a request.
    Head(Switch, AnswerReader),
    /// In the body of an answer, with the answer to a further request due
    /// behind it, where one is.
    Body(BodyReader, Option<Switch>),
    /// The host sent what the stack does not frame, so that no answer behind it
    /// is found.
    Lost,
}

/// The host's answers to the requests that ask a connection to leave HTTP, as
/// far as they have been read. The bytes pass to the guest as they come.
#[derive(Debug)]
struct Answers {
    state: AnswerState,
    /// The bytes of a head, or of a line of a body's framing, that has not
    /// ended, at most [`MAX_HEAD`].
    unread: Vec<u8>,
}

impl Answers {
    fn new() -> Answers {
        Answers {
            state: AnswerState::Idle,
            unread: Vec::new(),
        }
    }

    /// Whether the host sent what the stack does not frame.
    fn is_lost(&self) -> bool {
        matches!(self.state, AnswerState::Lost)
    }

    /// Expects the answer to a request that asks for `switch` next. Returns
    /// whether it can be found.
    fn expect(&mut self, switch: Switch) -> bool {
        match &mut self.state {
            AnswerState::Idle => {
                self.state = AnswerState::Head(switch, AnswerReader::default());
                true
            }
            AnswerState::Body(_, due @ None) => {
                *due = Some(switch);
                true
            }
            AnswerState::Head(..) | AnswerState::Body(_, Some(_)) | AnswerState::Lost => false,
        }
    }

    /// Reads on through `bytes`, the next the host has sent, and returns the
    /// answer that was due where they finish its head.
    fn read(&mut self, bytes: &[u8]) -> Option<Answer> {
        let mut joined = std::mem::take(&mut self.unread);
        let whole = match joined.is_empty() {
            true => bytes,
            false => {
                joined.extend_from_slice(bytes);
                &joined[..]
            }
        };
        let mut answered = None;
        // Where in `whole` what is not read past begins.
        let mut at = 0;
        let unfinished = loop {
            let rest = &whole[at..];
            if rest.is_empty() {
                break false;
            }
            match &mut self.state {
                AnswerState::Idle => self.state = AnswerState::Lost,
                AnswerState::Lost => break false,
                // A head is held to its bound however it is split among reads.
                AnswerState::Head(switch, head) => {
                    match head.read(&rest[..rest.len().min(MAX_HEAD)], *switch) {
                        Some(AnswerHead::Unfinished) if rest.len() < MAX_HEAD => break true,
                        Some(AnswerHead::Unfinished) | None => self.state = AnswerState::Lost,
                        Some(AnswerHead::Interim { length }) => {
                            *head = AnswerReader::default();
                            at += length;
                        }
                        Some(AnswerHead::Granted { length }) => {
                            answered = Some(Answer::Granted);
                            self.state = AnswerState::Idle;
                            at += length;
                        }
                        Some(AnswerHead::Withheld { length, body }) => {
                            answered = Some(Answer::Withheld);
                            self.state = match body {
                                Some(body) => AnswerState::Body(BodyReader::new(body), None),
                                None => AnswerState::Lost,
                            };
                            at += length;
                        }
                    }
                }
                AnswerState::Body(body, due) => {
                    let (taken, part) = body.read(rest);
                    at += taken;
                    match part {
                        Part::Whole => {
                            self.state = match due.take() {
                                Some(switch) => AnswerState::Head(switch, AnswerReader::default()),
                                None => AnswerState::Idle,
                            };
                        }
                        Part::More => break false,
                        Part::Unfinished => break true,
                        Part::Flawed(_) => self.state = AnswerState::Lost,
                    }
                }
            }
        };
        if unfinished {
            // A head that goes on arriving stays where it is, so that each piece
            // of it is copied once.
            self.unread = match at {
                0 if !joined.is_empty() => joined,
                _ => whole[at..].to_vec(),
            };
        }
        answered
    }
}

/// The head of an answer, as far as it has arrived.
enum AnswerHead {
    /// It has not ended.
    Unfinished,
    /// It is an interim answer's, of `length` bytes, behind which the final one
    /// comes.
    Interim { length: usize },
    /// It is of `length` bytes, and grants what the request asks for.
    Granted { length: usize },
    /// It is of `length` bytes, grants nothing, and is followed by a body
    /// framed as `body` says, `None` where the stack does not find its end.
    Withheld { length: usize, body: Option<Body> },
}

/// Reads the head of an answer as it arrives, from where the last read left off.
#[derive(Debug, Default)]
struct AnswerReader {
    lines: HeadLines,
    /// The status its first line gives, once that has ended.
    status: Option<u16>,
    /// The headers that frame the body behind it, and whether any of them is
    /// one two readers could frame it differently by.
    framing: Framing,
    unframed: bool,
}

impl AnswerReader {
    /// Reads on through `bytes`, the head's from its first one, as the answer to
    /// a request that asks for `switch`, or `None` where they are no such head.
    /// A reading other than [`AnswerHead::Unfinished`] ends the reader's use.
    fn read(&mut self, bytes: &[u8], switch: Switch) -> Option<AnswerHead> {
        let status = loop {
            let Some((line, next)) = self.lines.line(bytes) else {
                return Some(AnswerHead::Unfinished);
            };
            self.lines.at = next;
            match self.status {
                None => self.status = Some(status(line)?),
                Some(status) if line.is_empty() => break status,
                Some(_) => {
                    let (name, value) = server_name::header(line).ok()?;
                    self.unframed |= self.framing.take(name, value).is_err();
                }
            }
        };
        let length = self.lines.at;
        match (status, switch) {
            // What follows the head is the tunnel's, or the new protocol's,
            // whatever framing the head states: a client ignores the framing of
            // a 2xx answer to CONNECT (RFC 9110, section 9.3.6), and a 101
            // answer switches at the empty line that ends it (section 15.2.2).
            (101, Switch::WebSocket) | (200..=299, Switch::Tunnel) => {
                Some(AnswerHead::Granted { length })
            }
            // A protocol the request did not ask for.
            (101, Switch::Tunnel) => None,
            (100..=199, _) => Some(AnswerHead::Interim { length }),
            (204 | 304, _) => Some(AnswerHead::Withheld {
                length,
                body: Some(Body::Length(0)),
            }),
            // Without framing the body runs to the connection's end.
            _ => Some(AnswerHead::Withheld {
                length,
                body: self
                    .framing
                    .body()
                    .ok()
                    .flatten()
                    .filter(|_| !self.unframed),
            }),
        }
    }
}

/// The status a response's first line gives, `None` where it is no status
/// line: `HTTP/1.` and a digit, a space, and three digits, with a reason behind
/// a space at most (RFC 9112, section 4).
fn status(line: &[u8]) -> Option<u16> {
    let rest = line.strip_prefix(b"HTTP/1.")?;
    let [minor, b' ', status @ ..] = rest else {
        return None;
    };
    let (status, reason) = status.split_at_checked(3)?;
    if !minor.is_ascii_digit() || !(reason.is_empty() || reason.starts_with(b" ")) {
        return None;
    }
    let status: u16 = number::digits(status)?;
    (status >= 100).then_some(status)
}

/// Reads the guest's bytes in `input` as a held flow reads them, whole and in
/// segments, with the host's answers in it, for a fuzz target: what is cleared
/// and how the stream stands do not depend on the segments of either, and every
/// server a strict reader finds in what was cleared was admitted, whether it
/// ends a head's lines at a line feed or only at a carriage return and one. A
/// flow that is read and not held finds the same servers in the same bytes.
///
/// The input's first two bytes size the segments of the guest's bytes and of the
/// host's, and the first `0xff` after them, where there is one, divides the
/// guest's bytes from the host's. A server whose name begins with `a` is
/// admitted, and an address is.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise(input: &[u8]) {
    let [guest_segment, host_segment, streams @ ..] = input else {
        return;
    };
    let divide = streams.iter().position(|&byte| byte == 0xff);
    let (guest, host) = match divide {
        Some(at) => (&streams[..at], &streams[at + 1..]),
        None => (streams, &[][..]),
    };
    let segments = (
        usize::from(*guest_segment).max(1),
        usize::from(*host_segment).max(1),
    );
    let ((cleared, standing), admitted_hosts) = run(guest, host, (guest.len().max(1), 1));
    let refused = matches!(standing, Standing::Refused { .. });
    assert_eq!(
        run(guest, host, segments).0,
        (cleared, standing),
        "{} and {} in segments of {segments:?}",
        guest.escape_ascii(),
        host.escape_ascii(),
    );
    // A watched stream reads on past a server the held one refuses, and stops
    // short of what waits behind too many bytes for it to keep.
    let watched = watch(guest, host, segments.0);
    let agree = match guest.len() <= MAX_HEAD {
        true => watched.starts_with(&admitted_hosts) && (refused || watched == admitted_hosts),
        false => watched.starts_with(&admitted_hosts) || admitted_hosts.starts_with(&watched),
    };
    assert!(
        agree,
        "{watched:?} watched and {admitted_hosts:?} held in {} and {}",
        guest.escape_ascii(),
        host.escape_ascii(),
    );
    for crlf in [false, true] {
        for server in servers_in(&guest[..cleared], crlf) {
            assert!(
                admitted(&server),
                "{} is asked for in {}",
                server.escape_ascii(),
                guest[..cleared].escape_ascii()
            );
        }
    }
}

/// The servers a watched stream finds in `guest`'s bytes, forwarded in segments
/// of `segment`, where the host sends the bytes of `host` as they await its
/// answers, as it does in [`run`].
#[cfg(any(test, fuzzing))]
fn watch(guest: &[u8], host: &[u8], segment: usize) -> Vec<Host> {
    let mut stream = WatchedStream::new();
    let mut asked = Vec::new();
    let mut host = host.iter();
    for segment in guest.chunks(segment) {
        let mut more = stream.read(segment, |hosts| asked.extend_from_slice(hosts));
        while more
            && matches!(stream.stream.state, State::Awaiting(_))
            && let Some(byte) = host.next()
        {
            more = stream.observe(std::slice::from_ref(byte), |hosts| {
                asked.extend_from_slice(hosts);
            });
        }
        assert!(!more || stream.unread.len() <= MAX_HEAD);
        if !more {
            break;
        }
    }
    asked
}

/// How many of `guest`'s bytes a held stream clears, and how it stands, where
/// they arrive in segments of the first size and the bytes of `host` in
/// segments of the second, and the servers it admits.
///
/// The host sends only where the guest's bytes await its answer, and then no
/// more than completes one, so that what each side has sent when the other
/// speaks is the same whatever the segments.
#[cfg(any(test, fuzzing))]
fn run(guest: &[u8], host: &[u8], segments: (usize, usize)) -> ((usize, Standing), Vec<Host>) {
    let mut asked = Vec::new();
    let mut stream = HeldStream::new();
    // Where each answer ends in the host's bytes is found a byte at a time, by
    // a stream that reads the same bytes of the guest's.
    let mut finder = HeldStream::new();
    let (mut cleared, mut found, mut heard) = (0, 0, 0);
    let mut standing = Standing::Read;
    let mut arrived = 0;
    while arrived < guest.len() {
        arrived = guest.len().min(arrived + segments.0);
        loop {
            let (taken, now) = stream.read(&guest[cleared..arrived], decide, |hosts| {
                asked.extend_from_slice(hosts);
            });
            cleared += taken;
            let (also, then) = finder.read(&guest[found..arrived], decide, |_| {});
            found += also;
            assert_eq!((found, &then), (cleared, &now));
            standing = now;
            if standing != Standing::Awaiting {
                break;
            }
            let rest = &host[heard..];
            let answer = (0..rest.len()).find(|&at| finder.observe(&rest[at..=at]));
            let length = answer.map_or(rest.len(), |at| at + 1);
            let mut answered = false;
            for segment in rest[..length].chunks(segments.1) {
                answered |= stream.observe(segment);
            }
            heard += length;
            assert_eq!(answered, answer.is_some());
            if answer.is_none() {
                break;
            }
        }
        if let Standing::Released | Standing::Refused { .. } = standing {
            break;
        }
    }
    ((cleared, standing), asked)
}

/// Admits a server whose name begins with `a`, and an address.
#[cfg(any(test, fuzzing))]
fn decide(hosts: &[Host]) -> Result<(), FlowRefusal> {
    let refused = hosts.iter().find_map(|host| match host {
        Host::Name(name) if !name.starts_with('a') => Some(name.clone()),
        Host::Name(_) | Host::Address(_) => None,
    });
    match refused {
        Some(name) => Err(FlowRefusal::ServerNameNotAllowed { name }),
        None => Ok(()),
    }
}

/// Whether [`decide`] admits `server`, as a head writes it.
#[cfg(any(test, fuzzing))]
fn admitted(server: &[u8]) -> bool {
    let first = server.first().copied().unwrap_or(b'a');
    first.eq_ignore_ascii_case(&b'a') || first.is_ascii_digit() || first == b'['
}

/// The servers each request in `bytes` asks for, by its target and by each
/// `Host` header, stated apart from the stack's own reading so a fuzz target
/// can hold one to the other. A line ends at a line feed, or where `crlf`, only
/// at a carriage return and one.
#[cfg(any(test, fuzzing))]
fn servers_in(mut bytes: &[u8], crlf: bool) -> Vec<Vec<u8>> {
    let ending: &[u8] = match crlf {
        true => b"\r\n",
        false => b"\n",
    };
    let line_of = |bytes: &[u8]| -> Option<(Vec<u8>, usize)> {
        let end = bytes.windows(ending.len()).position(|w| w == ending)?;
        let line = bytes[..end].strip_suffix(b"\r").unwrap_or(&bytes[..end]);
        Some((line.to_vec(), end + ending.len()))
    };
    let mut servers = Vec::new();
    loop {
        while let Some((line, next)) = line_of(bytes)
            && line.is_empty()
        {
            bytes = &bytes[next..];
        }
        let Some((request, mut at)) = line_of(bytes) else {
            return servers;
        };
        let mut words = request
            .split(|byte| b" \t\n".contains(byte))
            .filter(|word| !word.is_empty());
        let method = words.next().unwrap_or_default();
        let target = words.next().unwrap_or_default();
        let absolute = target.windows(3).position(|w| w == b"://");
        if let Some(scheme) = absolute.filter(|_| !target.starts_with(b"/")) {
            servers.push(target[scheme + 3..].to_vec());
        } else if method.eq_ignore_ascii_case(b"CONNECT") {
            servers.push(target.to_vec());
        }
        let (mut length, mut chunked) = (0, false);
        loop {
            let Some((line, next)) = line_of(&bytes[at..]) else {
                return servers;
            };
            at += next;
            if line.is_empty() {
                break;
            }
            let Some(colon) = line.iter().position(|&b| b == b':') else {
                continue;
            };
            let value = line[colon + 1..].trim_ascii();
            match &line[..colon].to_ascii_lowercase()[..] {
                b"host" => servers.push(value.to_vec()),
                b"content-length" => {
                    length = std::str::from_utf8(value)
                        .ok()
                        .and_then(|value| value.parse().ok())
                        .unwrap_or(0);
                }
                b"transfer-encoding" => chunked = value.eq_ignore_ascii_case(b"chunked"),
                _ => {}
            }
        }
        while chunked {
            let Some((line, next)) = line_of(&bytes[at..]) else {
                return servers;
            };
            at += next;
            let digits = line.split(|&b| b == b';').next().unwrap_or_default();
            let size = std::str::from_utf8(digits)
                .ok()
                .and_then(|digits| usize::from_str_radix(digits, 16).ok())
                .expect("a cleared chunk's size is a number");
            // The chunk's bytes and their line end, or the trailers.
            at += match size {
                0 => {
                    let mut trailers = 0;
                    while let Some((line, next)) =
                        line_of(&bytes[(at + trailers).min(bytes.len())..])
                    {
                        trailers += next;
                        if line.is_empty() {
                            break;
                        }
                    }
                    chunked = false;
                    trailers
                }
                size => size + 2,
            };
            if at > bytes.len() {
                return servers;
            }
        }
        match bytes.get(at..).and_then(|rest| rest.get(length..)) {
            Some(rest) => bytes = rest,
            None => return servers,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n";
    const DENIED: &[u8] = b"GET / HTTP/1.1\r\nHost: b.example\r\n\r\n";
    const CONNECT: &[u8] = b"CONNECT a.example:443 HTTP/1.1\r\nHost: a.example\r\n\r\n";
    const WEBSOCKET: &[u8] =
        b"GET /chat HTTP/1.1\r\nHost: a.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";

    /// The start of a ClientHello, which is no request.
    const HELLO: &[u8] = &[0x16, 3, 1, 2, 0, 1];

    fn joined(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    fn unreadable(reason: &'static str) -> Standing {
        Standing::Refused {
            answer: None,
            refusal: FlowRefusal::ServerNameUnreadable { reason },
        }
    }

    fn not_allowed(answer: Option<Protocol>) -> Standing {
        Standing::Refused {
            answer,
            refusal: FlowRefusal::ServerNameNotAllowed {
                name: "b.example".to_string(),
            },
        }
    }

    /// How a stream of `guest`'s bytes ends, where the host sends `host` as they
    /// await its answer, read whole, by the byte and in segments between, which
    /// read alike.
    fn read(guest: &[u8], host: &[u8]) -> (usize, Standing) {
        let (whole, _) = run(guest, host, (guest.len(), host.len().max(1)));
        for segment in [1, 2, 3, 7, 40] {
            assert_eq!(
                run(guest, host, (segment, segment)).0,
                whole,
                "{} in segments of {segment}",
                guest.escape_ascii()
            );
        }
        whole
    }

    #[test]
    fn each_request_of_a_connection_is_decided() {
        // The first is answered, since the host has been sent nothing.
        assert_eq!(read(DENIED, b""), (0, not_allowed(Some(Protocol::Http))));
        // A later one is not, wherever it stands behind those the rules admit.
        for ahead in [
            GET.to_vec(),
            joined(&[GET, GET, GET]),
            joined(&[b"HEAD /x HTTP/1.0\r\n\r\n", b"\r\n\n", GET]),
            joined(&[b"GET / HTTP/1.1\nHost: a.example\n\n"]),
        ] {
            assert_eq!(read(&ahead, b""), (ahead.len(), Standing::Read));
            assert_eq!(
                read(&joined(&[&ahead, DENIED]), b""),
                (ahead.len(), not_allowed(None))
            );
            // One that has not arrived whole is not forwarded in part.
            for part in [1, 14, DENIED.len() - 1] {
                assert_eq!(
                    read(&joined(&[&ahead, &DENIED[..part]]), b""),
                    (ahead.len(), Standing::Unfinished)
                );
            }
        }
        // A request that cannot be read is refused behind others as it is
        // ahead of them.
        assert_eq!(
            read(&joined(&[GET, b"PRI * HTTP/2.0\r\n\r\n"]), b""),
            (
                GET.len(),
                unreadable(
                    "it opens HTTP/2 without TLS, whose host is in compressed headers the stack \
                     does not read"
                )
            )
        );
        // And one behind a ClientHello, or behind bytes that are neither, is
        // carried with the rest.
        assert_eq!(
            read(&joined(&[b"EHLO guest\r\n", DENIED]), b""),
            (0, Standing::Released)
        );
    }

    #[test]
    fn what_follows_a_request_is_another() {
        for behind in [HELLO, b"EHLO guest\r\n", b"\x81\x85", b"\0"] {
            assert_eq!(
                read(&joined(&[GET, behind]), b""),
                (
                    GET.len(),
                    unreadable("bytes behind a request on its connection begin none")
                ),
                "{}",
                behind.escape_ascii()
            );
        }
        // An empty line is nothing begun, and is forwarded as it comes.
        assert_eq!(
            read(&joined(&[GET, b"\r\n"]), b""),
            (GET.len() + 2, Standing::Read)
        );
        // A head is held to the bound the first is.
        let long = joined(&[GET, b"GET /", &vec![b'a'; MAX_HEAD]]);
        assert_eq!(
            read(&long, b""),
            (GET.len(), unreadable("it is not whole within 16 KiB"))
        );
        // Nothing but empty lines follows an HTTP/0.9 request.
        let old = b"GET http://a.example/\r\n";
        assert_eq!(
            read(&joined(&[old, b"\r\n\n"]), b""),
            (old.len() + 3, Standing::Read)
        );
        // The header of a head a server may read behind one is refused as
        // anything else there is.
        for old in [&old[..], b"GET /\r\n"] {
            for behind in [GET, b"x", b"Host: b.example\r\n\r\n"] {
                assert_eq!(
                    read(&joined(&[old, behind]), b""),
                    (
                        old.len(),
                        unreadable("bytes follow an HTTP/0.9 request, which nothing follows")
                    )
                );
            }
        }
    }

    #[test]
    fn a_body_is_carried_to_its_end_and_no_further() {
        let sized = format!(
            "POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: {}\r\n\r\n",
            DENIED.len()
        );
        const CHUNKED: &[u8] =
            b"POST / HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\n\r\n";
        let chunk = format!("{:x}\r\n", DENIED.len());
        for (head, body) in [
            // A body that reads as a request is a body.
            (sized.as_bytes(), DENIED.to_vec()),
            (
                CHUNKED,
                joined(&[chunk.as_bytes(), DENIED, b"\r\n0\r\n\r\n"]),
            ),
            (
                CHUNKED,
                b"0000000A;name=value; b=\"c\"\r\n0\r\n\r\nGET /\r\n1\r\n\n\r\n000;x\r\nX-Sum: 1\r\n\r\n"
                    .to_vec(),
            ),
        ] {
            let request = joined(&[head, &body]);
            assert_eq!(read(&request, b""), (request.len(), Standing::Read));
            assert_eq!(
                read(&joined(&[&request, GET]), b""),
                (request.len() + GET.len(), Standing::Read)
            );
            assert_eq!(
                read(&joined(&[&request, DENIED]), b""),
                (request.len(), not_allowed(None))
            );
        }
        // A sized body is forwarded as far as it has come.
        let part = joined(&[sized.as_bytes(), &DENIED[..9]]);
        assert_eq!(read(&part, b""), (part.len(), Standing::Read));
        // A chunk's too, but not the line of its framing that has not ended.
        let ahead = joined(&[CHUNKED, b"3\r\nabc"]);
        for (more, forwarded) in [
            (&b"\r"[..], 0),
            (b"\r\n1", 2),
            (b"\r\n10\r\n", 6),
            (b"\r\n10\r\nab", 8),
            (b"\r\n0\r\n\r", 5),
            (b"\r\n0\r\nX-Sum: 1\r", 5),
        ] {
            let standing = match more.ends_with(b"\r\n") || more.ends_with(b"ab") {
                true => Standing::Read,
                false => Standing::Unfinished,
            };
            assert_eq!(
                read(&joined(&[&ahead, more]), b""),
                (ahead.len() + forwarded, standing),
                "{}",
                more.escape_ascii()
            );
        }

        const HEX: &str = "a chunk's size is not a hexadecimal number";
        const SPACED: &str = "whitespace follows a chunk's size";
        const EXTENSION: &str =
            "a chunk's extension holds a byte other than a printable ASCII character or a space";
        const LINE: &str =
            "a line of its body's framing does not end in a carriage return and a line feed";
        const LONG: &str = "a line of its body's framing is longer than the stack reads";
        const ROUTES: &str = "a trailer is a Host, Content-Length or Transfer-Encoding header";
        let long = format!("5;{}\r\n", "a".repeat(MAX_CHUNK_LINE));
        let trailers = format!("0\r\n{}", "X: y\r\n".repeat(MAX_HEAD / 6 + 1));
        for (framing, forwarded, reason) in [
            (&b"\r\n"[..], 0, HEX),
            (b"x\r\n", 0, HEX),
            (b"+5\r\n", 0, HEX),
            (b" 5\r\n", 0, HEX),
            (
                b"0x5\r\n",
                0,
                "a chunk's size is followed by bytes that begin no extension",
            ),
            (b"5 \r\n", 0, SPACED),
            (b"5 ;x\r\n", 0, SPACED),
            (b"5\t\r\n", 0, SPACED),
            (b"5;\x01\r\n", 0, EXTENSION),
            (b"5;\x80\r\n", 0, EXTENSION),
            (b"5;x=\"a\tb\"\r\n", 0, EXTENSION),
            (b"5;x=\"\xc3\xa9\"\r\n", 0, EXTENSION),
            (
                b"000000005\r\n",
                0,
                "a chunk's size is written in more than eight digits",
            ),
            (b"80000000\r\n", 0, "a chunk's size is 2 GiB or more"),
            (b"5\n", 0, LINE),
            (b"5\rabc", 0, LINE),
            (b"5;a\nb\r\n", 0, LINE),
            (b"5;a\rb\r\n", 0, LINE),
            (long.as_bytes(), 0, LONG),
            (b"1\r\nab", 4, "a chunk does not end where its size says"),
            (b"1\r\na\n", 4, "a chunk does not end where its size says"),
            (b"1\r\na\rb", 4, "a chunk does not end where its size says"),
            (b"0\r\n\n", 3, LINE),
            (b"0\r\nX: y\n\r\n", 3, LINE),
            (b"0\r\nhost: b.example\r\n\r\n", 3, ROUTES),
            (b"0\r\nX: y\r\nContent-Length: 5\r\n\r\n", 9, ROUTES),
            (b"0\r\nTransfer-Encoding: chunked\r\n\r\n", 3, ROUTES),
            (b"0\r\nContent_Length: 5\r\n\r\n", 3, ROUTES),
            (b"0\r\nX: \0\r\n\r\n", 3, "a header holds a control byte"),
            (
                b"0\r\n X: y\r\n\r\n",
                3,
                "a header is folded onto a further line",
            ),
            (
                b"0\r\nGET / HTTP/1.1\r\n\r\n",
                3,
                "a header line is not a name, a colon and a value",
            ),
            (trailers.as_bytes(), 3 + MAX_HEAD / 6 * 6, LONG),
        ] {
            assert_eq!(
                read(&joined(&[CHUNKED, framing]), b""),
                (CHUNKED.len() + forwarded, unreadable(reason)),
                "{}",
                framing.escape_ascii()
            );
        }
    }

    #[test]
    fn a_connect_the_host_accepts_opens_a_tunnel() {
        for answer in [
            &b"HTTP/1.1 200 Connection established\r\n\r\n"[..],
            b"HTTP/1.0 200\r\nProxy-Agent: x\r\nContent-Length: 5\r\n\r\n",
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nX: y\r\n\r\nHTTP/1.1 204 \r\n\r\n",
        ] {
            // Nothing behind the request moves until the answer has come, and
            // then what the tunnel carries does.
            for behind in [HELLO, b"SSH-2.0-x\r\n", b"\x81\x85"] {
                let guest = joined(&[CONNECT, behind]);
                assert_eq!(read(&guest, b""), (CONNECT.len(), Standing::Awaiting));
                for part in [1, 12, answer.len() - 1] {
                    assert_eq!(
                        read(&guest, &answer[..part]),
                        (CONNECT.len(), Standing::Awaiting),
                        "{}",
                        answer[..part].escape_ascii()
                    );
                }
                assert_eq!(read(&guest, answer), (CONNECT.len(), Standing::Released));
            }
            // A host that answers a CONNECT as any other request reads the next
            // one, so what reads as a request behind it is one.
            assert_eq!(
                read(&joined(&[CONNECT, DENIED]), answer),
                (CONNECT.len(), not_allowed(None))
            );
            assert_eq!(
                read(&joined(&[CONNECT, GET, DENIED]), answer),
                (CONNECT.len() + GET.len(), not_allowed(None))
            );
        }
        // Through a tunnel to a further proxy, the next CONNECT is a first.
        let answer = b"HTTP/1.1 200 OK\r\n\r\nHTTP/1.1 200 OK\r\n\r\n";
        assert_eq!(
            read(&joined(&[CONNECT, CONNECT, HELLO]), answer),
            (2 * CONNECT.len(), Standing::Released)
        );
        // The target is held to the rules as any host is.
        assert_eq!(
            read(b"CONNECT b.example:443 HTTP/1.1\r\n\r\n", answer),
            (0, not_allowed(Some(Protocol::Http)))
        );
    }

    #[test]
    fn a_connect_the_host_refuses_leaves_the_connection_http() {
        let granted = b"HTTP/1.1 200 OK\r\n\r\n";
        for refused in [
            &b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 5\r\n\r\nHTTP/"[..],
            b"HTTP/1.1 407 x\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nHTTP/1.1 \r\n0\r\nX: y\r\n\r\n",
            b"HTTP/1.1 407 x\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 304 x\r\nContent-Length: 5\r\n\r\n",
        ] {
            // The client asks again, and the answer to that is found.
            let answers = joined(&[refused, granted]);
            let guest = joined(&[CONNECT, CONNECT, HELLO]);
            assert_eq!(read(&guest, refused), (2 * CONNECT.len(), Standing::Awaiting));
            assert_eq!(
                read(&guest, &answers),
                (2 * CONNECT.len(), Standing::Released)
            );
            // Anything else it sends is read as a request.
            assert_eq!(
                read(&joined(&[CONNECT, DENIED]), &answers),
                (CONNECT.len(), not_allowed(None))
            );
            assert_eq!(
                read(&joined(&[CONNECT, GET, GET]), &answers),
                (CONNECT.len() + 2 * GET.len(), Standing::Read)
            );
            assert_eq!(
                read(&joined(&[CONNECT, HELLO]), &answers),
                (
                    CONNECT.len(),
                    unreadable("bytes behind a request on its connection begin none")
                )
            );
        }
        // Behind an answer whose end is not found, no later one is.
        for refused in [
            &b"HTTP/1.0 403 Forbidden\r\n\r\nno"[..],
            b"HTTP/1.1 407 x\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
            b"HTTP/1.1 407 x\r\nTransfer-Encoding: gzip\r\n\r\n",
        ] {
            assert_eq!(
                read(&joined(&[CONNECT, CONNECT]), refused),
                (CONNECT.len(), unreadable(ANSWER_UNREAD))
            );
            assert_eq!(
                read(&joined(&[CONNECT, GET]), refused),
                (CONNECT.len() + GET.len(), Standing::Read)
            );
        }
    }

    #[test]
    fn a_websocket_begins_where_the_host_begins_it() {
        let frame = b"\x81\x85\x01\x02\x03\x04hello";
        let guest = joined(&[WEBSOCKET, frame]);
        let begun = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n\x81\x05";
        assert_eq!(read(&guest, b""), (WEBSOCKET.len(), Standing::Awaiting));
        assert_eq!(read(&guest, begun), (WEBSOCKET.len(), Standing::Released));
        // What the host begins is carried as it stands.
        assert_eq!(
            read(&joined(&[WEBSOCKET, DENIED]), begun),
            (WEBSOCKET.len(), Standing::Released)
        );
        // A host that does not know the protocol answers as it answers any
        // request.
        for answer in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"[..],
            b"HTTP/1.1 426 Upgrade Required\r\n\r\n",
            b"HTTP/1.1 404 Not Found\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ] {
            assert_eq!(
                read(&guest, answer),
                (
                    WEBSOCKET.len(),
                    unreadable("bytes behind a request on its connection begin none")
                )
            );
            assert_eq!(
                read(&joined(&[WEBSOCKET, GET, DENIED]), answer),
                (WEBSOCKET.len() + GET.len(), not_allowed(None))
            );
        }
    }

    #[test]
    fn a_request_to_leave_http_comes_first_or_behind_its_own_kind() {
        for leaving in [CONNECT, WEBSOCKET] {
            assert_eq!(
                read(&joined(&[GET, leaving]), b"HTTP/1.1 200 OK\r\n\r\n"),
                (GET.len(), unreadable(ANSWER_UNREAD))
            );
        }
        let answers = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokHTTP/1.1 200 OK\r\n\r\n";
        assert_eq!(
            read(&joined(&[WEBSOCKET, CONNECT, HELLO]), answers),
            (WEBSOCKET.len() + CONNECT.len(), Standing::Released)
        );
        assert_eq!(
            read(&joined(&[WEBSOCKET, GET, CONNECT]), answers),
            (WEBSOCKET.len() + GET.len(), unreadable(ANSWER_UNREAD))
        );
    }

    /// An answer's head is read on from the line the last read left unfinished,
    /// and the next answer's from its own first.
    #[test]
    fn an_answers_head_is_read_on_from_where_it_was_left() {
        let mut answers = Answers::new();
        assert!(answers.expect(Switch::Tunnel));
        let mut stands = |bytes: &[u8]| {
            let answered = answers.read(bytes);
            let AnswerState::Head(_, head) = &answers.state else {
                panic!("in a head: {answers:?}");
            };
            (answered, head.status, head.lines.at, answers.unread.len())
        };
        assert_eq!(stands(b"HTTP/1.1 10"), (None, None, 0, 11));
        assert_eq!(stands(b"3 x\r\nX: "), (None, Some(103), 16, 19));
        assert_eq!(stands(b"y"), (None, Some(103), 16, 20));
        assert_eq!(stands(b"\r\n\r\nHTTP/1.1 407"), (None, None, 0, 12));
        assert_eq!(stands(b" x\r\nContent-Le"), (None, Some(407), 16, 26));
        assert_eq!(answers.read(b"ngth: 2\r\n\r\nok"), Some(Answer::Withheld));
        assert!(matches!(answers.state, AnswerState::Idle));
        assert!(answers.unread.is_empty());
    }

    /// A head within the bound is read and one past it is not, whether it comes
    /// whole or in pieces.
    #[test]
    fn an_answers_head_is_held_to_its_bound_however_it_is_split() {
        let head = |length: usize| {
            let (start, end) = ("HTTP/1.1 200 OK\r\nX: ", "\r\n\r\n");
            let filler = "y".repeat(length - start.len() - end.len());
            format!("{start}{filler}{end}").into_bytes()
        };
        for (length, answered) in [
            (MAX_HEAD, Some(Answer::Granted)),
            (MAX_HEAD + 1, None),
            (MAX_HEAD + 500, None),
        ] {
            let bytes = head(length);
            for cut in [0, 1, 1_000, MAX_HEAD - 1, MAX_HEAD, length - 1] {
                let mut answers = Answers::new();
                assert!(answers.expect(Switch::Tunnel));
                let (first, last) = bytes.split_at(cut);
                let read = answers.read(first).or(answers.read(last));
                assert_eq!(read, answered, "{length} bytes, split at {cut}");
                assert_eq!(
                    matches!(answers.state, AnswerState::Lost),
                    answered.is_none(),
                    "{length} bytes, split at {cut}",
                );
            }
        }
    }

    #[test]
    fn an_answer_the_stack_does_not_frame_releases_nothing() {
        let unread = "the stack does not read the host's answer to the request ahead";
        let guest = joined(&[CONNECT, HELLO]);
        let long = format!("HTTP/1.1 200 OK\r\nX: {}", "y".repeat(MAX_HEAD));
        for answer in [
            &b"220 ready\r\n"[..],
            b"HTTP/2 200 OK\r\n\r\n",
            b"HTTP/1.1 20 OK\r\n\r\n",
            b"HTTP/1.1 2000 OK\r\n\r\n",
            b"HTTP/1.1  200 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nno colon\r\n\r\n",
            b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
            b"\r\nHTTP/1.1 200 OK\r\n\r\n",
            long.as_bytes(),
        ] {
            // As a byte of the host's shows it, so as soon as the stream is read
            // again, whatever of the answer came with that byte.
            let mut stream = HeldStream::new();
            assert_eq!(
                stream.read(&guest, decide, |_| {}),
                (CONNECT.len(), Standing::Awaiting)
            );
            assert!(stream.observe(answer), "{}", answer.escape_ascii());
            assert_eq!(stream.read(HELLO, decide, |_| {}), (0, unreadable(unread)));
        }

        // A host that spoke before it was asked has sent what is no answer.
        let mut stream = HeldStream::new();
        assert!(!stream.observe(b"HTTP/1.1 200 OK\r\n\r\n"));
        assert_eq!(
            stream.read(&guest, decide, |_| {}),
            (
                0,
                Standing::Refused {
                    answer: Some(Protocol::Http),
                    refusal: FlowRefusal::ServerNameUnreadable {
                        reason: ANSWER_UNREAD
                    },
                }
            )
        );
        // It is no matter to a request the stack reads no answer to.
        let mut stream = HeldStream::new();
        assert!(!stream.observe(b"220 ready\r\n"));
        assert_eq!(
            stream.read(GET, decide, |_| {}),
            (GET.len(), Standing::Read)
        );
        // So has one that spoke between two requests that ask to leave HTTP.
        let mut stream = HeldStream::new();
        assert_eq!(
            stream.read(CONNECT, decide, |_| {}),
            (CONNECT.len(), Standing::Read)
        );
        assert!(stream.observe(b"HTTP/1.1 407 x\r\nContent-Length: 0\r\n\r\n"));
        assert!(!stream.observe(b"HTTP/1.1 200 OK\r\n\r\n"));
        assert_eq!(
            stream.read(CONNECT, decide, |_| {}),
            (0, unreadable(ANSWER_UNREAD))
        );
        // And one that ended without answering.
        let mut stream = HeldStream::new();
        assert_eq!(
            stream.read(CONNECT, decide, |_| {}),
            (CONNECT.len(), Standing::Read)
        );
        assert!(stream.host_ended());
        assert_eq!(stream.read(&[], decide, |_| {}), (0, Standing::Read));
        assert_eq!(stream.read(HELLO, decide, |_| {}), (0, unreadable(unread)));
    }

    #[test]
    fn the_fuzz_targets_own_reading_holds_the_tests_streams() {
        // The oracle over streams that reach each state, in segments of each
        // size, so that it is held to what the reader does as the rest is.
        let answers = joined(&[
            b"HTTP/1.1 407 x\r\nContent-Length: 2\r\n\r\nok",
            b"HTTP/1.1 200 OK\r\n\r\n",
        ]);
        for guest in [
            joined(&[GET, GET, DENIED]),
            joined(&[
                b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n",
                b"a\r\n0123456789\r\n0\r\nX: y\r\n\r\n",
                DENIED,
            ]),
            joined(&[
                b"GET / HTTP/1.1\nHost: a.example\n\n",
                b"POST http://a.example/ HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc",
                GET,
            ]),
            joined(&[CONNECT, CONNECT, HELLO]),
            joined(&[CONNECT, WEBSOCKET, b"\x81"]),
            joined(&[CONNECT, CONNECT, GET, DENIED]),
        ] {
            for segment in [0, 1, 2, 5, 64] {
                exercise(&joined(&[&[segment, segment], &guest, &[0xff], &answers]));
            }
        }
    }

    #[test]
    fn a_request_the_stream_does_not_clear_is_not_noted() {
        // The second request asks for a server the rules admit, and is refused
        // since the answer to it cannot be found.
        let mut stream = HeldStream::new();
        let mut noted = Vec::new();
        let (cleared, standing) = stream.read(&joined(&[GET, CONNECT]), decide, |hosts| {
            noted.extend_from_slice(hosts);
        });
        assert_eq!((cleared, standing), (GET.len(), unreadable(ANSWER_UNREAD)));
        assert_eq!(noted, [Host::Name("a.example".to_string())]);
        // A flow nothing holds carried both.
        let connect = b"CONNECT b.example:443 HTTP/1.1\r\nHost: b.example:443\r\n\r\n";
        let (hosts, more) = found(&mut WatchedStream::new(), &joined(&[GET, connect]));
        assert!(
            hosts.contains(&Host::Name("b.example".to_string())),
            "{hosts:?}"
        );
        assert!(!more);
    }

    /// The servers `stream` finds in `bytes`, and whether it reads on.
    fn found(stream: &mut WatchedStream, bytes: &[u8]) -> (Vec<Host>, bool) {
        let mut hosts = Vec::new();
        let more = stream.read(bytes, |asked| hosts.extend_from_slice(asked));
        (hosts, more)
    }

    #[test]
    fn a_watched_stream_keeps_only_what_is_unfinished() {
        let named = |name: &str| vec![Host::Name(name.to_string())];
        let mut stream = WatchedStream::new();
        let head = b"POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 200000\r\n\r\n";
        assert_eq!(found(&mut stream, &head[..30]), (Vec::new(), true));
        assert_eq!(stream.unread.len(), 30);
        assert_eq!(found(&mut stream, &head[30..]), (named("a.example"), true));
        // Far more of a body than is kept of anything.
        assert_eq!(found(&mut stream, &[b'x'; 200_000]), (Vec::new(), true));
        assert_eq!(stream.unread, b"");
        let next = b"GET / HTTP/1.1\r\nHost: b.example\r\n\r\n";
        assert_eq!(found(&mut stream, next), (named("b.example"), true));
        assert_eq!(stream.unread, b"");
    }

    #[test]
    fn a_watched_stream_ends_where_there_is_no_more_to_read() {
        let hello = include_bytes!("../../tests/fixtures/client-hello/curl-8.5-openssl-3.0.bin");
        let (hosts, more) = found(&mut WatchedStream::new(), hello);
        assert_eq!(hosts, [Host::Name("example.com".to_string())]);
        assert!(!more, "a ClientHello is all of a TLS stream that is read");
        let unread = b"GET / HTTP/1.1\r\nHost: a b\r\n\r\n";
        assert_eq!(
            found(&mut WatchedStream::new(), unread),
            (Vec::new(), false)
        );

        // Nor is there past what waits on an answer the host does not give.
        let tunnel = b"CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\n";
        let mut stream = WatchedStream::new();
        assert!(found(&mut stream, tunnel).1);
        assert!(found(&mut stream, &[b'x'; MAX_HEAD]).1);
        assert!(!found(&mut stream, b"x").1);
        // The host's end of stream answers nothing, and what waits is not read.
        let mut stream = WatchedStream::new();
        assert!(found(&mut stream, tunnel).1);
        assert!(found(&mut stream, b"GET / HTTP/1.1\r\nHost: b.example\r\n\r\n").1);
        assert!(!stream.observe(&[], |hosts| panic!("{hosts:?} read past the host's end")));
    }
}
