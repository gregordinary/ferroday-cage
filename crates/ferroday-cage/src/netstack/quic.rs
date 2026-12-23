//! The server a QUIC connection asks for: the server name of the TLS
//! ClientHello its client's Initial packets carry (RFC 9000, RFC 9001).
//!
//! A QUIC client opens a connection with Initial packets, whose CRYPTO frames
//! carry its ClientHello. Their keys derive from the connection ID the client
//! chose and a salt the version publishes, so anyone on the path opens them,
//! and the stack does ([`protection`]). Under a deny name rule a UDP flow is
//! held to the server each connection on it asks for, as a TCP flow is held to
//! the server its first bytes ask for ([`server_name`]): the ClientHello is
//! read as one over TLS is, and the name it carries decided by the same rules.
//!
//! A [`QuicReader`] reads every datagram of a held flow, not only its first. A
//! datagram stands on its own, and a server takes a new connection's Initial
//! from any datagram on a flow, behind others it passed over. Each packet a
//! datagram coalesces is read, wherever it stands: an Initial of QUIC version 1
//! (RFC 9000) or version 2 (RFC 9369), whatever connection ID it names. A
//! packet of either version is told by its long header's version, four bytes no
//! other protocol's datagram is likely to hold there, so the reading takes no
//! other UDP for QUIC. The bit RFC 9000 fixes at 1 is not asked: a client that
//! learned the server lets it vary (RFC 9287) may clear it in an Initial.
//!
//! A connection's ClientHello is put together by offset from as many packets
//! and datagrams as carry it, in whatever order its CRYPTO frames come. Two
//! frames that carry one offset must agree on its byte, and the ClientHello
//! must be whole within the first [`MAX_HEAD`] bytes of the stream, as a TCP
//! flow's must. While a connection's ClientHello is unfinished, every datagram
//! of the flow waits, up to [`HELD_DATAGRAMS`] of them within [`HELD_BYTES`].
//! Once the rules admit the server they are forwarded, in the order they came;
//! once the rules refuse it, they are dropped.
//!
//! A later Initial of a connection the flow carries is opened with that
//! connection's keys. A client's Initial sent behind the server's first answer
//! names a connection ID the server chose, and is protected by the keys of the
//! first. What its CRYPTO frames carry of the ClientHello read must be the
//! bytes read, since a server that lost the first takes the second. What lies
//! past it is a second ClientHello, sent after the server asked for one, which
//! the stack does not read, as it does not read one on a TCP flow.
//!
//! The stack refuses what it cannot read: an Initial whose header does not
//! read, one no key of its own connection ID or of the flow's connections
//! opens, one holding a frame an Initial cannot carry, a ClientHello whose
//! frames disagree or that is not whole within the bounds, one the TCP reader
//! would refuse ([`server_name::client_hello`]), and a connection beside more
//! than [`MAX_CONNECTIONS`] the flow reads at once. Where the stack opened the
//! connection's Initial, it answers the client as a server answers a
//! ClientHello it refuses: a server Initial that closes the connection with
//! the TLS alert as a crypto error (RFC 9001, section 4.8).
//!
//! What the stack carries unread is every datagram that holds no Initial of
//! either version: the short-header packets a connection carries once its
//! handshake is done, a connection's Handshake and 0-RTT packets, a packet of
//! another version of QUIC, and every other protocol's datagram. A server that
//! speaks another version reads a ClientHello there that the stack does not.

mod protection;
#[cfg(test)]
mod tests;

use std::time::Instant;

use super::report::FlowRefusal;
use super::server_name::{self, Cursor, Host, MAX_HEAD, Reading};
use super::tcp::FIRST_BYTES_DEADLINE;
use protection::{Keys, Opened, SAMPLE, SAMPLE_OFFSET, Side, TAG};

/// A version of QUIC whose Initial packets the stack reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Version {
    /// QUIC version 1 (RFC 9000).
    V1,
    /// QUIC version 2 (RFC 9369).
    V2,
}

/// The labels a version derives its keys from its secrets with.
struct Labels {
    key: &'static str,
    iv: &'static str,
    header: &'static str,
}

impl Version {
    /// The version a long header's version field names, where the stack
    /// reads it.
    fn of(word: u32) -> Option<Version> {
        match word {
            0x0000_0001 => Some(Version::V1),
            0x6b33_43cf => Some(Version::V2),
            _ => None,
        }
    }

    /// The version field that names it.
    fn word(self) -> u32 {
        match self {
            Version::V1 => 0x0000_0001,
            Version::V2 => 0x6b33_43cf,
        }
    }

    /// The long header's packet type an Initial is written with (RFC 9000,
    /// section 17.2; RFC 9369, section 3.2).
    fn initial(self) -> u8 {
        match self {
            Version::V1 => 0b00,
            Version::V2 => 0b01,
        }
    }

    /// The long header's packet type a Retry is written with, which carries
    /// no length and runs to the datagram's end.
    fn retry(self) -> u8 {
        match self {
            Version::V1 => 0b11,
            Version::V2 => 0b00,
        }
    }

    /// The salt its Initial secrets are extracted with (RFC 9001, section 5.2;
    /// RFC 9369, section 3.3.1).
    fn salt(self) -> &'static [u8] {
        match self {
            Version::V1 => &[
                0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
                0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
            ],
            Version::V2 => &[
                0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26,
                0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
            ],
        }
    }

    /// The labels its keys, IV and header protection key are expanded with
    /// (RFC 9001, section 5.1; RFC 9369, section 3.3.2).
    fn labels(self) -> Labels {
        match self {
            Version::V1 => Labels {
                key: "quic key",
                iv: "quic iv",
                header: "quic hp",
            },
            Version::V2 => Labels {
                key: "quicv2 key",
                iv: "quicv2 iv",
                header: "quicv2 hp",
            },
        }
    }
}

/// The first byte's bit that makes a header long (RFC 9000, section 17.2).
const LONG_HEADER: u8 = 0x80;

/// The bit RFC 9000 fixes at 1, which the stack's answer sets.
const FIXED_BIT: u8 = 0x40;

/// The longest connection ID either version allows.
const MAX_CONNECTION_ID: usize = 20;

/// The frames an Initial may carry (RFC 9000, section 12.4), each told by a
/// type of one byte. A type written in more bytes than it needs, which a server
/// may take, is one no Initial carries here.
const PADDING: u8 = 0x00;
const PING: u8 = 0x01;
const ACK: u8 = 0x02;
const ACK_ECN: u8 = 0x03;
const CRYPTO: u8 = 0x06;
const CONNECTION_CLOSE: u8 = 0x1c;

/// The first of the transport error codes that carry a TLS alert, which a
/// crypto error adds to it (RFC 9000, section 20.1).
const CRYPTO_ERROR: u64 = 0x0100;

/// The most connections whose Initials a flow reads at once. A connection
/// past them takes the place of the oldest the stack has decided, and is
/// refused where every one is still being read. A client opens one connection
/// on a flow, and a second where a server answers its first Initial with a
/// Retry.
pub(super) const MAX_CONNECTIONS: usize = 4;

/// The most datagrams a flow holds while a ClientHello on it is unfinished,
/// and the most bytes of them. A connection whose ClientHello is not whole
/// within them is refused.
///
/// A client pads each datagram that carries an Initial to 1,200 bytes at
/// least, and one carries a ClientHello of 1,600 bytes, the longest with a
/// post-quantum key share, in two. The ClientHello is held to [`MAX_HEAD`],
/// 16 KiB, which takes fifteen datagrams of the smallest size an Initial is
/// sent in, and the bounds leave room for twice that.
pub(super) const HELD_DATAGRAMS: usize = 32;
pub(super) const HELD_BYTES: usize = 64 * 1024;

/// Written out as 32 datagrams and 64 KiB in the refusal below, in
/// `FlowRefusal::ServerNameUnreadable`'s documentation, and in the guide's
/// userspace-networking chapter.
const _: () = assert!(HELD_DATAGRAMS == 32 && HELD_BYTES == 64 * 1024);

/// The longest reason the stack's answer gives a client, past which it is
/// cut at a character's boundary.
const MAX_REASON: usize = 256;

/// What reads a held UDP flow's datagrams for the servers its QUIC connections
/// ask for; see the module.
#[derive(Debug, Default)]
pub(super) struct QuicReader {
    /// The connections whose Initials the flow carried, the oldest first.
    connections: Vec<Connection>,
    /// The servers of admitted connections that gave their place to another
    /// before their Initials were forwarded. What is held bounds them.
    displaced: Vec<Host>,
    /// The datagrams that wait while a ClientHello is unfinished, in the
    /// order they came.
    held: Vec<Box<[u8]>>,
    /// How many bytes they hold.
    held_bytes: usize,
    /// When the first of them came, which the [`FIRST_BYTES_DEADLINE`] runs
    /// from.
    since: Option<Instant>,
}

/// What became of a datagram a [`QuicReader`] was offered.
#[derive(Debug)]
pub(super) enum Offered {
    /// It is forwarded at once.
    Carry,
    /// It waits with those held before it.
    Held,
    /// These are forwarded, in order: the datagrams held, it last among them.
    Release(Vec<Box<[u8]>>),
    /// The rules refuse, or the stack does not read, a connection it carries
    /// an Initial of. It is dropped, with every datagram held, and the client
    /// is sent `answer` where there is one.
    Refused {
        refusal: FlowRefusal,
        answer: Option<Vec<u8>>,
    },
    /// It carries an Initial of a connection refused already, whose refusal
    /// has been reported. It is dropped, and the client sent `answer` again.
    Dropped { answer: Option<Vec<u8>> },
}

impl QuicReader {
    /// A reader that has read nothing of the flow.
    pub(super) fn new() -> QuicReader {
        QuicReader::default()
    }

    /// Reads `datagram`, the next the guest sent on the flow, holding the
    /// server each ClientHello in it, or finished by it, asks for to `decide`.
    pub(super) fn offer(
        &mut self,
        datagram: &[u8],
        mut decide: impl FnMut(&[Host]) -> Result<(), FlowRefusal>,
        now: Instant,
    ) -> Offered {
        if let Err(stopped) = self.read(datagram, &mut decide) {
            self.withhold();
            return stopped;
        }
        let reading = self
            .connections
            .iter()
            .any(|connection| connection.state == State::Reading);
        if !reading {
            if self.held.is_empty() {
                return Offered::Carry;
            }
            let mut released = std::mem::take(&mut self.held);
            released.push(datagram.into());
            self.drop_held();
            return Offered::Release(released);
        }
        if self.held.len() == HELD_DATAGRAMS || self.held_bytes + datagram.len() > HELD_BYTES {
            let refusal = FlowRefusal::ServerNameUnreadable {
                reason: "its ClientHello is not whole within 32 datagrams, or 64 KiB of them",
            };
            let answer = self.refuse_reading(&refusal);
            self.withhold();
            return Offered::Refused { refusal, answer };
        }
        self.held_bytes += datagram.len();
        self.held.push(datagram.into());
        self.since.get_or_insert(now);
        Offered::Held
    }

    /// When the datagrams held must have their ClientHello finished by, if any
    /// are held.
    pub(super) fn deadline(&self) -> Option<Instant> {
        self.since
            .and_then(|since| since.checked_add(FIRST_BYTES_DEADLINE))
    }

    /// Refuses, as [`FlowRefusal::ServerNameUnfinished`], each connection whose
    /// ClientHello is still unfinished at `now`, past the
    /// [deadline](Self::deadline), and drops the datagrams held. Returns the
    /// refusal where there is one.
    pub(super) fn expire(&mut self, now: Instant) -> Option<FlowRefusal> {
        if self.deadline().is_none_or(|deadline| now < deadline) {
            return None;
        }
        let refusal = FlowRefusal::ServerNameUnfinished;
        self.refuse_reading(&refusal);
        self.withhold();
        Some(refusal)
    }

    /// Takes the servers the rules admitted since the last call, for a caller
    /// that has forwarded what [`offer`](Self::offer) was given. A datagram that
    /// is dropped leaves the server of an admitted connection here, for when the
    /// client sends its Initial again.
    pub(super) fn take_admitted(&mut self) -> Vec<Host> {
        let mut servers = std::mem::take(&mut self.displaced);
        servers.extend(self.connections.iter_mut().filter_map(|c| c.server.take()));
        servers
    }

    /// Forgets each connection refused, so that its Initials are read as a new
    /// connection's where the client sends them again: for a flow read for its
    /// reports alone, which carried them.
    pub(super) fn forget_refused(&mut self) {
        self.connections
            .retain(|connection| !matches!(connection.state, State::Refused(_)));
    }

    /// Forgets the datagrams held, which are not forwarded.
    fn withhold(&mut self) {
        self.drop_held();
        self.displaced.clear();
    }

    /// Forgets the datagrams held.
    fn drop_held(&mut self) {
        self.held.clear();
        self.held_bytes = 0;
        self.since = None;
    }

    /// Refuses, for `refusal`, every connection whose ClientHello is still
    /// unfinished, and answers the first of them.
    fn refuse_reading(&mut self, refusal: &FlowRefusal) -> Option<Vec<u8>> {
        let mut answer = None;
        for connection in &mut self.connections {
            if connection.state == State::Reading {
                answer.get_or_insert_with(|| connection.answer(refusal));
                connection.state = State::Refused(refusal.clone());
            }
        }
        answer
    }

    /// Reads each packet `datagram` coalesces, until one past which nothing
    /// more is read. Stops at a connection the rules refuse or the stack does
    /// not read, with what becomes of the datagram.
    fn read<D>(&mut self, datagram: &[u8], decide: &mut D) -> Result<(), Offered>
    where
        D: FnMut(&[Host]) -> Result<(), FlowRefusal>,
    {
        let mut rest = datagram;
        loop {
            let initial = match packet(rest) {
                Ok(Packet::End) => return Ok(()),
                Ok(Packet::Other(length)) => {
                    rest = &rest[length..];
                    continue;
                }
                Ok(Packet::Initial(initial)) => initial,
                Err(reason) => return Err(unread(reason, None)),
            };
            let (packet, next) = rest.split_at(initial.length);
            self.initial(packet, &initial, decide)?;
            rest = next;
        }
    }

    /// Reads `packet`, an Initial `header` describes, into the connection it
    /// belongs to, and decides the server its ClientHello asks for once the
    /// ClientHello is whole.
    fn initial<D>(&mut self, packet: &[u8], header: &Initial, decide: &mut D) -> Result<(), Offered>
    where
        D: FnMut(&[Host]) -> Result<(), FlowRefusal>,
    {
        let (index, opened) = self.open(packet, header)?;
        let connection = &mut self.connections[index];
        connection.largest = Some(
            connection
                .largest
                .map_or(opened.number, |largest| largest.max(opened.number)),
        );
        let reading = match &connection.state {
            State::Refused(refusal) => {
                return Err(Offered::Dropped {
                    answer: Some(connection.answer(refusal)),
                });
            }
            State::Reading => true,
            State::Admitted => false,
        };
        let taken = crypto_frames(&opened.payload).and_then(|frames| {
            frames
                .into_iter()
                .try_for_each(|(offset, data)| connection.hello.take(offset, data, reading))
        });
        if let Err(reason) = taken {
            return Err(self.refuse(index, unreadable(reason)));
        }
        if !reading {
            return Ok(());
        }
        let decision = match connection.hello.reading() {
            None => return Ok(()),
            Some(Reading::Hello { host }) => decide(host.as_slice()).map(|()| host),
            Some(Reading::Unreadable { reason, .. }) => Err(unreadable(reason)),
            // The ClientHello's reader answers nothing else of a whole one.
            Some(_) => Err(unreadable("its ClientHello does not read")),
        };
        match decision {
            Ok(host) => {
                connection.server = host;
                connection.state = State::Admitted;
                Ok(())
            }
            Err(refusal) => Err(self.refuse(index, refusal)),
        }
    }

    /// The connection `packet`, an Initial `header` describes, belongs to,
    /// opened with its keys: the connection its destination names, a new one
    /// its own keys open, or one the flow carries, as a later Initial of it is.
    fn open(&mut self, packet: &[u8], header: &Initial) -> Result<(usize, Opened), Offered> {
        const NOT_OPENED: &str = "no key its connection ID or its flow's QUIC connections derive \
                                  opens its Initial packet";
        let named = self.connections.iter().position(|connection| {
            connection.version == header.version && *connection.original == *header.destination
        });
        if let Some(index) = named {
            let connection = &self.connections[index];
            return match connection
                .keys
                .open(packet, header.number_at, connection.largest)
            {
                Some(opened) => Ok((index, opened)),
                None => Err(unread(NOT_OPENED, None)),
            };
        }
        let keys = Keys::initial(header.version, header.destination, Side::Client);
        if let Some(opened) = keys.open(packet, header.number_at, None) {
            let connection = Connection {
                version: header.version,
                original: header.destination.into(),
                client: header.source.into(),
                keys,
                largest: None,
                hello: Hello::default(),
                server: None,
                state: State::Reading,
            };
            return self.admit(connection).map(|index| (index, opened));
        }
        self.connections
            .iter()
            .enumerate()
            .filter(|(_, connection)| connection.version == header.version)
            .find_map(|(index, connection)| {
                let opened = connection
                    .keys
                    .open(packet, header.number_at, connection.largest)?;
                Some((index, opened))
            })
            .ok_or_else(|| unread(NOT_OPENED, None))
    }

    /// Takes `connection` among the flow's, in place of the oldest decided one
    /// where they are as many as it reads, and answers where it is. Refuses it
    /// where every one is still being read.
    fn admit(&mut self, connection: Connection) -> Result<usize, Offered> {
        if self.connections.len() == MAX_CONNECTIONS {
            let decided = self
                .connections
                .iter()
                .position(|connection| connection.state != State::Reading);
            let Some(decided) = decided else {
                let refusal = unreadable(
                    "it opens a QUIC connection beside four whose ClientHello the stack is \
                     still reading",
                );
                let answer = connection.answer(&refusal);
                return Err(Offered::Refused {
                    refusal,
                    answer: Some(answer),
                });
            };
            self.displaced
                .extend(self.connections.remove(decided).server);
        }
        self.connections.push(connection);
        Ok(self.connections.len() - 1)
    }

    /// Refuses the connection at `index` for `refusal`, and answers it.
    fn refuse(&mut self, index: usize, refusal: FlowRefusal) -> Offered {
        let connection = &mut self.connections[index];
        let answer = connection.answer(&refusal);
        connection.state = State::Refused(refusal.clone());
        Offered::Refused {
            refusal,
            answer: Some(answer),
        }
    }
}

/// The refusal of what the stack does not read, for `reason`.
fn unreadable(reason: &'static str) -> FlowRefusal {
    FlowRefusal::ServerNameUnreadable { reason }
}

/// What becomes of a datagram whose packet the stack does not read, for
/// `reason`, answered as `answer` says.
fn unread(reason: &'static str, answer: Option<Vec<u8>>) -> Offered {
    Offered::Refused {
        refusal: unreadable(reason),
        answer,
    }
}

/// A QUIC connection whose Initials a flow carried.
#[derive(Debug)]
struct Connection {
    version: Version,
    /// The destination its client's first Initial named, which its keys derive
    /// from, and which the stack's answer gives as the server's own.
    original: Box<[u8]>,
    /// The client's own connection ID, which the stack's answer is addressed
    /// to.
    client: Box<[u8]>,
    /// The keys its client's Initials are protected with.
    keys: Keys,
    /// The largest packet number its Initials carried.
    largest: Option<u64>,
    /// Its ClientHello, as far as it has arrived.
    hello: Hello,
    /// The server it asks for, once the rules admit it and until
    /// [`QuicReader::take_admitted`] takes it.
    server: Option<Host>,
    state: State,
}

/// How a connection stands.
#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    /// Its ClientHello is unfinished.
    Reading,
    /// The rules admit the server its ClientHello asks for.
    Admitted,
    /// The rules refuse the server, or the stack does not read it, as this
    /// says.
    Refused(FlowRefusal),
}

impl Connection {
    /// The stack's answer to the client for `refusal`: a server Initial that
    /// closes the connection with a CONNECTION_CLOSE frame, whose crypto error
    /// carries the TLS alert a server answers such a ClientHello with
    /// ([`server_name::alert`]), and whose reason says why. It goes from the
    /// server's side as the first packet of its own, numbered 0.
    fn answer(&self, refusal: &FlowRefusal) -> Vec<u8> {
        let mut reason = server_name::refusal_text(refusal);
        if reason.len() > MAX_REASON {
            let mut cut = MAX_REASON;
            while !reason.is_char_boundary(cut) {
                cut -= 1;
            }
            reason.truncate(cut);
        }
        let mut payload = vec![CONNECTION_CLOSE];
        put_varint(
            &mut payload,
            CRYPTO_ERROR + u64::from(server_name::alert(refusal)),
        );
        put_varint(&mut payload, u64::from(CRYPTO));
        put_varint(&mut payload, reason.len() as u64);
        payload.extend_from_slice(reason.as_bytes());
        // A packet number of one byte, written as 0b00 in the first byte.
        let mut header = vec![LONG_HEADER | FIXED_BIT | self.version.initial() << 4];
        header.extend_from_slice(&self.version.word().to_be_bytes());
        for id in [&self.client, &self.original] {
            header.push(u8::try_from(id.len()).expect("a connection ID is 20 bytes at most"));
            header.extend_from_slice(id);
        }
        // No token.
        put_varint(&mut header, 0);
        put_varint(&mut header, (1 + payload.len() + TAG) as u64);
        header.push(0);
        Keys::initial(self.version, &self.original, Side::Server).seal(&header, 0, &payload)
    }
}

/// Writes `value` as a QUIC variable-length integer, in as few bytes as hold
/// it (RFC 9000, section 16).
fn put_varint(out: &mut Vec<u8>, value: u64) {
    let (length, tag): (usize, u8) = match value {
        0..0x40 => (1, 0x00),
        0x40..0x4000 => (2, 0x40),
        0x4000..0x4000_0000 => (4, 0x80),
        _ => (8, 0xc0),
    };
    let bytes = value.to_be_bytes();
    let at = out.len();
    out.extend_from_slice(&bytes[8 - length..]);
    out[at] |= tag;
}

/// A connection's CRYPTO stream at the Initial level, by offset: its
/// ClientHello, as far as it has arrived.
#[derive(Debug, Default)]
struct Hello {
    /// The stream's bytes from its first, a byte that has not arrived a zero.
    bytes: Vec<u8>,
    /// Which of `bytes` have arrived, a bit each.
    arrived: Vec<u64>,
    /// How many from the first have arrived with no gap among them.
    whole: usize,
}

impl Hello {
    /// Takes `data`, the stream's from `offset`. A byte that arrived before
    /// must agree with it. Where `reading`, one that had not is kept, within
    /// [`MAX_HEAD`] of the stream. Otherwise the ClientHello has been read, and
    /// a byte past what had arrived of it is passed over.
    fn take(&mut self, offset: u64, data: &[u8], reading: bool) -> Result<(), &'static str> {
        const PAST: &str = "its ClientHello is not whole within the first 16 KiB of its QUIC \
                            CRYPTO stream";
        let end = usize::try_from(offset)
            .ok()
            .and_then(|start| start.checked_add(data.len()));
        let Some(end) = end.filter(|&end| end <= MAX_HEAD) else {
            return if reading { Err(PAST) } else { Ok(()) };
        };
        let start = end - data.len();
        if reading && end > self.bytes.len() {
            self.bytes.resize(end, 0);
            self.arrived.resize(end.div_ceil(64), 0);
        }
        let end = end.min(self.bytes.len());
        for (at, &byte) in (start..end).zip(data) {
            if self.arrived(at) {
                if self.bytes[at] != byte {
                    return Err("two of its QUIC Initial packets disagree on a byte of its \
                                ClientHello");
                }
            } else if reading {
                self.bytes[at] = byte;
                self.arrived[at / 64] |= 1 << (at % 64);
            }
        }
        while self.whole < self.bytes.len() && self.arrived(self.whole) {
            self.whole += 1;
        }
        Ok(())
    }

    /// Whether the byte at `at` has arrived.
    fn arrived(&self, at: usize) -> bool {
        self.arrived[at / 64] & 1 << (at % 64) != 0
    }

    /// What the ClientHello asks for, `None` while it is unfinished.
    fn reading(&self) -> Option<Reading> {
        server_name::client_hello(&self.bytes[..self.whole])
    }
}

/// A packet at some point of a datagram, as far as its header says.
#[derive(Debug)]
enum Packet<'a> {
    /// An Initial of a version the stack reads.
    Initial(Initial<'a>),
    /// A packet of such a version of another type, this many bytes long, which
    /// the next packet follows.
    Other(usize),
    /// Nothing the stack reads from here on: a short header, which runs to the
    /// datagram's end, a long one of another version, which a server that does
    /// not speak it reads no further than, a Retry, which no client sends, a
    /// packet of another type whose length does not read, or the datagram's
    /// end.
    End,
}

/// An Initial packet's header, as far as it is in the clear.
#[derive(Debug)]
struct Initial<'a> {
    version: Version,
    /// The connection ID it is addressed to.
    destination: &'a [u8],
    /// The client's own.
    source: &'a [u8],
    /// Where its packet number begins.
    number_at: usize,
    /// Its whole length, from its first byte.
    length: usize,
}

/// The packet `bytes` begin, or why an Initial there does not read.
fn packet(bytes: &[u8]) -> Result<Packet<'_>, &'static str> {
    let Some(&first) = bytes.first() else {
        return Ok(Packet::End);
    };
    let Some(version) = bytes
        .get(1..5)
        .filter(|_| first & LONG_HEADER != 0)
        .and_then(|word| Version::of(u32::from_be_bytes([word[0], word[1], word[2], word[3]])))
    else {
        return Ok(Packet::End);
    };
    let kind = first >> 4 & 0x03;
    if kind == version.retry() {
        return Ok(Packet::End);
    }
    let is_initial = kind == version.initial();
    let mut cursor = Cursor(&bytes[5..]);
    let Some(fields) = long_header(&mut cursor, is_initial) else {
        return match is_initial {
            true => Err("its QUIC Initial packet's header does not read"),
            false => Ok(Packet::End),
        };
    };
    let number_at = bytes.len() - cursor.0.len();
    let Some(length) = number_at
        .checked_add(fields.length)
        .filter(|&length| length <= bytes.len())
    else {
        return match is_initial {
            true => Err("its QUIC Initial packet is longer than its datagram"),
            false => Ok(Packet::End),
        };
    };
    if !is_initial {
        return Ok(Packet::Other(length));
    }
    if length < number_at + SAMPLE_OFFSET + SAMPLE {
        return Err("its QUIC Initial packet is too short to carry its protection");
    }
    Ok(Packet::Initial(Initial {
        version,
        destination: fields.destination,
        source: fields.source,
        number_at,
        length,
    }))
}

/// The fields of a long header past its version.
struct LongHeader<'a> {
    destination: &'a [u8],
    source: &'a [u8],
    /// How many bytes the packet takes past them: its number and payload.
    length: usize,
}

/// Reads the fields of a long header past its version from `cursor`, an
/// Initial's token among them where `is_initial`, leaving `cursor` at its
/// packet number. `None` where they do not read.
fn long_header<'a>(cursor: &mut Cursor<'a>, is_initial: bool) -> Option<LongHeader<'a>> {
    let destination = cursor
        .vector8()
        .filter(|id| id.len() <= MAX_CONNECTION_ID)?;
    let source = cursor
        .vector8()
        .filter(|id| id.len() <= MAX_CONNECTION_ID)?;
    if is_initial {
        cursor.vector_varint()?;
    }
    let length = usize::try_from(cursor.varint()?).ok()?;
    Some(LongHeader {
        destination,
        source,
        length,
    })
}

/// The CRYPTO frames an Initial's `payload` carries, each its offset and its
/// data, or why the payload does not read: it holds no frame, a frame that
/// does not read, or one an Initial does not carry.
fn crypto_frames(payload: &[u8]) -> Result<Vec<(u64, &[u8])>, &'static str> {
    const MALFORMED: &str = "a frame of its QUIC Initial packet does not read";
    if payload.is_empty() {
        return Err("its QUIC Initial packet carries no frame");
    }
    let mut cursor = Cursor(payload);
    let mut crypto = Vec::new();
    while let Some(kind) = cursor.byte() {
        let read = match kind {
            PADDING | PING => Some(()),
            ACK | ACK_ECN => skip_ack(&mut cursor, kind == ACK_ECN),
            CRYPTO => (|| {
                let offset = cursor.varint()?;
                crypto.push((offset, cursor.vector_varint()?));
                Some(())
            })(),
            CONNECTION_CLOSE => (|| {
                cursor.varint()?;
                cursor.varint()?;
                cursor.vector_varint().map(drop)
            })(),
            _ => return Err("its QUIC Initial packet carries a frame no Initial carries"),
        };
        read.ok_or(MALFORMED)?;
    }
    Ok(crypto)
}

/// Reads past an ACK frame's fields from `cursor`, its ECN counts too where
/// `ecn` (RFC 9000, section 19.3).
fn skip_ack(cursor: &mut Cursor<'_>, ecn: bool) -> Option<()> {
    // The largest acknowledged, the delay, the count of ranges, the first.
    cursor.varint()?;
    cursor.varint()?;
    let ranges = cursor.varint()?;
    cursor.varint()?;
    // Each range is a gap and a length, of a byte each at least, so a count
    // past the bytes left fails at their end.
    for _ in 0..ranges {
        cursor.varint()?;
        cursor.varint()?;
    }
    if ecn {
        for _ in 0..3 {
            cursor.varint()?;
        }
    }
    Some(())
}

/// Reads `input` as the stack reads a held flow's datagrams: a ClientHello
/// whose body is `input` past its first two bytes, carried in CRYPTO frames of
/// the size the first gives, in Initial packets sealed as a client seals them,
/// coalesced into datagrams in the order the second byte gives. The reading
/// must be the one the TCP reader gives the same ClientHello, however it is
/// cut and ordered.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise(input: &[u8]) {
    let [size, order, body @ ..] = input else {
        return;
    };
    // Past twice the bound, a longer one reads as one just past it does, and
    // only takes longer to seal.
    if body.len() > 2 * MAX_HEAD {
        return;
    }
    let Ok(length) = u32::try_from(body.len()) else {
        return;
    };
    let mut handshake = vec![1];
    handshake.extend_from_slice(&length.to_be_bytes()[1..]);
    handshake.extend_from_slice(body);
    let expected = server_name::client_hello(&handshake);
    let datagrams = client::datagrams(&handshake, usize::from(*size).max(1), *order);
    let mut reader = QuicReader::new();
    let mut asked = None;
    let mut outcome = None;
    for datagram in &datagrams {
        let offered = reader.offer(
            datagram,
            |hosts| {
                asked = Some(hosts.to_vec());
                Ok(())
            },
            Instant::now(),
        );
        if let Offered::Refused { refusal, .. } = offered {
            outcome = Some(refusal);
            break;
        }
    }
    // Every datagram but the last, which finishes the ClientHello, is held.
    let held = &datagrams[..datagrams.len().saturating_sub(1)];
    let within = handshake.len() <= MAX_HEAD
        && held.len() <= HELD_DATAGRAMS
        && held.iter().map(Vec::len).sum::<usize>() <= HELD_BYTES;
    match expected {
        Some(Reading::Hello { host }) if within => {
            assert_eq!(asked, Some(host.into_iter().collect()), "{outcome:?}");
        }
        Some(Reading::Unreadable { reason, .. }) if within => {
            assert_eq!(asked, None);
            assert_eq!(
                outcome,
                Some(FlowRefusal::ServerNameUnreadable { reason }),
                "{handshake:?}"
            );
        }
        _ => assert_eq!(asked, None, "{outcome:?}"),
    }
}

/// What the fuzz target and the tests build a client's datagrams with.
#[cfg(any(test, fuzzing))]
pub(super) mod client {
    use super::protection::{Keys, Side};
    use super::{CRYPTO, LONG_HEADER, PADDING, Version, put_varint};

    /// The connection ID a client's first Initials name in the datagrams
    /// built here, RFC 9001's sample one.
    pub(in crate::netstack) const CONNECTION_ID: [u8; 8] =
        [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

    /// The CRYPTO data a datagram carries at most, so it is sent at the
    /// smallest size an Initial is.
    const PER_DATAGRAM: usize = 1100;

    /// A client Initial of `version` to `destination`, protected with the
    /// keys `keyed` derives, numbered `number`, carrying `frames`, padded so
    /// its datagram is 1,200 bytes. A client's first Initials are keyed by
    /// their own destination.
    pub(in crate::netstack) fn initial(
        version: Version,
        destination: &[u8],
        keyed: &[u8],
        number: u64,
        frames: &[u8],
    ) -> Vec<u8> {
        let mut header = vec![LONG_HEADER | 0x40 | version.initial() << 4 | 0b11];
        header.extend_from_slice(&version.word().to_be_bytes());
        header.push(u8::try_from(destination.len()).expect("a short connection ID"));
        header.extend_from_slice(destination);
        header.push(0);
        put_varint(&mut header, 0);
        let mut payload = frames.to_vec();
        // Four bytes of number, the tag, and the length's two bytes.
        let fixed = header.len() + 2 + 4 + 16;
        payload.resize(payload.len().max(1200usize.saturating_sub(fixed)), PADDING);
        // The length in two bytes, whatever it is.
        let length = u16::try_from(4 + payload.len() + 16).expect("a short packet");
        header.extend_from_slice(&(0x4000 | length).to_be_bytes());
        let number_bytes = u32::try_from(number).expect("a small number").to_be_bytes();
        header.extend_from_slice(&number_bytes);
        Keys::initial(version, keyed, Side::Client).seal(&header, number, &payload)
    }

    /// A CRYPTO frame carrying `data` at `offset`.
    pub(in crate::netstack) fn crypto(offset: usize, data: &[u8]) -> Vec<u8> {
        let mut frame = vec![CRYPTO];
        put_varint(&mut frame, offset as u64);
        put_varint(&mut frame, data.len() as u64);
        frame.extend_from_slice(data);
        frame
    }

    /// Datagrams carrying `handshake` in CRYPTO frames of `size` bytes, each
    /// datagram one Initial of version 1 with as many frames as it takes of
    /// [`PER_DATAGRAM`] bytes, the frames of each packet in reverse order where
    /// `order` is odd, and the datagrams rotated by `order` halved.
    pub(in crate::netstack) fn datagrams(handshake: &[u8], size: usize, order: u8) -> Vec<Vec<u8>> {
        let mut datagrams = Vec::new();
        for (number, piece) in handshake.chunks(PER_DATAGRAM).enumerate() {
            let base = number * PER_DATAGRAM;
            let mut frames: Vec<Vec<u8>> = piece
                .chunks(size)
                .enumerate()
                .map(|(index, data)| crypto(base + index * size, data))
                .collect();
            if order % 2 == 1 {
                frames.reverse();
            }
            let number = u64::try_from(number).expect("a small number");
            datagrams.push(initial(
                Version::V1,
                &CONNECTION_ID,
                &CONNECTION_ID,
                number,
                &frames.concat(),
            ));
        }
        if !datagrams.is_empty() {
            let turn = usize::from(order / 2) % datagrams.len();
            datagrams.rotate_left(turn);
        }
        datagrams
    }
}
