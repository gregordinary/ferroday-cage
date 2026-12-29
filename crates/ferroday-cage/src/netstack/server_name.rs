//! The server a TCP flow asks for: the server name a TLS ClientHello carries,
//! or the host an HTTP/1 request names.
//!
//! Under name rules the stack holds what the guest sends on a flow until it has
//! read the server it asks for ([`Hold`]). On an address that many sites share,
//! the name the client sends is what picks the site, so that name is held to
//! the rules as the name the guest resolved is. A [`HeadReader`] reads the bytes
//! the guest has sent so far, the stream from its start, as one of three things:
//!
//! - **TLS**: a handshake record, `0x16`, or an alert record, `0x15`, and then
//!   a major version below `0x10`, as a lenient server reads one
//!   ([`FIRST_RECORD_TLS`]). Handshake records of major version 3 are read
//!   until the ClientHello they carry is whole, and its server name extension
//!   is taken. Only the stream's first ClientHello is read: the second a client
//!   sends after a server's HelloRetryRequest is carried unread.
//! - **HTTP/1**: a request line that names an HTTP version, or one of two words
//!   without, as HTTP/0.9 writes one ([`is_request_line`]). The head is read to
//!   the empty line that ends it, and the host of the target, where it
//!   names one, and the `Host` header are taken. Whether bytes that open with a
//!   method are a request is judged as the most lenient server judges it, so
//!   those some server reads as one are not carried unread, but for the lines
//!   [`is_request_line`] names.
//! - **Anything else**, which the stack carries as it stands, but for a PROXY
//!   protocol header, which it refuses.
//!
//! A connection carries one HTTP/1 request after another, each of which may
//! name a host of its own. A reader of its own reads each later one's head
//! ([`HeadReader::of_request`]), and a head read says what follows it
//! ([`Follows`]): where the next one begins is the
//! [`held_stream`](super::held_stream) module's to find.
//!
//! The bytes come from the guest and are read in the caller's process, within
//! [`MAX_HEAD`] bytes of the stream or of a later head. Where a lenient reader
//! could take a different server from the bytes than the server does, this one
//! refuses them instead: a ClientHello naming more than one server or carrying
//! Encrypted Client Hello, an alert ahead of one, a record of another kind
//! inside one or of a version no client writes, a request line opened by
//! whitespace, spaced by anything but spaces and tabs, or holding a control
//! byte, a carriage return that ends no line, a header folded onto a further
//! line, two `Host` headers, a target with user information in it, a host
//! written as anything but a host name or an address, and a server name written
//! as an address. So it does where a server could take the body of a request,
//! or the protocol after it, for something else than the stack does; see
//! [`HttpHead`]. And so it does where a PROXY protocol header opens the stream,
//! which a server that takes one reads past ([`PROXY_HEADERS`]). The stack
//! answers those as it answers a server the rules refuse.
//!
//! A reading, once it is more than [`Reading::Incomplete`], does not change as
//! more of the stream arrives, so the stack decides a head once. Nor is a byte
//! of an unfinished one read twice: a guest can send a head one byte at a time,
//! and a reader that began again at each would take time that grows with the
//! square of the head's length.
//!
//! [`Hold`]: super::policy::Hold

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::dns;
use super::report::FlowRefusal;

/// The most bytes the stack reads for the server a ClientHello or a request
/// head asks for, from the stream's start, or from a later request's. A
/// ClientHello or a request head not whole within them is refused.
///
/// The clients measured send a ClientHello of 400 to 1,600 bytes, the largest
/// carrying a post-quantum key share, and a request head is commonly well
/// under a kilobyte. The bound is a quarter of the receive buffer the guest's
/// bytes wait in while they are read, and as many bytes as one TLS record's
/// fragment may hold ([`MAX_FRAGMENT`]). It counts the stream's bytes, the
/// records' headers among them, so a ClientHello that fills a record of the
/// longest fragment, five bytes more with its header, is refused. That is ten
/// times the longest a client measured sends.
pub(super) const MAX_HEAD: usize = 16 * 1024;

/// Written out as 16 KiB in the refusals below, in
/// `FlowRefusal::ServerNameUnreadable`'s documentation, and in the guide's
/// userspace-networking chapter. A record of the longest fragment, header and
/// all, is past it.
const _: () = assert!(MAX_HEAD == 16 * 1024 && RECORD_HEADER + MAX_FRAGMENT > MAX_HEAD);

/// The TLS record types the reader reads or writes (RFC 8446, section 5.1).
const RECORD_ALERT: u8 = 21;
const RECORD_HANDSHAKE: u8 = 22;

/// The types of a stream's first record that a server reads the stream as TLS
/// by: a handshake record, and an alert.
///
/// Before any version is agreed, Go's `crypto/tls` and rustls pass over an
/// alert of warning level, Go's server up to 16 in a row, and read the
/// ClientHello behind it. No client sends an alert ahead of its ClientHello,
/// so one is refused. A first record of any other type, a change of cipher
/// spec, application data or a heartbeat, is refused by Go's server, by rustls
/// and by OpenSSL's, and begins no TLS here.
const FIRST_RECORD_TLS: [u8; 2] = [RECORD_HANDSHAKE, RECORD_ALERT];

/// A TLS record's header: its type, its version, and its length.
const RECORD_HEADER: usize = 5;

/// The longest fragment one TLS record may carry (RFC 8446, section 5.1).
const MAX_FRAGMENT: usize = 1 << 14;

/// The handshake message a client opens with, and the length of a handshake
/// message's header: its type and a three-byte length (RFC 8446, section 4).
const CLIENT_HELLO: u8 = 1;
const HANDSHAKE_HEADER: usize = 4;

/// The server name extension, and the one kind of name it carries (RFC 6066,
/// section 3).
const EXTENSION_SERVER_NAME: u16 = 0;
const HOST_NAME: u8 = 0;

/// Whether an extension of type `kind` carries the ClientHello a server is to
/// read in encrypted form: Encrypted Client Hello's `0xfe0d` (RFC 9849), the
/// codepoints its drafts used, `0xfe08` to `0xfe0c` and `0xff02`, and
/// `0xffce`, which Encrypted SNI, its predecessor, used.
///
/// A server that holds the key serves the name inside, which the stack cannot
/// read, so the server name extension beside it says nothing of the site a
/// flow reaches. A client without a key commonly sends a GREASE extension of
/// the same type, random bytes of a real one's shape, which cannot be told
/// from a real one either.
fn encrypts_client_hello(kind: u16) -> bool {
    matches!(kind, 0xfe08..=0xfe0d | 0xff02 | 0xffce)
}

/// The alerts the stack answers refused first bytes with (RFC 8446, section
/// 6): fatal, and why.
const ALERT_FATAL: u8 = 2;
const ALERT_DECODE_ERROR: u8 = 50;
const ALERT_UNRECOGNIZED_NAME: u8 = 112;

/// The lowest major version of a first record that a server does not read as
/// TLS.
///
/// The record's version is not part of the handshake's transcript, so a
/// client may write any. Go's `crypto/tls` takes a first record as a TLS
/// handshake whatever its version below `0x1000`, and refuses one only at or
/// above it, as no TLS version will reach it.
const FIRST_MAJOR_NOT_TLS: u8 = 0x10;

/// The major version every TLS record a client writes carries.
const MAJOR_TLS: u8 = 3;

/// The protocol a stream's first bytes begin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Protocol {
    /// A TLS handshake.
    Tls,
    /// An HTTP/1 request.
    Http,
}

/// A server the first bytes ask for, as they write it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Host {
    /// A name, in the spelling of the [`dns`] module.
    Name(String),
    /// An address, which an HTTP host may be.
    Address(IpAddr),
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Name(name) => f.write_str(name),
            Host::Address(address) => write!(f, "{address}"),
        }
    }
}

/// A protocol an HTTP/1 request asks its connection to leave HTTP for, where
/// the host's answer grants it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Switch {
    /// A tunnel, which a `2xx` answer to a `CONNECT` opens.
    Tunnel,
    /// The WebSocket protocol, which a `101` answer begins.
    WebSocket,
}

/// How the body of an HTTP/1 message is framed (RFC 9112, section 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Body {
    /// So many bytes, none where the message has no body.
    Length(u64),
    /// Chunks, each with its size, and then trailers.
    Chunked,
}

/// What follows a request's head on its connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Follows {
    /// The request's body, and then the next request.
    Body(Body),
    /// What the host's answer makes it: the protocol the request asks for, or
    /// the next request.
    Answer(Switch),
    /// Nothing. The request is HTTP/0.9's, which the end of its connection
    /// ends.
    Nothing,
}

/// A whole HTTP/1 request head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Request {
    /// The servers it asks for: the target's host and then the `Host`
    /// header's, where the two differ, and none where it names none.
    pub(super) hosts: Vec<Host>,
    /// How many bytes it takes, from the first one read to the end of the
    /// empty line that ends it.
    pub(super) length: usize,
    /// What follows it.
    pub(super) follows: Follows,
}

/// What a stream's bytes ask for, as far as they have arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Reading {
    /// The bytes begin a ClientHello or a request head, or may yet, and do not
    /// finish it.
    Incomplete,
    /// The bytes begin neither, and the stack carries them as they stand.
    Other,
    /// A whole ClientHello.
    Hello {
        /// The server it names, if it names one.
        host: Option<Host>,
    },
    /// A whole request head.
    Request(Request),
    /// A ClientHello or a request head the stack does not read a server from.
    Unreadable {
        /// The protocol the bytes begin.
        protocol: Protocol,
        /// Why, as a clause.
        reason: &'static str,
    },
}

/// Reads a stream's first bytes, or a later request's head, for the server they
/// ask for, as they arrive.
///
/// Each read is handed the bytes from the same first one, as far as they have
/// arrived, and goes on from where the last left off. Only the first
/// [`MAX_HEAD`] of them are read.
#[derive(Debug)]
pub(super) struct HeadReader {
    /// The protocol being read, and how far into it. `None` before a stream's
    /// first byte, which says which of them it begins.
    protocol: Option<Head>,
    /// Whether the bytes are a stream's first, which a [PROXY protocol
    /// header](PROXY_HEADERS) may open.
    stream: bool,
    /// How many bytes the last read was handed and left unfinished.
    read: usize,
}

/// The head a [`HeadReader`] is in.
#[derive(Debug)]
enum Head {
    Tls(TlsHello),
    Http(HttpHead),
}

impl HeadReader {
    /// A reader at a stream's first byte, which may begin anything.
    pub(super) fn of_stream() -> HeadReader {
        HeadReader {
            protocol: None,
            stream: true,
            read: 0,
        }
    }

    /// A reader where nothing but an HTTP/1 request is looked for: a later one
    /// on its connection, say.
    pub(super) fn of_request() -> HeadReader {
        HeadReader {
            protocol: Some(Head::Http(HttpHead::default())),
            stream: false,
            read: 0,
        }
    }

    /// Reads on through `bytes`, the head's from its first one, as far as they
    /// have arrived. A reading other than [`Reading::Incomplete`] ends the
    /// reader's use.
    pub(super) fn read(&mut self, bytes: &[u8]) -> Reading {
        let bytes = &bytes[..bytes.len().min(MAX_HEAD)];
        // Nothing the last read did not find unfinished. They can be fewer,
        // where the buffer they wait in hands over its first piece alone.
        if bytes.len() <= self.read {
            return Reading::Incomplete;
        }
        if self.stream {
            match proxy_header(bytes) {
                Some(Reading::Incomplete) => {
                    self.read = bytes.len();
                    return Reading::Incomplete;
                }
                Some(reading) => return reading,
                None => {}
            }
        }
        let head = self.protocol.get_or_insert_with(|| match bytes {
            [first, ..] if FIRST_RECORD_TLS.contains(first) => Head::Tls(TlsHello::default()),
            _ => Head::Http(HttpHead::default()),
        });
        let (protocol, reading) = match head {
            Head::Tls(hello) => (Protocol::Tls, hello.read(bytes)),
            Head::Http(head) => (Protocol::Http, head.read(bytes)),
        };
        match reading {
            Reading::Incomplete if bytes.len() == MAX_HEAD => Reading::Unreadable {
                protocol,
                reason: "it is not whole within 16 KiB",
            },
            Reading::Incomplete => {
                self.read = bytes.len();
                Reading::Incomplete
            }
            reading => reading,
        }
    }
}

/// How a PROXY protocol header opens a stream: the three forms of version 1's
/// line, and version 2's binary signature.
///
/// A balancer in front of a server writes one ahead of what its client sent,
/// to tell the server who that client was. No client writes one, and a server
/// that takes one reads past it to the ClientHello or the request behind it,
/// which the stack would otherwise carry unread: version 1's line opens with a
/// word and a space but is no request line, and version 2's signature reaches
/// a NUL after two empty lines.
const PROXY_HEADERS: [&[u8]; 4] = [
    b"PROXY TCP4 ",
    b"PROXY TCP6 ",
    b"PROXY UNKNOWN",
    b"\r\n\r\n\0\r\nQUIT\n",
];

/// What a PROXY protocol header makes of a stream's first `bytes`: refused
/// where they open with one, unfinished where they may yet, and `None` where
/// they open with none.
fn proxy_header(bytes: &[u8]) -> Option<Reading> {
    if PROXY_HEADERS.iter().any(|header| bytes.starts_with(header)) {
        return Some(Reading::Unreadable {
            protocol: Protocol::Http,
            reason: "it opens with a PROXY protocol header, which no client sends, and behind \
                     which a server that takes one reads the server asked for",
        });
    }
    PROXY_HEADERS
        .iter()
        .any(|header| header.starts_with(bytes))
        .then_some(Reading::Incomplete)
}

/// Reads `bytes`, a stream's first, at once: what a [`HeadReader`] makes of
/// them however they arrive.
#[cfg(any(test, fuzzing))]
pub(super) fn read(bytes: &[u8]) -> Reading {
    HeadReader::of_stream().read(bytes)
}

/// The answer the stack gives the guest in place of the server's, for first
/// bytes in `protocol` that `refusal` refuses: a fatal TLS alert, or an HTTP
/// response whose body says why.
///
/// A server the rules refuse is answered as a server answers for a name it
/// does not serve: the alert `unrecognized_name`, or `403 Forbidden`. Bytes the
/// stack cannot read are answered as a server answers bytes it cannot parse:
/// `decode_error`, or `400 Bad Request`. The alert goes out before any key is
/// agreed, so it is in the clear, as a server's own would be there.
pub(super) fn answer(protocol: Protocol, refusal: &FlowRefusal) -> Vec<u8> {
    match protocol {
        Protocol::Tls => vec![RECORD_ALERT, 3, 3, 0, 2, ALERT_FATAL, alert(refusal)],
        Protocol::Http => {
            let status = match unread(refusal) {
                true => "400 Bad Request",
                false => "403 Forbidden",
            };
            let body = format!("{}\n", refusal_text(refusal));
            format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .into_bytes()
        }
    }
}

/// Whether `refusal` is of bytes the stack does not read, rather than of a
/// server the rules refuse.
fn unread(refusal: &FlowRefusal) -> bool {
    matches!(refusal, FlowRefusal::ServerNameUnreadable { .. })
}

/// The TLS alert the stack answers a ClientHello `refusal` refuses with, as a
/// server answers one: `decode_error` for one it cannot read, and
/// `unrecognized_name` for a server the rules refuse. A QUIC connection carries
/// it as a crypto error ([`quic`](super::quic)).
pub(super) fn alert(refusal: &FlowRefusal) -> u8 {
    match unread(refusal) {
        true => ALERT_DECODE_ERROR,
        false => ALERT_UNRECOGNIZED_NAME,
    }
}

/// What the stack's answer to refused first bytes says of the refusal, where
/// the protocol carries words: the body of an HTTP answer, and the reason of a
/// QUIC one.
pub(super) fn refusal_text(refusal: &FlowRefusal) -> String {
    format!("refused by the sandbox's network stack: {refusal}")
}

/// The bytes of a stream read in order, each read answering `None` where
/// fewer bytes remain than it takes: a ClientHello's here, and a QUIC packet's
/// in [`quic`](super::quic).
pub(super) struct Cursor<'a>(pub(super) &'a [u8]);

impl<'a> Cursor<'a> {
    /// The next `count` bytes.
    pub(super) fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(taken)
    }

    /// The next byte.
    pub(super) fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|taken| taken[0])
    }

    /// The next two bytes, as a number in network order.
    fn u16(&mut self) -> Option<u16> {
        self.take(2)
            .map(|taken| u16::from_be_bytes([taken[0], taken[1]]))
    }

    /// The next vector with a one-byte length (RFC 8446, section 3.4), as a
    /// QUIC long header writes a connection ID too.
    pub(super) fn vector8(&mut self) -> Option<&'a [u8]> {
        let length = self.byte()?;
        self.take(usize::from(length))
    }

    /// The next vector with a two-byte length.
    fn vector16(&mut self) -> Option<&'a [u8]> {
        let length = self.u16()?;
        self.take(usize::from(length))
    }

    /// The next QUIC variable-length integer (RFC 9000, section 16): the two
    /// high bits of its first byte give its length, one, two, four or eight
    /// bytes, and the rest its value in network order.
    pub(super) fn varint(&mut self) -> Option<u64> {
        let first = self.byte()?;
        let rest = self.take((1 << (first >> 6)) - 1)?;
        Some(rest.iter().fold(u64::from(first & 0x3f), |value, &byte| {
            value << 8 | u64::from(byte)
        }))
    }

    /// The next vector with a QUIC variable-length integer for its length.
    pub(super) fn vector_varint(&mut self) -> Option<&'a [u8]> {
        let length = usize::try_from(self.varint()?).ok()?;
        self.take(length)
    }

    /// Whether every byte has been read.
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The records of a ClientHello, as far as they have been read.
///
/// The records' fragments are joined until they hold the whole ClientHello,
/// which may span several records and need not start or end at a record's
/// boundary. Each record up to its end must be a handshake record of major
/// version 3, non-empty and no longer than TLS allows, since a strict server
/// refuses any other there. Records after the one that finishes the
/// ClientHello are not read.
///
/// A first record of a major version from 3 up to [`FIRST_MAJOR_NOT_TLS`] is
/// still TLS to a lenient server, which reads the server name from it, so it
/// is refused rather than carried unread. Only one at or above that bound is
/// not TLS. So is a first record that is an alert ([`FIRST_RECORD_TLS`]),
/// which a lenient server passes over to read the ClientHello behind it.
#[derive(Debug, Default)]
struct TlsHello {
    /// Where the next record starts.
    at: usize,
    /// The handshake bytes the records before it carry.
    handshake: Vec<u8>,
}

impl TlsHello {
    /// Reads on through `bytes`, which begin a record of a type in
    /// [`FIRST_RECORD_TLS`].
    fn read(&mut self, bytes: &[u8]) -> Reading {
        let unreadable = |reason| Reading::Unreadable {
            protocol: Protocol::Tls,
            reason,
        };
        loop {
            if let Some(reading) = client_hello(&self.handshake) {
                return reading;
            }
            let at = self.at;
            let header = &bytes[at..bytes.len().min(at + RECORD_HEADER)];
            match header {
                [] => return Reading::Incomplete,
                // A first byte that begins a record alone does not make a
                // stream TLS.
                [_, major, ..] if *major >= FIRST_MAJOR_NOT_TLS && at == 0 => {
                    return Reading::Other;
                }
                [_] if at == 0 => return Reading::Incomplete,
                [RECORD_ALERT, ..] if at == 0 => {
                    return unreadable(
                        "its first record is an alert, which no client sends ahead of its \
                         ClientHello",
                    );
                }
                [kind, ..] if *kind != RECORD_HANDSHAKE => {
                    return unreadable("a record of another kind interrupts its ClientHello");
                }
                [_, major, ..] if *major != MAJOR_TLS && at == 0 => {
                    return unreadable("its first record is of a version no client writes");
                }
                [_, major, ..] if *major != MAJOR_TLS => {
                    return unreadable("a record of another version interrupts its ClientHello");
                }
                _ if header.len() < RECORD_HEADER => return Reading::Incomplete,
                _ => {}
            }
            let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
            if length == 0 || length > MAX_FRAGMENT {
                return unreadable("a handshake record is empty or longer than TLS allows");
            }
            let start = at + RECORD_HEADER;
            let Some(fragment) = bytes.get(start..start + length) else {
                return Reading::Incomplete;
            };
            self.handshake.extend_from_slice(fragment);
            self.at = start + length;
        }
    }
}

/// What the handshake messages a client opens with ask for, `handshake` from
/// their first byte as far as they have arrived, or `None` while they do not
/// finish the first. That one must be a ClientHello no longer than [`MAX_HEAD`],
/// whose server name is read as [`server_name`] reads it.
///
/// TLS over TCP carries the messages in records, which a [`TlsHello`] joins,
/// and QUIC in the CRYPTO frames of a connection's Initial packets, which
/// [`quic`](super::quic) joins. Both read the ClientHello here.
pub(super) fn client_hello(handshake: &[u8]) -> Option<Reading> {
    let unreadable = |reason| {
        Some(Reading::Unreadable {
            protocol: Protocol::Tls,
            reason,
        })
    };
    let header = handshake.get(..HANDSHAKE_HEADER)?;
    if header[0] != CLIENT_HELLO {
        return unreadable("its first handshake message is not a ClientHello");
    }
    let length = u32::from_be_bytes([0, header[1], header[2], header[3]]);
    let length = usize::try_from(length).unwrap_or(usize::MAX);
    if length > MAX_HEAD {
        return unreadable("its ClientHello is longer than 16 KiB");
    }
    let hello = handshake.get(HANDSHAKE_HEADER..HANDSHAKE_HEADER + length)?;
    match server_name(hello) {
        Ok(host) => Some(Reading::Hello { host }),
        Err(reason) => unreadable(reason),
    }
}

/// The server a ClientHello's body names, `None` where it carries no server
/// name extension, or why it is not read.
///
/// The body must read to its end. Its server name extension must hold exactly
/// one name, a host name, as RFC 6066 has a client send. A list of several, or
/// of a kind other than a host name, is refused: servers differ on which of
/// several they take, and on whether they pass over a kind they do not know. So
/// is an address written as the name, which RFC 6066 forbids and no client
/// measured sends. Read as a name, it would be held to the name rules, where an
/// HTTP host that writes an address is held to the flow's own destination. A
/// ClientHello that [encrypts](encrypts_client_hello) the one its server reads
/// is refused, real or GREASE.
fn server_name(body: &[u8]) -> Result<Option<Host>, &'static str> {
    const MALFORMED: &str = "its ClientHello does not read to its end";
    const NOT_ONE: &str = "its server name extension does not hold exactly one host name";
    let mut hello = Cursor(body);
    // The legacy version and the random, then the session id, the cipher
    // suites and the compression methods.
    hello.take(2 + 32).ok_or(MALFORMED)?;
    let session = hello.vector8().ok_or(MALFORMED)?;
    let suites = hello.vector16().ok_or(MALFORMED)?;
    let compression = hello.vector8().ok_or(MALFORMED)?;
    if session.len() > 32 || suites.is_empty() || suites.len() % 2 != 0 || compression.is_empty() {
        return Err(MALFORMED);
    }
    // A ClientHello before TLS 1.2 may end here, without extensions.
    if hello.is_empty() {
        return Ok(None);
    }
    let mut extensions = Cursor(hello.vector16().ok_or(MALFORMED)?);
    if !hello.is_empty() {
        return Err(MALFORMED);
    }
    let mut named = None;
    while !extensions.is_empty() {
        let kind = extensions.u16().ok_or(MALFORMED)?;
        let data = extensions.vector16().ok_or(MALFORMED)?;
        if encrypts_client_hello(kind) {
            return Err("its ClientHello carries an Encrypted Client Hello extension");
        }
        if kind != EXTENSION_SERVER_NAME {
            continue;
        }
        if named.is_some() {
            return Err("its ClientHello carries two server name extensions");
        }
        let mut extension = Cursor(data);
        let mut list = Cursor(extension.vector16().ok_or(NOT_ONE)?);
        if !extension.is_empty() || list.byte() != Some(HOST_NAME) {
            return Err(NOT_ONE);
        }
        let name = list.vector16().ok_or(NOT_ONE)?;
        if !list.is_empty() {
            return Err(NOT_ONE);
        }
        let address = std::str::from_utf8(name)
            .ok()
            .map(|text| text.strip_suffix('.').unwrap_or(text))
            .is_some_and(|text| text.parse::<IpAddr>().is_ok());
        if address {
            return Err("its server name is an address, which RFC 6066 does not let a client send");
        }
        let name = dns::host_name_text(name).ok_or("its server name is not a host name")?;
        named = Some(Host::Name(name));
    }
    Ok(named)
}

/// Whether `byte` may stand in an HTTP token, as a method or a header's name
/// is (RFC 9110, section 5.6.2).
fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// Whether `byte` is a control byte other than a tab, which no request line or
/// header line holds.
fn is_control(byte: u8) -> bool {
    (byte < 0x20 && byte != b'\t') || byte == 0x7f
}

/// Whether `byte` separates the words of a request line the reader reads.
/// HTTP separates them with one space, and servers commonly take a run of
/// spaces and tabs.
fn is_separator(byte: u8) -> bool {
    byte == b' ' || byte == b'\t'
}

/// Whether some server may read `byte` as whitespace in a request line, before
/// its first word or between two.
///
/// RFC 9112 (section 3) lets a recipient take a vertical tab, a form feed and
/// a carriage return that ends no line as a space, beside the space and the
/// tab. A reader that splits the line on Unicode whitespace after decoding it
/// as Latin-1, as Python's `http.server` does, also takes the four information
/// separators, `0x1c` to `0x1f`, a next-line `0x85` and a no-break space
/// `0xa0`.
fn is_lenient_space(byte: u8) -> bool {
    matches!(
        byte,
        b' ' | b'\t' | 0x0b | 0x0c | b'\r' | 0x1c..=0x1f | 0x85 | 0xa0
    )
}

/// The words of a request line as a server splitting it on every byte of
/// [`is_lenient_space`] reads them.
fn lenient_words(line: &[u8]) -> Vec<&[u8]> {
    line.split(|&byte| is_lenient_space(byte))
        .filter(|word| !word.is_empty())
        .collect()
}

/// The version `word` names, where it names an HTTP version.
fn http_version(word: &[u8]) -> Option<&[u8]> {
    let (name, version) = word.split_at_checked(5)?;
    name.eq_ignore_ascii_case(b"HTTP/").then_some(version)
}

/// Whether `words` are a request line's in some server's reading:
///
/// - A word behind the first names an HTTP version. Perl's `HTTP::Daemon` and
///   gunicorn 20 read a line with more words behind it.
/// - The second is an absolute target, which is a host without a head.
/// - The line is two words, and the second is a path or the first is `GET`. It
///   is HTTP/0.9's, whose request has no head, and waitress reads one behind the
///   first and Python's `http.server` behind the second, with the `Host` header
///   in it.
///
/// Waitress reads a head behind any two words. A line of two, `EHLO` and a name
/// say, is the first of most protocols that speak in lines, so one that is
/// neither is no request here.
fn is_request_line(words: &[&[u8]]) -> bool {
    let [method, target, ..] = words else {
        return false;
    };
    let versioned = words[1..].iter().any(|word| http_version(word).is_some());
    versioned
        || absolute_authority(target).is_some()
        || (words.len() == 2 && (target.starts_with(b"/") || *method == b"GET"))
}

/// Where the reading of a message's head stands, which arrives in pieces and is
/// read by its lines: each time over the head's bytes from its first one, as far
/// as they have arrived, going on from where the last time left off.
#[derive(Debug, Default)]
pub(super) struct HeadLines {
    /// Where the line being read starts. The caller moves it past a line it has
    /// read.
    pub(super) at: usize,
    /// How far the bytes have been searched for that line's end.
    searched: usize,
}

impl HeadLines {
    /// The line of `bytes` that starts at [`at`](Self::at), without its line feed
    /// or a carriage return before it, and where the next line starts; `None`
    /// where no line feed has arrived. No byte is searched for one twice.
    pub(super) fn line<'a>(&mut self, bytes: &'a [u8]) -> Option<(&'a [u8], usize)> {
        let from = self.searched.max(self.at);
        let end = bytes[from..].iter().position(|&byte| byte == b'\n');
        let next = end.map(|end| from + end + 1);
        self.searched = next.unwrap_or(bytes.len());
        let line = &bytes[self.at..next? - 1];
        Some((line.strip_suffix(b"\r").unwrap_or(line), self.searched))
    }
}

/// Why a head that declares a body is refused where its lines end in a line
/// feed alone.
const FED_BODY: &str = "a line feed alone ends the lines of a head that declares a body";

/// An HTTP/1 request's head, as far as it has been read: bytes that do not begin
/// a handshake record.
///
/// Whether the bytes are a request at all is judged as the most lenient server
/// judges it, since that is the server the bytes may reach. Empty lines and
/// [lenient whitespace](is_lenient_space) before the request line are passed
/// over. The bytes are no request where they do not begin with a token and
/// lenient whitespace, or where the request line is not one in any server's
/// reading: its words, split on lenient whitespace, are no
/// [request line's](is_request_line), and the same holds of the line cut at a
/// carriage return that ends no line, where a server ending lines there would
/// cut it.
///
/// A request in some server's reading is then read as a strict server reads
/// it, and refused where the two readings could part: whitespace before it,
/// words spaced by anything but spaces and tabs, a control byte, or a carriage
/// return that ends no line. A request line that names an HTTP version must be
/// three words, the last of them version 1's; an HTTP/2 connection without TLS
/// sends one of version 2, whose host is in compressed headers the stack does
/// not read. One that names none must be two words, and has no head: what a
/// server would read as one is bytes behind the request, where none belong
/// ([`Follows::Nothing`]).
///
/// Two kinds of bytes are decided before a line ends, so that a protocol that
/// writes no line feed is carried on rather than held to the deadline:
///
/// - Bytes with anything but a token and lenient whitespace where a method
///   would be, a NUL among them, as most binary protocols begin. A server that
///   takes any word as a method, as Python's `wsgiref` does, reads a request
///   this reader does not from a line whose first word is no token.
/// - The whole first packet of [git's protocol](opens_git), which opens with a
///   token and a space and holds NULs. Such a server reads a request from that
///   packet and a head after it.
///
/// Past the method a NUL decides nothing: `http.server` and `wsgiref` take one
/// as part of a word, and route by the `Host` header after it. So a protocol
/// that opens with a token and whitespace and writes no line feed, git's apart,
/// is held until one arrives, and is refused at the deadline or where the bytes
/// the stack reads run out.
///
/// What follows a head is read from it as a strict server reads it, and a head
/// two servers could read differently is refused:
///
/// - A body is framed by one `Content-Length`, a plain number, or by one
///   `Transfer-Encoding` of `chunked` alone under HTTP/1.1; see [`Framing`].
/// - A body is declared only under a method that [carries](carries_content)
///   one, since a server may answer another without reading it and take the
///   body for its next request.
/// - A head's lines all end in a carriage return and a line feed, or all in a
///   line feed alone, and in the first where it declares a body. A server that
///   ends a line only there, as gunicorn 20 does, takes a line that ends in a
///   line feed alone for a part of the one it stands in. Behind a line that ends
///   for both, that makes a `Host` header's value of the line after it, and at a
///   head's end it makes the body a part of the head. A head all in line feeds
///   is a part of its own request line there, and with no body behind it, what
///   follows is a head the stack reads too.
/// - The one protocol a request may ask to upgrade its connection to is
///   WebSocket, with `GET`, since the stack reads no server from any other. An
///   `h2c` connection, say, names a host in each request's compressed headers.
#[derive(Debug, Default)]
struct HttpHead {
    /// The line being read: the request's, past what stands before it, and then
    /// each header's in turn.
    lines: HeadLines,
    /// How many bytes from its start the request line's method has, as far as it is
    /// read.
    method: usize,
    /// Whether whitespace comes before the request line.
    spaced: bool,
    /// The request line, once it has ended.
    request: Option<RequestLine>,
    /// The value of the `Host` header, and of the `Upgrade` header.
    host: Option<Vec<u8>>,
    upgrade: Option<Vec<u8>>,
    /// The headers that frame the request's body.
    framing: Framing,
}

/// A request line of version 1, in its words.
#[derive(Debug)]
struct RequestLine {
    method: Vec<u8>,
    target: Vec<u8>,
    /// The version's minor digit.
    minor: u8,
    /// Whether the line ends in a carriage return and a line feed.
    crlf: bool,
}

impl HttpHead {
    /// Reads on through `bytes`, the stream's or the head's from its start.
    fn read(&mut self, bytes: &[u8]) -> Reading {
        let request = match self.request.take() {
            Some(request) => request,
            None => match self.request_line(bytes) {
                Ok(request) => request,
                Err(reading) => return reading,
            },
        };
        match self.headers(bytes, &request) {
            Ok(Some(request)) => Reading::Request(request),
            Ok(None) => {
                self.request = Some(request);
                Reading::Incomplete
            }
            Err(reason) => Reading::Unreadable {
                protocol: Protocol::Http,
                reason,
            },
        }
    }

    /// Reads the request line, and where it is one of version 1 moves past it.
    /// Otherwise answers the reading the bytes have: unfinished, no request, a
    /// request without a head, or why it is refused.
    fn request_line(&mut self, bytes: &[u8]) -> Result<RequestLine, Reading> {
        let unreadable = |reason| {
            Err(Reading::Unreadable {
                protocol: Protocol::Http,
                reason,
            })
        };
        loop {
            match &bytes[self.lines.at..] {
                [b'\n', ..] => self.lines.at += 1,
                [b'\r', b'\n', ..] => self.lines.at += 2,
                [] | [b'\r'] => return Err(Reading::Incomplete),
                [byte, ..] if is_lenient_space(*byte) => {
                    self.spaced = true;
                    self.lines.at += 1;
                }
                _ => break,
            }
        }
        let at = self.lines.at;
        self.method += bytes[at + self.method..]
            .iter()
            .take_while(|&&byte| is_token_byte(byte))
            .count();
        // No length bounds the method but the bytes the stack reads: Go's server
        // takes a method of any length and routes by its `Host`.
        if self.method == 0 {
            return Err(Reading::Other);
        }
        match bytes.get(at + self.method) {
            None => return Err(Reading::Incomplete),
            Some(&byte) if !is_lenient_space(byte) => return Err(Reading::Other),
            Some(_) => {}
        }
        if at == 0 && opens_git(bytes) {
            return Err(Reading::Other);
        }
        let Some((line, head)) = self.lines.line(bytes) else {
            return Err(Reading::Incomplete);
        };
        let words = lenient_words(line);
        let cut_at_return = line
            .iter()
            .position(|&byte| byte == b'\r')
            .is_some_and(|cut| is_request_line(&lenient_words(&line[..cut])));
        if !is_request_line(&words) && !cut_at_return {
            return Err(Reading::Other);
        }
        if line.contains(&b'\r') {
            return unreadable("a carriage return in its request line ends no line");
        }
        if self.spaced {
            return unreadable("whitespace comes before its request line");
        }
        // A target written in raw UTF-8, which a client percent-encodes, can
        // hold one of these, and a server decoding the line as Latin-1 splits
        // the target there.
        if line
            .iter()
            .any(|&byte| !byte.is_ascii() && is_lenient_space(byte))
        {
            return unreadable(
                "its request line holds a byte outside ASCII that a server may read as a space",
            );
        }
        if line
            .iter()
            .any(|&byte| is_lenient_space(byte) && !is_separator(byte))
        {
            return unreadable("its request line spaces its words with more than spaces and tabs");
        }
        if line.iter().any(|&byte| is_control(byte)) {
            return unreadable("its request line holds a control byte");
        }
        // The line is now words between spaces and tabs, which every server
        // splits as the lenient reading did.
        let version = match words[..] {
            [_, _, version] => http_version(version),
            // HTTP/0.9: a method and a target, and no head.
            [method, target] if http_version(target).is_none() => {
                return match target_host(method, target) {
                    Ok(host) => Err(Reading::Request(Request {
                        hosts: host.into_iter().collect(),
                        length: head,
                        follows: Follows::Nothing,
                    })),
                    Err(reason) => unreadable(reason),
                };
            }
            _ => None,
        };
        let Some(version) = version else {
            return unreadable("its request line is not a method, a target and a version");
        };
        match version {
            [b'1', b'.', minor] if minor.is_ascii_digit() => {
                let request = RequestLine {
                    method: words[0].to_vec(),
                    target: words[1].to_vec(),
                    minor: *minor,
                    crlf: bytes[..head].ends_with(b"\r\n"),
                };
                self.lines.at = head;
                Ok(request)
            }
            [b'2', ..] => unreadable(
                "it opens HTTP/2 without TLS, whose host is in compressed headers the stack does \
                 not read",
            ),
            _ => unreadable("its HTTP version is not 1"),
        }
    }

    /// Reads the lines of the head past `request`, its request line, to the
    /// empty line that ends it, for the servers it asks for and what follows it.
    /// Answers `None` where the head has not ended, and why where it is refused.
    fn headers(
        &mut self,
        bytes: &[u8],
        request: &RequestLine,
    ) -> Result<Option<Request>, &'static str> {
        loop {
            let start = self.lines.at;
            let Some((line, next)) = self.lines.line(bytes) else {
                return Ok(None);
            };
            if bytes[start..next].ends_with(b"\r\n") != request.crlf {
                return Err("a line feed alone ends some of its lines, and not others");
            }
            self.lines.at = next;
            if line.is_empty() {
                break;
            }
            let (name, value) = header(line)?;
            if name.eq_ignore_ascii_case(b"host") {
                if self.host.replace(value.to_vec()).is_some() {
                    return Err("it carries more than one Host header");
                }
            } else if name.eq_ignore_ascii_case(b"upgrade") {
                if self.upgrade.replace(value.to_vec()).is_some() {
                    return Err("it carries more than one Upgrade header");
                }
            } else {
                self.framing.take(name, value)?;
            }
        }
        let RequestLine {
            method,
            target,
            minor,
            crlf,
        } = request;
        let body = self.framing.body()?.unwrap_or(Body::Length(0));
        if body != Body::Length(0) {
            if body == Body::Chunked && *minor != b'1' {
                return Err("it sends a chunked body under a version other than HTTP/1.1");
            }
            if !carries_content(method) {
                return Err(
                    "it declares a body under a method a server may answer without reading one",
                );
            }
            if !crlf {
                return Err(FED_BODY);
            }
        }
        let connect = method.eq_ignore_ascii_case(b"CONNECT");
        let follows = match &self.upgrade {
            None if connect => Follows::Answer(Switch::Tunnel),
            None => Follows::Body(body),
            Some(value) if value.eq_ignore_ascii_case(b"h2c") => {
                return Err(
                    "it asks to upgrade to h2c, HTTP/2 without TLS, whose host is in compressed \
                     headers the stack does not read",
                );
            }
            Some(value) if !value.eq_ignore_ascii_case(b"websocket") => {
                return Err("it asks to upgrade to a protocol other than WebSocket");
            }
            Some(_) if method != b"GET" => {
                return Err("it asks to upgrade to WebSocket with a method other than GET");
            }
            Some(_) => Follows::Answer(Switch::WebSocket),
        };
        let mut hosts = Vec::from_iter(target_host(method, target)?);
        if let Some(value) = self.host.as_deref().filter(|value| !value.is_empty()) {
            let host = authority_host(value)
                .ok_or("its Host header names neither a host name nor an address")?;
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
        Ok(Some(Request {
            hosts,
            length: self.lines.at,
            follows,
        }))
    }
}

/// Whether `bytes` begin with the whole packet a client of git's own protocol
/// opens with: four hexadecimal digits counting the packet's bytes, their own
/// included, a service, a space, a path, and a NUL, after which the host and
/// the version the client asks for may follow, each ended by a NUL too. The
/// packet holds no line feed, so no server has read a line of it.
fn opens_git(bytes: &[u8]) -> bool {
    const SERVICES: [&[u8]; 3] = [
        b"git-upload-pack ",
        b"git-receive-pack ",
        b"git-upload-archive ",
    ];
    let length = bytes
        .get(..4)
        .and_then(|digits| crate::number::digits_in(digits, 16));
    let Some(packet) = length.and_then(|length| bytes.get(4..length)) else {
        return false;
    };
    let path = SERVICES
        .iter()
        .find_map(|service| packet.strip_prefix(*service));
    path.is_some_and(|path| path.starts_with(b"/"))
        && packet.ends_with(b"\0")
        && !packet.contains(&b'\n')
}

/// The name and the value of `line`, a header's line, or why it is not read as
/// one: it holds a control byte or a carriage return, continues the header
/// before it, or is not a name, a colon and a value.
pub(super) fn header(line: &[u8]) -> Result<(&[u8], &[u8]), &'static str> {
    if line.contains(&b'\r') {
        return Err("a carriage return in its head ends no line");
    }
    if line.iter().any(|&byte| is_control(byte)) {
        return Err("a header holds a control byte");
    }
    if line.first().copied().is_some_and(is_separator) {
        return Err("a header is folded onto a further line");
    }
    let name = line.split(|&byte| byte == b':').next().unwrap_or_default();
    if name.len() == line.len() || name.is_empty() || !name.iter().all(|&b| is_token_byte(b)) {
        return Err("a header line is not a name, a colon and a value");
    }
    Ok((name, line[name.len() + 1..].trim_ascii()))
}

/// Whether `method` is one whose request may carry a body: those defined to
/// carry content, in their own spelling.
///
/// A server that answers a request without reading the body it declares, and
/// keeps its connection, takes the body for the next request, whose host the
/// stack has not read. Python's `http.server` leaves the body to the method's
/// handler, and one written for `GET`, `HEAD`, `DELETE` or `OPTIONS` seldom
/// reads one, so a body under those, or under a method this does not know, is
/// refused. Under the methods here a handler that answers early, before it
/// reads the body, leaves the same gap, which a stack that carries bodies
/// cannot close.
fn carries_content(method: &[u8]) -> bool {
    METHODS_WITH_CONTENT.contains(&method)
}

/// The methods [`carries_content`] admits a body under: HTTP's own, and
/// WebDAV's and its extensions' whose request may carry one.
const METHODS_WITH_CONTENT: [&[u8]; 25] = [
    b"POST",
    b"PUT",
    b"PATCH",
    b"QUERY",
    // WebDAV (RFC 4918).
    b"PROPFIND",
    b"PROPPATCH",
    b"MKCOL",
    b"LOCK",
    // Versioning (RFC 3253): a body is required under the first four, and
    // allowed under the rest.
    b"REPORT",
    b"MERGE",
    b"UPDATE",
    b"LABEL",
    b"CHECKOUT",
    b"CHECKIN",
    b"VERSION-CONTROL",
    b"MKWORKSPACE",
    b"MKACTIVITY",
    b"BASELINE-CONTROL",
    // Ordered collections (RFC 3648), access control (RFC 3744), calendars
    // (RFC 4791), search (RFC 5323) and bindings (RFC 5842).
    b"ORDERPATCH",
    b"ACL",
    b"MKCALENDAR",
    b"SEARCH",
    b"BIND",
    b"REBIND",
    b"UNBIND",
];

/// The headers that frame an HTTP/1 message's body, as far as they have been
/// read.
///
/// This is a second reading of them beside `provision::http`'s, which reads
/// what a mirror answers the caller's own client, and takes what a sender may
/// write that changes nothing for that client. Here the sender may choose each
/// byte for a server to read otherwise than the stack does, so what two servers
/// could read differently is refused. The network stack also builds without the
/// provisioners.
#[derive(Debug, Default)]
pub(super) struct Framing {
    length: Option<u64>,
    chunked: bool,
}

impl Framing {
    /// Takes the header `name` with `value`, where it frames the body, or says
    /// why two readers could frame the body differently by it: a second
    /// `Content-Length` or one that is not a [plain number](content_length), a
    /// transfer coding other than one `chunked`, or either name written with an
    /// underscore, which a server that hands its application variables, as
    /// uWSGI does, reads as the header itself.
    pub(super) fn take(&mut self, name: &[u8], value: &[u8]) -> Result<(), &'static str> {
        let named = |header: &[u8]| {
            name.len() == header.len()
                && name.iter().zip(header).all(|(&byte, &letter)| {
                    byte.to_ascii_lowercase() == letter || (byte == b'_' && letter == b'-')
                })
        };
        let (length, coding) = (named(b"content-length"), named(b"transfer-encoding"));
        if (length || coding) && name.contains(&b'_') {
            return Err("a header writes Content-Length or Transfer-Encoding with an underscore");
        }
        if length {
            let value = content_length(value)?;
            if self.length.replace(value).is_some() {
                return Err("it carries more than one Content-Length header");
            }
        }
        if coding {
            if self.chunked || !value.eq_ignore_ascii_case(b"chunked") {
                return Err("its Transfer-Encoding is not chunked alone");
            }
            self.chunked = true;
        }
        Ok(())
    }

    /// How the headers taken frame the body, `None` where none of them does.
    pub(super) fn body(&self) -> Result<Option<Body>, &'static str> {
        match (self.length, self.chunked) {
            (Some(_), true) => {
                Err("it carries both a Content-Length and a Transfer-Encoding header")
            }
            (Some(length), false) => Ok(Some(Body::Length(length))),
            (None, true) => Ok(Some(Body::Chunked)),
            (None, false) => Ok(None),
        }
    }
}

/// The number a `Content-Length` of `value` gives, or why it is not read as
/// one: decimal digits alone, with no zero before them, since a reader may take
/// one as octal's, and no more than a signed 64-bit number holds, past which a
/// reader may take another number.
///
/// HTTP lets a sender write zeros before the digits (RFC 9110, section 8.6),
/// which this refuses for that reader, and no client measured writes one.
fn content_length(value: &[u8]) -> Result<u64, &'static str> {
    if !crate::number::is_digits(value) {
        return Err("its Content-Length is not a plain number");
    }
    if value.len() > 1 && value.starts_with(b"0") {
        return Err("its Content-Length writes a zero before its digits");
    }
    crate::number::digits::<i64>(value)
        .and_then(|length| u64::try_from(length).ok())
        .ok_or("its Content-Length is more than a signed 64-bit number holds")
}

/// The server a request's `target` names, for a request of `method`: the host
/// of a `CONNECT` target's authority, or of an absolute target's, and none for
/// a path or `*`.
fn target_host(method: &[u8], target: &[u8]) -> Result<Option<Host>, &'static str> {
    const NO_HOST: &str = "its request target names neither a host name nor an address";
    if method.eq_ignore_ascii_case(b"CONNECT") {
        return authority_host(target).map(Some).ok_or(NO_HOST);
    }
    match target {
        [b'/', ..] | b"*" => Ok(None),
        _ => match absolute_authority(target) {
            Some(authority) => authority_host(authority).map(Some).ok_or(NO_HOST),
            None => Err("its request target is neither a path, an absolute URI nor `*`"),
        },
    }
}

/// The authority of `target`, where it is an absolute URI: a scheme, `://`,
/// and the authority, which runs to the path, the query or the fragment.
fn absolute_authority(target: &[u8]) -> Option<&[u8]> {
    let separator = target.windows(3).position(|window| window == b"://")?;
    let scheme = &target[..separator];
    let first = *scheme.first()?;
    let schemed = first.is_ascii_alphabetic()
        && scheme
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte));
    if !schemed {
        return None;
    }
    let rest = &target[separator + 3..];
    let end = rest
        .iter()
        .position(|byte| b"/?#".contains(byte))
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

/// The host an authority names, with any port left off: an IPv6 address in
/// brackets, an IPv4 address, or a host name; `None` for anything else, user
/// information and an empty host among it.
///
/// User information, `user@`, is refused rather than passed over: HTTP forbids
/// a sender to write it, and readers differ on which `@` ends it.
fn authority_host(authority: &[u8]) -> Option<Host> {
    if authority.contains(&b'@') {
        return None;
    }
    let (host, port) = match authority.strip_prefix(b"[") {
        Some(bracketed) => {
            let close = bracketed.iter().position(|&byte| byte == b']')?;
            let address: Ipv6Addr = std::str::from_utf8(&bracketed[..close])
                .ok()?
                .parse()
                .ok()?;
            let port = match &bracketed[close + 1..] {
                [] => &[][..],
                [b':', port @ ..] => port,
                _ => return None,
            };
            (Host::Address(IpAddr::V6(address)), port)
        }
        None => {
            let (host, port) = match authority.iter().rposition(|&byte| byte == b':') {
                Some(colon) => (&authority[..colon], &authority[colon + 1..]),
                None => (authority, &[][..]),
            };
            let address = std::str::from_utf8(host).ok()?.parse::<Ipv4Addr>();
            let host = match address {
                Ok(address) => Host::Address(IpAddr::V4(address)),
                Err(_) => Host::Name(dns::host_name_text(host)?),
            };
            (host, port)
        }
    };
    is_port(port).then_some(host)
}

/// Whether `port` is an authority's port: decimal digits, or nothing, as a URI
/// may write an authority's port (RFC 3986, section 3.2.3).
fn is_port(port: &[u8]) -> bool {
    port.is_empty() || crate::number::is_digits(port)
}

/// Runs the reader over `bytes`, for a fuzz target: it may not panic, a name
/// it gives is a host name's text, bytes a lenient server may read as a TLS
/// handshake are never carried unread, a reading of a shorter prefix is
/// unfinished or the same, and each answer has the shape its protocol gives
/// one.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise(bytes: &[u8]) {
    let whole = read(bytes);
    if whole == Reading::Other {
        let read_bytes = &bytes[..bytes.len().min(MAX_HEAD)];
        assert!(
            !a_server_may_read_a_client_hello(read_bytes),
            "{} is carried unread",
            read_bytes.escape_ascii()
        );
    }
    let hosts = match &whole {
        Reading::Hello { host } => host.as_slice(),
        Reading::Request(request) => {
            assert!(bytes[..request.length].ends_with(b"\n"), "{request:?}");
            &request.hosts
        }
        Reading::Incomplete | Reading::Other | Reading::Unreadable { .. } => &[],
    };
    for host in hosts {
        if let Host::Name(name) = host {
            assert!(dns::host_name_flaw(name).is_none(), "{name:?}");
            assert_eq!(*name, name.to_ascii_lowercase());
        }
    }
    // One reader that is handed each of them in turn reads what a reader of its
    // own does.
    let mut reader = HeadReader::of_stream();
    for cut in [
        0,
        bytes.len() / 2,
        bytes.len().saturating_sub(1),
        bytes.len(),
    ] {
        let part = reader.read(&bytes[..cut]);
        assert_eq!(part, read(&bytes[..cut]), "at {cut} bytes");
        if part != Reading::Incomplete {
            assert_eq!(part, whole, "at {cut} bytes");
            break;
        }
    }
    let refusals = [
        FlowRefusal::ServerNameNotAllowed {
            name: "example.com".to_string(),
        },
        FlowRefusal::ServerNameUnreadable { reason: "a reason" },
    ];
    for refusal in &refusals {
        assert_eq!(answer(Protocol::Tls, refusal).len(), 7);
        let response = answer(Protocol::Http, refusal);
        assert!(response.starts_with(b"HTTP/1.1 4"));
        assert!(response.ends_with(b"\n"));
    }
}

/// Runs the reader over `body` as a ClientHello's, in one record and in
/// records of the size `input`'s first byte gives, for a fuzz target: both
/// read as [`exercise`] requires, and as each other where both fit the bytes
/// the stack reads.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise_client_hello(input: &[u8]) {
    let Some((&size, body)) = input.split_first() else {
        return;
    };
    let Ok(length) = u32::try_from(body.len()) else {
        return;
    };
    let mut message = vec![CLIENT_HELLO];
    message.extend_from_slice(&length.to_be_bytes()[1..]);
    message.extend_from_slice(body);
    let whole = records(&message, MAX_FRAGMENT);
    let split = records(&message, usize::from(size).max(1));
    exercise(&whole);
    exercise(&split);
    if split.len() <= MAX_HEAD {
        assert_eq!(read(&whole), read(&split));
    }
}

/// Runs the reader over `bytes` as a request head, for a fuzz target: they
/// read as [`exercise`] requires, bytes some server may read as a request are
/// never carried unread, and where they hold no carriage return, they read as
/// the same bytes with each line feed after one, unless they declare a body,
/// which is then refused, or the carriage returns make them the start of a
/// PROXY protocol header.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise_http_head(bytes: &[u8]) {
    exercise(bytes);
    let read_bytes = &bytes[..bytes.len().min(MAX_HEAD)];
    if read(read_bytes) == Reading::Other {
        assert!(
            !a_server_may_read_a_request(read_bytes),
            "{} is carried unread",
            read_bytes.escape_ascii()
        );
    }
    if !bytes
        .first()
        .is_some_and(|first| FIRST_RECORD_TLS.contains(first))
        && !bytes.contains(&b'\r')
        && bytes.len() < MAX_HEAD / 2
    {
        let mut crlf = Vec::with_capacity(bytes.len() * 2);
        for &byte in bytes {
            if byte == b'\n' {
                crlf.push(b'\r');
            }
            crlf.push(byte);
        }
        match (read(bytes), read(&crlf)) {
            (Reading::Request(fed), Reading::Request(returned)) => {
                assert_eq!(fed.hosts, returned.hosts);
                assert_eq!(fed.follows, returned.follows);
                let lines = bytes[..fed.length].iter().filter(|&&b| b == b'\n').count();
                assert_eq!(fed.length + lines, returned.length);
            }
            (Reading::Unreadable { reason, .. }, returned) if reason == FED_BODY => {
                // The same head is refused for something past the body it
                // declares, or is read.
                match returned {
                    Reading::Request(Request { follows, .. }) => assert!(
                        matches!(follows, Follows::Body(body) if body != Body::Length(0)),
                        "{follows:?}"
                    ),
                    returned => assert!(
                        matches!(returned, Reading::Unreadable { .. }),
                        "{returned:?}"
                    ),
                }
            }
            // The carriage returns make the bytes the start of a PROXY protocol
            // signature, which the stack waits to read the rest of.
            (Reading::Other, Reading::Incomplete) if proxy_header(&crlf).is_some() => {}
            (fed, returned) => assert_eq!(fed, returned),
        }
    }
}

/// Whether some server may read `bytes` as an HTTP request, stated apart from
/// [`HttpHead`]'s walk so a fuzz target can hold one to the other: after any
/// line feeds and lenient whitespace, a method token and lenient whitespace,
/// on a first line whose words are a request line's, whole or cut at a carriage
/// return. The first line must have ended, since a server reads no request
/// before it does, and a server that reads one from bytes git's protocol opens
/// with is the reader's one exception.
#[cfg(any(test, fuzzing))]
fn a_server_may_read_a_request(bytes: &[u8]) -> bool {
    let Some(start) = bytes
        .iter()
        .position(|&byte| byte != b'\n' && !is_lenient_space(byte))
    else {
        return false;
    };
    let rest = &bytes[start..];
    let Some(end) = rest.iter().position(|&byte| byte == b'\n') else {
        return false;
    };
    let line = &rest[..end];
    let method = line.iter().take_while(|&&byte| is_token_byte(byte)).count();
    let spaced = line.get(method).is_some_and(|&byte| is_lenient_space(byte));
    if method == 0 || !spaced || opens_git(bytes) {
        return false;
    }
    line.split(|&byte| byte == b'\r')
        .next()
        .into_iter()
        .chain([line])
        .any(|part| is_request_line(&lenient_words(part)))
}

/// Whether some server may read `bytes` as the start of a TLS handshake, stated
/// apart from [`TlsHello`]'s walk so a fuzz target can hold one to the other:
/// Go's `crypto/tls` reads a first record as one where its type is a
/// handshake's or an alert's and its version is below `0x1000`, and reads the
/// ClientHello behind an alert of warning level.
#[cfg(any(test, fuzzing))]
fn a_server_may_read_a_client_hello(bytes: &[u8]) -> bool {
    matches!(bytes, [RECORD_HANDSHAKE | RECORD_ALERT, major, ..] if *major < FIRST_MAJOR_NOT_TLS)
}

/// `message` in handshake records of at most `size` bytes each.
#[cfg(any(test, fuzzing))]
fn records(message: &[u8], size: usize) -> Vec<u8> {
    let mut records = Vec::new();
    for fragment in message.chunks(size.min(MAX_FRAGMENT)) {
        let length = u16::try_from(fragment.len()).expect("a fragment fits a record");
        records.extend_from_slice(&[RECORD_HANDSHAKE, 3, 1]);
        records.extend_from_slice(&length.to_be_bytes());
        records.extend_from_slice(fragment);
    }
    records
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ClientHellos six clients sent, each naming `example.com`, as the
    /// fixtures' README describes them.
    const FIXTURES: [(&str, &[u8]); 6] = [
        (
            "git",
            include_bytes!("../../tests/fixtures/client-hello/git-2.43-gnutls-3.8.bin"),
        ),
        (
            "curl",
            include_bytes!("../../tests/fixtures/client-hello/curl-8.5-openssl-3.0.bin"),
        ),
        (
            "python",
            include_bytes!("../../tests/fixtures/client-hello/python-3.12-openssl-3.0.bin"),
        ),
        (
            "go",
            include_bytes!("../../tests/fixtures/client-hello/go-1.27.bin"),
        ),
        (
            "openssl",
            include_bytes!("../../tests/fixtures/client-hello/openssl-3.6.4.bin"),
        ),
        (
            "node",
            include_bytes!("../../tests/fixtures/client-hello/node-24.18.bin"),
        ),
    ];

    fn host(text: &str) -> Host {
        match text.parse() {
            Ok(address) => Host::Address(address),
            Err(_) => Host::Name(text.to_string()),
        }
    }

    /// The reading of a ClientHello that names `server`, or no server.
    fn hello_to(server: Option<&str>) -> Reading {
        Reading::Hello {
            host: server.map(host),
        }
    }

    /// The reading of a request head of `length` bytes that asks for `hosts`
    /// and that `follows` follows.
    fn asks(hosts: &[&str], length: usize, follows: Follows) -> Reading {
        Reading::Request(Request {
            hosts: hosts.iter().map(|text| host(text)).collect(),
            length,
            follows,
        })
    }

    /// What follows a request without a body.
    const NEXT: Follows = Follows::Body(Body::Length(0));

    fn unreadable(protocol: Protocol, reason: &'static str) -> Reading {
        Reading::Unreadable { protocol, reason }
    }

    /// Asserts that every prefix of `bytes` reads as unfinished or as `bytes`
    /// whole does, which is what lets the stack decide a flow once, and that one
    /// reader handed each prefix in turn reads what a reader of its own does.
    fn settles_once(bytes: &[u8]) {
        let whole = read(bytes);
        let mut reader = Some(HeadReader::of_stream());
        for cut in 0..=bytes.len() {
            let part = read(&bytes[..cut]);
            assert!(
                part == Reading::Incomplete || part == whole,
                "{part:?} at {cut} of {:?}, then {whole:?}",
                bytes.escape_ascii().to_string()
            );
            if let Some(reader) = &mut reader {
                let on = reader.read(&bytes[..cut]);
                assert_eq!(on, part, "read on to {cut} of {}", bytes.escape_ascii());
            }
            if part != Reading::Incomplete {
                reader = None;
            }
        }
    }

    #[test]
    fn each_clients_hello_asks_for_its_server_name() {
        for (client, hello) in FIXTURES {
            assert_eq!(read(hello), hello_to(Some("example.com")), "{client}");
            // Read as it arrives: unfinished until its last byte.
            for cut in 0..hello.len() {
                assert_eq!(
                    read(&hello[..cut]),
                    Reading::Incomplete,
                    "{client} at {cut}"
                );
            }
            // What follows the ClientHello is not read.
            let mut more = hello.to_vec();
            more.extend_from_slice(&[0x17, 3, 3, 0, 1, 0]);
            assert_eq!(read(&more), read(hello), "{client}");
        }
    }

    #[test]
    fn a_hello_in_a_record_of_a_version_go_still_reads_is_refused() {
        // Go's server reads the server name from curl's ClientHello with its
        // record's version rewritten to 0x0200, since the version is outside
        // the handshake's transcript, so the stack does not carry it unread.
        let mut rewritten = FIXTURES[1].1.to_vec();
        rewritten[1..3].copy_from_slice(&[2, 0]);
        assert_eq!(
            read(&rewritten),
            unreadable(
                Protocol::Tls,
                "its first record is of a version no client writes"
            )
        );
        settles_once(&rewritten);
    }

    #[test]
    fn a_hello_behind_an_alert_is_refused() {
        // Go's server and rustls pass over a warning alert ahead of the
        // ClientHello and read the server name behind it, so the stack does
        // not carry the stream unread. Go's passes over one of any version
        // below 0x1000, and no client sends one at all.
        let (_, hello) = FIXTURES[1];
        let refused = unreadable(
            Protocol::Tls,
            "its first record is an alert, which no client sends ahead of its ClientHello",
        );
        for alert in [
            &[RECORD_ALERT, 3, 1, 0, 2, 1, 90][..],
            &[
                RECORD_ALERT,
                3,
                3,
                0,
                2,
                1,
                112,
                RECORD_ALERT,
                3,
                3,
                0,
                2,
                1,
                90,
            ],
            &[RECORD_ALERT, 3, 3, 0, 2, ALERT_FATAL, ALERT_DECODE_ERROR],
            &[RECORD_ALERT, 0, 0, 0, 2, 1, 0],
        ] {
            let bytes = [alert, hello].concat();
            assert_eq!(read(&bytes), refused, "{}", alert.escape_ascii());
            settles_once(&bytes);
        }
        // As with a handshake record, a first byte of 0x15 alone does not make
        // the stream TLS, and a major version a server takes for TLS's does.
        assert_eq!(read(&[RECORD_ALERT]), Reading::Incomplete);
        for major in 0..=u8::MAX {
            let reading = read(&[RECORD_ALERT, major]);
            match a_server_may_read_a_client_hello(&[RECORD_ALERT, major]) {
                true => assert_eq!(reading, refused, "major {major}"),
                false => assert_eq!(reading, Reading::Other, "major {major}"),
            }
        }
        // Go's server, rustls and OpenSSL's refuse a first record of any other
        // type, a change of cipher spec, application data or a heartbeat.
        for kind in [20, 23, 24] {
            let bytes = [&[kind, 3, 3, 0, 1, 1][..], hello].concat();
            assert_eq!(read(&bytes), Reading::Other, "type {kind}");
        }
    }

    #[test]
    fn a_hello_reads_the_same_in_records_of_any_size() {
        for (client, hello) in FIXTURES {
            // The fixtures are each one record; their handshake message is the
            // record's fragment.
            let message = &hello[RECORD_HEADER..];
            for size in [1, 3, 4, 5, 100, 1000] {
                let split = records(message, size);
                assert_eq!(
                    read(&split),
                    hello_to(Some("example.com")),
                    "{client} in records of {size}"
                );
            }
            settles_once(&records(message, 7));
        }
    }

    /// A ClientHello's body: version, random, a session id, one cipher suite,
    /// null compression, and `extensions`, each its type and data, where
    /// there are any.
    fn hello_body(extensions: Option<&[(u16, Vec<u8>)]>) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0x5a; 32]);
        body.extend_from_slice(&[32]);
        body.extend_from_slice(&[0xa5; 32]);
        body.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0]);
        if let Some(extensions) = extensions {
            let mut block = Vec::new();
            for (kind, data) in extensions {
                block.extend_from_slice(&kind.to_be_bytes());
                block.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
                block.extend_from_slice(data);
            }
            body.extend_from_slice(&u16::try_from(block.len()).unwrap().to_be_bytes());
            body.extend_from_slice(&block);
        }
        body
    }

    /// `body` as a ClientHello in one record.
    fn hello(body: &[u8]) -> Vec<u8> {
        let mut message = vec![CLIENT_HELLO];
        message.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
        message.extend_from_slice(body);
        records(&message, MAX_FRAGMENT)
    }

    /// A server name extension's data holding `entries`, each a kind and a
    /// name.
    fn server_names(entries: &[(u8, &[u8])]) -> Vec<u8> {
        let mut list = Vec::new();
        for (kind, name) in entries {
            list.push(*kind);
            list.extend_from_slice(&u16::try_from(name.len()).unwrap().to_be_bytes());
            list.extend_from_slice(name);
        }
        let mut data = u16::try_from(list.len()).unwrap().to_be_bytes().to_vec();
        data.extend_from_slice(&list);
        data
    }

    #[test]
    fn a_hello_without_a_server_name_asks_for_none() {
        // Without extensions, as before TLS 1.2, and with some but none the
        // server name's.
        assert_eq!(read(&hello(&hello_body(None))), hello_to(None));
        let alpn = (16, b"\x00\x09\x08http/1.1".to_vec());
        assert_eq!(read(&hello(&hello_body(Some(&[alpn])))), hello_to(None));
        // The name is lowered, and its trailing dot dropped.
        let named = (0, server_names(&[(HOST_NAME, b"WWW.Example.COM.")]));
        assert_eq!(
            read(&hello(&hello_body(Some(&[named])))),
            hello_to(Some("www.example.com"))
        );
    }

    #[test]
    fn a_hello_a_server_could_read_otherwise_is_refused() {
        let named = |entries: &[(u8, &[u8])]| (0, server_names(entries));
        let one = named(&[(HOST_NAME, b"example.com")]);
        for (extensions, reason) in [
            (
                vec![one.clone(), named(&[(HOST_NAME, b"other.example")])],
                "its ClientHello carries two server name extensions",
            ),
            (
                vec![named(&[
                    (HOST_NAME, b"example.com"),
                    (HOST_NAME, b"other.example"),
                ])],
                "its server name extension does not hold exactly one host name",
            ),
            (
                vec![named(&[(1, b"x"), (HOST_NAME, b"other.example")])],
                "its server name extension does not hold exactly one host name",
            ),
            (
                vec![(0, Vec::new())],
                "its server name extension does not hold exactly one host name",
            ),
            (
                vec![named(&[(HOST_NAME, b"other.example\0.example.com")])],
                "its server name is not a host name",
            ),
            (
                vec![named(&[(HOST_NAME, b"")])],
                "its server name is not a host name",
            ),
            (
                vec![named(&[(HOST_NAME, b"192.0.2.7")])],
                "its server name is an address, which RFC 6066 does not let a client send",
            ),
            (
                vec![named(&[(HOST_NAME, b"192.0.2.7.")])],
                "its server name is an address, which RFC 6066 does not let a client send",
            ),
            (
                vec![named(&[(HOST_NAME, b"2001:db8::7")])],
                "its server name is an address, which RFC 6066 does not let a client send",
            ),
        ] {
            assert_eq!(
                read(&hello(&hello_body(Some(&extensions)))),
                unreadable(Protocol::Tls, reason),
                "{extensions:?}"
            );
        }
        // Bytes past the extensions, or an extension running past them.
        let mut trailing = hello_body(Some(&[one]));
        trailing.push(0);
        let mut short = hello_body(None);
        short.extend_from_slice(&[0, 9, 0, 0, 0, 20]);
        for body in [trailing, short, vec![3, 3]] {
            assert_eq!(
                read(&hello(&body)),
                unreadable(Protocol::Tls, "its ClientHello does not read to its end")
            );
        }
    }

    #[test]
    fn a_hello_carrying_encrypted_client_hello_is_refused() {
        // An outer ClientHello naming an admitted server, beside an Encrypted
        // Client Hello extension: its type, a cipher suite, a config id, an
        // encapsulated key and a payload, which is all a GREASE one holds too.
        let named = (0, server_names(&[(HOST_NAME, b"example.com")]));
        let mut ech = vec![0, 0, 1, 0, 1, 0x2a, 0, 32];
        ech.extend_from_slice(&[0x11; 32]);
        ech.extend_from_slice(&[0, 64]);
        ech.extend_from_slice(&[0x22; 64]);
        let refused = unreadable(
            Protocol::Tls,
            "its ClientHello carries an Encrypted Client Hello extension",
        );
        for kind in [0xfe0d, 0xfe08, 0xfe0b, 0xff02, 0xffce] {
            for extensions in [
                vec![named.clone(), (kind, ech.clone())],
                vec![(kind, ech.clone()), named.clone()],
                vec![(kind, Vec::new())],
            ] {
                let bytes = hello(&hello_body(Some(&extensions)));
                assert_eq!(read(&bytes), refused, "{kind:#06x}");
                settles_once(&bytes);
            }
        }
        // The types around them are read past as any other extension is.
        for kind in [0xfe07, 0xfe0e, 0xff01, 0xffcd] {
            let extensions = [named.clone(), (kind, ech.clone())];
            assert_eq!(
                read(&hello(&hello_body(Some(&extensions)))),
                hello_to(Some("example.com")),
                "{kind:#06x}"
            );
        }
    }

    #[test]
    fn records_around_a_hello_are_held_to_tls() {
        let message = &FIXTURES[1].1[RECORD_HEADER..];
        let split = records(message, 100);
        // Another kind of record, or another version, before the hello is
        // whole.
        let mut interrupted = split[..105].to_vec();
        interrupted.extend_from_slice(&[RECORD_ALERT, 3, 3, 0, 2, 1, 0]);
        assert_eq!(
            read(&interrupted),
            unreadable(
                Protocol::Tls,
                "a record of another kind interrupts its ClientHello"
            )
        );
        let mut versioned = split.clone();
        versioned[106] = 2;
        assert_eq!(
            read(&versioned),
            unreadable(
                Protocol::Tls,
                "a record of another version interrupts its ClientHello"
            )
        );
        // An empty record, one longer than TLS allows, a first message other
        // than a ClientHello, and one longer than the stack reads.
        let too_long = u16::try_from(MAX_FRAGMENT + 1).unwrap().to_be_bytes();
        for (bytes, reason) in [
            (
                vec![RECORD_HANDSHAKE, 3, 1, 0, 0],
                "a handshake record is empty or longer than TLS allows",
            ),
            (
                vec![RECORD_HANDSHAKE, 3, 1, too_long[0], too_long[1]],
                "a handshake record is empty or longer than TLS allows",
            ),
            (
                records(&[2, 0, 0, 0], 4),
                "its first handshake message is not a ClientHello",
            ),
            (
                records(&[CLIENT_HELLO, 0, 0x40, 1], 4),
                "its ClientHello is longer than 16 KiB",
            ),
        ] {
            assert_eq!(read(&bytes), unreadable(Protocol::Tls, reason));
        }
        // A first byte of 0x16 alone does not make the stream TLS, and a major
        // version a server takes for TLS's does.
        assert_eq!(read(&[RECORD_HANDSHAKE]), Reading::Incomplete);
        for major in 0..=u8::MAX {
            let reading = read(&[RECORD_HANDSHAKE, major, 0]);
            match major {
                MAJOR_TLS => assert_eq!(reading, Reading::Incomplete),
                _ if a_server_may_read_a_client_hello(&[RECORD_HANDSHAKE, major]) => assert_eq!(
                    reading,
                    unreadable(
                        Protocol::Tls,
                        "its first record is of a version no client writes"
                    ),
                    "major {major}"
                ),
                _ => assert_eq!(reading, Reading::Other, "major {major}"),
            }
        }
        settles_once(&interrupted);
    }

    /// A ClientHello's body of `length` bytes naming `example.com`, filled
    /// out by a padding extension (RFC 7685).
    fn padded_body(length: usize) -> Vec<u8> {
        let named = (0, server_names(&[(HOST_NAME, b"example.com")]));
        let base = hello_body(Some(&[named.clone(), (21, Vec::new())])).len();
        let body = hello_body(Some(&[named, (21, vec![0; length - base])]));
        assert_eq!(body.len(), length);
        body
    }

    #[test]
    fn a_hello_not_whole_within_16_kib_of_the_stream_is_refused() {
        let message = |length: usize| {
            let body = padded_body(length);
            let mut message = vec![CLIENT_HELLO];
            message.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
            message.extend_from_slice(&body);
            message
        };
        let refused = unreadable(Protocol::Tls, "it is not whole within 16 KiB");
        // In one record, the most of a body the bound holds is read, and a
        // byte more is refused, though TLS allows the record.
        let most = MAX_HEAD - RECORD_HEADER - HANDSHAKE_HEADER;
        let fits = records(&message(most), MAX_FRAGMENT);
        assert_eq!(fits.len(), MAX_HEAD);
        assert_eq!(read(&fits), hello_to(Some("example.com")));
        let over = records(&message(most + 1), MAX_FRAGMENT);
        assert!(over.len() - RECORD_HEADER <= MAX_FRAGMENT);
        assert_eq!(read(&over), refused);
        // A ClientHello well within the bound, whose records' headers carry
        // the stream past it, is refused where it reaches the bound, and read
        // in records that keep it within.
        let split = records(&message(14_000), 7);
        assert!(message(14_000).len() < MAX_HEAD && split.len() > MAX_HEAD);
        let mut reader = HeadReader::of_stream();
        for cut in (1_000..MAX_HEAD).step_by(1_000) {
            assert_eq!(reader.read(&split[..cut]), Reading::Incomplete, "at {cut}");
        }
        assert_eq!(reader.read(&split), refused);
        assert_eq!(read(&split[..MAX_HEAD]), refused);
        assert_eq!(read(&split[..MAX_HEAD - 1]), Reading::Incomplete);
        assert_eq!(
            read(&records(&message(14_000), 1_000)),
            hello_to(Some("example.com"))
        );
    }

    #[test]
    fn a_stream_a_proxy_protocol_header_opens_is_refused() {
        // A server that takes the header reads past it to the request or the
        // ClientHello behind it, which the stack would carry unread.
        let request = b"GET / HTTP/1.1\r\nHost: denied.example\r\n\r\n";
        let refused = unreadable(
            Protocol::Http,
            "it opens with a PROXY protocol header, which no client sends, and behind which a \
             server that takes one reads the server asked for",
        );
        for header in [
            &b"PROXY TCP4 192.0.2.1 198.51.100.7 40000 443\r\n"[..],
            b"PROXY TCP6 2001:db8::1 2001:db8::2 40000 443\r\n",
            b"PROXY UNKNOWN\r\n",
            b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c\xc0\x00\x02\x01\xc6\x33\x64\x07\x9c\x40\x01\xbb",
        ] {
            for behind in [&request[..], FIXTURES[0].1] {
                let bytes = [header, behind].concat();
                assert_eq!(read(&bytes), refused, "{}", bytes.escape_ascii());
                settles_once(&bytes);
            }
        }
        // A request whose method is the word, and empty lines before one, are
        // read as they were.
        let proxy_method = b"PROXY / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert_eq!(
            read(proxy_method),
            asks(&["example.com"], proxy_method.len(), NEXT)
        );
        let spaced = b"\r\n\r\nGET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert_eq!(read(spaced), asks(&["example.com"], spaced.len(), NEXT));
        settles_once(spaced);
    }

    #[test]
    fn line_feeds_alone_open_no_proxy_protocol_signature() {
        // Version 2's signature is binary: the empty lines it opens with are
        // carriage returns and line feeds, and the same bytes without the
        // carriage returns begin nothing the stack reads.
        assert_eq!(read(b"\n\n\0"), Reading::Other);
        assert_eq!(read(b"\r\n\r\n\0"), Reading::Incomplete);
        // The fuzz target holds the two forms of a head to one reading, and
        // allows for this one.
        let signature = b"\n\n\0\nQUIT\n";
        for end in 0..=signature.len() {
            exercise_http_head(&signature[..end]);
        }
    }

    #[test]
    fn a_request_asks_for_its_host() {
        for (request, hosts) in [
            (
                &b"GET / HTTP/1.1\r\nHost: Example.COM\r\n\r\n"[..],
                &["example.com"][..],
            ),
            (
                b"GET / HTTP/1.1\r\nhost:example.com:8080 \r\n\r\n",
                &["example.com"],
            ),
            (
                b"GET / HTTP/1.1\r\nHost: 192.0.2.7:80\r\n\r\n",
                &["192.0.2.7"],
            ),
            (
                b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n",
                &["2001:db8::1"],
            ),
            // No host at all, or an empty one.
            (b"GET / HTTP/1.0\r\n\r\n", &[]),
            (b"OPTIONS * HTTP/1.1\r\nHost:\r\n\r\n", &[]),
            // An absolute target's host, beside the header's where they differ.
            (
                b"GET http://a.example/x HTTP/1.1\r\nHost: b.example\r\n\r\n",
                &["a.example", "b.example"],
            ),
            (
                b"GET https://a.example:443?q HTTP/1.1\r\nHost: a.example\r\n\r\n",
                &["a.example"],
            ),
            (b"CONNECT a.example:443 HTTP/1.1\r\n\r\n", &["a.example"]),
            // Empty lines before the request, bare line feeds, and the head's
            // other headers.
            (
                b"\r\n\nPOST /form HTTP/1.1\nUser-Agent: x\nHost: a.example\n\nbody",
                &["a.example"],
            ),
            // HTTP/0.9: a method and a target, without a head.
            (b"GET http://a.example/\r\n", &["a.example"]),
            (b"GET /\r\n", &[]),
            (b"POST /form\r\n", &[]),
            // A packet of git's protocol, but for the line feeds in it.
            (
                b"0039git-upload-pack /p HTTP/1.1\nHost: b.example\n\n\0aaaaaa\0",
                &["b.example"],
            ),
        ] {
            let Reading::Request(read) = read(request) else {
                panic!("{} is no request", request.escape_ascii());
            };
            let hosts: Vec<Host> = hosts.iter().map(|text| host(text)).collect();
            assert_eq!(read.hosts, hosts, "{}", request.escape_ascii());
            settles_once(request);
        }
    }

    #[test]
    fn an_authoritys_port_is_digits_or_nothing() {
        // RFC 3986 writes a port as any number of digits, none among them, and
        // bounds none.
        for (authority, named) in [
            (&b"a.example:8080"[..], Some("a.example")),
            (b"a.example:", Some("a.example")),
            (b"a.example:0080", Some("a.example")),
            (b"a.example:99999999999", Some("a.example")),
            (b"192.0.2.7:", Some("192.0.2.7")),
            (b"[2001:db8::1]:", Some("2001:db8::1")),
            (b"[2001:db8::1]:443", Some("2001:db8::1")),
            (b"a.example:+80", None),
            (b"a.example:-80", None),
            (b"a.example:8a", None),
            (b"a.example: 80", None),
            (b"192.0.2.7:+80", None),
            (b"[2001:db8::1]:+443", None),
        ] {
            assert_eq!(
                authority_host(authority),
                named.map(host),
                "{}",
                authority.escape_ascii()
            );
        }
    }

    #[test]
    fn a_request_says_what_follows_it() {
        for (head, follows) in [
            (&b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n"[..], NEXT),
            (b"\r\nGET / HTTP/1.0\r\n\r\n", NEXT),
            (b"POST / HTTP/1.1\r\n\r\n", NEXT),
            (b"DELETE / HTTP/1.1\r\nContent-Length: 0\r\n\r\n", NEXT),
            (
                b"POST / HTTP/1.1\r\ncontent-length:\t12 \r\n\r\n",
                Follows::Body(Body::Length(12)),
            ),
            (
                b"PROPFIND / HTTP/1.0\r\nContent-Length: 9223372036854775807\r\n\r\n",
                Follows::Body(Body::Length(9_223_372_036_854_775_807)),
            ),
            (
                b"PUT /x HTTP/1.1\r\nExpect: 100-continue\r\nTransfer-Encoding: Chunked\r\n\r\n",
                Follows::Body(Body::Chunked),
            ),
            (
                b"CONNECT a.example:443 HTTP/1.1\r\nHost: a.example\r\n\r\n",
                Follows::Answer(Switch::Tunnel),
            ),
            (
                b"GET /chat HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: WebSocket\r\n\r\n",
                Follows::Answer(Switch::WebSocket),
            ),
            (b"GET http://a.example/\r\n", Follows::Nothing),
            (b"GET /\r\n", Follows::Nothing),
        ] {
            let whole = read(head);
            let Reading::Request(request) = &whole else {
                panic!("{} is no request: {whole:?}", head.escape_ascii());
            };
            assert_eq!(request.follows, follows, "{}", head.escape_ascii());
            assert_eq!(request.length, head.len(), "{}", head.escape_ascii());
            // What follows the head is none of it.
            let mut more = head.to_vec();
            more.extend_from_slice(b"GET / HTTP/1.1\r\nHost: b.example\r\n\r\n");
            assert_eq!(read(&more), whole, "{}", head.escape_ascii());
            settles_once(&more);
        }
    }

    #[test]
    fn a_body_is_read_under_each_method_that_carries_one() {
        // HTTP's own, and WebDAV's and its extensions'. Subversion commits
        // over plain HTTP with MKACTIVITY, CHECKOUT and MERGE, each carrying
        // a body.
        for method in [
            "POST",
            "PUT",
            "PATCH",
            "QUERY",
            "PROPFIND",
            "PROPPATCH",
            "MKCOL",
            "LOCK",
            "REPORT",
            "MERGE",
            "UPDATE",
            "LABEL",
            "CHECKOUT",
            "CHECKIN",
            "VERSION-CONTROL",
            "MKWORKSPACE",
            "MKACTIVITY",
            "BASELINE-CONTROL",
            "ORDERPATCH",
            "ACL",
            "MKCALENDAR",
            "SEARCH",
            "BIND",
            "REBIND",
            "UNBIND",
        ] {
            for (framing, body) in [
                ("Content-Length: 10", Body::Length(10)),
                ("Transfer-Encoding: chunked", Body::Chunked),
            ] {
                let head = format!("{method} /x HTTP/1.1\r\nHost: a.example\r\n{framing}\r\n\r\n");
                assert_eq!(
                    read(head.as_bytes()),
                    asks(&["a.example"], head.len(), Follows::Body(body)),
                    "{head}"
                );
            }
        }
    }

    #[test]
    fn a_request_framed_in_two_ways_is_refused() {
        let refused = |head: &[u8], reason| {
            assert_eq!(
                read(head),
                unreadable(Protocol::Http, reason),
                "{}",
                head.escape_ascii()
            );
            settles_once(head);
        };
        for (headers, reason) in [
            (
                "Content-Length: 5\r\nTransfer-Encoding: chunked",
                "it carries both a Content-Length and a Transfer-Encoding header",
            ),
            (
                "Content-Length: 5\r\nContent-Length: 5",
                "it carries more than one Content-Length header",
            ),
            (
                "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
                "its Transfer-Encoding is not chunked alone",
            ),
        ] {
            refused(
                format!("POST / HTTP/1.1\r\n{headers}\r\n\r\n").as_bytes(),
                reason,
            );
        }
        for (length, reason) in [
            ("", "its Content-Length is not a plain number"),
            ("+5", "its Content-Length is not a plain number"),
            ("-5", "its Content-Length is not a plain number"),
            ("5, 5", "its Content-Length is not a plain number"),
            ("5,5", "its Content-Length is not a plain number"),
            ("0x5", "its Content-Length is not a plain number"),
            ("5 5", "its Content-Length is not a plain number"),
            ("5a", "its Content-Length is not a plain number"),
            ("\u{a0}5", "its Content-Length is not a plain number"),
            ("05", "its Content-Length writes a zero before its digits"),
            ("00", "its Content-Length writes a zero before its digits"),
            (
                "9223372036854775808",
                "its Content-Length is more than a signed 64-bit number holds",
            ),
            (
                "18446744073709551621",
                "its Content-Length is more than a signed 64-bit number holds",
            ),
        ] {
            refused(
                format!("POST / HTTP/1.1\r\nContent-Length: {length}\r\n\r\n").as_bytes(),
                reason,
            );
        }
        for coding in [
            "",
            "identity",
            "gzip, chunked",
            "chunked, chunked",
            ",chunked",
            "xchunked",
        ] {
            refused(
                format!("POST / HTTP/1.1\r\nTransfer-Encoding: {coding}\r\n\r\n").as_bytes(),
                "its Transfer-Encoding is not chunked alone",
            );
        }
        for name in ["Content_Length", "content_length", "Transfer_Encoding"] {
            refused(
                format!("POST / HTTP/1.1\r\n{name}: 5\r\n\r\n").as_bytes(),
                "a header writes Content-Length or Transfer-Encoding with an underscore",
            );
        }
        for version in ["1.0", "1.2"] {
            refused(
                format!("POST / HTTP/{version}\r\nTransfer-Encoding: chunked\r\n\r\n").as_bytes(),
                "it sends a chunked body under a version other than HTTP/1.1",
            );
        }
        // A method whose server may answer without reading the body it
        // declares, one spelled as no server's is, and one unheard of.
        for method in [
            "GET", "HEAD", "DELETE", "OPTIONS", "TRACE", "CONNECT", "post", "PURGE",
        ] {
            for framing in ["Content-Length: 5", "Transfer-Encoding: chunked"] {
                refused(
                    format!("{method} a.example:80 HTTP/1.1\r\n{framing}\r\n\r\n").as_bytes(),
                    "it declares a body under a method a server may answer without reading one",
                );
            }
        }
        for body in ["Content-Length: 5", "Transfer-Encoding: chunked"] {
            refused(format!("POST / HTTP/1.1\n{body}\n\n").as_bytes(), FED_BODY);
        }
        // Each reads as another head to a server that ends a line only at a
        // carriage return and a line feed: the second header of the first is
        // a part of the value of its Host header there.
        for head in [
            &b"GET / HTTP/1.1\r\nHost:\nb.example: x\r\n\r\n"[..],
            b"GET / HTTP/1.1\nHost: a.example\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.example\n\n",
            b"GET / HTTP/1.1\r\nHost: a.example\r\n\n",
            b"GET / HTTP/1.1\n\r\n",
        ] {
            refused(
                head,
                "a line feed alone ends some of its lines, and not others",
            );
        }
    }

    #[test]
    fn a_request_for_another_protocol_than_websocket_is_refused() {
        const OTHER: &str = "it asks to upgrade to a protocol other than WebSocket";
        for (head, reason) in [
            (
                "GET / HTTP/1.1\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n\
                 HTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n",
                "it asks to upgrade to h2c, HTTP/2 without TLS, whose host is in compressed \
                 headers the stack does not read",
            ),
            ("GET / HTTP/1.1\r\nUpgrade: HTTP/2.0\r\n\r\n", OTHER),
            ("OPTIONS * HTTP/1.1\r\nUpgrade: TLS/1.0\r\n\r\n", OTHER),
            ("GET / HTTP/1.1\r\nUpgrade: websocket, h2c\r\n\r\n", OTHER),
            ("GET / HTTP/1.1\r\nUpgrade:\r\n\r\n", OTHER),
            (
                "GET / HTTP/1.1\r\nUpgrade: websocket\r\nUpgrade: h2c\r\n\r\n",
                "it carries more than one Upgrade header",
            ),
            (
                "POST / HTTP/1.1\r\nUpgrade: websocket\r\n\r\n",
                "it asks to upgrade to WebSocket with a method other than GET",
            ),
            (
                "CONNECT a.example:80 HTTP/1.1\r\nUpgrade: websocket\r\n\r\n",
                "it asks to upgrade to WebSocket with a method other than GET",
            ),
        ] {
            assert_eq!(
                read(head.as_bytes()),
                unreadable(Protocol::Http, reason),
                "{head:?}"
            );
            settles_once(head.as_bytes());
        }
    }

    #[test]
    fn a_later_request_is_read_as_one_and_as_nothing_else() {
        let head = b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n";
        assert_eq!(HeadReader::of_request().read(head), read(head));
        let (_, hello) = FIXTURES[1];
        assert_eq!(HeadReader::of_request().read(hello), Reading::Other);
        assert_eq!(HeadReader::of_request().read(&[]), Reading::Incomplete);
    }

    /// A head sent a byte at a time costs what its bytes do. Each read goes on
    /// from the line, or the record, the last left unfinished.
    #[test]
    fn a_reader_reads_no_byte_of_an_unfinished_head_twice() {
        let mut reader = HeadReader::of_stream();
        let head = b"GET / HTTP/1.1\r\nHost: example.com\r\nAccept: */*";
        assert_eq!(reader.read(head), Reading::Incomplete);
        let Some(Head::Http(read)) = &reader.protocol else {
            panic!("a request: {reader:?}");
        };
        assert_eq!(read.lines.at, head.len() - b"Accept: */*".len());
        assert_eq!(read.lines.searched, head.len());
        // The stack can be handed the first of two pieces of a buffer alone.
        assert_eq!(reader.read(&head[..20]), Reading::Incomplete);
        let whole = [&head[..], b"\r\n\r\n"].concat();
        assert_eq!(reader.read(&whole), super::read(&whole));

        // The same of a ClientHello in records of one byte each.
        let hello = FIXTURES[0].1;
        let message = &hello[RECORD_HEADER..];
        let split = records(message, 1);
        let mut reader = HeadReader::of_stream();
        let arrived = split.len() - 1;
        assert_eq!(reader.read(&split[..arrived]), Reading::Incomplete);
        let Some(Head::Tls(read)) = &reader.protocol else {
            panic!("a handshake: {reader:?}");
        };
        assert_eq!(read.at, split.len() - (RECORD_HEADER + 1));
        assert_eq!(read.handshake, message[..message.len() - 1]);
        assert_eq!(reader.read(&split), super::read(hello));
    }

    #[test]
    fn a_request_a_server_could_read_otherwise_is_refused() {
        for (request, reason) in [
            (
                &b"GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n"[..],
                "it carries more than one Host header",
            ),
            (
                b"GET / HTTP/1.1\r\nX: y\rHost: b.example\r\n\r\n",
                "a carriage return in its head ends no line",
            ),
            (
                b"GET / HTTP/1.1\r\nHost: a.example\r\n b.example\r\n\r\n",
                "a header is folded onto a further line",
            ),
            (
                b"GET / HTTP/1.1\r\nHost : b.example\r\n\r\n",
                "a header line is not a name, a colon and a value",
            ),
            (
                b"GET / HTTP/1.1\r\nno colon\r\n\r\n",
                "a header line is not a name, a colon and a value",
            ),
            (
                b"GET / HTTP/1.1\r\nHost: b.example\0.a.example\r\n\r\n",
                "a header holds a control byte",
            ),
            (
                b"GET / HTTP/1.1\r\nHost: %62.example\r\n\r\n",
                "its Host header names neither a host name nor an address",
            ),
            (
                b"GET http://a.example@b.example/ HTTP/1.1\r\n\r\n",
                "its request target names neither a host name nor an address",
            ),
            (
                b"GET b.example/ HTTP/1.1\r\n\r\n",
                "its request target is neither a path, an absolute URI nor `*`",
            ),
            (
                b"GET / x HTTP/1.1\r\n\r\n",
                "its request line is not a method, a target and a version",
            ),
            // A server may read the version that comes before others, or a
            // target with no version behind it.
            (
                b"GET / HTTP/1.1 x\r\nHost: b.example\r\n\r\n",
                "its request line is not a method, a target and a version",
            ),
            (
                b"GET / http/1.1 x y\r\nHost: b.example\r\n\r\n",
                "its request line is not a method, a target and a version",
            ),
            (
                b"GET HTTP/1.1\r\nHost: b.example\r\n\r\n",
                "its request line is not a method, a target and a version",
            ),
            (
                b"GET http://b.example/ x\r\n",
                "its request line is not a method, a target and a version",
            ),
            // Another protocol's line of the same shape is one a lenient
            // server reads the same way, for the host it names.
            (
                b"OPTIONS rtsp://b.example/stream RTSP/1.0\r\nCSeq: 1\r\n\r\n",
                "its request line is not a method, a target and a version",
            ),
            (
                b"GET key\r\nHost: b.example\r\n\r\n",
                "its request target is neither a path, an absolute URI nor `*`",
            ),
            (
                b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
                "it opens HTTP/2 without TLS, whose host is in compressed headers the stack \
                 does not read",
            ),
            (b"GET / HTTP/3\r\n\r\n", "its HTTP version is not 1"),
        ] {
            assert_eq!(
                read(request),
                unreadable(Protocol::Http, reason),
                "{}",
                request.escape_ascii()
            );
            settles_once(request);
        }
        // A request line or a head not whole within the bytes read.
        let mut long = b"GET /".to_vec();
        long.resize(MAX_HEAD, b'a');
        assert_eq!(
            read(&long),
            unreadable(Protocol::Http, "it is not whole within 16 KiB")
        );
        assert_eq!(read(&long[..MAX_HEAD - 1]), Reading::Incomplete);
    }

    #[test]
    fn a_request_line_a_lenient_server_reads_is_refused() {
        for (request, reason) in [
            // Whitespace before the request line, which a server may pass over
            // as it passes over an empty line.
            (
                &b" GET / HTTP/1.1\r\nHost: b.example\r\n\r\n"[..],
                "whitespace comes before its request line",
            ),
            (
                b"\r\n\tGET / HTTP/1.1\r\n\r\n",
                "whitespace comes before its request line",
            ),
            (
                b"\x0cGET http://b.example/\r\n",
                "whitespace comes before its request line",
            ),
            // Words a server may split on whitespace other than spaces and
            // tabs: RFC 9112's, and a Latin-1 reader's Unicode whitespace.
            (
                b"GET\x0b/ HTTP/1.1\r\nHost: b.example\r\n\r\n",
                "its request line spaces its words with more than spaces and tabs",
            ),
            (
                b"GET\x0c/ HTTP/1.1\r\n\r\n",
                "its request line spaces its words with more than spaces and tabs",
            ),
            (
                b"GET\x1f/ HTTP/1.1\r\n\r\n",
                "its request line spaces its words with more than spaces and tabs",
            ),
            (
                b"GET /\x85HTTP/1.1\r\n\r\n",
                "its request line holds a byte outside ASCII that a server may read as a space",
            ),
            (
                b"GET\xa0/\xa0HTTP/1.1\r\nHost: b.example\r\n\r\n",
                "its request line holds a byte outside ASCII that a server may read as a space",
            ),
            // A target in raw UTF-8: `\u{e0}` and `\u{c5}` are written with
            // `0xa0` and `0x85`, and other letters are read as written.
            (
                b"GET /caf\xc3\xa0 HTTP/1.1\r\nHost: b.example\r\n\r\n",
                "its request line holds a byte outside ASCII that a server may read as a space",
            ),
            (
                b"GET /\xc3\x85 HTTP/1.1\r\nHost: b.example\r\n\r\n",
                "its request line holds a byte outside ASCII that a server may read as a space",
            ),
            // A server ending lines at a bare carriage return reads a request
            // line, and here a Host header, that the line feed's reading does
            // not.
            (
                b"GET / HTTP/1.1\rHost: b.example\r\n\r\n",
                "a carriage return in its request line ends no line",
            ),
            (
                b"GET\rhttp://b.example/\r\n",
                "a carriage return in its request line ends no line",
            ),
            (
                b"GET / HTTP/1.1\r\r\n\r\n",
                "a carriage return in its request line ends no line",
            ),
            // A control byte a server may take as part of a word, a NUL as
            // `http.server` does among them.
            (
                b"GET /\0 HTTP/1.1\r\nHost: b.example\r\n\r\n",
                "its request line holds a control byte",
            ),
            (
                b"GET / \0 HTTP/1.1\r\nHost: b.example\r\n\r\n",
                "its request line holds a control byte",
            ),
            (
                b"GET / HTTP/1.1\rHost: b.example\r\r\0\n\r\n",
                "a carriage return in its request line ends no line",
            ),
            (
                b" GET /\0 HTTP/1.1\r\nHost: b.example\r\n\r\n",
                "whitespace comes before its request line",
            ),
            (
                b"GET\x1f/\0 HTTP/1.1\r\nHost: b.example\r\n\r\n",
                "its request line spaces its words with more than spaces and tabs",
            ),
            (
                b"GET /\x01 HTTP/1.1\r\nHost: b.example\r\n\r\n",
                "its request line holds a control byte",
            ),
            (
                b"GET http://b.example/\x7f\r\n",
                "its request line holds a control byte",
            ),
        ] {
            assert_eq!(
                read(request),
                unreadable(Protocol::Http, reason),
                "{}",
                request.escape_ascii()
            );
            assert!(
                a_server_may_read_a_request(request),
                "{}",
                request.escape_ascii()
            );
            settles_once(request);
        }
        // A target in raw UTF-8 that holds neither byte is read.
        let request = b"GET /caf\xc3\xa9 HTTP/1.1\r\nHost: b.example\r\n\r\n";
        assert_eq!(read(request), asks(&["b.example"], request.len(), NEXT));
    }

    #[test]
    fn bytes_that_begin_no_request_are_other() {
        for bytes in [
            &b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"[..],
            b"*1\r\n$4\r\nPING\r\n",
            b"PING\r\n",
            b"get key\r\n",
            b"EHLO guest\r\n",
            b"USER /a b\r\n",
            b"\0\0\0\x08\x04\xd2\x16\x2f",
            b"\x80\x2e\x01\x03\x01",
            b"\r\x00",
            // Whitespace before a line that is no request line either way.
            b" hello world\r\n",
            // Cut at its carriage return, the line is no request line either.
            b"FOO bar\rbaz\r\n",
            // A NUL where a method would be, as binary protocols begin.
            b"\0GET / HTTP/1.1\r\nHost: b.example\r\n\r\n",
            b" \0GET / HTTP/1.1\r\nHost: b.example\r\n\r\n",
            b"G\0ET / HTTP/1.1\r\nHost: b.example\r\n\r\n",
            b"GET\0 / HTTP/1.1\r\nHost: b.example\r\n\r\n",
            // A NUL in a line that is no request line whatever the NUL is.
            b"set key\0 1\r\n",
            // git's protocol, whose first packet ends in no line feed.
            b"0032git-upload-pack /project.git\0host=example.com\0",
            b"003fgit-receive-pack /a/b.git\0host=git.example:9418\0\0version=2\0",
            b"0032git-upload-pack /project.git\0host=example.com\0 HTTP/1.1\r\n\r\n",
        ] {
            assert_eq!(read(bytes), Reading::Other, "{}", bytes.escape_ascii());
            assert!(
                !a_server_may_read_a_request(bytes),
                "{}",
                bytes.escape_ascii()
            );
            settles_once(bytes);
        }
        // A method of any length is read, as Go's server reads one.
        let method = vec![b'A'; 64];
        let mut request = method.clone();
        request.extend_from_slice(b" / HTTP/1.1\r\nHost: evil.example\r\n\r\n");
        assert_eq!(read(&request), asks(&["evil.example"], request.len(), NEXT));
        // Until the bytes say, they may yet begin a request.
        for bytes in [
            &b""[..],
            b"\r",
            b"\r\n",
            b" ",
            b" GET",
            b"GE",
            b"GET",
            b"GET /",
            b"GET\x0b",
            b"GET /\x01",
            b"GET / HTTP/1.1\r",
            b"GET / HTTP/1.1\rHost: b.example",
            // A NUL past the method decides nothing.
            b"GET /\0",
            b"GET \0",
            b"GET /\0 HTTP/1.1",
            b"GET / HTTP/1.1\rHost: b.example\r\r\0",
            // Less than git's whole packet, or a packet that is not git's: its
            // count is not the packet's, its service is not git's, it names no
            // path, or it ends in no NUL.
            b"0032git-upload-pack /project.git\0host=example.com",
            b"0034git-upload-pack /project.git\0host=example.com\0",
            b"0031git-upload-pack /project.git\0host=example.com\0",
            b"0032git-upload-park /project.git\0host=example.com\0",
            b"0032git-upload-pack project.git/\0host=example.com\0",
            b"+032git-upload-pack /project.git\0host=example.com\0",
        ] {
            assert_eq!(read(bytes), Reading::Incomplete, "{}", bytes.escape_ascii());
        }
        assert_eq!(read(&method), Reading::Incomplete);
    }

    #[test]
    fn a_line_feed_ends_a_line_as_a_carriage_return_and_one_do() {
        for request in [
            &b"GET / HTTP/1.1\nHost: a.example\n\n"[..],
            b"GET / HTTP/1.1\nHost: a.example\nHost: b.example\n\n",
            b"GET http://a.example/\n",
            b"GET / HTTP/1.1\nHost: a.example\n",
        ] {
            let mut crlf = Vec::new();
            for &byte in request {
                if byte == b'\n' {
                    crlf.push(b'\r');
                }
                crlf.push(byte);
            }
            match (read(request), read(&crlf)) {
                (Reading::Request(fed), Reading::Request(returned)) => assert_eq!(
                    (fed.hosts, fed.follows),
                    (returned.hosts, returned.follows),
                    "{}",
                    request.escape_ascii()
                ),
                (fed, returned) => assert_eq!(fed, returned, "{}", request.escape_ascii()),
            }
        }
    }

    #[test]
    fn a_refusal_is_answered_in_the_protocol_the_bytes_began() {
        let refused = FlowRefusal::ServerNameNotAllowed {
            name: "other.example".to_string(),
        };
        let unread = FlowRefusal::ServerNameUnreadable {
            reason: "it carries more than one Host header",
        };
        assert_eq!(
            answer(Protocol::Tls, &refused),
            [
                RECORD_ALERT,
                3,
                3,
                0,
                2,
                ALERT_FATAL,
                ALERT_UNRECOGNIZED_NAME
            ]
        );
        assert_eq!(
            answer(Protocol::Tls, &unread),
            [RECORD_ALERT, 3, 3, 0, 2, ALERT_FATAL, ALERT_DECODE_ERROR]
        );
        for (refusal, status) in [(&refused, "403 Forbidden"), (&unread, "400 Bad Request")] {
            let response = String::from_utf8(answer(Protocol::Http, refusal)).unwrap();
            let (head, body) = response.split_once("\r\n\r\n").unwrap();
            assert!(
                head.starts_with(&format!("HTTP/1.1 {status}\r\n")),
                "{head}"
            );
            assert!(head.contains("\r\nConnection: close"), "{head}");
            assert!(
                head.contains(&format!("\r\nContent-Length: {}", body.len())),
                "{head}"
            );
            assert_eq!(
                body,
                format!("refused by the sandbox's network stack: {refusal}\n")
            );
        }
    }
}
