//! DNS messages, as the stack's nameserver reads and writes them.
//!
//! The nameserver relays the guest's queries to the host's resolver and the
//! answers back, so it reads little of a message. Of a query it reads the
//! header, the one question, and whether an OPT record follows: enough to tell
//! a query from anything else, to hold its name to the destination rules, and
//! to answer one it does not relay. Of an answer it reads the address records
//! that answer the question, following its aliases, which is what ties an
//! address to the name the guest asked for, and the aliases themselves, which
//! the deny rules hold an answer to. Of a query it relays it writes two parts
//! anew, the transaction id and the CD bit, and gives the answer the guest's
//! back ([`upstream_query`]). It writes the answers it gives itself: a
//! refusal, a failure, a name refused under the rules, a question answered
//! with no records, and the truncated answer that stands in for one too long
//! for a datagram and sends the guest's resolver to TCP.
//!
//! What it reads comes from the guest, or from the servers the host's resolver
//! asked on the guest's behalf, and is read in the caller's process. Each read
//! is bounded by the message and by the protocol's own limits: a label of at
//! most 63 bytes, a name of at most 255, and compression pointers that each
//! point strictly backwards and past the header, at most one for each label of
//! the longest name. Pointing backwards is what makes a walk of pointers end,
//! and their count is what keeps the records of a message from each naming one
//! run of them as long as the message. A message that breaks a limit is refused
//! rather than read some other way.
//!
//! A name is compared in one spelling, its [text](Query::name): the labels in
//! lower case, joined by dots, with every byte but a letter, a digit, `-` and
//! `_` written as a backslash and three decimal digits, as a zone file writes
//! one. A dot is then always the boundary between two labels, so a name's text
//! ends in `.example.com` exactly where the name is below `example.com`, and
//! the text holds no control character, which lets a report name it bare. The
//! root is `.`.

use std::net::IpAddr;
use std::sync::Arc;

/// The length of a message's header.
pub(super) const HEADER: usize = 12;

/// The record types the nameserver reads or writes (RFC 1035, section 3.2.2;
/// RFC 3596; RFC 6891; RFC 9460).
pub(super) const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_AAAA: u16 = 28;
const TYPE_OPT: u16 = 41;
const TYPE_SVCB: u16 = 64;
const TYPE_HTTPS: u16 = 65;

/// The types a question alone can ask for that stand for records of other
/// types: a zone's changes or the whole of it (RFC 1995, RFC 5936), and every
/// type (RFC 1035, section 3.2.3).
const TYPE_IXFR: u16 = 251;
const TYPE_AXFR: u16 = 252;
const TYPE_ANY: u16 = 255;

/// The Internet class, the only one whose address records are read.
const CLASS_IN: u16 = 1;

/// The length of a resource record's fixed fields, between its owner name and
/// its data: type, class, time to live, and the data's length.
const RECORD_FIELDS: usize = 10;

/// The Extended DNS Error a refused name is answered with: 15, "Blocked"
/// (RFC 8914, section 4.16), carried in the OPT record's option of that code.
const EDE_OPTION: u16 = 15;
const EDE_BLOCKED: u16 = 15;

/// The longest reply the nameserver writes itself, and the payload size the
/// OPT record of such a reply states: every resolver takes a message this long,
/// over UDP with EDNS or without (RFC 1035, section 4.2.1; RFC 6891, section
/// 6.2.5), and every interface the stack configures carries one in a packet.
const OWN_REPLY: usize = 512;

/// The longest query the nameserver takes, over either transport.
///
/// A query carries one question, of at most a 255-byte name and four bytes of
/// type and class, and an OPT record whose options are a few dozen bytes in
/// practice. The bound is generous to that and small beside the 65,535 bytes a
/// TCP length prefix can state, which is what it is there to refuse: a guest
/// that announces a message that long holds a session's buffer for nothing.
pub(super) const MAX_QUERY: usize = 4096;

/// The longest name a message may carry, its length bytes included (RFC 1035,
/// section 2.3.4).
const MAX_NAME: usize = 255;

/// The most compression pointers one name is read through: one for each label
/// of the longest name, which holds 127 of one byte and the root's.
///
/// A pointer stands for the rest of a name, so in a message compressed as RFC
/// 1035, section 4.1.4, describes, each one a name is read through leads to a
/// label of it. A pointer to a pointer leads to none, and a run of them is as
/// long as the message has room for. Every record of a message can name the
/// same run, so without a bound the work of reading one grows with the square
/// of its length.
const MAX_POINTERS: usize = MAX_NAME / 2;

/// The response codes the nameserver writes itself (RFC 1035, section 4.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Rcode {
    /// The question is answered, with no records where nothing else is said.
    NoError = 0,
    /// The message could not be read as a query.
    FormatError = 1,
    /// The nameserver could not get an answer from upstream.
    ServerFailure = 2,
    /// The name does not exist (NXDOMAIN).
    NameError = 3,
    /// The query asks for an operation other than a standard query.
    NotImplemented = 4,
}

// Header flag bits, as they sit in the header's third and fourth bytes.
/// Third byte: the message is a response.
const QR: u8 = 0x80;
/// Third byte: the operation code's four bits.
const OPCODE: u8 = 0x78;
/// Third byte: the response was truncated to fit its transport.
const TC: u8 = 0x02;
/// Third byte: the client asks for recursion, which a response repeats.
const RD: u8 = 0x01;
/// Fourth byte: the server offers recursion.
const RA: u8 = 0x80;
/// Fourth byte: the response code's lower four bits. An OPT record holds the
/// eight above them (RFC 6891, section 6.1.3).
const RCODE: u8 = 0x0f;
/// Fourth byte: the client asks the server to check no DNSSEC signature, which
/// a response repeats from its query (RFC 4035, section 3.2.2).
const CD: u8 = 0x10;

/// Why a message is not a query the nameserver relays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refusal {
    /// Too short to hold a header, or a response rather than a query. Nothing
    /// is written back: a header is what a reply would repeat, and answering a
    /// response is how two servers come to answer each other forever.
    Unanswerable,
    /// A query the nameserver answers itself, with this code and no question.
    Answer(Rcode),
}

/// The header a message begins with, read by its fields (RFC 1035, section
/// 4.1.1).
#[derive(Debug, Clone, Copy)]
struct Header<'a>(&'a [u8; HEADER]);

impl<'a> Header<'a> {
    /// The header of `message`, or `None` where it is too short to hold one.
    fn of(message: &'a [u8]) -> Option<Header<'a>> {
        message.first_chunk().map(Header)
    }

    /// The transaction id.
    fn id(self) -> u16 {
        be16(self.0, 0)
    }

    /// Whether the message is a response.
    fn is_response(self) -> bool {
        self.0[2] & QR != 0
    }

    /// Whether the operation is a standard query.
    fn is_standard_query(self) -> bool {
        self.0[2] & OPCODE == 0
    }

    /// Whether the message was cut to fit its transport.
    fn is_truncated(self) -> bool {
        self.0[2] & TC != 0
    }

    /// The response code's lower four bits.
    fn rcode(self) -> u8 {
        self.0[3] & RCODE
    }

    /// How many questions the message states it holds.
    fn questions(self) -> u16 {
        be16(self.0, 4)
    }

    /// How many records it states its answer section holds.
    fn answers(self) -> u16 {
        be16(self.0, 6)
    }

    /// How many records it states its authority section holds.
    fn authorities(self) -> u16 {
        be16(self.0, 8)
    }

    /// How many records it states its additional section holds.
    fn additionals(self) -> u16 {
        be16(self.0, 10)
    }
}

/// The 16-bit number at `at` in `bytes`, in network order, where the caller has
/// found room for it.
fn be16(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}

/// A query the nameserver relays: a standard query with exactly one question,
/// read as far as the question's end.
#[derive(Debug, Clone, Copy)]
pub(super) struct Query<'a> {
    /// The whole message, as the guest sent it.
    message: &'a [u8],
    /// Where the question ends, which is where a reply the nameserver writes
    /// itself stops repeating the query.
    question_end: usize,
}

impl<'a> Query<'a> {
    /// The query's transaction id.
    pub(super) fn id(&self) -> u16 {
        self.header().id()
    }

    /// The whole message.
    pub(super) fn message(&self) -> &'a [u8] {
        self.message
    }

    /// The query's header.
    fn header(&self) -> Header<'a> {
        Header::of(self.message).expect("a query's header read when the query did")
    }

    /// The text of the name the question asks about, in the spelling the
    /// [module](self) describes.
    pub(super) fn name(&self) -> String {
        name_text(self.message, HEADER)
            .map(|(text, _)| text)
            .expect("a query's question name read when the query did")
    }

    /// The record type the question asks for.
    pub(super) fn record_type(&self) -> u16 {
        be16(self.message, self.question_end - 4)
    }

    /// The question's type and class, as they sit in the message.
    fn type_and_class(&self) -> &'a [u8] {
        &self.message[self.question_end - 4..self.question_end]
    }

    /// Whether the query carries an OPT record, which says its resolver reads
    /// EDNS (RFC 6891), and so the options a reply carries in one.
    ///
    /// The additional section is the one a query holds records in
    /// ([`read_query`]), and it follows the question. A record there that does
    /// not read ends the search, and the query is taken to carry none.
    pub(super) fn has_opt(&self) -> bool {
        let additional = self.header().additionals().into();
        opt_record(self.message, self.question_end, additional).is_some()
    }
}

/// Whether the answer to a question for `record_type` can hold an SVCB or an
/// HTTPS record (RFC 9460), which carries a service's keys for Encrypted Client
/// Hello and its transport hints: a question for either, for every type, or for
/// a zone.
pub(super) fn asks_for_service_bindings(record_type: u16) -> bool {
    matches!(
        record_type,
        TYPE_SVCB | TYPE_HTTPS | TYPE_IXFR | TYPE_AXFR | TYPE_ANY
    )
}

/// Whether a client asks for records of `record_type` to connect to a name: its
/// addresses, or the service bindings that say how to.
pub(super) fn asks_to_connect(record_type: u16) -> bool {
    matches!(record_type, TYPE_A | TYPE_AAAA | TYPE_SVCB | TYPE_HTTPS)
}

/// The mnemonic a zone file writes `record_type` as, for the types a guest
/// commonly asks for, or `None` for another, which RFC 3597 writes `TYPEn`.
pub(super) fn type_mnemonic(record_type: u16) -> Option<&'static str> {
    Some(match record_type {
        TYPE_A => "A",
        2 => "NS",
        TYPE_CNAME => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        TYPE_AAAA => "AAAA",
        33 => "SRV",
        TYPE_SVCB => "SVCB",
        TYPE_HTTPS => "HTTPS",
        TYPE_IXFR => "IXFR",
        TYPE_AXFR => "AXFR",
        TYPE_ANY => "ANY",
        257 => "CAA",
        _ => return None,
    })
}

/// Reads `message` as a query the nameserver relays.
///
/// It must hold a header, ask (the QR bit clear), be a standard query (opcode
/// 0), and carry exactly one question that reads to its end. The question's
/// name is the message's first, so it holds no compression pointer, which would
/// stand for a name before it: one into its own labels can run on past the
/// question, and a reply of the nameserver's own, which repeats the query no
/// further, would ask about another name.
///
/// It must also carry no record in its answer or authority section, and not
/// say it was truncated. A query has neither, and some resolvers drop one that
/// does without a reply, which would hold its exchange open until the deadline
/// gives it up. Everything after the question, the OPT record among it, is
/// relayed as it stands.
pub(super) fn read_query(message: &[u8]) -> Result<Query<'_>, Refusal> {
    let header = Header::of(message).ok_or(Refusal::Unanswerable)?;
    if header.is_response() {
        return Err(Refusal::Unanswerable);
    }
    if !header.is_standard_query() {
        return Err(Refusal::Answer(Rcode::NotImplemented));
    }
    if message.len() > MAX_QUERY || header.questions() != 1 {
        return Err(Refusal::Answer(Rcode::FormatError));
    }
    if (header.answers(), header.authorities()) != (0, 0) || header.is_truncated() {
        return Err(Refusal::Answer(Rcode::FormatError));
    }
    let name_end =
        walk_name(message, HEADER, 0, |_| {}).ok_or(Refusal::Answer(Rcode::FormatError))?;
    // The question's type and class follow its name.
    let question_end = name_end + 4;
    if question_end > message.len() {
        return Err(Refusal::Answer(Rcode::FormatError));
    }
    Ok(Query {
        message,
        question_end,
    })
}

/// The end of the name that starts at `start` in `message`, or `None` where the
/// name breaks one of the protocol's limits; see [`walk_name`].
fn skip_name(message: &[u8], start: usize) -> Option<usize> {
    walk_name(message, start, MAX_POINTERS, |_| {})
}

/// The text of the name that starts at `start` in `message`, in the spelling
/// the [module](self) describes, and the name's end in the message; `None`
/// where the name breaks one of the protocol's limits.
fn name_text(message: &[u8], start: usize) -> Option<(String, usize)> {
    let mut text = String::new();
    let end = walk_name(message, start, MAX_POINTERS, |label| {
        push_label(&mut text, label);
    })?;
    if text.is_empty() {
        text.push('.');
    }
    Some((text, end))
}

/// Appends `label` to `text`, a name's text so far, in the spelling the
/// [module](self) describes: after a dot where `text` already holds a label.
fn push_label(text: &mut String, label: &[u8]) {
    if !text.is_empty() {
        text.push('.');
    }
    for byte in label.iter().map(u8::to_ascii_lowercase) {
        if is_host_name_byte(byte) {
            text.push(char::from(byte));
        } else {
            // Written out by hand: the formatting machinery costs several
            // times the rest of the read, and an answer can spell each of its
            // thousands of names in nothing but such bytes.
            text.push('\\');
            for place in [100, 10, 1] {
                text.push(char::from(b'0' + byte / place % 10));
            }
        }
    }
}

/// Whether `byte` may stand in a label of a host name, and in a name's text as
/// itself: a letter, a digit, `-` or `_`.
fn is_host_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

/// The longest label of a name (RFC 1035, section 2.3.4).
const MAX_LABEL: usize = 63;

/// The longest host name, without a trailing dot: the most a name of
/// [`MAX_NAME`] bytes on the wire spells.
const MAX_HOST_NAME: usize = MAX_NAME - 2;

/// Why `name` is not a host name, or `None` where it is one: labels of
/// letters, digits, `-` and `_` joined by dots, of at most 63 bytes each, and
/// at most 253 bytes in all, without a trailing dot.
///
/// A host name is how a destination rule, a TLS server name and an HTTP host
/// write a name. Its text in the [module's](self) spelling is the name in lower
/// case, so a host name compares with a name the nameserver read as its text
/// does. `name` that is empty is refused as holding an empty label.
pub(super) fn host_name_flaw(name: &str) -> Option<&'static str> {
    if name.len() > MAX_HOST_NAME {
        return Some("the name is longer than 253 characters");
    }
    for label in name.split('.') {
        if label.is_empty() {
            return Some("the name has an empty label");
        }
        if label.len() > MAX_LABEL {
            return Some("a label of the name is longer than 63 characters");
        }
        if !label.bytes().all(is_host_name_byte) {
            return Some("a name holds letters, digits, `-` and `_` between its dots");
        }
    }
    None
}

/// The text of `host`, a name written out as a TLS server name or an HTTP host
/// writes one, in the spelling the [module](self) describes, or `None` where
/// `host` is not a host name ([`host_name_flaw`]). One trailing dot is dropped.
///
/// A byte the module's spelling would escape refuses the name rather than
/// being escaped. A server may read such a byte, a NUL say, as the name's end,
/// and take a different name from the bytes than the one the text compares.
pub(super) fn host_name_text(host: &[u8]) -> Option<String> {
    let host = std::str::from_utf8(host).ok()?;
    let host = host.strip_suffix('.').unwrap_or(host);
    if host_name_flaw(host).is_some() {
        return None;
    }
    let mut text = String::with_capacity(host.len());
    for label in host.split('.') {
        push_label(&mut text, label.as_bytes());
    }
    Some(text)
}

/// Walks the name that starts at `start` in `message`, through at most
/// `pointers` compression pointers, handing `label` each of its labels in order,
/// and answers the name's end in the message, or `None` where the name breaks
/// one of the protocol's limits.
///
/// A name is a run of labels ended by an empty one, or by a compression
/// pointer to the rest of the name elsewhere in the message. Its end, in the
/// message, is just past that empty label or that pointer, whatever the pointer
/// leads to. Each pointer must point strictly before itself, so a walk of them
/// ends, and the labels it reaches count toward the 255 bytes a name may hold.
/// It must point past the header, which holds no name. A name that breaks a
/// limit may have handed some of its labels over first.
fn walk_name(
    message: &[u8],
    start: usize,
    mut pointers: usize,
    mut label: impl FnMut(&[u8]),
) -> Option<usize> {
    let mut at = start;
    // Where the name ends in the message: past its first pointer, or past its
    // final empty label where it holds no pointer.
    let mut end = None;
    let mut length = 0usize;
    loop {
        let byte = *message.get(at)?;
        match byte & 0xc0 {
            0x00 => {
                let len = usize::from(byte);
                length += 1 + len;
                if length > MAX_NAME {
                    return None;
                }
                if len == 0 {
                    return Some(end.unwrap_or(at + 1));
                }
                // A length byte whose top two bits are clear is at most 63,
                // the longest a label may be, so no label here is too long.
                label(message.get(at + 1..at + 1 + len)?);
                at += 1 + len;
            }
            0xc0 => {
                let low = *message.get(at + 1)?;
                let target = usize::from(u16::from_be_bytes([byte & 0x3f, low]));
                pointers = pointers.checked_sub(1)?;
                if target >= at || target < HEADER {
                    return None;
                }
                end.get_or_insert(at + 2);
                at = target;
            }
            // The extended and reserved label types (RFC 6891 section 5, RFC
            // 2673): no resolver sends one, and none can be read here.
            _ => return None,
        }
    }
}

/// One resource record, where [`read_record`] found it in a message.
struct Record {
    /// Where its owner name starts.
    owner: usize,
    /// Its type.
    kind: u16,
    /// Its class.
    class: u16,
    /// Its time to live, where an OPT record holds the response code's upper
    /// eight bits, its EDNS version and its flags instead.
    ttl: u32,
    /// Where its data starts and ends.
    data: std::ops::Range<usize>,
    /// Where the record ends, which is where the next one starts.
    end: usize,
}

/// Reads the resource record that starts at `at` in `message`, or `None` where
/// its owner name breaks a limit or the record runs past the message.
fn read_record(message: &[u8], at: usize) -> Option<Record> {
    let fields = skip_name(message, at)?;
    let fixed = message.get(fields..fields + RECORD_FIELDS)?;
    let start = fields + RECORD_FIELDS;
    let end = start + usize::from(be16(fixed, 8));
    if end > message.len() {
        return None;
    }
    Some(Record {
        owner: at,
        kind: be16(fixed, 0),
        class: be16(fixed, 2),
        ttl: u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]),
        data: start..end,
        end,
    })
}

/// The first OPT record of the `records` that start at `at` in `message`, the
/// record that says the message's sender reads EDNS (RFC 6891), or `None` where
/// they hold none. A record that does not read ends the search, since nothing
/// behind it can be found.
fn opt_record(message: &[u8], at: usize, records: usize) -> Option<Record> {
    let mut at = at;
    for _ in 0..records {
        let record = read_record(message, at)?;
        if record.kind == TYPE_OPT {
            return Some(record);
        }
        at = record.end;
    }
    None
}

/// The most aliases an answer's chain is followed through. Resolvers stop
/// following a chain at about this length, and a longer one in an answer is
/// either a loop or written to cost its reader.
pub(super) const MAX_ALIASES: usize = 16;

/// What an answer gives for the name its question asks about, as
/// [`read_answer`] reads it.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Answer {
    /// The aliases the answer passes through, each in the spelling the
    /// [module](self) describes, in the order it passes through them: at most
    /// [`MAX_ALIASES`], each once, and the name asked about not among them. An
    /// answer passes through them whatever its response code.
    pub(super) aliases: Vec<Arc<str>>,
    /// The addresses it gives the name asked about, through its aliases or
    /// without one, in records of the type the question asks for. An answer
    /// that states an error gives none, and so does one to a question for
    /// neither A nor AAAA records.
    pub(super) addresses: Vec<IpAddr>,
    /// Whether the answer passes through more than was read: its chain goes on
    /// past [`MAX_ALIASES`], a record of its answer section did not read, so
    /// what the records behind it say is not known, or an alias's target did
    /// not.
    pub(super) cut_short: bool,
}

/// What `answer` gives for the name `query` asks about: the aliases its answer
/// section passes through, and each address record there on the chain they
/// make that is of the type the question asks for.
///
/// A resolver answers a question for A records with A records, and one for
/// AAAA records with AAAA records, beside the aliases on the way, so an
/// address record of another type is no answer to the question and gives
/// nothing. A question for some other type, which a resolver can take longer
/// to answer, then pins no address.
///
/// The chain starts at the name the guest asked about, and each CNAME record
/// whose owner is on it adds its target, so an answer that reaches its addresses
/// through a content network's aliases gives them for the asked name. A name has
/// one CNAME record at most (RFC 2181, section 10.1), and an answer that gives
/// one several passes through the target of each, since which of them a resolver
/// follows is its own. A record
/// whose owner is not on the chain gives nothing: an answer record for another
/// name, and every record of the authority and additional sections. A DNAME
/// record gives nothing itself, since the answer it is part of holds the CNAME
/// record it stands for (RFC 6672, section 3.1). An answer that states an error
/// gives no address, and the aliases it passed through all the same: a name
/// that does not exist can be the end of a chain (RFC 6604, section 3). The
/// error is its response code, the header's four bits and the eight above them
/// that an OPT record in the additional section holds, where one is read there
/// (RFC 6891, section 6.1.3): an EDNS error such as BADVERS leaves the header's
/// four at zero.
///
/// `None` where `answer` does not repeat the query's question, its name in any
/// case: it holds no question, or several, or another, or one that does not
/// read. What its records are records of is then not known, and glibc's
/// resolver discards such a reply rather than take it for the answer. So it is
/// where `answer`'s operation code is not a standard query's, which a response
/// repeats from its query, and which every query the nameserver relays has.
///
/// A record that does not read ends the answer section, and the records before
/// it stand, since they reach the guest as they are. Such an answer, one with a
/// CNAME record whose target does not read, and one whose chain goes on past
/// [`MAX_ALIASES`], is [cut short](Answer::cut_short): it may pass through a
/// name that was not read, which is the caller's to refuse where a rule could
/// match one.
///
/// That `answer` is a response, and to this query, is [`answers`]'s to settle.
pub(super) fn read_answer(query: &Query<'_>, answer: &[u8]) -> Option<Answer> {
    let header = Header::of(answer)?;
    if !header.is_standard_query() || header.questions() != 1 {
        return None;
    }
    let asked = query.name();
    let (name, question) = name_text(answer, HEADER)?;
    if name != asked || answer.get(question..question + 4) != Some(query.type_and_class()) {
        return None;
    }
    let mut aliases = Vec::new();
    let mut addresses = Vec::new();
    let mut at = question + 4;
    let mut cut_short = false;
    // Whether every record of the answer section read, so that `at` is where
    // the section ends and the records that can hold the OPT record begin.
    let mut read_through = true;
    for _ in 0..header.answers() {
        let Some(record) = read_record(answer, at) else {
            cut_short = true;
            read_through = false;
            break;
        };
        at = record.end;
        if record.class != CLASS_IN {
            continue;
        }
        let data = &answer[record.data.clone()];
        match record.kind {
            TYPE_A | TYPE_AAAA if record.kind == query.record_type() => {
                let address = match record.kind {
                    TYPE_A => <[u8; 4]>::try_from(data).ok().map(IpAddr::from),
                    _ => <[u8; 16]>::try_from(data).ok().map(IpAddr::from),
                };
                if let Some(address) = address
                    && let Some((owner, _)) = name_text(answer, record.owner)
                {
                    addresses.push((owner, address));
                }
            }
            TYPE_CNAME => {
                // The target is a name, which may point anywhere before it in
                // the message, and must end where the record's data does.
                match name_text(answer, record.data.start) {
                    Some((target, end)) if end == record.data.end => {
                        if let Some((owner, _)) = name_text(answer, record.owner) {
                            aliases.push((owner, target));
                        }
                    }
                    _ => cut_short = true,
                }
            }
            _ => {}
        }
    }
    let after = usize::from(header.authorities()) + usize::from(header.additionals());
    let upper_rcode = read_through
        .then(|| opt_record(answer, at, after))
        .flatten()
        .map_or(0, |opt| opt.ttl >> 24);
    if header.rcode() != Rcode::NoError as u8 || upper_rcode != 0 {
        addresses.clear();
    }
    let mut chain = vec![asked];
    let mut read = 0;
    'chain: while read < chain.len() {
        for (owner, target) in &aliases {
            if *owner != chain[read] || chain.contains(target) {
                continue;
            }
            // The chain holds the name asked about and its aliases.
            if chain.len() > MAX_ALIASES {
                cut_short = true;
                break 'chain;
            }
            chain.push(target.clone());
        }
        read += 1;
    }
    Some(Answer {
        cut_short,
        addresses: addresses
            .into_iter()
            .filter(|(owner, _)| chain.contains(owner))
            .map(|(_, address)| address)
            .collect(),
        // The chain starts at the name asked about, which is no alias.
        aliases: chain.into_iter().skip(1).map(Arc::from).collect(),
    })
}

/// A reply the nameserver writes itself to a message `read_query` refused with
/// [`Refusal::Answer`]: the message's own header, marked a response with
/// recursion offered, carrying `rcode`, and no question or records.
///
/// The header is all it repeats, since the question is what failed to read, or
/// belongs to an operation the nameserver does not carry out. `None` where `message` holds no header,
/// which [`read_query`] reports as [`Refusal::Unanswerable`].
pub(super) fn refusal(message: &[u8], rcode: Rcode) -> Option<Vec<u8>> {
    let header = message.get(..HEADER)?;
    let mut reply = header.to_vec();
    [reply[2], reply[3]] = own_flags(header[2], rcode as u8);
    reply[4..HEADER].fill(0);
    Some(reply)
}

/// A reply to `query` carrying no records: the query's header and question,
/// marked a response with recursion offered, with the response code `rcode`,
/// and an OPT record of the nameserver's own where the query carries one.
pub(super) fn failure(query: &Query<'_>, rcode: Rcode) -> Vec<u8> {
    own_reply(query, rcode, None)
}

/// The reply to `query` for a name the destination rules refuse: NXDOMAIN,
/// which a resolver takes at once and as final.
///
/// Where the query carries an OPT record, so its resolver reads EDNS, the reply
/// carries Extended DNS Error 15, "Blocked", with `reason` as its text, which a
/// tool such as `dig` shows. The text is left out where it would take the reply
/// past the 512 bytes every resolver accepts.
pub(super) fn blocked(query: &Query<'_>, reason: &str) -> Vec<u8> {
    own_reply(query, Rcode::NameError, Some(reason))
}

/// The reply to `query` that answers it with no records: NOERROR, and nothing
/// of the type asked for.
pub(super) fn no_records(query: &Query<'_>) -> Vec<u8> {
    own_reply(query, Rcode::NoError, None)
}

/// A reply the nameserver writes itself to `query`, which it read whole: the
/// query's header and question, marked a response with recursion offered, with
/// `rcode` and no records.
///
/// A query that carries an OPT record gets one back (RFC 6891, section 7),
/// stating [`OWN_REPLY`] as the payload size, and holding Extended DNS Error 15
/// with `blocked` as its text where that is given.
fn own_reply(query: &Query<'_>, rcode: Rcode, blocked: Option<&str>) -> Vec<u8> {
    let mut reply = query.message[..query.question_end].to_vec();
    [reply[2], reply[3]] = own_flags(reply[2], rcode as u8);
    set_counts(&mut reply);
    if !query.has_opt() {
        return reply;
    }
    let mut options = Vec::new();
    if let Some(reason) = blocked {
        // The root owner, the record's fixed fields, and the option's code,
        // length and info code come first.
        let room = OWN_REPLY.saturating_sub(reply.len() + 1 + RECORD_FIELDS + 6);
        let text = if reason.len() <= room {
            reason.as_bytes()
        } else {
            &[]
        };
        options.extend_from_slice(&EDE_OPTION.to_be_bytes());
        options.extend_from_slice(&length_of(2 + text.len()));
        options.extend_from_slice(&EDE_BLOCKED.to_be_bytes());
        options.extend_from_slice(text);
    }
    push_opt(&mut reply, &options);
    reply
}

/// The two flag bytes of a reply the nameserver writes itself to a message
/// whose first flag byte is `asked`: a response, with recursion offered,
/// repeating the message's operation code and its asking for recursion, and
/// carrying the response code `rcode`, which is four bits.
fn own_flags(asked: u8, rcode: u8) -> [u8; 2] {
    [QR | (asked & (OPCODE | RD)), RA | (rcode & RCODE)]
}

/// Appends an OPT record holding `options` to `reply`, a header and question
/// alone, as a reply to a query that carries one must (RFC 6891, section 7). It
/// states [`OWN_REPLY`] as the payload size.
fn push_opt(reply: &mut Vec<u8>, options: &[u8]) {
    reply[10..12].copy_from_slice(&1u16.to_be_bytes());
    // The root name, the type, the payload size where a class would be, and an
    // extended response code, version and flags of zero.
    reply.push(0);
    reply.extend_from_slice(&TYPE_OPT.to_be_bytes());
    reply.extend_from_slice(&length_of(OWN_REPLY));
    reply.extend_from_slice(&[0, 0, 0, 0]);
    reply.extend_from_slice(&length_of(options.len()));
    reply.extend_from_slice(options);
}

/// A length the nameserver writes, at most [`OWN_REPLY`], as the two bytes a
/// message states it in.
fn length_of(length: usize) -> [u8; 2] {
    u16::try_from(length)
        .expect("a length within one of the nameserver's own replies")
        .to_be_bytes()
}

/// The reply that stands in for `answer` where the guest is to ask again over
/// TCP, as where it is too long for the datagram it would go back in: `query`'s
/// header and question, with the flags of a reply of the nameserver's own and
/// the TC bit set, `answer`'s response code in the header's four bits, no
/// records, and an OPT record of the nameserver's own where the query carries
/// one.
///
/// A resolver that receives it asks again over TCP (RFC 1035, section 4.2.1;
/// RFC 7766). The question is the query's, which is what the guest's resolver
/// matches its reply to.
pub(super) fn truncated(query: &Query<'_>, answer: &[u8]) -> Vec<u8> {
    let mut reply = query.message[..query.question_end].to_vec();
    [reply[2], reply[3]] = own_flags(reply[2], answer[3]);
    reply[2] |= TC;
    set_counts(&mut reply);
    if query.has_opt() {
        push_opt(&mut reply, &[]);
    }
    reply
}

/// Whether `answer`, a response [`answers`] took, says it was truncated to fit
/// the datagram it came in.
pub(super) fn is_truncated(answer: &[u8]) -> bool {
    Header::of(answer).is_some_and(Header::is_truncated)
}

/// Sets a reply's counts to its one question and no records.
fn set_counts(reply: &mut [u8]) {
    reply[4..6].copy_from_slice(&1u16.to_be_bytes());
    reply[6..HEADER].fill(0);
}

/// The message that goes upstream for `query`: the guest's, under the
/// transaction id `id` and with the CD bit clear.
///
/// The id is the stack's own, drawn for this query alone. A datagram socket
/// connected to the resolver takes only datagrams from the resolver's address
/// and port, which a sender that can reach the host can forge, so the id and
/// the socket's port are all that tell the answer from a forgery (RFC 5452).
/// The guest knows the id it chose, and an answer it had forged under that id
/// would pin its addresses to a name the rules admit.
///
/// The CD bit asks a resolver that checks DNSSEC signatures to give an answer
/// that fails the check all the same, so it is cleared, and the addresses
/// pinned are those such a resolver vouches for. Everything else goes as the
/// guest sent it. [`restore_header`] gives the answer the guest's id and CD bit
/// back.
pub(super) fn upstream_query(query: &Query<'_>, id: u16) -> Vec<u8> {
    let mut message = query.message.to_vec();
    message[..2].copy_from_slice(&id.to_be_bytes());
    message[3] &= !CD;
    message
}

/// Gives `answer`, the upstream's response to the [`upstream_query`] of
/// `query`, the guest's transaction id and CD bit back, which a response
/// repeats from its query. A message shorter than a header, which
/// [`answers`] takes for no response, is left as it is.
pub(super) fn restore_header(query: &Query<'_>, answer: &mut [u8]) {
    let Some(header) = answer.get_mut(..HEADER) else {
        return;
    };
    header[..2].copy_from_slice(&query.id().to_be_bytes());
    header[3] = (header[3] & !CD) | (query.message[3] & CD);
}

/// Whether `message` is the response to the query sent under transaction id
/// `id`: a header with that id and the QR bit set.
///
/// Each query goes upstream on a socket of its own, connected to the resolver,
/// under an id of the stack's own ([`upstream_query`]). A datagram from the
/// resolver's address under another id is a stray or a forgery, and stands in
/// for no answer.
pub(super) fn answers(message: &[u8], id: u16) -> bool {
    Header::of(message).is_some_and(|header| header.is_response() && header.id() == id)
}

/// Runs every reader and writer here over `message`, for a fuzz target: none
/// may panic, and what each returns holds to the shape its caller relies on.
///
/// A query is also read as the answer to itself, and any other message as the
/// answer to the query its own header and question make, so the answer reader
/// meets the input whichever way its flags and counts fall.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise(message: &[u8]) {
    let read = read_query(message);
    match read {
        Ok(query) => {
            assert!(query.question_end > HEADER && query.question_end <= message.len());
            let name = query.name();
            assert!(!name.is_empty() && name.is_ascii() && !name.contains(char::is_control));
            let _ = query.record_type();
            let opt = query.has_opt();
            let long = "x".repeat(OWN_REPLY);
            for reply in [
                failure(&query, Rcode::FormatError),
                failure(&query, Rcode::ServerFailure),
                failure(&query, Rcode::NotImplemented),
                blocked(&query, "the deny rule example.com refuses it"),
                blocked(&query, &long),
                no_records(&query),
            ] {
                assert!(answers(&reply, query.id()));
                assert!(reply.len() <= OWN_REPLY);
                assert_eq!(reply.len() > query.question_end, opt);
                assert_eq!(
                    reply[HEADER..query.question_end],
                    message[HEADER..query.question_end]
                );
                assert_eq!(name_text(&reply, HEADER).unwrap().0, name);
            }
            // The message as an answer to itself, whatever its flags say.
            let reply = truncated(&query, message);
            assert!(reply.len() <= OWN_REPLY);
            assert_eq!(reply.len() > query.question_end, opt);
            assert!(answers(&reply, query.id()) && is_truncated(&reply));
            exercise_answer(&query, message);
            // The query as it goes upstream, under another id, and that
            // message as its own answer, given the guest's header back.
            let id = query.id() ^ 0xa5a5;
            let sent = upstream_query(&query, id);
            let relayed = read_query(&sent).expect("the upstream query reads as the guest's did");
            assert_eq!((relayed.id(), relayed.name()), (id, name));
            assert_eq!(sent[3] & CD, 0);
            assert_eq!(sent[2..3], message[2..3]);
            assert_eq!(sent[4..], message[4..]);
            let mut answer = sent;
            answer[2] |= QR;
            assert!(answers(&answer, id));
            restore_header(&query, &mut answer);
            assert!(answers(&answer, query.id()));
            assert_eq!(answer[3], message[3]);
        }
        Err(Refusal::Unanswerable) => {
            assert!(message.len() < HEADER || message[2] & QR != 0);
        }
        Err(Refusal::Answer(rcode)) => {
            let reply = refusal(message, rcode).expect("an answered refusal has a header");
            assert_eq!(reply.len(), HEADER);
            assert_eq!(reply[..2], message[..2]);
        }
    }
    if read.is_err() && message.len() >= HEADER {
        let mut asked = message[..message.len().min(MAX_QUERY)].to_vec();
        asked[2] &= !(QR | TC);
        asked[6..10].fill(0);
        if let Ok(query) = read_query(&asked) {
            exercise_answer(&query, message);
        }
    }
    let _ = answers(message, 0);
}

/// Reads `message` as the answer to `query`, for [`exercise`], and holds what it
/// gives to the bounds [`Answer`] states.
#[cfg(any(test, fuzzing))]
fn exercise_answer(query: &Query<'_>, message: &[u8]) {
    let Some(answer) = read_answer(query, message) else {
        return;
    };
    assert!(answer.aliases.len() <= MAX_ALIASES);
    for (index, alias) in answer.aliases.iter().enumerate() {
        assert!(!alias.is_empty() && alias.is_ascii() && !alias.contains(char::is_control));
        assert_ne!(**alias, *query.name());
        assert!(!answer.aliases[..index].contains(alias));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The response code of a message that holds a header.
    fn rcode_of(message: &[u8]) -> u8 {
        message[3] & 0x0f
    }

    /// A query for `name` (dotted, no trailing dot) of type A, id 0x1234, with
    /// recursion desired.
    fn query(name: &str) -> Vec<u8> {
        ferroday_cage_testkit::dns::query(0x1234, name, 1)
    }

    #[test]
    fn a_query_reads_to_its_questions_end() {
        let message = query("example.com");
        let read = read_query(&message).expect("a plain query");
        assert_eq!(read.id(), 0x1234);
        assert_eq!(read.question_end, message.len());
    }

    #[test]
    fn what_follows_the_question_is_carried_along() {
        // An OPT record: the root name, type 41, a 1232-byte payload size.
        let mut message = query("example.com");
        message[11] = 1;
        let question_end = message.len();
        message.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        let read = read_query(&message).expect("a query with an OPT record");
        assert_eq!(read.question_end, question_end);
        assert_eq!(read.message(), &message[..]);
    }

    #[test]
    fn a_response_or_a_fragment_of_a_header_is_not_answered() {
        let mut response = query("example.com");
        response[2] |= QR;
        assert_eq!(read_query(&response).unwrap_err(), Refusal::Unanswerable);
        for len in 0..HEADER {
            let message = query("example.com");
            assert_eq!(
                read_query(&message[..len]).unwrap_err(),
                Refusal::Unanswerable,
                "{len} bytes",
            );
            assert_eq!(refusal(&message[..len], Rcode::FormatError), None);
        }
    }

    #[test]
    fn an_operation_other_than_a_query_is_not_implemented() {
        // Opcode 5, an update.
        let mut message = query("example.com");
        message[2] |= 5 << 3;
        assert_eq!(
            read_query(&message).unwrap_err(),
            Refusal::Answer(Rcode::NotImplemented),
        );
        let reply = refusal(&message, Rcode::NotImplemented).expect("a header to repeat");
        assert_eq!(reply.len(), HEADER);
        assert_eq!(reply[..2], [0x12, 0x34]);
        assert_eq!(reply[2], QR | 5 << 3 | RD, "the opcode and RD are repeated");
        assert_eq!(rcode_of(&reply), Rcode::NotImplemented as u8);
        assert!(
            reply[4..].iter().all(|&byte| byte == 0),
            "no question, no records"
        );
    }

    #[test]
    fn a_query_without_exactly_one_question_is_a_format_error() {
        for count in [0u16, 2] {
            let mut message = query("example.com");
            message[4..6].copy_from_slice(&count.to_be_bytes());
            assert_eq!(
                read_query(&message).unwrap_err(),
                Refusal::Answer(Rcode::FormatError),
                "{count} questions",
            );
        }
    }

    #[test]
    fn a_query_with_answer_or_authority_records_or_cut_short_is_a_format_error() {
        // A record in the answer section, one in the authority section, and
        // the TC bit, each after the question as a resolver would find them.
        let record = [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1];
        for (at, bit) in [(7, 0), (9, 0), (0, TC)] {
            let mut message = query("example.com");
            if at > 0 {
                message[at] = 1;
                message.extend_from_slice(&record);
            }
            message[2] |= bit;
            assert_eq!(
                read_query(&message).unwrap_err(),
                Refusal::Answer(Rcode::FormatError),
                "{}",
                message.escape_ascii(),
            );
        }
        // An additional record is a query's own, as its OPT record is.
        let mut message = query("example.com");
        message[11] = 1;
        message.extend_from_slice(&record);
        assert!(read_query(&message).is_ok());
    }

    #[test]
    fn a_query_goes_upstream_under_the_stacks_id_and_with_no_cd_bit() {
        // The guest's query, its CD bit set beside RD and an OPT record after
        // its question.
        let mut message = with_opt(query("example.com"));
        message[3] |= CD;
        let guest = read_query(&message).unwrap();
        let sent = upstream_query(&guest, 0xbeef);
        assert_eq!(sent[..4], [0xbe, 0xef, RD, 0]);
        assert_eq!(sent[4..], message[4..], "the rest as the guest sent it");

        // The upstream's answer repeats the stack's id and its CD bit, clear,
        // and comes back under the guest's.
        let mut answer = sent.clone();
        answer[2] |= QR;
        answer[3] |= RA | 0x20;
        assert!(answers(&answer, 0xbeef) && !answers(&answer, 0x1234));
        restore_header(&guest, &mut answer);
        assert_eq!(answer[..4], [0x12, 0x34, QR | RD, RA | 0x20 | CD]);
        assert_eq!(answer[4..], message[4..]);
        assert!(answers(&answer, guest.id()));
        // A guest that sets no CD bit gets none back.
        let message = query("example.com");
        let guest = read_query(&message).unwrap();
        let mut answer = upstream_query(&guest, 0xbeef);
        answer[2] |= QR;
        answer[3] |= CD;
        restore_header(&guest, &mut answer);
        assert_eq!(answer[..4], [0x12, 0x34, QR | RD, 0]);
    }

    #[test]
    fn a_question_cut_short_is_a_format_error() {
        let message = query("example.com");
        for len in HEADER..message.len() {
            assert_eq!(
                read_query(&message[..len]).unwrap_err(),
                Refusal::Answer(Rcode::FormatError),
                "{len} bytes",
            );
        }
    }

    #[test]
    fn a_query_past_the_bound_is_a_format_error() {
        let mut message = query("example.com");
        message.resize(MAX_QUERY + 1, 0);
        assert_eq!(
            read_query(&message).unwrap_err(),
            Refusal::Answer(Rcode::FormatError),
        );
    }

    #[test]
    fn a_name_holds_to_the_protocols_limits() {
        // 255 bytes exactly on the wire: four labels of 62 and one of 1, each
        // with its length byte, and the root's. The dotted form is two shorter.
        let longest = vec!["a".repeat(62); 4].join(".") + ".a";
        assert_eq!(longest.len() + 2, MAX_NAME);
        read_query(&query(&longest)).expect("a name of 255 bytes");
        let over = longest.clone() + "b";
        assert_eq!(
            read_query(&query(&over)).unwrap_err(),
            Refusal::Answer(Rcode::FormatError),
            "a name of 256 bytes",
        );
        // A length byte with the reserved or extended type's bits.
        for kind in [0x40u8, 0x80] {
            let mut message = query("example.com");
            message[HEADER] = kind | 7;
            assert_eq!(
                read_query(&message).unwrap_err(),
                Refusal::Answer(Rcode::FormatError),
                "label type {kind:#x}",
            );
        }
    }

    #[test]
    fn a_pointer_must_point_backwards() {
        // A name made of one pointer to itself, then to just past itself, where
        // an empty name stands.
        let question = query("example.com");
        let start = question.len();
        for target in [start, start + 2] {
            let mut message = question.clone();
            message.extend_from_slice(&(0xc000 | u16::try_from(target).unwrap()).to_be_bytes());
            message.push(0);
            assert_eq!(skip_name(&message, start), None, "a pointer to {target}");
        }
        // A pointer cut short.
        let mut message = question;
        message.push(0xc0);
        assert_eq!(skip_name(&message, start), None);
    }

    #[test]
    fn a_questions_name_holds_no_pointer() {
        // A label and a pointer into it, whose bytes read as a name of their
        // own, and one whose bytes read on past the question's end.
        for label in [&[1, b'b', 0][..], &[1, b'b', 7]] {
            let mut message = vec![0x12, 0x34, RD, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            message.push(u8::try_from(label.len()).unwrap());
            message.extend_from_slice(label);
            message.extend_from_slice(&[0xc0, 13, 0, 1, 0, 1]);
            message.extend_from_slice(&[0; 8]);
            assert!(name_text(&message, HEADER).is_some(), "a name otherwise");
            assert_eq!(
                read_query(&message).unwrap_err(),
                Refusal::Answer(Rcode::FormatError),
                "{label:?}",
            );
        }
    }

    #[test]
    fn a_pointer_ends_the_name_where_it_stands() {
        // The bytes after the pointer are no part of the name it ends.
        let mut message = query("example.com");
        let start = message.len();
        message.extend_from_slice(&[0xc0, 12, 3, b'n', b'o', b't']);
        assert_eq!(skip_name(&message, start), Some(start + 2));
    }

    #[test]
    fn a_pointer_into_the_header_is_refused() {
        // Most of the header's bytes are zero here, and each of those would
        // read as the empty name.
        let mut message = query("example.com");
        let start = message.len();
        message.extend_from_slice(&[0xc0, 0]);
        for target in 0..u8::try_from(HEADER).unwrap() {
            message[start + 1] = target;
            assert_eq!(skip_name(&message, start), None, "byte {target}");
        }
    }

    /// `message` with a run of `pointers` pointers appended, the first to
    /// `base` and each further one to the one before it, and where the last
    /// of them stands.
    fn with_pointers(mut message: Vec<u8>, base: usize, pointers: usize) -> (Vec<u8>, usize) {
        let mut last = base;
        for _ in 0..pointers {
            let at = message.len();
            message.extend_from_slice(&(0xc000 | u16::try_from(last).unwrap()).to_be_bytes());
            last = at;
        }
        (message, last)
    }

    #[test]
    fn a_name_is_read_through_as_many_pointers_as_a_name_has_labels() {
        assert_eq!(MAX_POINTERS, 127);
        let (message, last) = with_pointers(query("example.com"), HEADER, MAX_POINTERS);
        assert_eq!(
            name_text(&message, last),
            Some(("example.com".to_string(), last + 2))
        );
        let (message, last) = with_pointers(query("example.com"), HEADER, MAX_POINTERS + 1);
        assert_eq!(name_text(&message, last), None);

        // The longest name, each of its labels but the first reached by a
        // pointer and the first by one more, takes every one of them.
        let mut message = vec![0; HEADER];
        let mut next = message.len();
        message.push(0);
        for _ in 0..MAX_POINTERS {
            let at = message.len();
            message.extend_from_slice(&[1, b'a']);
            // The last label is ended by the root's own byte.
            match next {
                HEADER => message.push(0),
                _ => message
                    .extend_from_slice(&(0xc000 | u16::try_from(next).unwrap()).to_be_bytes()),
            }
            next = at;
        }
        let start = message.len();
        message.extend_from_slice(&(0xc000 | u16::try_from(next).unwrap()).to_be_bytes());
        let (text, end) = name_text(&message, start).expect("the longest name");
        assert_eq!(text, vec!["a"; MAX_POINTERS].join("."));
        assert_eq!(text.len(), MAX_HOST_NAME);
        assert_eq!(end, message.len());
    }

    #[test]
    fn a_record_naming_a_longer_run_of_pointers_ends_the_search_for_an_opt_record() {
        // A query whose additional section holds a run of pointers in one
        // record's data, a record that names the run's end, and an OPT record.
        let naming = |pointers: usize| {
            let mut message = query("example.com");
            message[11] = 2;
            message.extend_from_slice(&[0, 0, 99, 0, 1, 0, 0, 0, 0]);
            message.extend_from_slice(&u16::try_from(2 * pointers).unwrap().to_be_bytes());
            let (mut message, last) = with_pointers(message, HEADER, pointers);
            message.extend_from_slice(&(0xc000 | u16::try_from(last).unwrap()).to_be_bytes());
            message.extend_from_slice(&[0, 99, 0, 1, 0, 0, 0, 0, 0, 0]);
            with_opt(message)
        };
        assert!(read_query(&naming(MAX_POINTERS - 1)).unwrap().has_opt());
        assert!(!read_query(&naming(MAX_POINTERS)).unwrap().has_opt());
    }

    #[test]
    fn a_walk_of_pointers_counts_toward_the_names_length() {
        // A chain of labels, each reached by a pointer from after it, whose
        // total runs past 255 bytes while every pointer points backwards.
        let mut message = vec![0x12, 0x34, RD, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        let mut previous: Option<u16> = None;
        for _ in 0..5 {
            let at = u16::try_from(message.len()).unwrap();
            message.push(62);
            message.extend_from_slice(&[b'a'; 62]);
            match previous {
                Some(target) => message.extend_from_slice(&(0xc000u16 | target).to_be_bytes()),
                None => message.push(0),
            }
            previous = Some(at);
        }
        let start = message.len();
        message.extend_from_slice(&(0xc000u16 | previous.unwrap()).to_be_bytes());
        message.extend_from_slice(&[0, 1, 0, 1]);
        assert_eq!(skip_name(&message, start), None, "five 63-byte labels");
    }

    /// `message` with an OPT record of a 1232-byte payload size added to its
    /// additional section.
    fn with_opt(mut message: Vec<u8>) -> Vec<u8> {
        message[11] += 1;
        message.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        message
    }

    #[test]
    fn a_failure_repeats_the_question_and_carries_no_records() {
        let message = query("example.com");
        let read = read_query(&message).unwrap();
        let reply = failure(&read, Rcode::ServerFailure);
        assert_eq!(reply.len(), read.question_end);
        assert_eq!(reply[..2], [0x12, 0x34]);
        assert_eq!(reply[2], QR | RD);
        assert_eq!(reply[3], RA | Rcode::ServerFailure as u8);
        assert_eq!(reply[4..HEADER], [0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(reply[HEADER..], message[HEADER..read.question_end]);
    }

    #[test]
    fn a_reply_to_a_query_with_an_opt_record_carries_one_of_its_own() {
        let message = with_opt(query("example.com"));
        let read = read_query(&message).unwrap();
        for reply in [failure(&read, Rcode::ServerFailure), no_records(&read)] {
            assert_eq!(
                reply[4..HEADER],
                [0, 1, 0, 0, 0, 0, 0, 1],
                "one additional record"
            );
            // The root, OPT, a 512-byte payload size, no extended code, version
            // or flags, and no options: the guest's own record is not repeated.
            assert_eq!(
                reply[read.question_end..],
                [0, 0, 41, 0x02, 0x00, 0, 0, 0, 0, 0, 0]
            );
        }
    }

    #[test]
    fn a_query_reads_its_name_type_and_opt_record() {
        let mut message = query("Example.COM");
        message[HEADER + 13..HEADER + 15].copy_from_slice(&65u16.to_be_bytes());
        let read = read_query(&message).unwrap();
        assert_eq!(read.name(), "example.com", "lowered");
        assert_eq!(read.record_type(), 65);
        assert!(!read.has_opt());
        let message = with_opt(message);
        assert!(read_query(&message).unwrap().has_opt());
        // An OPT record in the answer section makes no query.
        let mut misplaced = message.clone();
        misplaced[7] = 1;
        misplaced[11] = 0;
        assert_eq!(
            read_query(&misplaced).unwrap_err(),
            Refusal::Answer(Rcode::FormatError)
        );
        // A record that does not read ends the search.
        let mut cut = with_opt(query("example.com"));
        cut.truncate(cut.len() - 3);
        assert!(!read_query(&cut).unwrap().has_opt());
    }

    #[test]
    fn a_name_is_written_in_one_spelling() {
        let text = |labels: &[&[u8]]| {
            let mut message = vec![0; HEADER];
            for label in labels {
                message.push(u8::try_from(label.len()).unwrap());
                message.extend_from_slice(label);
            }
            message.push(0);
            name_text(&message, HEADER).map(|(text, _)| text)
        };
        assert_eq!(
            text(&[b"WWW", b"Example", b"com"]).unwrap(),
            "www.example.com"
        );
        assert_eq!(text(&[b"_dmarc", b"a-b", b"9"]).unwrap(), "_dmarc.a-b.9");
        assert_eq!(text(&[]).unwrap(), ".", "the root");
        // A dot, a space, a star, a backslash and a control byte inside a label
        // are written as escapes, so a dot is only ever a boundary.
        assert_eq!(text(&[b"x.example", b"com"]).unwrap(), "x\\046example.com");
        assert_eq!(
            text(&[b"a b", b"*", b"\\", b"\x07"]).unwrap(),
            "a\\032b.\\042.\\092.\\007"
        );
        // A name past its limit has no text.
        assert_eq!(
            text(&[&[b'a'; 63], &[b'a'; 63], &[b'a'; 63], &[b'a'; 63]]),
            None
        );
    }

    #[test]
    fn a_host_name_is_written_in_the_same_spelling() {
        assert_eq!(
            host_name_text(b"WWW.Example.com").as_deref(),
            Some("www.example.com")
        );
        assert_eq!(
            host_name_text(b"_dmarc.a-b.9.").as_deref(),
            Some("_dmarc.a-b.9"),
            "one trailing dot is dropped"
        );
        // A byte the spelling would escape refuses the name, and so does each
        // of the protocol's limits.
        for host in [
            &b"evil.example\x00.example.com"[..],
            b"a b.example",
            b"x\\046example.com",
            b"*.example.com",
            b"b\xc3\xbccher.example",
            b"",
            b".",
            b"example.com..",
            b".example.com",
            b"example..com",
        ] {
            assert_eq!(host_name_text(host), None, "{:?}", host.escape_ascii());
        }
        let label = "a".repeat(MAX_LABEL);
        assert!(host_name_text(format!("{label}.example").as_bytes()).is_some());
        assert_eq!(
            host_name_flaw(&format!("a{label}.example")),
            Some("a label of the name is longer than 63 characters")
        );
        let name = vec!["a".repeat(61); 4].join(".") + ".example";
        assert_eq!(name.len(), MAX_HOST_NAME + 2);
        assert_eq!(
            host_name_flaw(&name),
            Some("the name is longer than 253 characters")
        );
        assert!(host_name_text(&name.as_bytes()[2..]).is_some());
    }

    #[test]
    fn a_name_read_through_a_pointer_is_read_whole() {
        // The question's name, then a name made of a label and a pointer back
        // into the question's.
        let mut message = query("example.com");
        let start = message.len();
        message.extend_from_slice(&[3, b'W', b'w', b'W', 0xc0, 12]);
        assert_eq!(
            name_text(&message, start),
            Some(("www.example.com".to_string(), message.len()))
        );
    }

    #[test]
    fn a_blocked_name_is_answered_nxdomain_with_its_reason_where_edns_is_read() {
        // Without an OPT record, the code alone.
        let message = query("example.com");
        let read = read_query(&message).unwrap();
        let reply = blocked(&read, "the deny rule example.com refuses it");
        assert_eq!(reply.len(), read.question_end);
        assert_eq!(reply[3], RA | Rcode::NameError as u8);
        assert!(answers(&reply, 0x1234));

        // With one, Extended DNS Error 15 and the reason as its text.
        let message = with_opt(query("example.com"));
        let read = read_query(&message).unwrap();
        let reason = "the deny rule example.com refuses it";
        let reply = blocked(&read, reason);
        assert_eq!(reply[3], RA | Rcode::NameError as u8);
        assert_eq!(reply[4..HEADER], [0, 1, 0, 0, 0, 0, 0, 1]);
        let opt = &reply[read.question_end..];
        assert_eq!(opt[..9], [0, 0, 41, 0x02, 0x00, 0, 0, 0, 0]);
        let length = 4 + 2 + reason.len();
        assert_eq!(opt[9..11], u16::try_from(length).unwrap().to_be_bytes());
        assert_eq!(opt[11..13], [0, 15], "the Extended DNS Error option");
        assert_eq!(
            opt[13..15],
            u16::try_from(2 + reason.len()).unwrap().to_be_bytes()
        );
        assert_eq!(opt[15..17], [0, 15], "Blocked");
        assert_eq!(&opt[17..], reason.as_bytes());

        // A reason too long for 512 bytes is left out, and the code stays.
        let long = "x".repeat(OWN_REPLY);
        let reply = blocked(&read, &long);
        assert!(reply.len() <= OWN_REPLY);
        let opt = &reply[read.question_end..];
        assert_eq!(opt[9..], [0, 6, 0, 15, 0, 2, 0, 15]);
    }

    /// The wire form of a dotted name.
    fn wire(name: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        for label in name.split('.').filter(|label| !label.is_empty()) {
            bytes.push(u8::try_from(label.len()).unwrap());
            bytes.extend_from_slice(label.as_bytes());
        }
        bytes.push(0);
        bytes
    }

    /// An answer to `query`, stating `rcode`, with `records` in its answer
    /// section: each an owner, a type, a class, and its data.
    fn answer_with(query: &[u8], rcode: u8, records: &[(Vec<u8>, u16, u16, Vec<u8>)]) -> Vec<u8> {
        let read = read_query(query).unwrap();
        let mut answer = query[..read.question_end].to_vec();
        answer[2] |= QR;
        answer[3] = RA | rcode;
        answer[6..8].copy_from_slice(&u16::try_from(records.len()).unwrap().to_be_bytes());
        answer[8..HEADER].fill(0);
        for (owner, kind, class, data) in records {
            answer.extend_from_slice(owner);
            answer.extend_from_slice(&kind.to_be_bytes());
            answer.extend_from_slice(&class.to_be_bytes());
            answer.extend_from_slice(&60u32.to_be_bytes());
            answer.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
            answer.extend_from_slice(data);
        }
        answer
    }

    fn a(owner: &str, octets: [u8; 4]) -> (Vec<u8>, u16, u16, Vec<u8>) {
        (wire(owner), TYPE_A, CLASS_IN, octets.to_vec())
    }

    fn aaaa(owner: &str, address: &str) -> (Vec<u8>, u16, u16, Vec<u8>) {
        let address: std::net::Ipv6Addr = address.parse().unwrap();
        (wire(owner), TYPE_AAAA, CLASS_IN, address.octets().to_vec())
    }

    fn cname(owner: &str, target: &str) -> (Vec<u8>, u16, u16, Vec<u8>) {
        (wire(owner), TYPE_CNAME, CLASS_IN, wire(target))
    }

    fn addresses(query: &[u8], answer: &[u8]) -> Vec<String> {
        read_answer(&read_query(query).unwrap(), answer)
            .expect("an answer to the question")
            .addresses
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    fn aliases(query: &[u8], answer: &[u8]) -> Vec<String> {
        read_answer(&read_query(query).unwrap(), answer)
            .expect("an answer to the question")
            .aliases
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn an_answer_gives_the_addresses_of_the_asked_name() {
        let asked = query("example.com");
        let answer = answer_with(
            &asked,
            0,
            &[
                a("example.com", [192, 0, 2, 1]),
                a("EXAMPLE.com", [192, 0, 2, 2]),
            ],
        );
        assert_eq!(addresses(&asked, &answer), ["192.0.2.1", "192.0.2.2"]);
        // A record of an address's length the type does not take gives nothing.
        let records = [
            (wire("example.com"), TYPE_A, CLASS_IN, vec![192, 0, 2, 1, 0]),
            a("example.com", [192, 0, 2, 4]),
            aaaa("example.com", "2001:db8::1"),
            (wire("example.com"), TYPE_AAAA, CLASS_IN, vec![192, 0, 2, 3]),
        ];
        assert_eq!(
            addresses(&asked, &answer_with(&asked, 0, &records)),
            ["192.0.2.4"]
        );
        let mut asked_v6 = asked.clone();
        asked_v6[HEADER + 14] = 28;
        assert_eq!(
            addresses(&asked_v6, &answer_with(&asked_v6, 0, &records)),
            ["2001:db8::1"]
        );
    }

    #[test]
    fn an_address_record_of_another_type_than_the_question_asks_for_gives_nothing() {
        // An AAAA record answering a question for A records, an A record
        // answering one for AAAA records, and both answering a question for
        // a type no resolver holds.
        let records = [
            a("example.com", [192, 0, 2, 1]),
            aaaa("example.com", "2001:db8::1"),
        ];
        for (asked_type, given) in [(1, ["192.0.2.1"]), (28, ["2001:db8::1"])] {
            let mut asked = query("example.com");
            asked[HEADER + 14] = asked_type;
            assert_eq!(addresses(&asked, &answer_with(&asked, 0, &records)), given);
        }
        let asked = ferroday_cage_testkit::dns::query(0x1234, "example.com", 0x1234);
        assert!(addresses(&asked, &answer_with(&asked, 0, &records)).is_empty());
    }

    #[test]
    fn an_alias_chain_gives_its_addresses_for_the_asked_name() {
        let asked = query("www.example.com");
        let answer = answer_with(
            &asked,
            0,
            &[
                // Out of order, as an answer may be.
                a("edge.cdn.example", [198, 51, 100, 7]),
                cname("www.example.com", "example.cdn.example"),
                cname("example.cdn.example", "edge.cdn.example"),
                // Records for names off the chain.
                a("stray.example", [203, 0, 113, 9]),
                cname("other.example", "edge.cdn.example"),
                a("other.example", [203, 0, 113, 10]),
            ],
        );
        assert_eq!(addresses(&asked, &answer), ["198.51.100.7"]);
        assert_eq!(
            aliases(&asked, &answer),
            ["example.cdn.example", "edge.cdn.example"]
        );
    }

    #[test]
    fn an_answer_gives_its_aliases_with_addresses_or_without() {
        let asked = query("www.example.com");
        // No address: a chain the answer does not finish, its names in any
        // case.
        let answer = answer_with(
            &asked,
            0,
            &[
                cname("WWW.example.com", "Edge.CDN.example"),
                cname("edge.cdn.EXAMPLE", "far.example"),
            ],
        );
        assert!(addresses(&asked, &answer).is_empty());
        assert_eq!(
            aliases(&asked, &answer),
            ["edge.cdn.example", "far.example"]
        );
        // An answer to a question of another type, here MX's.
        let mut mail = query("www.example.com");
        let low = mail.len() - 3;
        mail[low] = 15;
        let answer = answer_with(&mail, 0, &[cname("www.example.com", "edge.example")]);
        assert_eq!(aliases(&mail, &answer), ["edge.example"]);
        // A DNAME record and the CNAME record it stands for.
        let answer = answer_with(
            &asked,
            0,
            &[
                (wire("example.com"), 39, CLASS_IN, wire("example.net")),
                cname("www.example.com", "www.example.net"),
                a("www.example.net", [192, 0, 2, 1]),
            ],
        );
        assert_eq!(aliases(&asked, &answer), ["www.example.net"]);
        assert_eq!(addresses(&asked, &answer), ["192.0.2.1"]);
        // An answer that states an error, NXDOMAIN at the end of the chain say.
        // Its addresses, where it has any, are none of the name's.
        let missing = [
            cname("www.example.com", "edge.example"),
            a("edge.example", [192, 0, 2, 1]),
        ];
        let answer = answer_with(&asked, 3, &missing);
        assert_eq!(aliases(&asked, &answer), ["edge.example"]);
        assert!(addresses(&asked, &answer).is_empty());
        // Two aliases of one name, which no zone may hold. Each is passed
        // through, and what either leads to.
        let answer = answer_with(
            &asked,
            0,
            &[
                cname("www.example.com", "first.example"),
                cname("www.example.com", "second.example"),
                cname("second.example", "third.example"),
                a("third.example", [192, 0, 2, 3]),
            ],
        );
        assert_eq!(
            aliases(&asked, &answer),
            ["first.example", "second.example", "third.example"]
        );
        assert_eq!(addresses(&asked, &answer), ["192.0.2.3"]);
        // No alias, and an alias of another name alone.
        let direct = [a("www.example.com", [192, 0, 2, 1])];
        assert!(aliases(&asked, &answer_with(&asked, 0, &direct)).is_empty());
        let other = [cname("example.com", "edge.example")];
        assert!(aliases(&asked, &answer_with(&asked, 0, &other)).is_empty());
    }

    #[test]
    fn an_answer_that_passes_through_more_than_was_read_is_cut_short() {
        let asked = query("www.example.com");
        let read = |answer: &[u8]| {
            read_answer(&read_query(&asked).unwrap(), answer).expect("an answer to the question")
        };
        // A chain of exactly the bound is read whole, and one alias more is
        // not: the last name is one no rule was shown.
        let name = |at: usize| match at {
            0 => "www.example.com".to_string(),
            at => format!("a{at}.example"),
        };
        let chain = |length: usize| -> Vec<_> {
            (0..length)
                .map(|at| cname(&name(at), &name(at + 1)))
                .collect()
        };
        let whole = read(&answer_with(&asked, 0, &chain(MAX_ALIASES)));
        assert_eq!(whole.aliases.len(), MAX_ALIASES);
        assert!(!whole.cut_short);
        let longer = read(&answer_with(&asked, 0, &chain(MAX_ALIASES + 1)));
        assert_eq!(longer.aliases.len(), MAX_ALIASES);
        assert!(longer.cut_short);
        // A chain that comes back to a name on it ends there, read whole.
        let looped = [
            cname("www.example.com", "a1.example"),
            cname("a1.example", "www.example.com"),
        ];
        assert!(!read(&answer_with(&asked, 0, &looped)).cut_short);
        // A record that does not read hides what the records behind it say.
        let mut answer = answer_with(&asked, 0, &[cname("www.example.com", "a1.example")]);
        answer[7] = 2;
        answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192]);
        let unread = read(&answer);
        assert_eq!(unread.aliases.len(), 1);
        assert!(unread.cut_short);
        // So does an alias whose target does not read: one that points forward,
        // and one that ends short of its record's data or past it. The address
        // is given for the target as a reader that takes it would spell it, and
        // is nothing to the asked name here.
        let target = wire("a1.example");
        let long = [&target[..], &[0]].concat();
        for data in [vec![0xc0, 0xff], long, target[..target.len() - 1].to_vec()] {
            let records = [
                (wire("www.example.com"), TYPE_CNAME, CLASS_IN, data),
                a("a1.example", [192, 0, 2, 1]),
            ];
            let unread = read(&answer_with(&asked, 0, &records));
            assert!(unread.cut_short, "{records:?}");
            assert_eq!(unread.aliases, []);
            assert_eq!(unread.addresses, Vec::<IpAddr>::new());
        }
    }

    #[test]
    fn an_alias_written_through_a_pointer_is_followed() {
        let asked = query("www.example.com");
        // The CNAME's target is `cdn` and a pointer to `example.com` in the
        // question, which starts at byte 16.
        let answer = answer_with(
            &asked,
            0,
            &[
                (
                    vec![0xc0, 12],
                    TYPE_CNAME,
                    CLASS_IN,
                    vec![3, b'c', b'd', b'n', 0xc0, 16],
                ),
                a("cdn.example.com", [192, 0, 2, 9]),
            ],
        );
        assert_eq!(addresses(&asked, &answer), ["192.0.2.9"]);
        // A target that runs past the record's data is no alias.
        let answer = answer_with(
            &asked,
            0,
            &[
                (
                    vec![0xc0, 12],
                    TYPE_CNAME,
                    CLASS_IN,
                    vec![3, b'c', b'd', b'n'],
                ),
                (vec![0xc0, 16], TYPE_A, CLASS_IN, vec![192, 0, 2, 9]),
            ],
        );
        assert!(addresses(&asked, &answer).is_empty());
    }

    #[test]
    fn a_looping_or_endless_chain_ends() {
        let asked = query("a.example");
        let answer = answer_with(
            &asked,
            0,
            &[
                cname("a.example", "b.example"),
                cname("b.example", "a.example"),
                a("b.example", [192, 0, 2, 1]),
            ],
        );
        assert_eq!(addresses(&asked, &answer), ["192.0.2.1"]);
        assert_eq!(aliases(&asked, &answer), ["b.example"]);
        // A chain past the aliases a resolver follows reaches no further.
        let mut records: Vec<_> = (0..=MAX_ALIASES)
            .map(|step| {
                cname(
                    &format!("n{step}.example"),
                    &format!("n{}.example", step + 1),
                )
            })
            .collect();
        let asked = query("n0.example");
        records.push(a(&format!("n{MAX_ALIASES}.example"), [192, 0, 2, 1]));
        records.push(a(&format!("n{}.example", MAX_ALIASES + 1), [192, 0, 2, 2]));
        assert_eq!(
            addresses(&asked, &answer_with(&asked, 0, &records)),
            ["192.0.2.1"]
        );
        assert_eq!(
            aliases(&asked, &answer_with(&asked, 0, &records)),
            (1..=MAX_ALIASES)
                .map(|step| format!("n{step}.example"))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn an_answer_that_is_not_to_the_question_gives_nothing() {
        let asked = query("example.com");
        let read = read_query(&asked).unwrap();
        let record = [a("example.com", [192, 0, 2, 1])];
        // An error answers the question with no address.
        assert!(addresses(&asked, &answer_with(&asked, 3, &record)).is_empty());
        // A question for another name, and one of another type, are no
        // answer to the question.
        let other = query("example.net");
        let mut answer = answer_with(&other, 0, &[a("example.net", [192, 0, 2, 1])]);
        answer[..2].copy_from_slice(&[0x12, 0x34]);
        assert_eq!(read_answer(&read, &answer), None);
        let mut typed = query("example.com");
        typed[HEADER + 14] = 28;
        assert_eq!(read_answer(&read, &answer_with(&typed, 0, &record)), None);
        // Nor are a response that repeats no question, one that repeats two,
        // and one whose question does not read, whatever records follow.
        let answer = answer_with(&asked, 0, &record);
        let question_end = read.question_end;
        let mut none = answer[..HEADER].to_vec();
        none[5] = 0;
        none.extend_from_slice(&answer[question_end..]);
        let mut twice = answer.clone();
        twice[5] = 2;
        let mut unreadable = answer.clone();
        unreadable[HEADER] = 0x40;
        for answer in [none, twice, unreadable, answer[..HEADER - 1].to_vec()] {
            assert_eq!(
                read_answer(&read, &answer),
                None,
                "{}",
                answer.escape_ascii()
            );
        }
        // A record of another class.
        let chaos = [(wire("example.com"), TYPE_A, 3, vec![192, 0, 2, 1])];
        assert!(addresses(&asked, &answer_with(&asked, 0, &chaos)).is_empty());
        // The question's name in another case is the same question.
        let mut shouted = answer_with(&asked, 0, &record);
        shouted[HEADER + 1..HEADER + 8].copy_from_slice(b"EXAMPLE");
        assert_eq!(addresses(&asked, &shouted), ["192.0.2.1"]);
    }

    #[test]
    fn a_record_that_does_not_read_ends_the_answer_section() {
        let asked = query("example.com");
        let mut answer = answer_with(
            &asked,
            0,
            &[
                a("example.com", [192, 0, 2, 1]),
                a("example.com", [192, 0, 2, 2]),
            ],
        );
        answer.truncate(answer.len() - 1);
        assert_eq!(addresses(&asked, &answer), ["192.0.2.1"]);
        // A count that overruns the message reads what is there.
        answer[7] = 200;
        assert_eq!(addresses(&asked, &answer), ["192.0.2.1"]);
    }

    #[test]
    fn a_type_is_named_as_a_zone_file_names_it() {
        assert_eq!(type_mnemonic(1), Some("A"));
        assert_eq!(type_mnemonic(28), Some("AAAA"));
        assert_eq!(type_mnemonic(65), Some("HTTPS"));
        assert_eq!(type_mnemonic(99), None);
        assert_eq!(type_mnemonic(251), Some("IXFR"));
        assert_eq!(type_mnemonic(252), Some("AXFR"));
        assert_eq!(type_mnemonic(255), Some("ANY"));
    }

    #[test]
    fn a_client_asks_for_addresses_and_service_bindings_to_connect() {
        let asking: Vec<u16> = (0..=u16::MAX)
            .filter(|&record_type| asks_to_connect(record_type))
            .collect();
        assert_eq!(asking, [1, 28, 64, 65]);
    }

    #[test]
    fn a_service_binding_answers_a_question_for_it_for_every_type_or_for_a_zone() {
        let asking: Vec<u16> = (0..=u16::MAX)
            .filter(|&record_type| asks_for_service_bindings(record_type))
            .collect();
        assert_eq!(asking, [64, 65, 251, 252, 255]);
    }

    #[test]
    fn a_truncated_reply_carries_the_nameservers_flags_and_the_answers_code() {
        let message = query("example.com");
        let read = read_query(&message).unwrap();
        // An answer under the upstream's id: authoritative, recursion offered,
        // authenticated data, NXDOMAIN, one answer record's worth of bytes.
        // The flags are the upstream's to state of its own answer, which the
        // truncated reply is not.
        let mut answer = message.clone();
        answer[..2].copy_from_slice(&[0xab, 0xcd]);
        answer[2] = QR | 0x04 | RD;
        answer[3] = RA | 0x20 | 3;
        answer[6..8].copy_from_slice(&1u16.to_be_bytes());
        answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        let reply = truncated(&read, &answer);
        assert_eq!(reply.len(), read.question_end);
        assert_eq!(
            reply[..2],
            [0x12, 0x34],
            "the guest's id, not the upstream's"
        );
        assert_eq!(reply[2], QR | TC | RD);
        assert_eq!(reply[3], RA | 3);
        assert_eq!(reply[4..HEADER], [0, 1, 0, 0, 0, 0, 0, 0]);

        // A query that carries an OPT record has one in every reply.
        let message = with_opt(message);
        let read = read_query(&message).unwrap();
        let reply = truncated(&read, &answer);
        assert_eq!(reply[4..HEADER], [0, 1, 0, 0, 0, 0, 0, 1]);
        assert_eq!(
            reply[read.question_end..],
            [0, 0, 41, 0x02, 0x00, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn an_answer_to_another_operation_is_no_answer() {
        let asked = query("example.com");
        let mut answer = answer_with(&asked, 0, &[a("example.com", [192, 0, 2, 1])]);
        assert!(read_answer(&read_query(&asked).unwrap(), &answer).is_some());
        // An inverse query's operation code, and a status request's.
        for opcode in [1u8, 2] {
            answer[2] = (answer[2] & !OPCODE) | (opcode << 3);
            assert!(
                read_answer(&read_query(&asked).unwrap(), &answer).is_none(),
                "operation {opcode}"
            );
        }
    }

    /// `answer` with an authority record and then an OPT record whose TTL is
    /// `ttl`, the response code's upper bits first.
    fn with_answer_opt(mut answer: Vec<u8>, ttl: [u8; 4]) -> Vec<u8> {
        answer[8..HEADER].copy_from_slice(&[0, 1, 0, 1]);
        answer.extend_from_slice(&wire("example.com"));
        answer.extend_from_slice(&[0, 2, 0, 1, 0, 0, 0, 60]);
        let server = wire("ns.example.com");
        answer.extend_from_slice(&u16::try_from(server.len()).unwrap().to_be_bytes());
        answer.extend_from_slice(&server);
        answer.extend_from_slice(&[0, 0, 41, 0x10, 0x00]);
        answer.extend_from_slice(&ttl);
        answer.extend_from_slice(&[0, 0]);
        answer
    }

    #[test]
    fn an_answer_stating_an_edns_error_gives_no_address() {
        let asked = query("www.example.com");
        let records = [
            cname("www.example.com", "edge.cdn.example"),
            a("edge.cdn.example", [198, 51, 100, 7]),
        ];
        let answer = answer_with(&asked, 0, &records);
        // An OPT record with DNSSEC OK set and the response code's upper bits
        // clear changes nothing.
        let fine = with_answer_opt(answer.clone(), [0, 0, 0x80, 0]);
        assert_eq!(addresses(&asked, &fine), ["198.51.100.7"]);
        // BADVERS and BADCOOKIE, 16 and 23, whose lower four bits are the
        // header's: 0 and 7.
        for (upper, lower) in [(1, 0), (1, 7)] {
            let mut failed = with_answer_opt(answer.clone(), [upper, 0, 0, 0]);
            failed[3] = RA | lower;
            assert!(addresses(&asked, &failed).is_empty(), "{upper}, {lower}");
            assert_eq!(aliases(&asked, &failed), ["edge.cdn.example"]);
        }
    }

    #[test]
    fn an_answer_is_matched_by_its_id_and_its_qr_bit() {
        let mut answer = query("example.com");
        assert!(!answers(&answer, 0x1234), "a query is no answer");
        answer[2] |= QR;
        assert!(answers(&answer, 0x1234));
        assert!(!answers(&answer, 0x1235));
        assert!(!answers(&answer[..HEADER - 1], 0x1234));
    }
}
