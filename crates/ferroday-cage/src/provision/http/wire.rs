//! An HTTP/1.1 response read as it arrives: its status line ([`read_status`]),
//! its field sections ([`read_headers`]) and the body they frame
//! ([`read_body`]), each held to a limit of its own, since the mirror that
//! sends them is not trusted.

use std::io::{self, BufRead, Read, Write};

/// How much of a response's own body is read off, where the response is a
/// redirect or a refusal rather than the resource, so the connection can serve
/// the next request. Nothing here reads it, so the only question the number
/// answers is how large a page is worth keeping a connection for; a redirect
/// or error page is a few hundred bytes of HTML and this is far above any of
/// them.
const MAX_SET_ASIDE_BODY: u64 = 64 * 1024;

/// The ceiling on a single framing line — the status line, a header line, or a
/// chunk-size line. Real ones are a few hundred bytes at most; a larger one is
/// a hostile or broken mirror, not a legitimate response. Bounding each line
/// keeps a mirror from driving unbounded buffering with one enormous line,
/// which the body cap alone does not cover.
const MAX_LINE: usize = 16 * 1024;

/// The most lines a field section is read for, the blank line that ends it
/// included, so at most 255 field lines. Bounds a slowloris mirror that
/// dribbles endless headers within the per-read timeout.
const MAX_HEADERS: usize = 256;

/// The response headers this client acts on.
#[derive(Debug, Default)]
pub(super) struct Headers {
    pub(super) content_length: Option<u64>,
    pub(super) chunked: bool,
    pub(super) location: Option<String>,
    /// The content codings the response applied other than `identity`, as the
    /// server spelled them and in its order, joined by a comma where it applied
    /// more than one.
    pub(super) content_coding: Option<String>,
    /// Whether the peer said it will close the connection after this response.
    ///
    /// HTTP/1.1 keeps a connection open unless a response says otherwise, so
    /// this is what decides whether the connection can be held for the next
    /// request.
    pub(super) close: bool,
}

/// Reads one line through its newline into `line`, capping its length at
/// [`MAX_LINE`]. Returns the bytes read, zero at end of stream. A line over the
/// cap is a hostile or broken mirror, refused rather than buffered.
///
/// A byte that is not UTF-8 is read as U+FFFD rather than refused. RFC 9110
/// permits such bytes, obs-text, in a field's value and in a status line's
/// reason phrase, and treats the value as opaque. No field this client acts on
/// can hold one and still be read as a value it acts on: a number or a coding
/// with U+FFFD in it is refused as malformed, a `Location` holding one is a URL
/// no request line can carry, and `Connection` matches `close` alone.
fn read_line_limited<R: BufRead>(reader: &mut R, line: &mut String) -> io::Result<usize> {
    // Reading one byte past the cap distinguishes a line exactly at the cap
    // from one that overruns it.
    let mut bytes = Vec::new();
    let read = reader
        .take(MAX_LINE as u64 + 1)
        .read_until(b'\n', &mut bytes)?;
    if bytes.len() > MAX_LINE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "a response line exceeded the length cap",
        ));
    }
    line.push_str(&String::from_utf8_lossy(&bytes));
    Ok(read)
}

/// Reads one line of a response's head or of a trailer section, without its
/// line terminator. `part` names what it is read from, in a failure.
///
/// The terminator is CRLF, or a bare LF, which RFC 9112 section 2.2 has a
/// recipient take for one and a script that writes its own head sends. Nothing
/// else is taken off the line. Whitespace a line ends with is the line's, and a
/// line of nothing but whitespace is not the blank line that ends a section.
///
/// A CR or a NUL anywhere else in the line is refused, as RFC 9110 section 5.5
/// has it: two readers that disagree on whether a CR ends the line disagree on
/// where the head ends, and so on where the next response begins.
fn read_head_line<R: BufRead>(reader: &mut R, part: &str) -> io::Result<String> {
    let mut line = String::new();
    read_line_limited(reader, &mut line)?;
    let Some(text) = line.strip_suffix('\n') else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("the response ended inside the {part}"),
        ));
    };
    let text = text.strip_suffix('\r').unwrap_or(text);
    if text.contains(['\r', '\0']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the {part} holds a bare CR or a NUL"),
        ));
    }
    line.truncate(text.len());
    Ok(line)
}

/// The whitespace a field line may hold around its value, RFC 9110's `OWS`,
/// and nothing a Unicode reading of whitespace adds to it.
const OWS: [char; 2] = [' ', '\t'];

/// Whether `name` is a field name: a non-empty token (RFC 9110 section 5.6.2).
fn is_field_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

/// The members of a comma-separated list a field's value holds, empty ones left
/// out (RFC 9110 section 5.6.1.2).
fn tokens(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(',')
        .map(|member| member.trim_matches(OWS))
        .filter(|member| !member.is_empty())
}

/// A response's status line.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Status {
    /// Major and minor, as `HTTP/<major>.<minor>` spells them.
    pub(super) version: (u8, u8),
    pub(super) code: u16,
}

/// Reads and parses the status line.
///
/// The version token is parsed, not merely skipped over. Reading the second
/// word of any line that happens to parse as a number would take a mail or SSH
/// server's greeting for a response — the digest chain makes that harmless, but
/// a mirror URL pointed at the wrong port then fails somewhere further on
/// instead of saying what it found. The version itself is acted on in one
/// place: whether the connection can be held for another request. The code is
/// three digits and nothing else, since whether a body follows turns on it.
pub(super) fn read_status<R: BufRead>(reader: &mut R) -> io::Result<Status> {
    let line = read_head_line(reader, "status line")?;
    let malformed = || io::Error::new(io::ErrorKind::InvalidData, "malformed status line");
    let mut words = line.split_whitespace();
    let version = words.next().and_then(parse_version).ok_or_else(malformed)?;
    let code = words
        .next()
        .filter(|code| code.len() == 3)
        .and_then(crate::number::digits)
        .ok_or_else(malformed)?;
    Ok(Status { version, code })
}

/// Parses an `HTTP/<major>.<minor>` version token, which RFC 9112 spells with
/// exactly one digit on each side of the dot.
fn parse_version(token: &str) -> Option<(u8, u8)> {
    // Split as bytes: the token is arbitrary input, and slicing a `str` at a
    // fixed index would panic where that index is not a character boundary.
    let (name, version) = token.as_bytes().split_at_checked(5)?;
    if !name.eq_ignore_ascii_case(b"HTTP/") {
        return None;
    }
    match version {
        [major, b'.', minor] if major.is_ascii_digit() && minor.is_ascii_digit() => {
            Some((major - b'0', minor - b'0'))
        }
        _ => None,
    }
}

/// Reads a field section, handing each field's name and value to `field` and
/// stopping at the blank line that ends it. `section` names it in a failure.
///
/// A response has two: the headers, and the trailer section that follows a
/// chunked body. They are the same grammar and carry the same hazards, so they
/// are read the same way — all that differs is what a caller does with a line.
///
/// Only the blank separator ends a section. A stream that ends inside one is
/// a truncated response — an overloaded backend, a proxy that dropped the
/// response — and is refused rather than read as a complete section with no
/// framing, which would deliver an empty body as a successful fetch.
///
/// A line that is no field line is refused rather than passed over: one without
/// a colon, or with anything but a token for its name, whitespace before the
/// colon included. RFC 9112 section 5.1 allows none there. A reader that passed
/// over `Content-Length : 5`, and one that read it, would frame two bodies from
/// one response. The value is handed on without the whitespace around it.
///
/// A line beginning with a space or a tab continues the field before it, the
/// obsolete line folding RFC 9112 section 5.2 has a recipient replace with a
/// space before reading the value. Read as a field of its own, a folded line
/// holding a colon would be a header the server did not send, framing
/// included. A field is therefore handed on only once the next line shows it
/// is not continued, and a continuation with nothing before it is refused.
fn read_field_section<R: BufRead>(
    reader: &mut R,
    section: &str,
    mut field: impl FnMut(&str, &str) -> io::Result<()>,
) -> io::Result<()> {
    let malformed = |reason: &str| io::Error::new(io::ErrorKind::InvalidData, reason.to_string());
    let mut complete = |line: &str| match line.split_once(':') {
        Some((name, value)) if is_field_name(name) => field(name, value.trim_matches(OWS)),
        _ => Err(malformed(&format!(
            "the {section} holds a line that is no field line"
        ))),
    };
    // The field line read last, held until the next line shows whether it is
    // continued.
    let mut held: Option<String> = None;
    for _ in 0..MAX_HEADERS {
        let line = read_head_line(reader, section)?;
        if line.starts_with(OWS) {
            let Some(continued) = held.as_mut() else {
                return Err(malformed(&format!(
                    "the {section} begins with a continuation line"
                )));
            };
            continued.push(' ');
            continued.push_str(line.trim_matches(OWS));
            if continued.len() > MAX_LINE {
                return Err(malformed(&format!(
                    "a folded line of the {section} exceeded the length cap"
                )));
            }
            continue;
        }
        if let Some(held) = held.take() {
            complete(&held)?;
        }
        if line.is_empty() {
            return Ok(());
        }
        held = Some(line);
    }
    // More field lines than the cap without a blank separator: a hostile or
    // broken mirror, refused rather than read on.
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("the response sent more lines in the {section} than the cap"),
    ))
}

/// Reads the response headers up to the blank separator line.
pub(super) fn read_headers<R: BufRead>(reader: &mut R) -> io::Result<Headers> {
    let mut headers = Headers::default();
    // Whether the response carries a Transfer-Encoding at all.
    let mut coded = false;
    read_field_section(reader, "header section", |name, value| {
        if name.eq_ignore_ascii_case("content-length") {
            // Content-Length is framing, not decoration: a value that does
            // not parse, or a repeat that contradicts the first, leaves the
            // body's extent unknown. Reading such a response to end of
            // stream would turn a truncation into a short, successful body,
            // so it is refused instead.
            let length = crate::number::digits::<u64>(value).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "malformed Content-Length")
            })?;
            if headers.content_length.is_some_and(|first| first != length) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the response repeated Content-Length with a different value",
                ));
            }
            headers.content_length = Some(length);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            // A list of codings, which repeated field lines extend. This
            // client offers to read none but `chunked`, and a server may
            // apply no other unless offered. Any other coding, or `chunked`
            // twice, leaves the body unreadable here, so it is refused
            // rather than handed on as the resource. Matched by token: a
            // substring match would take `notchunked` for the one coding
            // that is understood.
            coded = true;
            for coding in tokens(value) {
                if !coding.eq_ignore_ascii_case("chunked") || headers.chunked {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "the response applied a transfer coding other than one chunked \
                         coding, which this client does not read",
                    ));
                }
                headers.chunked = true;
            }
        } else if name.eq_ignore_ascii_case("location") {
            headers.location = Some(value.to_string());
        } else if name.eq_ignore_ascii_case("content-encoding") {
            // A list of codings, which repeated field lines extend. The head
            // they arrive in is bounded, and so are they.
            for coding in tokens(value).filter(|coding| !coding.eq_ignore_ascii_case("identity")) {
                match &mut headers.content_coding {
                    Some(codings) => {
                        codings.push_str(", ");
                        codings.push_str(coding);
                    }
                    None => headers.content_coding = Some(coding.to_string()),
                }
            }
        } else if name.eq_ignore_ascii_case("connection")
            && tokens(value).any(|token| token.eq_ignore_ascii_case("close"))
        {
            // The peer will close after this response, so the connection is
            // not one to hold for the next request. A comma-separated list
            // is legal here and `close` may be anywhere in it.
            headers.close = true;
        }
        Ok(())
    })?;
    // A Transfer-Encoding says that something other than a Content-Length frames
    // the body, whatever it names. One that names no coding says nothing about
    // what does, and reading on by a Content-Length beside it, or to end of
    // stream, would be a guess.
    if coded && !headers.chunked {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the response carried a Transfer-Encoding that names no transfer coding",
        ));
    }
    // Two framings in one response are two answers to where the body ends.
    // This client would take the chunked one, as it is required to, but an
    // intermediary that took the other disagrees about where the *next*
    // response begins — and a connection held across that disagreement serves
    // the following request whatever the two left behind. It is the shape a
    // response-splitting attack has, and it is refused for the same reason a
    // self-contradicting Content-Length is: framing a recipient has to guess at
    // is not framing.
    if headers.chunked && headers.content_length.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the response declared both chunked framing and a Content-Length",
        ));
    }
    Ok(headers)
}

/// Reads the trailer section that ends a chunked body, discarding its fields.
///
/// The section is there even when it carries none: RFC 9112 ends it with a
/// blank line either way, so a chunked response is not fully read until that
/// line has been. Stopping at the last chunk costs nothing on a connection
/// about to be closed and poisons one held for the next request, whose status
/// line is then read from what this response left on the socket.
///
/// The fields themselves are discarded because nothing here acts on one, and
/// the fields that would matter — framing above all — are not allowed to appear
/// in a trailer.
fn read_trailers<R: BufRead>(reader: &mut R) -> io::Result<()> {
    read_field_section(reader, "trailer section", |_, _| Ok(()))
}

/// Reads off the body of a response that is not the resource, a redirect or a
/// refusal, answering whether the connection it came on can serve the next
/// request.
///
/// Such a body is framed like any other, and the connection is reusable only
/// once it has been read: a reader left part way through a body reads the next
/// response from the middle of this one. It is neither delivered nor held to
/// the resource's cap, only to [`MAX_SET_ASIDE_BODY`], and a longer one costs
/// the connection and nothing more.
///
/// A `204` or a `304` carries no body whatever its framing headers say (RFC
/// 9112 section 6.3), so there is nothing to read. Reading the length a `304`
/// states would wait on bytes the server never sends.
pub(super) fn set_aside<R: BufRead>(reader: &mut R, code: u16, headers: &Headers) -> bool {
    match code {
        204 | 304 => true,
        _ => read_body(reader, headers, &mut io::sink(), MAX_SET_ASIDE_BODY).is_ok(),
    }
}

/// Reads one response body, however it is framed, into `sink`.
///
/// `cap` is what this resource may weigh -- the signed length where one is
/// stated, `MAX_BODY` otherwise -- and every path streams through a writer held
/// to it, so a hostile mirror cannot drive unbounded buffering by announcing a
/// huge framing or never closing the connection.
pub(super) fn read_body<R: BufRead>(
    reader: &mut R,
    headers: &Headers,
    sink: &mut dyn Write,
    cap: u64,
) -> io::Result<()> {
    let mut sink = crate::provision::LimitedWriter::new(sink, cap);
    if headers.chunked {
        read_chunked(reader, &mut sink)
    } else if let Some(length) = headers.content_length {
        if length > cap {
            // The refusal `LimitedWriter` makes when a body runs past the cap,
            // made here before a byte is read because this response said in
            // advance how big it was. Reported as that one is, so what a walk
            // over several mirrors makes of it does not depend on the framing
            // this mirror chose.
            return Err(crate::provision::fetch::overlong(format!(
                "the response is {length} bytes, over the {cap}-byte cap"
            )));
        }
        read_sized(reader, length, &mut sink)
    } else {
        // No framing: the body runs to end of stream, which the peer's own
        // `Connection: close` is what promises.
        io::copy(reader, &mut sink).map(|_| ())
    }
}

/// Copies exactly `length` bytes from `reader` to `sink`, refusing a stream
/// that ends before them as a truncated body.
fn read_sized<R: Read>(reader: &mut R, length: u64, sink: &mut dyn Write) -> io::Result<()> {
    let copied = io::copy(&mut reader.take(length), sink)?;
    if copied != length {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the body ended before Content-Length",
        ));
    }
    Ok(())
}

/// What the line stating a chunk's size may hold before it counts against
/// [`MAX_CHUNK_OVERHEAD`]: room for the digits of any size a chunk has, padded
/// as some servers pad one, and for a short extension.
const CHUNK_LINE_FREE: u64 = 16;

/// The most that a chunked body's size lines may hold, over the whole body,
/// past what its chunks account for.
///
/// A chunk accounts for [`CHUNK_LINE_FREE`] bytes of its own line and for twice
/// its size, so a server that signs each chunk in an extension spends none of
/// this, and neither does one that sends small chunks. What does is padding: a
/// line of [`MAX_LINE`] for each byte of body, in extensions or in the leading
/// zeros of a size, is sixteen thousand times the body, read and discarded
/// where the cap on the body counts none of it.
const MAX_CHUNK_OVERHEAD: u64 = 16 * 1024;

/// Decodes a chunked transfer-encoded body into `sink`.
///
/// The lines a chunk is framed by end in CRLF and nothing else: the bare LF a
/// head's line may end in is not one RFC 9112 lets a recipient take for the end
/// of a chunk's, and a reader that took one for part of an extension would find
/// the chunk beginning somewhere else. What an extension says is not read, and
/// what it costs is counted ([`MAX_CHUNK_OVERHEAD`]).
fn read_chunked<R: BufRead>(reader: &mut R, sink: &mut dyn Write) -> io::Result<()> {
    let malformed = |reason: &str| io::Error::new(io::ErrorKind::InvalidData, reason.to_string());
    let cut_short = || {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the body ended inside its chunked framing",
        )
    };
    let mut overhead = 0u64;
    loop {
        let mut line = String::new();
        read_line_limited(reader, &mut line)?;
        if !line.ends_with('\n') {
            return Err(cut_short());
        }
        let stated = line
            .strip_suffix("\r\n")
            .filter(|stated| !stated.contains(['\r', '\0']))
            .ok_or_else(|| malformed("a chunk's size is not a line of its own"))?;
        // The chunk size is hex, before any `;`-delimited extension. A server
        // may pad it, and the whitespace an extension may begin with reads as
        // such padding.
        let size = stated.split(';').next().unwrap_or("").trim_end_matches(OWS);
        let size: u64 =
            crate::number::digits_in(size, 16).ok_or_else(|| malformed("malformed chunk size"))?;
        overhead = (overhead + stated.len() as u64)
            .saturating_sub(size.saturating_mul(2).saturating_add(CHUNK_LINE_FREE));
        if overhead > MAX_CHUNK_OVERHEAD {
            return Err(malformed(
                "the body's chunks are framed in more bytes than they hold",
            ));
        }
        if size == 0 {
            // The last chunk is followed by the trailer section, which is part
            // of this response and not of the next one.
            return read_trailers(reader);
        }
        // Stream the chunk body in bounded pieces (`io::copy` uses a fixed
        // internal buffer) rather than allocating the whole announced size up
        // front, so a huge chunk-size line cannot force a large allocation.
        let copied = io::copy(&mut reader.take(size), sink)?;
        if copied != size {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the chunk ended before its declared size",
            ));
        }
        // Each chunk body is followed by a bare CRLF, which is all that is read
        // of what stands where it belongs.
        let mut terminator = [0u8; 2];
        match reader.read_exact(&mut terminator) {
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Err(cut_short()),
            read => read?,
        }
        if terminator != *b"\r\n" {
            return Err(malformed("a chunk was not terminated by a bare CRLF"));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::BufReader;

    use super::*;

    #[test]
    fn chunked_bodies_decode() {
        let body = "4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        let mut reader = BufReader::new(body.as_bytes());
        let mut out = Vec::new();
        read_chunked(&mut reader, &mut out).unwrap();
        assert_eq!(out, b"Wikipedia");
    }

    #[test]
    fn an_oversized_chunk_is_capped_not_buffered() {
        // A chunk announces 16 MiB but only a little data follows. Decoding
        // fails at the sink's ceiling rather than allocating the announced
        // size, proving a hostile chunk framing cannot force a large buffer.
        let mut body = Vec::new();
        body.extend_from_slice(b"1000000\r\n"); // 0x1000000 = 16 MiB announced
        body.extend_from_slice(&[b'x'; 64]);
        let mut reader = BufReader::new(&body[..]);
        let mut out = Vec::new();
        let mut limited = crate::provision::LimitedWriter::new(&mut out, 8);
        let err = read_chunked(&mut reader, &mut limited).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(out.len() <= 8, "no more than the ceiling was buffered");
    }

    #[test]
    fn an_oversized_chunk_terminator_is_rejected() {
        // A chunk body is followed by an unbounded run of bytes where the bare
        // CRLF terminator belongs. The decoder refuses it at the first two rather
        // than buffering without bound.
        let mut body = Vec::new();
        body.extend_from_slice(b"4\r\nWiki"); // one 4-byte chunk...
        body.extend_from_slice(&vec![b'x'; MAX_LINE + 10]); // ...then no terminator
        let mut reader = BufReader::new(&body[..]);
        let mut out = Vec::new();
        let err = read_chunked(&mut reader, &mut out).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_non_crlf_chunk_terminator_is_rejected() {
        // Even within the cap, the terminator must be a bare CRLF; stray bytes
        // there signal a broken or hostile framing.
        let body = "4\r\nWikiGARBAGE\r\n0\r\n\r\n";
        let mut reader = BufReader::new(body.as_bytes());
        let mut out = Vec::new();
        let err = read_chunked(&mut reader, &mut out).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        // A run of line ends is not the one line end, and a stream that stops
        // before it has not ended the chunk.
        for body in ["4\r\nWiki\r\r\n0\r\n\r\n", "4\r\nWiki\n0\r\n\r\n"] {
            let err =
                read_chunked(&mut BufReader::new(body.as_bytes()), &mut Vec::new()).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{body:?}");
        }
        for body in ["", "4", "4\r", "4\r\nWi", "4\r\nWiki", "4\r\nWiki\r"] {
            let err =
                read_chunked(&mut BufReader::new(body.as_bytes()), &mut Vec::new()).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof, "{body:?}");
        }
    }

    #[test]
    fn a_chunks_size_is_a_line_that_ends_in_crlf() {
        // A reader that takes a bare LF for the end of the line and one that takes
        // it for part of an extension find the chunk beginning in two places.
        for body in [
            "4\nWiki\r\n0\r\n\r\n",
            "4;name=value\nWiki\r\n0\r\n\r\n",
            "4;a\rb\r\nWiki\r\n0\r\n\r\n",
            "4\r\r\nWiki\r\n0\r\n\r\n",
            " 4\r\nWiki\r\n0\r\n\r\n",
            "4\u{a0}\r\nWiki\r\n0\r\n\r\n",
        ] {
            let err =
                read_chunked(&mut BufReader::new(body.as_bytes()), &mut Vec::new()).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{body:?}");
        }
        // A size its server padded is read, and so is one before an extension set
        // off by whitespace.
        for body in [
            "4   \r\nWiki\r\n0\r\n\r\n",
            "0004 ; name=value\r\nWiki\r\n0\r\n\r\n",
        ] {
            let mut out = Vec::new();
            read_chunked(&mut BufReader::new(body.as_bytes()), &mut out)
                .unwrap_or_else(|err| panic!("{body:?}: {err}"));
            assert_eq!(out, b"Wiki", "{body:?}");
        }
    }

    #[test]
    fn what_frames_a_chunked_body_is_held_to_the_body_it_frames() {
        /// A chunked body of `chunks` chunks of `size` bytes, each stated by
        /// `line` with `{}` as the size.
        fn body(chunks: usize, size: usize, line: &str) -> Vec<u8> {
            let mut body = Vec::new();
            for _ in 0..chunks {
                body.extend_from_slice(line.replace("{}", &format!("{size:x}")).as_bytes());
                body.extend_from_slice(b"\r\n");
                body.extend(std::iter::repeat_n(b'x', size));
                body.extend_from_slice(b"\r\n");
            }
            body.extend_from_slice(b"0\r\n\r\n");
            body
        }
        // A byte of body for each line, in an extension or in leading zeros: the
        // cap on the body counts the byte and not what carried it.
        let padding = "p".repeat(MAX_LINE - 64);
        for line in [
            format!("{{}};{padding}"),
            format!("{}{{}}", "0".repeat(MAX_LINE - 64)),
        ] {
            let stream = body(1024, 1, &line);
            let mut reader = &stream[..];
            let err = read_chunked(&mut reader, &mut Vec::new()).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            let read = stream.len() - reader.len();
            assert!(read <= 3 * MAX_LINE, "{read} bytes were read for nothing");
        }

        // What servers send is under it however long the body: a signature on
        // each chunk, a short extension on small ones, and chunks of one byte.
        let signed = format!("{{}};chunk-signature={}", "0".repeat(64));
        for (chunks, size, line) in [
            (4096, 8192, signed.as_str()),
            (100_000, 1, "{};ieof"),
            (100_000, 1, "{}"),
            (10_000, 16, "{};name=\"a value of some length\""),
        ] {
            let mut out = Vec::new();
            read_chunked(&mut &body(chunks, size, line)[..], &mut out)
                .unwrap_or_else(|err| panic!("{line}: {err}"));
            assert_eq!(out.len(), chunks * size, "{line}");
        }
        // One long extension is under it too.
        let line = format!("{{}};note={}", "n".repeat(8 * 1024));
        let mut out = Vec::new();
        read_chunked(&mut &body(1, 1, &line)[..], &mut out).unwrap();
        assert_eq!(out, b"x");
    }

    #[test]
    fn an_oversized_framing_line_is_rejected() {
        // A line longer than the cap with no newline is refused rather than
        // buffered without bound.
        let long = vec![b'a'; MAX_LINE + 10];
        let mut reader = BufReader::new(&long[..]);
        let mut line = String::new();
        let err = read_line_limited(&mut reader, &mut line).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn more_headers_than_the_cap_are_rejected() {
        let mut body = String::new();
        for i in 0..=MAX_HEADERS {
            body.push_str(&format!("X-Pad-{i}: v\r\n"));
        }
        // No blank separator: the section never ends.
        let mut reader = BufReader::new(body.as_bytes());
        let err = read_headers(&mut reader).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn only_an_http_status_line_is_read_as_one() {
        assert_eq!(
            read_status(&mut &b"HTTP/1.1 200 OK\r\n"[..]).unwrap(),
            Status {
                version: (1, 1),
                code: 200
            },
        );
        // The name is compared case-insensitively, and the version travels with
        // the code because whether the connection may be held turns on it.
        assert_eq!(
            read_status(&mut &b"http/1.0 404 x\r\n"[..]).unwrap(),
            Status {
                version: (1, 0),
                code: 404
            },
        );
        for line in [
            // A greeting whose second word parses as a number is not a status
            // line; a mirror URL pointed at the wrong port should say so here
            // rather than fail somewhere further on.
            &b"220 587 ESMTP ready\r\n"[..],
            &b"SSH-2.0-OpenSSH_9.9\r\n"[..],
            &b"HTTP/ 200 OK\r\n"[..],
            &b"HTTP/1.1\r\n"[..],
            &b"\r\n"[..],
            // RFC 9112 spells a version with one digit on each side of the
            // dot, and this client reads the digits, so a token that is not
            // one is refused rather than read as some version or other.
            &b"HTTP/11 200 OK\r\n"[..],
            &b"HTTP/1.x 200 OK\r\n"[..],
            &b"HTTP/1.10 200 OK\r\n"[..],
            // A non-ASCII first token must be refused, not panicked on.
            "\u{e9}\u{e9}\u{e9} 200 OK\r\n".as_bytes(),
            // A code is three digits: whether a body follows turns on it, and a
            // reader that took `0204` for another status would look for one.
            &b"HTTP/1.1 0204 No Content\r\n"[..],
            &b"HTTP/1.1 20 OK\r\n"[..],
        ] {
            let err = read_status(&mut { line }).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{line:?}");
        }
    }

    #[test]
    fn a_complete_header_section_parses() {
        let body = "Content-Length: 9\r\nLocation: /elsewhere\r\n\r\nWikipedia";
        let mut reader = BufReader::new(body.as_bytes());
        let headers = read_headers(&mut reader).unwrap();
        assert_eq!(headers.content_length, Some(9));
        assert_eq!(headers.location.as_deref(), Some("/elsewhere"));
        assert!(!headers.chunked);
        // A repeat that agrees with the first is not a contradiction.
        let mut reader =
            BufReader::new("Content-Length: 9\r\nContent-Length: 9\r\n\r\n".as_bytes());
        assert_eq!(read_headers(&mut reader).unwrap().content_length, Some(9));
    }

    #[test]
    fn a_truncated_header_section_is_rejected() {
        // A mirror that sends a status line and closes cleanly must not read as
        // a complete, unframed response: that would deliver an empty body as a
        // successful fetch.
        let mut reader = BufReader::new("Server: mirror\r\n".as_bytes());
        let err = read_headers(&mut reader).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn an_unusable_content_length_is_rejected() {
        for body in [
            "Content-Length: abc\r\n\r\n",                     // not a number
            "Content-Length: 18446744073709551616\r\n\r\n",    // past u64
            "Content-Length: 9\r\nContent-Length: 10\r\n\r\n", // contradictory
            "Content-Length: +9\r\n\r\n",                      // a sign
            "Content-Length:\r\n\r\n",                         // empty
            "Content-Length: 9\u{a0}\r\n\r\n",                 // not OWS
        ] {
            let mut reader = BufReader::new(body.as_bytes());
            let err = read_headers(&mut reader).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{body:?}");
        }
    }

    #[test]
    fn a_chunk_size_is_hex_digits_and_nothing_else() {
        // A sign is no part of `1*HEXDIG`, and the size decides where the chunk
        // ends. An extension after a `;` is still read past.
        for body in ["+4\r\nWiki\r\n0\r\n\r\n", "\r\nWiki\r\n0\r\n\r\n"] {
            let mut reader = BufReader::new(body.as_bytes());
            let err = read_chunked(&mut reader, &mut Vec::new()).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{body:?}");
        }
        let mut reader = BufReader::new("4;name=value\r\nWiki\r\n0\r\n\r\n".as_bytes());
        let mut out = Vec::new();
        read_chunked(&mut reader, &mut out).unwrap();
        assert_eq!(out, b"Wiki");
    }

    #[test]
    fn transfer_codings_are_read_as_a_list_of_tokens() {
        // `chunked` is the one coding this client reads, and it is matched as
        // a token in the comma-separated list, across repeated field lines.
        for body in [
            "Transfer-Encoding: chunked\r\n\r\n",
            "Transfer-Encoding: Chunked\r\n\r\n",
            "Transfer-Encoding: , chunked\r\n\r\n",
        ] {
            let mut reader = BufReader::new(body.as_bytes());
            assert!(read_headers(&mut reader).unwrap().chunked, "{body:?}");
        }
        // A coding it does not read leaves the body unreadable, a substring is
        // not the token, and chunked twice is not a framing a sender may use.
        for body in [
            "Transfer-Encoding: gzip, chunked\r\n\r\n",
            "Transfer-Encoding: notchunked\r\n\r\n",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
            "Transfer-Encoding: identity\r\n\r\n",
            // A field that names no coding at all still says that a
            // Content-Length does not frame the body, and not what does.
            "Transfer-Encoding:\r\n\r\n",
            "Transfer-Encoding: ,\r\nContent-Length: 5\r\n\r\n",
            // The whitespace around a token is a space or a tab, and U+00A0 is
            // no part of one.
            "Transfer-Encoding: \u{a0}chunked\r\n\r\n",
        ] {
            let mut reader = BufReader::new(body.as_bytes());
            let err = read_headers(&mut reader).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{body:?}");
        }
    }

    #[test]
    fn a_folded_field_line_continues_the_field_before_it() {
        // A line beginning with whitespace continues the previous field's
        // value. Read as a field of its own, this one would be a framing header
        // the server did not send.
        let body = "X-Note: first\r\n Content-Length: 99\r\n\r\n";
        let mut reader = BufReader::new(body.as_bytes());
        let headers = read_headers(&mut reader).unwrap();
        assert_eq!(headers.content_length, None);

        // A folded value is read whole, so a framing field split across lines
        // is read as one.
        let mut reader = BufReader::new("Location: /a\r\n\t/b\r\n\r\n".as_bytes());
        assert_eq!(
            read_headers(&mut reader).unwrap().location.as_deref(),
            Some("/a /b")
        );

        // A continuation with no field before it continues nothing.
        let mut reader = BufReader::new(" Content-Length: 9\r\n\r\n".as_bytes());
        let err = read_headers(&mut reader).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_line_of_whitespace_continues_a_field_rather_than_ending_the_section() {
        // Only a line holding nothing at all ends a section. Taken for one, the
        // line of spaces here left the Content-Length after it to be read as the
        // body, which a response framed by it does not begin with.
        for blank in [" ", "   ", "\t", " \t "] {
            let body = format!("X-Note: first\r\n{blank}\r\nContent-Length: 9\r\n\r\nWikipedia");
            let mut reader = BufReader::new(body.as_bytes());
            let headers =
                read_headers(&mut reader).unwrap_or_else(|err| panic!("{blank:?}: {err}"));
            assert_eq!(headers.content_length, Some(9), "{blank:?}");
            let mut rest = String::new();
            reader.read_to_string(&mut rest).unwrap();
            assert_eq!(rest, "Wikipedia", "{blank:?}");
        }
        // Nor does one of what Unicode calls whitespace and HTTP does not, which
        // begins no continuation either.
        for blank in ["\u{b}", "\u{c}", "\u{85}", "\u{a0}"] {
            let body = format!("X-Note: first\r\n{blank}\r\nContent-Length: 9\r\n\r\nWikipedia");
            let err = read_headers(&mut BufReader::new(body.as_bytes())).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{blank:?}");
        }
    }

    #[test]
    fn a_line_that_is_no_field_line_is_refused() {
        // Each of these is a line one reader of the response passes over and
        // another reads as framing, so it is refused wherever it stands: a
        // connection held past it would serve the next request from a place the
        // two disagree about.
        for line in [
            "Content-Length : 5",
            "Content-Length\t: 5",
            "Content Length: 5",
            "Content-Length",
            "no colon at all",
            ": no name",
            "Content-L\u{e9}ngth: 5",
            "(Content-Length): 5",
        ] {
            let section = format!("X-Note: first\r\n{line}\r\n\r\n");
            let err = read_headers(&mut BufReader::new(section.as_bytes())).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{line:?}");
            let err = read_trailers(&mut BufReader::new(section.as_bytes())).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{line:?}");
        }
        // A field with no value is a field line, and so is one whose name holds
        // any character of a token.
        let section = "X-Empty:\r\nX-1_!#$%&'*+.^`|~:v\r\nContent-Length:9\r\n\r\n";
        let headers = read_headers(&mut BufReader::new(section.as_bytes())).unwrap();
        assert_eq!(headers.content_length, Some(9));
    }

    #[test]
    fn a_head_holding_a_bare_cr_or_a_nul_is_refused() {
        // A reader that takes a bare CR for the end of a line reads another head
        // from these bytes than one that does not.
        for section in [
            "X-Note: first\r\n\r\r\nContent-Length: 9\r\n\r\n",
            "X-Note: first\rContent-Length: 9\r\n\r\n",
            "X-Note: first\r\r\n\r\n",
            "X-Note: fi\0rst\r\n\r\n",
        ] {
            let err = read_headers(&mut BufReader::new(section.as_bytes())).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{section:?}");
        }
        let err = read_status(&mut &b"HTTP/1.1 200 OK\r\r\n"[..]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_head_cut_short_inside_its_last_line_is_rejected() {
        // The blank line ends the head once its terminator has arrived. Taken as
        // whole without it, a response cut there is an empty body, or none, where
        // a length or an end of stream frames it.
        for section in ["Content-Length: 0\r\n\r", "Content-Length: 0\r\n "] {
            let err = read_headers(&mut BufReader::new(section.as_bytes())).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof, "{section:?}");
        }
        for line in [&b""[..], b"HTTP/1.1 200 OK", b"HTTP/1.1 200 OK\r"] {
            let err = read_status(&mut { line }).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof, "{line:?}");
        }
    }
}
