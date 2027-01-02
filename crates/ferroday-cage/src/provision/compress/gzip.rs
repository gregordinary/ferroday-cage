//! The gzip format (RFC 1952) around `miniz_oxide`'s deflate: one member
//! decoded at a time, and a document encoded as one member.
//!
//! A gzip member is a header, a raw deflate stream, and an eight-byte trailer
//! holding the CRC-32 and the length, modulo 2^32, of what the stream decodes
//! to. The deflate stream is `miniz_oxide`'s to decode and encode; the framing
//! around it, the CRC-32 included, is read and written here, in safe Rust. So
//! the code that decodes a member is the same in every build: what a build
//! enables of a gzip crate elsewhere in its dependency graph cannot select
//! another decoder for this one.
//!
//! [`Member`] decodes one member and consumes no more of its source than the
//! member holds, which is what lets a caller find where the next one begins:
//! [`GzipReader`](super::GzipReader) walks a stream's members through it, and
//! an apk's segments are members whose boundaries carry the format's digests.

use std::io::{self, BufRead, Read};

use miniz_oxide::inflate::stream::{InflateState, inflate};
use miniz_oxide::{DataFormat, MZError, MZFlush, MZStatus};

/// The two bytes every gzip member begins with.
const MAGIC: [u8; 2] = [0x1f, 0x8b];

/// The compression method a header names for deflate, the only one defined.
const DEFLATE: u8 = 8;

/// The header flag saying the member's data is probably text. It changes
/// nothing about how the member decodes.
#[cfg(test)]
const FTEXT: u8 = 0x01;

/// The header flag saying a CRC-16 of the header follows it.
const FHCRC: u8 = 0x02;

/// The header flag saying an extra field follows the fixed header.
const FEXTRA: u8 = 0x04;

/// The header flag saying a zero-terminated original file name follows.
const FNAME: u8 = 0x08;

/// The header flag saying a zero-terminated comment follows.
const FCOMMENT: u8 = 0x10;

/// The header flags RFC 1952 reserves, which a reader must refuse.
const RESERVED: u8 = 0xe0;

/// The length of a member's fixed header.
const FIXED_HEADER: usize = 10;

/// The length of a member's trailer: the CRC-32, then the length.
const TRAILER: usize = 8;

/// A decoder of one gzip member from `source`, consuming exactly the member.
///
/// Read through it to the end, and it has held the member's data to the CRC-32
/// and the length its trailer states, and left `source` on the byte after the
/// trailer: deflate's own end marker says where the compressed data stops, and
/// `miniz_oxide` gives back any byte it read past it.
/// [`into_inner`](Self::into_inner) hands `source` back there.
///
/// The header's optional fields, an extra field, a file name and a comment,
/// are skipped rather than kept: nothing here reads them, so their length
/// costs only the reading of them. A header CRC, where the header carries
/// one, is checked; a reserved flag is refused, as RFC 1952 requires.
///
/// A failure of `source` is returned as `source` returned it, and the decoder
/// is left where it was, so a read that was interrupted resumes. A member the
/// decoder refuses, malformed or cut short, ends the decode: every later read
/// fails again rather than answering the end of a member it has refused.
pub(crate) struct Member<R> {
    /// What the member is read from.
    source: R,
    /// The deflate decoder's state. Boxed, as `miniz_oxide` advises: it holds
    /// a 32 KiB window and its tables.
    inflate: Box<InflateState>,
    /// Where the decode is.
    part: Part,
    /// The CRC-32 of what has been decoded so far.
    crc: Crc32,
    /// How many bytes have been decoded so far.
    decoded: u64,
}

/// Where a [`Member`] is in its member.
enum Part {
    /// In the header, with the CRC-32 of the header's bytes read so far, which
    /// a header CRC is the low half of.
    Header(Header, u8, Crc32),
    /// In the deflate stream.
    Data,
    /// In the trailer, `filled` bytes of it read.
    Trailer([u8; TRAILER], usize),
    /// The member has ended, its trailer held.
    End,
    /// The member was refused.
    Refused,
}

/// Where a [`Member`] is in its member's header. The `u8` beside it in
/// [`Part::Header`] is the header's flags, once read.
enum Header {
    /// The fixed ten bytes, `filled` of them read.
    Fixed([u8; FIXED_HEADER], usize),
    /// The extra field's two-byte length, `filled` of it read.
    ExtraLength([u8; 2], usize),
    /// The extra field, this many of its bytes still to skip.
    Extra(usize),
    /// The file name, up to its terminating zero.
    Name,
    /// The comment, up to its terminating zero.
    Comment,
    /// The header CRC, `filled` of its two bytes read.
    Check([u8; 2], usize),
}

impl<R: BufRead> Member<R> {
    /// A decoder of the member `source` begins with.
    pub(crate) fn new(source: R) -> Member<R> {
        Member {
            source,
            inflate: InflateState::new_boxed(DataFormat::Raw),
            part: Part::Header(Header::Fixed([0; FIXED_HEADER], 0), 0, Crc32::new()),
            crc: Crc32::new(),
            decoded: 0,
        }
    }

    /// The source, positioned just past the member where the member was read
    /// to its end.
    pub(crate) fn into_inner(self) -> R {
        self.source
    }

    /// Ends the decode with `cause`, a refusal of the member, as `kind`.
    fn refuse(&mut self, kind: io::ErrorKind, cause: &'static str) -> io::Error {
        self.part = Part::Refused;
        io::Error::new(kind, cause)
    }

    /// The refusal of a member that ends before its `part` does.
    fn cut_short(&mut self, part: &'static str) -> io::Error {
        self.refuse(io::ErrorKind::UnexpectedEof, part)
    }

    /// Reads the header to its end, leaving the decoder in the deflate
    /// stream, or fails.
    fn read_header(&mut self) -> io::Result<()> {
        const SHORT: &str = "the gzip member ends inside its header";
        loop {
            let Part::Header(header, flags, crc) = &mut self.part else {
                return Ok(());
            };
            match header {
                Header::Fixed(bytes, filled) => {
                    if !fill(&mut self.source, bytes, filled, crc)? {
                        return Err(self.cut_short(SHORT));
                    }
                    let fixed = *bytes;
                    if fixed[..2] != MAGIC {
                        return Err(self.refuse(
                            io::ErrorKind::InvalidData,
                            "the gzip member does not begin with gzip's magic",
                        ));
                    }
                    if fixed[2] != DEFLATE {
                        return Err(self.refuse(
                            io::ErrorKind::InvalidData,
                            "the gzip member names a compression method other than deflate",
                        ));
                    }
                    if fixed[3] & RESERVED != 0 {
                        return Err(self.refuse(
                            io::ErrorKind::InvalidData,
                            "the gzip member's header sets a reserved flag",
                        ));
                    }
                    *flags = fixed[3];
                    *header = Header::ExtraLength([0; 2], 0);
                    if *flags & FEXTRA == 0 {
                        *header = Header::Name;
                    }
                }
                Header::ExtraLength(bytes, filled) => {
                    if !fill(&mut self.source, bytes, filled, crc)? {
                        return Err(self.cut_short(SHORT));
                    }
                    *header = Header::Extra(usize::from(u16::from_le_bytes(*bytes)));
                }
                Header::Extra(left) => {
                    if !skip(&mut self.source, left, crc)? {
                        return Err(self.cut_short(SHORT));
                    }
                    *header = Header::Name;
                }
                Header::Name if *flags & FNAME == 0 => *header = Header::Comment,
                Header::Name => {
                    if !skip_through_zero(&mut self.source, crc)? {
                        return Err(self.cut_short(SHORT));
                    }
                    *header = Header::Comment;
                }
                Header::Comment if *flags & FCOMMENT == 0 => {
                    *header = Header::Check([0; 2], 0);
                }
                Header::Comment => {
                    if !skip_through_zero(&mut self.source, crc)? {
                        return Err(self.cut_short(SHORT));
                    }
                    *header = Header::Check([0; 2], 0);
                }
                Header::Check(..) if *flags & FHCRC == 0 => self.part = Part::Data,
                Header::Check(bytes, filled) => {
                    // What the header CRC covers is the header before it, so
                    // its own bytes are read past the running CRC.
                    let expected = crc.sum() as u16;
                    if !fill(&mut self.source, bytes, filled, &mut Crc32::new())? {
                        return Err(self.cut_short(SHORT));
                    }
                    if u16::from_le_bytes(*bytes) != expected {
                        return Err(self.refuse(
                            io::ErrorKind::InvalidData,
                            "the gzip member's header does not match its checksum",
                        ));
                    }
                    self.part = Part::Data;
                }
            }
        }
    }

    /// Decodes what the deflate stream holds next into `buf`, returning how
    /// much, or zero where the stream has ended and the trailer is next.
    fn read_data(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let input = self.source.fill_buf()?;
            let exhausted = input.is_empty();
            let result = inflate(&mut self.inflate, input, buf, MZFlush::None);
            self.source.consume(result.bytes_consumed);
            let written = result.bytes_written;
            self.crc.update(&buf[..written]);
            self.decoded += written as u64;
            match result.status {
                Ok(MZStatus::StreamEnd) => {
                    self.part = Part::Trailer([0; TRAILER], 0);
                    return Ok(written);
                }
                // Output is a read's to return. Without it, the decoder wants
                // more input, which the source has or the member is cut short.
                Ok(MZStatus::Ok) | Err(MZError::Buf) if written > 0 => return Ok(written),
                Ok(MZStatus::Ok) | Err(MZError::Buf) if exhausted => {
                    return Err(
                        self.cut_short("the gzip member ends before its compressed data does")
                    );
                }
                // Given input and room for output, the decoder takes or gives
                // something; one that does neither would be asked again for
                // ever.
                Ok(MZStatus::Ok) | Err(MZError::Buf) if result.bytes_consumed > 0 => {}
                Ok(MZStatus::Ok) | Err(MZError::Buf) => {
                    return Err(self.refuse(
                        io::ErrorKind::InvalidData,
                        "the gzip member's compressed data makes no progress",
                    ));
                }
                Ok(MZStatus::NeedDict) | Err(_) => {
                    return Err(self.refuse(
                        io::ErrorKind::InvalidData,
                        "the gzip member's compressed data is corrupt",
                    ));
                }
            }
        }
    }

    /// Reads the trailer and holds the member's data to it.
    fn read_trailer(&mut self) -> io::Result<()> {
        let Part::Trailer(bytes, filled) = &mut self.part else {
            return Ok(());
        };
        if !fill(&mut self.source, bytes, filled, &mut Crc32::new())? {
            return Err(self.cut_short("the gzip member ends inside its trailer"));
        }
        let [c0, c1, c2, c3, l0, l1, l2, l3] = *bytes;
        if u32::from_le_bytes([c0, c1, c2, c3]) != self.crc.sum() {
            return Err(self.refuse(
                io::ErrorKind::InvalidData,
                "the gzip member's data does not match its checksum",
            ));
        }
        // The trailer states the length modulo 2^32, so the low half is what
        // is compared.
        if u32::from_le_bytes([l0, l1, l2, l3]) != self.decoded as u32 {
            return Err(self.refuse(
                io::ErrorKind::InvalidData,
                "the gzip member's data is not the length its trailer states",
            ));
        }
        self.part = Part::End;
        Ok(())
    }
}

impl<R: BufRead> Read for Member<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            match self.part {
                Part::Header(..) => self.read_header()?,
                Part::Data => match self.read_data(buf)? {
                    0 => continue,
                    read => return Ok(read),
                },
                Part::Trailer(..) => self.read_trailer()?,
                Part::End => return Ok(0),
                Part::Refused => {
                    return Err(io::Error::other(
                        "the gzip member ended at an earlier failure",
                    ));
                }
            }
        }
    }
}

/// Fills the rest of `bytes` from `source`, `filled` of it already read, and
/// adds what it reads to `crc`. `false` where the source ends first.
///
/// `filled` is kept as the read goes, so a failure of `source` part way
/// leaves it where a retry resumes from.
fn fill(
    source: &mut impl BufRead,
    bytes: &mut [u8],
    filled: &mut usize,
    crc: &mut Crc32,
) -> io::Result<bool> {
    while *filled < bytes.len() {
        let held = source.fill_buf()?;
        if held.is_empty() {
            return Ok(false);
        }
        let take = held.len().min(bytes.len() - *filled);
        bytes[*filled..*filled + take].copy_from_slice(&held[..take]);
        crc.update(&held[..take]);
        source.consume(take);
        *filled += take;
    }
    Ok(true)
}

/// Skips `left` bytes of `source`, adding them to `crc` and counting `left`
/// down as it goes. `false` where the source ends first.
fn skip(source: &mut impl BufRead, left: &mut usize, crc: &mut Crc32) -> io::Result<bool> {
    while *left > 0 {
        let held = source.fill_buf()?;
        if held.is_empty() {
            return Ok(false);
        }
        let take = held.len().min(*left);
        crc.update(&held[..take]);
        source.consume(take);
        *left -= take;
    }
    Ok(true)
}

/// Skips `source` up to and including its next zero byte, adding what it
/// skips to `crc`. `false` where the source ends first.
fn skip_through_zero(source: &mut impl BufRead, crc: &mut Crc32) -> io::Result<bool> {
    loop {
        let held = source.fill_buf()?;
        if held.is_empty() {
            return Ok(false);
        }
        let (take, found) = match held.iter().position(|byte| *byte == 0) {
            Some(zero) => (zero + 1, true),
            None => (held.len(), false),
        };
        crc.update(&held[..take]);
        source.consume(take);
        if found {
            return Ok(true);
        }
    }
}

/// `data` as one gzip member, its deflate stream compressed at `level`.
///
/// A published index's digest is taken over these bytes, so they depend on
/// nothing but `data` and `level`: a header with no optional field, a
/// modification time of zero, the extra-flags byte that names the slowest and
/// the fastest levels, and the operating system left unknown, then
/// `miniz_oxide`'s deflate given the whole of `data` and then finished.
pub(crate) fn encode(data: &[u8], level: u8) -> Vec<u8> {
    use miniz_oxide::deflate::core::CompressorOxide;
    use miniz_oxide::deflate::stream::deflate;

    /// The operating system byte an encoded member carries: 255, "unknown",
    /// so the bytes are the same whatever host writes them.
    const UNKNOWN_SYSTEM: u8 = 255;

    // RFC 1952's XFL: 2 for the slowest compression, 4 for the fastest.
    let extra_flags = match level {
        9.. => 2,
        0 | 1 => 4,
        _ => 0,
    };
    let mut out = Vec::with_capacity(FIXED_HEADER + data.len() / 2 + TRAILER);
    out.extend_from_slice(&[
        MAGIC[0],
        MAGIC[1],
        DEFLATE,
        0,
        0,
        0,
        0,
        0,
        extra_flags,
        UNKNOWN_SYSTEM,
    ]);

    let mut compressor: Box<CompressorOxide> = Box::default();
    compressor.set_format_and_level(DataFormat::Raw, level);
    // The input is given whole, then the stream is finished: the order a
    // writer that is written to and then finished gives them in.
    let mut input = data;
    let mut finishing = false;
    loop {
        const ROOM: usize = 32 * 1024;
        finishing |= input.is_empty();
        let flush = if finishing {
            MZFlush::Finish
        } else {
            MZFlush::None
        };
        let start = out.len();
        out.resize(start + ROOM, 0);
        let result = deflate(&mut compressor, input, &mut out[start..], flush);
        out.truncate(start + result.bytes_written);
        input = &input[result.bytes_consumed..];
        match result.status {
            Ok(MZStatus::StreamEnd) => break,
            Ok(_) => {}
            // deflate fails only where it is given no room for output, nothing
            // to do short of finishing, or a compressor whose parameters are
            // wrong, and none of those is the case here.
            Err(err) => unreachable!("deflate refused what it was given: {err:?}"),
        }
    }

    let mut crc = Crc32::new();
    crc.update(data);
    out.extend_from_slice(&crc.sum().to_le_bytes());
    // The trailer states the length modulo 2^32.
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

/// The CRC-32 gzip's trailer and header checksum are: ISO-HDLC's, reflected,
/// polynomial `0xEDB88320`. An xz stream's headers, index and footer carry the
/// same one, which [`xz`](super::xz) computes with this.
///
/// Computed eight bytes at a time through eight tables built at compile time,
/// in safe Rust, which keeps the whole of gzip's decoding free of `unsafe`
/// code. A table-free bitwise loop would be a twentieth of the speed, and it
/// is run over everything a member decodes to.
#[derive(Clone, Copy)]
pub(super) struct Crc32 {
    /// The running register, inverted as the algorithm keeps it.
    register: u32,
}

/// The CRC-32's tables: the first is the byte-at-a-time table, and each after
/// it is the one before advanced by one more zero byte.
const CRC_TABLES: [[u32; 256]; 8] = crc_tables();

/// Builds [`CRC_TABLES`].
const fn crc_tables() -> [[u32; 256]; 8] {
    let mut tables = [[0u32; 256]; 8];
    let mut byte = 0;
    while byte < 256 {
        let mut value = byte as u32;
        let mut bit = 0;
        while bit < 8 {
            value = if value & 1 == 1 {
                (value >> 1) ^ 0xedb8_8320
            } else {
                value >> 1
            };
            bit += 1;
        }
        tables[0][byte] = value;
        byte += 1;
    }
    let mut table = 1;
    while table < 8 {
        let mut byte = 0;
        while byte < 256 {
            let previous = tables[table - 1][byte];
            tables[table][byte] = (previous >> 8) ^ tables[0][(previous & 0xff) as usize];
            byte += 1;
        }
        table += 1;
    }
    tables
}

impl Crc32 {
    /// The CRC-32 of nothing.
    pub(super) fn new() -> Crc32 {
        Crc32 { register: !0 }
    }

    /// Adds `bytes` to what the CRC covers.
    pub(super) fn update(&mut self, bytes: &[u8]) {
        let t = &CRC_TABLES;
        let mut crc = self.register;
        let (words, rest) = bytes.as_chunks::<8>();
        for [b0, b1, b2, b3, b4, b5, b6, b7] in words {
            let low = u32::from_le_bytes([*b0, *b1, *b2, *b3]) ^ crc;
            let high = u32::from_le_bytes([*b4, *b5, *b6, *b7]);
            crc = t[7][(low & 0xff) as usize]
                ^ t[6][((low >> 8) & 0xff) as usize]
                ^ t[5][((low >> 16) & 0xff) as usize]
                ^ t[4][(low >> 24) as usize]
                ^ t[3][(high & 0xff) as usize]
                ^ t[2][((high >> 8) & 0xff) as usize]
                ^ t[1][((high >> 16) & 0xff) as usize]
                ^ t[0][(high >> 24) as usize];
        }
        for byte in rest {
            crc = (crc >> 8) ^ t[0][((crc ^ u32::from(*byte)) & 0xff) as usize];
        }
        self.register = crc;
    }

    /// The CRC of everything added.
    pub(super) fn sum(self) -> u32 {
        !self.register
    }
}

#[cfg(test)]
mod tests;
