//! The xz container, read a block at a time.
//!
//! An xz file is one stream after another. A stream is a header, blocks, an
//! index of the blocks and a footer, and zero bytes may lie between streams.
//! This reader follows that framing itself and leaves each block to
//! `lzma-rust2`. It finds where a block ends without decoding it, and hands the
//! decoder the block as a small stream of its own: the file's stream header,
//! the block as the file holds it, and an index and a footer written here to
//! close it. A block is then a unit, decoded apart from what surrounds it.
//!
//! # Where a block ends
//!
//! A block's header may state the block's sizes and need not, and `xz` leaves
//! them out where it compresses on one thread. They are not needed. A block's
//! data is LZMA2, the one filter the format lets end a chain, and LZMA2 is a
//! run of chunks whose headers each state how long the chunk is. Following the
//! headers finds the end of the data from a few bytes a chunk.
//!
//! # What is checked where
//!
//! The decoder checks all of a block: its header and that header's checksum,
//! the filters, the dictionary against the memory bound, the data, the padding
//! and the block's check. Nothing of a block is judged here. Where the chunk
//! headers stop making sense, or the source ends inside a block, the decoder is
//! given the bytes there are and refuses them in its own words, as it would
//! have in the file.
//!
//! What lies between blocks is checked here, by the rules `lzma-rust2`'s own
//! reader holds a whole file to and in its order:
//!
//! - a stream header's magic, checksum and flags, and that its check is one
//!   the decoder knows;
//! - an index's numbers, that no record states an unpadded size of zero, its
//!   padding and its checksum, and then that it holds a record for each block;
//! - a footer's checksum and magic, and that its flags are the header's;
//! - between streams, zero bytes in fours.
//!
//! Neither reader compares an index's records with the blocks' sizes, nor a
//! footer's backward size with its index, so the index written to close a
//! block states sizes nothing reads.
//!
//! # What decodes to nothing
//!
//! How much of a file may decode to nothing is held here too, and not where
//! every other format's is, at the source a decoder reads
//! ([`guard`](super::guard)). What is counted is what the framing takes of the
//! file, against what each chunk's header says the chunk decodes to, which the
//! decoder holds the chunk to. Both are the file's own, so the answer is the
//! same whichever thread decodes a block and however far ahead of the decoding
//! the file is read, as `threads` reads it.

use std::io::{self, BufReader, Read};

#[cfg(any(test, fuzzing))]
use super::GUARDED_READ;
use super::gzip::Crc32;
use super::{
    MAX_LZMA_DICTIONARY, MAX_LZMA_MEMORY_KB, XZ_CHUNK, XZ_MAGIC, read_fully, refused_memory,
    undecoded,
};

mod threads;

pub(crate) use threads::{Plan, Reads, decode as decode_apart};

/// The length of a stream header, and of a stream footer.
const STREAM_END: usize = 12;

/// The two bytes a stream footer ends with.
const FOOTER_MAGIC: [u8; 2] = *b"YZ";

/// The largest number the format's variable-length integer holds, in nine
/// bytes of seven bits.
const MAX_INTEGER: u64 = u64::MAX >> 1;

/// An error for a file the framing refuses, of the kind the decoder gives a
/// stream it refuses.
fn invalid(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// An xz decoder bounded by [`MAX_LZMA_DICTIONARY`],
/// which decodes a file a block at a time.
///
/// Each block is decoded by `lzma-rust2`'s own reader, given
/// [`MAX_LZMA_MEMORY_KB`] at construction. It checks the block's header against
/// the budget as it parses it, which is both before the allocation and inside
/// the parser that decides what to allocate: the two properties a bound applied
/// from outside could not have. Every block is given the bound, not the first.
/// Concatenated streams are decoded as one, which several producers emit and
/// the format permits.
///
/// Two more things are this type's rather than the decoder's. A refusal is
/// rewritten to name the bound in force, by [`refused_memory`]. And an empty
/// buffer is answered here, without reaching the decoder: it takes a read that
/// produces nothing for the end of the block in progress, which is what a read
/// into no space always produces.
pub(super) struct XzReader<R: Read>(State<R>);

/// Where an [`XzReader`] stands in its file.
enum State<R: Read> {
    /// Between blocks: before the first stream, after a block, or after a
    /// stream.
    Between(Framing<R>),
    /// In a block, which the decoder reads through a [`Block`].
    Within(Box<lzma_rust2::XzReader<Block<R>>>),
    /// At the end of the file.
    Ended,
    /// Past a failure, after which nothing more is read.
    Failed,
}

impl<R: Read> XzReader<R> {
    /// Wraps `source`, positioned at the start of the first stream header, of
    /// which at most `unproductive` bytes may decode to nothing.
    pub(super) fn new(unproductive: u64, source: R) -> XzReader<R> {
        XzReader(State::Between(Framing::new(unproductive, source)))
    }

    /// Reads into `buf`, which is not empty, and leaves the state at
    /// [`State::Failed`] where it fails.
    fn read_some(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match std::mem::replace(&mut self.0, State::Failed) {
                State::Between(mut framing) => match framing.next_block()? {
                    Some((stream, size_byte)) => {
                        let block = Block::new(framing, stream, size_byte)?;
                        let decoder =
                            lzma_rust2::XzReader::new_mem_limit(block, false, MAX_LZMA_MEMORY_KB);
                        self.0 = State::Within(Box::new(decoder));
                    }
                    None => self.0 = State::Ended,
                },
                State::Within(mut decoder) => {
                    let read = decoder.read(buf).map_err(|err| refused_memory("xz", err))?;
                    if read > 0 {
                        self.0 = State::Within(decoder);
                        return Ok(read);
                    }
                    self.0 = State::Between(decoder.into_inner().finish()?);
                }
                State::Ended => {
                    self.0 = State::Ended;
                    return Ok(0);
                }
                State::Failed => return Err(invalid("the xz stream ended at an earlier failure")),
            }
        }
    }
}

impl<R: Read> Read for XzReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.read_some(buf)
    }
}

/// A stream of the file, as far as it has been read.
#[derive(Clone, Copy)]
struct Stream {
    /// Its header, as the file holds it, which opens the small stream each of
    /// its blocks is decoded as.
    header: [u8; STREAM_END],
    /// How long each block's check is.
    check: usize,
    /// How many blocks it has held so far.
    blocks: u64,
}

impl Stream {
    /// The stream a header's flags and checksum open, where `rest` is the six
    /// bytes after the magic.
    fn open(rest: [u8; 6]) -> io::Result<Stream> {
        let flags = [rest[0], rest[1]];
        let stated = u32::from_le_bytes([rest[2], rest[3], rest[4], rest[5]]);
        if stated != crc32(&[&flags]) {
            return Err(invalid("XZ stream header CRC32 mismatch"));
        }
        // After the checksum, so a damaged header is damaged and not
        // unsupported.
        if flags[0] != 0 || flags[1] & 0xF0 != 0 {
            return Err(unsupported("invalid XZ stream flags"));
        }
        let check = match flags[1] {
            0x00 => 0,
            0x01 => 4,
            0x04 => 8,
            0x0A => 32,
            _ => return Err(unsupported("unsupported XZ check type")),
        };
        let mut header = [0; STREAM_END];
        header[..6].copy_from_slice(&XZ_MAGIC);
        header[6..].copy_from_slice(&rest);
        Ok(Stream {
            header,
            check,
            blocks: 0,
        })
    }

    /// The stream's flags: a reserved byte, and the one that names its check.
    fn flags(&self) -> [u8; 2] {
        [self.header[6], self.header[7]]
    }
}

/// An error for a stream whose header asks for what the decoder does not have.
fn unsupported(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, what)
}

/// The CRC-32 of `parts`, one after another.
fn crc32(parts: &[&[u8]]) -> u32 {
    let mut crc = Crc32::new();
    for part in parts {
        crc.update(part);
    }
    crc.sum()
}

/// The file, with what is taken of it held against what it decodes to.
///
/// Every byte the framing takes counts, and every byte a chunk's header says
/// the chunk decodes to accounts for two of them, as the output of every other
/// format's decoder does ([`MAX_UNPRODUCTIVE`](super::MAX_UNPRODUCTIVE)). What
/// the buffer has read ahead of the framing does not count until it is taken.
struct Metered<R: Read> {
    /// The file. Buffered, since the framing and the decoder's own parsing
    /// read a few bytes at a time.
    file: BufReader<R>,
    /// The most that may be taken past what the chunks account for.
    limit: u64,
    /// How much has been taken past what the chunks account for.
    unaccounted: u64,
}

impl<R: Read> Metered<R> {
    /// Accounts for what a chunk that decodes to `decoded` bytes holds.
    fn produced(&mut self, decoded: usize) {
        self.unaccounted = self.unaccounted.saturating_sub(2 * decoded as u64);
    }
}

impl<R: Read> Read for Metered<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.file.read(buf)?;
        self.unaccounted = self.unaccounted.saturating_add(read as u64);
        if self.unaccounted > self.limit {
            return Err(undecoded(self.limit));
        }
        Ok(read)
    }
}

/// The file between its blocks: its source, and the stream being read.
struct Framing<R: Read> {
    /// The file.
    source: Metered<R>,
    /// The stream being read, and `None` before the first and between two.
    stream: Option<Stream>,
    /// Whether a stream has been read to its end, after which padding may
    /// come and the file may end.
    begun: bool,
}

impl<R: Read> Framing<R> {
    /// The framing of `source`, positioned at the start of the first stream
    /// header, of which at most `unproductive` bytes may decode to nothing.
    fn new(unproductive: u64, source: R) -> Framing<R> {
        Framing {
            source: Metered {
                file: BufReader::with_capacity(XZ_CHUNK, source),
                limit: unproductive,
                unaccounted: 0,
            },
            stream: None,
            begun: false,
        }
    }

    /// Reads on to the next block, through whatever ends one stream and opens
    /// the next, and answers the stream it is in and the first byte of its
    /// header, which states the header's size. `None` at the end of the file.
    fn next_block(&mut self) -> io::Result<Option<(Stream, u8)>> {
        loop {
            let stream = match self.stream {
                Some(stream) => stream,
                None => match self.open_stream()? {
                    Some(stream) => stream,
                    None => return Ok(None),
                },
            };
            let byte = self.byte()?;
            if byte != 0 {
                self.stream = Some(stream);
                return Ok(Some((stream, byte)));
            }
            self.close_stream(&stream)?;
        }
    }

    /// Reads the header of the next stream, past the padding before it, and
    /// `None` where the file ends in place of one.
    fn open_stream(&mut self) -> io::Result<Option<Stream>> {
        let mut rest = [0; 6];
        if !self.begun {
            let mut magic = [0; 6];
            self.source.read_exact(&mut magic)?;
            if magic != XZ_MAGIC {
                return Err(invalid("invalid XZ magic bytes"));
            }
            self.source.read_exact(&mut rest)?;
            return Stream::open(rest).map(Some);
        }
        let mut padding = 0u64;
        let first = loop {
            let mut byte = [0; 1];
            if read_fully(&mut self.source, &mut byte)? == 0 {
                if !padding.is_multiple_of(4) {
                    return Err(invalid("stream padding size not multiple of 4"));
                }
                return Ok(None);
            }
            if byte[0] != 0 {
                break byte[0];
            }
            padding += 1;
        };
        if first != XZ_MAGIC[0] {
            return Err(invalid("invalid data after stream"));
        }
        let mut magic = XZ_MAGIC;
        if read_fully(&mut self.source, &mut magic[1..])? != magic.len() - 1 {
            return Err(invalid("incomplete XZ magic bytes"));
        }
        if magic != XZ_MAGIC {
            return Err(invalid("invalid data after stream padding"));
        }
        if !padding.is_multiple_of(4) {
            return Err(invalid("stream padding size not multiple of 4"));
        }
        self.source.read_exact(&mut rest)?;
        Stream::open(rest).map(Some)
    }

    /// Reads `stream`'s index, whose first byte is read, and its footer.
    fn close_stream(&mut self, stream: &Stream) -> io::Result<()> {
        let mut crc = Crc32::new();
        crc.update(&[0]);
        let mut size = 1u64;
        let records = self.integer(&mut crc, &mut size)?;
        for _ in 0..records {
            let unpadded = self.integer(&mut crc, &mut size)?;
            // The size the block decodes to.
            self.integer(&mut crc, &mut size)?;
            if unpadded == 0 {
                return Err(invalid("invalid index record unpadded size"));
            }
        }
        for _ in 0..(4 - size % 4) % 4 {
            if self.byte()? != 0 {
                return Err(invalid("invalid index padding"));
            }
            crc.update(&[0]);
        }
        if self.word()? != crc.sum() {
            return Err(invalid("index CRC32 mismatch"));
        }
        if records != stream.blocks {
            return Err(invalid(
                "number of blocks processed doesn't match index records",
            ));
        }

        let stated = self.word()?;
        let mut rest = [0; 6];
        self.source.read_exact(&mut rest)?;
        if stated != crc32(&[&rest]) {
            return Err(invalid("stream footer CRC32 mismatch"));
        }
        let mut magic = [0; 2];
        self.source.read_exact(&mut magic)?;
        if magic != FOOTER_MAGIC {
            return Err(invalid("invalid XZ footer magic bytes"));
        }
        if [rest[4], rest[5]] != stream.flags() {
            return Err(invalid("stream header and footer flags mismatch"));
        }
        self.stream = None;
        self.begun = true;
        Ok(())
    }

    /// The next byte, which the file must hold.
    fn byte(&mut self) -> io::Result<u8> {
        let mut byte = [0; 1];
        self.source.read_exact(&mut byte)?;
        Ok(byte[0])
    }

    /// The next four bytes as a little-endian number.
    fn word(&mut self) -> io::Result<u32> {
        let mut word = [0; 4];
        self.source.read_exact(&mut word)?;
        Ok(u32::from_le_bytes(word))
    }

    /// Reads one of an index's variable-length integers, and adds its bytes to
    /// `crc` and their count to `size`.
    fn integer(&mut self, crc: &mut Crc32, size: &mut u64) -> io::Result<u64> {
        let mut value = 0u64;
        for index in 0..9 {
            let byte = self.byte()?;
            crc.update(&[byte]);
            *size += 1;
            value |= u64::from(byte & 0x7F) << (7 * index);
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(invalid("XZ multibyte integer too long"))
    }
}

/// One block of the file as a stream of its own, which the decoder reads.
///
/// It gives the decoder the stream's header, the block as the file holds it,
/// and then an index and a footer of its own, and follows the block's chunk
/// headers as it hands them over to know where the block ends.
struct Block<R: Read> {
    /// The file, which is read on from the block's end once the decoder has
    /// read the block.
    framing: Framing<R>,
    /// The stream the block is in.
    stream: Stream,
    /// Bytes to hand over before anything more is read: a header, or what
    /// closes the block.
    staged: Vec<u8>,
    /// How much of `staged` is handed over.
    taken: usize,
    /// What comes once `staged` is handed over.
    next: Step,
    /// How long the block's header is.
    header: u64,
    /// How much LZMA2 data the block has held so far, chunk headers and the
    /// byte that ends the data included.
    data: u64,
    /// How much the chunks so far say they decode to.
    decoded: u64,
}

/// What a [`Block`] hands over once what it has staged is gone.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    /// A chunk's header.
    Chunk,
    /// So many more bytes of a chunk's data.
    Data(usize),
    /// The block's padding and check, and what closes its stream.
    Tail,
    /// Nothing: the block and what closes it are handed over.
    Closed,
    /// Nothing: the file ended inside the block.
    Cut,
    /// The rest of the file as it stands, past a chunk header that is none.
    /// The decoder refuses that header and reads no further.
    Unframed,
}

impl<R: Read> Block<R> {
    /// The block of `stream` whose header begins with `size_byte`, which
    /// `framing` has just read.
    fn new(mut framing: Framing<R>, stream: Stream, size_byte: u8) -> io::Result<Block<R>> {
        let header = (usize::from(size_byte) + 1) * 4;
        let mut staged = Vec::with_capacity(STREAM_END + header);
        staged.extend_from_slice(&stream.header);
        staged.push(size_byte);
        let complete = extend(&mut framing.source, &mut staged, header - 1)?;
        Ok(Block {
            framing,
            stream,
            staged,
            taken: 0,
            next: if complete { Step::Chunk } else { Step::Cut },
            header: header as u64,
            data: 0,
            decoded: 0,
        })
    }

    /// The dictionary the block's header declares, for an estimate of what
    /// decoding the block costs.
    ///
    /// The header is not judged, which is the decoder's to do: one that reads
    /// as anything but filters ending in LZMA2 answers
    /// [`MAX_LZMA_DICTIONARY`], the most a block the decoder takes can
    /// declare. Asked before anything of the block is handed over, while its
    /// header is what is staged.
    fn dictionary(&self) -> u64 {
        declared_dictionary(&self.staged[STREAM_END.min(self.staged.len())..])
            .unwrap_or(MAX_LZMA_DICTIONARY)
            .min(MAX_LZMA_DICTIONARY)
    }

    /// What it costs to hold the block and decode it apart from the file, as
    /// far as its chunk headers have been read: the block as the file holds
    /// it, what it decodes to, the decoder's dictionary, which grows with what
    /// it has decoded up to the size declared, and the decoder itself.
    fn cost(&self, dictionary: u64) -> u64 {
        HELD_OVERHEAD
            .saturating_add(self.data)
            .saturating_add(self.decoded)
            .saturating_add(dictionary.min(self.decoded.saturating_mul(2)))
    }

    /// Whether everything staged is handed over, and nothing follows it but
    /// what the decoder is not to be given: the block is closed, the file
    /// ended inside it, or its chunk headers stopped making sense.
    fn handed_over(&self) -> bool {
        self.taken == self.staged.len()
            && matches!(self.next, Step::Closed | Step::Cut | Step::Unframed)
    }

    /// Whether the block was handed over whole, with what closes it.
    fn closed(&self) -> bool {
        self.taken == self.staged.len() && self.next == Step::Closed
    }

    /// The file past the block, once the decoder has read the block to its
    /// end.
    fn finish(mut self) -> io::Result<Framing<R>> {
        if !self.closed() {
            // The decoder ends a stream only at its footer, which is the last
            // thing staged for it.
            return Err(left_early());
        }
        self.stream.blocks += 1;
        self.framing.stream = Some(self.stream);
        Ok(self.framing)
    }

    /// Stages the header of the next chunk, and says what follows it.
    fn stage_chunk(&mut self) -> io::Result<Step> {
        self.staged.clear();
        self.taken = 0;
        if !extend(&mut self.framing.source, &mut self.staged, 1)? {
            return Ok(Step::Cut);
        }
        let control = self.staged[0];
        let rest = match control {
            // The end of the data.
            0x00 => 0,
            // Bytes stored as they are: their count, less one.
            0x01 | 0x02 => 2,
            // What no chunk begins with.
            0x03..=0x7F => return Ok(Step::Unframed),
            // LZMA: what it decodes to and its own length, each less one, and
            // new properties where the control byte says so.
            0x80..=0xBF => 4,
            0xC0..=0xFF => 5,
        };
        if !extend(&mut self.framing.source, &mut self.staged, rest)? {
            return Ok(Step::Cut);
        }
        let pair =
            |at: usize| usize::from(u16::from_be_bytes([self.staged[at], self.staged[at + 1]]));
        let (decoded, data) = match control {
            0x00 => (0, 0),
            0x01 | 0x02 => (pair(1) + 1, pair(1) + 1),
            _ => (
                (usize::from(control & 0x1F) << 16) + pair(1) + 1,
                pair(3) + 1,
            ),
        };
        self.data = self.data.saturating_add((self.staged.len() + data) as u64);
        self.decoded = self.decoded.saturating_add(decoded as u64);
        self.framing.source.produced(decoded);
        Ok(match control {
            0x00 => Step::Tail,
            _ => Step::Data(data),
        })
    }

    /// Stages the block's padding and check, and the index and footer that
    /// close its stream.
    fn stage_tail(&mut self) -> io::Result<Step> {
        self.staged.clear();
        self.taken = 0;
        let padding = ((4 - self.data % 4) % 4) as usize;
        let tail = padding + self.stream.check;
        if !extend(&mut self.framing.source, &mut self.staged, tail)? {
            return Ok(Step::Cut);
        }

        let index = self.staged.len();
        // The indicator, and one record.
        self.staged.extend_from_slice(&[0x00, 0x01]);
        // What a record states of its block: its header, its data and its
        // check. Nothing compares it with the block.
        let unpadded = self
            .header
            .saturating_add(self.data)
            .saturating_add(self.stream.check as u64);
        push_integer(&mut self.staged, unpadded);
        push_integer(&mut self.staged, self.decoded);
        while (self.staged.len() - index) % 4 != 0 {
            self.staged.push(0);
        }
        let crc = crc32(&[&self.staged[index..]]);
        self.staged.extend_from_slice(&crc.to_le_bytes());

        // The index's size in words, less one, and the stream's flags.
        let backward = ((self.staged.len() - index) / 4 - 1) as u32;
        let mut rest = [0; 6];
        rest[..4].copy_from_slice(&backward.to_le_bytes());
        rest[4..].copy_from_slice(&self.stream.flags());
        self.staged
            .extend_from_slice(&crc32(&[&rest]).to_le_bytes());
        self.staged.extend_from_slice(&rest);
        self.staged.extend_from_slice(&FOOTER_MAGIC);
        Ok(Step::Closed)
    }
}

impl<R: Read> Read for Block<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.taken < self.staged.len() {
                let count = buf.len().min(self.staged.len() - self.taken);
                buf[..count].copy_from_slice(&self.staged[self.taken..self.taken + count]);
                self.taken += count;
                return Ok(count);
            }
            self.next = match self.next {
                Step::Chunk => self.stage_chunk()?,
                Step::Tail => self.stage_tail()?,
                Step::Data(0) => Step::Chunk,
                Step::Data(left) => {
                    let most = buf.len().min(left);
                    let read = read_once(&mut self.framing.source, &mut buf[..most])?;
                    if read == 0 && most > 0 {
                        self.next = Step::Cut;
                        return Ok(0);
                    }
                    self.next = Step::Data(left - read);
                    return Ok(read);
                }
                Step::Unframed => return read_once(&mut self.framing.source, buf),
                Step::Closed | Step::Cut => return Ok(0),
            };
        }
    }
}

/// An error for a block its decoder stopped reading before the block's end.
fn left_early() -> io::Error {
    invalid("an xz block was left before its end")
}

/// What a block held in memory costs beyond its bytes, its output and its
/// dictionary: the decoder's tables, the buffer it reads a chunk into, and
/// the two allocations' own slack.
///
/// It is also what a block of no bytes costs, so a file of a great many of
/// them is read no further ahead than the memory budget has room for these.
const HELD_OVERHEAD: u64 = 128 * 1024;

/// The dictionary `header` declares, where it reads as a block header whose
/// last filter is LZMA2: its size byte, its flags, the sizes it may state, and
/// its filters. `None` for anything else.
///
/// A second reading of a header the decoder parses, and a lenient one, because
/// its answer is an estimate of a cost and never a judgment of the block: a
/// header this misreads costs a block a place on another thread, and the
/// decoder still refuses or decodes it by its own rules.
fn declared_dictionary(header: &[u8]) -> Option<u64> {
    /// The number `bytes` begins with, and how many bytes spell it.
    fn integer(bytes: &[u8]) -> Option<(u64, usize)> {
        let mut value = 0u64;
        for (index, byte) in bytes.iter().take(9).enumerate() {
            value |= u64::from(byte & 0x7F) << (7 * index);
            if byte & 0x80 == 0 {
                return Some((value, index + 1));
            }
        }
        None
    }

    let flags = *header.get(1)?;
    let mut at = 2;
    for stated in [0x40, 0x80] {
        if flags & stated != 0 {
            at += integer(header.get(at..)?)?.1;
        }
    }
    let mut last = None;
    for _ in 0..=(flags & 0x03) {
        let (id, read) = integer(header.get(at..)?)?;
        at += read;
        let (size, read) = integer(header.get(at..)?)?;
        at += read;
        let properties = header.get(at..at.checked_add(usize::try_from(size).ok()?)?)?;
        at += properties.len();
        last = Some((id, properties));
    }
    let (0x21, [property]) = last? else {
        return None;
    };
    Some(match property & 0x3F {
        bits @ 0..=39 => u64::from(2 | (bits & 1)) << (bits / 2 + 11),
        40 => u64::from(u32::MAX),
        _ => return None,
    })
}

/// How an xz file begins: what was read of it, and whether its blocks are
/// worth decoding apart.
pub(super) struct Opening {
    /// Everything read of the file, from its first byte.
    pub(super) read: Vec<u8>,
    /// Whether the file's first block costs at most what was allowed for it,
    /// and another block follows it in its stream.
    pub(super) several: bool,
}

/// Reads `source`, an xz file whose first bytes, `head`, are read already, to
/// the end of its first block and one byte past it, or until the block is
/// found to cost more than `most` to hold and decode apart ([`Block::cost`]).
///
/// The one failure is a failure of `source`. Whatever is wrong with the file
/// is left for whoever decodes it to find, reading [`Opening::read`] again in
/// front of the rest of `source`: nothing here judges it, and a file this
/// cannot follow has one block as far as this answers.
pub(super) fn opening(head: Vec<u8>, source: &mut impl Read, most: u64) -> io::Result<Opening> {
    /// `source`, keeping what is read of it and a failure to read it.
    struct Kept<'s, S> {
        source: &'s mut S,
        read: Vec<u8>,
        failed: Option<io::Error>,
    }

    impl<S: Read> Read for Kept<'_, S> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.source.read(buf) {
                Ok(read) => {
                    self.read.extend_from_slice(&buf[..read]);
                    Ok(read)
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => Err(err),
                Err(err) => {
                    let stand_in = io::Error::new(err.kind(), "the file failed");
                    self.failed = Some(err);
                    Err(stand_in)
                }
            }
        }
    }

    /// Whether a second block follows the first, which costs at most `most`.
    fn several(framing: Framing<impl Read>, most: u64) -> io::Result<bool> {
        let mut framing = framing;
        let Some((stream, size_byte)) = framing.next_block()? else {
            return Ok(false);
        };
        let mut block = Block::new(framing, stream, size_byte)?;
        let dictionary = block.dictionary();
        let mut passed = [0; 8 * 1024];
        while !block.handed_over() {
            if block.cost(dictionary) > most {
                return Ok(false);
            }
            // The block keeps its own place, and the file what was read.
            let _passed_over = block.read(&mut passed)?;
        }
        if !block.closed() {
            return Ok(false);
        }
        // Zero is an index's first byte, and anything else a block header's.
        Ok(block.finish()?.byte()? != 0)
    }

    let mut kept = Kept {
        source,
        read: head.clone(),
        failed: None,
    };
    // Nothing is held to a bound on what decodes to nothing here: one block is
    // read, and whoever decodes the file holds all of it to that bound.
    let file = io::Cursor::new(head).chain(&mut kept);
    let several = several(Framing::new(u64::MAX, file), most);
    match kept.failed {
        Some(failure) => Err(failure),
        None => Ok(Opening {
            read: kept.read,
            several: several.unwrap_or(false),
        }),
    }
}

/// One read of `source`, made again where a signal interrupts it.
///
/// Every other read here retries an interrupted one too, so the decoder is
/// never handed an interruption, which could leave it between two states.
fn read_once(source: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match source.read(buf) {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            read => return read,
        }
    }
}

/// Appends the next `count` bytes of `source` to `staged`, or as many as it
/// holds, and answers whether it held them all.
fn extend(source: &mut impl Read, staged: &mut Vec<u8>, count: usize) -> io::Result<bool> {
    let start = staged.len();
    staged.resize(start + count, 0);
    let filled = read_fully(source, &mut staged[start..])?;
    staged.truncate(start + filled);
    Ok(filled == count)
}

/// Appends `value` as the format's variable-length integer, held to the
/// largest it can state.
fn push_integer(out: &mut Vec<u8>, value: u64) {
    let mut value = value.min(MAX_INTEGER);
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// A whole file through `lzma-rust2`'s own reader, every stream and block of
/// it: what reading a block at a time must agree with.
#[cfg(any(test, fuzzing))]
struct Whole<R: Read>(lzma_rust2::XzReader<BufReader<R>>);

#[cfg(any(test, fuzzing))]
impl<R: Read> Whole<R> {
    /// Wraps `source`, positioned at the start of the first stream header.
    fn new(source: R) -> Whole<R> {
        Whole(lzma_rust2::XzReader::new_mem_limit(
            BufReader::with_capacity(XZ_CHUNK, source),
            true,
            MAX_LZMA_MEMORY_KB,
        ))
    }
}

#[cfg(any(test, fuzzing))]
impl<R: Read> Read for Whole<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.0.read(buf).map_err(|err| refused_memory("xz", err))
    }
}

/// Decodes `bytes` a block at a time, through `lzma-rust2`'s reader alone, and
/// on other threads, each to `bound` bytes, for a fuzz target and for the
/// tests.
///
/// The threads decode by one of the plans [`threads::exercise`] has, which the
/// bytes pick, so that the cuts and the changed bytes a test tries of one file
/// go round them all. [`exercise_every_plan`] decodes by each.
///
/// Each is read as an archive is, through a buffer the size of one read of a
/// decoder: `lzma-rust2` gives up what a read had decoded where the read
/// fails, so how much comes before a failure is the same only between readers
/// that ask for as much at a time.
///
/// # Panics
///
/// Where any two differ: in the bytes they give, in whether they refuse the
/// file, or in the words of the refusal.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise(bytes: &[u8], bound: u64) {
    let picked = bytes.iter().fold(bytes.len(), |sum, byte| {
        sum.wrapping_add(usize::from(*byte))
    }) % threads::EXERCISED;
    compare(bytes, bound, picked..picked + 1);
}

/// [`exercise`], with the threads decoding by every plan in turn.
#[cfg(test)]
pub(super) fn exercise_every_plan(bytes: &[u8], bound: u64) {
    compare(bytes, bound, 0..threads::EXERCISED);
}

/// Decodes `bytes` each way [`exercise`] names, the threads by each of
/// `plans`, and panics where two differ.
#[cfg(any(test, fuzzing))]
fn compare(bytes: &[u8], bound: u64, plans: std::ops::Range<usize>) {
    /// What a decode came to: what it gave, and what it refused the file for.
    type Outcome = (Vec<u8>, Option<(io::ErrorKind, String)>);

    fn outcome(decoder: impl Read, bound: u64) -> Outcome {
        let mut decoded = Vec::new();
        let refused = BufReader::with_capacity(GUARDED_READ, decoder)
            .take(bound)
            .read_to_end(&mut decoded)
            .err()
            .map(|err| {
                let kind = err.kind();
                let cause = match super::Refusal::of(err) {
                    Ok(refusal) => refusal.into_cause(),
                    Err(err) => err,
                };
                (kind, cause.to_string())
            });
        (decoded, refused)
    }

    const WHAT: &str = super::XZ_REFUSAL;
    let by_block = outcome(
        super::guard(WHAT, Box::new(bytes), |source| {
            XzReader::new(super::MAX_UNPRODUCTIVE, source)
        }),
        bound,
    );
    let whole = outcome(super::guard(WHAT, Box::new(bytes), Whole::new), bound);
    assert!(
        by_block == whole,
        "a block at a time gave {} bytes and {:?}, and the whole file {} bytes and {:?}",
        by_block.0.len(),
        by_block.1,
        whole.0.len(),
        whole.1,
    );
    for plan in plans {
        // A host that starts no thread has nothing to compare.
        let Some(on_threads) = threads::exercise(bytes, plan, |decoded| outcome(decoded, bound))
        else {
            continue;
        };
        assert!(
            on_threads == by_block,
            "plan {plan} gave {} bytes and {:?} on other threads, and this one {} bytes and {:?}",
            on_threads.0.len(),
            on_threads.1,
            by_block.0.len(),
            by_block.1,
        );
    }
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::compress::xz_blocks;

    use super::*;
    use crate::provision::compress::tests::{Block as Fixture, Check, MIB, Reset, xz_stream};

    /// How `file` opens, where its first block may cost `most`, with a check
    /// that what was read and what is left are the file.
    fn opens(file: &[u8], most: u64) -> Opening {
        let (head, mut rest) = file.split_at(XZ_MAGIC.len().min(file.len()));
        let opening = opening(head.to_vec(), &mut rest, most).expect("a slice reads");
        assert!([&opening.read[..], rest].concat() == file);
        opening
    }

    #[test]
    fn an_opening_tells_a_file_of_several_blocks_from_a_file_of_one() {
        let block = |data| Fixture::new(4096, data);
        let one = xz_stream(Check::Crc32, &[block(b"one block")]);
        let three = xz_stream(Check::Crc32, &[block(b"a"), block(b"b"), block(b"c")]);
        assert!(opens(&three, u64::MAX).several);
        assert!(!opens(&one, u64::MAX).several);
        // A second stream is not a second block: an index follows the first.
        assert!(!opens(&[&one[..], &one].concat(), u64::MAX).several);
        assert!(!opens(&xz_stream(Check::None, &[]), u64::MAX).several);

        // A file that cannot be followed has one block as far as this
        // answers, and is handed back for its decoder to refuse.
        assert!(!opens(b"\xFD7zXZ\0 and then nothing an xz file holds", u64::MAX).several);
        assert!(!opens(&three[..three.len() / 3], u64::MAX).several);
        let mut damaged = three.clone();
        damaged[8] ^= 0xFF;
        assert!(
            !opens(&damaged, u64::MAX).several,
            "a stream header's checksum"
        );

        // A block is not judged, which is its decoder's to do: one whose
        // header is damaged is followed all the same, and refused once it is
        // decoded, on whichever thread.
        let mut damaged = three.clone();
        damaged[13] ^= 0x40;
        assert!(opens(&damaged, u64::MAX).several, "a block header's flags");
    }

    #[test]
    fn an_opening_reads_no_more_of_a_first_block_than_it_may_cost() {
        // A megabyte that does not compress, in one block, and then another.
        let mut state = 1u32;
        let noise: Vec<u8> = (0..(1 << 20) + 1)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect();
        let file = xz_blocks(&noise, 1 << 20);
        assert!(opens(&file, u64::MAX).several);
        let most = 4 * HELD_OVERHEAD;
        let opening = opens(&file, most);
        assert!(!opening.several);
        // What the block was allowed, and what the buffer read ahead.
        let read = opening.read.len() as u64;
        assert!(read <= most + XZ_CHUNK as u64, "{read} bytes were read");
    }

    #[test]
    fn a_blocks_cost_counts_the_dictionary_its_header_declares() {
        // 64 KiB stored as it is, which a decoder holds beside a dictionary
        // that grows to twice what was decoded and no further than declared.
        let data = [7u8; 0x10000];
        let cost = |dictionary: u64| HELD_OVERHEAD + 2 * data.len() as u64 + dictionary;
        for declare_size in [true, false] {
            let file = |dictionary| {
                let first = Fixture {
                    declare_size,
                    ..Fixture::new(dictionary, &data)
                };
                xz_stream(Check::Crc32, &[first, Fixture::new(4096, b"next")])
            };
            // Each is held where it may cost what it does, a chunk's header
            // and the byte that ends the data included, and not a byte less.
            for (declared, counted) in [
                (4096, 4096),
                (64 * 1024, 64 * 1024),
                (8 * MIB, 2 * data.len() as u64),
            ] {
                let most = cost(counted) + 4;
                assert!(opens(&file(declared), most).several, "{declared}");
                assert!(!opens(&file(declared), most - 8).several, "{declared}");
            }
        }
    }

    #[test]
    fn a_header_that_reads_as_no_lzma2_block_declares_nothing() {
        assert_eq!(declared_dictionary(&[]), None);
        // One filter, the delta filter, with one byte of properties.
        assert_eq!(
            declared_dictionary(&[0x02, 0x00, 0x03, 0x01, 0x00, 0, 0, 0]),
            None
        );
        // LZMA2 with two bytes of properties, and with a size past the format's.
        assert_eq!(
            declared_dictionary(&[0x02, 0x00, 0x21, 0x02, 0x00, 0x00]),
            None
        );
        assert_eq!(
            declared_dictionary(&[0x02, 0x00, 0x21, 0x01, 41, 0, 0, 0]),
            None
        );
        // The header ends inside a number.
        assert_eq!(declared_dictionary(&[0x02, 0x40, 0x80]), None);
        // What the format states: 4 KiB, 8 MiB, and its largest.
        for (property, dictionary) in [(0, 4096), (22, 8 * MIB), (40, u64::from(u32::MAX))] {
            let header = [0x02, 0x00, 0x21, 0x01, property, 0, 0, 0];
            assert_eq!(declared_dictionary(&header), Some(dictionary));
        }
        // Behind two filters, and behind both of the sizes a header may state.
        let filtered = [
            0x03, 0xC2, 0x05, 0x07, 0x03, 0x01, 0x00, 0x04, 0x00, 0x21, 0x01, 22,
        ];
        assert_eq!(declared_dictionary(&filtered), Some(8 * MIB));
    }

    #[test]
    fn a_source_that_fails_while_a_file_opens_is_the_one_failure() {
        let file = xz_stream(Check::Crc32, &[Fixture::new(4096, b"one block")]);
        let (head, rest) = file.split_at(XZ_MAGIC.len());
        let failure = opening(head.to_vec(), &mut Reset(&rest[..10]), u64::MAX)
            .err()
            .expect("the source's failure");
        assert_eq!(failure.kind(), io::ErrorKind::ConnectionReset);
    }
}
