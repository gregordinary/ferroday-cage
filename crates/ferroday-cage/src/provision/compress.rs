//! Compression sniffing for tar streams.
//!
//! A rootfs tarball and a `.deb`'s `data.tar` member are both a tar stream
//! optionally wrapped in gzip, xz, or zstd. The wrapper is identified from
//! the leading magic bytes, never a file name, and unwrapped through the
//! pure-Rust streaming decoders.
//!
//! Each wrapper's multi-member form is handled: concatenated gzip members (as
//! `pigz` and a plain `cat` of two `.gz` files produce), concatenated xz
//! streams, and multi-frame zstd (as `pzstd` emits, including a leading
//! skippable frame). `ruzstd`'s `StreamingDecoder` decodes a single frame, so
//! [`ZstdReader`] drives one decoder per frame, and compares a frame's
//! content checksum, where the frame carries one, as the frame ends.
//! [`GzipReader`] walks gzip's members itself, so the zero padding a writer
//! leaves after the last one reads as `gzip` reads it. A gzip member's framing
//! is read by [`gzip`], around `miniz_oxide`'s deflate. An xz file's is read
//! by [`xz`], which gives `lzma-rust2` one block of it at a time.
//!
//! A `.deb`'s `data.tar` may also be LZMA, the `.lzma` format `xz` replaced.
//! It carries no magic, so it is never sniffed: [`lzma`] decodes a stream that
//! the container holding it names as one.
//!
//! Every format but gzip lets a hostile archive name its own memory cost, in
//! a header far smaller than the allocation it asks for. A zstd frame declares
//! the window the decoder buffers, and an xz block and an LZMA stream declare
//! the dictionary the decoder fills; both are bounded here, at
//! [`MAX_ZSTD_WINDOW`] and [`MAX_LZMA_DICTIONARY`]. Each decoder is given its
//! bound at construction and checks it against the header before allocating
//! anything.
//!
//! Every format also has parts that decode to nothing, as many of them as a
//! stream cares to hold: zero padding and empty members, skippable frames,
//! blocks of no bytes, an index. A read of a decoded stream returns once there
//! is something to return, so a stream of nothing but those holds one read for
//! as long as its source lasts. What a decoder may read without its output
//! accounting for it is bounded too, at [`MAX_UNPRODUCTIVE`].
//!
//! A decoder fails for one of two reasons, and they are not one failure. It
//! refuses the stream, which is malformed or truncated, and that is the
//! stream's; or the source it reads from fails, an OS error or a transport's,
//! and that is the host's, which a caller may retry. `Read` carries both as an
//! `io::Error`, so every decoder here marks a refusal of its own as a
//! [`Refusal`] and passes a failure of its source through as the source
//! returned it.

use std::cell::Cell;
use std::fmt;
use std::io::{self, BufRead, Read};
use std::rc::Rc;

use ruzstd::decoding::{FrameDecoder, StreamingDecoder};

use super::read_within;

pub(crate) mod gzip;
mod xz;

pub(crate) use xz::{Plan, Reads, decode_apart};

/// The number of leading bytes read to sniff the compression format. The
/// longest magic is xz's six-byte signature.
const MAGIC_LEN: usize = 6;

/// The largest zstd window this provisioner decodes, bounding the memory the
/// streaming decoder retains for back-references.
///
/// A zstd frame declares its window size, and the decoder buffers up to that
/// many bytes before yielding output; its ring buffer allocates infallibly,
/// aborting the process on OOM. Without a bound a tiny hostile archive could
/// declare a multi-gigabyte window over a highly compressible payload and
/// exhaust memory. Every frame is decoded under this bound, which `ruzstd`
/// enforces from the frame header before allocating anything.
///
/// 128 MiB admits archives compressed with zstd's long-distance matching up to
/// a window log of 27 while keeping the bound fixed and modest. It is above
/// `ruzstd`'s own 100 MiB default, so it is set explicitly on the decoder.
const MAX_ZSTD_WINDOW: u64 = 128 * 1024 * 1024;

/// The largest LZMA dictionary this provisioner decodes, bounding the memory
/// one xz block or one LZMA stream costs.
///
/// Every block of an xz stream declares the dictionary its LZMA2 filter wants,
/// in a single header byte that can ask for anything from 4 KiB to 4 GiB, and
/// an LZMA stream's header declares one in four bytes. The decoder fills the
/// dictionary as output arrives, growing it zero-filled by doublings up to the
/// size declared, so the cost is resident memory and is paid by any input that
/// decodes to a long enough run. Measured with `lzma-rust2` 0.25: a 151 KB
/// `.lzma` declaring 2 GiB and decoding to 1 GiB of zeros held 2 GiB resident.
/// A valid multi-block xz archive whose *hundred and seventy-third* block
/// declares such a dictionary pays the same, and then decodes successfully and
/// reports nothing. Every block is therefore bounded, not the first: the
/// decoder is given [`MAX_LZMA_MEMORY_KB`] and checks each header against it as
/// it parses one.
///
/// 128 MiB is twice the largest dictionary observed in the archives this crate
/// reads. Measured 2026-08-22 over the Debian trixie amd64 pool — including its
/// twenty largest packages — a Gentoo stage3, and packages built at every
/// compression level: 8 MiB is what `xz -6` writes and what nearly everything
/// carries, and 64 MiB is what `xz -9` writes, which two packages in that
/// sample use. Sharing [`MAX_ZSTD_WINDOW`]'s value is deliberate; the two
/// constants bound the same kind of hazard and there is no reason for a reader
/// to hold two numbers.
const MAX_LZMA_DICTIONARY: u64 = MAX_ZSTD_WINDOW;

/// The most bytes of a zstd frame this provisioner buffers before deciding what
/// the frame is: the four-byte magic plus the largest possible frame header (a
/// descriptor byte, a window descriptor, a four-byte dictionary id, and an
/// eight-byte frame content size). Peeking a whole header keeps a short
/// skippable frame from needing a second pass to consume.
const ZSTD_HEADER_PEEK: usize = 4 + 14;

/// The most of its source a decoder may read past what its output accounts for,
/// anywhere in a stream.
///
/// Every byte of output accounts for two of input. A compressor that meets
/// bytes it cannot compress stores them, at a few bytes in every thousand more
/// than they were, so the parts of a stream that hold anything spend none of
/// this. What spends it is the rest of a stream, whatever the format calls it,
/// and the output a decoder has not yet given up: `ruzstd` keeps a window's
/// worth back, which is [`MAX_ZSTD_WINDOW`] of input at most where the window
/// is incompressible. The bound is twice that, so a hundred and twenty-eight
/// mebibytes are left for an index, a seek table, or padding.
///
/// What legitimately decodes to nothing is far under it. GNU tar pads the
/// stream it compresses, which is output. bsdtar pads after compressing, by
/// less than the four mebibytes of its largest record. A seek table of the
/// zstd seekable format holds at most twelve bytes a frame, an xz index under
/// eighteen a block, and an empty gzip member with a name is under three
/// hundred bytes.
const MAX_UNPRODUCTIVE: u64 = 2 * MAX_ZSTD_WINDOW;

/// The most one read of a [`Guarded`] decoder asks it for.
///
/// What a decoder reads is accounted for as it gives up what it decoded, and
/// some fill the buffer they are given before they return: given one of
/// hundreds of mebibytes, as reading a long document to its end in memory gives
/// one, such a decoder reads most of [`MAX_UNPRODUCTIVE`] for output it has
/// already produced. A read is free to answer with less than it was asked for.
///
/// It is also the buffer an archive is read through, so that every read of
/// its decoder asks for this much. `lzma-rust2` gives up what a read had
/// decoded where the read fails, so how much of a damaged xz block comes
/// before its failure follows from the size of the reads, and the threads
/// that decode a block read it in pieces of this size too
/// ([`decode_apart`]).
pub(crate) const GUARDED_READ: usize = 64 * 1024;

/// Fills `buf` from `reader`, returning how much was filled: all of it, unless
/// the input ends first.
///
/// A `read` is free to return less than was asked for while more is coming --
/// a buffered reader does whenever a request straddles a refill, and a pipe or
/// a socket does as data arrives -- so a caller that takes a short read for the
/// end of its input has to loop. This is that loop, with an interrupted read
/// retried rather than reported. [`std::io::Read::read_exact`] is the same loop
/// for a caller to whom a short input is always an error.
///
/// A failure part way through is reported, and whatever the failed fill had
/// already read is lost with it: nothing that reads through this can continue
/// past an error in its input, so there is no later read to give it to.
pub(crate) fn read_fully(reader: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    Ok(filled)
}

/// A compression [`decoder`] recognizes by its magic, or none.
///
/// Named so that a caller reading a document published in only some of these
/// can refuse the others before any decoder runs. A decoder that never runs
/// costs nothing, whatever its input would have asked of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum Codec {
    /// gzip, one member or several.
    Gzip,
    /// xz, one stream or several.
    Xz,
    /// zstd, one frame or several, skippable frames included.
    Zstd,
    /// No compression this module recognizes.
    Plain,
}

impl Codec {
    /// The compression `head` begins, as [`decoder`] selects it.
    ///
    /// `head` is the front of a stream, any length: what is checked is the
    /// magic it starts with, so a whole document held in memory answers as its
    /// first bytes would.
    pub(crate) fn of(head: &[u8]) -> Codec {
        if head.starts_with(&[0x1f, 0x8b]) {
            Codec::Gzip
        } else if head.starts_with(&XZ_MAGIC) {
            Codec::Xz
        } else if is_zstd_start(head) {
            Codec::Zstd
        } else {
            Codec::Plain
        }
    }
}

/// The compression `source` begins with, and the stream it decodes to.
///
/// The first bytes are read to name the compression ([`Codec::of`]) and are
/// put back in front of the rest, so what is decoded is the whole of `source`.
/// gzip, xz, and zstd are decoded, each in its multi-member form; anything else
/// is passed through as it stands, and whoever reads it decides whether it is
/// what it should be, as a tar reader decides whether a stream is a tar.
///
/// The one failure here is a failure to read those first bytes. A stream
/// shorter than a magic is not one: it is read as the plain stream it is.
/// Everything a decoder finds wrong with what follows, the frame or the block
/// it refuses, arrives through the stream's own reads.
pub(crate) fn decoder<'r>(source: impl Read + 'r) -> io::Result<(Codec, Box<dyn Read + 'r>)> {
    decoder_within(MAX_UNPRODUCTIVE, Box::new(source))
}

/// [`decoder`], with `unproductive` in place of [`MAX_UNPRODUCTIVE`].
///
/// The source is boxed here and in every [`Watched`], so each decoder is
/// compiled once rather than once for each type of source. What that costs is
/// a call through a pointer for each refill of a decoder's buffer.
fn decoder_within<'r>(
    unproductive: u64,
    mut source: Box<dyn Read + 'r>,
) -> io::Result<(Codec, Box<dyn Read + 'r>)> {
    let mut head = [0u8; MAGIC_LEN];
    let filled = read_fully(&mut source, &mut head)?;
    let codec = Codec::of(&head[..filled]);
    let stream = Box::new(io::Cursor::new(head[..filled].to_vec()).chain(source));
    let decoded: Box<dyn Read + 'r> = match codec {
        // Several concatenated gzip members are one legal gzip file, and a
        // single-member decoder stops silently at the first member's end. A tar
        // reader tolerates a missing terminator at end of input, so a truncated
        // read there provisions an incomplete rootfs without an error.
        Codec::Gzip => Box::new(guard_within(
            unproductive,
            "the gzip stream does not decode",
            stream,
            |source| GzipReader::new(io::BufReader::with_capacity(GZIP_BUFFER, source)),
        )),
        // Every block of every stream declares its own dictionary and every one
        // is allocated, so each block is decoded under a memory budget the
        // decoder checks against the block's header before it allocates.
        // Multiple concatenated xz streams are legal in one file and some
        // producers emit them; the reader decodes them as one.
        //
        // The bound on what decodes to nothing is the framing's to hold for
        // this format, as [`xz`] explains, so the guard here holds none.
        Codec::Xz => Box::new(guard_within(u64::MAX, XZ_REFUSAL, stream, |source| {
            xz::XzReader::new(unproductive, source)
        })),
        // zstd is framed, and a producer such as `pzstd` emits several frames
        // (often behind a leading skippable frame). Decode every frame, each
        // under the window cap: an uncapped decoder would buffer a hostile
        // window into an OOM.
        Codec::Zstd => Box::new(guard_within(
            unproductive,
            "the zstd stream does not decode",
            stream,
            |source| ZstdReader::new(Box::new(source)),
        )),
        Codec::Plain => stream,
    };
    Ok((codec, decoded))
}

/// The front of a stream, read already, in front of the rest of it: what a
/// look at how the stream opens read, for whoever decodes the stream whole.
///
/// The bytes are given up once they are read again. A `Cursor` keeps what it
/// holds for as long as it lives, which here is as long as the stream is read,
/// and a look at an xz file's first block holds megabytes.
pub(crate) struct Reread {
    front: Vec<u8>,
    /// How much of the front is read again.
    at: usize,
}

impl Reread {
    /// `front`, to be read again.
    pub(crate) fn new(front: Vec<u8>) -> Reread {
        Reread { front, at: 0 }
    }
}

impl Read for Reread {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = &self.front[self.at..];
        let count = left.len().min(buf.len());
        buf[..count].copy_from_slice(&left[..count]);
        self.at += count;
        if count > 0 && self.at == self.front.len() {
            self.front = Vec::new();
            self.at = 0;
        }
        Ok(count)
    }
}

/// Reads how `source` opens, for a caller that would decode an xz file's
/// blocks on `concurrency` threads at once: what was read of it, to be read
/// again in front of the rest ([`Reread`]), and the plan to decode it by,
/// where it is an xz file of several blocks and the host has the processors
/// and the memory for it ([`Plan::on_this_host`]).
///
/// `concurrency` is how many blocks the caller asked to decode at once, or
/// `None` for as many as the process has processors, and a [`Plan`] holds
/// either to the most it allows.
///
/// No more than the magic is read of a stream that is no xz file, and no more
/// than its first block and a byte of one that is. The one failure is a
/// failure to read `source`.
pub(crate) fn opening(
    source: &mut impl Read,
    concurrency: Option<usize>,
) -> io::Result<(Vec<u8>, Option<Plan>)> {
    let mut head = [0u8; MAGIC_LEN];
    let filled = read_fully(source, &mut head)?;
    let head = head[..filled].to_vec();
    if Codec::of(&head) != Codec::Xz {
        return Ok((head, None));
    }
    let workers = concurrency
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, std::num::NonZero::get));
    let Some(plan) = Plan::on_this_host(workers) else {
        return Ok((head, None));
    };
    let opening = xz::opening(head, source, plan.share())?;
    Ok((opening.read, opening.several.then_some(plan)))
}

/// Why [`inflate`] gave back no document.
#[derive(Debug)]
#[non_exhaustive]
pub(crate) enum Inflate {
    /// The decoder refused the bytes, and this is its own failure.
    Undecodable(io::Error),
    /// The bytes decode to more than the bound, which nothing beneath them
    /// caused.
    Overlong,
}

impl Inflate {
    /// What is wrong with a document held to `limit` bytes, as the words a
    /// message puts after the document's name, and the decoder's failure
    /// beneath it where there is one.
    pub(crate) fn refusal(self, limit: u64) -> (String, Option<io::Error>) {
        match self {
            Inflate::Undecodable(err) => ("does not decompress".to_string(), Some(err)),
            Inflate::Overlong => (
                format!("expands past the {limit} bytes it may expand to"),
                None,
            ),
        }
    }
}

/// `bytes`, decoded as their leading bytes say ([`decoder`]), or refused where
/// they decode to more than `limit` bytes rather than cut at it.
///
/// For a document fetched whole, such as a package index, held in
/// memory before it is read. Nothing can fail to read a slice, so every failure
/// is the decoder's refusal or the length, and the two are told apart: a caller
/// reports the first with the decoder's failure as its cause and the second
/// with no cause at all. The decoder is read one byte past the limit rather
/// than written through a writer that refuses at it, since a writer's refusal
/// and a decoder's arrive as the same kind of error.
pub(crate) fn inflate(bytes: &[u8], limit: u64) -> Result<Vec<u8>, Inflate> {
    let undecodable = |err: io::Error| {
        Inflate::Undecodable(match Refusal::of(err) {
            Ok(refusal) => refusal.into_cause(),
            Err(err) => err,
        })
    };
    let (_, decoded) = decoder(bytes).map_err(undecodable)?;
    read_within(decoded, limit)
        .map_err(undecodable)?
        .ok_or(Inflate::Overlong)
}

/// [`inflate`], as text.
///
/// A byte that is not UTF-8 is read as the replacement character rather than
/// refused, so one package's description in another encoding does not cost a
/// reader the whole index. A caller holds every field it acts on to that
/// field's own grammar afterwards.
pub(crate) fn inflate_text(bytes: &[u8], limit: u64) -> Result<String, Inflate> {
    let text = inflate(bytes, limit)?;
    Ok(String::from_utf8(text)
        .unwrap_or_else(|invalid| String::from_utf8_lossy(invalid.as_bytes()).into_owned()))
}

/// A decoder's refusal of the stream it was given, carried through `Read`.
///
/// A decoder can report a refusal only as an `io::Error`, the type its
/// source's own failures arrive as, so the refusal is marked with this as it
/// leaves the decoder ([`guard`]) and an error that arrives unmarked is the
/// source's. [`tar::read_failure`](super::tar::read_failure) is where an archive
/// reader tells the two apart again.
#[derive(Debug)]
pub(crate) struct Refusal {
    /// What refused, as a reason states it.
    what: &'static str,
    /// The decoder's own failure.
    cause: io::Error,
}

impl Refusal {
    /// `cause`, marked as `what`'s refusal of its input, of the kind `cause` is.
    pub(crate) fn mark(what: &'static str, cause: io::Error) -> io::Error {
        io::Error::new(cause.kind(), Refusal { what, cause })
    }

    /// The refusal `err` was marked as, or `err` as it stands where it is not
    /// one.
    pub(crate) fn of(err: io::Error) -> Result<Refusal, io::Error> {
        err.downcast()
    }

    /// What refused, as a reason states it: `the gzip stream does not decode`.
    pub(crate) fn what(&self) -> &'static str {
        self.what
    }

    /// The decoder's own failure.
    pub(crate) fn into_cause(self) -> io::Error {
        self.cause
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.what)
    }
}

impl std::error::Error for Refusal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}

/// `build`'s decoder over `source`, with its refusals marked as [`Refusal`]s of
/// `what` and a failure of `source` passed through as `source` returned it.
///
/// What the decoder returns cannot say which of the two it is: one passes its
/// source's error up as it arrived, another wraps it in an error of its own. So
/// the source is watched instead ([`Watched`]): a failure there is held aside,
/// and handed on in place of whatever the decoder made of it. Any other failure
/// is the decoder's. An interrupted read is neither, and is passed through to
/// be retried.
///
/// The decoder is held to [`MAX_UNPRODUCTIVE`] as well, at the source, where
/// alone what it reads can be seen: a stream that holds its decoder to reading
/// and produces nothing never returns from the decoder's own read.
///
/// A failure ends the stream. A decoder read on past one answers whatever its
/// state makes of the next bytes: `lzma-rust2` the stream's own bytes past a
/// block whose padding it has refused, for one. So none is read on, and every
/// later read fails.
///
/// Every decoder [`decoder`] selects is one of these, and so are the ones a
/// caller asks for by name, [`gzip_member`] and [`lzma`], so the same two
/// failures arrive the same way whoever chose the decoder.
fn guard<'r, D: Read>(
    what: &'static str,
    source: Box<dyn Read + 'r>,
    build: impl FnOnce(Watched<'r>) -> D,
) -> Guarded<D> {
    guard_within(MAX_UNPRODUCTIVE, what, source, build)
}

/// [`guard`], with `unproductive` in place of [`MAX_UNPRODUCTIVE`].
fn guard_within<'r, D: Read>(
    unproductive: u64,
    what: &'static str,
    source: Box<dyn Read + 'r>,
    build: impl FnOnce(Watched<'r>) -> D,
) -> Guarded<D> {
    let watch = Rc::new(Watch {
        what,
        limit: unproductive,
        unaccounted: Cell::new(0),
        failed: Cell::new(None),
    });
    Guarded {
        decoder: build(Watched {
            source,
            watch: Rc::clone(&watch),
        }),
        watch,
        ended: false,
    }
}

/// What a [`Guarded`] decoder and the [`Watched`] source beneath it share.
struct Watch {
    /// What refuses, as a [`Refusal`] states it.
    what: &'static str,
    /// The most the source is read past what the output accounts for.
    limit: u64,
    /// How much the source has been read past what the output accounts for.
    unaccounted: Cell<u64>,
    /// The failure the source's last read ended in, held for the read of the
    /// decoder it ends.
    failed: Cell<Option<io::Error>>,
}

/// A decoder [`guard`] watches the source of.
struct Guarded<D> {
    decoder: D,
    watch: Rc<Watch>,
    /// Whether a read has failed, after which every read does.
    ended: bool,
}

impl<D: Read> Read for Guarded<D> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.ended {
            return Err(Refusal::mark(
                self.watch.what,
                io::Error::other("the stream ended at an earlier failure"),
            ));
        }
        let most = buf.len().min(GUARDED_READ);
        let err = match self.decoder.read(&mut buf[..most]) {
            Ok(read) => {
                let unaccounted = &self.watch.unaccounted;
                unaccounted.set(unaccounted.get().saturating_sub(2 * read as u64));
                return Ok(read);
            }
            Err(err) => err,
        };
        let failure = match self.watch.failed.take() {
            Some(failure) => failure,
            None if err.kind() == io::ErrorKind::Interrupted => return Err(err),
            None => Refusal::mark(self.watch.what, err),
        };
        self.ended = true;
        Err(failure)
    }
}

/// The source of a [`Guarded`] decoder, holding aside a failure to read it and
/// counting what is read.
struct Watched<'r> {
    source: Box<dyn Read + 'r>,
    watch: Rc<Watch>,
}

impl Read for Watched<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let watch = &self.watch;
        // The decoder is told what kind of failure it met, and the failure
        // itself waits for the read the decoder fails in turn.
        let hold = |failure: io::Error| {
            let stand_in = io::Error::new(failure.kind(), "the stream beneath the decoder failed");
            watch.failed.set(Some(failure));
            stand_in
        };
        let read = match self.source.read(buf) {
            Ok(read) => read,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => return Err(err),
            Err(err) => return Err(hold(err)),
        };
        let unaccounted = watch.unaccounted.get().saturating_add(read as u64);
        if unaccounted > watch.limit {
            return Err(hold(Refusal::mark(watch.what, undecoded(watch.limit))));
        }
        watch.unaccounted.set(unaccounted);
        Ok(read)
    }
}

/// An error for a stream of which more than `limit` bytes decode to nothing.
fn undecoded(limit: u64) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("more than {limit} bytes of it decode to nothing"),
    )
}

/// How a refusal of an xz stream is stated, as a [`Refusal`] states it.
const XZ_REFUSAL: &str = "the xz stream does not decode";

/// The buffer a gzip stream's compressed bytes are read through: 32 KiB, so
/// that a refill hands the decoder enough for many reads of its output.
pub(crate) const GZIP_BUFFER: usize = 32 * 1024;

/// A gzip reader that decodes every member of a stream, and reads the zero
/// padding a writer may leave after the last one as `gzip` reads it.
///
/// A member decodes through [`gzip::Member`], which consumes no more of
/// `source` than the member holds, so where the member ends is where the walk
/// looks for what follows. `gzip` reads any run of zero bytes from there to the
/// end of the stream as padding and says nothing about it, and `bsdtar` leaves
/// exactly that when it writes a compressed archive through a pipe: it fills
/// its last ten-kibibyte record with zeros after compressing. A reader that
/// took the first zero for the start of another member would refuse the
/// stream.
///
/// What is accepted is what `gzip` 1.12 accepts without a word, as measured,
/// and nothing more. Zeros, however many, to the end of the stream are read
/// past. A zero followed by anything else, zeros between two members, and any
/// other bytes after a member are each a stream `gzip` exits nonzero on, and
/// each is refused here: the zeros as padding that ends before the stream does,
/// the rest as the member header they fail to be.
struct GzipReader<R: BufRead> {
    state: Gzip<R>,
}

/// Where a [`GzipReader`] is in its stream.
enum Gzip<R: BufRead> {
    /// Before a member: at the start of the stream, or past the end of one.
    Between {
        source: R,
        /// Whether no member has been read yet, where nothing can be padding.
        first: bool,
    },
    /// Inside a member.
    Member(gzip::Member<R>),
    /// Every member has been read, and whatever followed them was padding.
    Done,
    /// A failure ended the stream. A read after one fails again rather than
    /// answering the end of input that the stream did not reach.
    Failed,
}

/// What follows the end of a gzip member, or the start of the stream.
enum Next {
    /// Nothing: the stream ends.
    End,
    /// A zero byte, which is padding to the end of the stream or nothing.
    Padding,
    /// Anything else, which is a member or a malformed stream.
    Member,
}

impl<R: BufRead> GzipReader<R> {
    /// A reader positioned at the start of `source`'s first member.
    fn new(source: R) -> GzipReader<R> {
        GzipReader {
            state: Gzip::Between {
                source,
                first: true,
            },
        }
    }
}

impl<R: BufRead> Read for GzipReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // A zero-length request is not end of stream, and the member handover
        // below reads a zero-byte decoder read as one.
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let next = match &mut self.state {
                Gzip::Done => return Ok(0),
                Gzip::Failed => {
                    return Err(io::Error::other(
                        "the gzip stream ended at an earlier failure",
                    ));
                }
                // A failed read leaves the member in place: an interrupted one
                // is retried by whoever reads this, from where it stopped.
                Gzip::Member(member) => {
                    let read = member.read(buf)?;
                    if read > 0 {
                        return Ok(read);
                    }
                    // The member has ended, its checksum and length held, and
                    // its source is positioned just past it.
                    let Gzip::Member(member) = std::mem::replace(&mut self.state, Gzip::Failed)
                    else {
                        unreachable!("the state was just matched as a member");
                    };
                    self.state = Gzip::Between {
                        source: member.into_inner(),
                        first: false,
                    };
                    continue;
                }
                Gzip::Between { source, first } => match source.fill_buf()?.first() {
                    None => Next::End,
                    Some(0) if !*first => Next::Padding,
                    Some(_) => Next::Member,
                },
            };
            match next {
                Next::End => self.state = Gzip::Done,
                Next::Padding => {
                    let Gzip::Between { source, .. } = &mut self.state else {
                        unreachable!("padding is found between members");
                    };
                    loop {
                        let held = source.fill_buf()?;
                        if held.is_empty() {
                            break;
                        }
                        if held.iter().any(|byte| *byte != 0) {
                            self.state = Gzip::Failed;
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "zero bytes after the last gzip member are followed by more than \
                                 zeros",
                            ));
                        }
                        let read = held.len();
                        source.consume(read);
                    }
                    self.state = Gzip::Done;
                }
                Next::Member => {
                    let Gzip::Between { source, .. } =
                        std::mem::replace(&mut self.state, Gzip::Failed)
                    else {
                        unreachable!("a member is found between members");
                    };
                    self.state = Gzip::Member(gzip::Member::new(source));
                }
            }
        }
    }
}

/// The four-byte zstd frame magic, little-endian.
const ZSTD_FRAME_MAGIC: u32 = 0xFD2F_B528;

/// The inclusive range of skippable-frame magics (RFC 8878 section 3.1.2).
const SKIPPABLE_MAGIC: std::ops::RangeInclusive<u32> = 0x184D_2A50..=0x184D_2A5F;

/// The length of a skippable frame's prefix: the four-byte magic, then the
/// four-byte little-endian length of the content that follows it.
const SKIPPABLE_PREFIX: usize = 8;

/// The frame magic `head` begins with, or `None` if it is too short to hold one.
fn frame_magic(head: &[u8]) -> Option<u32> {
    read_le(head, 0, 4).map(|magic| magic as u32)
}

/// Whether `head` begins a zstd stream: a data frame or a skippable frame.
fn is_zstd_start(head: &[u8]) -> bool {
    frame_magic(head)
        .is_some_and(|magic| magic == ZSTD_FRAME_MAGIC || SKIPPABLE_MAGIC.contains(&magic))
}

/// One frame of the stream being decoded, read from the stream's one source.
///
/// The decoder is handed back with the source when the frame ends and is reset
/// for the next frame, so the buffers it sized for one frame serve the next.
type Frame<'r> = StreamingDecoder<Source<'r>, FrameDecoder>;

/// A zstd reader that decodes every frame of a possibly multi-frame stream.
///
/// `ruzstd`'s [`StreamingDecoder`] decodes a single frame, so a `.tar.zst` from
/// a multi-frame producer such as `pzstd` would otherwise be truncated after
/// the first frame and rejected downstream as a malformed tar. This drives one
/// frame at a time: when a frame ends it takes the source and the decoder back
/// and, if another frame follows, decodes that one too, until the input is
/// exhausted. The decoder carries the window cap, so a later frame is bounded
/// exactly as the first is. Skippable frames between or before data frames are
/// consumed and ignored.
///
/// The first frame is started by the first read rather than at construction,
/// so whatever is wrong with it is reported where whatever is wrong with a
/// later one is: as a read's failure.
///
/// A frame that carries a content checksum is held to it as it ends. `ruzstd`
/// computes the checksum while decoding but leaves the comparison to its
/// caller, and a frame whose content does not match it is a corrupt stream:
/// for an archive nothing else vouches for, the checksum is the only thing
/// that says so.
struct ZstdReader<'r> {
    state: Zstd<'r>,
}

/// Where a [`ZstdReader`] is in its stream.
enum Zstd<'r> {
    /// Between frames: before the first, or past the end of one, with the
    /// source and the decoder that next frame is read with.
    Between {
        source: Source<'r>,
        decoder: FrameDecoder,
        /// Whether no frame has been started yet, where a stream with none is
        /// refused rather than read as empty.
        first: bool,
    },
    /// Inside a frame.
    Frame(Frame<'r>),
    /// Every frame has been read.
    Done,
    /// A failure ended the stream. A read after one fails again rather than
    /// answering the end of input that the stream did not reach.
    Failed,
}

impl<'r> ZstdReader<'r> {
    /// A reader positioned before the first frame of `source`.
    fn new(source: Box<dyn Read + 'r>) -> ZstdReader<'r> {
        let mut decoder = FrameDecoder::new();
        decoder.set_max_window_size(MAX_ZSTD_WINDOW);
        ZstdReader {
            state: Zstd::Between {
                source: Source::new(source),
                decoder,
                first: true,
            },
        }
    }

    /// Moves past the frame just exhausted, or onto the first, holding the one
    /// ended to its checksum: the next state, or the failure that ends the
    /// stream.
    fn advance(state: Zstd<'r>) -> io::Result<Zstd<'r>> {
        let (source, decoder, first) = match state {
            Zstd::Between {
                source,
                decoder,
                first,
            } => (source, decoder, first),
            Zstd::Frame(frame) => {
                // The frame is exhausted: its decoder yields zero only at its
                // end, with everything it decoded read out.
                let (source, decoder) = frame.into_parts();
                check_content(&decoder)?;
                (source, decoder, false)
            }
            Zstd::Done | Zstd::Failed => unreachable!("only a frame or a gap advances"),
        };
        match start_frame(source, decoder)? {
            Some(frame) => Ok(Zstd::Frame(frame)),
            None if first => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the zstd stream has no frame",
            )),
            None => Ok(Zstd::Done),
        }
    }
}

impl Read for ZstdReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // A zero-length request is not end of stream, and the frame handover
        // below reads a zero-byte decoder read as one. In-crate callers always
        // pass a real buffer, but this reader is handed out as a
        // `Box<dyn Read>`, and the `Read` contract is the caller's to rely on.
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            match &mut self.state {
                Zstd::Done => return Ok(0),
                Zstd::Failed => {
                    return Err(io::Error::other(
                        "the zstd stream ended at an earlier failure",
                    ));
                }
                // A failed read leaves the frame in place: an interrupted one
                // is retried by whoever reads this, from where it stopped.
                Zstd::Frame(frame) => {
                    let read = frame.read(buf)?;
                    if read > 0 {
                        return Ok(read);
                    }
                }
                Zstd::Between { .. } => {}
            }
            let state = std::mem::replace(&mut self.state, Zstd::Failed);
            self.state = ZstdReader::advance(state)?;
        }
    }
}

/// Refuses a frame whose content does not match the checksum it carries.
///
/// Called once the frame has been read out, which is when the decoder's own
/// running checksum covers everything it produced. A frame carrying no
/// checksum, which the format permits, passes.
fn check_content(decoder: &FrameDecoder) -> io::Result<()> {
    match decoder.get_checksum_from_data() {
        Some(stated) if decoder.get_calculated_checksum() != Some(stated) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "a zstd frame's content does not match its checksum",
        )),
        _ => Ok(()),
    }
}

/// Peeks the next frame in `source` and starts `decoder` on it, or answers
/// `None` at a clean end of input. A skippable frame is consumed and the search
/// continues; a data frame is refused if its header declares a window over the
/// decoder's cap, before any of it is decoded.
///
/// A failure to read `source` is returned as it arrived; everything else is the
/// stream's, as an [`io::ErrorKind::InvalidData`] naming what is wrong.
fn start_frame<'r>(mut source: Source<'r>, decoder: FrameDecoder) -> io::Result<Option<Frame<'r>>> {
    let malformed = |reason: &str| io::Error::new(io::ErrorKind::InvalidData, reason);
    loop {
        let header = source.peek(ZSTD_HEADER_PEEK)?;
        if header.is_empty() {
            // The previous frame was the last: a clean end of the stream.
            return Ok(None);
        }
        let Some(magic) = frame_magic(header) else {
            return Err(malformed("trailing bytes are too short to be a zstd frame"));
        };
        if SKIPPABLE_MAGIC.contains(&magic) {
            let size = read_le(header, 4, 4)
                .ok_or_else(|| malformed("a skippable zstd frame has a truncated size"))?;
            source.skip(SKIPPABLE_PREFIX as u64 + size)?;
            continue;
        }
        if magic != ZSTD_FRAME_MAGIC {
            return Err(malformed(
                "trailing bytes after the last zstd frame are not a frame",
            ));
        }
        // The peeked header is still in front of the source, so the decoder
        // reads the frame whole. It parses the header and refuses an
        // over-large window before it allocates its ring buffer.
        let frame = StreamingDecoder::new_with_decoder(source, decoder)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        return Ok(Some(frame));
    }
}

/// The compressed side of a zstd stream: the one reader every frame is read
/// from, with the bytes a peek at the next frame read ahead held in front of it.
///
/// The frame walk reads each frame's header before deciding what the frame is,
/// and the decoder then needs those bytes again. Putting them back by chaining
/// them in front of the reader would add one layer per frame, and every read
/// would pass through all of them, so a stream of many small frames would
/// decode in time quadratic in their number. Holding them here keeps one
/// layer however many frames there are, in one small buffer that is reused.
struct Source<'r> {
    inner: Box<dyn Read + 'r>,
    /// Bytes read from `inner` ahead of whoever reads this, at most a header
    /// peek's worth.
    held: Vec<u8>,
    /// How many of `held` have since been read.
    taken: usize,
}

impl<'r> Source<'r> {
    fn new(inner: Box<dyn Read + 'r>) -> Source<'r> {
        Source {
            inner,
            held: Vec::with_capacity(ZSTD_HEADER_PEEK),
            taken: 0,
        }
    }

    /// The next `want` bytes of the stream, left unread; fewer only where the
    /// stream ends first.
    fn peek(&mut self, want: usize) -> io::Result<&[u8]> {
        self.held.drain(..self.taken);
        self.taken = 0;
        let have = self.held.len();
        if have < want {
            self.held.resize(want, 0);
            let filled = read_fully(&mut self.inner, &mut self.held[have..]);
            self.held
                .truncate(have + filled.as_ref().map_or(0, |filled| *filled));
            filled?;
        }
        Ok(&self.held[..want.min(self.held.len())])
    }

    /// Consumes the next `count` bytes, failing if the stream ends first: a
    /// skippable frame that runs off the end of the stream is malformed.
    fn skip(&mut self, count: u64) -> io::Result<()> {
        let from_held =
            (self.held.len() - self.taken).min(usize::try_from(count).unwrap_or(usize::MAX));
        self.taken += from_held;
        let remaining = count - from_held as u64;
        let skipped = io::copy(&mut (&mut self.inner).take(remaining), &mut io::sink())?;
        if skipped < remaining {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the frame ended before its declared size",
            ));
        }
        Ok(())
    }
}

impl Read for Source<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let held = &self.held[self.taken..];
        if held.is_empty() {
            return self.inner.read(buf);
        }
        let count = held.len().min(buf.len());
        buf[..count].copy_from_slice(&held[..count]);
        self.taken += count;
        Ok(count)
    }
}

/// The six-byte signature every xz stream begins with.
const XZ_MAGIC: [u8; 6] = [0xFD, b'7', b'z', b'X', b'Z', 0x00];

/// The memory budget an xz or LZMA decode runs under, in kibibytes.
///
/// `lzma-rust2` checks a *memory* figure against this -- the dictionary
/// rounded up, plus the decoder's own tables and, for xz, the buffer it reads
/// a compressed chunk into -- as it parses each block header or stream header,
/// before allocating anything. The budget is therefore the dictionary cap plus slack for those:
/// sized at the cap alone it would refuse a dictionary of exactly
/// [`MAX_LZMA_DICTIONARY`], which they push over.
///
/// One mebibyte of slack admits nothing a tighter figure would not. Dictionary
/// sizes step in halvings and doublings, so the next one up from 128 MiB is
/// 192 MiB, and the slack would have to be sixty-four times this to reach it.
/// Stating it as slack rather than as the decoder's exact constant also means
/// an upstream change to that constant moves nothing here.
const MAX_LZMA_MEMORY_KB: u32 = (MAX_LZMA_DICTIONARY / 1024) as u32 + 1024;

/// The buffer compressed input is read through.
///
/// The decoder reads each LZMA2 chunk whole, but a header, an index, and the
/// padding between streams a few bytes at a time. Buffering keeps those from
/// becoming a read of the source each.
const XZ_CHUNK: usize = 64 * 1024;

/// Rewrites the memory refusal of `codec`'s decoder to name the bound in force.
///
/// `lzma-rust2` reports both a header over the budget and a host that would not
/// give it an allocation within the budget as [`io::ErrorKind::OutOfMemory`],
/// and its own words for the first -- "needed memory too big for mem_limit_kb"
/// -- name a parameter the caller never set and cannot see. The rewrite states
/// the cap as the bound in force rather than as the cause, which is true of
/// both, and keeps the decoder's reason after it for whoever needs to tell them
/// apart. Every other failure passes through as it arrives.
fn refused_memory(codec: &str, err: io::Error) -> io::Error {
    if err.kind() != io::ErrorKind::OutOfMemory {
        return err;
    }
    io::Error::new(
        io::ErrorKind::OutOfMemory,
        format!(
            "an {codec} decode is capped at {} MiB of memory here and this stream's could not \
             be satisfied: {err}",
            MAX_LZMA_DICTIONARY / (1024 * 1024),
        ),
    )
}

/// The length of an LZMA stream's header: the properties byte, the
/// dictionary size, and the uncompressed size.
const LZMA_HEADER: usize = 1 + 4 + 8;

/// The most literal context and literal position bits together that an LZMA
/// stream may state.
///
/// The properties byte encodes up to 8 and 4, and `lzma-rust2` decodes them,
/// but liblzma refuses a header whose two sum past this, as `xz` 5.8.4 and
/// dpkg-deb 1.22.6 were measured to: "File format not recognized". The stream
/// is refused here too, so a `.deb` this reads is one dpkg would.
const MAX_LZMA_LC_LP: u8 = 4;

/// A decoder of the one gzip member `source` begins with, which ends where that
/// member does, whatever follows it. `what` is how its refusals are stated, as
/// [`Refusal`]s; a failure of `source` arrives as itself.
///
/// For a container that lays members end to end and means something else by
/// each, where [`decoder`] reads every member as one stream.
pub(crate) fn gzip_member<'r>(what: &'static str, source: impl Read + 'r) -> Box<dyn Read + 'r> {
    Box::new(guard(what, Box::new(source), |source| {
        gzip::Member::new(io::BufReader::with_capacity(GZIP_BUFFER, source))
    }))
}

/// An LZMA stream's decoder over `source`, the stream its container names as
/// one: the `.lzma` format `xz --format=lzma` writes, a header and one stream.
///
/// The format carries no magic, so nothing sniffs it: [`decoder`] reads such a
/// stream as plain bytes, and a caller that knows it holds one asks for this.
/// It is bounded at [`MAX_LZMA_DICTIONARY`], as an xz block is, and guarded as
/// [`decoder`]'s decoders are, so its refusals arrive as [`Refusal`]s of `the
/// lzma stream does not decode` and a failure of `source` as itself.
///
/// A `.deb` is the one container here that names an LZMA member.
pub(crate) fn lzma<'r>(source: impl Read + 'r) -> Box<dyn Read + 'r> {
    Box::new(guard(
        "the lzma stream does not decode",
        Box::new(source),
        |source| LzmaReader {
            state: Lzma::Header(source),
        },
    ))
}

/// An LZMA decoder bounded by [`MAX_LZMA_DICTIONARY`], holding the stream to
/// end where its source ends.
///
/// The header is read by the first read rather than at construction, so
/// whatever is wrong with it is reported where whatever is wrong with the
/// stream is: as a read's failure. `lzma-rust2`'s reader then checks the
/// dictionary the header declares against [`MAX_LZMA_MEMORY_KB`] before it
/// allocates anything.
///
/// What is accepted is what `xz --format=lzma -d` 5.8.4 accepts, as measured.
/// A stream of unknown size ends at its end marker, and one of known size ends
/// at that size, its end marker read where it has one and the range coder held
/// to its final state where it has none. Any byte after the end, a second
/// stream included, is refused: the format has no concatenation, and a reader
/// that stopped there would hand the tar reader a short archive, which it can
/// accept without a terminator. dpkg-deb 1.22.6 reads only up to the end and
/// passes over what follows, so of a member holding two streams it extracts
/// the first stream's entries and reports nothing.
struct LzmaReader<R: Read> {
    state: Lzma<R>,
}

/// The source an LZMA stream decodes from once its header is read: the
/// header, put back for the decoder to parse, then the rest.
type LzmaSource<R> = io::Chain<io::Cursor<[u8; LZMA_HEADER]>, R>;

/// Where an [`LzmaReader`] is in its stream.
enum Lzma<R: Read> {
    /// Before the header.
    Header(R),
    /// Inside the stream. The decoder is far larger than the other states, so
    /// it is boxed rather than sizing every state by it.
    Stream(Box<lzma_rust2::LzmaReader<LzmaSource<R>>>),
    /// The stream has ended, and nothing followed it.
    Done,
    /// A failure ended the stream. A read after one fails again rather than
    /// answering the end of input that the stream did not reach.
    Failed,
}

impl<R: Read> LzmaReader<R> {
    /// Reads `source`'s header and starts the decoder on the stream it begins.
    fn start(mut source: R) -> io::Result<lzma_rust2::LzmaReader<LzmaSource<R>>> {
        let mut header = [0u8; LZMA_HEADER];
        if read_fully(&mut source, &mut header)? < LZMA_HEADER {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the lzma stream ends inside its header",
            ));
        }
        // The properties byte is `(pb * 5 + lp) * 9 + lc`. A byte past the
        // largest that spells is left for the decoder to refuse.
        let properties = header[0] % (9 * 5);
        if properties % 9 + properties / 9 > MAX_LZMA_LC_LP {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "the lzma stream's header states more than {MAX_LZMA_LC_LP} literal context \
                     and position bits together"
                ),
            ));
        }
        let mut decoder = lzma_rust2::LzmaReader::new_mem_limit(
            io::Cursor::new(header).chain(source),
            MAX_LZMA_MEMORY_KB,
            None,
        )
        .map_err(|err| refused_memory("lzma", err))?;
        // A stream of known size is held to the range coder's final state at
        // that size, and its end marker is read where it carries one, as
        // liblzma does. Relaxed, the decoder stops at the size and leaves a
        // marker unread, which the check for trailing bytes then refuses.
        decoder.set_relaxed_end_condition(false);
        Ok(decoder)
    }

    /// Refuses the stream `decoder` has just ended where its source holds
    /// anything after the end, which the decoder may already have read ahead.
    fn finish(decoder: lzma_rust2::LzmaReader<LzmaSource<R>>) -> io::Result<()> {
        let (mut source, unused) = decoder.into_parts();
        if unused.is_empty() && read_fully(&mut source, &mut [0u8; 1])? == 0 {
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bytes follow the end of the lzma stream",
        ))
    }
}

impl<R: Read> Read for LzmaReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // A zero-length request is not end of stream, and the end check below
        // reads a zero-byte decoder read as one.
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            match &mut self.state {
                Lzma::Done => return Ok(0),
                Lzma::Failed => {
                    return Err(io::Error::other(
                        "the lzma stream ended at an earlier failure",
                    ));
                }
                // The decoder holds a failure and reports it again, so a
                // failed read leaves it in place.
                Lzma::Stream(decoder) => {
                    let read = decoder.read(buf)?;
                    if read > 0 {
                        return Ok(read);
                    }
                }
                Lzma::Header(_) => {}
            }
            self.state = match std::mem::replace(&mut self.state, Lzma::Failed) {
                Lzma::Header(source) => Lzma::Stream(Box::new(LzmaReader::start(source)?)),
                Lzma::Stream(decoder) => {
                    LzmaReader::finish(*decoder)?;
                    Lzma::Done
                }
                Lzma::Done | Lzma::Failed => unreachable!("only a header or a stream advances"),
            };
        }
    }
}

/// Reads `size` little-endian bytes of `header` at `offset` as a `u64`, or
/// `None` if the slice is too short.
fn read_le(header: &[u8], offset: usize, size: usize) -> Option<u64> {
    let bytes = header.get(offset..offset + size)?;
    let mut value = 0u64;
    for (index, byte) in bytes.iter().enumerate() {
        value |= u64::from(*byte) << (8 * index);
    }
    Some(value)
}

/// Decodes `bytes` as a stream whose leading bytes name its compression, and
/// as a bare LZMA stream, each to a bound, for a fuzz target: neither may
/// panic. An xz stream is also decoded the ways [`xz::exercise`] holds to one
/// answer, on one thread and on several.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise(bytes: &[u8]) {
    const BOUND: u64 = 16 << 20;
    if let Ok((codec, decoded)) = decoder(bytes) {
        let _ = io::copy(&mut decoded.take(BOUND), &mut io::sink());
        if codec == Codec::Xz {
            xz::exercise(bytes, BOUND);
        }
    }
    let _ = io::copy(&mut lzma(bytes).take(BOUND), &mut io::sink());
}

#[cfg(test)]
mod tests;
