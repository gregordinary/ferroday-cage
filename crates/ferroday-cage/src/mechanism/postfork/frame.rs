//! The framed byte protocol the helper children speak.
//!
//! The copy-in and export children each hold one conversation with the caller
//! over a stream, a stream socket for the copy and a pipe for the export:
//! little-endian scalars, `u16`-length-prefixed byte strings, tag bytes, and
//! the bytes of a file. Producer and consumer of each are in
//! different modules — one runs post-fork, one on the host — so the primitives
//! live here and both ends read them from one place.
//!
//! Everything here returns [`Errno`] and nothing here names a step. The step
//! vocabulary belongs to the caller, which adds it at the edge:
//!
//! ```ignore
//! frame::read_full(stream, &mut buf).map_err(|errno| (CopyStep::ReadFrame, errno))?;
//! ```
//!
//! # Post-fork
//!
//! Half the callers are post-fork children, so nothing here allocates, locks,
//! or panics, and every call is a bare `rustix` syscall.
//!
//! # Names
//!
//! End of input is the only axis on which the readers differ, so it is the only
//! thing their names say: [`read_full`] treats a short read as a truncated
//! frame, [`read_full_or_eof`] reports it, and [`read_full_or_short`] reports
//! how far the read got before it. The host side of the export reads through a
//! `std::io::Read` rather than a descriptor and keeps its own readers, but uses
//! these names for the shapes they share.
//!
//! What the descriptor is decides the writer: [`write_full`] writes to anything,
//! a socket included, and [`write_plain`] to a file or a pipe.
//!
//! # Buffers
//!
//! A frame is a handful of short fields, and a tree is mostly small files, so
//! neither end makes a call for each. A writer gathers what it sends in a
//! [`Gathered`], and the copy child reads through [`Frames`]. Each stands over
//! a buffer its owner allocated, since a child cannot.
//!
//! # Headers
//!
//! A frame that names an entry begins with a header: its tag, the name behind
//! its `u16` length, then blocks of fixed-width fields. [`Meta`] follows the
//! name in every copy-in and export frame that states an entry's metadata,
//! `FileMeta` follows that in an export's file frame, and [`OwnFrame`]
//! follows the path in a copy-in's owner frame. Each block's layout is stated
//! once, on its length, and both ends go through its encoder and decoder.
//! [`write_header`] sends a header in one write.

use std::cell::Cell;
use std::mem::MaybeUninit;
use std::os::fd::{BorrowedFd, OwnedFd};

use rustix::io::Errno;
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags,
};

use crate::mechanism::bounds::DATA_BUF;

/// Writes `data` in full, looping over short writes and retrying `EINTR`.
///
/// A socket is written with `send` and `MSG_NOSIGNAL`, so a peer that has gone
/// is `EPIPE` and never `SIGPIPE`: a process the library writes in may take
/// that signal at its default action, which ends the process, and a child the
/// caller streams frames to can die mid-stream. Every stream the caller writes
/// a child's frames on is a socket for that reason. Anything else, which `send`
/// answers with `ENOTSOCK`, is written with `write`. A descriptor known to be
/// one of those goes to [`write_plain`], which does not ask, and one written
/// again and again to an [`Output`], which asks once.
///
/// A write that reports zero bytes on a descriptor that is neither full nor
/// closed is an anomaly with no progress to make, so it is reported as `EIO`
/// rather than looped on forever, and so is one that reports more bytes than
/// it was given.
pub(crate) fn write_full(fd: BorrowedFd<'_>, data: &[u8]) -> Result<(), Errno> {
    Output::new(fd).write_full(data)
}

/// A descriptor written as [`write_full`] writes one, which remembers between
/// the writes that it is no socket.
#[derive(Debug)]
pub(crate) struct Output<'a> {
    fd: BorrowedFd<'a>,
    /// Whether the descriptor may be a socket: until it answers `ENOTSOCK`.
    socket: bool,
}

impl<'a> Output<'a> {
    pub(crate) fn new(fd: BorrowedFd<'a>) -> Output<'a> {
        Output { fd, socket: true }
    }

    /// Writes `data` in full, as [`write_full`] does.
    pub(crate) fn write_full(&mut self, data: &[u8]) -> Result<(), Errno> {
        write_each(data, |rest| {
            if self.socket {
                match rustix::net::send(self.fd, rest, SendFlags::NOSIGNAL) {
                    Err(Errno::NOTSOCK) => self.socket = false,
                    sent => return sent,
                }
            }
            rustix::io::write(self.fd, rest)
        })
    }
}

/// Writes `data` in full to `fd`, a file or a pipe, as [`write_full`] does
/// without first trying it as a socket.
///
/// A pipe whose reader has gone raises `SIGPIPE`, so the caller of this for a
/// pipe is a child process that ignores the signal. A socket is written by
/// [`write_full`], which raises none.
pub(crate) fn write_plain(fd: BorrowedFd<'_>, data: &[u8]) -> Result<(), Errno> {
    write_each(data, |rest| rustix::io::write(fd, rest))
}

/// Writes `data` in full to the file `fd` from the offset `at` on, as
/// [`write_plain`] does from the file's own offset.
fn write_at(fd: BorrowedFd<'_>, data: &[u8], mut at: u64) -> Result<(), Errno> {
    write_each(data, |rest| {
        let written = rustix::io::pwrite(fd, rest, at)?;
        at = at.saturating_add(written as u64);
        Ok(written)
    })
}

/// Writes `data` in full through `write`, which is given what is left of it
/// and answers how much of that it took: the loop [`write_full`] makes, for a
/// writer that waits in a way of its own.
pub(crate) fn write_each(
    data: &[u8],
    mut write: impl FnMut(&[u8]) -> Result<usize, Errno>,
) -> Result<(), Errno> {
    let mut rest = data;
    while !rest.is_empty() {
        match write(rest) {
            Ok(0) => return Err(Errno::IO),
            Ok(n) => rest = rest.get(n..).ok_or(Errno::IO)?,
            Err(Errno::INTR) => continue,
            Err(errno) => return Err(errno),
        }
    }
    Ok(())
}

/// Where a frame goes: a file or a pipe, written by [`write_plain`]; the stream
/// of a child the caller watches while it writes, by `mechanism::channel`'s
/// `Outgoing`; or either through a [`Gathered`].
pub(crate) trait Sink: Copy {
    /// Writes `data` in full, as [`write_full`] does.
    fn write_full(self, data: &[u8]) -> Result<(), Errno>;
}

impl Sink for BorrowedFd<'_> {
    fn write_full(self, data: &[u8]) -> Result<(), Errno> {
        write_plain(self, data)
    }
}

/// A sink that gathers what is written to it in a buffer, and passes it on in
/// one write where the buffer has no room for more.
///
/// Data the buffer could not hold at all goes to the sink beneath as it is,
/// after what was gathered before it. What is still held is sent by
/// [`flush`](Self::flush) and by nothing else: a writer calls it at the end of
/// what it says, and before it waits for an answer to any of it. One that ends
/// on a failure of its own has nothing to send, and drops what is held.
///
/// The buffer is lent by the owner, so a child process writes through one
/// allocated before its fork.
pub(crate) struct Gathered<'b, S> {
    sink: S,
    buf: Cell<&'b mut [u8]>,
    /// How much of `buf` is held.
    held: Cell<usize>,
}

impl<'b, S: Sink> Gathered<'b, S> {
    /// A sink that passes on to `sink` what it gathers in `buf`.
    pub(crate) fn new(sink: S, buf: &'b mut [u8]) -> Gathered<'b, S> {
        Gathered {
            sink,
            buf: Cell::new(buf),
            held: Cell::new(0),
        }
    }

    /// Sends what is held.
    pub(crate) fn flush(&self) -> Result<(), Errno> {
        let buf = self.buf.take();
        let sent = self.send(buf);
        self.buf.set(buf);
        sent
    }

    /// Sends what is held at the front of `buf`. A write that fails is of a
    /// stream that is over, so nothing is kept to send again.
    fn send(&self, buf: &[u8]) -> Result<(), Errno> {
        match buf.get(..self.held.replace(0)) {
            Some(held) if !held.is_empty() => self.sink.write_full(held),
            _ => Ok(()),
        }
    }

    /// Holds `data` in `buf` after what is held there, and answers whether
    /// there was room.
    fn hold(&self, buf: &mut [u8], data: &[u8]) -> bool {
        let held = self.held.get();
        let end = held.saturating_add(data.len());
        let Some(room) = buf.get_mut(held..end) else {
            return false;
        };
        room.copy_from_slice(data);
        self.held.set(end);
        true
    }

    /// [`Sink::write_full`], with the buffer taken out of its cell.
    fn write(&self, buf: &mut [u8], data: &[u8]) -> Result<(), Errno> {
        if self.hold(buf, data) {
            return Ok(());
        }
        self.send(buf)?;
        match self.hold(buf, data) {
            true => Ok(()),
            false => self.sink.write_full(data),
        }
    }
}

impl<S: Sink> Sink for &Gathered<'_, S> {
    fn write_full(self, data: &[u8]) -> Result<(), Errno> {
        let buf = self.buf.take();
        let written = self.write(buf, data);
        self.buf.set(buf);
        written
    }
}

/// Writes `data` in one `write`, for a file that takes its content whole or not
/// at all, retrying `EINTR`.
///
/// An identity-map file is one: the kernel parses the map from a single write
/// and refuses a second, so the partial progress [`write_full`] would resume
/// from cannot exist. A write that reports fewer bytes than `data` holds is
/// therefore not an errno the kernel gave, and `EMSGSIZE` is the one that says
/// what happened: the write did not carry the whole content. `EIO` would send a
/// reader looking for a device fault.
pub(crate) fn write_whole(fd: BorrowedFd<'_>, data: &[u8]) -> Result<(), Errno> {
    match retry_on_intr!(rustix::io::write(fd, data))? {
        written if written == data.len() => Ok(()),
        _ => Err(Errno::MSGSIZE),
    }
}

/// Fills `buf`, retrying `EINTR`, and treats end of input as a truncated frame.
///
/// The peer committed to the bytes when it wrote the frame that declared them,
/// so falling short is a conversation cut off part-way: `EPIPE`.
pub(crate) fn read_full(fd: BorrowedFd<'_>, buf: &mut [u8]) -> Result<(), Errno> {
    match read_full_or_eof(fd, buf)? {
        true => Ok(()),
        false => Err(Errno::PIPE),
    }
}

/// Fills `buf`, retrying `EINTR`, and reports end of input rather than
/// failing on it.
///
/// `false` means the peer stopped writing before `buf` was full. That is the
/// right answer only where end of input is a legitimate ending — reading the
/// tag that begins a frame, where the peer may simply have nothing more to say.
/// Anywhere inside a frame, [`read_full`] is the reader that wants.
pub(crate) fn read_full_or_eof(fd: BorrowedFd<'_>, buf: &mut [u8]) -> Result<bool, Errno> {
    Ok(read_full_or_short(fd, buf)? == buf.len())
}

/// Fills `buf`, retrying `EINTR`, and returns how much of it was filled: all
/// of it, or less where input ended first.
///
/// For a reader to whom end of input means one thing before a frame and
/// another inside one: nothing at all is an ending, and part of a frame is a
/// conversation cut off. [`read_full_or_eof`] answers both with `false`.
pub(crate) fn read_full_or_short(fd: BorrowedFd<'_>, buf: &mut [u8]) -> Result<usize, Errno> {
    read_each(buf, |rest| rustix::io::read(fd, rest))
}

/// Fills `buf` through `read`, which is given what is left of it and answers
/// how much of that it filled, nothing at end of input: the loop
/// [`read_full_or_short`] makes, for a reader that is no descriptor.
fn read_each(
    buf: &mut [u8],
    mut read: impl FnMut(&mut [u8]) -> Result<usize, Errno>,
) -> Result<usize, Errno> {
    let mut filled = 0;
    while let Some(rest) = buf.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        match read(rest) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(Errno::INTR) => continue,
            Err(errno) => return Err(errno),
        }
    }
    Ok(filled)
}

/// A frame stream read through a buffer: as much as the stream has ready is
/// read at once, and the fields and the data are taken from there.
///
/// The one reader of its descriptor, since what it holds has left the stream.
/// The buffer is lent by the owner, so a child process reads through one
/// allocated before its fork.
pub(crate) struct Frames<'a> {
    stream: BorrowedFd<'a>,
    buf: &'a mut [u8],
    /// What of `buf` has been read off the stream and not taken: from `at` to
    /// `end`.
    at: usize,
    end: usize,
}

impl<'a> Frames<'a> {
    /// The frames of `stream`, read through `buf`, which is not empty.
    pub(crate) fn new(stream: BorrowedFd<'a>, buf: &'a mut [u8]) -> Frames<'a> {
        Frames {
            stream,
            buf,
            at: 0,
            end: 0,
        }
    }

    /// Takes the next of the stream's bytes, at most `most` of them and at
    /// least one, reading where none is held. None at all is end of input.
    pub(crate) fn take(&mut self, most: u64) -> Result<&[u8], Errno> {
        if self.at == self.end {
            self.end = retry_on_intr!(rustix::io::read(self.stream, &mut *self.buf))?;
            self.at = 0;
        }
        let from = self.at;
        let left = self.end.saturating_sub(from);
        let len = usize::try_from(most).map_or(left, |most| most.min(left));
        self.at = from.saturating_add(len);
        self.buf.get(from..self.at).ok_or(Errno::IO)
    }

    /// Fills `buf` as [`read_full_or_short`] does.
    fn read_full_or_short(&mut self, buf: &mut [u8]) -> Result<usize, Errno> {
        read_each(buf, |rest| {
            let taken = self.take(rest.len() as u64)?;
            if let Some(filled) = rest.get_mut(..taken.len()) {
                filled.copy_from_slice(taken);
            }
            Ok(taken.len())
        })
    }

    /// Fills `buf`, and treats end of input as a truncated frame, as
    /// [`read_full`] does.
    pub(crate) fn read_full(&mut self, buf: &mut [u8]) -> Result<(), Errno> {
        match self.read_full_or_short(buf)? == buf.len() {
            true => Ok(()),
            false => Err(Errno::PIPE),
        }
    }

    /// Reads a `u16`-length-prefixed byte string into `buf` and returns the
    /// part of it that was filled.
    ///
    /// A declared length larger than `buf` is `ENAMETOOLONG`. The bytes are not
    /// consumed in that case: the conversation is already lost, and the caller
    /// ends it rather than resynchronizing.
    pub(crate) fn read_bytes_u16<'b>(&mut self, buf: &'b mut [u8]) -> Result<&'b mut [u8], Errno> {
        let mut len = [0u8; 2];
        self.read_full(&mut len)?;
        let len = usize::from(u16::from_le_bytes(len));
        let filled = buf.get_mut(..len).ok_or(Errno::NAMETOOLONG)?;
        self.read_full(filled)?;
        Ok(filled)
    }
}

/// Which end of [`stream_exact`] or [`receive_runs`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StreamFailure {
    /// The file could not be read, or written. From [`stream_exact`], the
    /// stream carries every byte the frame declared by then.
    File(Errno),
    /// The stream could not be written, which is a peer that has gone; or read,
    /// which is a peer that stopped part-way or sent runs that do not add up.
    Stream(Errno),
}

/// How [`stream_exact`] sends a file's holes.
///
/// A hole is a range of a sparse file that holds no data and reads as zeros. A
/// file costs its writer nothing to make long that way: `truncate -s 16T`
/// writes no data and takes no space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Holes {
    /// As the zeros they read as, so the stream is exactly the file's bytes.
    #[cfg_attr(
        not(feature = "tarball"),
        allow(
            dead_code,
            reason = "only an export streams holes as zeros, and only a build with the tarball \
                      feature exports"
        )
    )]
    Zeros,
    /// As runs, which [`receive_runs`] writes back: each a tag, [`RUN_DATA`]
    /// or [`RUN_HOLE`], then its length as a little-endian `u64`, and a data
    /// run's bytes after that. A hole costs the stream nine bytes whatever its
    /// length. The file's data is found with `SEEK_DATA` and `SEEK_HOLE`, and
    /// a filesystem that cannot report where a file's holes are has the whole
    /// file sent as data.
    Runs,
}

/// Run tag: that many bytes of the file's data follow.
pub(crate) const RUN_DATA: u8 = 1;

/// Run tag: a hole that many bytes long, which carries no bytes.
pub(crate) const RUN_HOLE: u8 = 2;

/// Streams exactly `size` bytes of the regular file `file`, from its start, to
/// `stream`, and answers whether the file held a different number of bytes.
///
/// `size` is what a frame declared before any byte was read, and the peer is
/// counting on it, so the stream carries exactly that many whatever the file
/// does: one that ends early is padded with zeros, and one that grew is cut.
/// `true` says the file changed while it was read. The caller reports that,
/// since a file padded or cut to fit its frame is not a copy of the file; the
/// framing is kept so that the report can be made at all, rather than by a
/// peer reading the next frame out of the middle of this one. The file's
/// length once its bytes are sent is what notices one that grew, or one that
/// shrank into what was sent as a hole.
///
/// A file that fails to read keeps the framing too: what the frame still owes
/// is sent as zeros, or as a hole, before [`StreamFailure::File`] is returned.
/// The caller can then tell the peer in band, as an export tells its parent,
/// where the peer would otherwise read the next frame out of this one. A
/// failure costs the stream no more bytes than the file's success would have,
/// and fewer where the rest goes as a hole.
///
/// `holes` says whether a hole goes as zeros or as a run the peer skips.
///
/// The reads are positioned, so the file's offset is not what is read from.
/// `EINTR` is retried on both ends.
///
/// Kept out of line, so its buffer is on the stack only while a file streams
/// rather than in the frame of every level of the walk that calls it.
#[inline(never)]
pub(crate) fn stream_exact(
    file: BorrowedFd<'_>,
    stream: impl Sink,
    size: u64,
    holes: Holes,
) -> Result<bool, StreamFailure> {
    // Not zeroed: a read says how much of it is the file's.
    let mut buf = [MaybeUninit::uninit(); DATA_BUF];
    // On a failure of the file's, the stream is already whole.
    let short = match holes {
        Holes::Zeros => send_range(file, stream, 0, size, &mut buf)?,
        Holes::Runs => send_runs(file, stream, size, &mut buf)?,
    };
    let length = rustix::fs::fstat(file)
        .map_err(StreamFailure::File)?
        .st_size;
    Ok(short || u64::try_from(length).ok() != Some(size))
}

/// Sends the first `size` bytes of `file` as runs, and answers whether a data
/// run read short.
///
/// A failure of the file's sends the rest as one hole, after the data run it
/// met the failure in, which [`send_range`] completes, so the runs still add
/// up to `size`.
fn send_runs(
    file: BorrowedFd<'_>,
    stream: impl Sink,
    size: u64,
    buf: &mut [MaybeUninit<u8>],
) -> Result<bool, StreamFailure> {
    let rest_as_hole = |from: u64, failure: StreamFailure| {
        if let StreamFailure::File(_) = failure
            && from < size
        {
            send_run(stream, RUN_HOLE, size.saturating_sub(from))?;
        }
        Err(failure)
    };
    let mut short = false;
    let mut at = 0;
    while at < size {
        let (start, end) = match data_extent(file, at, size) {
            Ok(extent) => extent,
            Err(failure) => return rest_as_hole(at, failure),
        };
        let hole = start.saturating_sub(at);
        if hole > 0 {
            send_run(stream, RUN_HOLE, hole)?;
        }
        let data = end.saturating_sub(start);
        if data > 0 {
            send_run(stream, RUN_DATA, data)?;
            match send_range(file, stream, start, data, buf) {
                Ok(read_short) => short |= read_short,
                Err(failure) => return rest_as_hole(end, failure),
            }
        }
        at = end;
    }
    Ok(short)
}

/// The next extent of data in the first `size` bytes of `file`, at or after
/// `at`: where it starts and where the hole after it does, both held to
/// `size`. A start at `size` is no data left, and the rest a hole.
///
/// An extent is never empty unless it is that one, so a walk over them always
/// moves on. A file that changed between the two seeks has what is left sent
/// as data, which [`send_range`] pads where the file has since ended.
fn data_extent(file: BorrowedFd<'_>, at: u64, size: u64) -> Result<(u64, u64), StreamFailure> {
    let start = match rustix::fs::seek(file, rustix::fs::SeekFrom::Data(at)) {
        Ok(start) => start.min(size),
        // No data at or past `at`: a hole runs to the end, or the file ended.
        Err(Errno::NXIO) => size,
        // A filesystem that cannot report its holes: all of it is data.
        Err(Errno::INVAL) => return Ok((at, size)),
        Err(errno) => return Err(StreamFailure::File(errno)),
    };
    if start == size {
        return Ok((size, size));
    }
    let end = match rustix::fs::seek(file, rustix::fs::SeekFrom::Hole(start)) {
        Ok(end) if end > start => end.min(size),
        Ok(_) | Err(Errno::NXIO) => size,
        Err(errno) => return Err(StreamFailure::File(errno)),
    };
    Ok((start, end))
}

/// Writes a run's tag and length.
fn send_run(stream: impl Sink, tag: u8, len: u64) -> Result<(), StreamFailure> {
    let mut run = [tag; 9];
    run[1..].copy_from_slice(&len.to_le_bytes());
    stream.write_full(&run).map_err(StreamFailure::Stream)
}

/// Sends `len` bytes of `file` from the offset `at`, padding with zeros where
/// the file ends first, and answers whether it did.
///
/// A read that fails pads the rest the same way before the failure is
/// returned, so the range is whole either way.
fn send_range(
    file: BorrowedFd<'_>,
    stream: impl Sink,
    at: u64,
    len: u64,
    buf: &mut [MaybeUninit<u8>],
) -> Result<bool, StreamFailure> {
    let mut sent = 0;
    let mut failed = None;
    while sent < len {
        let chunk = up_to(buf, len.saturating_sub(sent));
        let data: &[u8] = match retry_on_intr!(rustix::io::pread(
            file,
            &mut *chunk,
            at.saturating_add(sent)
        )) {
            Ok((data, _)) => data,
            Err(errno) => {
                failed = Some(errno);
                break;
            }
        };
        if data.is_empty() {
            break;
        }
        stream.write_full(data).map_err(StreamFailure::Stream)?;
        sent = sent.saturating_add(data.len() as u64);
    }
    let short = sent != len;
    while sent < len {
        let left = usize::try_from(len.saturating_sub(sent)).unwrap_or(usize::MAX);
        let zeros = ZEROS.get(..left).unwrap_or(&ZEROS);
        stream.write_full(zeros).map_err(StreamFailure::Stream)?;
        sent = sent.saturating_add(zeros.len() as u64);
    }
    match failed {
        Some(errno) => Err(StreamFailure::File(errno)),
        None => Ok(short),
    }
}

/// What [`send_range`] pads a range with, as often as it takes.
static ZEROS: [u8; 4096] = [0; 4096];

/// The front of `buf` that `left` more bytes of a transfer fill: the whole of
/// it where `left` is more than it holds.
fn up_to(buf: &mut [MaybeUninit<u8>], left: u64) -> &mut [MaybeUninit<u8>] {
    let len = usize::try_from(left).map_or(buf.len(), |left| left.min(buf.len()));
    buf.get_mut(..len).unwrap_or_default()
}

/// Reads the runs [`stream_exact`] sends with [`Holes::Runs`] from `stream`
/// into `file`, a file just created and empty, until they make up `size`
/// bytes.
///
/// A data run's bytes are written where the run begins, and a hole is passed
/// over, so the file holds no blocks for it. A hole that ends the file has the
/// length set to `size` after it, since nothing written there would. A run that is
/// empty, that reaches past `size`, or whose tag is neither is a stream this
/// does not understand, `EINVAL` on the stream's side.
pub(crate) fn receive_runs(
    stream: &mut Frames<'_>,
    file: BorrowedFd<'_>,
    size: u64,
) -> Result<(), StreamFailure> {
    let mut at = 0;
    let mut ends_in_hole = false;
    while at < size {
        let mut run = [0u8; 9];
        stream.read_full(&mut run).map_err(StreamFailure::Stream)?;
        let [tag, len @ ..] = run;
        let len = u64::from_le_bytes(len);
        let end = match at.checked_add(len) {
            Some(end) if len > 0 && end <= size => end,
            _ => return Err(StreamFailure::Stream(Errno::INVAL)),
        };
        match tag {
            RUN_DATA => {
                while at < end {
                    let data = stream
                        .take(end.saturating_sub(at))
                        .map_err(StreamFailure::Stream)?;
                    if data.is_empty() {
                        // The peer stopped inside the run.
                        return Err(StreamFailure::Stream(Errno::PIPE));
                    }
                    write_at(file, data, at).map_err(StreamFailure::File)?;
                    at = at.saturating_add(data.len() as u64);
                }
                ends_in_hole = false;
            }
            RUN_HOLE => ends_in_hole = true,
            _ => return Err(StreamFailure::Stream(Errno::INVAL)),
        }
        at = end;
    }
    match ends_in_hole {
        true => rustix::fs::ftruncate(file, size).map_err(StreamFailure::File),
        false => Ok(()),
    }
}

/// The length of a helper child's outcome record: a step's wire value then an
/// errno, both little-endian.
///
/// The copy-in, export, and removal children each report how their work ended
/// in one. The launch stages' own report carries a detail index besides, and
/// is a record of its own.
pub(crate) const RECORD_LEN: usize = 8;

/// The wire value a record carries for a child that finished: above every
/// step's, which [`wire_enum`](crate::wire::wire_enum) numbers from zero
/// upward and so never reaches it.
pub(crate) const RECORD_DONE: u32 = u32::MAX;

/// Encodes an outcome record: `wire`, the failed step's wire value or
/// [`RECORD_DONE`], then `errno`.
pub(crate) fn encode_record(wire: u32, errno: i32) -> [u8; RECORD_LEN] {
    let mut record = [0u8; RECORD_LEN];
    record[0..4].copy_from_slice(&wire.to_le_bytes());
    record[4..8].copy_from_slice(&errno.to_le_bytes());
    record
}

/// Decodes an outcome record into the wire value and the errno it carries.
///
/// The wire value is the caller's to name a step from, since only the caller
/// knows which helper's steps it numbers.
pub(crate) fn decode_record(record: [u8; RECORD_LEN]) -> (u32, i32) {
    let [w0, w1, w2, w3, e0, e1, e2, e3] = record;
    (
        u32::from_le_bytes([w0, w1, w2, w3]),
        i32::from_le_bytes([e0, e1, e2, e3]),
    )
}

/// Reads one outcome record from a helper child's seqpacket gate, retrying
/// `EINTR`.
///
/// One read is one message on a seqpacket, so a record arrives whole or not at
/// all, and `None` is a message of any other length, end of input included:
/// what a child that exited without reporting leaves behind. A short message is
/// delivered whole, so reading it into the buffer and decoding would name a
/// step from the zeros after it. A reader that filled the buffer across reads
/// would instead join two messages into one record.
pub(crate) fn read_record(gate: BorrowedFd<'_>) -> Result<Option<[u8; RECORD_LEN]>, Errno> {
    let mut record = [0u8; RECORD_LEN];
    let received = retry_on_intr!(rustix::io::read(gate, &mut record))?;
    Ok((received == RECORD_LEN).then_some(record))
}

/// Writes a `u16` length prefix and the bytes it counts.
///
/// A byte string longer than a `u16` counts is `ERANGE`: the frame has no way
/// to declare it, and truncating the length would declare a different string.
pub(crate) fn write_bytes_u16(fd: impl Sink, data: &[u8]) -> Result<(), Errno> {
    let len = u16::try_from(data.len()).map_err(|_| Errno::RANGE)?;
    fd.write_full(&len.to_le_bytes())?;
    fd.write_full(data)
}

/// Lays `parts` end to end at the front of `buf` and returns what they fill,
/// for a frame that goes out in one write.
///
/// Parts that do not fit are `EMSGSIZE`, and nothing is returned to send. Each
/// caller sizes `buf` for the longest frame it writes and refuses anything
/// longer before it gets here, so a frame is never sent short.
pub(in crate::mechanism) fn assemble<'b, 'p>(
    buf: &'b mut [u8],
    parts: impl IntoIterator<Item = &'p [u8]>,
) -> Result<&'b [u8], Errno> {
    let mut len = 0usize;
    for part in parts {
        let end = len.checked_add(part.len()).ok_or(Errno::MSGSIZE)?;
        buf.get_mut(len..end)
            .ok_or(Errno::MSGSIZE)?
            .copy_from_slice(part);
        len = end;
    }
    buf.get(..len).ok_or(Errno::MSGSIZE)
}

/// The length of a header whose name is `name` bytes long and whose blocks
/// take `blocks` bytes: the tag, the name behind its `u16` length, and the
/// blocks.
///
/// A caller of [`write_header`] sizes its buffer by this, for the longest name
/// its frames carry. A length past `usize` saturates, and no buffer holds it.
pub(crate) const fn header_len(name: usize, blocks: usize) -> usize {
    name.saturating_add(blocks).saturating_add(1 + 2)
}

/// Writes an entry's header in one write: `tag`, `name` behind its `u16`
/// length, then each of `blocks` as it stands, assembled in `buf` first.
///
/// The buffer is the caller's, since the export's child writes headers after
/// a fork, where nothing is allocated; one of [`header_len`] for the longest
/// name a caller's frames carry holds any of its headers. A name longer than a `u16` counts is
/// `ERANGE`, as [`write_bytes_u16`] refuses it, and a header longer than `buf`
/// is `EMSGSIZE`, as [`assemble`] refuses it.
pub(crate) fn write_header(
    fd: impl Sink,
    buf: &mut [u8],
    tag: u8,
    name: &[u8],
    blocks: &[&[u8]],
) -> Result<(), Errno> {
    let tag = [tag];
    let len = u16::try_from(name.len())
        .map_err(|_| Errno::RANGE)?
        .to_le_bytes();
    let parts = [&tag[..], &len, name]
        .into_iter()
        .chain(blocks.iter().copied());
    fd.write_full(assemble(buf, parts)?)
}

/// Retries a `rustix` call that was interrupted by a signal.
///
/// The expression is evaluated again on `EINTR` and its result returned
/// otherwise, which is the whole of the idiom:
///
/// ```ignore
/// let received = retry_on_intr!(rustix::io::read(gate, &mut record))?;
/// ```
///
/// A call whose partial progress must be accounted for — a short read, a short
/// write — needs more than a retry and belongs in one of the readers and
/// writers above instead.
macro_rules! retry_on_intr {
    ($call:expr) => {
        loop {
            match $call {
                Err(::rustix::io::Errno::INTR) => continue,
                other => break other,
            }
        }
    };
}

pub(crate) use retry_on_intr;

/// The flags [`send_with_fd`] sends with: `MSG_NOSIGNAL`.
///
/// Named so the command stage's check that a seccomp filter lets it hand a
/// listener over (`seccomp::hands_over`) judges the very call this makes.
pub(crate) const SEND_WITH_FD_FLAGS: SendFlags = SendFlags::NOSIGNAL;

/// Sends `payload` as one message on a socket, with `fd` attached as
/// `SCM_RIGHTS`, retrying `EINTR`.
///
/// How a child hands the caller a descriptor it opened: the supervisor's pidfd,
/// the network stack's tap, the sandbox's pseudoterminal, a seccomp filter's
/// listener. Each rides on a
/// payload of its own protocol, which is the caller's to decide, and the
/// message is sent whole or not at all. A seqpacket socket keeps the payload
/// and its descriptor one unit on the receiving side, which is what every
/// caller here uses.
///
/// `SIGPIPE` is suppressed, so a peer that has gone is an `EPIPE` to report
/// rather than a signal to die of.
///
/// Post-fork safe: the control-message buffer is on the stack.
pub(crate) fn send_with_fd(
    socket: BorrowedFd<'_>,
    payload: &[u8],
    fd: BorrowedFd<'_>,
) -> Result<(), Errno> {
    send_with_fds(socket, payload, &[fd])
}

/// The most descriptors one message carries, through [`send_with_fds`] and
/// [`recv_with_fds`]: the caller's ends of a launch's pipes.
pub(crate) const MESSAGE_FDS: usize = 4;

/// [`send_with_fd`] for at most [`MESSAGE_FDS`] descriptors, or for none. More
/// are refused with `E2BIG`, and nothing is sent.
///
/// Post-fork safe, as it is.
pub(crate) fn send_with_fds(
    socket: BorrowedFd<'_>,
    payload: &[u8],
    fds: &[BorrowedFd<'_>],
) -> Result<(), Errno> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MESSAGE_FDS))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() && !ancillary.push(SendAncillaryMessage::ScmRights(fds)) {
        return Err(Errno::TOOBIG);
    }
    retry_on_intr!(rustix::net::sendmsg(
        socket,
        &[std::io::IoSlice::new(payload)],
        &mut ancillary,
        SEND_WITH_FD_FLAGS,
    ))
    .map(|_| ())
}

/// Receives one message into `payload`, returning how many bytes arrived and
/// the descriptor attached to it, if one was, retrying `EINTR`.
///
/// The other end of [`send_with_fd`]. The descriptor arrives close-on-exec. A
/// message carrying more than one has the first returned and the rest closed,
/// and one carrying none, or a hangup reported as zero bytes, returns `None`
/// for it. Each caller judges the byte count against its own protocol, since
/// only it knows what a short message means.
pub(crate) fn recv_with_fd(
    socket: BorrowedFd<'_>,
    payload: &mut [u8],
) -> Result<(usize, Option<OwnedFd>), Errno> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    let received = retry_on_intr!(rustix::net::recvmsg(
        socket,
        &mut [std::io::IoSliceMut::new(payload)],
        &mut ancillary,
        RecvFlags::CMSG_CLOEXEC,
    ))?;
    let mut fd = None;
    for message in ancillary.drain() {
        if let RecvAncillaryMessage::ScmRights(mut fds) = message
            && fd.is_none()
        {
            fd = fds.next();
        }
    }
    Ok((received.bytes, fd))
}

/// Receives one message into `payload`, returning how many bytes arrived and
/// the descriptors attached to it, in the order they were sent, retrying
/// `EINTR`.
///
/// The other end of [`send_with_fds`], on the terms [`recv_with_fd`] states.
/// Fewer descriptors than were sent arrive where this process has no room for
/// them, which the caller tells by the count.
pub(crate) fn recv_with_fds(
    socket: BorrowedFd<'_>,
    payload: &mut [u8],
) -> Result<(usize, [Option<OwnedFd>; MESSAGE_FDS]), Errno> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MESSAGE_FDS))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    let received = retry_on_intr!(rustix::net::recvmsg(
        socket,
        &mut [std::io::IoSliceMut::new(payload)],
        &mut ancillary,
        RecvFlags::CMSG_CLOEXEC,
    ))?;
    let mut fds = [const { None }; MESSAGE_FDS];
    let attached = ancillary.drain().filter_map(|message| match message {
        RecvAncillaryMessage::ScmRights(fds) => Some(fds),
        _ => None,
    });
    for (slot, fd) in fds.iter_mut().zip(attached.flatten()) {
        *slot = Some(fd);
    }
    Ok((received.bytes, fds))
}

/// The length of the metadata block [`Meta`] is carried in, little-endian
/// throughout:
///
/// | Bytes | Field |
/// | --- | --- |
/// | 0..4 | The mode |
/// | 4..8 | The owner's id |
/// | 8..12 | The group's id |
/// | 12..20 | The modification time, in seconds since the epoch |
pub(crate) const META_LEN: usize = 20;

/// An entry's ownership, mode, and modification time, as a frame carries them.
#[derive(Clone, Copy)]
pub(crate) struct Meta {
    pub(crate) mode: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) mtime: i64,
}

impl Meta {
    /// Encodes the block [`META_LEN`] lays out.
    pub(crate) fn encode(&self) -> [u8; META_LEN] {
        let mut block = [0u8; META_LEN];
        block[0..4].copy_from_slice(&self.mode.to_le_bytes());
        block[4..8].copy_from_slice(&self.uid.to_le_bytes());
        block[8..12].copy_from_slice(&self.gid.to_le_bytes());
        block[12..20].copy_from_slice(&self.mtime.to_le_bytes());
        block
    }

    /// Decodes the block [`encode`](Self::encode) writes.
    pub(crate) fn decode(block: [u8; META_LEN]) -> Meta {
        let [m0, m1, m2, m3, u0, u1, u2, u3, g0, g1, g2, g3, mtime @ ..] = block;
        Meta {
            mode: u32::from_le_bytes([m0, m1, m2, m3]),
            uid: u32::from_le_bytes([u0, u1, u2, u3]),
            gid: u32::from_le_bytes([g0, g1, g2, g3]),
            mtime: i64::from_le_bytes(mtime),
        }
    }
}

/// The length of the block [`FileMeta`] is carried in, little-endian
/// throughout:
///
/// | Bytes | Field |
/// | --- | --- |
/// | 0..8 | The size, in bytes |
/// | 8..16 | The device the file is on |
/// | 16..24 | Its inode number |
/// | 24..32 | Its link count |
#[cfg(feature = "tarball")]
pub(in crate::mechanism) const FILE_META_LEN: usize = 32;

/// What an export's file frame states after the file's [`Meta`]: its size, and
/// what tells its links apart from other files.
///
/// The default is the zeros that stand in for it in a frame that carries none.
#[cfg(feature = "tarball")]
#[derive(Default)]
pub(crate) struct FileMeta {
    pub(crate) size: u64,
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    pub(crate) nlink: u64,
}

#[cfg(feature = "tarball")]
impl FileMeta {
    /// Encodes the block [`FILE_META_LEN`] lays out.
    pub(in crate::mechanism) fn encode(&self) -> [u8; FILE_META_LEN] {
        let mut block = [0u8; FILE_META_LEN];
        block[0..8].copy_from_slice(&self.size.to_le_bytes());
        block[8..16].copy_from_slice(&self.dev.to_le_bytes());
        block[16..24].copy_from_slice(&self.ino.to_le_bytes());
        block[24..32].copy_from_slice(&self.nlink.to_le_bytes());
        block
    }

    /// Decodes the block [`encode`](Self::encode) writes.
    pub(crate) fn decode(block: [u8; FILE_META_LEN]) -> FileMeta {
        let [s0, s1, s2, s3, s4, s5, s6, s7, rest @ ..] = block;
        let [d0, d1, d2, d3, d4, d5, d6, d7, rest @ ..] = rest;
        let [i0, i1, i2, i3, i4, i5, i6, i7, nlink @ ..] = rest;
        FileMeta {
            size: u64::from_le_bytes([s0, s1, s2, s3, s4, s5, s6, s7]),
            dev: u64::from_le_bytes([d0, d1, d2, d3, d4, d5, d6, d7]),
            ino: u64::from_le_bytes([i0, i1, i2, i3, i4, i5, i6, i7]),
            nlink: u64::from_le_bytes(nlink),
        }
    }
}

/// The length of the block [`OwnFrame`] is carried in, little-endian
/// throughout:
///
/// | Bytes | Field |
/// | --- | --- |
/// | 0..4 | The owner's id to give the entry |
/// | 4..8 | The group's id to give it |
/// | 8..16 | The device the entry was on |
/// | 16..24 | Its inode number |
pub(crate) const OWN_LEN: usize = 24;

/// What a [`COPY_OWN`](crate::mechanism::COPY_OWN) frame states: the owner to
/// give an entry, and the entry it must still be.
pub(crate) struct OwnFrame {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    /// The device the entry was on when the parent recorded it.
    pub(crate) dev: u64,
    /// Its inode number then.
    pub(crate) ino: u64,
}

impl OwnFrame {
    /// Encodes the block [`OWN_LEN`] lays out.
    pub(crate) fn encode(&self) -> [u8; OWN_LEN] {
        let mut block = [0u8; OWN_LEN];
        block[0..4].copy_from_slice(&self.uid.to_le_bytes());
        block[4..8].copy_from_slice(&self.gid.to_le_bytes());
        block[8..16].copy_from_slice(&self.dev.to_le_bytes());
        block[16..24].copy_from_slice(&self.ino.to_le_bytes());
        block
    }

    /// Decodes the block [`encode`](Self::encode) writes.
    pub(in crate::mechanism) fn decode(block: [u8; OWN_LEN]) -> OwnFrame {
        let [u0, u1, u2, u3, g0, g1, g2, g3, rest @ ..] = block;
        let [d0, d1, d2, d3, d4, d5, d6, d7, ino @ ..] = rest;
        OwnFrame {
            uid: u32::from_le_bytes([u0, u1, u2, u3]),
            gid: u32::from_le_bytes([g0, g1, g2, g3]),
            dev: u64::from_le_bytes([d0, d1, d2, d3, d4, d5, d6, d7]),
            ino: u64::from_le_bytes(ino),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;
    use std::os::unix::fs::{FileExt, MetadataExt};

    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;

    /// A sparse file `size` bytes long holding `data` at each offset given.
    fn sparse(path: &std::path::Path, size: u64, data: &[(u64, &[u8])]) -> std::fs::File {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)
            .expect("the file is creatable");
        file.set_len(size).expect("the file is extendable");
        for (at, bytes) in data {
            file.write_all_at(bytes, *at).expect("the data is writable");
        }
        file
    }

    /// Whether `file` reports a hole at its start, which is what a filesystem
    /// that keeps sparse files does for one whose data starts later.
    fn reports_holes(file: &std::fs::File) -> bool {
        rustix::fs::seek(file, rustix::fs::SeekFrom::Data(0)).is_ok_and(|data| data > 0)
    }

    /// What `stream_exact` sends of `file` at a declared `size`, and whether
    /// it reports the file changed, through a scratch file no reader drains.
    fn streamed(dir: &Scratch, file: &std::fs::File, size: u64, holes: Holes) -> (Vec<u8>, bool) {
        let stream = std::fs::File::create(dir.join("stream")).expect("the stream file opens");
        let changed =
            stream_exact(file.as_fd(), stream.as_fd(), size, holes).expect("the file streams");
        (
            std::fs::read(dir.join("stream")).expect("the stream reads"),
            changed,
        )
    }

    /// A run's tag and length.
    fn run(tag: u8, len: u64) -> Vec<u8> {
        let mut run = vec![tag];
        run.extend_from_slice(&len.to_le_bytes());
        run
    }

    /// Reads the runs `stream` holds into `landed`, through a buffer shorter
    /// than a run's header, so that every field is met across two reads.
    fn received(
        stream: &std::fs::File,
        landed: &std::fs::File,
        size: u64,
    ) -> Result<(), StreamFailure> {
        let mut buf = [0u8; 7];
        receive_runs(
            &mut Frames::new(stream.as_fd(), &mut buf),
            landed.as_fd(),
            size,
        )
    }

    /// A sparse file goes as runs whose holes carry no bytes, and comes back
    /// as a file of the same length, holding the same bytes, and as sparse.
    #[test]
    fn a_sparse_file_crosses_the_stream_as_runs_and_lands_sparse() {
        let dir = Scratch::new("frame-runs");
        // A tebibyte: streamed as its zeros, it would not fit the disk.
        const SIZE: u64 = 1 << 40;
        let source = sparse(
            &dir.join("source"),
            SIZE,
            &[(1 << 30, b"middle"), (SIZE - 4, b"tail")],
        );
        if !reports_holes(&source) {
            ferroday_cage_testkit::require::FILESYSTEM
                .skip("this filesystem reports no holes in a sparse file");
            return;
        }

        let (runs, changed) = streamed(&dir, &source, SIZE, Holes::Runs);
        assert!(!changed, "an unchanged file was reported changed");
        assert!(
            runs.len() < 64 * 1024,
            "the holes cost the stream {} bytes",
            runs.len()
        );
        assert_eq!(&runs[..9], run(RUN_HOLE, 1 << 30).as_slice());

        let landed = sparse(&dir.join("landed"), 0, &[]);
        let stream = std::fs::File::open(dir.join("stream")).expect("the stream opens");
        received(&stream, &landed, SIZE).expect("the runs land");
        let meta = landed.metadata().expect("the copy stats");
        assert_eq!(meta.len(), SIZE);
        assert!(
            meta.blocks() < 1024,
            "the copy holds {} blocks for its holes",
            meta.blocks()
        );
        for (at, len) in [(0, 16), ((1 << 30) - 8, 32), (SIZE - 16, 16)] {
            let (mut want, mut got) = (vec![0u8; len], vec![0u8; len]);
            source.read_exact_at(&mut want, at).unwrap();
            landed.read_exact_at(&mut got, at).unwrap();
            assert_eq!(got, want, "the bytes at {at} differ");
        }
    }

    /// A file streamed as runs keeps its framing and reports the change where
    /// it shrank into what was sent as a hole, or grew past what was declared;
    /// one with no holes goes as a single data run, exactly as zeros would.
    #[test]
    fn runs_keep_their_framing_and_report_a_changed_file() {
        let dir = Scratch::new("frame-runs-changed");
        let plain = sparse(&dir.join("plain"), 0, &[(0, b"12345")]);

        let (runs, changed) = streamed(&dir, &plain, 5, Holes::Runs);
        let mut expected = run(RUN_DATA, 5);
        expected.extend_from_slice(b"12345");
        assert_eq!((runs, changed), (expected, false));
        assert_eq!(
            streamed(&dir, &plain, 5, Holes::Zeros),
            (b"12345".to_vec(), false)
        );

        // Declared longer than the file: the rest goes as a hole, and the
        // length says the file is not what was declared.
        let (runs, changed) = streamed(&dir, &plain, 8, Holes::Runs);
        let mut expected = run(RUN_DATA, 5);
        expected.extend_from_slice(b"12345");
        expected.extend(run(RUN_HOLE, 3));
        assert_eq!((runs, changed), (expected, true));

        // Declared shorter: cut at the declared length.
        let (runs, changed) = streamed(&dir, &plain, 3, Holes::Runs);
        let mut expected = run(RUN_DATA, 3);
        expected.extend_from_slice(b"123");
        assert_eq!((runs, changed), (expected, true));

        // An empty file is no runs at all.
        let empty = sparse(&dir.join("empty"), 0, &[]);
        assert_eq!(streamed(&dir, &empty, 0, Holes::Runs), (Vec::new(), false));
    }

    /// A file that fails to read still leaves the frame whole: the rest of
    /// what it declared goes as zeros, or as runs that add up, so the peer
    /// reads on to whatever the caller says of the failure.
    #[test]
    fn a_file_that_fails_to_read_leaves_its_frame_whole() {
        let dir = Scratch::new("frame-failed");
        // A directory opens, and reads no data.
        let unreadable = std::fs::File::open(dir.path()).expect("the directory opens");
        for holes in [Holes::Zeros, Holes::Runs] {
            let stream = std::fs::File::create(dir.join("stream")).unwrap();
            assert_eq!(
                stream_exact(unreadable.as_fd(), stream.as_fd(), 5, holes),
                Err(StreamFailure::File(Errno::ISDIR)),
                "{holes:?}",
            );
            let sent = std::fs::read(dir.join("stream")).unwrap();
            match holes {
                Holes::Zeros => assert_eq!(sent, [0; 5]),
                Holes::Runs => {
                    let stream = std::fs::File::open(dir.join("stream")).unwrap();
                    let landed = sparse(&dir.join("landed"), 0, &[]);
                    let mut buf = [0u8; 7];
                    let mut frames = Frames::new(stream.as_fd(), &mut buf);
                    receive_runs(&mut frames, landed.as_fd(), 5).expect("the runs add up");
                    assert_eq!(std::fs::read(dir.join("landed")).unwrap(), [0; 5]);
                    assert_eq!(frames.take(1), Ok(&[][..]), "the stream holds more");
                }
            }
        }
    }

    /// Runs that do not add up to the declared size, or that name no kind of
    /// run, are a stream the reader does not understand.
    #[test]
    fn runs_that_do_not_add_up_are_refused() {
        let dir = Scratch::new("frame-runs-malformed");
        let mut past = run(RUN_DATA, 4);
        past.extend_from_slice(b"1234");
        for (tag, runs) in [
            ("empty", run(RUN_HOLE, 0)),
            ("past", past),
            ("unknown", run(9, 1)),
        ] {
            std::fs::write(dir.join("stream"), &runs).unwrap();
            let stream = std::fs::File::open(dir.join("stream")).unwrap();
            let landed = sparse(&dir.join(tag), 0, &[]);
            assert_eq!(
                received(&stream, &landed, 2),
                Err(StreamFailure::Stream(Errno::INVAL)),
                "{tag}",
            );
        }
        // A stream that ends inside a run is a peer that stopped part-way.
        std::fs::write(dir.join("stream"), run(RUN_DATA, 2)).unwrap();
        let stream = std::fs::File::open(dir.join("stream")).unwrap();
        let landed = sparse(&dir.join("cut"), 0, &[]);
        assert_eq!(
            received(&stream, &landed, 2),
            Err(StreamFailure::Stream(Errno::PIPE)),
        );
    }

    /// What is written to a [`Gathered`] goes on in the order it was written,
    /// in as few writes as its buffer allows, and only once it is asked for or
    /// the buffer has no room.
    #[test]
    fn a_gathered_stream_goes_on_whole_and_in_order() {
        // A seqpacket pair, on which one write is one message.
        let (ours, theirs) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .expect("the socket pair opens");
        let arrived = || {
            let mut message = [0u8; 32];
            match rustix::net::recv(&theirs, &mut message[..], RecvFlags::DONTWAIT) {
                Ok((received, _)) => Some(message[..received].to_vec()),
                Err(errno) => {
                    assert_eq!(errno, Errno::AGAIN);
                    None
                }
            }
        };
        let mut buf = [0u8; 8];
        let stream = Gathered::new(ours.as_fd(), &mut buf);
        let write = |data: &[u8]| Sink::write_full(&stream, data).expect("the data is taken");

        write(b"abc");
        write(b"defgh");
        assert_eq!(arrived(), None, "the buffer has room for what it was given");
        write(b"i");
        assert_eq!(arrived().as_deref(), Some(&b"abcdefgh"[..]));
        assert_eq!(arrived(), None);
        // More than the buffer holds goes as it is, after what came before it.
        write(b"0123456789");
        assert_eq!(arrived().as_deref(), Some(&b"i"[..]));
        assert_eq!(arrived().as_deref(), Some(&b"0123456789"[..]));
        write(b"end");
        assert_eq!(arrived(), None);
        stream.flush().expect("what is held is sent");
        assert_eq!(arrived().as_deref(), Some(&b"end"[..]));
        stream.flush().expect("nothing is held");
        assert_eq!(arrived(), None);
    }

    /// The metadata block of `encode` and `decode`, at each field's offset and
    /// width, little-endian, with values whose bytes read as no other field's.
    const META: [u8; META_LEN] = [
        0x04, 0x03, 0x02, 0x01, 0x08, 0x07, 0x06, 0x05, 0x0C, 0x0B, 0x0A, 0x09, 0x14, 0x13, 0x12,
        0x11, 0x10, 0x0F, 0x0E, 0x0D,
    ];

    /// The owner block, as [`META`] is the metadata block.
    const OWN: [u8; OWN_LEN] = [
        0x24, 0x23, 0x22, 0x21, 0x28, 0x27, 0x26, 0x25, 0x30, 0x2F, 0x2E, 0x2D, 0x2C, 0x2B, 0x2A,
        0x29, 0x38, 0x37, 0x36, 0x35, 0x34, 0x33, 0x32, 0x31,
    ];

    /// The file block, as [`META`] is the metadata block.
    #[cfg(feature = "tarball")]
    const FILE: [u8; FILE_META_LEN] = [
        0x48, 0x47, 0x46, 0x45, 0x44, 0x43, 0x42, 0x41, 0x50, 0x4F, 0x4E, 0x4D, 0x4C, 0x4B, 0x4A,
        0x49, 0x58, 0x57, 0x56, 0x55, 0x54, 0x53, 0x52, 0x51, 0x60, 0x5F, 0x5E, 0x5D, 0x5C, 0x5B,
        0x5A, 0x59,
    ];

    /// The metadata and owner blocks are laid out as their lengths' tables
    /// say, and decode back into the fields they were encoded from.
    #[test]
    fn the_metadata_and_owner_blocks_hold_each_field_at_its_offset() {
        let meta = Meta {
            mode: 0x0102_0304,
            uid: 0x0506_0708,
            gid: 0x090A_0B0C,
            mtime: 0x0D0E_0F10_1112_1314,
        };
        assert_eq!(meta.encode(), META);
        let Meta {
            mode,
            uid,
            gid,
            mtime,
        } = Meta::decode(META);
        assert_eq!(
            (mode, uid, gid, mtime),
            (0x0102_0304, 0x0506_0708, 0x090A_0B0C, 0x0D0E_0F10_1112_1314)
        );
        // A time before the epoch keeps its sign across the block.
        let early = Meta { mtime: -2, ..meta };
        assert_eq!(Meta::decode(early.encode()).mtime, -2);

        let owner = OwnFrame {
            uid: 0x2122_2324,
            gid: 0x2526_2728,
            dev: 0x292A_2B2C_2D2E_2F30,
            ino: 0x3132_3334_3536_3738,
        };
        assert_eq!(owner.encode(), OWN);
        let OwnFrame { uid, gid, dev, ino } = OwnFrame::decode(OWN);
        assert_eq!(
            (uid, gid, dev, ino),
            (
                0x2122_2324,
                0x2526_2728,
                0x292A_2B2C_2D2E_2F30,
                0x3132_3334_3536_3738
            )
        );
    }

    /// The export's file block is laid out as its length's table says, and
    /// decodes back into the fields it was encoded from; its default is the
    /// zeros a frame without one stands for.
    #[cfg(feature = "tarball")]
    #[test]
    fn the_file_block_holds_each_field_at_its_offset() {
        let file = FileMeta {
            size: 0x4142_4344_4546_4748,
            dev: 0x494A_4B4C_4D4E_4F50,
            ino: 0x5152_5354_5556_5758,
            nlink: 0x595A_5B5C_5D5E_5F60,
        };
        assert_eq!(file.encode(), FILE);
        let FileMeta {
            size,
            dev,
            ino,
            nlink,
        } = FileMeta::decode(FILE);
        assert_eq!(
            (size, dev, ino, nlink),
            (
                0x4142_4344_4546_4748,
                0x494A_4B4C_4D4E_4F50,
                0x5152_5354_5556_5758,
                0x595A_5B5C_5D5E_5F60
            )
        );
        assert_eq!(FileMeta::default().encode(), [0; FILE_META_LEN]);
    }

    /// Parts are laid end to end at the front of the buffer, an empty one
    /// adding nothing, and parts that do not fit are refused rather than cut.
    #[test]
    fn assembled_parts_lie_end_to_end_or_are_refused() {
        let mut buf = [0xAA; 8];
        assert_eq!(
            assemble(&mut buf, [&b"ab"[..], b"", b"cde"]),
            Ok(&b"abcde"[..])
        );
        assert_eq!(
            assemble(&mut buf, [&b"abcd"[..], b"efgh"]),
            Ok(&b"abcdefgh"[..])
        );
        assert_eq!(
            assemble(&mut buf, [&b"abcd"[..], b"efghi"]),
            Err(Errno::MSGSIZE)
        );
    }

    /// A header goes as one message: its tag, its name behind the name's
    /// length, and its blocks in order. A buffer of [`header_len`] holds it, a
    /// byte less does not, and a name longer than a `u16` counts is refused;
    /// neither refusal sends anything.
    #[test]
    fn a_header_goes_in_one_write_or_not_at_all() {
        // A seqpacket pair, on which one write is one message, so a header
        // sent in parts would arrive as its first part alone.
        let (ours, theirs) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .expect("the socket pair opens");
        // 300 bytes, a length whose two bytes differ.
        let name = [b'n'; 300];
        let blocks: [&[u8]; 2] = [b"ab", b"cde"];
        let mut buf = [0; header_len(300, 5)];
        write_header(ours.as_fd(), &mut buf, 0x7E, &name, &blocks).expect("the header is sent");
        let mut message = [0; 1024];
        let received = rustix::io::read(&theirs, &mut message).expect("the header arrives");
        let mut expected = vec![0x7E, 0x2C, 0x01];
        expected.extend_from_slice(&name);
        expected.extend_from_slice(b"abcde");
        assert_eq!(&message[..received], &expected[..]);

        let mut short = [0; header_len(300, 5) - 1];
        assert_eq!(
            write_header(ours.as_fd(), &mut short, 0x7E, &name, &blocks),
            Err(Errno::MSGSIZE)
        );
        let long = vec![b'n'; usize::from(u16::MAX) + 1];
        let mut roomy = vec![0; header_len(long.len(), 0)];
        assert_eq!(
            write_header(ours.as_fd(), &mut roomy, 0x7E, &long, &[]),
            Err(Errno::RANGE)
        );
        assert_eq!(
            rustix::net::recv(&theirs, &mut message, RecvFlags::DONTWAIT).map(|(len, _)| len),
            Err(Errno::AGAIN)
        );
    }
}
