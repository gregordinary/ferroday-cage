//! The tarball provisioner: a rootfs from a tar archive.

use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use super::error::ProvisionError;
use super::extract::{ListDisagreement, Placement, extract_archive};
use super::tar::{self, TarReader};
use super::{ProvisionEvent, ProvisionRequest, Provisioner, compress};
use ferrotape::Level;

/// How often the byte counter reports progress: once per mebibyte consumed.
///
/// Fine enough for a progress bar on a 250 MB stage3 and coarse enough that a
/// small archive reports a handful of times rather than thousands.
const REPORT_EVERY: u64 = 1 << 20;

/// The most of a decompressed stream that may follow the end-of-archive marker.
///
/// What legitimately follows it is the rest of the last record, zero-filled.
/// GNU tar writes an archive in records of its blocking factor's worth of
/// blocks, ten kibibytes by default, and pads the stream it compresses to a
/// whole record, so `tar -b 4096 -czf` leaves two mebibytes after the marker. It
/// takes any blocking factor it is given. bsdtar takes up to 8192 blocks, a
/// four-mebibyte record, and pads its output after compressing it, leaving the
/// decompressed stream unpadded. Sixteen mebibytes admits a record four times
/// the largest bsdtar writes, a GNU tar blocking factor of 32768.
///
/// What follows the marker is decompressed only to be discarded, and this
/// bounds how much of that a stream can ask for: a few kilobytes of compressed
/// zeros decompress to the whole of it. A plain stream is not read past its
/// marker at all, since no check follows one there and a stream from a reader
/// need not end. See [`TarReader::finish`].
const MAX_TRAILING_BYTES: u64 = 16 << 20;

/// Where a [`Tarball`]'s archive comes from.
enum Source {
    /// A file on the host, opened afresh for each provisioning run.
    Path(PathBuf),
    /// A file already open, taken by the first run that uses it, with the path
    /// it was opened at to name it in a failure.
    File(Option<File>, PathBuf),
    /// A caller-supplied stream, taken by the first run that uses it.
    Reader(Option<Box<dyn Read + Send>>),
}

/// A rootfs provisioner that extracts a tar archive.
///
/// The archive may be uncompressed or compressed with gzip, xz, or zstd;
/// the format is detected from the stream's content, never a file name. The
/// supported archive dialects are POSIX ustar, GNU, pax, and the v7 format
/// they grew from.
///
/// The archive comes either from a path ([`new`](Self::new)) or from any
/// reader ([`from_reader`](Self::from_reader)), so a rootfs fetched over the
/// network is provisioned as it arrives rather than being written to disk
/// first — the mirror image of [`export_tar`](super::export_tar), which writes
/// to any `Write`.
///
/// A stream that ends before its first header block holds no archive, and is
/// refused with [`ProvisionError::FormatUnrecognized`]: an empty file, a
/// truncated download, and a compression stream whose decoded payload is empty
/// or shorter than a header all arrive that way, and taking one as a complete
/// archive of nothing would publish an empty tree that every later run then
/// trusted. So is a stream whose first block is no tar header at all. A first
/// header that is a corrupt one, its magic present and its checksum wrong, is
/// [`ProvisionError::Archive`] instead, naming what is wrong with it. A
/// *missing final terminator* is tolerated, as GNU tar tolerates it, but only
/// once at least one entry has been read.
///
/// A source that fails to deliver what it holds, a file that cannot be read or
/// a stream whose connection resets, is [`ProvisionError::Io`] naming the
/// archive, wherever in the stream the failure comes. A compressed stream its
/// decoder refuses is [`ProvisionError::Archive`], with the decoder's own
/// failure as its cause.
///
/// A compressed stream is read to its end, past the archive's end-of-archive
/// marker, so the integrity check each format carries is compared for every
/// part of it: each gzip member's CRC, each xz block's check, and each zstd
/// frame's content checksum. A damaged stream is refused rather than extracted.
/// At most sixteen mebibytes may follow the marker once decompressed, which
/// admits the record padding of every blocking factor `bsdtar` accepts and of
/// GNU `tar`'s up to 32768. A plain stream is read to its marker and no further.
///
/// # Progress and cancellation
///
/// Extraction reports an [`Entry`](ProvisionEvent::Entry) per extracted entry
/// and a [`Read`](ProvisionEvent::Read) as it consumes the source, and it
/// consults the run's cancellation check before each entry, every few
/// mebibytes of an entry's data, whether it extracts the entry or skips it, and
/// before each read of the source, so a stretch of the archive that holds no
/// entry and no data stops as promptly. Both reach it
/// through the [`ProvisionRequest`], so they are configured on the publication
/// with [`Provision::observe`](super::Provision::observe) rather than on the
/// provisioner. Byte progress counts the *source* stream, so for a compressed
/// archive it is progress through the compressed bytes; `total` is the file's
/// size for a path source and `None` for a reader, whose length is unknown.
///
/// Where other threads decode the archive
/// ([`concurrency`](Self::concurrency)), one of them reads the source. The
/// check is then consulted as each of its reads is seen, on the thread that
/// runs the provisioner, and a source that has stopped decoding to anything
/// is read no more than half a mebibyte past a cancellation.
///
/// # Extraction semantics
///
/// Extraction is unprivileged and containment is kernel-enforced: entry
/// paths and hardlink targets resolve inside the destination, and an entry
/// whose own path or hardlink target is absolute or climbs with `..` fails
/// with [`ProvisionError::EntryUnsafe`] rather than being written. A symbolic
/// link in the tree resolves as the root filesystem resolves it, an absolute
/// one re-anchored at the destination, so no link carries an entry outside.
///
/// - Every extracted entry is owned by the calling user; ownership
///   recorded in the archive is not applied. Inside a sandbox the calling
///   user is mapped to root, so extracted files appear root-owned there.
/// - Permission bits apply verbatim, including setuid, setgid, and sticky
///   bits. Modification times apply from the archive; directory times are
///   applied after their contents so they survive extraction. Because
///   extraction never changes ownership, a preserved setuid or setgid bit
///   grants only the calling user's own authority. The exception is a caller
///   that runs [`ensure`](crate::provision::ensure) as real root and
///   publishes to a location other host users can reach: there a setuid bit
///   from an untrusted archive becomes a setuid-root binary on the host.
///   Extract untrusted archives as an unprivileged user.
/// - Character and block devices are skipped: they cannot be created without
///   privilege, and the sandbox assembles its own minimal `/dev`. FIFOs are
///   extracted; a tar archive has no socket entry type.
/// - Of the extended attributes an archive records, the POSIX access control
///   lists an [`Export`](super::Export) writes are applied, a directory's once
///   its contents are written. Their named users and groups are read through
///   the single-identity map, under which only root inside, the calling user,
///   has a host id. An entry naming anyone else is left out of its list, and
///   the rest is applied as recorded, so whoever it denies stays denied. A
///   list the filesystem cannot hold is given as its narrowing: the owning
///   group keeps what the list gave it rather than the mask its mode shows. A
///   member whose mode and access list disagree is refused, unless
///   [`list_disagreement`](Self::list_disagreement) answers it otherwise. No
///   other attribute is applied.
/// - A later entry for the same path replaces the earlier one, as with
///   tar itself. A sparse member, in GNU's old form or any of its pax
///   formats, is extracted as the file it stands for, its holes left as
///   holes: the file takes the blocks its data does, whatever length the
///   archive states for it.
/// - The archive is read by ferrotape at its compatible level, which refuses
///   an archive the reference tar readers (GNU tar, bsdtar, Go's
///   `archive/tar` and Python's `tarfile`) read differently, as a
///   [`ProvisionError::Archive`] naming the rule it breaks. A GNU volume
///   label and a continuation from another volume are among them. It reads
///   one kind of member those readers extract differently, setuid, setgid or
///   sticky beside an access control list, as GNU tar extracts it, the bits
///   kept and the list applied, which is how an export of a shared setgid
///   directory provisions again. A distribution's own archive, a package or a
///   stage3, is read at the strict level, which counts the Rust tar crates
///   among those readers too.
///
/// Extraction imposes no size or entry-count quota, so a caller extracting
/// untrusted archives should bound disk usage externally. Decoder memory is
/// bounded, however. A zstd frame declaring a window larger than 128 MiB, and an
/// xz block declaring a dictionary larger than 128 MiB, are refused from their
/// headers before the decoder allocates anything for them. Every frame and every
/// block is held to the bound, not only the first, so a small archive cannot
/// name a large memory cost anywhere in it. What a compressed stream holds that
/// decodes to nothing is bounded too, at 256 MiB beyond what its output accounts
/// for: padding, skippable frames, empty members, an index.
///
/// An xz archive of several blocks costs more where other threads decode it:
/// the blocks in flight, which are held to the budget
/// [`concurrency`](Self::concurrency) describes, one decoder's dictionary
/// beside them. That is 384 MiB at most, before what an allocator keeps of
/// what the threads free.
///
/// A directory's access control lists wait until its contents are written. They
/// are read with its entry, each different list is held once, and an archive
/// whose directories state more than 32 MiB of different ones is refused.
pub struct Tarball {
    source: Source,
    /// The level the archive is read at.
    level: Level,
    /// What a member whose mode and access list disagree is given.
    list_disagreement: ListDisagreement,
    /// How many blocks of an xz archive are decoded at once, or `None` for as
    /// many as the process has processors.
    concurrency: Option<usize>,
}

impl Tarball {
    /// A provisioner for the archive at `path`.
    ///
    /// The file is opened afresh on each provisioning run, so one `Tarball`
    /// can provision more than one destination.
    pub fn new(path: impl AsRef<Path>) -> Self {
        Tarball {
            source: Source::Path(path.as_ref().to_path_buf()),
            level: Level::Compatible,
            list_disagreement: ListDisagreement::Refuse,
            concurrency: None,
        }
    }

    /// A provisioner for an archive read from `reader`.
    ///
    /// For a rootfs that arrives as a stream — an HTTP response body, a
    /// decompressor, a pipe — so the fetch-and-provision path stays a stream
    /// end to end with no intermediate file. Buffering is the provisioner's:
    /// the reader is wrapped before the format is sniffed, so an unbuffered
    /// source needs no `BufReader` of its own. The reader is bounded `Send`,
    /// because a `Tarball` stores it and so must stay movable between threads.
    ///
    /// A stream can be read only once, so the reader is consumed by the first
    /// run; a second run against the same `Tarball` fails rather than
    /// provisioning an empty rootfs. Use [`new`](Self::new) for a source that
    /// provisions repeatedly.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use ferroday_cage::provision::{self, Tarball};
    ///
    /// # fn fetch(url: &str) -> std::io::Result<std::fs::File> { unimplemented!() }
    /// let body = fetch("https://example.invalid/alpine-minirootfs.tar.gz")?;
    /// provision::ensure("/var/cache/myapp/alpine", &mut Tarball::from_reader(body))?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn from_reader(reader: impl Read + Send + 'static) -> Self {
        Tarball {
            source: Source::Reader(Some(Box::new(reader))),
            level: Level::Compatible,
            list_disagreement: ListDisagreement::Refuse,
            concurrency: None,
        }
    }

    /// Answers a member whose mode and access control list disagree as
    /// `answer` says, where the default refuses it.
    ///
    /// A member disagrees where its permission bits differ from those its
    /// access list stands for: its owner's, its mask's or else its owning
    /// group's, and everyone else's. No archive written from a Linux tree holds
    /// one, the kernel keeping the two in step on every file, so the default
    /// refuses one as an archive stating two answers.
    /// [`ListDisagreement::ListWins`] reads it as GNU tar `--acls` does, and
    /// [`ListDisagreement::LeaveListOut`] lays it down with no more than both
    /// allow.
    pub fn list_disagreement(mut self, answer: ListDisagreement) -> Self {
        self.list_disagreement = answer;
        self
    }

    /// Decodes up to `at_once` blocks of an xz archive at once, each on a
    /// thread of its own, where the default is one for each processor the
    /// process may use. Eight is the most either way. `1` starts no thread
    /// and reads nothing of the archive ahead, and `0` is read as `1`.
    ///
    /// An xz archive is a run of blocks that decode apart, and decoding is
    /// most of what extracting one costs, so an archive of several blocks is
    /// decoded on other threads while this one extracts. `xz` 5.6 and later
    /// writes a block for every 24 MiB or so of a large file, and a Gentoo
    /// stage3 holds some seventy blocks of 16 MiB. The tree that is extracted,
    /// and what a damaged archive is refused for, are the same however many
    /// threads decode. Every other archive is decoded on the calling thread:
    /// gzip, zstd, an xz file of one block, and one of single-block streams
    /// joined end to end.
    ///
    /// The threads cost memory, about 28 MiB for each of a stage3's blocks in
    /// flight. The blocks in flight are held to 256 MiB, and to less where the
    /// process has less to give: a quarter of what the memory limits of its
    /// cgroup and of those above it leave it, in the cgroup v2 hierarchy, and
    /// a quarter of what the host has available, both as they stand when the
    /// archive is opened. Where that holds no block, the archive is decoded on
    /// the calling thread, as it is where the host starts no thread. A
    /// stage3's blocks want about 450 MiB of room, and the whole budget 1 GiB. What the process holds at its peak is
    /// more than the blocks, since an allocator keeps some of what a thread
    /// frees: a stage3 on eight threads was measured at up to 345 MB under
    /// glibc.
    ///
    /// Every thread has ended by the time the run returns. While they run:
    ///
    /// - A reader given to [`from_reader`](Self::from_reader) is read on
    ///   another thread, and may have been read further than the extraction
    ///   has reached when the run fails or is cancelled. The run returns once
    ///   the read and the blocks in progress have ended.
    /// - The archive's first block is read whole before anything is
    ///   extracted, to see whether another follows it.
    /// - [`Read`](ProvisionEvent::Read) progress runs ahead of
    ///   [`Entry`](ProvisionEvent::Entry) progress, by what is read and not
    ///   yet extracted, and comes about a block at a time.
    /// - The observer is still called on the calling thread alone.
    pub fn concurrency(mut self, at_once: usize) -> Self {
        self.concurrency = Some(at_once.max(1));
        self
    }

    /// A provisioner for the archive `file` holds, read from its start.
    ///
    /// For a caller that has checked the file it holds, by digesting it, and
    /// must extract that same file rather than whatever `path` names by the
    /// time an extraction would open it. The descriptor is rewound before the
    /// first read, so the check may leave it anywhere. `path` names the archive
    /// in a failure and is never opened.
    ///
    /// Byte progress carries the file's length as its total, as a path source's
    /// does. The file is consumed by the first run, as a reader is.
    ///
    /// The archive is read at the strict level, as every archive a distribution
    /// publishes and a provisioner verifies is.
    pub(crate) fn from_file(file: File, path: impl Into<PathBuf>) -> Self {
        Tarball {
            source: Source::File(Some(file), path.into()),
            level: Level::Strict,
            list_disagreement: ListDisagreement::Refuse,
            concurrency: None,
        }
    }
}

impl fmt::Debug for Tarball {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("Tarball");
        match &self.source {
            Source::Path(path) => debug.field("path", path),
            Source::File(file, path) => debug.field("file", path).field("open", &file.is_some()),
            Source::Reader(reader) => debug.field("reader", &reader.is_some()),
        }
        .finish()
    }
}

impl Provisioner for Tarball {
    fn provision(&mut self, request: &ProvisionRequest<'_>) -> Result<(), ProvisionError> {
        // The name a failure is reported against: the archive's path, or a
        // stand-in for a stream that has none.
        let subject: PathBuf = match &self.source {
            Source::Path(path) | Source::File(_, path) => path.clone(),
            Source::Reader(_) => PathBuf::from("<reader>"),
        };

        let (reader, total): (Box<dyn Read + Send>, Option<u64>) = match &mut self.source {
            Source::Path(path) => {
                let file = File::open(&*path).map_err(ProvisionError::at("opening", &*path))?;
                let total = file.metadata().ok().map(|meta| meta.len());
                (Box::new(file), total)
            }
            Source::File(file, path) => {
                let mut file = file.take().ok_or_else(|| {
                    ProvisionError::other(
                        "this Tarball's file was consumed by an earlier provisioning run; an \
                         open file can be extracted only once",
                    )
                })?;
                std::io::Seek::rewind(&mut file)
                    .map_err(ProvisionError::at("rewinding", &*path))?;
                let total = file.metadata().ok().map(|meta| meta.len());
                (Box::new(file), total)
            }
            Source::Reader(reader) => {
                let reader = reader.take().ok_or_else(|| {
                    ProvisionError::other(
                        "this Tarball's reader was consumed by an earlier provisioning run; \
                         a stream can be extracted only once",
                    )
                })?;
                (reader, None)
            }
        };

        let mut progress = Progress {
            request,
            total,
            done: 0,
            reported: 0,
        };
        let mut reader = reader;

        // An xz archive of several blocks is decoded on other threads, which
        // a look at how the archive opens decides. What the look read is read
        // again in front of the rest, whichever way the archive is decoded.
        let (opening, plan) = match self.concurrency {
            Some(1) => (Vec::new(), None),
            concurrency => compress::opening(
                &mut Counting {
                    inner: &mut reader,
                    progress: &mut progress,
                },
                concurrency,
            )
            .map_err(|err| tar::read_failure(&subject, 0, err))?,
        };
        let (opening, reader) = match plan {
            Some(plan) => {
                let extracted =
                    compress::decode_apart(opening, reader, plan, &mut progress, |decoded| {
                        self.extract(request, compress::Codec::Xz, decoded, &subject)
                    });
                match extracted {
                    Ok(outcome) => return outcome,
                    // The host started no thread, and the archive is decoded
                    // here after all.
                    Err(handed_back) => handed_back,
                }
            }
            None => (opening, reader),
        };

        let counted = Counting {
            inner: reader,
            progress: &mut progress,
        };
        let source =
            BufReader::with_capacity(64 * 1024, compress::Reread::new(opening).chain(counted));

        // The compression is named by the stream's leading bytes, never by a
        // file name.
        let (codec, mut decoded) = tar::decoded(source, &subject)?;
        self.extract(request, codec, &mut decoded, &subject)
    }
}

impl Tarball {
    /// Extracts the archive `decoded` holds, which `codec` was decoded from
    /// and failures name as `subject`, into `request`'s staging tree.
    fn extract(
        &self,
        request: &ProvisionRequest<'_>,
        codec: compress::Codec,
        decoded: &mut dyn Read,
        subject: &Path,
    ) -> Result<(), ProvisionError> {
        // Boxed, as every archive an extraction reads is, so the extractor is
        // compiled once. The buffer is the size of one read of a decoder, which
        // is what makes a damaged archive fail at one place however many
        // threads decode it.
        let decoded: Box<dyn Read + '_> =
            Box::new(BufReader::with_capacity(compress::GUARDED_READ, decoded));
        let mut archive = TarReader::new(decoded, subject).with_level(self.level);
        // A cancellation stops the extraction part way through an entry as
        // well as between two, and `ensure` discards the staging tree
        // wholesale, so stopping leaves nothing half-extracted behind.
        let mut cancelled = || request.cancelled();
        let outcome = extract_archive(
            &mut archive,
            request.staging(),
            self.list_disagreement,
            &mut |_, components| {
                if request.is_observed() {
                    let mut path = PathBuf::new();
                    for component in components {
                        path.push(OsStr::from_bytes(component));
                    }
                    request.report(ProvisionEvent::Entry { path: &path });
                }
                // A tarball provisioner unpacks what the archive holds and keeps no
                // record to hold it to, so every entry is written.
                Ok(Placement::Write)
            },
            &mut cancelled,
        );
        match outcome {
            // The archive is complete, but the stream it came from may still
            // hold the check over its last compressed block. An archive passed
            // in as a path or a stream is one nothing else vouches for, so that
            // check is read too. A plain stream carries none to read on for.
            Ok(()) if codec == compress::Codec::Plain => Ok(()),
            Ok(()) => archive.finish(MAX_TRAILING_BYTES),
            // A stream too short to hold a header, or whose first block is
            // none, is not a tar archive at all. Every other failure, the
            // first header's included, keeps the reason it was refused for.
            Err(ProvisionError::Archive { .. }) if archive.not_a_tar() => {
                Err(ProvisionError::FormatUnrecognized {
                    path: subject.to_path_buf(),
                })
            }
            Err(err) => Err(err),
        }
    }
}

/// What a run is told of the reads of its archive's source, and asked before
/// them: the count it reports as progress, and whether it has been cancelled.
///
/// The count is of the *source* stream, not the decoded one, so it is progress
/// through the archive as it exists on disk or on the wire, the number a
/// caller can compare against a known total.
///
/// The cancellation check belongs before a read of the source as well as
/// between entries, because a read of the decoded stream can pass over any
/// amount of the source without reaching an entry: what follows the last of
/// them, and the parts of a compressed stream that decode to nothing.
///
/// Every call here is made on the thread that runs the provisioner, whichever
/// thread reads the source ([`compress::Reads`]).
struct Progress<'a, 'r> {
    request: &'a ProvisionRequest<'r>,
    total: Option<u64>,
    done: u64,
    /// The count at the last report, so reporting stays coarse.
    reported: u64,
}

impl Progress<'_, '_> {
    /// Reports the current count, unless it has already been reported.
    fn flush(&mut self) {
        if self.done != self.reported {
            self.reported = self.done;
            self.request.report(ProvisionEvent::Read {
                done: self.done,
                total: self.total,
            });
        }
    }
}

impl compress::Reads for Progress<'_, '_> {
    fn before(&mut self) -> io::Result<()> {
        if self.request.cancelled() {
            return Err(tar::into_io(ProvisionError::Cancelled));
        }
        Ok(())
    }

    fn after(&mut self, count: u64) {
        self.done += count;
        if self.done - self.reported >= REPORT_EVERY {
            self.flush();
        }
    }
}

impl Drop for Progress<'_, '_> {
    /// The final report. A tar stream ends at its end-of-archive marker rather
    /// than at end-of-file, so the last read is often never issued and the
    /// tail of the count would otherwise go unreported; the end of the run is
    /// the one moment that always arrives, on a completed extraction and a
    /// failed one alike.
    fn drop(&mut self) {
        self.flush();
    }
}

/// An archive's source, read on the calling thread, with a run's [`Progress`]
/// asked before each read and told of it after.
struct Counting<'p, 'a, 'r, R> {
    inner: R,
    progress: &'p mut Progress<'a, 'r>,
}

impl<R: Read> Read for Counting<'_, '_, '_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use compress::Reads as _;
        self.progress.before()?;
        let read = self.inner.read(buf)?;
        self.progress.after(read as u64);
        Ok(read)
    }
}
