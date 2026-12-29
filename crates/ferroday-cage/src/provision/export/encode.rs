//! The encoding of the frames into a tar ([`TarWriter`]): the paths and the
//! hard links the in-map child keeps no table of, the caller's filter, and the
//! entries refused because no archive records them as the tree holds them.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use ferrotape::{Header, HeaderError, Timestamp, WriteError, Writer};
use file_acl::text::{self, Spelling};
use file_acl::xattr::DecodeError;

use super::super::identity::Translation;
use super::super::xattr::{ACCESS_ACL, DEFAULT_ACL, is_list};
use super::frames::Meta;
use super::{EntryPredicate, ExportEntry, ExportKind};

/// Encodes the frame stream into a tar, maintaining the path stack and the
/// hardlink table the post-fork child could not.
pub(super) struct TarWriter<'f, W: Write> {
    out: Writer<W>,
    /// The archive member name of the current directory, each name in it
    /// followed by a `/`, so an entry's own name goes on the end of it. Empty
    /// before the root is entered.
    ///
    /// A pruned directory is not put on it, so it is always a path that is
    /// being written and `child_path` is only ever asked for one.
    dir: Vec<u8>,
    /// How long `dir` was as each directory on it was entered, which leaving
    /// the directory cuts it back to.
    entered: Vec<usize>,
    /// The recorded path of the first link seen for each `(device, inode)` with
    /// more than one link, so a later link coalesces onto it.
    ///
    /// A filtered-out link is not recorded, so the first *kept* name of an
    /// inode is the one that carries the data.
    hardlinks: HashMap<(u64, u64), Vec<u8>>,
    /// A `SOURCE_DATE_EPOCH` ceiling in Unix seconds. An entry's modification
    /// time is recorded as `min(mtime, epoch)`; `None` records the real time.
    epoch: Option<i64>,
    /// The caller's entry filter, consulted once per entry; `None` keeps every
    /// entry the walk reaches.
    filter: Option<&'f EntryPredicate<'f>>,
    /// How many directory levels of an excluded subtree the stream is inside.
    ///
    /// Nonzero means every frame until the matching `FRAME_LEAVE`s is dropped.
    /// A child told to skip a directory sends its `FRAME_LEAVE` and nothing
    /// between, so the state lasts from the frame that excluded the directory,
    /// which is answered by it ([`pruning`](Self::pruning)), to the next one.
    pruned: u32,
    /// The ids an entry the map does not hold reads as, where the map does not
    /// hold them itself.
    overflow: Overflow,
    /// The header of the file [`place_file`](Self::place_file) placed, which
    /// [`file_data`](Self::file_data) writes with the data: ferrotape writes a
    /// member's header and data together.
    pending: Option<Header>,
}

impl<'f, W: Write> TarWriter<'f, W> {
    pub(super) fn new(
        out: W,
        epoch: Option<i64>,
        filter: Option<&'f EntryPredicate<'f>>,
    ) -> TarWriter<'f, W> {
        TarWriter {
            out: Writer::new(out),
            dir: Vec::new(),
            entered: Vec::new(),
            hardlinks: HashMap::new(),
            epoch,
            filter,
            pruned: 0,
            overflow: Overflow::default(),
            pending: None,
        }
    }

    /// Refuses an entry that reads as owned by an id of `overflow`.
    pub(super) fn overflow(mut self, overflow: Overflow) -> TarWriter<'f, W> {
        self.overflow = overflow;
        self
    }

    /// Refuses `meta` where it holds an id the map the export reads through
    /// does not hold, which [`Overflow`] says how to tell for an owner, or an
    /// access control list no extraction could apply.
    ///
    /// The kernel reports an id a list names that the map does not hold
    /// differently from an owner: the entry, with the id that stands for no
    /// one in place of its own ([`DecodeError::UnmappedId`]). No list the kernel
    /// stores holds that id, so such a list is refused wherever it appears,
    /// whatever the map holds. A list read through the kernel cannot be flawed
    /// in any other way, and one that somehow were is refused too: the archive
    /// would record a list no extraction could apply.
    fn check_mapped(&self, meta: &Meta) -> Result<(), EncodeError> {
        let Overflow { uid, gid } = self.overflow;
        if Some(meta.uid) == uid || Some(meta.gid) == gid {
            return Err(EncodeError::Refused(format!(
                "it reads as owned by {}:{}, and the identity map the export reads through \
                 holds neither the owner it has nor that id, which the kernel reports such an \
                 owner as: the tree was built under another map",
                meta.uid, meta.gid,
            )));
        }
        for (name, value) in &meta.xattrs {
            if !is_list(name) {
                continue;
            }
            match file_acl::xattr::decode(value) {
                Ok(_) => {}
                Err(DecodeError::UnmappedId { .. }) => {
                    return Err(EncodeError::Refused(format!(
                        "its {} names an id the identity map the export reads through does not \
                         hold, which the kernel reports as the id that stands for no one: the \
                         tree was built under another map",
                        String::from_utf8_lossy(name),
                    )));
                }
                Err(flaw) => {
                    return Err(EncodeError::Refused(format!(
                        "its {} is not a list an extraction could apply: {flaw}",
                        String::from_utf8_lossy(name),
                    )));
                }
            }
        }
        Ok(())
    }

    /// Whether the caller's filter keeps the entry named `name` in the current
    /// directory.
    ///
    /// `true` with no filter configured, so an unfiltered export pays one
    /// branch and builds neither the path nor the entry.
    fn keeps(&self, name: &[u8], kind: ExportKind, meta: &Meta) -> bool {
        let Some(filter) = self.filter else {
            return true;
        };
        let path = self.child_tree_path(name);
        filter(&ExportEntry {
            path: Path::new(OsStr::from_bytes(&path)),
            kind,
            // The type bits are what `kind` already answers for, and leaving
            // them in would make a mode comparison at the call site wrong in a
            // way that reads right.
            mode: meta.mode & 0o7777,
            uid: meta.uid,
            gid: meta.gid,
            size: meta.size,
            mtime: meta.mtime,
        })
    }

    /// Clamps a modification time to the configured epoch: the
    /// reproducible-builds `SOURCE_DATE_EPOCH` rule, a ceiling that leaves a time
    /// already at or before the epoch untouched.
    fn clamp(&self, mtime: i64) -> i64 {
        match self.epoch {
            Some(epoch) => mtime.min(epoch),
            None => mtime,
        }
    }

    /// The archive member name of a child named `name` in the current
    /// directory.
    fn child_path(&self, name: &[u8]) -> Vec<u8> {
        [&self.dir, name].concat()
    }

    /// Where a child named `name` in the current directory sits below the
    /// tree's root, and empty for the root itself.
    ///
    /// The walk's root frame is named `.` and no entry the walk reaches can be,
    /// so dropping that component is what turns the archive's `./etc/hostname`
    /// into `etc/hostname`.
    fn within_tree(&self, name: &[u8]) -> Vec<u8> {
        let dir = self.dir.strip_prefix(b"./").unwrap_or(&self.dir);
        match name {
            b"." => dir.to_vec(),
            name => [dir, name].concat(),
        }
    }

    /// Where a child named `name` in the current directory sits inside the
    /// tree, spelled absolutely: what an [`Export::filter`] is offered.
    ///
    /// `/etc/hostname` for the archive's `./etc/hostname`, and `/` for the
    /// tree's own root.
    ///
    /// [`Export::filter`]: crate::provision::export::Export::filter
    fn child_tree_path(&self, name: &[u8]) -> Vec<u8> {
        [b"/", self.within_tree(name).as_slice()].concat()
    }

    /// Emits a directory entry and descends: later frames name its children
    /// until the matching [`leave_dir`](Self::leave_dir).
    ///
    /// A directory the filter excludes takes its whole subtree with it, which
    /// is what makes one rule enough to drop a build cache or a mount point's
    /// contents.
    pub(super) fn enter_dir(&mut self, meta: &Meta) -> Result<(), EncodeError> {
        if self.pruned > 0 {
            self.pruned += 1;
            return Ok(());
        }
        if !self.keeps(&meta.name, ExportKind::Directory, meta) {
            self.pruned = 1;
            return Ok(());
        }
        self.check_mapped(meta)?;
        self.entered.push(self.dir.len());
        self.dir.extend_from_slice(&meta.name);
        self.dir.push(b'/');
        self.append(Header::directory(self.dir.clone()), meta, io::empty())
    }

    /// Ascends out of the current directory, or out of one level of an excluded
    /// subtree: the current path holds only directories that were written.
    pub(super) fn leave_dir(&mut self) {
        if self.pruned > 0 {
            self.pruned -= 1;
        } else if let Some(above) = self.entered.pop() {
            self.dir.truncate(above);
        }
    }

    /// Whether the walk is inside a directory the filter excluded.
    pub(super) fn pruning(&self) -> bool {
        self.pruned > 0
    }

    /// Places a file entry: a full regular file's header the first time its
    /// inode is seen, a hardlink onto the first path afterward, and nothing
    /// for a file the filter excludes.
    ///
    /// Reports whether the file's data goes into the archive, which
    /// [`file_data`](Self::file_data) then writes. The child streams it only
    /// where it does, wherever it is asked.
    pub(super) fn place_file(&mut self, meta: &Meta) -> Result<bool, EncodeError> {
        if self.pruned > 0 || !self.keeps(&meta.name, ExportKind::File, meta) {
            return Ok(false);
        }
        self.check_mapped(meta)?;
        let path = self.child_path(&meta.name);
        if meta.nlink > 1 {
            if let Some(first) = self.hardlinks.get(&(meta.dev, meta.ino)) {
                let first = first.clone();
                let header = self.prepare(Header::hard_link(path, first), meta)?;
                self.write(&header, io::empty())?;
                return Ok(false);
            }
            self.hardlinks.insert((meta.dev, meta.ino), path.clone());
        }
        // The header waits for the data the child streams once it is told to,
        // and is encoded now, so a file no archive can record as the tree
        // holds it is refused before the child streams anything.
        self.pending = Some(self.prepare(Header::file(path, meta.size), meta)?);
        Ok(true)
    }

    /// Writes the `size` bytes of data of the file [`place_file`] placed, and
    /// the padding after them.
    ///
    /// [`place_file`]: Self::place_file
    pub(super) fn file_data(
        &mut self,
        meta: &Meta,
        reader: &mut impl Read,
    ) -> Result<(), EncodeError> {
        let Some(header) = self.pending.take() else {
            return Err(EncodeError::Write(io::Error::other(
                "a file's data arrived with no header placed for it",
            )));
        };
        self.write(&header, reader.take(meta.size))
    }

    /// The host path of a child named `name` in the current directory, for an
    /// error that names the file it is about.
    pub(super) fn host_path(&self, rootfs: &Path, name: &[u8]) -> PathBuf {
        match self.within_tree(name) {
            within if within.is_empty() => rootfs.to_path_buf(),
            within => rootfs.join(OsStr::from_bytes(&within)),
        }
    }

    /// Emits a symlink entry.
    pub(super) fn symlink(&mut self, meta: &Meta) -> Result<(), EncodeError> {
        if self.pruned > 0 || !self.keeps(&meta.name, ExportKind::Symlink, meta) {
            return Ok(());
        }
        self.check_mapped(meta)?;
        let path = self.child_path(&meta.name);
        self.append(
            Header::symlink(path, meta.link_target.clone()),
            meta,
            io::empty(),
        )
    }

    /// Ends the archive with its end marker and flushes it.
    pub(super) fn finish(self) -> io::Result<()> {
        self.out.finish().map(drop).map_err(io::Error::from)
    }

    /// Writes an entry: `header`, [prepared](Self::prepare) from `meta`,
    /// then the data its size says to read from `data`, which only a regular
    /// file has.
    fn append(&mut self, header: Header, meta: &Meta, data: impl Read) -> Result<(), EncodeError> {
        let header = self.prepare(header, meta)?;
        self.write(&header, data)
    }

    /// `header` given `meta`'s mode, owner, modification time and extended
    /// attributes, refused where no archive can record the entry as the tree
    /// holds it.
    ///
    /// ferrotape writes whatever the ustar block cannot hold exactly as a pax
    /// record before it: a long path or link target, a size past 8 GiB, a time
    /// before 1970 or past the octal field's reach, an id past seven octal
    /// digits, and every extended attribute. A header it cannot write so that
    /// every reader reads it back as set refuses the entry here, before any of
    /// it is written: an attribute whose name holds `=`, a NUL, `%3D` or
    /// `%25`, or whose value is empty, which the refusal names.
    fn prepare(&self, mut header: Header, meta: &Meta) -> Result<Header, EncodeError> {
        // The frame carries the file's whole mode, its type among it; the
        // header's kind is the type, and its mode the permission bits.
        header
            .set_mode(meta.mode & 0o7777)
            .set_owner(meta.uid, meta.gid)
            .set_mtime(Timestamp::from_secs(self.clamp(meta.mtime)));
        for (name, value) in &meta.xattrs {
            header.add_xattr(name.clone(), value.clone());
        }
        // Each access control list again in its text form, which is the one
        // GNU tar and bsdtar apply: both pass over the attribute's value above.
        // The text names each user and group by its id, so the two forms state
        // one list, as this crate's extractor requires of an entry carrying
        // both.
        for (attribute, keyword) in [
            (ACCESS_ACL, &b"SCHILY.acl.access"[..]),
            (DEFAULT_ACL, b"SCHILY.acl.default"),
        ] {
            let list = meta
                .xattrs
                .iter()
                .find(|(name, _)| name.as_slice() == attribute.to_bytes());
            if let Some((_, value)) = list
                && let Ok(Some(acl)) = file_acl::xattr::decode(value)
            {
                header.add_record(keyword, text::write(&acl, Spelling::GNU_TAR));
            }
        }
        header.encode().map_err(refused)?;
        Ok(header)
    }

    /// Writes `header` and the data its size says to read from `data`.
    fn write(&mut self, header: &Header, data: impl Read) -> Result<(), EncodeError> {
        self.out.append(header, data).map_err(|err| match err {
            WriteError::Header(err) => refused(err),
            WriteError::Data(err) => EncodeError::Read(err),
            WriteError::Io(err) => EncodeError::Write(err),
            other => EncodeError::Write(io::Error::other(other)),
        })
    }
}

/// The refusal of an entry whose header no archive records as the tree holds
/// it, naming what of it cannot be written.
fn refused(err: HeaderError) -> EncodeError {
    EncodeError::Refused(format!(
        "an archive cannot record it as the tree holds it: {err}"
    ))
}

/// Why the encoder stopped on an entry.
#[derive(Debug)]
pub(super) enum EncodeError {
    /// The frame stream could not be read.
    Read(io::Error),
    /// The archive could not be written.
    Write(io::Error),
    /// The entry cannot be recorded as the tree holds it, for the reason
    /// given: an id the map does not hold, or an access control list no
    /// extraction could apply.
    Refused(String),
}

/// The ids an export refuses an entry for: the overflow uid and gid, each
/// where the map the export reads through does not hold it.
///
/// The kernel reports an owner a user namespace's map does not hold as the
/// overflow id. A map that does not hold that id itself has no entry of its
/// own that reads as it, so one that does is an entry outside the map. A map
/// that holds it leaves the two indistinguishable, and `None` records nothing
/// to refuse. An id an access control list names is reported otherwise, and
/// [`TarWriter::check_mapped`] tells it apart whatever the map holds.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Overflow {
    pub(super) uid: Option<u32>,
    pub(super) gid: Option<u32>,
}

impl Overflow {
    /// The overflow ids `translation` does not hold.
    pub(super) fn of(translation: &Translation) -> Overflow {
        let (uid, gid) = crate::host::overflow_ids();
        Overflow {
            uid: (!translation.holds_uid(uid)).then_some(uid),
            gid: (!translation.holds_gid(gid)).then_some(gid),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provision::tar::TarReader;

    impl<W: Write> TarWriter<'_, W> {
        /// Places a file and writes its data from `reader` where it goes into
        /// the archive, as the export does on hearing the child stream it.
        fn file(&mut self, meta: &Meta, reader: &mut impl Read) -> Result<bool, EncodeError> {
            let written = self.place_file(meta)?;
            if written {
                self.file_data(meta, reader)?;
            }
            Ok(written)
        }
    }

    /// Encodes one entry through a `TarWriter` and parses it back with the
    /// crate's own reader, so the writer is checked against the reader it is
    /// symmetric with.
    fn meta(name: &str, mode: u32, uid: u32, gid: u32) -> Meta {
        Meta {
            name: name.as_bytes().to_vec(),
            mode,
            uid,
            gid,
            mtime: 1_700_000_000,
            size: 0,
            dev: 0,
            ino: 0,
            nlink: 0,
            link_target: Vec::new(),
            xattrs: Vec::new(),
        }
    }

    #[test]
    fn ownership_and_mode_round_trip() {
        let mut buf = Vec::new();
        {
            let mut tar = TarWriter::new(&mut buf, None, None);
            let m = meta("etc", 0o755, 0, 0);
            tar.enter_dir(&m).unwrap();
            let mut f = meta("shadow", 0o640, 0, 42);
            f.size = 5;
            f.nlink = 1;
            tar.file(&f, &mut &b"1234\n"[..]).unwrap();
            tar.leave_dir();
            tar.finish().unwrap();
        }
        let mut reader = TarReader::in_memory(&buf[..]);
        let dir = reader.next_entry().unwrap().unwrap();
        assert_eq!(dir.path(), b"etc/");
        assert_eq!(dir.typeflag(), b'5');
        let file = reader.next_entry().unwrap().unwrap();
        assert_eq!(file.path(), b"etc/shadow");
        assert_eq!(file.uid(), 0);
        assert_eq!(file.gid(), 42);
        assert_eq!(file.mode(), 0o640);
        assert_eq!(file.size(), 5);
        assert!(reader.next_entry().unwrap().is_none());
    }

    #[test]
    fn an_id_past_the_octal_field_survives_through_a_pax_record() {
        // A range map's extents can reach past the seven octal digits a ustar
        // header has for an id. Such an id is carried in a pax record, and the
        // header's own field holds a placeholder that is not root's.
        // The most seven octal digits hold.
        let largest = 0o7777777;
        let large = largest + 1;
        let mut buf = Vec::new();
        {
            let mut tar = TarWriter::new(&mut buf, None, None);
            let mut f = meta("f", 0o644, large, u32::MAX);
            f.nlink = 1;
            tar.file(&f, &mut &b""[..]).unwrap();
            let mut g = meta("g", 0o644, largest, 7);
            g.nlink = 1;
            tar.file(&g, &mut &b""[..]).unwrap();
            tar.finish().unwrap();
        }
        let mut reader = TarReader::in_memory(&buf[..]);
        let file = reader.next_entry().unwrap().unwrap();
        assert_eq!((file.uid(), file.gid()), (large, u32::MAX));
        // The first entry's own header block holds the clamped placeholder.
        assert_eq!(
            &file.header_block()[108..116],
            b"7777777\0",
            "the clamped uid field"
        );
        let within = reader.next_entry().unwrap().unwrap();
        assert_eq!((within.uid(), within.gid()), (largest, 7));
        assert!(reader.next_entry().unwrap().is_none());
    }

    #[test]
    fn a_symlink_round_trips_its_target() {
        let mut buf = Vec::new();
        {
            let mut tar = TarWriter::new(&mut buf, None, None);
            let mut m = meta("sh", 0o777, 0, 0);
            m.link_target = b"bin/busybox".to_vec();
            tar.symlink(&m).unwrap();
            tar.finish().unwrap();
        }
        let mut reader = TarReader::in_memory(&buf[..]);
        let link = reader.next_entry().unwrap().unwrap();
        assert_eq!(link.path(), b"sh");
        assert_eq!(link.typeflag(), b'2');
        assert_eq!(link.link_target(), b"bin/busybox");
    }

    #[test]
    fn a_second_link_becomes_a_hardlink() {
        let mut buf = Vec::new();
        {
            let mut tar = TarWriter::new(&mut buf, None, None);
            let mut a = meta("a", 0o644, 0, 0);
            a.size = 3;
            a.dev = 7;
            a.ino = 99;
            a.nlink = 2;
            tar.file(&a, &mut &b"abc"[..]).unwrap();
            let mut b = meta("b", 0o644, 0, 0);
            b.size = 3;
            b.dev = 7;
            b.ino = 99;
            b.nlink = 2;
            tar.file(&b, &mut &b"abc"[..]).unwrap();
            tar.finish().unwrap();
        }
        let mut reader = TarReader::in_memory(&buf[..]);
        let first = reader.next_entry().unwrap().unwrap();
        assert_eq!(first.path(), b"a");
        assert_eq!(first.typeflag(), b'0');
        let second = reader.next_entry().unwrap().unwrap();
        assert_eq!(second.path(), b"b");
        assert_eq!(second.typeflag(), b'1');
        assert_eq!(second.link_target(), b"a");
    }

    #[test]
    fn a_long_path_round_trips_through_a_pax_record() {
        let long = format!("{}/leaf", "d".repeat(200));
        let mut buf = Vec::new();
        {
            let mut tar = TarWriter::new(&mut buf, None, None);
            let mut f = meta("leaf", 0o644, 0, 0);
            // Bypass the stack to force a path longer than the ustar fields.
            f.name = long.as_bytes().to_vec();
            f.size = 0;
            f.nlink = 1;
            tar.append(Header::file(long.as_bytes(), 0), &f, io::empty())
                .unwrap();
            tar.finish().unwrap();
        }
        let mut reader = TarReader::in_memory(&buf[..]);
        let entry = reader.next_entry().unwrap().unwrap();
        assert_eq!(entry.path(), long.as_bytes());
    }

    #[test]
    fn mtime_clamps_to_the_epoch() {
        // A modification time later than the epoch is pulled down to it; an
        // earlier one is preserved; no epoch records the real time.
        fn exported_mtime(entry_mtime: i64, epoch: Option<i64>) -> i64 {
            let mut buf = Vec::new();
            {
                let mut tar = TarWriter::new(&mut buf, epoch, None);
                let mut f = meta("f", 0o644, 0, 0);
                f.mtime = entry_mtime;
                f.nlink = 1;
                tar.file(&f, &mut &b""[..]).unwrap();
                tar.finish().unwrap();
            }
            TarReader::in_memory(&buf[..])
                .next_entry()
                .unwrap()
                .unwrap()
                .mtime()
                .secs()
        }
        let epoch = 1_600_000_000;
        assert_eq!(exported_mtime(1_700_000_000, Some(epoch)), epoch);
        assert_eq!(exported_mtime(1_500_000_000, Some(epoch)), 1_500_000_000);
        assert_eq!(exported_mtime(1_700_000_000, None), 1_700_000_000);
    }

    #[test]
    fn an_out_of_range_mtime_survives_through_a_pax_record() {
        // A time the ustar field cannot hold — far past 2242, or pre-1970 and
        // negative — is carried in a pax `mtime` record rather than aborting the
        // export or silently clamping to the epoch.
        fn exported_mtime(entry_mtime: i64) -> i64 {
            let mut buf = Vec::new();
            {
                let mut tar = TarWriter::new(&mut buf, None, None);
                let mut f = meta("f", 0o644, 0, 0);
                f.mtime = entry_mtime;
                f.nlink = 1;
                tar.file(&f, &mut &b""[..]).unwrap();
                tar.finish().unwrap();
            }
            TarReader::in_memory(&buf[..])
                .next_entry()
                .unwrap()
                .unwrap()
                .mtime()
                .secs()
        }
        // The most eleven octal digits hold, which is the ustar field's ceiling.
        let ceiling = 0o77777777777;
        let far_future = ceiling + 1_000;
        assert_eq!(exported_mtime(far_future), far_future);
        assert_eq!(exported_mtime(-100_000), -100_000);
        assert_eq!(exported_mtime(ceiling), ceiling);
    }

    #[test]
    fn a_filter_drops_the_entries_it_refuses() {
        // The dropped file carries data, so this also pins that the frame
        // stream stays in step: the entry after it decodes correctly.
        let keep = |entry: &ExportEntry<'_>| entry.path() != Path::new("/etc/secret");
        let mut buf = Vec::new();
        {
            let mut tar = TarWriter::new(&mut buf, None, Some(&keep));
            tar.enter_dir(&meta("etc", 0o755, 0, 0)).unwrap();
            let mut secret = meta("secret", 0o600, 0, 0);
            secret.size = 6;
            secret.nlink = 1;
            tar.file(&secret, &mut &b"hunter"[..]).unwrap();
            let mut kept = meta("hostname", 0o644, 0, 0);
            kept.size = 3;
            kept.nlink = 1;
            tar.file(&kept, &mut &b"box"[..]).unwrap();
            tar.leave_dir();
            tar.finish().unwrap();
        }
        let mut reader = TarReader::in_memory(&buf[..]);
        assert_eq!(reader.next_entry().unwrap().unwrap().path(), b"etc/");
        let file = reader.next_entry().unwrap().unwrap();
        assert_eq!(file.path(), b"etc/hostname");
        assert_eq!(file.size(), 3);
        assert!(reader.next_entry().unwrap().is_none());
    }

    #[test]
    fn excluding_a_directory_excludes_its_subtree_unasked() {
        // The whole point of the prune: one rule names the top of a subtree and
        // nothing under it is offered, so the rule does not have to be restated
        // for every descendant.
        let seen = std::sync::Mutex::new(Vec::new());
        let keep = |entry: &ExportEntry<'_>| {
            seen.lock()
                .unwrap()
                .push(entry.path().display().to_string());
            entry.path() != Path::new("/var/cache")
        };
        let mut buf = Vec::new();
        {
            let mut tar = TarWriter::new(&mut buf, None, Some(&keep));
            tar.enter_dir(&meta("var", 0o755, 0, 0)).unwrap();
            tar.enter_dir(&meta("cache", 0o755, 0, 0)).unwrap();
            tar.enter_dir(&meta("apt", 0o755, 0, 0)).unwrap();
            let mut deb = meta("a.deb", 0o644, 0, 0);
            deb.size = 4;
            deb.nlink = 1;
            tar.file(&deb, &mut &b"data"[..]).unwrap();
            tar.leave_dir();
            let mut link = meta("latest", 0o777, 0, 0);
            link.link_target = b"apt"[..].to_vec();
            tar.symlink(&link).unwrap();
            tar.leave_dir();
            tar.enter_dir(&meta("lib", 0o755, 0, 0)).unwrap();
            tar.leave_dir();
            tar.leave_dir();
            tar.finish().unwrap();
        }
        // Consulted about the two directories it reached and the one it kept
        // descending into -- never about anything under the excluded one.
        assert_eq!(
            *seen.lock().unwrap(),
            ["/var", "/var/cache", "/var/lib"],
            "descendants of an excluded directory must not be offered"
        );
        let mut reader = TarReader::in_memory(&buf[..]);
        let paths: Vec<Vec<u8>> = std::iter::from_fn(|| reader.next_entry().unwrap())
            .map(|e| e.path().to_vec())
            .collect();
        assert_eq!(paths, [b"var/".to_vec(), b"var/lib/".to_vec()]);
    }

    #[test]
    fn a_filtered_first_link_leaves_the_next_carrying_the_data() {
        // A hardlink is offered as a file, and the encoder's choice of which
        // name carries the bytes follows the filter: dropping the first name
        // must not leave the second pointing at a member that is not there.
        let keep = |entry: &ExportEntry<'_>| entry.path() != Path::new("/a");
        let mut buf = Vec::new();
        {
            let mut tar = TarWriter::new(&mut buf, None, Some(&keep));
            for name in ["a", "b", "c"] {
                let mut m = meta(name, 0o644, 0, 0);
                m.size = 3;
                m.dev = 7;
                m.ino = 99;
                m.nlink = 3;
                tar.file(&m, &mut &b"abc"[..]).unwrap();
            }
            tar.finish().unwrap();
        }
        let mut reader = TarReader::in_memory(&buf[..]);
        let first = reader.next_entry().unwrap().unwrap();
        assert_eq!(first.path(), b"b");
        assert_eq!(
            first.typeflag(),
            b'0',
            "the first kept name carries the data"
        );
        let second = reader.next_entry().unwrap().unwrap();
        assert_eq!(second.path(), b"c");
        assert_eq!(second.typeflag(), b'1');
        assert_eq!(second.link_target(), b"b");
        assert!(reader.next_entry().unwrap().is_none());
    }

    #[test]
    fn the_filter_sees_the_entry_the_rootfs_intends() {
        // The ownership is the in-map one, the mode carries no type bits (which
        // `kind` answers for), and the time is the entry's own rather than the
        // clamped one -- filtering decides what the archive holds, clamping
        // decides how it is recorded.
        let seen = std::sync::Mutex::new(Vec::new());
        let keep = |entry: &ExportEntry<'_>| {
            seen.lock().unwrap().push((
                entry.path().display().to_string(),
                entry.kind(),
                entry.mode(),
                entry.uid(),
                entry.gid(),
                entry.size(),
                entry.mtime(),
            ));
            true
        };
        let mut buf = Vec::new();
        {
            let mut tar = TarWriter::new(&mut buf, Some(1_600_000_000), Some(&keep));
            let mut dir = meta("etc", 0o755, 0, 0);
            dir.mode |= 0o040_000;
            tar.enter_dir(&dir).unwrap();
            let mut file = meta("shadow", 0o640, 0, 42);
            file.mode |= 0o100_000;
            file.size = 5;
            file.nlink = 1;
            tar.file(&file, &mut &b"1234\n"[..]).unwrap();
            let mut link = meta("sh", 0o777, 0, 0);
            link.mode |= 0o120_000;
            link.link_target = b"bin/busybox"[..].to_vec();
            tar.symlink(&link).unwrap();
            tar.leave_dir();
            tar.finish().unwrap();
        }
        assert_eq!(
            *seen.lock().unwrap(),
            [
                (
                    "/etc".to_string(),
                    ExportKind::Directory,
                    0o755,
                    0,
                    0,
                    0,
                    1_700_000_000
                ),
                (
                    "/etc/shadow".to_string(),
                    ExportKind::File,
                    0o640,
                    0,
                    42,
                    5,
                    1_700_000_000
                ),
                (
                    "/etc/sh".to_string(),
                    ExportKind::Symlink,
                    0o777,
                    0,
                    0,
                    0,
                    1_700_000_000
                ),
            ]
        );
    }

    #[test]
    fn an_unfiltered_export_writes_what_it_always_did() {
        // The default must be untouched: the filter is an addition, and an
        // export that names none pays nothing.
        let mut buf = Vec::new();
        {
            let mut tar = TarWriter::new(&mut buf, None, None);
            tar.enter_dir(&meta("etc", 0o755, 0, 0)).unwrap();
            let mut f = meta("hostname", 0o644, 0, 0);
            f.size = 3;
            f.nlink = 1;
            tar.file(&f, &mut &b"box"[..]).unwrap();
            tar.leave_dir();
            tar.finish().unwrap();
        }
        let mut reader = TarReader::in_memory(&buf[..]);
        assert_eq!(reader.next_entry().unwrap().unwrap().path(), b"etc/");
        assert_eq!(
            reader.next_entry().unwrap().unwrap().path(),
            b"etc/hostname"
        );
        assert!(reader.next_entry().unwrap().is_none());
    }

    #[test]
    fn the_tree_is_spelled_absolutely_and_the_archive_is_not() {
        // The walk opens with a directory frame named `.` for the rootfs root,
        // which the archive carries as `./`. The filter is offered the same
        // entries spelled as locations inside the tree, so a rule reads the way
        // a mount target does and never has to know how tar spells a member.
        let seen = std::sync::Mutex::new(Vec::new());
        let keep = |entry: &ExportEntry<'_>| {
            seen.lock()
                .unwrap()
                .push(entry.path().display().to_string());
            true
        };
        let mut buf = Vec::new();
        {
            let mut tar = TarWriter::new(&mut buf, None, Some(&keep));
            tar.enter_dir(&meta(".", 0o755, 0, 0)).unwrap();
            tar.enter_dir(&meta("etc", 0o755, 0, 0)).unwrap();
            tar.leave_dir();
            tar.leave_dir();
            tar.finish().unwrap();
        }
        assert_eq!(*seen.lock().unwrap(), ["/", "/etc"]);
        let mut reader = TarReader::in_memory(&buf[..]);
        assert_eq!(reader.next_entry().unwrap().unwrap().path(), b"./");
        assert_eq!(reader.next_entry().unwrap().unwrap().path(), b"./etc/");
    }

    #[test]
    fn an_excluded_root_produces_an_empty_archive() {
        // Documented rather than special-cased: the root is an entry like any
        // other, so a filter that refuses everything refuses it too.
        let keep = |_: &ExportEntry<'_>| false;
        let mut buf = Vec::new();
        {
            let mut tar = TarWriter::new(&mut buf, None, Some(&keep));
            tar.enter_dir(&meta(".", 0o755, 0, 0)).unwrap();
            tar.enter_dir(&meta("etc", 0o755, 0, 0)).unwrap();
            let mut f = meta("hostname", 0o644, 0, 0);
            f.size = 3;
            f.nlink = 1;
            tar.file(&f, &mut &b"box"[..]).unwrap();
            tar.leave_dir();
            tar.leave_dir();
            tar.finish().unwrap();
        }
        assert!(
            TarReader::in_memory(&buf[..])
                .next_entry()
                .unwrap()
                .is_none()
        );
    }
}
