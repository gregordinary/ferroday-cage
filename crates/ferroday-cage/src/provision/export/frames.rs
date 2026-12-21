//! The frames the in-map child streams, decoded: an entry's metadata
//! ([`Meta`]), and a failure of the child's own, in a frame of its own
//! ([`read_error`]) or in the frame of the entry it was met on ([`Reported`]).

use std::io::{self, Read};

use super::super::containment;
use crate::mechanism::bounds::XATTR_SIZE_MAX;
use crate::mechanism::frame::{self, FileMeta};
use crate::mechanism::{XATTR_FAILED, XATTR_GONE};

/// A failure the child met inside an entry's frame and carried in it, in place
/// of what failed: the step's wire value and the errno, as an error frame
/// carries them, and the name of the entry whose frame it was.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Reported {
    pub(super) step: u32,
    pub(super) errno: i32,
    pub(super) entry: Vec<u8>,
}

/// Why a frame was not read: the stream, or the child's own failure on the
/// entry, which the frame carried.
#[derive(Debug)]
pub(super) enum FrameError {
    /// The stream ended, or does not read as the child writes it.
    Stream(io::Error),
    /// The child failed on the entry, and said so in the frame.
    Reported(Reported),
}

impl From<io::Error> for FrameError {
    fn from(error: io::Error) -> FrameError {
        FrameError::Stream(error)
    }
}

/// Reads the outcome record a failure carried in band leaves behind its marker,
/// met on the entry named `entry`.
pub(super) fn read_reported(reader: &mut impl Read, entry: &[u8]) -> io::Result<Reported> {
    let (step, errno) = frame::decode_record(read_array(reader)?);
    Ok(Reported {
        step,
        errno,
        entry: entry.to_vec(),
    })
}

/// An entry's extended attributes, each a name and its value.
pub(super) type Xattrs = Vec<(Vec<u8>, Vec<u8>)>;

/// One entry's metadata, decoded from a frame.
pub(super) struct Meta {
    pub(super) name: Vec<u8>,
    pub(super) mode: u32,
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) mtime: i64,
    pub(super) size: u64,
    pub(super) dev: u64,
    pub(super) ino: u64,
    pub(super) nlink: u64,
    pub(super) link_target: Vec<u8>,
    pub(super) xattrs: Xattrs,
}

// Frame decoding: the little-endian shapes the child emits.

/// Reads the next `N` bytes of a frame: a field, which the caller decodes as
/// the integer of its width, little-endian, as the child writes it.
pub(super) fn read_array<const N: usize>(reader: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0u8; N];
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// Reads a `u16`-length-prefixed byte string.
///
/// Named for the shape rather than for this side of the pipe, so it matches the
/// child's `frame::read_bytes_u16` that wrote it. The `Read` bound is what
/// keeps these separate from the child's descriptor-based readers: the archive
/// writer is fed from a reader in the tests as well as from the child's pipe.
fn read_bytes_u16(reader: &mut impl Read) -> io::Result<Vec<u8>> {
    let len = u16::from_le_bytes(read_array(reader)?) as usize;
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(buf)
}

/// Reads the xattr block — a count, then each name and its value — and sorts it
/// by name so the emitted `SCHILY.xattr.*` records do not depend on the order
/// the source filesystem lists attributes in.
///
/// An attribute the host assigns rather than the tree carries is read off the
/// stream and dropped; see [`containment::host_assigned_xattr`]. One removed
/// while the tree was read is not the entry's, and is left out too. One the
/// child failed to read ends the block with the failure it carried. A length
/// past what the kernel lets a value hold is no frame the child writes, and is
/// refused before anything is allocated for it.
fn read_xattrs(reader: &mut impl Read, entry: &[u8]) -> Result<Xattrs, FrameError> {
    let count = u16::from_le_bytes(read_array(reader)?) as usize;
    let mut xattrs = Vec::with_capacity(count);
    for _ in 0..count {
        let name = read_bytes_u16(reader)?;
        let value_len = match u32::from_le_bytes(read_array(reader)?) {
            XATTR_GONE => continue,
            XATTR_FAILED => return Err(FrameError::Reported(read_reported(reader, entry)?)),
            len => len as usize,
        };
        if value_len > XATTR_SIZE_MAX {
            return Err(FrameError::Stream(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("an attribute's value of {value_len} bytes"),
            )));
        }
        let mut value = vec![0u8; value_len];
        reader.read_exact(&mut value)?;
        if !containment::host_assigned_xattr(&name) {
            xattrs.push((name, value));
        }
    }
    xattrs.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(xattrs)
}

/// Reads a directory or file metadata frame (the tag already consumed).
pub(super) fn read_meta(reader: &mut impl Read, is_file: bool) -> Result<Meta, FrameError> {
    let name = read_bytes_u16(reader)?;
    let frame::Meta {
        mode,
        uid,
        gid,
        mtime,
    } = frame::Meta::decode(read_array(reader)?);
    let FileMeta {
        size,
        dev,
        ino,
        nlink,
    } = match is_file {
        true => FileMeta::decode(read_array(reader)?),
        false => FileMeta::default(),
    };
    let xattrs = read_xattrs(reader, &name)?;
    Ok(Meta {
        name,
        mode,
        uid,
        gid,
        mtime,
        size,
        dev,
        ino,
        nlink,
        link_target: Vec::new(),
        xattrs,
    })
}

/// Reads a symlink metadata frame (the tag already consumed).
pub(super) fn read_symlink(reader: &mut impl Read) -> io::Result<Meta> {
    let name = read_bytes_u16(reader)?;
    let frame::Meta {
        mode,
        uid,
        gid,
        mtime,
    } = frame::Meta::decode(read_array(reader)?);
    let link_target = read_bytes_u16(reader)?;
    Ok(Meta {
        name,
        mode,
        uid,
        gid,
        mtime,
        size: 0,
        dev: 0,
        ino: 0,
        nlink: 0,
        link_target,
        // A symlink frame carries no attribute block; the child emits none for
        // the reason `Export`'s documentation gives.
        xattrs: Vec::new(),
    })
}

/// Reads an error frame: a step discriminant, an errno, and the name of the
/// entry it was met on, empty where it was met on the current directory.
pub(super) fn read_error(reader: &mut impl Read) -> io::Result<Reported> {
    let step = u32::from_le_bytes(read_array(reader)?);
    let errno = i32::from_le_bytes(read_array(reader)?);
    let entry = read_bytes_u16(reader)?;
    Ok(Reported { step, errno, entry })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xattrs_decode_in_sorted_order() {
        // The child lists attributes in the filesystem's order; the decoder
        // sorts them by name so the emitted records are deterministic.
        let mut frame = Vec::new();
        frame.extend_from_slice(&2u16.to_le_bytes());
        for (name, value) in [(&b"user.zzz"[..], &b"1"[..]), (b"user.aaa", b"2")] {
            frame.extend_from_slice(&(name.len() as u16).to_le_bytes());
            frame.extend_from_slice(name);
            frame.extend_from_slice(&(value.len() as u32).to_le_bytes());
            frame.extend_from_slice(value);
        }
        let xattrs = read_xattrs(&mut &frame[..], b"entry").unwrap();
        let names: Vec<&[u8]> = xattrs.iter().map(|(n, _)| n.as_slice()).collect();
        assert_eq!(names, [&b"user.aaa"[..], &b"user.zzz"[..]]);
    }

    /// An attribute the child says is gone is none of the entry's, with the one
    /// after it read in its turn, and a length no value has is refused.
    #[test]
    fn a_vanished_attribute_is_left_out_and_an_impossible_length_is_refused() {
        let mut frame = Vec::new();
        frame.extend_from_slice(&2u16.to_le_bytes());
        put_bytes_u16(&mut frame, b"user.gone");
        frame.extend_from_slice(&XATTR_GONE.to_le_bytes());
        put_bytes_u16(&mut frame, b"user.kept");
        frame.extend_from_slice(&1u32.to_le_bytes());
        frame.push(b'v');
        assert_eq!(
            read_xattrs(&mut &frame[..], b"entry").unwrap(),
            [(b"user.kept".to_vec(), b"v".to_vec())]
        );

        let mut frame = Vec::new();
        frame.extend_from_slice(&1u16.to_le_bytes());
        put_bytes_u16(&mut frame, b"user.long");
        frame.extend_from_slice(&(XATTR_SIZE_MAX as u32 + 1).to_le_bytes());
        let err = read_xattrs(&mut &frame[..], b"entry").unwrap_err();
        assert!(
            matches!(&err, FrameError::Stream(err) if err.kind() == io::ErrorKind::InvalidData),
            "{err:?}"
        );
    }

    /// A value the child failed to read ends the block with the failure it
    /// carried in the value's place, on the entry whose frame it is, and the
    /// stream past it is left unread.
    #[test]
    fn a_value_the_child_failed_to_read_is_its_failure_on_the_entry() {
        let mut frame = Vec::new();
        frame.extend_from_slice(&2u16.to_le_bytes());
        put_bytes_u16(&mut frame, b"user.kept");
        frame.extend_from_slice(&1u32.to_le_bytes());
        frame.push(b'v');
        put_bytes_u16(&mut frame, b"security.capability");
        frame.extend_from_slice(&XATTR_FAILED.to_le_bytes());
        frame.extend_from_slice(&frame::encode_record(0x0a0b_0c0d, 75));
        frame.push(0xee);
        let mut reader = &frame[..];
        let err = read_xattrs(&mut reader, b"entry").unwrap_err();
        assert!(
            matches!(
                &err,
                FrameError::Reported(Reported { step: 0x0a0b_0c0d, errno: 75, entry })
                    if entry == b"entry"
            ),
            "{err:?}"
        );
        assert_eq!(reader, [0xee]);
    }

    /// Appends `bytes` as the child writes a byte string: its length in two
    /// bytes, then the bytes.
    fn put_bytes_u16(frame: &mut Vec<u8>, bytes: &[u8]) {
        frame.extend_from_slice(&u16::try_from(bytes.len()).unwrap().to_le_bytes());
        frame.extend_from_slice(bytes);
    }

    /// What every entry's frame starts with: its name, mode, owner, group and
    /// modification time.
    const HEAD: (&[u8], u32, u32, u32, i64) = (
        b"name",
        0o100_644,
        0x0102_0304,
        0x0506_0708,
        -0x0102_0304_0506_0708,
    );

    /// Appends [`HEAD`] as the child writes it.
    fn put_head(frame: &mut Vec<u8>) {
        let (name, mode, uid, gid, mtime) = HEAD;
        put_bytes_u16(frame, name);
        frame.extend_from_slice(&mode.to_le_bytes());
        frame.extend_from_slice(&uid.to_le_bytes());
        frame.extend_from_slice(&gid.to_le_bytes());
        frame.extend_from_slice(&mtime.to_le_bytes());
    }

    /// The head `meta` was read with, to compare with [`HEAD`].
    fn head(meta: &Meta) -> (&[u8], u32, u32, u32, i64) {
        (&meta.name, meta.mode, meta.uid, meta.gid, meta.mtime)
    }

    /// Each frame's fields are read in the order, width and byte order the
    /// child writes them: every value below reads as another in any other.
    /// A trailing byte is left unread after each.
    #[test]
    fn each_frame_reads_its_fields_as_the_child_writes_them() {
        // A file: the head, its size, device, inode and link count, then its
        // attributes.
        let mut frame = Vec::new();
        put_head(&mut frame);
        for wide in [
            0x1112_1314_1516_1718u64,
            0x2122_2324_2526_2728,
            0x3132_3334_3536_3738,
            0x4142_4344_4546_4748,
        ] {
            frame.extend_from_slice(&wide.to_le_bytes());
        }
        frame.extend_from_slice(&1u16.to_le_bytes());
        put_bytes_u16(&mut frame, b"user.note");
        frame.extend_from_slice(&4u32.to_le_bytes());
        frame.extend_from_slice(b"kept");
        frame.push(0xee);
        let mut reader = &frame[..];
        let file = read_meta(&mut reader, true).unwrap();
        assert_eq!(head(&file), HEAD);
        assert_eq!(
            (file.size, file.dev, file.ino, file.nlink),
            (
                0x1112_1314_1516_1718,
                0x2122_2324_2526_2728,
                0x3132_3334_3536_3738,
                0x4142_4344_4546_4748,
            )
        );
        assert_eq!(file.xattrs, [(b"user.note".to_vec(), b"kept".to_vec())]);
        assert!(file.link_target.is_empty());
        assert_eq!(reader, [0xee]);

        // A directory: the head, then its attributes, here none.
        let mut frame = Vec::new();
        put_head(&mut frame);
        frame.extend_from_slice(&0u16.to_le_bytes());
        frame.push(0xee);
        let mut reader = &frame[..];
        let dir = read_meta(&mut reader, false).unwrap();
        assert_eq!(head(&dir), HEAD);
        assert_eq!((dir.size, dir.dev, dir.ino, dir.nlink), (0, 0, 0, 0));
        assert!(dir.xattrs.is_empty());
        assert_eq!(reader, [0xee]);

        // A link: the head, then its target.
        let mut frame = Vec::new();
        put_head(&mut frame);
        put_bytes_u16(&mut frame, b"../target");
        frame.push(0xee);
        let mut reader = &frame[..];
        let link = read_symlink(&mut reader).unwrap();
        assert_eq!(head(&link), HEAD);
        assert_eq!(link.link_target, b"../target");
        assert!(link.xattrs.is_empty());
        assert_eq!(reader, [0xee]);

        // A failure: the step, the errno, and the entry's name.
        let mut frame = Vec::new();
        frame.extend_from_slice(&0x5152_5354u32.to_le_bytes());
        frame.extend_from_slice(&(-0x6162_6364i32).to_le_bytes());
        put_bytes_u16(&mut frame, b"entry");
        frame.push(0xee);
        let mut reader = &frame[..];
        assert_eq!(
            read_error(&mut reader).unwrap(),
            Reported {
                step: 0x5152_5354,
                errno: -0x6162_6364,
                entry: b"entry".to_vec()
            }
        );
        assert_eq!(reader, [0xee]);
    }

    #[test]
    fn attributes_the_host_assigns_are_left_out() {
        // A label, a measurement, and an overlay's bookkeeping describe the
        // host the tree sat on; a capability and an ACL are the tree's own.
        let mut frame = Vec::new();
        let attributes: [(&[u8], &[u8]); 7] = [
            (b"security.selinux", b"system_u:object_r:usr_t:s0"),
            (b"security.SMACK64", b"_"),
            (b"security.ima", b"\x04\x04"),
            (b"user.overlay.origin", b"\x00\xfb"),
            (b"security.capability", b"\x01\x00\x00\x02"),
            (b"system.posix_acl_access", b"\x02\x00"),
            (b"user.mime_type", b"text/plain"),
        ];
        frame.extend_from_slice(&(attributes.len() as u16).to_le_bytes());
        for (name, value) in attributes {
            frame.extend_from_slice(&(name.len() as u16).to_le_bytes());
            frame.extend_from_slice(name);
            frame.extend_from_slice(&(value.len() as u32).to_le_bytes());
            frame.extend_from_slice(value);
        }
        // A trailing byte, so a drop that misread the stream shows up as one
        // left unread.
        frame.push(0xee);
        let mut reader = &frame[..];
        let xattrs = read_xattrs(&mut reader, b"entry").unwrap();
        let names: Vec<&[u8]> = xattrs.iter().map(|(n, _)| n.as_slice()).collect();
        assert_eq!(
            names,
            [
                &b"security.capability"[..],
                b"system.posix_acl_access",
                b"user.mime_type"
            ]
        );
        assert_eq!(
            reader,
            [0xee],
            "the dropped attributes were not read off the stream"
        );
    }
}
