//! The frames the in-map child streams, decoded: an entry's metadata
//! ([`Meta`]), and a failure of the child's own ([`read_error`]).

use std::io::{self, Read};

use super::super::containment;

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
    pub(super) xattrs: Vec<(Vec<u8>, Vec<u8>)>,
}

// Frame decoding: the little-endian shapes the child emits.

pub(super) fn read_u8(reader: &mut impl Read) -> io::Result<u8> {
    let mut b = [0u8; 1];
    reader.read_exact(&mut b)?;
    Ok(b[0])
}

fn read_u16(reader: &mut impl Read) -> io::Result<u16> {
    let mut b = [0u8; 2];
    reader.read_exact(&mut b)?;
    Ok(u16::from_le_bytes(b))
}

fn read_u32(reader: &mut impl Read) -> io::Result<u32> {
    let mut b = [0u8; 4];
    reader.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_i32(reader: &mut impl Read) -> io::Result<i32> {
    let mut b = [0u8; 4];
    reader.read_exact(&mut b)?;
    Ok(i32::from_le_bytes(b))
}

fn read_u64(reader: &mut impl Read) -> io::Result<u64> {
    let mut b = [0u8; 8];
    reader.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

fn read_i64(reader: &mut impl Read) -> io::Result<i64> {
    let mut b = [0u8; 8];
    reader.read_exact(&mut b)?;
    Ok(i64::from_le_bytes(b))
}

/// Reads a `u16`-length-prefixed byte string.
///
/// Named for the shape rather than for this side of the pipe, so it matches the
/// child's `frame::read_bytes_u16` that wrote it. The `Read` bound is what
/// keeps these separate from the child's descriptor-based readers: the archive
/// writer is fed from a reader in the tests as well as from the child's pipe.
fn read_bytes_u16(reader: &mut impl Read) -> io::Result<Vec<u8>> {
    let len = read_u16(reader)? as usize;
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(buf)
}

/// Reads the xattr block — a count, then each name and its value — and sorts it
/// by name so the emitted `SCHILY.xattr.*` records do not depend on the order
/// the source filesystem lists attributes in.
///
/// An attribute the host assigns rather than the tree carries is read off the
/// stream and dropped; see [`containment::host_assigned_xattr`].
fn read_xattrs(reader: &mut impl Read) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let count = read_u16(reader)? as usize;
    let mut xattrs = Vec::with_capacity(count);
    for _ in 0..count {
        let name = read_bytes_u16(reader)?;
        let value_len = read_u32(reader)? as usize;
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
pub(super) fn read_meta(reader: &mut impl Read, is_file: bool) -> io::Result<Meta> {
    let name = read_bytes_u16(reader)?;
    let mode = read_u32(reader)?;
    let uid = read_u32(reader)?;
    let gid = read_u32(reader)?;
    let mtime = read_i64(reader)?;
    let (size, dev, ino, nlink) = if is_file {
        (
            read_u64(reader)?,
            read_u64(reader)?,
            read_u64(reader)?,
            read_u64(reader)?,
        )
    } else {
        (0, 0, 0, 0)
    };
    let xattrs = read_xattrs(reader)?;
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
    let mode = read_u32(reader)?;
    let uid = read_u32(reader)?;
    let gid = read_u32(reader)?;
    let mtime = read_i64(reader)?;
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
pub(super) fn read_error(reader: &mut impl Read) -> io::Result<(u32, i32, Vec<u8>)> {
    let step = read_u32(reader)?;
    let errno = read_i32(reader)?;
    let name = read_bytes_u16(reader)?;
    Ok((step, errno, name))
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
        let xattrs = read_xattrs(&mut &frame[..]).unwrap();
        let names: Vec<&[u8]> = xattrs.iter().map(|(n, _)| n.as_slice()).collect();
        assert_eq!(names, [&b"user.aaa"[..], &b"user.zzz"[..]]);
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
        let xattrs = read_xattrs(&mut reader).unwrap();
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
