//! Portage's MD5, computed apart from the [`Algorithm`]s a trust decision rests
//! on.
//!
//! Portage's own package database is written in it: a merged package's
//! `CONTENTS` records an MD5 per file so portage can tell whether a file has
//! been edited since it was merged, and its `BINPKGMD5` records the binary
//! package's own. Both are notes a package manager keeps about a root it owns,
//! and a binary-package index states one per container, which a download is
//! held to as portage holds it.
//!
//! It is never what decides whether to trust bytes, and it must not be: MD5
//! has been unusable for that for twenty years. A Gentoo binary package's
//! bytes are trusted for the SHA-512 of the cleartext-signed `Manifest` inside
//! it. That is why MD5 is not an [`Algorithm`]: a value an archive's trust
//! rests on cannot be named in it.
//!
//! [`Algorithm`]: crate::provision::digest::Algorithm

use std::io::{self, Read};

use ::md5::{Digest as _, Md5};

use crate::provision::digest;

/// The width of an MD5 written as lowercase hex.
const HEX_LEN: usize = 32;

/// The lowercase hex MD5 of `bytes`, for a test to state what a container
/// or a file it builds hashes to.
#[cfg(test)]
pub(crate) fn hex_of(bytes: &[u8]) -> String {
    digest::hex(&Md5::digest(bytes))
}

/// The lowercase hex MD5 of everything `reader` yields, with the number of
/// bytes it yielded, as [`digest::stream`] takes another digest.
pub(crate) fn stream(reader: &mut impl Read) -> io::Result<(String, u64)> {
    stream_in(reader, &mut digest::chunk())
}

/// [`stream`], reading through `chunk`, a [`digest::chunk`], for a caller that
/// takes the MD5 of every file a package installs.
pub(crate) fn stream_in(reader: &mut impl Read, chunk: &mut [u8]) -> io::Result<(String, u64)> {
    let mut hasher = Md5::new();
    let size = digest::each_chunk_in(reader, chunk, |chunk| hasher.update(chunk))?;
    Ok((digest::hex(&hasher.finalize()), size))
}

/// Whether `digest` is an MD5 as lowercase hex, held to the rule
/// [`Algorithm::is_hex`](digest::Algorithm::is_hex) holds every other digest
/// to.
pub(crate) fn is_hex(digest: &str) -> bool {
    digest::is_lowercase_hex(digest, HEX_LEN)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_empty_input_digests_to_the_known_value() {
        let known = "d41d8cd98f00b204e9800998ecf8427e";
        assert_eq!(hex_of(b""), known);
        assert_eq!(stream(&mut &b""[..]).unwrap(), (known.to_string(), 0));
    }
}
