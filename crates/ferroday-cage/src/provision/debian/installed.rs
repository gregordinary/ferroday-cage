//! The dpkg status database a root carries: where it is, the most of it a
//! host-side step reads, and the one reading of a package's `Status` field
//! that every question this layer puts to it goes through.

use std::io;
use std::path::Path;

use crate::provision::rooted::Rooted;

/// The dpkg status database, which records what is installed and configured.
pub(super) const STATUS: &str = "var/lib/dpkg/status";

/// The most of the dpkg status database a host-side step reads.
///
/// The database records a stanza of about a kilobyte per installed package:
/// a desktop's two thousand packages come to under three megabytes. This is far
/// past a root holding every package an archive publishes, and it is what a
/// maintainer script that grew the file without writing to it meets first.
pub(super) const MAX_STATUS: u64 = 256 * 1024 * 1024;

/// Whether a dpkg `Status` field describes a package present and configured in
/// the tree.
///
/// The field is three words, `<want> <error flag> <state>`. Only the last two
/// speak to what is on disk: the state must be `installed` — not `unpacked`,
/// `half-configured`, or `config-files` — and the error flag must be `ok`, since
/// a package awaiting reinstallation cannot be assumed whole. The want is the
/// administrator's intention rather than the tree's contents, so a held package
/// (`hold ok installed`) counts exactly as an `install ok installed` one does.
///
/// The one reading for every question this layer puts to a status database:
/// whether a bootstrap's packages reached the installed state, whether a root
/// holds the archive keyring package, and what a base layer already supplies.
pub(super) fn is_configured(status: &str) -> bool {
    let mut words = status.split_ascii_whitespace();
    let (_want, flag, state) = (words.next(), words.next(), words.next());
    words.next().is_none() && flag == Some("ok") && state == Some("installed")
}

/// Reads the dpkg status database of a caller-supplied base tree, anchored to
/// that tree so nothing in it can redirect the read.
///
/// The failure is the raw one, so the layered build can tell an absent database
/// — which it reports as a misconfigured base — from a read that failed.
pub(super) fn read_base_status(base: &Path) -> io::Result<String> {
    Rooted::open(base)?.read_text(STATUS, MAX_STATUS)
}
