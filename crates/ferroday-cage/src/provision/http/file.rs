//! `file://` URLs: one built from a local path ([`file_url`]), and one read
//! back to a path and the file it names ([`fetch_file`]). The two are stated
//! together, so a change to either is made against the other.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::time::Instant;

use rustix::fs::{FileType, Mode, OFlags};

use super::super::fetch::FetchError;
use super::deadline::{DEADLINE_ELAPSED, deadline_elapsed, expired};

/// The `file://` URL naming a local path — the URL form of a repository that
/// lives on this machine.
///
/// This is the construction side of what this module's own fetcher reads back,
/// and the two are stated together so a change to either is made against the
/// other.
/// A relative path is made absolute against the current directory, since a
/// `file://` URL has no way to carry one: the authority is the machine and what
/// follows it is a path from the root. The path need not exist, so the URL for
/// a repository is available before it is written.
///
/// Every byte outside the letters, the digits, `-`, `.`, `_`, `~`, and the
/// separator is written as a percent escape. A path holding a space, a newline,
/// or a byte that is not UTF-8 is therefore still one URL, and one word of the
/// apt source line a Debian root names its repository by; this module's
/// fetcher and apt both decode the escapes back into the path.
///
/// A caller reaches this for any repository that lives on this machine —
/// a Debian pool, which answers for itself through `Pool::mirror_url`, or an
/// apk repository assembled some other way; the result goes to the mirror
/// setting of whichever repository builder is being configured.
///
/// # Errors
///
/// Returns [`FetchError::Io`] when the current directory cannot be read to
/// make a relative path absolute. The failure is the transport's because the
/// locator is: a path that cannot be named is a resource that cannot be
/// addressed, whichever layer wanted to address it.
pub fn file_url(path: &Path) -> Result<String, FetchError> {
    use std::fmt::Write as _;
    use std::os::unix::ffi::OsStrExt as _;

    let absolute = std::path::absolute(path).map_err(|source| {
        FetchError::io(
            "resolving a path for its file:// URL",
            path.display().to_string(),
            source,
        )
    })?;
    let mut escaped = String::with_capacity(absolute.as_os_str().len());
    for &byte in absolute.as_os_str().as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            escaped.push(char::from(byte));
        } else {
            // Writing to a `String` cannot fail.
            let _ = write!(escaped, "%{byte:02X}");
        }
    }
    Ok(format!("file://{escaped}"))
}

/// Reads a local file for a `file://` URL, refusing one that runs past `cap`
/// bytes, and holding the open and every read to the fetch's `deadline`.
pub(super) fn fetch_file(
    url: &str,
    rest: &str,
    sink: &mut dyn Write,
    cap: u64,
    deadline: Option<Instant>,
) -> Result<(), FetchError> {
    let path = decode_file_path(url, local_file_path(url, rest)?)?;
    if expired(deadline) {
        return Err(deadline_elapsed("opening the file", url));
    }
    let file = open_local_file(&path).map_err(|source| {
        if source.kind() == io::ErrorKind::NotFound {
            FetchError::not_found(url)
        } else {
            FetchError::io("opening the file", url, source)
        }
    })?;
    let mut sink = crate::provision::LimitedWriter::new(sink, cap);
    io::copy(&mut LocalReader { file, deadline }, &mut sink)
        .map_err(FetchError::at("reading the file", url))?;
    Ok(())
}

/// Opens the regular file at `path` for a `file://` fetch, without waiting on
/// anything else that holds the path.
///
/// A local mirror is a tree an `rsync` from an upstream fills, and nothing stops
/// that upstream from leaving a named pipe where a file belongs. An ordinary open
/// of one waits until something opens its other end, and no deadline reaches a
/// wait inside `open`. So the open does not wait (`O_NONBLOCK`, with `O_NOCTTY`
/// keeping a terminal from becoming the caller's), and the descriptor is then
/// held to being a regular file. A pipe, a directory, a device, or a socket is
/// refused. `O_NONBLOCK` is cleared again once the descriptor is known to be a
/// regular file, as [`Rooted`](crate::provision::rooted::Rooted) clears it, so
/// a filesystem that does not ignore it on a file reads normally.
///
/// This is a second answer beside
/// [`cache::open_entry`](crate::provision::cache::open_entry), which refuses a
/// symbolic link at the final component as well. A URL's path is resolved as a
/// server resolves it, links and all, and a local mirror is entitled to hold a
/// link where a file is served: a suite named by its codename and by its alias,
/// or a file shared between two of its paths. What is held here is the
/// descriptor the path reached, which is what decides whether the read can
/// wait.
fn open_local_file(path: &Path) -> io::Result<File> {
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    if FileType::from_raw_mode(rustix::fs::fstat(&fd)?.st_mode) != FileType::RegularFile {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path names something other than a regular file",
        ));
    }
    rustix::fs::fcntl_setfl(&fd, rustix::fs::fcntl_getfl(&fd)? - OFlags::NONBLOCK)?;
    Ok(File::from(fd))
}

/// A local file's reader, holding each read to the fetch's deadline.
///
/// The counterpart of [`DeadlineReader`] for a `file://` fetch. A read of a
/// regular file cannot be given a timeout, so the deadline is checked before
/// each one, and a fetch that reaches it fails at the next read rather than
/// copying on to the end of the file.
///
/// [`DeadlineReader`]: crate::provision::http::deadline::DeadlineReader
struct LocalReader {
    file: File,
    deadline: Option<Instant>,
}

impl Read for LocalReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if expired(self.deadline) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, DEADLINE_ELAPSED));
        }
        self.file.read(buf)
    }
}

/// The local path a `file://` URL's path spells, its percent escapes decoded.
///
/// [`file_url`] escapes every byte outside a small safe set, and this reads such
/// a path back. A component holding an escape must decode to an
/// [ordinary component](crate::path::is_ordinary_component): an escape may
/// spell any byte of a name, but not a separator the written URL does not show,
/// a NUL that would end the path, or a whole `.` or `..` that would step through
/// the tree where the written URL names an entry. Each of those is refused
/// rather than decoded, so decoding never lets a URL reach a path its written
/// form does not. A component written without an escape is taken as written.
///
/// A layer joins an index-supplied name onto a `file://` mirror as the index
/// spells it, so the name is decoded once here, as an HTTP server decodes the
/// same name in a request line. The refusal above is what keeps an escape in
/// such a name from reaching anything its written form does not.
fn decode_file_path(url: &str, path: &str) -> Result<std::path::PathBuf, FetchError> {
    use std::os::unix::ffi::OsStringExt as _;

    let refuse = |reason: &str| FetchError::url(url, reason);
    let mut decoded = Vec::with_capacity(path.len());
    for (index, component) in path.split('/').enumerate() {
        if index > 0 {
            decoded.push(b'/');
        }
        let name = crate::provision::fetch::percent_decode(component.as_bytes())
            .ok_or_else(|| refuse("the path carries a malformed percent escape"))?;
        if name != component.as_bytes() && !crate::path::is_ordinary_component(&name) {
            return Err(refuse(
                "a percent escape spells a separator, a NUL, or a `.` or `..` component, which \
                 would change the path rather than name an entry in it",
            ));
        }
        decoded.extend_from_slice(&name);
    }
    Ok(std::path::PathBuf::from(std::ffi::OsString::from_vec(
        decoded,
    )))
}

/// The local path a `file://` URL names, refusing one that names another
/// machine.
///
/// `rest` is the URL with `file://` already stripped, so it is an authority
/// followed by the path. RFC 8089 gives the authority two spellings for the
/// machine the URL is read on — empty, as in `file:///srv/pool`, and
/// `localhost`, as in `file://localhost/srv/pool` — and anything else names a
/// different host.
///
/// This library has no way to read a file from another machine, so such a URL is
/// refused rather than reinterpreted. Without the check the authority stays on
/// the front of the string and `File::open` resolves what is left relative to
/// the process's current directory, so `file://otherhost/srv/pool` would quietly
/// read `./otherhost/srv/pool` — a different file, on this machine, reported as
/// though the URL had been honoured.
///
/// The authority is split at the first `/` rather than matched by prefix, so
/// `file://localhostile/x` is the remote host `localhostile` and not the
/// relative path `ile/x`.
fn local_file_path<'a>(url: &str, rest: &'a str) -> Result<&'a str, FetchError> {
    let (authority, path) = match rest.find('/') {
        Some(at) => rest.split_at(at),
        // No separator at all: the whole of it is the authority, and the URL
        // names no path.
        None => (rest, ""),
    };
    if !authority.is_empty() && !authority.eq_ignore_ascii_case("localhost") {
        return Err(FetchError::url(
            url,
            format!(
                "the authority {authority:?} names another host, and a file:// URL this library \
                 reads names a path on this one",
            ),
        ));
    }
    if path.is_empty() {
        return Err(FetchError::url(url, "the URL names no path"));
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::failure::ErrorChain;
    use crate::provision::fetch::{Fetch, FetchRequest};
    use crate::provision::http::HttpFetch;
    use crate::provision::http::url::after_scheme;
    use crate::scratch::Scratch;

    #[test]
    fn a_file_fetch_is_held_to_the_request_deadline() {
        // `request_timeout` bounds one fetch whatever its scheme. A deadline
        // already reached fails the open, and one reached part way through
        // fails the next read rather than copying on.
        let dir = Scratch::new("http-file-deadline");
        let path = dir.join("resource");
        std::fs::write(&path, b"contents").unwrap();
        let url = format!("file://{}", path.display());
        let err = HttpFetch::new()
            .request_timeout(Some(Duration::ZERO))
            .fetch(&FetchRequest::new(&url), &mut Vec::new())
            .expect_err("a reached deadline ends the fetch");
        assert!(
            ErrorChain::new(&err).to_string().contains(DEADLINE_ELAPSED),
            "{}",
            ErrorChain::new(&err),
        );
        assert!(err.is_failover(), "{err}");

        let mut reader = LocalReader {
            file: File::open(&path).unwrap(),
            deadline: Some(Instant::now() - Duration::from_secs(1)),
        };
        let err = reader
            .read(&mut [0u8; 8])
            .expect_err("a read past the deadline fails");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn a_built_file_url_reads_back_as_the_path_it_was_built_from() {
        // The two directions of the same scheme: what `file_url` writes is what
        // the fetcher resolves, for a path that exists and for one that does
        // not yet.
        let dir = Scratch::new("http-file-url");
        let path = dir.join("resource");
        std::fs::write(&path, b"contents").unwrap();

        let url = file_url(&path).unwrap();
        let mut out = Vec::new();
        HttpFetch::new()
            .fetch(&FetchRequest::new(&url), &mut out)
            .unwrap();
        assert_eq!(out, b"contents");

        let unwritten = file_url(&dir.join("pool")).unwrap();
        assert_eq!(
            local_file_path(&unwritten, unwritten.strip_prefix("file://").unwrap()).unwrap(),
            dir.join("pool").to_str().unwrap(),
        );
    }

    /// The local path the fetcher reads for `url`, or the refusal.
    fn read_back(url: &str) -> Result<std::path::PathBuf, FetchError> {
        let rest = after_scheme(url, "file").expect("a file:// URL");
        decode_file_path(url, local_file_path(url, rest)?)
    }

    #[test]
    fn a_relative_path_is_made_absolute_and_every_byte_is_nameable() {
        // A `file://` URL carries a path from a root, and carries it as text,
        // so a byte that is not text, or text a URL cannot hold as written, is
        // an escape.
        let url = file_url(Path::new("pool")).unwrap();
        let expected = std::env::current_dir().unwrap().join("pool");
        assert_eq!(read_back(&url).unwrap(), expected);

        use std::os::unix::ffi::OsStrExt as _;
        for (path, spelled) in [
            (&b"/srv/\xff\xfe"[..], "file:///srv/%FF%FE"),
            (b"/srv/My Pool/100%", "file:///srv/My%20Pool/100%25"),
            (b"/srv/a\nb", "file:///srv/a%0Ab"),
            (b"/srv/plain-name_1.0~rc", "file:///srv/plain-name_1.0~rc"),
        ] {
            let path = Path::new(std::ffi::OsStr::from_bytes(path));
            let url = file_url(path).unwrap();
            assert_eq!(url, spelled);
            assert!(!url.contains(char::is_whitespace), "{url:?}");
            assert_eq!(read_back(&url).unwrap(), path, "{url}");
        }
    }

    #[test]
    fn an_escape_that_would_change_the_path_is_refused() {
        // Decoding is one pass over each component as written, and an escape
        // may spell a name but never the shape of the path: no separator the
        // written URL does not show, no NUL, and no dot segment.
        for url in [
            "file:///srv/pool/a%2F..%2F..%2Fetc/passwd",
            "file:///srv/pool/%2e%2e/%2E%2E/etc/passwd",
            "file:///srv/pool/.%2e/etc/passwd",
            "file:///srv/pool/x%00y",
            "file:///srv/pool/%zz",
            "file:///srv/pool/x%",
        ] {
            assert!(
                matches!(read_back(url), Err(FetchError::Url { .. })),
                "{url} should be refused",
            );
        }
        // A dot segment written as one is the caller's to write, as it was
        // before any escape was read: `std::path::absolute` keeps one.
        assert_eq!(
            read_back("file:///srv/pool/../other").unwrap(),
            Path::new("/srv/pool/../other"),
        );
    }
}
