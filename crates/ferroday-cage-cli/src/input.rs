//! What `fcage` reads of a file its command line names and holds whole: a
//! profile, a plan or a pin, a trusted key.
//!
//! Each is a document a person or a program wrote, some kilobytes of one, and
//! is parsed as a whole. It is read up to a bound, so a path that names
//! something else, `/dev/zero` or a disk image, fails rather than exhaust the
//! memory of the host. The path may name a pipe, as `/dev/stdin` and
//! `/dev/fd/N` do, which is read to its end.

use std::fs::File;
use std::io::{self, Read as _};
use std::path::Path;

/// The most bytes of one document that are read. A plan is the longest of them,
/// some hundred bytes for each package, and this holds tens of thousands of
/// packages.
const MAX_DOCUMENT: u64 = 16 << 20;

/// Written out as 16 MiB in the error below, and in the guide's profiles
/// chapter.
const _: () = assert!(MAX_DOCUMENT == 16 * 1024 * 1024);

/// Reads the document at `path`, as text, refusing one longer than
/// [`MAX_DOCUMENT`].
///
/// The error says what failed and not on what: the caller names the path as it
/// was given, with what it names there.
pub(crate) fn read_document(path: &Path) -> io::Result<String> {
    let mut document = Vec::new();
    File::open(path)?
        .take(MAX_DOCUMENT + 1)
        .read_to_end(&mut document)?;
    if document.len() as u64 > MAX_DOCUMENT {
        return Err(io::Error::new(
            io::ErrorKind::FileTooLarge,
            "it holds more than 16 MiB, the most that is read of one",
        ));
    }
    String::from_utf8(document)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "it is not UTF-8 text"))
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::AsRawFd as _;

    use super::*;

    #[test]
    fn a_document_is_read_to_its_bound_and_refused_past_it() {
        let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-document");
        let path = dir.join("document");
        std::fs::write(&path, "whole\n").expect("the document is written");
        assert_eq!(read_document(&path).expect("it reads"), "whole\n");

        // Sparse, so the files hold no blocks.
        let file = File::create(&path).expect("the document is made");
        file.set_len(MAX_DOCUMENT).expect("its length is set");
        let read = read_document(&path).expect("the longest reads");
        assert_eq!(read.len() as u64, MAX_DOCUMENT);
        file.set_len(MAX_DOCUMENT + 1).expect("its length is set");
        let error = read_document(&path).expect_err("a longer one does not");
        assert_eq!(error.kind(), io::ErrorKind::FileTooLarge);
        assert!(error.to_string().contains("16 MiB"), "{error}");

        // One without end is refused at the bound too, and one whose bound
        // falls inside a character is refused for its length.
        let error = read_document(Path::new("/dev/zero")).expect_err("it has no end");
        assert_eq!(error.kind(), io::ErrorKind::FileTooLarge);
        std::fs::write(&path, "\u{e9}".repeat(MAX_DOCUMENT as usize / 2 + 1))
            .expect("the document is written");
        let error = read_document(&path).expect_err("it is too long");
        assert_eq!(error.kind(), io::ErrorKind::FileTooLarge);

        std::fs::write(&path, b"\xff").expect("the document is written");
        let error = read_document(&path).expect_err("it is not text");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_document_is_read_from_a_pipe_to_its_end() {
        let (read_end, mut write_end) = io::pipe().expect("a pipe");
        let path = format!("/proc/self/fd/{}", read_end.as_raw_fd());
        // More than a pipe holds, so the reads and the writes take turns.
        let written = "line\n".repeat(64 << 10);
        let writer = std::thread::spawn({
            let written = written.clone();
            move || write_end.write_all(written.as_bytes())
        });
        let read = read_document(Path::new(&path)).expect("the pipe reads");
        writer
            .join()
            .expect("the writer ends")
            .expect("the pipe takes it");
        assert!(read == written, "{} bytes", read.len());
    }
}
