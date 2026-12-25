//! A text a test renders of what the code does, held to the file in the
//! repository that records it.
//!
//! A record is reviewed as a diff: a change to what the code does arrives as a
//! change to its file, read before it is committed. With [`BLESS`] set, a test
//! writes its text to the file instead of comparing.

use std::path::Path;

/// The variable that has a test rewrite its record rather than be held to it.
pub const BLESS: &str = "FERRODAY_CAGE_BLESS";

/// Holds `text` to the record at `path`, failing the test at the first line
/// where the two differ; with [`BLESS`] set, writes `text` to `path` instead.
///
/// A record that does not exist reads as empty, so a new one fails until it is
/// first written. An empty `text` fails the test either way: it is output the
/// test did not collect, and a record of it would hold nothing to anything.
#[track_caller]
pub fn as_recorded(path: &Path, text: &str) {
    assert!(!text.is_empty(), "{} would record nothing", path.display());
    if std::env::var_os(BLESS).is_some() {
        std::fs::write(path, text)
            .unwrap_or_else(|err| panic!("{} cannot be written: {err}", path.display()));
        return;
    }
    let recorded = match std::fs::read_to_string(path) {
        Ok(recorded) => recorded,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(err) => panic!("{} cannot be read: {err}", path.display()),
    };
    if recorded == text {
        return;
    }
    // Split rather than `lines`, which would read a missing last newline
    // as no difference at all.
    let line = |text: &str, at: usize| text.split('\n').nth(at).map(str::to_owned);
    let at = (0..)
        .find(|&at| line(&recorded, at) != line(text, at))
        .expect("two texts that differ differ on a line");
    panic!(
        "{} differs at line {}: {:?} is now {:?}. {BLESS}=1 rewrites the file, and its diff \
         is the change.",
        path.display(),
        at + 1,
        line(&recorded, at),
        line(text, at),
    );
}
