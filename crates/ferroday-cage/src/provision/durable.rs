//! A small file the provisioners write whole, from bytes in hand: atomically, so
//! a reader never meets part of it, and durably, so a crash never leaves part
//! of it ([`write_atomically`]).

use std::path::Path;
use std::{fs, io};

use super::staging::Staged;

/// Writes bytes to `dest` atomically and durably, through a [`Staged`] file
/// renamed onto it.
///
/// For bytes already in hand, such as a pool's index files or a digest document
/// a cache keeps. What arrives as a stream is staged the same way at the point
/// it is written to disk.
///
/// The staging file is synced before the rename, and the directory after it, so
/// once this returns the name holds the new bytes across a crash, and never a
/// file a crash left short. Not every file written here is checked when it is
/// read back. A pool's `Release` is the document digests are read from, and no
/// digest covers it. A publish merges into the `Packages` the pool already
/// holds without verifying it, so a short one would drop every package
/// published before. A by-hash index copy is never rewritten once its name
/// exists, so a short one would never be repaired.
///
/// Its errors are bare `io::Error`s, naming no path, for the caller to wrap
/// against the destination it asked for.
pub(crate) fn write_atomically(dest: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write as _;

    let (staged, mut file) = Staged::beside(dest)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    staged.publish()?;
    fs::File::open(crate::path::parent_of(dest))?.sync_all()
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;

    #[test]
    fn concurrent_writes_of_one_cache_entry_all_succeed() {
        // The shared-cache race: several provisions download the same package
        // at once and publish it under the same content-addressed name. Every
        // writer must succeed, and the published bytes must be the package.
        let dir = Scratch::for_test("provision", "cache-race");
        let bytes = vec![0xab; 64 * 1024];
        let writers: Vec<_> = (0..8)
            .map(|_| {
                let dir = dir.to_path_buf();
                let bytes = bytes.clone();
                std::thread::spawn(move || write_atomically(&dir.join("entry"), &bytes))
            })
            .collect();
        for writer in writers {
            writer.join().unwrap().expect("a concurrent write succeeds");
        }
        assert_eq!(fs::read(dir.join("entry")).unwrap(), bytes);

        // Nothing is left staged: the cache holds the published entry alone.
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name != "entry")
            .collect();
        assert!(leftovers.is_empty(), "staging files remain: {leftovers:?}");
    }

    #[test]
    fn a_failed_publish_leaves_nothing_staged() {
        // Staging names are unique per call, so a failure that left one behind
        // would accumulate in a cache directory rather than being reused. The
        // publishing rename is made to fail by occupying the destination with
        // a non-empty directory.
        let dir = Scratch::for_test("provision", "cache-publish-failure");
        fs::create_dir(dir.join("entry")).unwrap();
        fs::write(dir.join("entry").join("occupant"), b"").unwrap();
        assert!(write_atomically(&dir.join("entry"), b"payload").is_err());
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name != "entry")
            .collect();
        assert!(leftovers.is_empty(), "staging files remain: {leftovers:?}");
    }
}
