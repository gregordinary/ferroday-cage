//! The provisioners' readers of input nothing has verified yet, for the fuzz
//! targets alone, and for the crate's test that runs every target over the
//! committed fixtures.

/// Reads `text` as a Gentoo runtime dependency class.
#[cfg(feature = "gentoo")]
pub fn gentoo_dependencies(text: &[u8]) {
    super::gentoo::exercise_dependencies(text);
}

/// Reads `bytes` as a Gentoo binary package container.
#[cfg(feature = "gentoo")]
pub fn gpkg(bytes: &[u8]) {
    super::gentoo::exercise_container(bytes);
}

/// Reads `text` as a field-and-stanza document.
#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
pub fn stanza_document(text: &[u8]) {
    super::document::exercise(text);
}

/// Reads `bytes` as the responses of an HTTP mirror.
#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
pub fn http_response(bytes: &[u8]) {
    super::http::exercise(bytes);
}

/// Decodes `bytes` as a compressed stream.
#[cfg(feature = "tarball")]
pub fn decompress(bytes: &[u8]) {
    super::compress::exercise(bytes);
}

/// Extracts `bytes` as a tar archive, compressed or not, into a directory of
/// its own, and holds it to writing nothing above or beside that directory,
/// as far as [`Surroundings::LEVELS`] directories up. An archive that decodes
/// to more than a few megabytes is not extracted.
///
/// The archive is read at the level a caller's own tarball is, and a member
/// whose mode and access list disagree is laid down rather than refused, which
/// are the readings that let the most through.
#[cfg(feature = "tarball")]
pub fn tar_extraction(bytes: &[u8]) {
    use super::{ListDisagreement, ProvisionRequest, Provisioner as _, Tarball};

    const BOUND: u64 = 4 << 20;
    let Ok(archive) = super::compress::inflate(bytes, BOUND) else {
        return;
    };
    let name = format!("ferroday-cage-fuzz-{}", crate::host::unique_hex());
    let dir = std::env::temp_dir().join(name);
    let (surroundings, root) = Surroundings::lay(&dir);

    let _ = Tarball::from_reader(std::io::Cursor::new(archive))
        .list_disagreement(ListDisagreement::ListWins)
        .provision(&ProvisionRequest::new(&root));

    surroundings.assert_untouched();
    let _ = super::remove_tree(&dir, &crate::IdentityMap::Single, None);
}

/// The directories an extraction's root lies beneath, each holding the next
/// and a file beside it, as they were before the extraction: an escape that
/// climbs as far as one of them, through `..` or a link, lands there and
/// changes what it holds, or the file's bytes or mode, or the directory's.
#[cfg(feature = "tarball")]
struct Surroundings {
    /// Each directory from the outermost in, with what was seen of it and of
    /// the file beside the next.
    levels: Vec<(std::path::PathBuf, Seen, Seen)>,
}

/// What was seen of an entry: its mode, its modification time and its bytes,
/// none for a directory.
#[cfg(feature = "tarball")]
#[derive(Debug, PartialEq, Eq)]
struct Seen(u32, (i64, i64), Vec<u8>);

#[cfg(feature = "tarball")]
impl Surroundings {
    /// How many directories lie above the extraction's root, its own parent
    /// among them.
    const LEVELS: usize = 4;

    /// The bytes of each file beside the next directory.
    const BESIDE: &[u8] = b"not the archive's";

    /// Lays out the directories at `dir`, which is created, and the root an
    /// extraction is given beneath them, which is answered with them.
    fn lay(dir: &std::path::Path) -> (Surroundings, std::path::PathBuf) {
        let mut levels = Vec::new();
        let mut at = dir.to_path_buf();
        std::fs::create_dir(&at).expect("a directory for the extraction");
        for level in 0..Surroundings::LEVELS {
            let beside = at.join("beside");
            std::fs::write(&beside, Surroundings::BESIDE).expect("a file beside the next level");
            let next = at.join(if level + 1 == Surroundings::LEVELS {
                "root"
            } else {
                "level"
            });
            std::fs::create_dir(&next).expect("the next level");
            levels.push((at.clone(), Seen::of(&at), Seen::of(&beside)));
            at = next;
        }
        (Surroundings { levels }, at)
    }

    /// Fails where any directory holds anything but the next and the file
    /// beside it, or where any of them changed.
    fn assert_untouched(&self) {
        for (dir, seen, beside) in &self.levels {
            let held = std::fs::read_dir(dir).expect("the directory is readable");
            assert_eq!(
                held.count(),
                2,
                "the extraction wrote into {}",
                dir.display()
            );
            assert_eq!(
                &Seen::of(dir),
                seen,
                "the extraction changed {}",
                dir.display()
            );
            assert_eq!(
                &Seen::of(&dir.join("beside")),
                beside,
                "the extraction changed the file beside {}",
                dir.display(),
            );
        }
    }
}

#[cfg(feature = "tarball")]
impl Seen {
    /// What `path` is now, a link at it not followed.
    fn of(path: &std::path::Path) -> Seen {
        use std::os::unix::fs::MetadataExt as _;

        let meta = std::fs::symlink_metadata(path).expect("the entry is there");
        let bytes = match meta.is_file() {
            true => std::fs::read(path).expect("the file is readable"),
            false => Vec::new(),
        };
        Seen(meta.mode(), (meta.mtime(), meta.mtime_nsec()), bytes)
    }
}

/// Reads `text` as a base root's dpkg status database.
#[cfg(feature = "debian")]
pub fn dpkg_status(text: &[u8]) {
    super::debian::exercise_status(text);
}

/// Reads `bytes` as a root's installed-package database, as apk keeps one.
#[cfg(feature = "alpine")]
pub fn apk_installed(bytes: &[u8]) {
    super::alpine::exercise_installed(bytes);
}

/// Reads `text` as a Gentoo binhost's `Packages` index.
#[cfg(feature = "gentoo")]
pub fn gentoo_index(text: &[u8]) {
    super::gentoo::exercise_index(text);
}

/// Reads `text` as a Debian `Release`, signed in the clear or not, its dates
/// included, and as a `Packages` index.
#[cfg(feature = "debian")]
pub fn debian_indexes(text: &[u8]) {
    super::debian::exercise_indexes(text);
}

/// Reads `bytes` as a `.deb`.
#[cfg(feature = "debian")]
pub fn deb(bytes: &[u8]) {
    super::debian::exercise_deb(bytes);
}

/// Reads `bytes` as an `APKINDEX` and a `.PKGINFO`.
#[cfg(feature = "alpine")]
pub fn apk_metadata(bytes: &[u8]) {
    super::alpine::exercise_metadata(bytes);
}

/// Reads `bytes` as an `.apk`.
#[cfg(feature = "alpine")]
pub fn apk_package(bytes: &[u8]) {
    super::alpine::exercise_package(bytes);
}

#[cfg(all(test, feature = "tarball"))]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::Surroundings;

    #[test]
    fn an_escape_as_far_as_any_level_is_seen() {
        // Each change an escape could make above the root, at each level:
        // something new beside, the file beside rewritten, the file's mode or
        // the directory's changed.
        use std::os::unix::fs::PermissionsExt as _;

        type Change = fn(&std::path::Path);
        let changes: [(&str, Change); 4] = [
            ("a new entry", |dir| {
                std::fs::write(dir.join("new"), b"").unwrap()
            }),
            ("the file beside", |dir| {
                std::fs::write(dir.join("beside"), b"the archive's").unwrap();
            }),
            ("the file's mode", |dir| {
                std::fs::set_permissions(
                    dir.join("beside"),
                    std::fs::Permissions::from_mode(0o600),
                )
                .unwrap();
            }),
            ("the directory's mode", |dir| {
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            }),
        ];
        let scratch = Scratch::for_test("fuzzing", "surroundings");
        for level in 0..Surroundings::LEVELS {
            for (n, (what, change)) in changes.iter().enumerate() {
                let dir = scratch.join(format!("{level}-{n}"));
                let (surroundings, root) = Surroundings::lay(&dir);
                surroundings.assert_untouched();
                let mut at = root.as_path();
                for _ in level..Surroundings::LEVELS {
                    at = at.parent().unwrap();
                }
                change(at);
                let seen = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    surroundings.assert_untouched();
                }));
                assert!(seen.is_err(), "{what} at level {level} went unseen");
            }
        }
    }
}
