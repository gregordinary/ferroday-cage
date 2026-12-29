//! Scratch directories that clear themselves, and the fixture cache they sit
//! beside.
//!
//! A test that needs a real filesystem tree takes one here rather than
//! composing a path under the system temporary directory by hand, so a run
//! leaves no tree behind to accumulate: an ad-hoc directory that only clears
//! itself on the *next* run accumulates one tree per run forever, which a
//! long-lived machine notices.
//!
//! - A unit test of the library takes a [`Scratch`], named unpredictably in
//!   the system temporary directory and removed when it drops.
//! - An integration test takes a [`scratch_dir`]: one fixed name per test in
//!   the fixture cache, under `target` unless `FERRODAY_CAGE_FIXTURE_DIR`
//!   moves it, emptied when the next run reuses it. A fixed name is what keeps
//!   a tree that outlives its test from accumulating.
//! - A tree of subordinate-owned entries is a [`ranged_scratch`].

use std::fs::File;
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};

use ferroday_cage::IdentityMap;
use ferroday_cage::provision::Remove;

/// The environment variable that moves the fixture cache, and the download
/// caches with it: [`cache_dir`] and [`download_cache`] read it.
///
/// A test binary run again under a `Restriction`, or as a sandbox's command,
/// does not inherit it: both build the command's environment from scratch. A
/// probe there that uses the fixture cache is given it, as
/// `.env(FIXTURE_DIR, cache_dir())`, so it finds the cache its parent
/// provisioned. Without it the probe's [`cache_dir`] falls back to `target`
/// and provisions a second fixture there.
pub const FIXTURE_DIR: &str = "FERRODAY_CAGE_FIXTURE_DIR";

/// The fixture cache directory: [`FIXTURE_DIR`] when set, otherwise a
/// directory inside `target` so `cargo clean` clears it.
///
/// Shared by both crates' suites, so the pinned tarball is downloaded and
/// extracted once for the whole workspace.
pub fn cache_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os(FIXTURE_DIR) {
        return PathBuf::from(dir);
    }
    // The fixture cache sits in the target directory, beside the profile
    // directories. Where the test binary lies beneath it depends on Cargo's
    // layout, `<profile>/deps/` before 1.100 and `<profile>/build/<package>/`
    // from it, so the target directory is found by what Cargo writes there
    // rather than by counting levels. `CACHEDIR.TAG` marks its root, and the
    // root of each `<triple>/` a cross build uses, but only where Cargo made
    // the directory: one that existed before Cargo first ran, as a
    // `CARGO_TARGET_DIR` made ahead of time does, has none. `.rustc_info.json`
    // is at the root either way.
    let exe = std::env::current_exe().expect("the test binary has a path");
    exe.ancestors()
        .find(|dir| dir.join("CACHEDIR.TAG").is_file() || dir.join(".rustc_info.json").is_file())
        .expect("the test binary lives under a target directory")
        .join("test-fixtures")
}

/// The download cache one network suite keeps across runs, named for the suite:
/// `download_cache("gentoo")` is where `tests/gentoo.rs` keeps its stage3.
///
/// [`FIXTURE_DIR`] when set, and otherwise the system temporary
/// directory rather than a place under `target`, which is the one thing it does
/// differently from every other directory here. What these hold is up to half a
/// gigabyte fetched from a live archive; a `cargo clean` that cost that much to
/// undo would be a reason not to run the network suites at all. It is one fixed
/// directory per suite either way, so nothing accumulates run over run.
///
/// A fixed name in a directory every local user can write is one a neighbour
/// can take first, so what holds it is adopted only where it is a directory of
/// the caller's own.
///
/// # Panics
///
/// Where the directory cannot be created, or another user holds its name.
pub fn download_cache(suite: &str) -> PathBuf {
    let name = format!("ferroday-cage-{suite}-cache");
    let cache = match std::env::var_os(FIXTURE_DIR) {
        Some(dir) => {
            let dir = PathBuf::from(dir);
            std::fs::create_dir_all(&dir).expect("the fixture cache is creatable");
            dir.join(name)
        }
        None => std::env::temp_dir().join(name),
    };
    private_dir(&cache);
    cache
}

/// Creates the directory `path` for the caller alone, or adopts the one there
/// where the caller owns it. A link at the name is not followed.
fn private_dir(path: &Path) {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};

    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        created => return created.expect("the directory is creatable"),
    }
    let held = std::fs::symlink_metadata(path).expect("what holds the name is readable");
    let own = held.uid() == rustix::process::geteuid().as_raw();
    assert!(
        held.is_dir() && own,
        "{} is not a directory of the caller's own; remove it, or name another place with \
         {FIXTURE_DIR}",
        path.display(),
    );
}

/// Creates an empty scratch directory for one test, in the fixture cache
/// [`cache_dir`] names, and returns its path.
///
/// No guard removes it: the tree outlives the test, and the next call with the
/// same `name` removes it before creating it again. One fixed name per test is
/// what keeps that from accumulating. The cache sits under `target`, so
/// `cargo clean` clears it, unless `FERRODAY_CAGE_FIXTURE_DIR` moves it.
pub fn scratch_dir(name: &str) -> PathBuf {
    let dir = cache_dir().join(format!("scratch-{name}"));
    if dir.exists() {
        force_remove_dir_all(&dir);
        assert!(!dir.exists(), "the previous scratch directory is removable");
    }
    std::fs::create_dir_all(&dir).expect("the scratch directory is creatable");
    dir
}

/// The names `dir` holds, sorted: what a test asserts a run left behind.
///
/// # Panics
///
/// Where the directory cannot be read.
pub fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap_or_else(|err| panic!("{} cannot be read: {err}", dir.display()))
        .map(|entry| {
            entry
                .expect("the directory's entries can be read")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// The path of `directory` through this process's descriptor for it, to join a
/// socket's name to.
///
/// A scratch directory can sit deeper than the 108 bytes a socket's path may
/// take, and this names it in a few whatever its depth, to this process and to
/// the ones it starts alike, for as long as `directory` stays open.
pub fn through_descriptor(directory: &File) -> PathBuf {
    let (pid, fd) = (std::process::id(), directory.as_raw_fd());
    PathBuf::from(format!("/proc/{pid}/fd/{fd}"))
}

/// The permission bits of the entry at `path`, the set-id and sticky bits among
/// them, without following a link at it: what a test asserts a run gave it.
///
/// # Panics
///
/// Where the entry cannot be read.
pub fn mode_of(path: impl AsRef<Path>) -> u32 {
    use std::os::unix::fs::MetadataExt as _;

    let path = path.as_ref();
    std::fs::symlink_metadata(path)
        .unwrap_or_else(|err| panic!("{} cannot be read: {err}", path.display()))
        .mode()
        & 0o7777
}

/// Gives the entry at `path` the permission bits `mode`, the set-id and sticky
/// bits among them, whatever the umask. A link at `path` is followed, since a
/// link has no mode of its own to give.
///
/// # Panics
///
/// Where the mode cannot be set.
#[track_caller]
pub fn set_mode(path: impl AsRef<Path>, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;

    let path = path.as_ref();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .unwrap_or_else(|err| panic!("{} takes no mode {mode:04o}: {err}", path.display()));
}

/// Removes a directory tree the way the library removes one, best effort.
///
/// This is [`Remove`] under the single-identity map, declining the lock, which
/// a scratch tree has none of. The calling user removes what it can. An
/// overlay-rooted cage can leave a mode-`0` directory in its work area with
/// something inside it, and the map's escalation clears that. The walk is the
/// library's own, so a tree a test nested deep is removed like a shallow one.
///
/// A tree holding subordinate-owned entries resists this, as it resists any
/// removal by the calling user; such a tree is a [`ranged_scratch`].
pub fn force_remove_dir_all(path: &Path) {
    let _ = Remove::new(path)
        .identity_map(IdentityMap::Single)
        .remove_lock(false)
        .run();
}

/// A scratch tree for one test that holds subordinate-owned entries, removed
/// through [`Remove`] under the subordinate map when it drops.
///
/// Such a tree resists any removal by the calling user, [`scratch_dir`]'s
/// clearing of a previous run's tree included. So it lives in the system
/// temporary directory rather than under `target`, where a tree that outlived
/// its guard would make `cargo clean` fail, and its name is unpredictable, for
/// the reason [`Scratch::new`] gives. A scratch tree is not a published root, so
/// no publication lock takes part.
pub fn ranged_scratch(tag: &str) -> RangedScratch {
    let path = new_under_temp(tag);
    RangedScratch { path }
}

/// Removes a tree that may hold subordinate-owned entries, best effort.
fn remove_ranged(path: &Path) {
    let _ = Remove::new(path)
        .identity_map(IdentityMap::Subordinate)
        .remove_lock(false)
        .run();
}

/// The guard [`ranged_scratch`] returns.
///
/// Dereferences to its [`Path`], so it stands in for one at a call site.
#[derive(Debug)]
pub struct RangedScratch {
    path: PathBuf,
}

impl std::ops::Deref for RangedScratch {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for RangedScratch {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl Drop for RangedScratch {
    /// Best effort: a test that has already failed should report its own
    /// assertion, not a cleanup failure raised while it unwinds.
    fn drop(&mut self) {
        remove_ranged(&self.path);
    }
}

/// An empty directory that removes itself and everything under it when
/// dropped.
///
/// Dereferences to its [`Path`], so it substitutes for one at a call site:
/// `scratch.join("pool")` and a `&scratch` passed where `&Path` is expected
/// both work.
pub struct Scratch {
    path: PathBuf,
}

impl Scratch {
    /// Creates an empty scratch directory named after `tag`.
    ///
    /// The name carries `unique_hex`, so it is unpredictable as well as
    /// unique: the system temporary directory is shared with every other local
    /// user, and a guessable name is one a neighbour can park a symbolic link
    /// at. `create_dir` then demands a directory this call created itself,
    /// since `mkdirat` never follows a link and fails on a name already taken.
    /// It is the rule the library's host probes keep for their own entries in
    /// the same directory, and one that clearing a fixed name and adopting it
    /// does not.
    ///
    /// Panics if the directory cannot be created: a test that cannot lay out
    /// its tree has nothing left to assert.
    pub fn new(tag: &str) -> Scratch {
        let path = new_under_temp(&format!("test-{tag}"));
        Scratch { path }
    }

    /// Creates an empty scratch directory for `subject`'s test named `tag`.
    ///
    /// [`new`](Self::new) with the tag prefixed by the subject. The prefix is
    /// an argument rather than each test module's own wrapper, so a reader of a
    /// call site sees which tree it makes.
    pub fn for_test(subject: &str, tag: &str) -> Scratch {
        Scratch::new(&format!("{subject}-{tag}"))
    }

    /// The directory's path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl std::ops::Deref for Scratch {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl std::fmt::Debug for Scratch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Scratch").field(&self.path).finish()
    }
}

impl Drop for Scratch {
    /// Removes the tree the way the library removes one, escalating through
    /// the single-identity map where the calling user is refused: a test that
    /// mounted an overlay here can leave a mode-`0` work directory with
    /// something inside it.
    ///
    /// Best effort. A test that has already failed should report its own
    /// assertion rather than a cleanup failure raised while it unwinds.
    fn drop(&mut self) {
        force_remove_dir_all(&self.path);
    }
}

/// Creates an empty directory in the system temporary directory, named for
/// `tag` and by [`unique_hex`], as [`Scratch::new`] documents.
fn new_under_temp(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("ferroday-cage-{tag}-{}", unique_hex()));
    std::fs::create_dir(&path).expect("the scratch directory is creatable");
    path
}

/// Sixteen hex digits no other call names, for a scratch directory's name: this
/// process's id and a count of its calls keep two names apart, and the
/// kernel's randomness, combined with them, keeps a neighbour from guessing the
/// next one.
///
/// The library's `host::unique_hex` is the same rule, private to it; the
/// testkit reaches the library through its public API alone.
fn unique_hex() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Distinguishes calls within one process, where the pid cannot.
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    let mut random = [0u8; 8];
    // `clippy.toml` sends every read of the kernel's randomness through the
    // library's `host::fill_random`, which resumes a short read; it is private
    // to the library. Eight bytes are read whole once the kernel's pool is
    // ready, and a failure leaves the seed alone, which keeps the name unique.
    #[expect(clippy::disallowed_methods)]
    let _ = rustix::rand::getrandom(&mut random, rustix::rand::GetRandomFlags::empty());
    let seed = (u64::from(std::process::id()) << 32)
        | (COUNTER.fetch_add(1, Ordering::Relaxed) & u64::from(u32::MAX));
    format!("{:016x}", seed ^ u64::from_ne_bytes(random))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mode_reads_back_as_it_was_set() {
        let dir = Scratch::for_test("testkit", "mode");
        let file = dir.path().join("file");
        std::fs::write(&file, b"").expect("the file is written");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink("file", &link).expect("the link is made");
        for mode in [0o4711, 0o600] {
            // Set through the link, which reads as itself.
            set_mode(&link, mode);
            assert_eq!(mode_of(&file), mode);
            assert_eq!(mode_of(&link), 0o777);
        }
    }

    #[test]
    fn a_dropped_scratch_takes_its_tree_with_it() {
        let path = {
            let scratch = Scratch::new("self");
            std::fs::create_dir_all(scratch.join("a/b")).unwrap();
            std::fs::write(scratch.join("a/b/file"), b"contents").unwrap();
            scratch.path().to_path_buf()
        };
        assert!(
            !path.exists(),
            "the scratch tree outlived its guard: {}",
            path.display(),
        );
    }

    #[test]
    fn a_link_or_a_file_at_the_name_is_not_adopted_as_a_private_directory() {
        let scratch = Scratch::new("private-dir");
        let cache = scratch.join("cache");
        private_dir(&cache);
        assert_eq!(mode_of(&cache), 0o700);
        // The next run adopts it.
        private_dir(&cache);

        let file = scratch.join("file");
        std::fs::write(&file, b"taken").unwrap();
        let link = scratch.join("link");
        std::os::unix::fs::symlink(&cache, &link).unwrap();
        for held in [file, link] {
            assert!(
                std::panic::catch_unwind(|| private_dir(&held)).is_err(),
                "{} was adopted",
                held.display()
            );
        }
    }

    #[test]
    fn two_scratches_with_one_tag_do_not_collide() {
        let first = Scratch::new("shared");
        let second = Scratch::new("shared");
        assert_ne!(
            first.path(),
            second.path(),
            "two scratch directories share a path, so one clears the other",
        );
    }

    #[test]
    fn a_scratch_is_the_directory_it_created_itself() {
        // The temporary directory is shared with every other local user, so the
        // create has to refuse a name already taken rather than adopt what is
        // there — including a symbolic link a neighbour aimed somewhere else.
        let taken = Scratch::new("taken");
        assert!(std::fs::create_dir(taken.path()).is_err());
    }
}
