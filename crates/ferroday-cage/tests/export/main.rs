//! Integration tests for ownership-preserving rootfs export.
//!
//! The export forks a child that re-enters an identity map and reads the tree
//! from inside it, so these tests need a host that can create unprivileged user
//! namespaces; they skip explicitly where it cannot, as the sandbox tests do.
//! The subordinate round-trip additionally needs a range-map delegate and skips
//! without one. The copy into a root under an identity map, export's reverse,
//! is `copy_in`'s, and the helpers both use stay here.

#[path = "../common/mod.rs"]
mod common;
mod copy_in;

use std::collections::HashMap;
use std::path::Path;

use common::xattr;
use ferroday_cage::IdentityMap;
use ferroday_cage::provision;

/// A scratch tree for one test, removed through `provision::remove` when it
/// drops: these trees hold subordinate-owned entries the calling user cannot
/// unlink, which is the whole subject of the file.
fn scratch(tag: &str) -> common::RangedScratch {
    common::ranged_scratch(&format!("export-{tag}"))
}

/// One parsed tar entry, enough to assert ownership, type, and attributes.
#[derive(Debug)]
struct Entry {
    path: Vec<u8>,
    typeflag: u8,
    uid: u64,
    gid: u64,
    mode: u32,
    linkname: Vec<u8>,
    xattrs: Vec<(Vec<u8>, Vec<u8>)>,
}

/// Each member of an archive the export wrote, read as a `Tarball` reads one:
/// by ferrotape, at its compatible level.
fn parse_tar(data: &[u8]) -> Vec<Entry> {
    let mut reader = ferrotape::Reader::new(data).with_level(ferrotape::Level::Compatible);
    let mut entries = Vec::new();
    while let Some(member) = reader.next_entry().expect("the export reads back") {
        entries.push(Entry {
            path: member.path().to_vec(),
            typeflag: member.typeflag(),
            uid: u64::from(member.uid()),
            gid: u64::from(member.gid()),
            mode: member.mode(),
            linkname: member.link_target().to_vec(),
            xattrs: member
                .pax_records()
                .xattrs()
                .map(|(name, value)| (name.to_vec(), value.to_vec()))
                .collect(),
        });
    }
    entries
}

/// Indexes entries by path for order-independent assertions.
fn by_path(entries: &[Entry]) -> HashMap<Vec<u8>, &Entry> {
    entries.iter().map(|e| (e.path.clone(), e)).collect()
}

/// Under the single-identity map the whole tree is exported as root — the
/// identity the sandbox runs everything as — and its structure round-trips:
/// nested directories, a file, a symlink and its target, a coalesced hardlink,
/// and a skipped FIFO.
#[test]
fn exports_a_single_mapped_tree() {
    if !common::require::userns() {
        return;
    }
    let dir = scratch("single");
    let root = dir.join("root");
    std::fs::create_dir_all(root.join("etc")).unwrap();
    std::fs::create_dir_all(root.join("usr/bin")).unwrap();
    std::fs::create_dir_all(root.join("data")).unwrap();
    std::fs::write(root.join("etc/hostname"), b"host\n").unwrap();
    write_mode(&root.join("usr/bin/tool"), b"bin\n", 0o755);
    std::os::unix::fs::symlink("../usr/share/zoneinfo/UTC", root.join("etc/localtime")).unwrap();
    // The longest target Linux will store: `PATH_MAX - 1`, one byte short of
    // the mechanism's link buffer. `readlinkat` reports a truncated target as a
    // success, so the export refuses a target that fills that buffer — and this
    // is the boundary that must still be exported whole.
    let longest = "l".repeat(4095);
    std::os::unix::fs::symlink(&longest, root.join("etc/longest")).unwrap();
    std::fs::write(root.join("data/a"), b"shared").unwrap();
    std::fs::hard_link(root.join("data/a"), root.join("data/b")).unwrap();

    // What each says of the archive is not asserted where the filesystem holds
    // none, which is reported as a skip, and the rest of the test goes on.
    let fifo = common::require::FILESYSTEM.holds(
        make_fifo(&root.join("gate")),
        "this filesystem holds no named pipe",
    );
    let xattr_set = common::require::FILESYSTEM.holds(
        xattr::set(&root.join("etc/hostname"), "user.test", b"present"),
        "this filesystem holds no user extended attributes",
    );

    let mut out = Vec::new();
    provision::export_tar(&root, &mut out, IdentityMap::Single).expect("export should succeed");
    let entries = parse_tar(&out);
    let index = by_path(&entries);

    // The archive opens with the rootfs root as a `./` directory entry, so it
    // is a drop-in for `tar -C rootfs .` and every member is `./`-prefixed.
    let root_entry = &entries[0];
    assert_eq!(
        root_entry.path, b"./",
        "the archive must lead with a ./ entry"
    );
    assert_eq!(root_entry.typeflag, b'5');

    for expected in [
        &b"./etc/"[..],
        b"./etc/hostname",
        b"./usr/",
        b"./usr/bin/",
        b"./usr/bin/tool",
        b"./data/",
    ] {
        assert!(index.contains_key(expected), "missing {:?}", bstr(expected));
    }

    // Everything is root inside the single map.
    for entry in &entries {
        assert_eq!(entry.uid, 0, "{:?} uid", bstr(&entry.path));
        assert_eq!(entry.gid, 0, "{:?} gid", bstr(&entry.path));
    }

    // Directories carry a trailing slash and the directory typeflag.
    assert_eq!(index[&b"./etc/"[..]].typeflag, b'5');
    // Modes survive.
    assert_eq!(index[&b"./usr/bin/tool"[..]].mode & 0o777, 0o755);

    // The symlink and its target.
    let link = index[&b"./etc/localtime"[..]];
    assert_eq!(link.typeflag, b'2');
    assert_eq!(link.linkname, b"../usr/share/zoneinfo/UTC");

    // The longest legal target survives whole, through a pax `linkpath` record
    // the ustar header cannot hold.
    let longest_link = index[&b"./etc/longest"[..]];
    assert_eq!(longest_link.typeflag, b'2');
    assert_eq!(longest_link.linkname, longest.as_bytes());

    // Exactly one of the hardlinked pair is a full file, the other a link onto
    // it.
    let a = index[&b"./data/a"[..]];
    let b = index[&b"./data/b"[..]];
    let (regular, hard) = if a.typeflag == b'0' { (a, b) } else { (b, a) };
    assert_eq!(regular.typeflag, b'0');
    assert_eq!(hard.typeflag, b'1');
    assert_eq!(hard.linkname, regular.path);

    // The FIFO is dropped.
    if fifo {
        assert!(
            !index.contains_key(&b"./gate"[..]),
            "the FIFO should be skipped"
        );
    }

    // The user xattr survives as a SCHILY record.
    if xattr_set {
        let host = index[&b"./etc/hostname"[..]];
        let found = host
            .xattrs
            .iter()
            .find(|(k, _)| k == b"user.test")
            .map(|(_, v)| v.clone());
        assert_eq!(found.as_deref(), Some(&b"present"[..]), "user xattr lost");
    }

    let _ = provision::remove(&dir);
}

#[test]
fn a_filter_narrows_what_the_archive_holds() {
    // The filter runs on this side of the frame stream, so this is the test
    // that the exclusion survives the real walk: the child streams what the
    // encoder tells it the archive keeps, and what reaches the archive is what
    // the predicate kept.
    if !common::require::userns() {
        return;
    }
    let dir = scratch("filter");
    let root = dir.join("root");
    std::fs::create_dir_all(root.join("dev/pts")).unwrap();
    std::fs::create_dir_all(root.join("etc")).unwrap();
    std::fs::create_dir_all(root.join("var/cache/apt")).unwrap();
    std::fs::write(root.join("etc/hostname"), b"host\n").unwrap();
    std::fs::write(root.join("dev/null-ish"), b"placeholder\n").unwrap();
    std::os::unix::fs::symlink("/proc/self/fd", root.join("dev/fd")).unwrap();
    // Large enough that the encoder has to discard several buffers of data
    // rather than a single short read.
    std::fs::write(root.join("var/cache/apt/big.deb"), vec![b'x'; 512 * 1024]).unwrap();

    let dev = Path::new("/dev");
    let cache = Path::new("/var/cache");
    let mut out = Vec::new();
    provision::Export::new(&root)
        .filter(move |entry| {
            // Keep the /dev mount point and nothing under it, and drop the
            // package cache outright.
            !entry.path().starts_with(cache)
                && (entry.path() == dev || !entry.path().starts_with(dev))
        })
        .write_to(&mut out)
        .expect("export should succeed");
    let entries = parse_tar(&out);
    let index = by_path(&entries);

    // The mount point itself is kept, so the deployed runtime has somewhere to
    // mount over.
    assert_eq!(index[&b"./dev/"[..]].typeflag, b'5');
    assert!(index.contains_key(&b"./etc/hostname"[..]));
    assert!(index.contains_key(&b"./var/"[..]));

    for gone in [
        &b"./dev/pts/"[..],
        b"./dev/null-ish",
        b"./dev/fd",
        b"./var/cache/",
        b"./var/cache/apt/",
        b"./var/cache/apt/big.deb",
    ] {
        assert!(
            !index.contains_key(gone),
            "{:?} should have been filtered out",
            bstr(gone)
        );
    }

    // The discarded half-megabyte did not desynchronize the frame stream: the
    // members are exactly the kept ones, in the walk's sorted order, so nothing
    // after the drop was misread as a header.
    let paths: Vec<Vec<u8>> = entries.iter().map(|e| e.path.clone()).collect();
    assert_eq!(
        paths,
        [
            &b"./"[..],
            b"./dev/",
            b"./etc/",
            b"./etc/hostname",
            b"./var/",
        ]
        .map(<[u8]>::to_vec)
    );

    let _ = provision::remove(&dir);
}

#[test]
fn what_an_archive_leaves_out_does_not_cross_to_the_encoder() {
    // A terabyte that costs its writer nothing to make, under a directory the
    // filter drops, and a gigabyte linked under sixty-four names, whose later
    // names the archive records as links. Streamed whole and discarded, they
    // take minutes and no sink's ceiling sees them; the encoder tells the
    // walk to skip them, so the export takes the gigabyte the archive holds.
    if !common::require::userns() {
        return;
    }
    let dir = scratch("unsent");
    let root = dir.join("root");
    std::fs::create_dir_all(root.join("dropped")).unwrap();
    std::fs::create_dir_all(root.join("linked")).unwrap();
    std::fs::File::create(root.join("dropped/vast"))
        .and_then(|file| file.set_len(1 << 40))
        .expect("a sparse terabyte is made");
    std::fs::File::create(root.join("linked/name-00"))
        .and_then(|file| file.set_len(1 << 30))
        .expect("a sparse gigabyte is made");
    for link in 1..64 {
        std::fs::hard_link(
            root.join("linked/name-00"),
            root.join(format!("linked/name-{link:02}")),
        )
        .unwrap();
    }

    /// Counts what the archive holds without keeping it.
    struct Counted(std::sync::Arc<std::sync::atomic::AtomicU64>);
    impl std::io::Write for Counted {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.0
                .fetch_add(data.len() as u64, std::sync::atomic::Ordering::Relaxed);
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let written = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let (done, finished) = std::sync::mpsc::channel();
    let sink = Counted(std::sync::Arc::clone(&written));
    let exported = root.clone();
    std::thread::spawn(move || {
        let dropped = Path::new("/dropped");
        let outcome = provision::Export::new(&exported)
            .filter(move |entry| !entry.path().starts_with(dropped))
            .write_to(sink)
            .map_err(|error| error.to_string());
        let _ = done.send(outcome);
    });
    finished
        .recv_timeout(std::time::Duration::from_secs(120))
        .expect("the export finishes without streaming what it leaves out")
        .expect("the export succeeds");
    let written = written.load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        ((1 << 30)..(1 << 30) + (1 << 20)).contains(&written),
        "the archive holds the gigabyte once: {written}"
    );

    let _ = provision::remove(&dir);
}

#[test]
fn a_failed_export_leaves_the_previous_archive_at_the_destination() {
    if !common::require::userns() {
        return;
    }
    let dir = scratch("atomic");
    let root = dir.join("root");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("file"), b"contents\n").unwrap();

    let archive = dir.join("rootfs.tar");
    provision::Export::new(&root)
        .identity_map(IdentityMap::Single)
        .write_to_path(&archive)
        .expect("the first export succeeds");
    let published = std::fs::read(&archive).unwrap();
    assert!(!published.is_empty());
    // Created at `0o644`, which the umask can only narrow: no user but its
    // owner can write the archive, whatever the umask allows.
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &std::fs::metadata(&archive).unwrap().permissions(),
    );
    assert_eq!(mode & 0o7777 & !0o644, 0, "the archive is at {mode:o}");

    // A source that is not there is the ordinary typo, and it fails only after
    // the destination has been opened. Opening the destination directly would
    // have truncated the archive above to write nothing into it, and removing
    // the truncated result does not bring the previous archive back.
    let err = provision::Export::new(dir.join("absent"))
        .identity_map(IdentityMap::Single)
        .write_to_path(&archive)
        .expect_err("a missing source cannot be exported");
    assert!(matches!(err, provision::ProvisionError::Io { .. }), "{err}");
    assert_eq!(
        std::fs::read(&archive).unwrap(),
        published,
        "the previous archive must survive a failed export",
    );

    // And nothing of the failed run is left beside it.
    let leftovers: Vec<_> = std::fs::read_dir(&*dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().ends_with(".partial"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "staging files left behind: {leftovers:?}"
    );

    let _ = provision::remove(&dir);
}

/// Two threads exporting to one path each publish a whole archive.
///
/// The staging file is named for the call rather than for the process. A name
/// keyed to the process is shared by every thread in it, so the second export
/// would clear the first's staging file to make room, the first would publish
/// the second's file while it was still being written, and the second's own
/// rename would then find nothing to publish.
#[test]
fn two_threads_exporting_to_one_path_each_publish_a_whole_archive() {
    if !common::require::userns() {
        return;
    }
    let dir = scratch("concurrent");
    let root = dir.join("root");
    std::fs::create_dir_all(root.join("etc")).unwrap();
    std::fs::write(root.join("etc/hostname"), b"box\n").unwrap();
    // Large enough that the two exports are writing at the same time.
    std::fs::write(root.join("payload"), vec![b'x'; 4 << 20]).unwrap();
    let archive = dir.join("rootfs.tar");

    for round in 0..4 {
        let results: Vec<_> = std::thread::scope(|scope| {
            let exports: Vec<_> = (0..2)
                .map(|_| {
                    scope.spawn(|| {
                        provision::Export::new(&root)
                            .identity_map(IdentityMap::Single)
                            .write_to_path(&archive)
                    })
                })
                .collect();
            exports
                .into_iter()
                .map(|export| export.join().unwrap())
                .collect()
        });
        for result in results {
            result.unwrap_or_else(|err| panic!("an export of round {round} failed: {err}"));
        }
        let entries = parse_tar(&std::fs::read(&archive).unwrap());
        let paths: Vec<&[u8]> = entries.iter().map(|entry| entry.path.as_slice()).collect();
        assert_eq!(
            paths,
            [&b"./"[..], b"./etc/", b"./etc/hostname", b"./payload"],
            "round {round} published an incomplete archive",
        );
    }

    let leftovers: Vec<_> = std::fs::read_dir(&*dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().ends_with(".partial"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "staging files left behind: {leftovers:?}"
    );
}

#[test]
fn an_archive_written_inside_the_tree_it_exports_is_refused() {
    if !common::require::userns() {
        return;
    }
    let dir = scratch("dest-inside");
    let root = dir.join("root");
    std::fs::create_dir_all(root.join("var")).unwrap();
    std::fs::write(root.join("file"), b"contents\n").unwrap();

    // The walk would reach the archive it is being written into, so what lands
    // in it depends on how far the encoder had got. Refusing is the contract;
    // the staging file the export would otherwise have created inside the tree
    // is refused with it.
    for dest in [root.join("rootfs.tar"), root.join("var/rootfs.tar")] {
        let err = provision::Export::new(&root)
            .identity_map(IdentityMap::Single)
            .write_to_path(&dest)
            .expect_err("a destination inside the tree is refused");
        assert!(
            matches!(err, provision::ProvisionError::ExportDestInside { .. }),
            "{err}",
        );
        assert!(!dest.exists(), "nothing was written at {}", dest.display());
    }

    // The sibling case the refusal must not take with it: a name that shares a
    // prefix with the rootfs is not inside it.
    let sibling = dir.join("rootfs.tar");
    provision::Export::new(&root)
        .identity_map(IdentityMap::Single)
        .write_to_path(&sibling)
        .expect("a destination beside the tree is fine");
    assert!(sibling.exists());

    let _ = provision::remove(&dir);
}

/// A subordinate-mapped bootstrap chowns files to real system ids stored on the
/// host at an offset; the export reads them back at the id the tree intends, not
/// the host subordinate id. This is the export's reason to exist.
#[cfg(feature = "subid")]
#[test]
fn exports_subordinate_ownership_at_intended_ids() {
    use ferroday_cage::Cage;

    if !common::require::userns() {
        return;
    }
    if !common::require::range_map() {
        return;
    }
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };

    let dir = scratch("subordinate");
    let work = dir.join("work");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(work.join("probe"), b"owned").unwrap();

    // Inside a subordinate map, chown the bind-mounted host file to a system id.
    // The bind shares the inode, so the host file's owner becomes the offset id.
    let cage = Cage::builder()
        .rootfs(rootfs)
        .bind(&work, "/work")
        .command("/bin/sh")
        .args(["-c", "chown 42:42 /work/probe"])
        .identity_map(IdentityMap::Subordinate)
        .build()
        .expect("the sandbox should build");
    let status = cage.run().expect("the sandbox should launch");
    assert!(status.success(), "chown in the cage failed");

    // The host now sees the file at the offset id; the export must read it as 42.
    let mut out = Vec::new();
    provision::export_tar(&work, &mut out, IdentityMap::Subordinate)
        .expect("export should succeed");
    let entries = parse_tar(&out);
    let probe = entries
        .iter()
        .find(|e| e.path == b"./probe")
        .expect("the probe file should be in the archive");
    assert_eq!(
        probe.uid, 42,
        "ownership did not round-trip to the intended id"
    );
    assert_eq!(probe.gid, 42, "group did not round-trip to the intended id");

    // The tree now holds a foreign-owned file, so the map-assisted removal is
    // what cleans it up.
    provision::remove(&dir).expect("the range-mapped tree should be removable");
}

/// A tree built under the subordinate map and exported through the default
/// single-identity one is refused, naming the entry that map does not hold,
/// rather than archived with that entry owned by `nobody`.
#[cfg(feature = "subid")]
#[test]
fn an_export_through_a_map_the_tree_was_not_built_under_is_refused() {
    use ferroday_cage::Cage;

    if !common::require::userns() {
        return;
    }
    if !common::require::range_map() {
        return;
    }
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };

    let dir = scratch("map-mismatch");
    let work = dir.join("work");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(work.join("probe"), b"owned").unwrap();
    let cage = Cage::builder()
        .rootfs(rootfs)
        .bind(&work, "/work")
        .command("/bin/sh")
        .args(["-c", "chown 42:42 /work/probe"])
        .identity_map(IdentityMap::Subordinate)
        .build()
        .expect("the sandbox should build");
    assert!(
        cage.run().expect("the sandbox should launch").success(),
        "chown in the cage failed"
    );

    let mut out = Vec::new();
    match provision::Export::new(&work).write_to(&mut out) {
        Err(provision::ProvisionError::EntryRefused { path, reason, .. }) => {
            assert_eq!(path, work.join("probe"));
            assert!(reason.contains("another map"), "{reason}");
        }
        other => panic!("expected the entry refused, got {other:?}"),
    }
    // Through the map it was built under, the same tree exports.
    provision::export_tar(&work, &mut Vec::new(), IdentityMap::Subordinate)
        .expect("the export through the right map succeeds");

    provision::remove(&dir).expect("the range-mapped tree should be removable");
}

/// The explicit-mapper variants export and remove a foreign-owned tree through a
/// caller-supplied delegate, the path a site with its own mapper takes. The
/// bundled `SubidMapper` stands in for a custom one; it exercises the same
/// `_with` code path (resolve through the given mapper, not the default chain).
#[cfg(feature = "subid")]
#[test]
fn explicit_mapper_exports_and_removes() {
    use ferroday_cage::{Cage, SubidMapper};

    if !common::require::userns() {
        return;
    }
    if !common::require::range_map() {
        return;
    }
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };

    let dir = scratch("explicit-mapper");
    let work = dir.join("work");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(work.join("probe"), b"owned").unwrap();

    let cage = Cage::builder()
        .rootfs(rootfs)
        .bind(&work, "/work")
        .command("/bin/sh")
        .args(["-c", "chown 42:42 /work/probe"])
        .identity_map(IdentityMap::Subordinate)
        .build()
        .expect("the sandbox should build");
    assert!(cage.run().expect("the sandbox should launch").success());

    let mapper = SubidMapper::new();
    let mut out = Vec::new();
    provision::Export::new(&work)
        .identity_map(IdentityMap::Subordinate)
        .id_mapper(mapper.clone())
        .write_to(&mut out)
        .expect("export through the explicit mapper should succeed");
    let entries = parse_tar(&out);
    let probe = entries.iter().find(|e| e.path == b"./probe").unwrap();
    assert_eq!(probe.uid, 42);

    // Remove the foreign-owned tree through the same explicit mapper.
    provision::Remove::new(&dir)
        .identity_map(IdentityMap::Subordinate)
        .id_mapper(mapper)
        .run()
        .expect("removal through the explicit mapper should succeed");
    assert!(!dir.exists());
}

/// Without a delegate, a subordinate export cannot read the tree and says so.
/// Only meaningful where no range map is available; where one is, the export
/// would instead succeed.
#[test]
fn a_subordinate_export_without_a_delegate_is_typed() {
    if !common::require::userns() {
        return;
    }
    #[cfg(feature = "subid")]
    if ferroday_cage::host::range_map_blocker().is_none() {
        common::require::premise_unmet("a delegate is available, so the export would succeed");
        return;
    }

    let dir = scratch("no-delegate");
    let root = dir.join("root");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("file"), b"x").unwrap();

    let mut out = Vec::new();
    let err = provision::export_tar(&root, &mut out, IdentityMap::Subordinate)
        .expect_err("a subordinate export needs a delegate");
    assert!(
        matches!(err, provision::ProvisionError::ExportUnprivileged { .. }),
        "{err}"
    );
    let _ = provision::remove(&dir);
}

/// A delegate that resolves the caller's map and then refuses to apply it:
/// the shape of a helper that is present when the removal is planned and
/// fails at the map gate.
fn refuses_to_apply() -> common::delegate::Scripted {
    common::delegate::Scripted::caller().refusing_to_apply("the delegate refuses at the gate")
}

/// A delegate that cannot resolve the map at all: the removal fails before
/// anything is forked.
fn refuses_to_resolve() -> common::delegate::Scripted {
    common::delegate::Scripted::refusing("the delegate has no allocation")
}

/// A tree the plain removal is refused: one entry inside a directory that
/// denies write, so `unlinkat` fails with `EACCES` and the removal escalates
/// into the identity map. Returns the tree's path.
///
/// Cheaper than building a foreign-owned tree through a range-mapped sandbox,
/// and it reaches the same escalation. Root is refused nothing, so a caller
/// that is root must skip.
fn refuses_plain_removal(dir: &Path) -> std::path::PathBuf {
    let tree = dir.join("tree");
    std::fs::create_dir_all(&tree).unwrap();
    std::fs::write(tree.join("held"), b"x").unwrap();
    set_mode(&tree, 0o500);
    tree
}

/// Skips a test that needs a permission the caller can actually be refused.
fn unprivileged_caller() -> bool {
    common::require::not_root("root is refused nothing, so the plain removal succeeds")
}

/// A removal whose delegate fails at the map gate reports that failure
/// instead of hanging.
///
/// The removal child blocks on the gate until the go byte or an end-of-file
/// arrives. A caller that returned the delegate's error while still holding
/// its own end of the gate open would strand the child there, and the wait
/// that follows would never return: this test hangs rather than fails if the
/// gate is not closed on the way out.
#[test]
fn a_removal_whose_delegate_cannot_apply_is_typed() {
    if !common::require::userns() || !unprivileged_caller() {
        return;
    }

    let dir = scratch("apply-refused");
    let tree = refuses_plain_removal(&dir);

    let err = provision::Remove::new(&tree)
        .id_mapper(refuses_to_apply())
        .run()
        .expect_err("a delegate that cannot apply the map fails the removal");
    assert!(
        matches!(err, provision::ProvisionError::RemoveUnprivileged { .. }),
        "{err}"
    );

    // The removal set the tree aside before it failed, so nothing stands at
    // its path, and what it could not delete is beside it.
    assert!(
        !tree.exists(),
        "the removal left part of the tree at its path"
    );
    set_mode(&dir.join(".tree.removing"), 0o700);
    provision::remove(&dir).expect("the scratch tree should clean up");
}

/// An export whose delegate fails at the map gate reports that failure
/// instead of hanging: the same abandon path as the removal above, on the
/// other consumer of the gate protocol.
#[test]
fn an_export_whose_delegate_cannot_apply_is_typed() {
    if !common::require::userns() {
        return;
    }

    let dir = scratch("export-apply-refused");
    std::fs::write(dir.join("file"), b"x").unwrap();

    let mut out = Vec::new();
    let err = ferroday_cage::provision::Export::new(&dir)
        .identity_map(IdentityMap::Subordinate)
        .id_mapper(refuses_to_apply())
        .write_to(&mut out)
        .expect_err("a delegate that cannot apply the map fails the export");
    assert!(
        matches!(err, provision::ProvisionError::ExportUnprivileged { .. }),
        "{err}"
    );

    provision::remove(&dir).expect("the scratch tree should clean up");
}

/// A removal whose delegate cannot resolve the map is typed too — the
/// counterpart of the export's own no-delegate case, one step earlier.
#[test]
fn a_removal_whose_delegate_cannot_resolve_is_typed() {
    if !unprivileged_caller() {
        return;
    }

    let dir = scratch("resolve-refused");
    let tree = refuses_plain_removal(&dir);

    let err = provision::Remove::new(&tree)
        .id_mapper(refuses_to_resolve())
        .run()
        .expect_err("a delegate that cannot resolve the map fails the removal");
    assert!(
        matches!(err, provision::ProvisionError::RemoveUnprivileged { .. }),
        "{err}"
    );

    // The removal set the tree aside before it failed, so nothing stands at
    // its path, and what it could not delete is beside it.
    assert!(
        !tree.exists(),
        "the removal left part of the tree at its path"
    );
    set_mode(&dir.join(".tree.removing"), 0o700);
    provision::remove(&dir).expect("the scratch tree should clean up");
}

/// Two trees with identical content built in opposite entry-creation orders
/// export, under one epoch, to byte-identical archives, and the archive is
/// sorted. The child's sort equalizes the filesystem's storage order and the
/// clamp equalizes wall-clock stamps: the property a reproducible build needs.
#[test]
fn exports_are_reproducible_across_entry_order() {
    if !common::require::userns() {
        return;
    }
    let dir = scratch("reproducible");
    let forward = dir.join("forward");
    let reverse = dir.join("reverse");
    let n: usize = 6;
    build_reproducible_tree(&forward, &(0..n).collect::<Vec<usize>>());
    build_reproducible_tree(&reverse, &(0..n).rev().collect::<Vec<usize>>());

    let epoch = 1_600_000_000;
    let mut a = Vec::new();
    let mut b = Vec::new();
    provision::Export::new(&forward)
        .clamp_mtime(epoch)
        .write_to(&mut a)
        .expect("export should succeed");
    provision::Export::new(&reverse)
        .clamp_mtime(epoch)
        .write_to(&mut b)
        .expect("export should succeed");

    // Identical trees, opposite storage orders, one archive.
    assert_eq!(a, b, "identical trees did not export to identical archives");

    // The archive is sorted, so the equality is not a filesystem coincidence:
    // without the child's sort the scrambled creation order would show through.
    let entries = parse_tar(&a);
    let paths: Vec<&[u8]> = entries.iter().map(|e| e.path.as_slice()).collect();
    let expected: [&[u8]; 14] = [
        b"./",
        b"./alpha",
        b"./bravo",
        b"./charlie",
        b"./delta",
        b"./echo",
        b"./foxtrot",
        b"./nested/",
        b"./nested/alpha",
        b"./nested/bravo",
        b"./nested/charlie",
        b"./nested/delta",
        b"./nested/echo",
        b"./nested/foxtrot",
    ];
    assert_eq!(paths, expected, "entries are not in sorted order");

    let _ = provision::remove(&dir);
}

/// A directory larger than a single `getdents` batch exports with every entry
/// present and in sorted order, its names read across several calls and sorted
/// together.
#[test]
fn exports_a_large_directory_in_sorted_order() {
    if !common::require::userns() {
        return;
    }
    let dir = scratch("large-dir");
    let root = dir.join("root");
    let big = root.join("big");
    std::fs::create_dir_all(&big).unwrap();
    let count: usize = 300;
    // Create in reverse so the on-disk order is not already sorted.
    for i in (0..count).rev() {
        std::fs::write(big.join(format!("f{i:04}")), b"x").unwrap();
    }

    let mut out = Vec::new();
    provision::Export::new(&root)
        .clamp_mtime(1_600_000_000)
        .write_to(&mut out)
        .expect("export should succeed");

    let entries = parse_tar(&out);
    let got: Vec<Vec<u8>> = entries
        .iter()
        .filter(|e| e.typeflag == b'0')
        .filter_map(|e| e.path.strip_prefix(&b"./big/"[..]).map(|s| s.to_vec()))
        .collect();
    let expected: Vec<Vec<u8>> = (0..count)
        .map(|i| format!("f{i:04}").into_bytes())
        .collect();
    assert_eq!(
        got, expected,
        "the large directory did not export in sorted order"
    );

    let _ = provision::remove(&dir);
}

/// A launch leaves its mount points in the rootfs, and nothing else. What a
/// provisioning sandbox contributes to a tree is what an export of that tree
/// carries into whatever is made of it, so it is asserted rather than observed.
#[test]
fn a_launch_leaves_only_its_mount_points_in_the_exported_tree() {
    let Some(fixture) = common::fixture_rootfs() else {
        return;
    };
    let dir = scratch("residue");
    let root = dir.join("root");
    copy_fixture(fixture, &root);
    // The preconditions the assertions below are about: a rootfs that ships
    // none of the paths the managed profile mounts on, and no resolv.conf.
    for mount_point in ["dev", "proc", "tmp"] {
        common::force_remove_dir_all(&root.join(mount_point));
    }
    let _ = std::fs::remove_file(root.join("etc/resolv.conf"));

    // A caller's own binds alongside the managed profile: a file bind, whose
    // target the launch creates and takes away again, and a directory bind,
    // whose mount point is part of what the launch contributes and stays.
    let bound_file = dir.join("bound-file");
    let bound_dir = dir.join("bound-dir");
    std::fs::write(&bound_file, b"caller content\n").expect("the bind source is writable");
    std::fs::create_dir_all(&bound_dir).expect("the bind source is creatable");

    // Host networking is the only posture that binds resolv.conf, so it is the
    // one that creates a target to mount onto — and the one whose cleanup this
    // asserts. The command reads the file, so the bind is exercised rather than
    // merely established.
    let cage = ferroday_cage::Cage::builder()
        .rootfs(&root)
        .command("/bin/busybox")
        .args(["cat", "/etc/resolv.conf"])
        .network(ferroday_cage::Network::Host)
        .bind_ro(&bound_file, "/etc/caller-bound")
        .bind_ro(&bound_dir, "/mnt/caller-bound")
        .build()
        .expect("the cage builds");
    let bound = cage
        .resolved_inputs()
        .mounts
        .iter()
        .any(|mount| mount.get_target() == Path::new("/etc/resolv.conf"));
    let output = cage.output().expect("the cage runs");
    if bound {
        let host = std::fs::read("/etc/resolv.conf").expect("the host's file is readable");
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, host, "the host's resolver is the sandbox's");
    }

    let mut out = Vec::new();
    provision::export_tar(&root, &mut out, IdentityMap::Single).expect("export should succeed");
    let entries = parse_tar(&out);
    let index = by_path(&entries);

    // The `/dev` the sandbox assembles is built inside the tmpfs that covers
    // the mount point, so the device nodes, the symlinks, `pts` and `shm` all
    // go with the namespace. What reaches the tree is the mount point alone.
    let under_dev: Vec<String> = entries
        .iter()
        .filter(|entry| entry.path.starts_with(b"./dev/") && entry.path != b"./dev/")
        .map(|entry| bstr(&entry.path))
        .collect();
    assert!(
        under_dev.is_empty(),
        "the launch left entries under ./dev/: {under_dev:?}"
    );

    // A mount point carries the mode of the directory it stands for. `/tmp` is
    // the case that matters and the one that proves the umask cannot reach the
    // tree: `mkdir(1777)` under the conventional `umask 022` would yield 1755.
    for (path, mode) in [
        (&b"./dev/"[..], 0o755),
        (b"./proc/", 0o755),
        (b"./tmp/", 0o1777),
    ] {
        let entry = index
            .get(path)
            .unwrap_or_else(|| panic!("no {} in the export", bstr(path)));
        assert_eq!(entry.typeflag, b'5', "{} is not a directory", bstr(path));
        assert_eq!(
            entry.mode & 0o7777,
            mode,
            "{} has mode {:04o}, expected {mode:04o}",
            bstr(path),
            entry.mode & 0o7777
        );
    }

    // The files a launch creates rather than mounts on something the rootfs
    // ships. Each exists for the sandbox's life and is taken away again
    // afterwards, so the tree is as it was: the export holds no resolver
    // configuration the rootfs never had, and no empty file where a caller's
    // bind was.
    for (path, what) in [
        (&b"./etc/resolv.conf"[..], "the managed resolv.conf bind"),
        (b"./etc/caller-bound", "a caller's own file bind"),
    ] {
        assert!(
            !index.contains_key(path),
            "{what} left an empty {} behind",
            bstr(path)
        );
    }
    for path in ["etc/resolv.conf", "etc/caller-bound"] {
        assert!(
            !root.join(path).exists(),
            "the {path} mount target outlived the sandbox"
        );
    }

    // A directory mount point is the other half of the rule: the caller's
    // directory bind leaves its mount point, as the managed profile's do.
    let entry = index
        .get(&b"./mnt/caller-bound/"[..])
        .expect("a caller's directory bind leaves its mount point");
    assert_eq!(entry.typeflag, b'5');
    assert_eq!(entry.mode & 0o7777, 0o755);

    let _ = provision::remove(&dir);
}

/// Copies the shared fixture into `dest`, so a test that launches a sandbox
/// over it cannot mutate the tree every other test reads.
fn copy_fixture(fixture: &Path, dest: &Path) {
    let status = std::process::Command::new("cp")
        .arg("-a")
        .arg(fixture)
        .arg(dest)
        .status()
        .expect("cp runs");
    assert!(status.success(), "copying the fixture rootfs failed");
}

/// Builds a fixed tree — six top-level files and a `nested/` directory holding
/// the same six — creating entries in the sequence `order`, so two trees can be
/// built with identical content but different on-disk storage order.
fn build_reproducible_tree(root: &Path, order: &[usize]) {
    let names = ["delta", "alpha", "foxtrot", "bravo", "echo", "charlie"];
    std::fs::create_dir_all(root.join("nested")).unwrap();
    for &i in order {
        let name = names[i];
        std::fs::write(root.join(name), name.as_bytes()).unwrap();
        std::fs::write(root.join("nested").join(name), name.as_bytes()).unwrap();
    }
}

/// Writes a file with an explicit mode.
fn write_mode(path: &Path, data: &[u8], mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, data).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Sets an existing path's mode.
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Creates a FIFO, returning whether it was created.
fn make_fifo(path: &Path) -> bool {
    use rustix::fs::{CWD, FileType, Mode, mknodat};
    mknodat(CWD, path, FileType::Fifo, Mode::from_raw_mode(0o644), 0).is_ok()
}

/// Renders bytes for an assertion message.
fn bstr(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// An export records an access control list as the attribute it is, and the
/// crate's own extractor applies it, so a tree exported and provisioned again
/// keeps who may read what. Under the single map the caller is root inside, so
/// a list naming the caller is recorded naming root and lands naming the
/// caller again.
#[test]
fn an_exported_access_control_list_is_applied_where_the_archive_is_extracted() {
    use std::os::unix::fs::PermissionsExt;

    if !common::require::userns() {
        return;
    }
    let dir = scratch("acl-round-trip");
    let root = dir.join("root");
    std::fs::create_dir_all(&root).unwrap();
    let shared = root.join("shared");
    std::fs::write(&shared, b"for the named user\n").unwrap();
    let uid = rustix::process::geteuid().as_raw();
    let list = xattr::acl(&[
        (0x01, 6, xattr::NO_ID),
        (0x02, 6, uid),
        (0x04, 0, xattr::NO_ID),
        (0x10, 6, xattr::NO_ID),
        (0x20, 0, xattr::NO_ID),
    ]);
    if !xattr::set(&shared, xattr::ACCESS_ACL, &list) {
        common::require::FILESYSTEM.skip("this filesystem holds no POSIX access control lists");
        return;
    }

    let mut out = Vec::new();
    provision::export_tar(&root, &mut out, IdentityMap::Single).expect("the export succeeds");
    let dest = dir.join("provisioned");
    provision::ensure(
        &dest,
        &mut provision::Tarball::from_reader(std::io::Cursor::new(out)),
    )
    .expect("the archive provisions");

    let landed = dest.join("shared");
    assert_eq!(xattr::get(&landed, xattr::ACCESS_ACL), Some(list));
    assert_eq!(
        std::fs::symlink_metadata(&landed)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o660,
    );
}

/// A shared setgid directory with an access control list is recorded with its
/// setgid bit beside the list, as GNU tar records one, and provisions again
/// through `Tarball` with both: the bit kept, as GNU tar extracts it, and the
/// list applied.
#[test]
fn an_exported_shared_setgid_directory_with_a_list_provisions_again() {
    use std::os::unix::fs::PermissionsExt;

    if !common::require::userns() {
        return;
    }
    let dir = scratch("acl-setgid-round-trip");
    let root = dir.join("root");
    let shared = root.join("shared");
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::write(shared.join("notes"), b"for the group\n").unwrap();
    let uid = rustix::process::geteuid().as_raw();
    let list = xattr::acl(&[
        (0x01, 7, xattr::NO_ID),
        (0x02, 7, uid),
        (0x04, 5, xattr::NO_ID),
        (0x10, 7, xattr::NO_ID),
        (0x20, 5, xattr::NO_ID),
    ]);
    if !xattr::set(&shared, xattr::ACCESS_ACL, &list) {
        common::require::FILESYSTEM.skip("this filesystem holds no POSIX access control lists");
        return;
    }
    assert!(xattr::set(&shared, xattr::DEFAULT_ACL, &list));
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o2775)).unwrap();
    assert_eq!(xattr::get(&shared, xattr::ACCESS_ACL), Some(list.clone()));

    let mut out = Vec::new();
    provision::export_tar(&root, &mut out, IdentityMap::Single).expect("the export succeeds");
    let dest = dir.join("provisioned");
    provision::ensure(
        &dest,
        &mut provision::Tarball::from_reader(std::io::Cursor::new(out)),
    )
    .expect("the archive provisions");

    let landed = dest.join("shared");
    assert_eq!(xattr::get(&landed, xattr::ACCESS_ACL), Some(list.clone()));
    assert_eq!(xattr::get(&landed, xattr::DEFAULT_ACL), Some(list));
    assert_eq!(ferroday_cage_testkit::scratch::mode_of(&landed), 0o2775,);
    assert_eq!(
        std::fs::read(landed.join("notes")).unwrap(),
        b"for the group\n"
    );
}

/// Read through a map that does not hold a user an access control list names,
/// the list names the id that stands for no one in that user's place, which no
/// extraction could set. The export refuses the entry rather than record it.
#[test]
fn an_export_refuses_a_list_naming_a_user_the_map_does_not_hold() {
    if !common::require::userns() {
        return;
    }
    let dir = scratch("acl-unmapped");
    let root = dir.join("root");
    std::fs::create_dir_all(&root).unwrap();
    let secret = root.join("secret");
    std::fs::write(&secret, b"for one user\n").unwrap();
    // Any user but the caller is one the single map has no id for.
    let other = rustix::process::geteuid().as_raw().wrapping_add(4242);
    let list = xattr::acl(&[
        (0x01, 6, xattr::NO_ID),
        (0x02, 6, other),
        (0x04, 0, xattr::NO_ID),
        (0x10, 6, xattr::NO_ID),
        (0x20, 0, xattr::NO_ID),
    ]);
    if !xattr::set(&secret, xattr::ACCESS_ACL, &list) {
        common::require::FILESYSTEM.skip("this filesystem holds no POSIX access control lists");
        return;
    }

    match provision::export_tar(&root, &mut Vec::new(), IdentityMap::Single) {
        Err(provision::ProvisionError::EntryRefused { path, reason, .. }) => {
            assert_eq!(path, secret);
            assert!(reason.contains("another map"), "{reason}");
        }
        other => panic!("expected the entry refused, got {other:?}"),
    }
}

/// GNU tar applies a list from its text record and passes the attribute's own
/// record over, so `tar --acls` restores what the export read only because the
/// export writes the text too. The list lands naming the ids the archive
/// records, which under the single map are the root's: the caller is root
/// inside.
#[test]
fn gnu_tar_applies_an_exported_access_control_list() {
    if !common::require::userns() {
        return;
    }
    let dir = scratch("acl-gnu-tar");
    let root = dir.join("root");
    std::fs::create_dir_all(&root).unwrap();
    let shared = root.join("shared");
    std::fs::write(&shared, b"for the named user\n").unwrap();
    let uid = rustix::process::geteuid().as_raw();
    let list = |named| {
        xattr::acl(&[
            (0x01, 6, xattr::NO_ID),
            (0x02, 6, named),
            (0x04, 0, xattr::NO_ID),
            (0x10, 6, xattr::NO_ID),
            (0x20, 0, xattr::NO_ID),
        ])
    };
    if !xattr::set(&shared, xattr::ACCESS_ACL, &list(uid)) {
        common::require::FILESYSTEM.skip("this filesystem holds no POSIX access control lists");
        return;
    }
    // Whether this host's tar is GNU's, which alone takes `--show-defaults`, and
    // was built to read lists: one that was not says their support is missing,
    // and goes on. Past both, an archive it does not extract is the export's
    // fault.
    let tar = |args: &[&str]| {
        std::process::Command::new("tar")
            .env("LC_ALL", "C")
            .args(args)
            .output()
            .is_ok_and(|output| {
                let said = [output.stdout, output.stderr].concat();
                output.status.success() && !String::from_utf8_lossy(&said).contains("support")
            })
    };
    if !(tar(&["--show-defaults"]) && tar(&["--acls", "-cf", "/dev/null", "-T", "/dev/null"])) {
        common::require::FILESYSTEM.skip("no GNU tar with access control lists on this host");
        return;
    }
    let mut out = Vec::new();
    provision::export_tar(&root, &mut out, IdentityMap::Single).expect("the export succeeds");
    let archive = dir.join("export.tar");
    std::fs::write(&archive, &out).unwrap();
    let dest = dir.join("extracted");
    std::fs::create_dir_all(&dest).unwrap();

    let extracted = common::run_bounded(
        std::process::Command::new("tar")
            .arg("--acls")
            .arg("-xf")
            .arg(&archive)
            .arg("-C")
            .arg(&dest),
        std::time::Duration::from_secs(60),
    );
    assert!(
        extracted.status.success(),
        "GNU tar did not extract the archive: {}",
        String::from_utf8_lossy(&extracted.stderr),
    );
    assert_eq!(
        xattr::get(&dest.join("shared"), xattr::ACCESS_ACL),
        Some(list(0))
    );
}

/// A pax keyword ends at its first `=`, and the spelling GNU tar gives one,
/// `%3D` with `%` itself as `%25`, is one bsdtar and Go do not decode, so an
/// attribute whose name holds one cannot be recorded so that every reader reads
/// it back alike, and refuses its entry.
#[test]
fn an_attribute_name_holding_an_equals_sign_refuses_its_entry() {
    if !common::require::userns() {
        return;
    }
    let dir = scratch("xattr-keyword");
    let root = dir.join("root");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("file"), b"x").unwrap();
    if !xattr::set(&root.join("file"), "user.a=b%c", b"the value") {
        common::require::FILESYSTEM.skip("this filesystem holds no user extended attributes");
        return;
    }
    let mut out = Vec::new();
    let err = provision::export_tar(&root, &mut out, IdentityMap::Single)
        .expect_err("the entry is refused");
    match &err {
        provision::ProvisionError::EntryRefused { path, reason, .. } => {
            assert_eq!(path, &root.join("file"));
            assert!(reason.contains("user.a=b%c"), "{reason}");
        }
        other => panic!("expected the entry refused, got {other:?}"),
    }
}

/// An attribute with an empty value, which Go reads as the record deleted and
/// GNU tar and bsdtar set, refuses its entry, naming the file and the
/// attribute.
#[test]
fn an_attribute_with_an_empty_value_refuses_its_entry() {
    if !common::require::userns() {
        return;
    }
    let dir = scratch("xattr-empty");
    let root = dir.join("root");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("file"), b"x").unwrap();
    if !xattr::set(&root.join("file"), "user.empty", b"") {
        common::require::FILESYSTEM.skip("this filesystem holds no user extended attributes");
        return;
    }
    let mut out = Vec::new();
    let err = provision::export_tar(&root, &mut out, IdentityMap::Single)
        .expect_err("the entry is refused");
    match &err {
        provision::ProvisionError::EntryRefused { path, reason, .. } => {
            assert_eq!(path, &root.join("file"));
            assert!(reason.contains("user.empty"), "{reason}");
        }
        other => panic!("expected the entry refused, got {other:?}"),
    }
}
