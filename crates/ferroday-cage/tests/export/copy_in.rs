//! Copying a tree into a root under an identity map, export's reverse: what
//! lands and as whom, links, names and directories the root already has, the
//! attributes and access lists carried, and what a copy refuses or cannot
//! create.

use std::path::Path;

use ferroday_cage::{IdentityMap, provision};

use super::common::xattr;
#[cfg(feature = "subid")]
use crate::{bstr, parse_tar};
use crate::{common, make_fifo, scratch};

/// A tree copied into a single-mapped rootfs lands as root, whatever the source
/// says: the child writes its own one-id map, so root inside is the caller
/// outside and no other id is representable.
#[test]
fn a_single_map_copy_lands_everything_as_root() {
    if !common::require::userns() {
        return;
    }
    let dir = scratch("copyin-single");
    let source = dir.join("source");
    std::fs::create_dir_all(source.join("etc")).unwrap();
    std::fs::write(source.join("etc/motd"), b"hello\n").unwrap();
    std::os::unix::fs::symlink("motd", source.join("etc/greeting")).unwrap();
    let rootfs = dir.join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();

    provision::CopyIn::new(&source, &rootfs)
        .run()
        .expect("the copy succeeds");

    assert_eq!(std::fs::read(rootfs.join("etc/motd")).unwrap(), b"hello\n");
    assert_eq!(
        std::fs::read_link(rootfs.join("etc/greeting")).unwrap(),
        Path::new("motd"),
    );
    // Everything the copy created is owned by the caller on the host, which is
    // what root inside a single map is.
    let caller = rustix::process::geteuid().as_raw();
    for entry in ["etc", "etc/motd", "etc/greeting"] {
        let meta = std::fs::symlink_metadata(rootfs.join(entry)).unwrap();
        assert_eq!(
            std::os::unix::fs::MetadataExt::uid(&meta),
            caller,
            "{entry} is not the caller's",
        );
    }
    let _ = provision::remove(&dir);
}

/// Modes and directory structure survive the copy, and a mode that denies the
/// owner write does not stop the directory's own contents being created.
#[test]
fn a_copy_preserves_modes_and_structure() {
    use std::os::unix::fs::PermissionsExt;

    if !common::require::userns() {
        return;
    }
    let dir = scratch("copyin-modes");
    let source = dir.join("source");
    std::fs::create_dir_all(source.join("locked")).unwrap();
    std::fs::write(source.join("locked/inside"), b"read-only home\n").unwrap();
    std::fs::write(source.join("script"), b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(source.join("script"), PermissionsExt::from_mode(0o755)).unwrap();
    // Applied on the way out of the directory, after its contents exist.
    std::fs::set_permissions(source.join("locked"), PermissionsExt::from_mode(0o555)).unwrap();
    let rootfs = dir.join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();

    provision::CopyIn::new(&source, &rootfs)
        .run()
        .expect("the copy succeeds");

    let mode = |path: &Path| ferroday_cage_testkit::scratch::mode_of(path);
    assert_eq!(mode(&rootfs.join("locked")), 0o555);
    assert_eq!(mode(&rootfs.join("script")), 0o755);
    assert_eq!(
        std::fs::read(rootfs.join("locked/inside")).unwrap(),
        b"read-only home\n",
    );
    let _ = provision::remove(&dir);
}

/// A symlink in the source pointing out of the tree is recreated as a symlink
/// and never traversed, and a copy over one in the destination writes nothing
/// where it points.
#[test]
fn a_copy_recreates_an_escaping_symlink_without_following_it() {
    if !common::require::userns() {
        return;
    }
    let dir = scratch("copyin-escape");
    let outside = dir.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("theirs"), b"not the copy's\n").unwrap();
    let source = dir.join("source");
    std::fs::create_dir_all(&source).unwrap();
    // Both shapes: a relative escape, from the source and from the root alike,
    // and an absolute one.
    let links = [
        ("relative", Path::new("../outside")),
        ("absolute", outside.as_path()),
    ];
    for (name, target) in links {
        std::os::unix::fs::symlink(target, source.join(name)).unwrap();
    }
    let rootfs = dir.join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();

    provision::CopyIn::new(&source, &rootfs)
        .run()
        .expect("the copy succeeds");

    // The links exist inside the destination, as links to what they named.
    for (name, target) in links {
        assert_eq!(std::fs::read_link(rootfs.join(name)).unwrap(), target);
    }

    // A second copy, whose source holds a directory at each name and a file in
    // it, meets the links on its way. Followed, they would lead it outside.
    for (name, _) in links {
        let second = dir.join("second").join(name);
        std::fs::create_dir_all(second.join(name)).unwrap();
        std::fs::write(second.join(name).join("planted"), b"the copy's\n").unwrap();
        provision::CopyIn::new(&second, &rootfs)
            .run()
            .expect("the directory takes the link's place");
        assert_eq!(common::entries(&rootfs.join(name)), ["planted"], "{name}");
        assert_eq!(
            common::entries(&outside),
            ["theirs"],
            "{name}: the copy wrote outside the destination",
        );
    }
    let _ = provision::remove(&dir);
}

/// The longest target Linux stores, `PATH_MAX` less its terminator, is copied
/// whole: read on the host, carried in a frame, and made by the child.
#[test]
fn a_copy_carries_the_longest_link_target_whole() {
    if !common::require::userns() {
        return;
    }
    let dir = scratch("copyin-longest-link");
    let source = dir.join("source");
    std::fs::create_dir_all(&source).unwrap();
    let longest = "l".repeat(4095);
    std::os::unix::fs::symlink(&longest, source.join("longest")).unwrap();
    let rootfs = dir.join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();

    provision::CopyIn::new(&source, &rootfs)
        .run()
        .expect("the copy succeeds");

    assert_eq!(
        std::fs::read_link(rootfs.join("longest")).unwrap(),
        Path::new(&longest),
    );
    let _ = provision::remove(&dir);
}

/// The assertion the whole thing exists for: a source entry naming a non-root
/// uid lands as that uid inside the rootfs, which `cp` running as the caller
/// cannot produce.
#[cfg(feature = "subid")]
#[test]
fn a_copy_lands_a_file_owned_by_a_non_root_target_uid() {
    use ferroday_cage::Cage;

    if !common::require::userns() {
        return;
    }
    if !common::require::range_map() {
        return;
    }
    let Some(fixture) = common::fixture_rootfs() else {
        return;
    };

    let dir = scratch("copyin-subordinate");
    let source = dir.join("source");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(source.join("probe"), b"owned\n").unwrap();

    // The source names uid 42 as an in-rootfs id. Setting it needs the map too,
    // so the fixture rootfs stamps it through a bind, exactly as the export
    // test's own fixture does.
    let cage = Cage::builder()
        .rootfs(fixture)
        .bind(&source, "/work")
        .command("/bin/sh")
        .args(["-c", "chown 42:42 /work/probe"])
        .identity_map(IdentityMap::Subordinate)
        .build()
        .expect("the sandbox should build");
    assert!(
        cage.run().expect("the sandbox should launch").success(),
        "chown in the cage failed",
    );

    let rootfs = dir.join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();
    provision::CopyIn::new(&source, &rootfs)
        .identity_map(IdentityMap::Subordinate)
        .run()
        .expect("the copy succeeds");

    // Read back through the map: the export is the instrument that reports what
    // the rootfs itself means by the ownership on disk.
    let mut out = Vec::new();
    provision::export_tar(&rootfs, &mut out, IdentityMap::Subordinate)
        .expect("the copied tree exports");
    let probe = parse_tar(&out)
        .into_iter()
        .find(|entry| entry.path == b"./probe")
        .expect("the copied file is in the archive");
    assert_eq!(probe.uid, 42, "the target uid did not survive the copy");
    assert_eq!(probe.gid, 42, "the target gid did not survive the copy");

    provision::remove(&dir).expect("the range-mapped tree should be removable");
}

/// A copy into a rootfs needing a range map that no delegate can establish is
/// reported as such, rather than as an unexplained failure inside the child.
#[test]
fn a_copy_whose_delegate_cannot_resolve_is_typed() {
    if !common::require::userns() {
        return;
    }
    let dir = scratch("copyin-unprivileged");
    let source = dir.join("source");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(source.join("probe"), b"x").unwrap();
    let rootfs = dir.join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();

    // A range the host cannot possibly have allocated: resolution fails before
    // anything is forked.
    let extent = vec![ferroday_cage::IdRange {
        inside: 0,
        outside: 4_000_000_000,
        count: 1,
    }];
    let map = IdentityMap::ranges(extent.clone(), extent);
    match provision::CopyIn::new(&source, &rootfs)
        .identity_map(map)
        .run()
    {
        Err(provision::ProvisionError::CopyUnprivileged { path, .. }) => {
            assert_eq!(path, rootfs);
        }
        other => panic!("expected a typed refusal, got {other:?}"),
    }
    let _ = provision::remove(&dir);
}

/// A copy the in-map child refuses is reported as the step the child failed at,
/// however far through the tree the walk had got.
///
/// The two sides fail in different terms. The child stops at the entry it could
/// not create; the parent, still streaming, learns of it only as a frame write
/// that could not be delivered. Which one the caller was told used to depend on
/// the size of the tree: one that fit the pipe's buffer let the walk run to the
/// end and the child's record be read, while anything larger blocked, took the
/// broken pipe, and reported that instead — the wrong way round, since the large
/// tree is where the diagnostic is worth most.
#[test]
fn a_copy_the_child_refuses_reports_the_childs_own_step() {
    if !common::require::userns() {
        return;
    }
    let dir = scratch("copyin-child-step");
    let source = dir.join("source");
    let rootfs = dir.join("rootfs");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(source.join("a-file"), b"a file\n").unwrap();
    // The destination holds a directory with something in it where the source
    // holds a file. A copy replaces a file, a link, a pipe or an empty
    // directory at a file's name, never a directory with contents, so the
    // child's removal answers ENOTEMPTY and it exits at once.
    std::fs::create_dir_all(rootfs.join("a-file/occupied")).unwrap();
    // Sorted after the refused entry and larger than a pipe's 64 KiB buffer, so
    // the walk is still writing long after the child is gone and the parent
    // takes the broken pipe rather than reaching the end of the tree.
    std::fs::write(source.join("z-large"), vec![b'x'; 256 * 1024]).unwrap();

    match provision::CopyIn::new(&source, &rootfs).run() {
        Err(provision::ProvisionError::Io {
            op,
            path,
            source: cause,
            ..
        }) => {
            assert_eq!(op, "creating a file");
            assert_eq!(path, rootfs.join("a-file"), "the entry it was met on");
            assert_eq!(
                cause.raw_os_error(),
                Some(rustix::io::Errno::NOTEMPTY.raw_os_error()),
                "the child's errno is carried through: {cause}"
            );
        }
        other => panic!("expected the child's own step, got {other:?}"),
    }
    let _ = provision::remove(&dir);
}

/// A copy adds to the directories a root already has without rewriting them.
///
/// The source here is staged the way a caller under umask 077 stages one, with
/// every directory `0700`, and stamped with a time of its own. The root's own
/// `/etc` and home directory keep their modes, and their modification times are
/// the kernel's account of the entries added rather than the source's.
#[test]
fn a_copy_keeps_the_directories_the_root_already_has() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    if !common::require::userns() {
        return;
    }
    let stamp = |path: &Path, seconds: i64| {
        let time = rustix::fs::Timespec {
            tv_sec: seconds,
            tv_nsec: 0,
        };
        rustix::fs::utimensat(
            rustix::fs::CWD,
            path,
            &rustix::fs::Timestamps {
                last_access: time,
                last_modification: time,
            },
            rustix::fs::AtFlags::empty(),
        )
        .expect("the time is settable");
    };
    const SOURCE_TIME: i64 = 1_200_000_000;

    let dir = scratch("copyin-adopt");
    let rootfs = dir.join("rootfs");
    for (path, mode) in [("etc", 0o755), ("home", 0o755), ("home/alice", 0o750)] {
        std::fs::create_dir_all(rootfs.join(path)).unwrap();
        std::fs::set_permissions(rootfs.join(path), PermissionsExt::from_mode(mode)).unwrap();
    }
    let source = dir.join("source");
    std::fs::create_dir_all(source.join("etc")).unwrap();
    std::fs::create_dir_all(source.join("home/alice")).unwrap();
    std::fs::write(source.join("etc/motd"), b"hello\n").unwrap();
    std::fs::write(source.join("home/alice/.profile"), b"umask 022\n").unwrap();
    for path in ["home/alice", "home", "etc"] {
        std::fs::set_permissions(source.join(path), PermissionsExt::from_mode(0o700)).unwrap();
        stamp(&source.join(path), SOURCE_TIME);
    }

    provision::CopyIn::new(&source, &rootfs)
        .run()
        .expect("the copy succeeds");

    assert_eq!(std::fs::read(rootfs.join("etc/motd")).unwrap(), b"hello\n");
    assert_eq!(
        std::fs::read(rootfs.join("home/alice/.profile")).unwrap(),
        b"umask 022\n",
    );
    for (path, mode) in [("etc", 0o755), ("home", 0o755), ("home/alice", 0o750)] {
        let meta = std::fs::metadata(rootfs.join(path)).unwrap();
        assert_eq!(meta.mode() & 0o7777, mode, "{path}'s mode was rewritten");
        assert_ne!(
            meta.mtime(),
            SOURCE_TIME,
            "{path}'s modification time was rewritten"
        );
    }
    let _ = provision::remove(&dir);
}

/// An entry that is not a directory replaces an empty directory at its name, as
/// it does in an extraction and in a provisioner's overlay, and a directory with
/// something in it fails the copy rather than being emptied to make room.
#[test]
fn a_copy_replaces_an_empty_directory_and_refuses_a_full_one() {
    if !common::require::userns() {
        return;
    }
    let dir = scratch("copyin-replace-dir");
    let rootfs = dir.join("rootfs");
    let source = dir.join("source");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(source.join("file"), b"a file\n").unwrap();
    std::os::unix::fs::symlink("file", source.join("link")).unwrap();
    std::fs::write(source.join("first"), b"two names\n").unwrap();
    std::fs::hard_link(source.join("first"), source.join("second")).unwrap();
    assert!(make_fifo(&source.join("pipe")), "the source pipe is made");
    for name in ["file", "link", "first", "second", "pipe"] {
        std::fs::create_dir_all(rootfs.join(name)).unwrap();
    }

    provision::CopyIn::new(&source, &rootfs)
        .run()
        .expect("the copy replaces each empty directory");
    assert_eq!(std::fs::read(rootfs.join("file")).unwrap(), b"a file\n");
    assert_eq!(
        std::fs::read_link(rootfs.join("link")).unwrap(),
        Path::new("file")
    );
    assert_eq!(
        std::fs::read(rootfs.join("second")).unwrap(),
        b"two names\n"
    );
    assert!(
        std::os::unix::fs::FileTypeExt::is_fifo(
            &std::fs::symlink_metadata(rootfs.join("pipe"))
                .unwrap()
                .file_type()
        ),
        "the pipe replaced the directory",
    );

    let full = dir.join("full");
    std::fs::create_dir_all(full.join("file")).unwrap();
    std::fs::write(full.join("file/kept"), b"kept\n").unwrap();
    let err = provision::CopyIn::new(&source, &full)
        .run()
        .expect_err("a directory with something in it is not replaced");
    assert!(
        matches!(err, provision::ProvisionError::Io { .. }),
        "{}",
        ferroday_cage::ErrorChain::new(&err)
    );
    assert_eq!(std::fs::read(full.join("file/kept")).unwrap(), b"kept\n");
    let _ = provision::remove(&dir);
}

/// A copy into a range-mapped root leaves the owner of a directory the root
/// already has alone: a file under a user's home does not re-own the home.
#[cfg(feature = "subid")]
#[test]
fn a_copy_does_not_re_own_a_directory_the_root_already_has() {
    use ferroday_cage::Cage;

    if !common::require::userns() {
        return;
    }
    if !common::require::range_map() {
        return;
    }
    let Some(fixture) = common::fixture_rootfs() else {
        return;
    };

    let dir = scratch("copyin-home");
    let rootfs = dir.join("rootfs");
    std::fs::create_dir_all(rootfs.join("home/alice")).unwrap();
    // The home belongs to uid 1000 inside the root, which takes the map to set.
    let cage = Cage::builder()
        .rootfs(fixture)
        .bind(&rootfs, "/work")
        .command("/bin/sh")
        .args(["-c", "chown 1000:1000 /work/home/alice"])
        .identity_map(IdentityMap::Subordinate)
        .build()
        .expect("the sandbox should build");
    assert!(
        cage.run().expect("the sandbox should launch").success(),
        "chown in the cage failed",
    );

    let source = dir.join("source");
    std::fs::create_dir_all(source.join("home/alice")).unwrap();
    std::fs::write(source.join("home/alice/.profile"), b"umask 022\n").unwrap();
    provision::CopyIn::new(&source, &rootfs)
        .identity_map(IdentityMap::Subordinate)
        .run()
        .expect("the copy succeeds");

    let mut out = Vec::new();
    provision::export_tar(&rootfs, &mut out, IdentityMap::Subordinate)
        .expect("the copied tree exports");
    let entries = parse_tar(&out);
    let owner = |path: &[u8]| {
        let entry = entries
            .iter()
            .find(|entry| entry.path == path)
            .unwrap_or_else(|| panic!("{} is in the archive", bstr(path)));
        (entry.uid, entry.gid)
    };
    assert_eq!(
        owner(b"./home/alice/"),
        (1000, 1000),
        "the home was re-owned"
    );
    // The file itself is the copy's, at the id the caller's own file maps to.
    assert_eq!(owner(b"./home/alice/.profile"), (0, 0));

    provision::remove(&dir).expect("the range-mapped tree should be removable");
}

/// A copy into a merged-usr root lands through the root's aliases.
///
/// Such a root ships `/bin`, `/sbin`, `/lib` and `/lib64` as symbolic links into
/// `/usr`, and a source that carries any of them as a directory has to land in
/// the directory the link names. Replacing the link with a real directory would
/// orphan the dynamic linker; refusing it would refuse every such copy.
#[test]
fn a_copy_into_a_merged_usr_root_lands_through_its_aliases() {
    if !common::require::userns() {
        return;
    }
    let dir = scratch("copyin-usrmerge");
    let rootfs = dir.join("rootfs");
    let aliases = ["bin", "sbin", "lib", "lib64"];
    for alias in aliases {
        std::fs::create_dir_all(rootfs.join("usr").join(alias)).unwrap();
        std::os::unix::fs::symlink(format!("usr/{alias}"), rootfs.join(alias)).unwrap();
    }
    let source = dir.join("source");
    for alias in aliases {
        std::fs::create_dir_all(source.join(alias)).unwrap();
        std::fs::write(source.join(alias).join("probe"), alias.as_bytes()).unwrap();
    }
    // Two names for one file, both reached through an alias.
    std::fs::hard_link(source.join("bin/probe"), source.join("sbin/probe-link")).unwrap();

    provision::CopyIn::new(&source, &rootfs)
        .run()
        .expect("the copy succeeds");

    for alias in aliases {
        assert!(
            std::fs::symlink_metadata(rootfs.join(alias))
                .unwrap()
                .file_type()
                .is_symlink(),
            "/{alias} was replaced by a directory",
        );
        assert_eq!(
            std::fs::read(rootfs.join("usr").join(alias).join("probe")).unwrap(),
            alias.as_bytes(),
        );
    }
    let ino = |path: &str| {
        std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(rootfs.join(path)).unwrap())
    };
    assert_eq!(ino("usr/sbin/probe-link"), ino("usr/bin/probe"));
    let _ = provision::remove(&dir);
}

/// Two names for one file in a source that is not merged, `bin/x` and
/// `usr/bin/x`, are one name in a merged-usr root, where `bin` is a link to
/// `usr/bin`. The second arrives as a link onto a name already holding its
/// file, which is already done; replacing the name would remove the file.
#[test]
fn a_copy_of_two_names_one_alias_joins_into_one_keeps_the_file() {
    if !common::require::userns() {
        return;
    }
    let dir = scratch("copyin-hardlink-alias");
    let rootfs = dir.join("rootfs");
    std::fs::create_dir_all(rootfs.join("usr/bin")).unwrap();
    std::os::unix::fs::symlink("usr/bin", rootfs.join("bin")).unwrap();
    let source = dir.join("source");
    std::fs::create_dir_all(source.join("bin")).unwrap();
    std::fs::create_dir_all(source.join("usr/bin")).unwrap();
    std::fs::write(source.join("bin/x"), b"#!/bin/sh\n").unwrap();
    std::fs::hard_link(source.join("bin/x"), source.join("usr/bin/x")).unwrap();

    let report = provision::CopyIn::new(&source, &rootfs)
        .run()
        .expect("the copy succeeds");
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    assert_eq!(
        std::fs::read(rootfs.join("usr/bin/x")).unwrap(),
        b"#!/bin/sh\n"
    );
    let _ = provision::remove(&dir);
}

/// Several names for one file arrive as one file with several names.
///
/// The round trip is the point: an `Export` coalesces hard links, so a `CopyIn`
/// that did not would turn N names into N independent files with the data
/// duplicated and the sharing gone. Debian rootfs trees carry these.
#[test]
fn a_copy_keeps_several_names_for_one_file() {
    use std::os::unix::fs::MetadataExt;

    if !common::require::userns() {
        return;
    }
    let dir = scratch("copyin-hardlink");
    let source = dir.join("source");
    // The links sit in three different directories, so the anchor the copy
    // records is a path rather than a name, and the walk has to carry it out of
    // the directory it was recorded in.
    std::fs::create_dir_all(source.join("usr/bin")).unwrap();
    std::fs::create_dir_all(source.join("usr/sbin")).unwrap();
    std::fs::write(source.join("usr/bin/busybox"), b"#!/multi-call\n").unwrap();
    std::fs::hard_link(source.join("usr/bin/busybox"), source.join("usr/bin/ls")).unwrap();
    std::fs::hard_link(source.join("usr/bin/busybox"), source.join("usr/sbin/init")).unwrap();
    // A file with a single name must not be recorded as an anchor, or the table
    // would hold the whole tree.
    std::fs::write(source.join("usr/bin/alone"), b"solo\n").unwrap();
    let rootfs = dir.join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();

    let report = provision::CopyIn::new(&source, &rootfs)
        .run()
        .expect("the copy succeeds");
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);

    let ino = |name: &str| {
        std::fs::symlink_metadata(rootfs.join(name))
            .unwrap_or_else(|err| panic!("{name}: {err}"))
            .ino()
    };
    let anchor = ino("usr/bin/busybox");
    assert_eq!(
        ino("usr/bin/ls"),
        anchor,
        "a second name is a separate file"
    );
    assert_eq!(
        ino("usr/sbin/init"),
        anchor,
        "a name in another directory is a separate file",
    );
    assert_ne!(ino("usr/bin/alone"), anchor);
    assert_eq!(
        std::fs::symlink_metadata(rootfs.join("usr/bin/busybox"))
            .unwrap()
            .nlink(),
        3,
        "the link count does not match the names",
    );
    assert_eq!(
        std::fs::read(rootfs.join("usr/sbin/init")).unwrap(),
        b"#!/multi-call\n",
        "a linked name does not read back as the file",
    );

    // The data was streamed once. A copy that wrote each name independently
    // would have sent it three times.
    let mut source_names = 0;
    for entry in std::fs::read_dir(rootfs.join("usr/bin")).unwrap() {
        source_names += usize::from(entry.unwrap().file_name() != "alone");
    }
    assert_eq!(source_names, 2);
}

/// A named pipe is copied rather than dropped: an unprivileged process creates
/// one perfectly well, and the extraction path already does.
#[test]
fn a_copy_creates_a_named_pipe() {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    if !common::require::userns() {
        return;
    }
    let dir = scratch("copyin-fifo");
    let source = dir.join("source");
    std::fs::create_dir_all(&source).unwrap();
    let fifo = source.join("initctl");
    if !make_fifo(&fifo) {
        common::require::FILESYSTEM.skip("this filesystem will not hold a named pipe");
        return;
    }
    // A mode the copy does not create the pipe at, so it is the one the copy
    // applies afterwards that the assertion reads.
    std::fs::set_permissions(&fifo, PermissionsExt::from_mode(0o640)).unwrap();
    let rootfs = dir.join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();

    let report = provision::CopyIn::new(&source, &rootfs)
        .run()
        .expect("the copy succeeds");
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);

    let meta = std::fs::symlink_metadata(rootfs.join("initctl")).expect("the pipe was created");
    assert!(meta.file_type().is_fifo(), "{meta:?}");
    assert_eq!(meta.permissions().mode() & 0o7777, 0o640);
}

/// A copy gives each entry the attributes it carries, `user.` ones and access
/// control lists, a list with a mask and named entries included, and a
/// directory's default list. Under the single map the caller's own ids are the
/// rootfs's root, so a list naming the caller names the rootfs's root inside
/// and reads back from the host exactly as the source's does.
#[test]
fn a_copy_carries_user_attributes_and_access_control_lists() {
    use std::os::unix::fs::PermissionsExt;

    if !common::require::userns() {
        return;
    }
    let dir = scratch("copyin-attributes");
    let source = dir.join("source");
    let shared = source.join("shared");
    std::fs::create_dir_all(&shared).unwrap();
    let notes = shared.join("notes");
    std::fs::write(&notes, b"for the group\n").unwrap();
    let uid = rustix::process::geteuid().as_raw();
    let gid = rustix::process::getegid().as_raw();
    let access = xattr::acl(&[
        (0x01, 6, xattr::NO_ID),
        (0x02, 4, uid),
        (0x04, 0, xattr::NO_ID),
        (0x08, 4, gid),
        (0x10, 4, xattr::NO_ID),
        (0x20, 0, xattr::NO_ID),
    ]);
    if !xattr::set(&notes, xattr::ACCESS_ACL, &access) {
        common::require::FILESYSTEM.skip("this filesystem holds no POSIX access control lists");
        return;
    }
    if !xattr::set(&notes, "user.comment", b"kept") {
        common::require::FILESYSTEM.skip("this filesystem holds no user extended attributes");
        return;
    }
    let default = xattr::acl(&[
        (0x01, 7, xattr::NO_ID),
        (0x02, 5, uid),
        (0x04, 5, xattr::NO_ID),
        (0x10, 5, xattr::NO_ID),
        (0x20, 0, xattr::NO_ID),
    ]);
    assert!(xattr::set(&shared, xattr::DEFAULT_ACL, &default));
    assert!(xattr::set(&shared, "user.purpose", b"sharing"));
    let rootfs = dir.join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();

    let report = provision::CopyIn::new(&source, &rootfs)
        .run()
        .expect("the copy succeeds");
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    assert!(report.attributes.is_empty(), "{:?}", report.attributes);

    let copied = rootfs.join("shared/notes");
    for name in [xattr::ACCESS_ACL, "user.comment"] {
        assert_eq!(
            xattr::get(&copied, name),
            xattr::get(&notes, name),
            "{name}"
        );
    }
    for name in [xattr::DEFAULT_ACL, "user.purpose"] {
        assert_eq!(
            xattr::get(&rootfs.join("shared"), name),
            xattr::get(&shared, name),
            "{name}",
        );
    }
    // The mode shows the mask, as the source's does.
    assert_eq!(
        std::fs::symlink_metadata(&copied)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640,
    );
}

/// An access control list naming a user the map has no id for cannot be
/// carried as it stands, and is named in the report. It is carried without
/// that user's entry: the mask still bounds the owning group, which keeps the
/// nothing the list gave it although the mode's group bits show the mask.
#[test]
fn a_copy_names_a_list_naming_an_unmapped_id_and_carries_the_rest() {
    use std::os::unix::fs::PermissionsExt;

    if !common::require::userns() {
        return;
    }
    let dir = scratch("copyin-attributes-unmapped");
    let source = dir.join("source");
    std::fs::create_dir_all(&source).unwrap();
    let secret = source.join("secret");
    std::fs::write(&secret, b"for one user\n").unwrap();
    // Any user but the caller is one the single map has no id for.
    let other = rustix::process::geteuid().as_raw().wrapping_add(4242);
    let access = xattr::acl(&[
        (0x01, 6, xattr::NO_ID),
        (0x02, 6, other),
        (0x04, 0, xattr::NO_ID),
        (0x10, 6, xattr::NO_ID),
        (0x20, 0, xattr::NO_ID),
    ]);
    if !xattr::set(&secret, xattr::ACCESS_ACL, &access) {
        common::require::FILESYSTEM.skip("this filesystem holds no POSIX access control lists");
        return;
    }
    assert_eq!(
        std::fs::symlink_metadata(&secret)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o660,
        "the source's mode shows the mask",
    );
    let rootfs = dir.join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();

    let report = provision::CopyIn::new(&source, &rootfs)
        .run()
        .expect("the copy succeeds");
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    assert_eq!(report.attributes.len(), 1, "{:?}", report.attributes);
    let skipped = &report.attributes[0];
    assert_eq!(skipped.path, secret);
    assert_eq!(skipped.name, xattr::ACCESS_ACL);
    assert_eq!(skipped.reason, provision::AttributeSkip::UnmappedId);
    assert!(
        skipped.reason.to_string().contains("identity map"),
        "{}",
        skipped.reason,
    );

    let copied = rootfs.join("secret");
    assert_eq!(
        xattr::get(&copied, xattr::ACCESS_ACL),
        Some(xattr::acl(&[
            (0x01, 6, xattr::NO_ID),
            (0x04, 0, xattr::NO_ID),
            (0x10, 6, xattr::NO_ID),
            (0x20, 0, xattr::NO_ID),
        ])),
    );
    assert_eq!(
        std::fs::symlink_metadata(&copied)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o660,
    );
}

/// An entry the copy cannot create is named in the report rather than dropped
/// in silence.
#[test]
fn a_copy_names_what_it_could_not_create() {
    if !common::require::userns() {
        return;
    }
    let dir = scratch("copyin-skipped");
    let source = dir.join("source");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(source.join("kept"), b"ordinary\n").unwrap();
    // A socket is the case an unprivileged process can create and the copy
    // still declines, so it is the one that has to be reported rather than
    // explained away by a missing privilege.
    let socket = source.join("control.sock");
    let _listener =
        std::os::unix::net::UnixListener::bind(&socket).expect("the socket is bindable");

    let rootfs = dir.join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();

    let report = provision::CopyIn::new(&source, &rootfs)
        .run()
        .expect("the copy succeeds");

    assert_eq!(report.skipped.len(), 1, "{:?}", report.skipped);
    assert_eq!(report.skipped[0].path, socket);
    assert_eq!(report.skipped[0].kind, provision::SkippedKind::Socket);
    // The reason travels with the entry, so a caller can log it without a
    // match of its own.
    assert!(
        format!("{}", report.skipped[0].kind).contains("socket"),
        "{}",
        report.skipped[0].kind,
    );
    assert!(
        rootfs.join("kept").exists(),
        "the ordinary entry was copied"
    );
    assert!(!rootfs.join("control.sock").exists());
}
