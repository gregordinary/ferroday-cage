use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;

use ferroday_cage_testkit::scratch::Scratch;
use ferroday_cage_testkit::tar::Tar;
use ferroday_cage_testkit::xattr::{self, NO_ID};

use super::{Extraction, Placement};
use crate::provision::tar::TarReader;

/// Extracts `archive` into `upper` as an overlay upper over `base`,
/// returning every path the hook was shown.
fn extract_over(
    upper: &Path,
    base: &Path,
    archive: &[u8],
) -> Result<Vec<String>, crate::provision::ProvisionError> {
    let mut seen = Vec::new();
    let mut extraction = Extraction::new(upper)?.over(Some(base))?;
    extraction.extract(
        &mut TarReader::in_memory(archive),
        &mut |_, components| {
            seen.push(String::from_utf8(components.join(&b'/')).unwrap());
            Ok(Placement::Write)
        },
        &mut || false,
    )?;
    extraction.finalize()?;
    Ok(seen)
}

/// A merged-usr base, as a Gentoo stage3 lays it out: `lib64` and `sbin`
/// are links into `usr`, and `usr/sbin` is a link beside `usr/bin`.
fn merged_usr_base(scratch: &Scratch) -> std::path::PathBuf {
    let base = scratch.join("base");
    fs::create_dir_all(base.join("usr/lib64")).unwrap();
    fs::create_dir_all(base.join("usr/bin")).unwrap();
    fs::write(base.join("usr/lib64/ld-linux-x86-64.so.2"), b"loader").unwrap();
    fs::write(base.join("usr/bin/sh"), b"shell").unwrap();
    symlink("usr/lib64", base.join("lib64")).unwrap();
    symlink("usr/bin", base.join("sbin")).unwrap();
    symlink("bin", base.join("usr/sbin")).unwrap();
    fs::set_permissions(base.join("usr/lib64"), fs::Permissions::from_mode(0o750)).unwrap();
    base
}

/// The paths under `dir`, recursively, without following a link.
fn listing(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(at) = pending.pop() {
        for entry in fs::read_dir(&at).unwrap() {
            let path = entry.unwrap().path();
            found.push(path.strip_prefix(dir).unwrap().display().to_string());
            if fs::symlink_metadata(&path).unwrap().is_dir() {
                pending.push(path);
            }
        }
    }
    found.sort();
    found
}

#[test]
fn a_lists_names_are_the_accounts_of_the_trees_the_extraction_holds() {
    // The trees are opened once and everything is written and read through
    // what was opened. A path that names another directory by the time an
    // entry's list names an account answers nothing about the root.
    use ferroday_cage_testkit::tar::pax_record;

    for swapped in ["upper", "base"] {
        let scratch = Scratch::for_test("layered", "held-accounts");
        if !xattr::holds_acls(&scratch) {
            ferroday_cage_testkit::require::FILESYSTEM
                .skip("this filesystem holds no POSIX access control lists");
            return;
        }
        let (upper, base) = (scratch.join("upper"), scratch.join("base"));
        for tree in [&upper, &base] {
            fs::create_dir_all(tree.join("etc")).unwrap();
        }
        fs::write(
            scratch.join(swapped).join("etc/passwd"),
            b"admin:x:0:0::/root:/bin/sh\n",
        )
        .unwrap();
        let text: &[u8] = b"user::rw-\nuser:admin:rw-\ngroup::---\nmask::rw-\nother::---\n";
        let value = xattr::acl(&[
            (0x01, 6, NO_ID),
            (0x02, 6, 0),
            (0x04, 0, NO_ID),
            (0x10, 6, NO_ID),
            (0x20, 0, NO_ID),
        ]);
        let records = [
            pax_record(b"SCHILY.xattr.system.posix_acl_access", value),
            pax_record(b"SCHILY.acl.access", text),
        ]
        .concat();
        let mut tar = Tar::new();
        tar.pax(&records);
        tar.file("named", 0o660, b"x");

        let mut extraction = Extraction::new(&upper).unwrap().over(Some(&base)).unwrap();
        let aside = scratch.join("aside");
        fs::rename(scratch.join(swapped), &aside).unwrap();
        fs::create_dir(scratch.join(swapped)).unwrap();
        extraction
            .extract(
                &mut TarReader::in_memory(&tar.finish()[..]),
                &mut |_, _| Ok(Placement::Write),
                &mut || false,
            )
            .unwrap_or_else(|err| panic!("{swapped}: {err}"));
        extraction
            .finalize()
            .unwrap_or_else(|err| panic!("{swapped}: {err}"));
    }
}

#[test]
fn an_increments_own_closed_directory_is_opened_through_the_bases_links() {
    if !ferroday_cage_testkit::require::not_root("no mode denies root") {
        return;
    }
    let close = |path: &Path, mode| {
        let dir = fs::File::open(path).unwrap();
        dir.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000))
            .unwrap();
        dir.set_permissions(fs::Permissions::from_mode(mode))
            .unwrap();
    };
    let assert_closed = |path: &Path, mode| {
        let held = fs::symlink_metadata(path).unwrap();
        assert_eq!((held.mode() & 0o7777, held.mtime()), (mode, 1_600_000_000));
    };
    // The upper holds `usr/lib64` from an earlier extraction and not yet the
    // base's link to it, which the walk carries up on the way there.
    let scratch = Scratch::for_test("extract", "reach-layered");
    let (base, upper) = (scratch.join("base"), scratch.join("upper"));
    fs::create_dir_all(base.join("usr/lib64/deep")).unwrap();
    fs::write(base.join("usr/lib64/loader"), b"loader").unwrap();
    close(&base.join("usr/lib64"), 0o511);
    symlink("/usr/lib64", base.join("lib64")).unwrap();
    fs::create_dir_all(upper.join("usr/lib64")).unwrap();
    close(&upper.join("usr/lib64"), 0o500);
    close(&upper.join("usr"), 0o400);

    let mut archive = Tar::new();
    archive
        .file("lib64/library", 0o644, b"library")
        .file("lib64/deep/file", 0o644, b"file");
    extract_over(&upper, &base, &archive.finish()).expect("the increment lands");

    assert_eq!(
        fs::read_link(upper.join("lib64")).unwrap(),
        Path::new("/usr/lib64")
    );
    assert_closed(&upper.join("usr"), 0o400);
    fs::set_permissions(upper.join("usr"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_closed(&upper.join("usr/lib64"), 0o500);
    assert_eq!(
        fs::read(upper.join("usr/lib64/library")).unwrap(),
        b"library"
    );
    assert_eq!(
        fs::read(upper.join("usr/lib64/deep/file")).unwrap(),
        b"file"
    );
    // The base is read and never written.
    assert_closed(&base.join("usr/lib64"), 0o511);
}

#[test]
fn an_extraction_that_ends_early_settles_what_it_carried_up() {
    // The upper can be one its caller keeps, and a directory of the base's left
    // there at the mode it was carried at hides the base's own. A later run
    // would find it there and carry nothing.
    use crate::provision::ProvisionError;

    let scratch = Scratch::for_test("extract-layered", "ended-early");
    let base = base_with_a_tool(&scratch);
    let mut tar = Tar::new();
    tar.file("opt/tool/first", 0o644, b"x")
        .file("opt/tool/../second", 0o644, b"x");
    let upper = scratch.join("refused");
    fs::create_dir(&upper).unwrap();
    let err = extract_over(&upper, &base, &tar.finish()).expect_err("the second entry climbs");
    assert!(matches!(err, ProvisionError::EntryUnsafe { .. }), "{err}");
    assert!(upper.join("opt/tool/first").exists());
    tool_is_as_the_base_has_it(&upper, &base);

    // Between two archives, where the caller stops without a failure.
    let upper = scratch.join("dropped");
    fs::create_dir(&upper).unwrap();
    let mut tar = Tar::new();
    tar.file("opt/tool/first", 0o644, b"x");
    let mut extraction = Extraction::new(&upper).unwrap().over(Some(&base)).unwrap();
    extraction
        .extract(
            &mut TarReader::in_memory(&tar.finish()[..]),
            &mut |_, _| Ok(Placement::Write),
            &mut || false,
        )
        .unwrap();
    drop(extraction);
    tool_is_as_the_base_has_it(&upper, &base);
}

#[test]
fn an_entry_whose_parent_is_the_last_ones_is_placed_where_the_name_leads_by_then() {
    let scratch = Scratch::for_test("extract-layered", "last-parent");
    let (upper, base) = (scratch.join("upper"), scratch.join("base"));
    fs::create_dir(&upper).unwrap();
    for held in ["one", "two"] {
        fs::create_dir_all(base.join("opt").join(held)).unwrap();
    }
    let mut tar = Tar::new();
    tar.symlink("opt/now", "one")
        .file("opt/now/a", 0o644, b"a")
        .file("opt/now/b", 0o644, b"b")
        .symlink("opt/now", "two")
        .file("opt/now/a", 0o644, b"c")
        .dir("opt/now/deep", 0o755)
        .file("opt/now/b", 0o644, b"d");
    extract_over(&upper, &base, &tar.finish()).expect("every parent is a directory");
    for (at, holds) in [
        ("one/a", b"a"),
        ("one/b", b"b"),
        ("two/a", b"c"),
        ("two/b", b"d"),
    ] {
        assert_eq!(fs::read(upper.join("opt").join(at)).unwrap(), holds, "{at}");
    }
}

#[test]
fn a_file_that_replaces_a_link_its_own_parent_resolved_through_ends_the_chain_there() {
    // `d/l` leads to `d`, so the second entry of `d/l` is `d/l` itself: a file
    // from then on, which the third entry's parent cannot be.
    let scratch = Scratch::for_test("extract-layered", "own-parent");
    let (upper, base) = (scratch.join("upper"), scratch.join("base"));
    fs::create_dir(&upper).unwrap();
    fs::create_dir_all(base.join("d")).unwrap();
    let mut tar = Tar::new();
    tar.symlink("d/l", ".")
        .file("d/l/a", 0o644, b"a")
        .file("d/l/l", 0o644, b"l")
        .file("d/l/b", 0o644, b"b");
    let err = extract_over(&upper, &base, &tar.finish()).expect_err("the parent is a file");
    assert!(
        crate::ErrorChain::new(&err)
            .to_string()
            .contains("a parent component is not a directory"),
        "{err}",
    );
    assert_eq!(fs::read(upper.join("d/l")).unwrap(), b"l");
    assert!(!upper.join("d/b").exists());
}

#[test]
fn an_increment_lands_deeper_than_the_descriptor_limit() {
    // The walk through the merged view holds the deepest directories it is in
    // and no more, and goes back up past those it let go, as a link out of the
    // bottom of the chain sends it. In a child process, whose own limit it is.
    use ferroday_cage_testkit::tar::pax_record;

    const DEEP: &str = "FERRODAY_CAGE_TEST_DEEP_INCREMENT";
    const DEPTH: usize = 400;
    let chain = "d/".repeat(DEPTH);
    if let Some(scratch) = std::env::var_os(DEEP) {
        let scratch = Path::new(&scratch);
        let limit = rustix::process::Rlimit {
            current: Some(128),
            maximum: Some(128),
        };
        rustix::process::setrlimit(rustix::process::Resource::Nofile, limit)
            .expect("the descriptor limit lowers");
        let mut tar = Tar::new();
        tar.pax(&pax_record(b"path", format!("{chain}file")))
            .file("deep", 0o644, b"deep")
            .pax(&pax_record(b"path", format!("{chain}up/file")))
            .file("back-up", 0o644, b"back up");
        extract_over(&scratch.join("upper"), &scratch.join("base"), &tar.finish())
            .expect("the increment extracts");
        return;
    }

    let scratch = Scratch::for_test("extract-layered", "deep");
    let (upper, base) = (scratch.join("upper"), scratch.join("base"));
    fs::create_dir(&upper).unwrap();
    fs::create_dir_all(base.join(&chain)).unwrap();
    // Up past everything the walk holds, and down again beside it.
    let up = DEPTH - 10;
    symlink(
        format!("{}other", "../".repeat(up)),
        base.join(&chain).join("up"),
    )
    .unwrap();
    let beside = format!("{}other", "d/".repeat(DEPTH - up));
    fs::create_dir(base.join(&beside)).unwrap();
    let child = ferroday_cage_testkit::process::run_bounded(
        ferroday_cage_testkit::process::rerun(&ferroday_cage_testkit::test_name!(
            an_increment_lands_deeper_than_the_descriptor_limit
        ))
        .env(DEEP, scratch.path()),
        std::time::Duration::from_secs(120),
    );
    assert!(
        child.status.success(),
        "{}\n{}{}",
        child.status,
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr),
    );
    assert_eq!(fs::read(upper.join(&chain).join("file")).unwrap(), b"deep");
    assert_eq!(
        fs::read(upper.join(&beside).join("file")).unwrap(),
        b"back up"
    );
}

/// A base holding `opt/tool`, both directories at a mode no directory is made
/// with.
fn base_with_a_tool(scratch: &Scratch) -> std::path::PathBuf {
    let base = scratch.join("base");
    fs::create_dir_all(base.join("opt/tool")).unwrap();
    for dir in ["opt", "opt/tool"] {
        fs::set_permissions(base.join(dir), fs::Permissions::from_mode(0o751)).unwrap();
    }
    base
}

/// Asserts that `upper` holds the directories of [`base_with_a_tool`] with the
/// base's own modes and times.
#[track_caller]
fn tool_is_as_the_base_has_it(upper: &Path, base: &Path) {
    for dir in ["opt", "opt/tool"] {
        let (held, below) = (
            fs::metadata(upper.join(dir)).unwrap(),
            fs::metadata(base.join(dir)).unwrap(),
        );
        assert_eq!(held.mode() & 0o7777, 0o751, "{dir}");
        assert_eq!(
            (held.mtime(), held.mtime_nsec()),
            (below.mtime(), below.mtime_nsec()),
            "{dir}"
        );
    }
}

#[test]
fn a_tree_laid_in_part_settles_what_it_carried_up() {
    // As an extraction that ends early does: the walk's second entry is a file
    // where the base holds a directory, which refuses it.
    use super::overlay::TreeOverlay;
    use crate::provision::identity::Ownership;

    let scratch = Scratch::for_test("extract-layered", "laid-in-part");
    let base = base_with_a_tool(&scratch);
    let upper = scratch.join("laid");
    fs::create_dir(&upper).unwrap();
    let source = scratch.join("source");
    fs::create_dir_all(source.join("opt/tool")).unwrap();
    fs::write(source.join("opt/tool/first"), b"x").unwrap();
    fs::create_dir(base.join("var")).unwrap();
    fs::write(
        source.join("var"),
        b"a file where the base holds a directory",
    )
    .unwrap();
    TreeOverlay::new(&upper, &source)
        .over(Some((&base, &Ownership::default())))
        .run()
        .expect_err("the base holds a directory at the second entry's name");
    assert!(upper.join("opt/tool/first").exists());
    tool_is_as_the_base_has_it(&upper, &base);
}

#[test]
fn an_increment_lands_through_the_bases_merged_usr_links() {
    // The binhost's lvm2 ships `lib64/libdevmapper.so.1.02` and
    // `sbin/dmsetup`. In a bare upper those become real directories, and
    // the overlay shows a real directory over the base's link, so the
    // merged `/lib64` would hold libdevmapper and lose the loader.
    let scratch = Scratch::for_test("extract-layered", "merged-usr");
    let base = merged_usr_base(&scratch);
    let before = listing(&base);
    let upper = scratch.join("upper");
    fs::create_dir(&upper).unwrap();

    let mut tar = Tar::new();
    tar.dir("lib64/", 0o755)
        .file("lib64/libdevmapper.so.1.02", 0o755, b"library")
        .symlink("lib64/libdevmapper.so", "libdevmapper.so.1.02")
        .dir("sbin/", 0o755)
        .file("sbin/dmsetup", 0o755, b"tool")
        .file("usr/sbin/lvm", 0o755, b"lvm");
    let seen = extract_over(&upper, &base, &tar.finish()).expect("the increment extracts");

    // Each entry landed where the base's links point, inside the upper.
    assert_eq!(
        fs::read(upper.join("usr/lib64/libdevmapper.so.1.02")).unwrap(),
        b"library"
    );
    assert_eq!(
        fs::read_link(upper.join("usr/lib64/libdevmapper.so")).unwrap(),
        Path::new("libdevmapper.so.1.02"),
    );
    assert_eq!(fs::read(upper.join("usr/bin/dmsetup")).unwrap(), b"tool");
    assert_eq!(fs::read(upper.join("usr/bin/lvm")).unwrap(), b"lvm");
    // The links the walk passed through are the upper's now too, as the
    // base spells them, so the merged view keeps them links.
    for (link, target) in [
        ("lib64", "usr/lib64"),
        ("sbin", "usr/bin"),
        ("usr/sbin", "bin"),
    ] {
        assert_eq!(
            fs::read_link(upper.join(link)).unwrap(),
            Path::new(target),
            "{link}",
        );
    }
    // A directory carried up from the base keeps the base's mode.
    assert_eq!(
        fs::metadata(upper.join("usr/lib64")).unwrap().mode() & 0o7777,
        0o750,
    );
    // What a package database records is the archive's own path.
    assert_eq!(
        seen,
        [
            "lib64",
            "lib64/libdevmapper.so.1.02",
            "lib64/libdevmapper.so",
            "sbin",
            "sbin/dmsetup",
            "usr/sbin/lvm",
        ],
    );
    // And the base was only read.
    assert_eq!(listing(&base), before);
}

#[test]
fn a_link_the_increment_ships_over_the_bases_own_is_the_increments() {
    // The increment's own entry supersedes the base's at the name, and
    // what it ships beneath resolves through the increment's link.
    let scratch = Scratch::for_test("extract-layered", "own-link");
    let base = merged_usr_base(&scratch);
    let upper = scratch.join("upper");
    fs::create_dir(&upper).unwrap();

    let mut tar = Tar::new();
    tar.symlink("lib64", "usr/lib64")
        .file("lib64/libz.so.1", 0o755, b"zlib");
    extract_over(&upper, &base, &tar.finish()).expect("the increment extracts");

    assert_eq!(
        fs::read_link(upper.join("lib64")).unwrap(),
        Path::new("usr/lib64")
    );
    assert_eq!(
        fs::read(upper.join("usr/lib64/libz.so.1")).unwrap(),
        b"zlib"
    );
}

#[test]
fn the_longest_link_target_is_carried_up_and_followed_whole() {
    // The longest target Linux stores, `PATH_MAX` less its terminator. Each
    // `./` of it stays where it is, so its last byte alone names where it
    // leads: read short, it would lead to the root. The base's link is
    // carried up into the upper and followed, and the upper's own is followed
    // as it stands. Each leads to a directory only the base holds, which the
    // walk carries up with the base's mode; one made after a walk that read
    // the link short would have a mode of its own.
    let scratch = Scratch::for_test("extract-layered", "longest-link");
    let base = scratch.join("base");
    let upper = scratch.join("upper");
    fs::create_dir(&upper).unwrap();
    let longest = |dir: &str| format!("{}{dir}", "./".repeat(2047));
    for (link, dir, layer) in [("carried", "d", &base), ("own", "e", &upper)] {
        fs::create_dir_all(base.join(dir)).unwrap();
        fs::set_permissions(base.join(dir), fs::Permissions::from_mode(0o750)).unwrap();
        assert_eq!(longest(dir).len(), 4095);
        symlink(longest(dir), layer.join(link)).unwrap();
    }

    let mut tar = Tar::new();
    tar.file("carried/f", 0o644, b"through the base's link")
        .file("own/g", 0o644, b"through the upper's link");
    extract_over(&upper, &base, &tar.finish()).expect("the increment extracts");

    for (link, dir, file, holds) in [
        ("carried", "d", "f", &b"through the base's link"[..]),
        ("own", "e", "g", &b"through the upper's link"[..]),
    ] {
        assert_eq!(
            fs::read(upper.join(dir).join(file)).unwrap(),
            holds,
            "{link}"
        );
        assert_eq!(
            fs::metadata(upper.join(dir)).unwrap().mode() & 0o7777,
            0o750,
            "{link}",
        );
        assert_eq!(
            fs::read_link(upper.join(link)).unwrap(),
            Path::new(&longest(dir)),
            "{link}",
        );
    }
}

#[test]
fn an_absolute_link_of_the_bases_resolves_inside_the_root() {
    // Debian's base-files ships `var/run -> /run`, and an Alpine root
    // carries `etc/ssl1.1/certs -> /etc/ssl/certs`. Inside the finished
    // sandbox each names the root's own directory, and that is where an
    // entry beneath one lands: in the upper's `run`, with the base's link
    // copied up beside it.
    let scratch = Scratch::for_test("extract-layered", "absolute");
    let base = scratch.join("base");
    fs::create_dir_all(base.join("run")).unwrap();
    fs::create_dir_all(base.join("var")).unwrap();
    symlink("/run", base.join("var/run")).unwrap();
    let upper = scratch.join("upper");
    fs::create_dir(&upper).unwrap();

    let mut tar = Tar::new();
    tar.dir("var/run/", 0o755)
        .file("var/run/daemon/pid", 0o644, b"1\n");
    let seen = extract_over(&upper, &base, &tar.finish()).expect("the increment extracts");

    assert_eq!(fs::read(upper.join("run/daemon/pid")).unwrap(), b"1\n");
    assert_eq!(
        fs::read_link(upper.join("var/run")).unwrap(),
        Path::new("/run"),
        "the base's link stays a link in the merged view",
    );
    assert_eq!(seen, ["var/run", "var/run/daemon/pid"]);
    assert!(!base.join("run/daemon").exists(), "the base is only read");
}

#[test]
fn a_base_link_naming_a_host_path_is_never_followed_out() {
    // A link naming a path outside the tree, absolutely or by climbing,
    // names the root's own path of that name. Where the root holds nothing
    // there the link dangles, and an entry beneath it is refused as one
    // beneath any dangling link is; nothing is written outside.
    let scratch = Scratch::for_test("extract-layered", "host-path");
    let base = scratch.join("base");
    let outside = scratch.join("outside");
    fs::create_dir_all(&base).unwrap();
    fs::create_dir_all(&outside).unwrap();
    symlink(&outside, base.join("absolute")).unwrap();
    symlink("../outside", base.join("climbing")).unwrap();

    for name in ["absolute", "climbing"] {
        let upper = scratch.join(format!("upper-{name}"));
        fs::create_dir(&upper).unwrap();
        let mut tar = Tar::new();
        tar.file(&format!("{name}/payload"), 0o644, b"x");
        let err = extract_over(&upper, &base, &tar.finish())
            .expect_err("an entry beneath a dangling link is refused");
        assert!(
            matches!(err, crate::provision::ProvisionError::EntryRefused { .. }),
            "{name}: {err:?}",
        );
    }
    assert!(fs::read_dir(&outside).unwrap().next().is_none());
}

#[test]
fn an_entry_that_is_not_a_directory_cannot_replace_one_of_the_bases() {
    // The base is never written, so its directory cannot be removed to make
    // room; a file over it would hide the base's whole directory instead.
    let scratch = Scratch::for_test("extract-layered", "file-over-dir");
    let base = scratch.join("base");
    fs::create_dir_all(base.join("etc/conf.d")).unwrap();
    fs::write(base.join("etc/conf.d/net"), b"base").unwrap();
    let upper = scratch.join("upper");
    fs::create_dir(&upper).unwrap();

    let mut tar = Tar::new();
    tar.file("etc/conf.d", 0o644, b"a file");
    let err = extract_over(&upper, &base, &tar.finish())
        .expect_err("the base's directory is not superseded");
    assert!(
        matches!(err, crate::provision::ProvisionError::EntryRefused { .. }),
        "{err:?}",
    );
}

/// Whether this filesystem holds the `user.` attributes an overlay upper
/// needs, so the opaque cases can run; a skip says so.
fn holds_user_xattrs(dir: &Path) -> bool {
    ferroday_cage_testkit::require::OVERLAY.holds(
        xattr::holds_user_attributes(dir),
        "this filesystem holds no user. attributes",
    )
}

/// The opaque marker on `dir`, if any.
fn opaque(dir: &Path) -> bool {
    let opened = fs::File::open(dir).unwrap();
    let mut value = [0u8; 2];
    matches!(
        rustix::fs::fgetxattr(&opened, "user.overlay.opaque", &mut value),
        Ok(1) if value[0] == b'y'
    )
}

#[test]
fn a_hard_link_names_its_target_through_the_bases_links() {
    // The target was written at the directory's own path, and the link to
    // it names it through a link only the base holds.
    let scratch = Scratch::for_test("extract-layered", "hard-link-alias");
    let base = merged_usr_base(&scratch);
    let upper = scratch.join("upper");
    fs::create_dir(&upper).unwrap();
    let mut tar = Tar::new();
    tar.file("usr/lib64/libz.so.1", 0o755, b"library")
        .hardlink("usr/lib64/libz.so", "lib64/libz.so.1")
        .file("usr/bin/unzip", 0o755, b"binary")
        .hardlink("usr/bin/zipinfo", "usr/sbin/unzip");
    extract_over(&upper, &base, &tar.finish()).expect("the increment extracts");
    for (one, other) in [
        ("usr/lib64/libz.so.1", "usr/lib64/libz.so"),
        ("usr/bin/unzip", "usr/bin/zipinfo"),
    ] {
        let inode = |path: &str| fs::symlink_metadata(upper.join(path)).unwrap().ino();
        assert_eq!(inode(one), inode(other), "{one}");
    }
    assert_eq!(
        fs::read_link(upper.join("lib64")).unwrap(),
        Path::new("usr/lib64"),
    );
}

#[test]
fn a_marker_on_a_directory_its_owner_cannot_read_decides_too() {
    // The overlay reads the marker as the sandbox's root, whom the mode
    // does not deny, so a directory a script made over one of the base's
    // starts empty whatever mode the script gave it.
    if !ferroday_cage_testkit::require::not_root(
        "the test needs a caller other than root, whom a directory's mode does not bind",
    ) {
        return;
    }
    let scratch = Scratch::for_test("extract-layered", "unreadable-marker");
    if !holds_user_xattrs(&scratch) {
        return;
    }
    for (name, marked) in [("marked", true), ("unmarked", false)] {
        let base = scratch.join(name).join("base");
        let upper = scratch.join(name).join("upper");
        for dir in ["srv/data", "opt", "etc"] {
            fs::create_dir_all(base.join(dir)).unwrap();
        }
        symlink("/etc", base.join("srv/conf")).unwrap();
        for dir in ["srv", "opt"] {
            let dir = upper.join(dir);
            fs::create_dir_all(&dir).unwrap();
            if marked {
                assert!(ferroday_cage_testkit::overlay::opaque(&dir));
            }
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o311)).unwrap();
        }

        let mut tar = Tar::new();
        tar.file("srv/data/new", 0o644, b"new")
            .file("srv/conf/new", 0o644, b"new");
        let extracted = extract_over(&upper, &base, &tar.finish());
        let mode = |dir: &str| {
            let stat = fs::symlink_metadata(upper.join(dir)).unwrap();
            stat.permissions().mode() & 0o7777
        };
        extracted.unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(
            mode("srv"),
            0o311,
            "{name}: the mode is the directory's own"
        );
        let conf = fs::symlink_metadata(upper.join("srv/conf")).unwrap();
        assert_eq!(
            conf.is_symlink(),
            !marked,
            "{name}: the base's link is carried only where it shows",
        );
        assert_eq!(
            upper.join("etc/new").exists(),
            !marked,
            "{name}: and followed only there",
        );

        // An entry that is not a directory replaces the marked one, which
        // hides the base's, and is refused over the base's own.
        let mut tar = Tar::new();
        tar.file("opt", 0o644, b"a file");
        let replaced = extract_over(&upper, &base, &tar.finish());
        match replaced {
            Ok(_) => assert!(marked, "{name}"),
            Err(crate::provision::ProvisionError::EntryRefused { .. }) => {
                assert!(!marked, "{name}");
                assert_eq!(mode("opt"), 0o311);
            }
            Err(err) => panic!("{name}: {err:?}"),
        }
    }
}

#[test]
fn the_overlays_own_markers_decide_what_the_base_shows() {
    let scratch = Scratch::for_test("extract-layered", "markers");
    if !holds_user_xattrs(&scratch) {
        return;
    }
    let base = scratch.join("base");
    let upper = scratch.join("upper");
    fs::create_dir_all(base.join("usr/share/doc/base-files")).unwrap();
    fs::create_dir_all(base.join("opt/vendor")).unwrap();
    symlink("vendor", base.join("opt/current")).unwrap();
    fs::create_dir_all(upper.join("usr/share")).unwrap();
    fs::create_dir_all(upper.join("opt")).unwrap();

    // A whiteout in the upper is a deletion the merged view shows: the
    // directory a later entry needs there starts empty, so it is marked
    // opaque rather than merged with the base's again.
    if !ferroday_cage_testkit::overlay::whiteout(&upper.join("usr/share/doc")) {
        return;
    }
    // An opaque directory hides the base beneath it, links included.
    assert!(ferroday_cage_testkit::overlay::opaque(&upper.join("opt")));
    // A whiteout in the base is nothing at all.
    if !ferroday_cage_testkit::overlay::whiteout(&base.join("srv")) {
        return;
    }

    let mut tar = Tar::new();
    tar.file("usr/share/doc/fresh/README", 0o644, b"new")
        .file("opt/current/tool", 0o755, b"tool")
        .file("srv/www/index", 0o644, b"index");
    extract_over(&upper, &base, &tar.finish()).expect("the increment extracts");

    let doc = upper.join("usr/share/doc");
    assert!(fs::symlink_metadata(&doc).unwrap().is_dir());
    assert!(opaque(&doc), "the replaced whiteout starts empty");
    assert_eq!(fs::read(doc.join("fresh/README")).unwrap(), b"new");

    let current = upper.join("opt/current");
    assert!(
        fs::symlink_metadata(&current).unwrap().is_dir(),
        "the base's link beneath an opaque directory is not shown, so not copied",
    );
    assert!(!upper.join("opt/vendor").exists());

    assert!(fs::symlink_metadata(upper.join("srv")).unwrap().is_dir());
    assert_eq!(fs::read(upper.join("srv/www/index")).unwrap(), b"index");
}

#[test]
fn the_merged_view_keeps_the_bases_links_and_shows_the_increment_through_them() {
    // The proof the kernel gives: the base and the upper mounted as the
    // overlay a build sandbox is rooted on.
    let Some(fixture) = ferroday_cage_testkit::fixture::fixture_rootfs(|tarball, root| {
        crate::provision::ensure(root, &mut crate::provision::Tarball::new(tarball))
    }) else {
        return;
    };
    let scratch = Scratch::for_test("extract-layered", "merged-view");
    if !ferroday_cage_testkit::require::overlay(&scratch) {
        return;
    }
    // The pinned minirootfs, made merged-usr where a stage3 is: `lib64`
    // into `usr/lib64`, and `sbin`'s contents moved into `usr/bin` with
    // `sbin` a link to it.
    let base = scratch.join("base");
    let copied = std::process::Command::new("cp")
        .arg("-a")
        .arg(fixture)
        .arg(&base)
        .status()
        .expect("cp runs");
    assert!(copied.success());
    fs::create_dir(base.join("usr/lib64")).unwrap();
    fs::write(base.join("usr/lib64/marker"), b"the base's own\n").unwrap();
    symlink("usr/lib64", base.join("lib64")).unwrap();
    for entry in fs::read_dir(base.join("sbin")).unwrap() {
        let entry = entry.unwrap();
        let moved = base.join("usr/bin").join(entry.file_name());
        if fs::symlink_metadata(&moved).is_err() {
            fs::rename(entry.path(), moved).unwrap();
        }
    }
    crate::provision::remove_tree(&base.join("sbin"), &crate::IdentityMap::Single, None)
        .expect("the copied sbin is removable");
    symlink("usr/bin", base.join("sbin")).unwrap();

    let upper = scratch.join("upper");
    fs::create_dir(&upper).unwrap();
    let mut tar = Tar::new();
    tar.dir("lib64/", 0o755)
        .file("lib64/libdevmapper.so.1.02", 0o644, b"library\n")
        .dir("sbin/", 0o755)
        .file("sbin/dmsetup", 0o755, b"#!/bin/sh\necho dmsetup\n");
    extract_over(&upper, &base, &tar.finish()).expect("the increment extracts");

    let output = crate::Cage::builder()
        .overlay_rootfs(&base, &upper)
        .command("/bin/sh")
        .args([
            "-c",
            "test -L /lib64 && test \"$(readlink /lib64)\" = usr/lib64 \
                 && test -L /sbin && test \"$(readlink /sbin)\" = usr/bin \
                 && cat /lib64/marker /usr/lib64/libdevmapper.so.1.02 \
                 && test -x /sbin/apk && /sbin/dmsetup",
        ])
        .build()
        .expect("the sandbox configuration is valid")
        .output()
        .expect("the sandbox runs");
    assert!(
        output.status.success(),
        "the merged view: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "the base's own\nlibrary\ndmsetup\n",
    );
}

/// A POSIX access control list granting the named user `named` and the
/// directory's own owner, group, and others, in the kernel's extended
/// attribute encoding: a version, then each entry's tag, permissions, and
/// id, sorted by tag.
fn acl(named: u32) -> Vec<u8> {
    xattr::acl(&[
        (0x01, 7, NO_ID),
        (0x02, 5, named),
        (0x04, 5, NO_ID),
        (0x10, 7, NO_ID),
        (0x20, 5, NO_ID),
    ])
}

#[test]
fn a_carried_directory_keeps_the_bases_extended_attributes() {
    // The overlay's own copy-up keeps a directory's attributes, its access
    // control lists among them, and an increment written beneath a base
    // directory must leave the merged view showing what the overlay would.
    // What the host assigns rather than the tree carries stays behind.
    let scratch = Scratch::for_test("extract-layered", "xattrs");
    if !holds_user_xattrs(&scratch) {
        return;
    }
    let base = scratch.join("base");
    let mail = base.join("var/mail");
    fs::create_dir_all(&mail).unwrap();
    // A directory beneath a default list, created before the default was
    // set, so it carries none of its own.
    fs::create_dir_all(base.join("var/log/journal")).unwrap();
    if !xattr::set(&mail, xattr::ACCESS_ACL, &acl(4242)) {
        ferroday_cage_testkit::require::FILESYSTEM
            .skip("this filesystem holds no POSIX access control lists");
        return;
    }
    assert!(xattr::set(&mail, xattr::DEFAULT_ACL, &acl(4243)));
    assert!(xattr::set(&mail, "user.mime_type", b"text/plain"));
    assert!(xattr::set(&mail, "user.overlay.redirect", b"elsewhere"));
    assert!(xattr::set(
        &base.join("var/log"),
        xattr::DEFAULT_ACL,
        &acl(4244)
    ));

    let upper = scratch.join("upper");
    fs::create_dir(&upper).unwrap();
    let mut tar = Tar::new();
    tar.file("var/mail/note", 0o644, b"a note\n").file(
        "var/log/journal/entry",
        0o644,
        b"an entry\n",
    );
    extract_over(&upper, &base, &tar.finish()).expect("the increment extracts");

    let carried = upper.join("var/mail");
    for name in [
        "system.posix_acl_access",
        "system.posix_acl_default",
        "user.mime_type",
    ] {
        assert_eq!(
            xattr::get(&carried, name),
            xattr::get(&mail, name),
            "{name} is carried up as the base holds it",
        );
    }
    assert_eq!(
        xattr::get(&carried, "user.overlay.redirect"),
        None,
        "the overlay's own bookkeeping stays with the base",
    );
    // The upper's `var/log` holds the base's default, so a directory made
    // beneath it inherits one. The base's own `journal` carries none, and
    // neither does its copy.
    let journal = upper.join("var/log/journal");
    assert_eq!(
        xattr::get(&upper.join("var/log"), "system.posix_acl_default"),
        Some(acl(4244))
    );
    for name in ["system.posix_acl_access", "system.posix_acl_default"] {
        assert_eq!(
            xattr::get(&journal, name),
            None,
            "{name} was not the base's"
        );
    }
}

#[test]
fn a_carried_directory_its_owner_cannot_list_keeps_the_bases_lists_and_no_others() {
    // The kernel gives a list to a caller that cannot read the directory, so
    // the copy holds the base's, and the mode whose group bits are its mask
    // means what the base's does. The copy is made beneath the copy of a
    // directory with a default list, which it would otherwise inherit.
    if !ferroday_cage_testkit::require::not_root(
        "the test needs a caller other than root, whom a directory's mode does not bind",
    ) {
        return;
    }
    let scratch = Scratch::for_test("extract-layered", "acl-unlisted");
    let base = scratch.join("base");
    let hidden = base.join("srv/hidden");
    fs::create_dir_all(&hidden).unwrap();
    // user::-wx, group::---, group:4242:rwx, mask::rwx, other::--x.
    let list = xattr::acl(&[
        (0x01, 3, NO_ID),
        (0x04, 0, NO_ID),
        (0x08, 7, 4242),
        (0x10, 7, NO_ID),
        (0x20, 1, NO_ID),
    ]);
    if !xattr::set(&hidden, xattr::ACCESS_ACL, &list) {
        ferroday_cage_testkit::require::FILESYSTEM
            .skip("this filesystem holds no POSIX access control lists");
        return;
    }
    assert!(xattr::set(
        &base.join("srv"),
        xattr::DEFAULT_ACL,
        &acl(4243)
    ));
    let mode = fs::symlink_metadata(&hidden).unwrap().mode() & 0o7777;
    assert_eq!(mode, 0o371);

    let upper = scratch.join("upper");
    fs::create_dir(&upper).unwrap();
    let mut tar = Tar::new();
    tar.file("srv/hidden/note", 0o644, b"a note\n");
    let extracted = extract_over(&upper, &base, &tar.finish());
    let carried = upper.join("srv/hidden");
    let found = (
        xattr::get(&carried, "system.posix_acl_access"),
        xattr::get(&carried, "system.posix_acl_default"),
        fs::symlink_metadata(&carried).map(|meta| meta.mode() & 0o7777),
    );
    for dir in [&hidden, &carried] {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
    }
    extracted.expect("the increment extracts beneath the carried directory");
    assert_eq!(found.0, Some(list), "the base's list is carried");
    assert_eq!(found.1, None, "the copy inherits no default");
    assert_eq!(found.2.unwrap(), mode, "the mode is the base's");
}

#[test]
fn a_carried_access_control_list_that_denies_its_owner_writing_still_takes_the_increment() {
    // An access control list's owner entry is the owner's mode. Carried up
    // as the base holds it, a list whose owner entry is `r-x` refuses the
    // calling user the entry the carry was made for; it is the base's again
    // once the increment is written.
    if !ferroday_cage_testkit::require::not_root(
        "the test needs a caller other than root, whom a directory's mode does not bind",
    ) {
        return;
    }
    let scratch = Scratch::for_test("extract-layered", "acl-owner-read-only");
    let base = scratch.join("base");
    let shared = base.join("srv/shared");
    fs::create_dir_all(&shared).unwrap();
    // user::r-x, user:4242:rwx, group::r-x, mask::rwx, other::r-x.
    let list = xattr::acl(&[
        (0x01, 5, NO_ID),
        (0x02, 7, 4242),
        (0x04, 5, NO_ID),
        (0x10, 7, NO_ID),
        (0x20, 5, NO_ID),
    ]);
    if !xattr::set(&shared, xattr::ACCESS_ACL, &list) {
        ferroday_cage_testkit::require::FILESYSTEM
            .skip("this filesystem holds no POSIX access control lists");
        return;
    }
    let upper = scratch.join("upper");
    fs::create_dir(&upper).unwrap();
    let mut tar = Tar::new();
    tar.file("srv/shared/note", 0o644, b"a note\n");
    let extracted = extract_over(&upper, &base, &tar.finish());
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).unwrap();
    extracted.expect("the increment extracts beneath the carried directory");

    let carried = upper.join("srv/shared");
    assert_eq!(fs::read(carried.join("note")).unwrap(), b"a note\n");
    assert_eq!(
        xattr::get(&carried, "system.posix_acl_access"),
        Some(list),
        "the carried directory's list is the base's",
    );
    fs::set_permissions(&carried, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn a_base_directorys_file_capability_is_left_behind_by_the_carry() {
    // A sandbox, root in its namespace, can give a directory it owns a file
    // capability, which lands rooted at the namespace's root. The calling
    // user carrying that directory up is outside the namespace and cannot
    // set it, and on a directory it grants nothing.
    use crate::IdentityMap;
    use crate::mechanism::{COPY_DIR, COPY_END, COPY_LEAVE, start_copy_in};
    use crate::provision::identity::compose_child_map;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    if !ferroday_cage_testkit::require::userns() {
        return;
    }
    let scratch = Scratch::for_test("extract-layered", "capability");
    let base = scratch.join("base");
    fs::create_dir(&base).unwrap();

    // `d`, owned by the namespace's root, with a revision 2 capability
    // granting `CAP_NET_RAW`, which the kernel restates rooted at the
    // caller.
    let capability = [
        1, 0, 0, 2, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let name = b"security.capability";
    let mut frames = vec![COPY_DIR];
    frames.extend_from_slice(&1u16.to_le_bytes());
    frames.push(b'd');
    frames.extend_from_slice(&0o755u32.to_le_bytes());
    frames.extend_from_slice(&0u32.to_le_bytes());
    frames.extend_from_slice(&0u32.to_le_bytes());
    frames.extend_from_slice(&0i64.to_le_bytes());
    frames.push(COPY_LEAVE);
    frames.extend_from_slice(&1u16.to_le_bytes());
    frames.extend_from_slice(&(name.len() as u16).to_le_bytes());
    frames.extend_from_slice(name);
    frames.extend_from_slice(&(capability.len() as u32).to_le_bytes());
    frames.extend_from_slice(&capability);
    frames.push(COPY_END);
    let map = compose_child_map(&IdentityMap::Single, None).expect("the single map");
    let base_c = CString::new(base.as_os_str().as_bytes()).unwrap();
    let child = start_copy_in(&base_c, map.child_map()).expect("the child starts");
    crate::mechanism::frame::Sink::write_full(child.stream(), &frames)
        .expect("the frames are sent");
    child
        .finish()
        .expect("the child gives the directory a capability");
    assert!(
        xattr::get(&base.join("d"), "security.capability").is_some(),
        "the base's directory holds a capability",
    );

    let upper = scratch.join("upper");
    fs::create_dir(&upper).unwrap();
    let mut tar = Tar::new();
    tar.file("d/note", 0o644, b"a note\n");
    extract_over(&upper, &base, &tar.finish()).expect("the increment extracts");
    assert_eq!(fs::read(upper.join("d/note")).unwrap(), b"a note\n");
    assert_eq!(xattr::get(&upper.join("d"), "security.capability"), None);
}

/// The proof that matters for ownership: a base whose directory a range map
/// chowned to a group of its own and whose link to it to a user, an
/// increment extracted beneath both, and the merged view a build sandbox is
/// rooted on.
#[cfg(feature = "subid")]
#[test]
fn a_carried_entry_keeps_the_bases_owner_and_group_under_a_range_map() {
    use super::overlay::TreeOverlay;
    use crate::IdentityMap;
    use crate::provision::identity::Ownership;
    use crate::provision::rooted::Rooted;

    let Some(fixture) = ferroday_cage_testkit::fixture::fixture_rootfs(|tarball, root| {
        crate::provision::ensure(root, &mut crate::provision::Tarball::new(tarball))
    }) else {
        return;
    };
    if !ferroday_cage_testkit::require::range_map() {
        return;
    }
    let scratch = Scratch::for_test("extract-layered", "owner");
    if !ferroday_cage_testkit::require::overlay(&scratch) {
        return;
    }
    let base = scratch.join("base");
    let copied = std::process::Command::new("cp")
        .arg("-a")
        .arg(fixture)
        .arg(&base)
        .status()
        .expect("cp runs");
    assert!(copied.success());
    fs::create_dir_all(base.join("var/mail")).unwrap();
    symlink("mail", base.join("var/post")).unwrap();
    // `root:mail 2775`, as Debian ships `/var/mail`. Only the map can name
    // the group, and only root of it can keep the set-group-ID bit on it.
    // The link to it is another owner's altogether.
    let chowned = crate::Cage::builder()
        .rootfs(fixture)
        .bind(&base, "/work")
        .command("/bin/sh")
        .args([
            "-c",
            "chown 0:8 /work/var/mail && chmod 2775 /work/var/mail \
                 && chown -h 8:8 /work/var/post",
        ])
        .identity_map(IdentityMap::Subordinate)
        .build()
        .expect("the sandbox configuration is valid")
        .run()
        .expect("the sandbox runs");
    assert!(chowned.success(), "the base's directory is chowned");
    let held = fs::metadata(base.join("var/mail")).unwrap();
    assert_ne!(
        held.gid(),
        rustix::process::getegid().as_raw(),
        "the base holds the directory at a group the caller is not",
    );
    let ownership = Ownership::new(&IdentityMap::Subordinate, None);
    let owner_of = |path: &Path| {
        let meta = fs::metadata(path).unwrap();
        (meta.uid(), meta.gid(), meta.mode() & 0o7777)
    };
    let expected = (held.uid(), held.gid(), 0o2775);
    let link_owner = |tree: &Path| {
        let meta = fs::symlink_metadata(tree.join("var/post")).unwrap();
        assert!(meta.is_symlink());
        (meta.uid(), meta.gid())
    };
    let held_link = link_owner(&base);
    assert_ne!(
        held_link.0,
        rustix::process::geteuid().as_raw(),
        "the base holds the link at a user the caller is not",
    );

    // Each way the host side carries a directory up: an extraction, a
    // contained write, and a caller's overlay laid into the upper.
    let upper = scratch.join("upper");
    fs::create_dir(&upper).unwrap();
    let mut tar = Tar::new();
    tar.file("var/mail/note", 0o644, b"a note\n").file(
        "var/post/linked",
        0o644,
        b"through the link\n",
    );
    let mut extraction = Extraction::new(&upper)
        .unwrap()
        .over(Some(&base))
        .unwrap()
        .owned_through(ownership.clone());
    extraction
        .extract(
            &mut TarReader::in_memory(&tar.finish()[..]),
            &mut |_, _| Ok(Placement::Write),
            &mut || false,
        )
        .unwrap();
    extraction.finalize().expect("the extraction finishes");
    assert_eq!(owner_of(&upper.join("var/mail")), expected, "extracted");
    assert_eq!(link_owner(&upper), held_link, "extracted");

    let written = scratch.join("written");
    fs::create_dir(&written).unwrap();
    let below = Rooted::open(&base).unwrap();
    Rooted::open(&written)
        .unwrap()
        .over(Some(&below))
        .unwrap()
        .owned_through(ownership.clone())
        .write("var/post/note", b"a note\n")
        .expect("the write lands");
    assert_eq!(owner_of(&written.join("var/mail")), expected, "written");
    assert_eq!(link_owner(&written), held_link, "written");

    let laid = scratch.join("laid");
    fs::create_dir(&laid).unwrap();
    let source = scratch.join("source");
    fs::create_dir_all(source.join("var/post")).unwrap();
    fs::write(source.join("var/post/note"), b"a note\n").unwrap();
    TreeOverlay::new(&laid, &source)
        .over(Some((&base, &ownership)))
        .run()
        .expect("the overlay lays in");
    assert_eq!(owner_of(&laid.join("var/mail")), expected, "laid in");
    assert_eq!(link_owner(&laid), held_link, "laid in");

    // The merged view, as the kernel shows it to a sandbox rooted on it.
    let output = crate::Cage::builder()
        .overlay_rootfs(&base, &upper)
        .command("/bin/sh")
        .args([
            "-c",
            "stat -c '%u:%g %a' /var/mail && stat -c '%u:%g' /var/post",
        ])
        .identity_map(IdentityMap::Subordinate)
        .build()
        .expect("the sandbox configuration is valid")
        .output()
        .expect("the sandbox runs");
    assert_eq!(String::from_utf8_lossy(&output.stdout), "0:8 2775\n8:8\n");

    // The single-identity map has no group but the caller's, so there the
    // directory is carried at the caller's own.
    let single = scratch.join("single");
    fs::create_dir(&single).unwrap();
    extract_over(&single, &base, &tar.finish()).expect("the increment extracts");
    assert_eq!(
        fs::metadata(single.join("var/mail")).unwrap().gid(),
        rustix::process::getegid().as_raw(),
    );
}
