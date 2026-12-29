use std::os::unix::fs::PermissionsExt as _;

use ferroday_cage_testkit::scratch::Scratch;

use super::*;
use crate::provision::alpine::archive::fixture::{
    acquired_at, acquired_from, checked_file, container_of, planned_from,
};
use crate::provision::alpine::base::Base;
use crate::provision::alpine::fixtures::{provisioned_base, published};
use crate::provision::alpine::install::install;
use crate::provision::alpine::{Alpine, Silent, pkginfo, sign};
use crate::provision::stated::Found;

#[test]
fn the_database_written_is_the_one_apk_writes() {
    // The whole point of the writer, measured against the tool it has to
    // agree with: these are the records `apk` itself produced for two of
    // the committed packages, lifted out of Alpine's published minirootfs.
    // Every field, every file line, every digest and every mode has to come
    // back the same, in the same order.
    let scratch = Scratch::new("alpine-database");
    let cache = scratch.join("cache");
    std::fs::create_dir_all(&cache).expect("the cache is creatable");
    let staging = scratch.join("root");
    std::fs::create_dir_all(&staging).expect("the staging tree is creatable");

    let mut acquired: Vec<Acquired> = Vec::new();
    for container in [fixtures::ALPINE_BASELAYOUT, fixtures::MUSL] {
        let planned = planned_from(container, "x86_64");
        let path = cache.join(planned.file_name());
        cache::seed(&path, container);
        acquired.push(acquired_at(&path, &planned));
    }

    let order: Vec<usize> = (0..acquired.len()).collect();
    let (database, subjects) = lay_down(
        &staging,
        None,
        Carried::default(),
        &mut acquired,
        "x86_64",
        &order,
        &mut Silent,
    )
    .expect("the closure lays down");

    assert_eq!(
        String::from_utf8(database.installed()).expect("the database is text"),
        String::from_utf8(fixtures::MINIROOTFS_INSTALLED.to_vec()).expect("the fixture is text"),
    );

    // And the tree it laid down is the one the records describe.
    assert!(staging.join("lib/ld-musl-x86_64.so.1").is_file());
    assert_eq!(
        std::fs::read_link(staging.join("lib/libc.musl-x86_64.so.1")).expect("musl ships the link"),
        std::path::Path::new("ld-musl-x86_64.so.1"),
    );
    assert!(staging.join("etc/profile.d/README").is_file());

    // The scripts travelled with it, in the order they are archived.
    let baselayout = subjects
        .iter()
        .find(|subject| subject.name == "alpine-baselayout")
        .expect("it was laid down");
    let carried: Vec<&str> = baselayout
        .scripts
        .iter()
        .map(|(kind, _)| kind.name())
        .collect();
    assert_eq!(
        carried,
        ["pre-install", "post-install", "pre-upgrade", "post-upgrade"],
    );
}

#[test]
fn an_entry_stating_another_owner_is_laid_down_as_root_and_declared() {
    // `dbus-daemon-launch-helper` as Alpine ships it: the archive's gid is
    // 0, and only its group name says `messagebus`. The extraction lays it
    // down as the calling user, the database records the root that is, and
    // the entry is handed on, as it lies on disk, for the configure wave to
    // give the owner the name resolves to.
    let scratch = Scratch::new("alpine-declared");
    let cache = scratch.join("cache");
    std::fs::create_dir_all(&cache).expect("the cache is creatable");
    let staging = scratch.join("root");
    std::fs::create_dir_all(&staging).expect("the staging tree is creatable");

    let mut tree = ferroday_cage_testkit::tar::Tar::new();
    tree.dir("usr", 0o755).dir("usr/libexec", 0o755);
    checked_file(&mut tree, "usr/libexec/plain", 0o755, b"#!/bin/sh\n");
    tree.owner_names("root", "messagebus");
    checked_file(&mut tree, "usr/libexec/helper", 0o4750, b"#!/bin/sh\n");
    tree.owner_names("messagebus", "messagebus");
    tree.dir_owned("var", 0o755, 0, 0);
    tree.owner_names("root", "root");
    tree.dir_owned("var/numeric", 0o750, 100, 101);
    let container = container_of(
        "pkgname = dbus-daemon-launch-helper\npkgver = 1.16.2-r1\narch = x86_64\n\
             size = 1\norigin = dbus\n",
        &tree.finish(),
    );
    let planned = planned_from(&container, "x86_64");
    let path = cache.join(planned.file_name());
    cache::seed(&path, &container);
    let mut acquired = [acquired_at(&path, &planned)];
    let (database, subjects) = lay_down(
        &staging,
        None,
        Carried::default(),
        &mut acquired,
        "x86_64",
        &[0],
        &mut Silent,
    )
    .expect("the package lays down");

    let installed = String::from_utf8(database.installed()).expect("the database is text");
    assert!(installed.contains("R:helper\na:0:0:4750\n"), "{installed}");
    assert!(
        installed.contains("F:var/numeric\nM:0:0:750\n"),
        "{installed}"
    );

    let [subject] = &subjects[..] else {
        panic!("one package, one subject");
    };
    // Each as `path user:group uid:gid`, and a directory marked by its
    // trailing slash.
    let declared: Vec<String> = subject
        .declared
        .iter()
        .map(|entry| {
            format!(
                "{}{} {}:{} {}:{}",
                String::from_utf8_lossy(&entry.stated.path),
                if entry.directory { "/" } else { "" },
                String::from_utf8_lossy(&entry.stated.owner.uname),
                String::from_utf8_lossy(&entry.stated.owner.gname),
                entry.stated.owner.uid,
                entry.stated.owner.gid,
            )
        })
        .collect();
    assert_eq!(
        declared,
        [
            "usr/libexec/helper root:messagebus 0:0",
            "var/ messagebus:messagebus 0:0",
            "var/numeric/ root:root 100:101",
        ],
        "in path order, and none for an entry root owns",
    );
    let helper = &subject.declared[0];
    let on_disk = Rooted::open(&staging)
        .and_then(|tree| tree.stat("usr/libexec/helper"))
        .expect("the staging tree reads")
        .expect("the helper is laid down");
    assert_eq!(
        helper.stated.laid,
        Some(Found::of(&on_disk)),
        "the entry is named as it lies on disk",
    );
}

#[test]
fn a_cache_entry_replaced_after_the_cache_pass_is_not_laid_down() {
    // The cache pass closes each package's file once it is checked, and the
    // lay-down opens the entry again. What it extracts has to be what it
    // checks then, not what the cache pass checked: here the entry is
    // replaced in between by another validly signed package.
    let scratch = Scratch::new("alpine-replaced-entry");
    let staging = scratch.join("root");
    std::fs::create_dir_all(&staging).expect("the staging tree is creatable");
    let planned = planned_from(fixtures::MUSL, "x86_64");
    let path = scratch.join(planned.file_name());
    cache::seed(&path, fixtures::MUSL);
    let mut acquired = [acquired_at(&path, &planned)];

    cache::seed(&path, fixtures::ALPINE_BASELAYOUT);
    let err = lay_down(
        &staging,
        None,
        Carried::default(),
        &mut acquired,
        "x86_64",
        &[0],
        &mut Silent,
    )
    .err()
    .expect("the entry is no longer the package the plan names");
    assert!(
        matches!(
            std::error::Error::source(&err).and_then(|source| source.downcast_ref()),
            Some(AlpineError::Digest { .. }),
        ),
        "{err:?}",
    );
    assert!(
        std::fs::read_dir(&staging)
            .expect("the staging tree is readable")
            .next()
            .is_none(),
        "nothing of either package was laid down",
    );
}

#[test]
fn a_package_is_checked_again_unless_it_is_the_file_the_run_checked() {
    // A package that would not pass the check again, since the plan entry it
    // is held to names another's control identity.
    let scratch = Scratch::new("alpine-checked-entry");
    let planned = planned_from(fixtures::MUSL, "x86_64");
    let path = scratch.join(planned.file_name());
    cache::seed(&path, fixtures::MUSL);
    let mut acquired = [acquired_at(&path, &planned)];
    acquired[0].planned.control_identity =
        planned_from(fixtures::ALPINE_BASELAYOUT, "x86_64").control_identity;
    let laid = |acquired: &mut [Acquired], root: &str| {
        let staging = scratch.join(root);
        std::fs::create_dir_all(&staging).expect("the staging tree is creatable");
        lay_down(
            &staging,
            None,
            Carried::default(),
            acquired,
            "x86_64",
            &[0],
            &mut Silent,
        )
        .map(|_| staging.join("lib/ld-musl-x86_64.so.1").is_file())
    };

    laid(&mut acquired, "caller").expect_err("an entry with no record of its check is checked");

    let open = || std::fs::File::open(&path).expect("the entry opens");
    acquired[0].checked = Some(cache::Checked::of(&open()));
    assert!(laid(&mut acquired, "own").expect("the file checked is laid down"));

    let mut longer = fixtures::MUSL.to_vec();
    longer.push(0);
    std::fs::write(&path, longer).expect("the entry is writable");
    laid(&mut acquired, "written").expect_err("a file written since is checked");
}

#[test]
fn an_increment_with_nothing_in_it_is_staged_as_any_other_is() {
    // Whether the packages asked for were already in the base is no reason for
    // the root to differ: the pre-configure overlay is the caller's
    // configuration of the build root, the root's own mode is a rootfs's, and a
    // root keeps no machine id.
    let scratch = Scratch::new("alpine-empty-overlay");
    let mirror = published(&scratch, &[("musl-1.2.5-r23.apk", fixtures::MUSL)]);
    let base_dir = provisioned_base(&mirror, &scratch.join("base"), &["musl"]);
    let overlay = scratch.join("overlay");
    std::fs::create_dir_all(overlay.join("etc")).expect("the overlay is creatable");
    std::fs::write(overlay.join("etc/build.conf"), b"jobs=4\n").expect("written");
    std::fs::write(overlay.join("etc/machine-id"), b"0123456789abcdef\n").expect("written");

    for (tag, extract_only) in [("configured", false), ("extracted", true)] {
        let upper = scratch.join(tag);
        std::fs::create_dir(&upper).expect("the upper is creatable");
        std::fs::set_permissions(&upper, std::fs::Permissions::from_mode(0o700))
            .expect("the upper's mode is settable");
        let mut alpine = Alpine::builder("v3.23")
            .architecture("x86_64")
            .mirror(&mirror)
            .include(["musl"])
            .pre_configure_overlay(&overlay)
            .extract_only(extract_only)
            .build()
            .expect("the bootstrap configures");
        // Past the preflights, which ask for the sandbox a script would run
        // in: an increment of nothing runs none.
        let base = Base::read(&base_dir, &alpine.architecture).expect("a base");
        install(
            &mut alpine,
            &upper,
            Some(&base),
            &Ownership::default(),
            &mut Silent,
        )
        .expect("it stages");

        assert_eq!(
            std::fs::read(upper.join("etc/build.conf")).expect("the overlay is laid"),
            b"jobs=4\n",
            "{tag}",
        );
        assert_eq!(
            std::fs::metadata(&upper)
                .expect("the upper")
                .permissions()
                .mode()
                & 0o7777,
            ROOTFS_ROOT_MODE,
            "{tag}",
        );
        // An extract-only run runs no script, and takes no id a script wrote
        // away, over an increment of nothing as over any other.
        assert_eq!(
            upper.join("etc/machine-id").exists(),
            extract_only,
            "{tag}: a root that is configured keeps no machine id",
        );
        assert!(upper.join("lib/apk/db/installed").is_file(), "{tag}");
        assert!(!upper.join("lib/apk/exec").exists(), "{tag}");
    }
}

/// A one-entry uncompressed tar holding `path` with `contents`, as a
/// package's data segment lays a file down.
fn one_file_archive(path: &str, contents: &[u8]) -> Vec<u8> {
    let mut tree = ferroday_cage_testkit::tar::Tar::new();
    checked_file(&mut tree, path, 0o644, contents);
    tree.finish()
}

/// A record for a package named `name` that carries the extra `.PKGINFO`
/// lines in `extra` — `replaces` and `replaces_priority`, for the collision
/// policy.
fn record_of(name: &str, extra: &str) -> installed::Record {
    let info = pkginfo::PkgInfo::parse(
        name,
        format!("pkgname = {name}\npkgver = 1.0-r0\narch = x86_64\n{extra}").as_bytes(),
    )
    .expect("the .PKGINFO reads");
    installed::Record::open(&info, "x86_64", 1024, format!("Q1{name}"), name.to_string())
}

#[test]
fn an_apk_file_checksum_record_is_held_to_its_form_on_every_entry() {
    // apk writes one for every file and symbolic link of a data segment,
    // and the database's `Z:` field is it. One that is not a SHA-1 in
    // lowercase hex, on any entry, is not one apk wrote: skipping it would
    // leave a file unverified while the package claimed a digest for it.
    let segment = |name: &[u8], typeflag: u8, value: &[u8]| {
        let record = ferroday_cage_testkit::tar::pax_record(b"APK-TOOLS.checksum.SHA1", value);
        let mut tar = ferroday_cage_testkit::tar::Tar::new();
        tar.pax(&record).header(name, typeflag, 0o755, 0, 0, b"");
        tar.finish()
    };
    let hex = b"000102030405060708090a0b0c0d0e0f10111213";
    for (name, typeflag) in [(&b"usr/bin/tool"[..], b'0'), (b"usr/share/", b'5')] {
        let (_scratch, laid) = lay(&[("pkg", "", segment(name, typeflag, hex))]);
        if let Err(err) = laid {
            panic!("{} with its record: {err:?}", typeflag as char);
        }
        for spelled in [
            &hex[2..],
            b"g00102030405060708090a0b0c0d0e0f10111213",
            b"000102030405060708090A0B0C0D0E0F10111213",
            b"+f0102030405060708090a0b0c0d0e0f10111213",
        ] {
            let (_scratch, laid) = lay(&[("pkg", "", segment(name, typeflag, spelled))]);
            let err = laid.err().expect("the record is refused");
            assert!(
                matches!(&err, ProvisionError::EntryRefused { reason, .. } if reason.contains("lowercase hex")),
                "{} {spelled:?}: {err:?}",
                typeflag as char,
            );
        }
    }
}

#[test]
fn a_file_its_package_states_no_checksum_for_is_refused_as_apk_refuses_it() {
    // apk 3.0.6 and 3.0.11 refuse a regular file without an
    // `APK-TOOLS.checksum.SHA1` record, an empty one included, as a format
    // they call obsolete, and mark the package broken. A symbolic link
    // without one they lay down, recording no `Z:` line for it.
    for contents in [&b"#!/bin/sh\n"[..], b""] {
        let segment = ferroday_cage_testkit::tar::Tar::new()
            .file("usr/bin/tool", 0o755, contents)
            .finish();
        let (_scratch, laid) = lay(&[("pkg", "", segment)]);
        let err = laid.err().expect("the file is refused");
        assert!(
            matches!(&err, ProvisionError::EntryRefused { path, reason }
                if path == Path::new("usr/bin/tool") && reason.contains("no apk file checksum")),
            "{contents:?}: {err:?}"
        );
    }
    let segment = ferroday_cage_testkit::tar::Tar::new()
        .symlink("usr/bin/link", "tool")
        .finish();
    let (_scratch, laid) = lay(&[("pkg", "", segment)]);
    let installed = String::from_utf8(laid.expect("the link is laid down").installed())
        .expect("the database is text");
    assert!(installed.contains("\nR:link\n"), "{installed}");
    assert!(!installed.contains("Z:"), "{installed}");
}

/// Lays `packages` — each a name, its extra `.PKGINFO` lines, and its data
/// segment — down in order into a fresh tree, and returns that tree with
/// the database written over it, or the failure that stopped it.
///
/// Drives the real [`Extraction`] through the real [`lay_package`], which
/// is the pairing the collision policy lives in: `claim` alone cannot say
/// whether the tree agrees with the record of it.
fn lay(packages: &[(&str, &str, Vec<u8>)]) -> (Scratch, Result<Database, ProvisionError>) {
    let scratch = Scratch::new("alpine-collision");
    let staging = scratch.join("root");
    std::fs::create_dir_all(&staging).expect("the staging tree is creatable");

    let mut extraction = Extraction::new(&staging).expect("the root opens");
    let tree = Rooted::open(&staging).expect("the root opens");
    let mut database = Database::default();
    for (name, extra, archive) in packages {
        let at = database.add(record_of(name, extra));
        let mut reader = TarReader::in_memory(&archive[..]);
        if let Err(err) = lay_package(
            &mut extraction,
            &tree,
            &mut database,
            at,
            &mut reader,
            Beneath {
                upper: &tree,
                base: None,
                protected: &ProtectedPaths::of(&RuleFiles::default()),
            },
            &mut |_, _, _| {},
            &mut || false,
        ) {
            return (scratch, Err(err));
        }
    }
    extraction.finalize().expect("the metadata applies");
    (scratch, Ok(database))
}

/// Lays `packages` — each a name, its extra `.PKGINFO` lines, and the
/// contents it ships at `usr/bin/tool` — down in order, none of them
/// colliding.
fn lay_contested(packages: &[(&str, &str, &[u8])]) -> (Scratch, Database) {
    let packages: Vec<(&str, &str, Vec<u8>)> = packages
        .iter()
        .map(|(name, extra, contents)| (*name, *extra, one_file_archive("usr/bin/tool", contents)))
        .collect();
    let (scratch, laid) = lay(&packages);
    (scratch, laid.expect("nothing collides"))
}

/// The collision that stopped `laid`, as its owner, claimant, and the
/// package that ships the path as a directory.
fn collision_of(laid: Result<Database, ProvisionError>) -> (String, String, Option<String>) {
    let err = laid.err().expect("the two collide");
    let Some(AlpineError::Collision {
        owner,
        claimant,
        directory,
        path,
    }) = std::error::Error::source(&err).and_then(|source| source.downcast_ref())
    else {
        panic!("expected a collision, got {err:?}");
    };
    assert_eq!(path, "usr/lib/thing", "{err}");
    (owner.clone(), claimant.clone(), directory.clone())
}

/// A package shipping `usr/lib/thing` as a file.
fn as_file() -> Vec<u8> {
    let mut tree = ferroday_cage_testkit::tar::Tar::new();
    tree.dir("usr", 0o755).dir("usr/lib", 0o755);
    checked_file(&mut tree, "usr/lib/thing", 0o644, b"a file");
    tree.finish()
}

/// A package shipping `usr/lib/thing` as a directory, holding `inside` where
/// it is given.
fn as_directory(inside: Option<&str>) -> Vec<u8> {
    let mut tar = ferroday_cage_testkit::tar::Tar::new();
    tar.dir("usr", 0o755)
        .dir("usr/lib", 0o755)
        .dir("usr/lib/thing", 0o755);
    if let Some(name) = inside {
        checked_file(&mut tar, &format!("usr/lib/thing/{name}"), 0o644, b"inside");
    }
    tar.finish()
}

/// A package shipping `usr/lib/thing` as a link to `target`, and
/// `usr/lib/real` as a directory.
fn as_link(target: &str) -> Vec<u8> {
    ferroday_cage_testkit::tar::Tar::new()
        .dir("usr", 0o755)
        .dir("usr/lib", 0o755)
        .dir("usr/lib/real", 0o755)
        .symlink("usr/lib/thing", target)
        .finish()
}

/// One entry a fixture package ships.
enum Ships {
    /// A directory at a mode.
    Dir(u32),
    /// A file at a mode, and its contents, with the checksum record apk writes.
    File(u32, &'static [u8]),
    /// A symbolic link to a target, with the checksum record apk writes.
    Link(&'static str),
    /// A hard link to a file the package ships before it, with no record.
    Hard(&'static str),
}

/// The container of a package `name`, stating `extra` in its `.PKGINFO` and
/// shipping `entries`.
fn package_of(name: &str, extra: &str, entries: &[(&str, Ships)]) -> Vec<u8> {
    let mut tree = ferroday_cage_testkit::tar::Tar::new();
    let record = |contents: &[u8]| {
        ferroday_cage_testkit::tar::pax_record(
            b"APK-TOOLS.checksum.SHA1",
            digest::hex(&sign::sha1(contents)),
        )
    };
    for (path, ships) in entries {
        match ships {
            Ships::Dir(mode) => tree.dir(path, *mode),
            Ships::Link(target) => tree.pax(&record(target.as_bytes())).symlink(path, target),
            Ships::Hard(target) => tree.hardlink(path, target),
            Ships::File(mode, contents) => checked_file(&mut tree, path, *mode, contents),
        };
    }
    container_of(
        &format!("pkgname = {name}\npkgver = 1.0-r0\narch = x86_64\nsize = 1\n{extra}"),
        &tree.finish(),
    )
}

/// Lays `packages` down in order into `staging`, over a base's root where one is
/// given, with the database they leave written into it, which is returned.
fn lay_root(
    scratch: &Scratch,
    staging: &Path,
    base: Option<&Path>,
    packages: &[Vec<u8>],
) -> Result<String, ProvisionError> {
    let cache = scratch.join("cache");
    std::fs::create_dir_all(&cache).expect("the cache is creatable");
    std::fs::create_dir_all(staging).expect("the staging tree is creatable");
    let mut acquired: Vec<Acquired> = packages
        .iter()
        .map(|package| acquired_from(&cache, package))
        .collect();
    let order: Vec<usize> = (0..acquired.len()).collect();
    let carried = match base {
        Some(base) => Base::read(base, "x86_64")
            .expect("the base reads")
            .carried(),
        None => Carried::default(),
    };
    let (database, _) = lay_down(
        staging,
        base.map(|base| (base, Ownership::default())),
        carried,
        &mut acquired,
        "x86_64",
        &order,
        &mut Silent,
    )?;
    let installed = database.installed();
    let written = staging.join("lib/apk/db");
    std::fs::create_dir_all(&written).expect("the database directory is creatable");
    std::fs::write(written.join("installed"), &installed).expect("the database is writable");
    Ok(String::from_utf8(installed).expect("the database is text"))
}

/// A base holding `first` with `second` staged over it, and one root holding
/// both: the base and the upper, the whole root, and the database of each.
struct Two {
    scratch: Scratch,
    layered: Result<String, ProvisionError>,
    whole: Result<String, ProvisionError>,
}

impl Two {
    fn install(first: Vec<u8>, second: Vec<u8>) -> Two {
        let scratch = Scratch::new("alpine-two");
        let base = scratch.join("base");
        lay_root(&scratch, &base, None, std::slice::from_ref(&first)).expect("the base lays down");
        let layered = lay_root(
            &scratch,
            &scratch.join("upper"),
            Some(&base),
            std::slice::from_ref(&second),
        );
        let whole = lay_root(&scratch, &scratch.join("whole"), None, &[first, second]);
        Two {
            scratch,
            layered,
            whole,
        }
    }

    /// The database both come to.
    fn agreed(&self) -> &str {
        let whole = self.whole.as_ref().expect("one root of both");
        let layered = self.layered.as_ref().expect("one over the other");
        assert_eq!(layered, whole, "the two come to one database");
        whole
    }

    /// What the merged view of the base and the upper holds at `path`, which
    /// the whole root holds too.
    fn file(&self, path: &str) -> String {
        let merged = [self.scratch.join("upper"), self.scratch.join("base")]
            .map(|layer| Rooted::open(&layer).expect("the layer opens"));
        let shown = Rooted::read_merged(
            &[&merged[0], &merged[1]],
            path,
            1024,
            crate::provision::overlay::AncestorLink::PassesDown,
        )
        .expect("the merged view reads")
        .expect("the merged view holds it");
        let whole = std::fs::read(self.scratch.join("whole").join(path)).expect("the whole root");
        assert_eq!(shown, whole, "{path}");
        String::from_utf8(shown).expect("text")
    }
}

/// `usr/only` and a file `x` in it, holding `contents`, beside `rest`.
fn only(contents: &'static [u8], rest: Vec<(&'static str, Ships)>) -> Vec<(&'static str, Ships)> {
    let mut entries = vec![
        ("usr", Ships::Dir(0o755)),
        ("usr/only", Ships::Dir(0o755)),
        ("usr/only/x", Ships::File(0o640, contents)),
    ];
    entries.extend(rest);
    entries
}

#[test]
fn an_increment_s_claims_are_settled_against_its_base_s_packages() {
    // What `apk add` does with the second package over a root holding the
    // first, measured against apk 3.0.9: the files and the records it comes to
    // are those of one install of both. The base's `z` is there to show the
    // rest of its record is untouched.
    let first = |extra: &str| {
        package_of(
            "aa",
            extra,
            &only(b"of aa", vec![("usr/only/z", Ships::File(0o755, b"z"))]),
        )
    };
    let second = |extra: &str| package_of("bb", extra, &only(b"of bb", Vec::new()));
    let digest = |contents: &[u8]| sign::identity(&sign::sha1(contents));
    // Each file's lines in a record: what it lists, and what describes it.
    let lines = |name: &str, mode: &str, contents: &[u8]| {
        format!("R:{name}\na:0:0:{mode}\nZ:{}\n", digest(contents))
    };
    let of_aa = lines("x", "640", b"of aa");
    let of_bb = lines("x", "640", b"of bb");
    let z = lines("z", "755", b"z");

    // The later takes the path, and the base's record gives it up, the lines
    // that describe it with it, and keeps its directory and every other file.
    for (case, earlier, later) in [
        ("the later replaces the earlier", "", "replaces = aa\n"),
        ("one source", "origin = src\n", "origin = src\n"),
        (
            "each replaces the other, the later more strongly",
            "replaces = bb\nreplaces_priority = 5\n",
            "replaces = aa\nreplaces_priority = 10\n",
        ),
        (
            "each replaces the other, as strongly",
            "replaces = bb\nreplaces_priority = 5\n",
            "replaces = aa\nreplaces_priority = 5\n",
        ),
    ] {
        let two = Two::install(first(earlier), second(later));
        let installed = two.agreed();
        assert!(
            installed.contains(&format!("F:usr\nF:usr/only\n{z}\n")),
            "{case}: the base's record keeps the rest: {installed}",
        );
        assert!(!installed.contains(&of_aa), "{case}: {installed}");
        assert!(installed.contains(&of_bb), "{case}: {installed}");
        assert_eq!(two.file("usr/only/x"), "of bb", "{case}");
        assert_eq!(two.file("usr/only/z"), "z", "{case}");
    }

    // The earlier keeps it: nothing of the later's is laid over the base's
    // file, which the merged view shows, and neither record changes.
    for (case, earlier, later) in [
        ("the earlier replaces the later", "replaces = bb\n", ""),
        (
            "each replaces the other, the earlier more strongly",
            "replaces = bb\nreplaces_priority = 10\n",
            "replaces = aa\nreplaces_priority = 5\n",
        ),
    ] {
        let two = Two::install(first(earlier), second(later));
        let installed = two.agreed();
        assert!(
            installed.contains(&format!("F:usr\nF:usr/only\n{of_aa}{z}\n")),
            "{case}: {installed}",
        );
        assert!(!installed.contains(&of_bb), "{case}: {installed}");
        assert_eq!(two.file("usr/only/x"), "of aa", "{case}");
        assert!(
            !two.scratch.join("upper/usr/only/x").exists(),
            "{case}: the base's file is the one shown",
        );
    }

    // Neither says anything, and one that names a version the base's package is
    // not.
    for (earlier, later) in [("", ""), ("", "replaces = aa<1.0\n")] {
        let two = Two::install(first(earlier), second(later));
        for laid in [two.layered, two.whole] {
            let err = laid.expect_err("the two collide");
            let source = std::error::Error::source(&err);
            assert!(
                matches!(
                    source.and_then(|source| source.downcast_ref()),
                    Some(AlpineError::Collision { owner, claimant, path, directory: None })
                        if owner == "aa" && claimant == "bb" && path == "usr/only/x"
                ),
                "{err:?}",
            );
        }
    }
}

#[test]
fn an_increment_s_kinds_are_settled_against_its_base_s_tree() {
    // A directory and an entry that is not one never share a path, whichever
    // the base holds, and the base's link satisfies a directory where it
    // resolves to one. The base's database does not say which of its entries
    // are links, so its tree does.
    let collides = |first: Vec<u8>, second: Vec<u8>| {
        let two = Two::install(first, second);
        for (laid, how) in [(two.layered, "layered"), (two.whole, "whole")] {
            let err = laid.expect_err(how);
            let source = std::error::Error::source(&err);
            let Some(AlpineError::Collision {
                owner,
                claimant,
                directory: Some(directory),
                ..
            }) = source.and_then(|source| source.downcast_ref())
            else {
                panic!("{how}: {err:?}");
            };
            assert_eq!((owner.as_str(), claimant.as_str()), ("aa", "bb"), "{how}");
            assert!(["aa", "bb"].contains(&directory.as_str()), "{how}");
        }
    };
    let usr = || ("usr", Ships::Dir(0o755));
    // A file over the base's directory, and the base's file, and a link of the
    // base's that resolves to no directory, under a directory.
    collides(
        package_of("aa", "", &only(b"of aa", Vec::new())),
        package_of(
            "bb",
            "replaces = aa\n",
            &[usr(), ("usr/only", Ships::File(0o644, b"a file"))],
        ),
    );
    for base in [Ships::File(0o644, b"a file"), Ships::Link("nowhere")] {
        collides(
            package_of("aa", "", &[usr(), ("usr/thing", base)]),
            package_of(
                "bb",
                "replaces = aa\n",
                &[
                    usr(),
                    ("usr/thing", Ships::Dir(0o755)),
                    ("usr/thing/y", Ships::File(0o644, b"y")),
                ],
            ),
        );
    }

    let two = Two::install(
        package_of(
            "aa",
            "",
            &[
                usr(),
                ("usr/real", Ships::Dir(0o755)),
                ("usr/link", Ships::Link("real")),
            ],
        ),
        package_of(
            "bb",
            "",
            &[
                usr(),
                ("usr/link", Ships::Dir(0o755)),
                ("usr/link/y", Ships::File(0o644, b"of bb")),
            ],
        ),
    );
    let installed = two.agreed();
    assert!(
        installed.contains("F:usr/link\nR:y\n"),
        "recorded as the package spells it: {installed}"
    );
    assert_eq!(two.file("usr/real/y"), "of bb");
}

/// The permission bits of the directory at `path`.
fn dir_mode(path: &Path) -> u32 {
    let stat = std::fs::symlink_metadata(path).expect("the directory is there");
    assert!(stat.is_dir(), "{}", path.display());
    stat.permissions().mode() & 0o7777
}

#[test]
fn a_directory_two_packages_ship_has_one_package_s_mode_and_each_record_its_own() {
    // `foo` keeps its state to itself and `foo-plugin`, installed after it,
    // ships the directory at the default mode to hold a file in it. apk leaves
    // the directory as `foo` states it, whichever is installed first, and each
    // package's record says what the package does.
    let shipping = |name: &str, extra: &str, mode| {
        package_of(
            name,
            extra,
            &[
                ("srv", Ships::Dir(0o755)),
                ("srv/foo", Ships::Dir(mode)),
                (
                    if name == "foo" {
                        "srv/foo/state"
                    } else {
                        "srv/foo/plugin"
                    },
                    Ships::File(0o644, b"x"),
                ),
            ],
        )
    };
    let records = |foo: &str, plugin: &str| {
        let lines = |mode: &str, file: &str| format!("F:srv\nF:srv/foo\n{mode}R:{file}\n");
        (lines(foo, "state"), lines(plugin, "plugin"))
    };
    for (extra, want, reversed) in [
        ("", 0o700, false),
        ("", 0o700, true),
        ("replaces_priority = 1\n", 0o755, false),
        ("replaces_priority = 1\n", 0o755, true),
    ] {
        let mut packages = vec![
            shipping("foo", "", 0o700),
            shipping("foo-plugin", extra, 0o755),
        ];
        if reversed {
            packages.reverse();
        }
        let scratch = Scratch::new("alpine-shared-directory");
        let root = scratch.join("root");
        let installed =
            lay_root(&scratch, &root, None, &packages).expect("the directory is shared");
        assert_eq!(
            dir_mode(&root.join("srv/foo")),
            want,
            "{extra:?} {reversed}"
        );
        let (foo, plugin) = records("M:0:0:700\n", "");
        assert!(installed.contains(&foo), "{installed}");
        assert!(installed.contains(&plugin), "{installed}");
        for file in ["state", "plugin"] {
            assert!(root.join("srv/foo").join(file).is_file());
        }
    }
}

#[test]
fn an_increment_leaves_a_directory_the_base_holds_as_the_base_holds_it() {
    // apk add leaves a directory a root already holds as it finds it, whoever
    // put it there, whatever the package states and whatever its priority. The
    // merged view is what a layered build leaves, and a directory of the
    // upper's is the one the view shows.
    let scratch = Scratch::new("alpine-base-directory");
    let base = scratch.join("base");
    lay_root(
        &scratch,
        &base,
        None,
        &[package_of(
            "foo",
            "",
            &[("srv", Ships::Dir(0o755)), ("srv/foo", Ships::Dir(0o711))],
        )],
    )
    .expect("the base lays down");
    // One no package of the base records, as a script makes one, and one the
    // base's package records and something since has given another mode.
    for (path, mode) in [("srv/made", 0o700), ("srv", 0o751)] {
        let path = base.join(path);
        std::fs::create_dir_all(&path).expect("the directory is creatable");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("settable");
    }

    let upper = scratch.join("upper");
    let installed = lay_root(
        &scratch,
        &upper,
        Some(&base),
        &[
            package_of(
                "bar",
                "replaces_priority = 9\n",
                &[
                    ("srv", Ships::Dir(0o755)),
                    ("srv/foo", Ships::Dir(0o755)),
                    ("srv/foo/bar", Ships::File(0o644, b"bar")),
                    ("srv/made", Ships::Dir(0o755)),
                    ("srv/new", Ships::Dir(0o750)),
                ],
            ),
            // Once the upper holds the directory, to hold the file above.
            package_of(
                "baz",
                "",
                &[("srv", Ships::Dir(0o755)), ("srv/foo", Ships::Dir(0o700))],
            ),
        ],
    )
    .expect("the increment lays down");
    assert_eq!(
        dir_mode(&upper.join("srv/foo")),
        0o711,
        "it holds the increment's file, at the base's mode"
    );
    assert_eq!(dir_mode(&upper.join("srv")), 0o751);
    assert!(
        !upper.join("srv/made").exists(),
        "the base's directory shows through"
    );
    assert_eq!(
        dir_mode(&upper.join("srv/new")),
        0o750,
        "the increment's own"
    );
    assert!(
        installed.contains("P:bar\n")
            && installed.contains("F:srv\nF:srv/foo\nR:bar\n")
            && installed.contains("F:srv/made\nF:srv/new\nM:0:0:750\n"),
        "the increment's record says what its package does: {installed}"
    );
    assert!(
        installed.contains("F:srv\nF:srv/foo\nM:0:0:711\n"),
        "{installed}"
    );
}

#[test]
fn a_directory_its_owner_cannot_search_holds_what_the_packages_ship_in_it() {
    // One extraction serves every package, so none is refused by the mode
    // another gave a directory, and what was laid down there is read before the
    // directories have their modes.
    let scratch = Scratch::new("alpine-closed-directory");
    let staging = scratch.join("root");
    std::fs::create_dir_all(&staging).expect("the staging tree is creatable");
    let shipping = |name: &str| {
        let mut tree = ferroday_cage_testkit::tar::Tar::new();
        let checksum = ferroday_cage_testkit::tar::pax_record(
            b"APK-TOOLS.checksum.SHA1",
            digest::hex(&sign::sha1(b"")),
        );
        tree.dir("srv", 0o755)
            .dir("srv/closed", 0o400)
            .pax(&checksum)
            .file_owned(&format!("srv/closed/{name}"), 0o644, 5, 5, b"");
        acquired_from(
            &scratch,
            &container_of(
                &format!("pkgname = {name}\npkgver = 1.0-r0\narch = x86_64\nsize = 1\n"),
                &tree.finish(),
            ),
        )
    };
    let (_, subjects) = lay_down(
        &staging,
        None,
        Carried::default(),
        &mut [shipping("aa"), shipping("bb")],
        "x86_64",
        &[0, 1],
        &mut Silent,
    )
    .expect("the packages lay down");
    for subject in &subjects {
        assert!(
            subject
                .declared
                .iter()
                .all(|entry| entry.stated.laid.is_some()),
            "{}",
            subject.name
        );
        assert_eq!(subject.declared.len(), 1, "{}", subject.name);
    }
    assert_eq!(dir_mode(&staging.join("srv/closed")), 0o400);
}

#[test]
fn a_package_s_record_states_the_owner_it_does_whoever_the_directory_has() {
    // Three packages ship one directory, and each states an owner for it. The
    // directory is given the owner of the package that describes it, and each
    // package's record states its own, so each is declared against its package,
    // and the two that give nothing say so.
    let scratch = Scratch::new("alpine-declared-directory");
    let staging = scratch.join("root");
    std::fs::create_dir_all(&staging).expect("the staging tree is creatable");
    let shipping = |name: &str, ids: Option<u32>| {
        let mut tree = ferroday_cage_testkit::tar::Tar::new();
        tree.dir("srv", 0o755);
        match ids {
            Some(id) => tree.dir_owned("srv/shared", 0o750, id, id),
            None => tree.dir("srv/shared", 0o755),
        };
        acquired_from(
            &scratch,
            &container_of(
                &format!("pkgname = {name}\npkgver = 1.0-r0\narch = x86_64\nsize = 1\n"),
                &tree.finish(),
            ),
        )
    };
    let declared = |packages: &mut [Acquired]| -> Vec<(String, u32, bool)> {
        let root = staging.join(packages.len().to_string());
        std::fs::create_dir_all(&root).expect("creatable");
        let order: Vec<usize> = (0..packages.len()).collect();
        let (_, subjects) = lay_down(
            &root,
            None,
            Carried::default(),
            packages,
            "x86_64",
            &order,
            &mut Silent,
        )
        .expect("the packages lay down");
        let mut declared = Vec::new();
        for (at, subject) in subjects.iter().enumerate() {
            for entry in &subject.declared {
                assert_eq!(entry.record, at);
                assert_eq!(entry.stated.path, b"srv/shared");
                declared.push((
                    subject.name.clone(),
                    entry.stated.owner.uid,
                    entry.stated.laid.is_some(),
                ));
            }
        }
        declared
    };
    // `aa` describes it, laid down after one it outranks and before another.
    assert_eq!(
        declared(&mut [
            shipping("bb", Some(5)),
            shipping("aa", Some(7)),
            shipping("cc", Some(9)),
        ]),
        [
            ("bb".to_string(), 5, false),
            ("aa".to_string(), 7, true),
            ("cc".to_string(), 9, false),
        ],
    );
    // And where the package that describes it states root, nothing is given and
    // the other's record says what it states.
    assert_eq!(
        declared(&mut [shipping("bb", Some(5)), shipping("aa", None)]),
        [("bb".to_string(), 5, false)],
    );
}

#[test]
fn a_path_one_increment_package_takes_from_the_base_is_its_own_to_lose() {
    // The second of the increment's packages is judged against the first, which
    // took the path from the base, and not against the base.
    let ships = |contents| only(contents, Vec::new());
    let scratch = Scratch::new("alpine-taken-twice");
    let base = scratch.join("base");
    lay_root(
        &scratch,
        &base,
        None,
        &[package_of("aa", "", &ships(b"of aa"))],
    )
    .expect("the base lays down");
    let installed = lay_root(
        &scratch,
        &scratch.join("upper"),
        Some(&base),
        &[
            package_of("bb", "replaces = aa\n", &ships(b"of bb")),
            package_of("cc", "replaces = bb\n", &ships(b"of cc")),
        ],
    )
    .expect("each takes the path from the last");
    assert_eq!(installed.matches("R:x\n").count(), 1, "{installed}");
    assert_eq!(
        std::fs::read(scratch.join("upper/usr/only/x")).expect("laid"),
        b"of cc",
    );
    // The base's own database is what it was, and is the lower's to keep.
    let untouched = std::fs::read_to_string(base.join("lib/apk/db/installed")).expect("the base");
    assert_eq!(untouched.matches("R:x\n").count(), 1, "{untouched}");

    let err = lay_root(
        &scratch,
        &scratch.join("refused"),
        Some(&base),
        &[
            package_of("bb", "replaces = aa\n", &ships(b"of bb")),
            package_of("cc", "replaces = aa\n", &ships(b"of cc")),
        ],
    )
    .expect_err("cc names the package the path was taken from");
    assert!(
        matches!(
            std::error::Error::source(&err).and_then(|source| source.downcast_ref()),
            Some(AlpineError::Collision { owner, claimant, .. })
                if owner == "bb" && claimant == "cc"
        ),
        "{err:?}",
    );
}

#[test]
fn a_directory_and_a_file_at_one_path_collide_whichever_is_laid_first() {
    // The extraction alone would let the later one win, silently: a
    // directory entry replaces a file, and a file replaces an empty
    // directory. Which survived depended on the unpack order, and the
    // earlier package's record went on describing what was gone.
    // `replaces` does not settle it, as it does not for apk.
    for replaces in ["", "replaces = file\nreplaces = directory\n"] {
        for inside in [Some("child"), None] {
            let (_, laid) = lay(&[
                ("file", replaces, as_file()),
                ("directory", replaces, as_directory(inside)),
            ]);
            assert_eq!(
                collision_of(laid),
                (
                    "file".to_string(),
                    "directory".to_string(),
                    Some("directory".to_string())
                ),
                "the file first, {inside:?}, {replaces:?}",
            );
            let (_, laid) = lay(&[
                ("directory", replaces, as_directory(inside)),
                ("file", replaces, as_file()),
            ]);
            assert_eq!(
                collision_of(laid),
                (
                    "directory".to_string(),
                    "file".to_string(),
                    Some("directory".to_string())
                ),
                "the directory first, {inside:?}, {replaces:?}",
            );
        }
    }
}

#[test]
fn a_link_to_a_directory_satisfies_a_later_directory_entry() {
    // The merged-usr shape, and `var/run -> ../run`: the later package's
    // files land through the link, which stays the earlier package's.
    let (scratch, laid) = lay(&[
        ("link", "", as_link("real")),
        ("directory", "", as_directory(Some("child"))),
    ]);
    laid.expect("a link to a directory is not a collision");
    let thing = scratch.join("root/usr/lib/thing");
    assert!(
        std::fs::symlink_metadata(&thing)
            .expect("the link is there")
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        std::fs::read(scratch.join("root/usr/lib/real/child")).expect("the file landed"),
        b"inside",
    );
}

#[test]
fn a_link_that_is_not_to_a_directory_collides_with_a_directory_either_way() {
    // A dangling link is replaced by the extraction, which the tree shows
    // afterwards. A link laid where a directory is collides at once.
    let (_, laid) = lay(&[
        ("link", "", as_link("nowhere")),
        ("directory", "", as_directory(Some("child"))),
    ]);
    assert_eq!(
        collision_of(laid),
        (
            "link".to_string(),
            "directory".to_string(),
            Some("directory".to_string())
        ),
    );
    let (_, laid) = lay(&[
        ("directory", "", as_directory(Some("child"))),
        ("link", "", as_link("real")),
    ]);
    assert_eq!(
        collision_of(laid),
        (
            "directory".to_string(),
            "link".to_string(),
            Some("directory".to_string())
        ),
    );
}

#[test]
fn a_path_holding_a_newline_is_refused_before_it_is_recorded() {
    // Recorded as it stands, the path would be read back as lines of its
    // own: a record of a package the root does not hold.
    let path = "usr/lib/x\n\nC:Q1forged=\nP:musl\nV:9999-r0\nF:usr";
    let (scratch, laid) = lay(&[("one", "", one_file_archive(path, b"forged"))]);
    let Err(err) = laid else {
        panic!("the path cannot be recorded");
    };
    assert!(
        matches!(&err, ProvisionError::EntryRefused { reason, .. } if reason.contains("newline")),
        "{err}"
    );
    assert!(
        !scratch.join("root/usr/lib").exists()
            || ferroday_cage_testkit::scratch::entries(&scratch.join("root/usr/lib")).is_empty(),
        "nothing of the entry was written"
    );
}

#[test]
fn a_kept_claim_leaves_the_earlier_package_s_file_on_disk() {
    // The record says the earlier package still owns the path, so the
    // earlier package's bytes have to be what is there. Without a way to
    // tell the extractor to skip the entry, the later package's bytes
    // overwrote them and the finished root disagreed with its own `Z:`
    // digest — which `apk audit` reports as a modified file.
    let (scratch, database) = lay_contested(&[
        (
            "aaa-earlier",
            "replaces = zzz-later\nreplaces_priority = 1\n",
            b"earlier",
        ),
        ("zzz-later", "", b"later"),
    ]);
    assert_eq!(
        std::fs::read(scratch.join("root/usr/bin/tool")).expect("the file is there"),
        b"earlier",
    );
    let installed = String::from_utf8(database.installed()).expect("the database is text");
    assert_eq!(installed.matches("R:tool").count(), 1, "{installed}");
}

#[test]
fn a_path_one_archive_carries_twice_is_recorded_once_as_its_later_entry() {
    let mut tree = ferroday_cage_testkit::tar::Tar::new();
    tree.dir("usr", 0o755);
    checked_file(&mut tree, "usr/tool", 0o644, b"first");
    checked_file(&mut tree, "usr/other", 0o644, b"other");
    checked_file(&mut tree, "usr/tool", 0o755, b"second");
    let (scratch, laid) = lay(&[("only", "", tree.finish())]);
    let database = laid.expect("tar permits it");
    let installed = String::from_utf8(database.installed()).expect("the database is text");
    let digest = |contents: &[u8]| sign::identity(&sign::sha1(contents));
    let expected = format!(
        "F:usr\nR:tool\na:0:0:755\nZ:{}\nR:other\nZ:{}\n",
        digest(b"second"),
        digest(b"other"),
    );
    assert!(installed.contains(&expected), "{installed}");
    assert_eq!(
        std::fs::read(scratch.join("root/usr/tool")).expect("laid"),
        b"second",
    );
}

#[test]
fn a_replacing_claim_leaves_one_owner_whichever_way_the_names_sort() {
    // The replacer taking the path over has to take the file line with it.
    // Alpine's own case has the replacer sorting after the replaced, which
    // hides a stale earlier line: `apk` reads records in name order, so the
    // replacer's digest survives and matches the disk by luck. Reversing the
    // sort is what exposes it.
    for (earlier, later) in [
        ("aaa-replaced", "zzz-replacer"),
        ("zzz-replaced", "aaa-replacer"),
    ] {
        let (scratch, database) = lay_contested(&[
            (earlier, "", b"earlier"),
            (later, &format!("replaces = {earlier}\n"), b"later"),
        ]);
        assert_eq!(
            std::fs::read(scratch.join("root/usr/bin/tool")).expect("the file is there"),
            b"later",
            "{later} replaces {earlier}",
        );
        // One owner, and it is the one whose bytes are on disk.
        let installed = String::from_utf8(database.installed()).expect("the database is text");
        assert_eq!(
            installed.matches("R:tool").count(),
            1,
            "{earlier} then {later}:\n{installed}",
        );
        let owner = installed
            .split("\n\n")
            .find(|record| record.contains("R:tool"))
            .expect("some record holds it");
        assert!(owner.contains(&format!("P:{later}")), "{owner}");
    }
}

#[test]
fn an_increment_keeps_what_no_package_of_the_base_owns_beneath_etc() {
    // What apk 3.0.11 left of the same root and the same package: beneath
    // `/etc` an entry no package owns stays, whatever its kind, and the
    // package's goes beside it as `.apk-new`, or nowhere where the two hold the
    // same. Anywhere else the package's entry replaces it. The package's record
    // names the entry it ships and its digest in each case.
    let scratch = Scratch::new("alpine-protected-paths");
    let base = scratch.join("base");
    lay_root(
        &scratch,
        &base,
        None,
        &[package_of(
            "old",
            "",
            &[
                ("etc", Ships::Dir(0o755)),
                (
                    "etc/owned.conf",
                    Ships::File(0o644, b"the base's package's"),
                ),
            ],
        )],
    )
    .expect("the base lays down");
    let made = |path: &str, contents: &[u8]| {
        let path = base.join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("creatable");
        std::fs::write(path, contents).expect("writable");
    };
    for path in [
        "etc/tool.conf",
        "etc/sub/deep.conf",
        "etc/to-link.conf",
        "usr/lib/tool.txt",
    ] {
        made(path, b"admin");
    }
    made("etc/same.conf", b"same");
    std::fs::create_dir_all(base.join("etc/directory.conf/inner")).expect("creatable");
    for (target, path) in [
        ("admin.conf", "etc/link.conf"),
        ("tool.conf", "etc/same-link.conf"),
        ("nowhere", "etc/from-link.conf"),
    ] {
        std::os::unix::fs::symlink(target, base.join(path)).expect("linkable");
    }

    let upper = scratch.join("upper");
    let file = || Ships::File(0o644, b"package");
    let installed = lay_root(
        &scratch,
        &upper,
        Some(&base),
        &[package_of(
            "tool",
            "replaces = old\n",
            &[
                ("etc", Ships::Dir(0o755)),
                ("etc/tool.conf", file()),
                ("etc/same.conf", Ships::File(0o600, b"same")),
                ("etc/to-link.conf", Ships::Link("tool.conf")),
                ("etc/link.conf", Ships::Link("tool.conf")),
                ("etc/same-link.conf", Ships::Link("tool.conf")),
                ("etc/from-link.conf", file()),
                ("etc/directory.conf", file()),
                ("etc/owned.conf", file()),
                ("etc/new.conf", file()),
                ("etc/sub", Ships::Dir(0o755)),
                ("etc/sub/deep.conf", file()),
                ("usr", Ships::Dir(0o755)),
                ("usr/lib", Ships::Dir(0o755)),
                ("usr/lib/tool.txt", file()),
            ],
        )],
    )
    .expect("the increment lays down");

    assert_eq!(
        ferroday_cage_testkit::scratch::entries(&upper.join("etc")),
        [
            "directory.conf.apk-new",
            "from-link.conf.apk-new",
            "link.conf.apk-new",
            "new.conf",
            "owned.conf",
            "sub",
            "to-link.conf.apk-new",
            "tool.conf.apk-new",
        ],
    );
    let read = |path: &str| std::fs::read(upper.join(path)).expect("the file reads");
    assert_eq!(read("etc/tool.conf.apk-new"), b"package");
    assert_eq!(read("etc/sub/deep.conf.apk-new"), b"package");
    assert_eq!(
        read("etc/owned.conf"),
        b"package",
        "the base's package gave it up",
    );
    assert_eq!(read("usr/lib/tool.txt"), b"package");
    assert_eq!(
        std::fs::read_link(upper.join("etc/link.conf.apk-new")).expect("a link"),
        Path::new("tool.conf"),
    );
    let digest = sign::identity(&sign::sha1(b"package"));
    assert!(
        installed.contains(&format!("R:tool.conf\nZ:{digest}\n"))
            && installed.contains("R:same.conf\na:0:0:600\n")
            && !installed.contains("apk-new"),
        "{installed}",
    );
}

#[test]
fn a_root_s_own_rules_say_what_an_increment_keeps() {
    // As apk 3.0.13 left the same root and packages: a rule file protects a
    // directory `/etc` is not above, and leaves one beneath `/etc` unprotected.
    // The one the increment ships says nothing of the increment itself.
    let scratch = Scratch::new("alpine-protected-rules");
    let base = scratch.join("base");
    lay_root(
        &scratch,
        &base,
        None,
        &[package_of("old", "", &[("etc", Ships::Dir(0o755))])],
    )
    .expect("the base lays down");
    let made = |path: &str, contents: &[u8]| {
        let path = base.join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("creatable");
        std::fs::write(path, contents).expect("writable");
    };
    made(
        "etc/apk/protected_paths.d/site.list",
        b"# What the site edits.\n/srv/app/\n-etc/generated\n",
    );
    let paths = [
        "srv/app/conf/main.conf",
        "srv/other/main.conf",
        "etc/generated/x.conf",
        "etc/kept/x.conf",
    ];
    for path in paths {
        made(path, b"admin");
    }

    let upper = scratch.join("upper");
    let mut ships = vec![(
        "etc/apk/protected_paths.d/shipped.list",
        Ships::File(0o644, b"-etc/kept\n+srv/other\n"),
    )];
    ships.extend(paths.map(|path| (path, Ships::File(0o644, b"package"))));
    lay_root(
        &scratch,
        &upper,
        Some(&base),
        &[package_of("tool", "", &ships)],
    )
    .expect("the increment lays down");

    let left = |path: &str| {
        let read = |path: String| {
            std::fs::read_to_string(upper.join(path)).unwrap_or_else(|_| "nothing".to_string())
        };
        (read(path.to_string()), read(format!("{path}.apk-new")))
    };
    let of = |here: &str, beside: &str| (here.to_string(), beside.to_string());
    assert_eq!(left(paths[0]), of("nothing", "package"));
    assert_eq!(left(paths[1]), of("package", "nothing"));
    assert_eq!(left(paths[2]), of("package", "nothing"));
    assert_eq!(left(paths[3]), of("nothing", "package"));
}

#[test]
fn a_protected_file_a_package_takes_over_is_kept_where_something_changed_it() {
    // As apk 3.0.13 left the same root: the path changes hands in the database,
    // and what is there stays where it is not what the package giving it up is
    // recorded with, a file whose record states no digest among them.
    let scratch = Scratch::new("alpine-protected-changed");
    let base = scratch.join("base");
    let paths = [
        "etc/changed",
        "etc/unchanged",
        "etc/link",
        "etc/agreed",
        "etc/gone",
        "etc/unstated",
        "usr/changed",
    ];
    let mut ships: Vec<(&str, Ships)> =
        vec![("etc", Ships::Dir(0o755)), ("usr", Ships::Dir(0o755))];
    ships.extend(paths.map(|path| match path {
        "etc/link" => (path, Ships::Link("old")),
        _ => (path, Ships::File(0o644, b"old's")),
    }));
    lay_root(&scratch, &base, None, &[package_of("old", "", &ships)]).expect("the base lays down");
    for path in ["etc/changed", "usr/changed"] {
        std::fs::write(base.join(path), "admin").expect("writable");
    }
    std::fs::write(base.join("etc/agreed"), "package").expect("writable");
    std::fs::remove_file(base.join("etc/gone")).expect("removable");
    std::fs::remove_file(base.join("etc/link")).expect("removable");
    std::os::unix::fs::symlink("admin", base.join("etc/link")).expect("linkable");
    // The record of one file loses the line its digest is on.
    let database = base.join("lib/apk/db/installed");
    let text = std::fs::read_to_string(&database).expect("the database reads");
    let (above, below) = text.split_once("R:unstated\n").expect("it is recorded");
    let below = below.split_once("Z:").expect("its digest is").1;
    let below = below.split_once('\n').expect("a line ends").1;
    std::fs::write(&database, format!("{above}R:unstated\n{below}")).expect("writable");

    let taking = |name: &str, contents: &'static [u8], replaces: &str| {
        let ships: Vec<(&str, Ships)> = paths
            .iter()
            .map(|path| match *path {
                "etc/link" => (*path, Ships::Link("new")),
                path => (path, Ships::File(0o644, contents)),
            })
            .collect();
        package_of(name, replaces, &ships)
    };
    // One package takes them, and then a second from the first.
    for (upper, packages) in [
        ("one", vec![taking("tool", b"package", "replaces = old\n")]),
        (
            "two",
            vec![
                taking("first", b"first's", "replaces = old\n"),
                taking("tool", b"package", "replaces = old first\n"),
            ],
        ),
    ] {
        let upper = scratch.join(upper);
        let installed =
            lay_root(&scratch, &upper, Some(&base), &packages).expect("the increment lays down");
        assert_eq!(
            ferroday_cage_testkit::scratch::entries(&upper.join("etc")),
            match packages.len() {
                1 => vec![
                    "changed.apk-new",
                    "gone",
                    "link.apk-new",
                    "unchanged",
                    "unstated.apk-new"
                ],
                // The first package's went beside what the second's agrees with.
                _ => vec![
                    "agreed.apk-new",
                    "changed.apk-new",
                    "gone",
                    "link.apk-new",
                    "unchanged",
                    "unstated.apk-new",
                ],
            },
        );
        for path in [
            "etc/changed.apk-new",
            "etc/gone",
            "etc/unchanged",
            "usr/changed",
        ] {
            assert_eq!(
                std::fs::read_to_string(upper.join(path)).expect("the file reads"),
                "package",
                "{path}"
            );
        }
        assert_eq!(installed.matches("R:changed\n").count(), 2, "{installed}");
    }
}

#[test]
fn a_hard_link_is_recorded_with_its_target_s_digest() {
    // As apk 3.0.11 records one whose archive entry states no digest.
    let scratch = Scratch::new("alpine-hard-link-digest");
    let installed = lay_root(
        &scratch,
        &scratch.join("root"),
        None,
        &[package_of(
            "hard",
            "",
            &[
                ("usr", Ships::Dir(0o755)),
                ("usr/a", Ships::File(0o644, b"hard")),
                ("usr/b", Ships::Hard("usr/a")),
                ("usr/c", Ships::Hard("./usr/a")),
            ],
        )],
    )
    .expect("the package lays down");
    let digest = sign::identity(&sign::sha1(b"hard"));
    assert!(
        installed.contains(&format!(
            "R:a\nZ:{digest}\nR:b\nZ:{digest}\nR:c\nZ:{digest}\n"
        )),
        "{installed}",
    );
}
