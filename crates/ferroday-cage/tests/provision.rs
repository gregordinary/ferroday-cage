//! Integration tests for the tarball provisioner: extraction semantics,
//! compression handling, and containment against hostile archives.
//!
//! Archives are built byte by byte by the testkit's `Tar`, so the tests can
//! produce entries no well-behaved tar tool writes: absolute paths, `..`
//! components, links pointing out of the tree.

mod common;

use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use common::{Tar, compress};
use ferroday_cage::provision::{
    Provision, ProvisionError, ProvisionEvent, ProvisionObserver, Provisioned, Tarball, ensure,
};
use ferroday_cage_testkit::scratch::mode_of;

/// The modification time every entry the named builders append carries, so a
/// test reading one back has a time that is not the epoch.
const MTIME: u64 = 1_000_000_000;

/// A tar stream whose entries carry [`MTIME`].
fn archive() -> Tar {
    Tar::new().stamped(MTIME)
}

/// The same, writing pre-POSIX v7 headers, so one fixture can be produced in
/// both formats and the two trees compared.
fn archive_v7() -> Tar {
    Tar::new().v7().stamped(MTIME)
}

/// Writes `archive` to disk and provisions a rootfs from it, returning
/// the rootfs path.
fn provision(name: &str, archive: &[u8]) -> PathBuf {
    let dir = common::scratch_dir(name);
    let tarball = dir.join("archive.tar");
    fs::write(&tarball, archive).unwrap();
    let dest = dir.join("rootfs");
    assert_eq!(
        ensure(&dest, &mut Tarball::new(&tarball)).unwrap(),
        Provisioned::Created
    );
    dest
}

/// Provisions expecting failure, returning the error and asserting the
/// destination was not published.
fn provision_err(name: &str, archive: &[u8]) -> ProvisionError {
    provision_err_at(name, archive).0
}

/// Like [`provision_err`], but also returns the destination the extraction
/// targeted, so a test can check the true location a hostile entry aimed at.
fn provision_err_at(name: &str, archive: &[u8]) -> (ProvisionError, PathBuf) {
    let dir = common::scratch_dir(name);
    let tarball = dir.join("archive.tar");
    fs::write(&tarball, archive).unwrap();
    let dest = dir.join("rootfs");
    let err = ensure(&dest, &mut Tarball::new(&tarball)).unwrap_err();
    assert!(
        !dest.exists(),
        "a failed extraction must not publish a rootfs"
    );
    (err, dest)
}

#[test]
fn files_directories_and_modes_extract() {
    let mut tar = archive();
    tar.dir("./", 0o711)
        .dir("locked", 0o555)
        .file("locked/data", 0o640, b"inside a read-only directory")
        .file("bin/tool", 0o4755, b"#!/bin/true\n")
        .file("empty", 0o600, b"");
    let rootfs = provision("extract-basic", &tar.finish());

    assert_eq!(
        fs::read(rootfs.join("locked/data")).unwrap(),
        b"inside a read-only directory"
    );
    assert_eq!(mode_of(rootfs.join("locked")), 0o555);
    assert_eq!(mode_of(rootfs.join("locked/data")), 0o640);
    // The setuid bit survives; the implied bin/ directory defaults to 755.
    assert_eq!(mode_of(rootfs.join("bin/tool")), 0o4755);
    assert_eq!(mode_of(rootfs.join("bin")), 0o755);
    assert_eq!(fs::read(rootfs.join("empty")).unwrap(), b"");
    // The ./ entry describes the rootfs directory itself.
    assert_eq!(mode_of(&rootfs), 0o711);

    // Make the read-only directory writable again so the next run's
    // scratch cleanup can remove the tree.
    common::set_mode(rootfs.join("locked"), 0o755);
}

#[test]
fn mtimes_apply_to_files_and_directories() {
    let mut tar = archive();
    tar.dir("d", 0o755)
        .file_mtime("d/f", 0o644, b"content", 1_234_567_890);
    let rootfs = provision("extract-mtime", &tar.finish());

    assert_eq!(
        fs::metadata(rootfs.join("d/f")).unwrap().mtime(),
        1_234_567_890
    );
    // The directory keeps its own (older) time even though its child was
    // written afterward: directory times are applied last.
    assert_eq!(
        fs::metadata(rootfs.join("d")).unwrap().mtime(),
        MTIME as i64
    );
}

#[test]
fn symlinks_store_targets_verbatim() {
    let mut tar = archive();
    tar.symlink("absolute", "/usr/share/zoneinfo/UTC")
        .symlink("relative", "../sibling")
        .file("through/real", 0o644, b"x");
    let rootfs = provision("extract-symlink", &tar.finish());

    assert_eq!(
        fs::read_link(rootfs.join("absolute")).unwrap(),
        Path::new("/usr/share/zoneinfo/UTC")
    );
    // A symlink whose target points out of the tree is data, not a
    // traversal: it extracts verbatim and is never followed.
    assert_eq!(
        fs::read_link(rootfs.join("relative")).unwrap(),
        Path::new("../sibling")
    );
}

#[test]
fn hardlinks_share_the_inode() {
    let mut tar = archive();
    tar.file("original", 0o644, b"shared")
        .hardlink("copy", "original");
    let rootfs = provision("extract-hardlink", &tar.finish());

    let a = fs::metadata(rootfs.join("original")).unwrap();
    let b = fs::metadata(rootfs.join("copy")).unwrap();
    assert_eq!(a.ino(), b.ino());
    assert_eq!(fs::read(rootfs.join("copy")).unwrap(), b"shared");
}

#[test]
fn a_hardlink_to_a_name_already_holding_its_target_is_already_done() {
    // GNU tar lists a multiply-linked path it is given twice as the file and
    // then as a link onto itself. Replacing the name to make room for the link
    // removes the file the link is to, so the name already holding the target
    // is taken as done, by inode, however the two names are spelled.
    let mut tar = archive();
    tar.file("twice", 0o644, b"listed twice")
        .hardlink("twice", "twice")
        .file("original", 0o644, b"shared")
        .hardlink("copy", "original")
        .hardlink("copy", "original");
    let rootfs = provision("extract-hardlink-to-itself", &tar.finish());
    assert_eq!(fs::read(rootfs.join("twice")).unwrap(), b"listed twice");
    let ino = |name: &str| fs::symlink_metadata(rootfs.join(name)).unwrap().ino();
    assert_eq!(ino("copy"), ino("original"));
    assert_eq!(
        fs::symlink_metadata(rootfs.join("original"))
            .unwrap()
            .nlink(),
        2
    );
}

#[test]
fn a_hardlink_reaching_its_target_through_a_merged_usr_alias_is_already_done() {
    // `bin` is a link to `usr/bin`, so `bin/x` and `usr/bin/x` are one name,
    // which an archive of a tree that was not merged lists as a file and a link.
    let mut tar = archive();
    tar.dir("usr/bin", 0o755)
        .symlink("bin", "usr/bin")
        .file("bin/x", 0o755, b"#!/bin/sh\n")
        .hardlink("usr/bin/x", "bin/x");
    let rootfs = provision("extract-hardlink-alias", &tar.finish());
    assert_eq!(fs::read(rootfs.join("usr/bin/x")).unwrap(), b"#!/bin/sh\n");
    assert!(
        fs::symlink_metadata(rootfs.join("bin"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[test]
fn fifos_extract_and_devices_skip() {
    let mut tar = archive();
    tar.dir("dev", 0o755)
        .char_device("dev/console")
        .fifo("pipe", 0o666);
    let rootfs = provision("extract-fifo-dev", &tar.finish());

    assert!(
        fs::symlink_metadata(rootfs.join("pipe"))
            .unwrap()
            .file_type()
            .is_fifo()
    );
    assert_eq!(mode_of(rootfs.join("pipe")), 0o666);
    // The /dev directory extracts; the node inside it does not.
    assert!(rootfs.join("dev").is_dir());
    assert!(!rootfs.join("dev/console").exists());
}

#[test]
fn a_volume_label_is_refused() {
    // GNU tar reads a label as the archive's name, and Python extracts it as a
    // file, so the two lay down different trees from one archive.
    let mut tar = archive();
    tar.header(b"volume-label", b'V', 0, 0, 0, b"")
        .file("after", 0o644, b"x");
    let err = provision_err("extract-volume-label", &tar.finish());
    assert!(
        matches!(&err, ProvisionError::Archive { reason, .. } if *reason == ferrotape::ErrorKind::VolumeLabel.to_string()),
        "{err}"
    );
}

#[test]
fn later_entries_replace_earlier_ones() {
    let mut tar = archive();
    tar.file("x", 0o644, b"old")
        .file("x", 0o600, b"new")
        .symlink("y", "x")
        .file("y", 0o644, b"now a file");
    let rootfs = provision("extract-replace", &tar.finish());

    assert_eq!(fs::read(rootfs.join("x")).unwrap(), b"new");
    assert_eq!(mode_of(rootfs.join("x")), 0o600);
    assert!(
        !fs::symlink_metadata(rootfs.join("y"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(rootfs.join("y")).unwrap(), b"now a file");
}

#[test]
fn a_file_entry_landing_on_a_non_empty_directory_is_an_error() {
    // The replacement path removes what is in the way. A non-empty directory
    // cannot be removed, and extraction must say so rather than skip the entry
    // or leave a half-replaced tree: the two differ in what the finished rootfs
    // contains, and only one of them is reportable.
    let mut tar = archive();
    tar.dir("collide", 0o755)
        .file("collide/inside", 0o644, b"occupant")
        .file("collide", 0o644, b"now a file");
    let error = provision_err("extract-onto-non-empty", &tar.finish());
    assert!(
        matches!(error, ProvisionError::Io { .. }),
        "an unremovable obstruction is an I/O failure: {error}",
    );
    assert!(
        error.to_string().contains("collide"),
        "the report names the entry: {error}",
    );
}

#[test]
fn deferred_directory_metadata_does_not_follow_a_replacing_symlink() {
    // A directory records its deferred mode, then, while empty, is replaced by
    // a symlink to another in-tree directory. Finalizing the recorded metadata
    // must not follow that symlink and stamp the archive's mode onto the
    // target: the leaf is no longer the directory it described.
    let mut tar = archive();
    tar.dir("target", 0o755)
        .file("target/keep", 0o644, b"untouched")
        .dir("d", 0o700)
        .symlink("d", "target");
    let rootfs = provision("extract-dir-meta-symlink", &tar.finish());

    // `d` ends as the symlink, and `target` keeps its own mode rather than
    // inheriting `d`'s recorded 0o700.
    assert!(
        fs::symlink_metadata(rootfs.join("d"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(mode_of(rootfs.join("target")), 0o755);
    assert_eq!(fs::read(rootfs.join("target/keep")).unwrap(), b"untouched");
}

#[test]
fn gnu_long_names_and_pax_paths_apply() {
    let long = format!("deep/{}/leaf", "x".repeat(120));
    let mut tar = archive();
    tar.gnu_longname_file(&long, b"long-name content")
        .pax_file("pax/renamed", b"pax content");
    let rootfs = provision("extract-longname", &tar.finish());

    assert_eq!(fs::read(rootfs.join(&long)).unwrap(), b"long-name content");
    // The pax path record overrides the placeholder header name.
    assert_eq!(
        fs::read(rootfs.join("pax/renamed")).unwrap(),
        b"pax content"
    );
    assert!(!rootfs.join("pax-placeholder").exists());
}

#[test]
fn merged_usr_style_symlink_traversal_extracts() {
    // A tarball from a merged-usr system: bin is a symlink to usr/bin,
    // and later entries pass through it. In-tree traversal must work.
    let mut tar = archive();
    tar.dir("usr", 0o755)
        .dir("usr/bin", 0o755)
        .symlink("bin", "usr/bin")
        .file("bin/sh", 0o755, b"#!");
    let rootfs = provision("extract-merged-usr", &tar.finish());

    assert_eq!(fs::read(rootfs.join("usr/bin/sh")).unwrap(), b"#!");
    assert!(
        fs::symlink_metadata(rootfs.join("bin"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[test]
fn a_directory_entry_does_not_replace_a_merged_usr_alias() {
    // The merged-usr alias `lib -> usr/lib` is laid first (as a base's
    // base-files ships it), then a later package carries a bare `lib/`
    // directory entry of its own — a kernel image's `/lib/modules`, say. That
    // directory entry must pass through the alias, not replace the symlink with
    // a real directory: the dynamic linker under `usr/lib` is reachable only as
    // `lib/...`, so clobbering the symlink orphans it and nothing dynamically
    // linked in the tree can start.
    let mut tar = archive();
    tar.dir("usr", 0o755)
        .dir("usr/lib", 0o755)
        .symlink("lib", "usr/lib")
        .file("usr/lib/ld.so", 0o755, b"the dynamic linker")
        .dir("lib", 0o755) // the aliased directory entry: must not clobber
        .file("lib/modules/mod", 0o644, b"a kernel module");
    let rootfs = provision("extract-alias-dir", &tar.finish());

    // The alias survives as a symlink.
    assert!(
        fs::symlink_metadata(rootfs.join("lib"))
            .unwrap()
            .file_type()
            .is_symlink(),
        "the merged-usr alias must remain a symlink, not become a real directory",
    );
    // The linker is still reachable through it.
    assert_eq!(
        fs::read(rootfs.join("lib/ld.so")).unwrap(),
        b"the dynamic linker",
    );
    // The aliased entry's own child landed under the alias target.
    assert_eq!(
        fs::read(rootfs.join("usr/lib/modules/mod")).unwrap(),
        b"a kernel module",
    );
}

#[test]
fn a_directory_entry_replaces_a_symlink_to_a_nondirectory() {
    // The alias exception is precise: only a symlink resolving in-tree to a
    // directory is preserved. A symlink to a non-directory, or a dangling one,
    // is still replaced by a directory entry, per the tar supersede convention.
    let mut tar = archive();
    tar.file("afile", 0o644, b"a regular file")
        .symlink("to_file", "afile") // resolves to a non-directory
        .symlink("dangling", "nowhere") // resolves to nothing
        .dir("to_file", 0o755)
        .dir("dangling", 0o755)
        .file("to_file/child", 0o644, b"under the replaced link")
        .file("dangling/child", 0o644, b"under the replaced link");
    let rootfs = provision("extract-alias-replace", &tar.finish());

    for name in ["to_file", "dangling"] {
        assert!(
            fs::symlink_metadata(rootfs.join(name))
                .unwrap()
                .file_type()
                .is_dir(),
            "a symlink not resolving to a directory must be replaced by the directory entry ({name})",
        );
        assert_eq!(
            fs::read(rootfs.join(name).join("child")).unwrap(),
            b"under the replaced link",
        );
    }
    // The regular file the first link pointed at is untouched by the replace.
    assert_eq!(fs::read(rootfs.join("afile")).unwrap(), b"a regular file");
}

#[test]
fn gzip_xz_zstd_and_plain_all_extract() {
    let mut tar = archive();
    tar.dir("d", 0o755)
        .file("d/f", 0o644, b"compressed content");
    let plain = tar.finish();

    let (gz, xz, zst) = (
        compress::gzip(&plain),
        compress::xz(&plain),
        compress::zstd(&plain),
    );

    for (name, bytes) in [("plain", plain), ("gz", gz), ("xz", xz), ("zst", zst)] {
        let rootfs = provision(&format!("extract-comp-{name}"), &bytes);
        assert_eq!(
            fs::read(rootfs.join("d/f")).unwrap(),
            b"compressed content",
            "format {name}"
        );
    }
}

#[test]
fn a_damaged_check_after_the_archive_ends_is_refused() {
    // Each format closes a compressed stream with a check over the last part
    // of it: a gzip member's CRC, an xz index and footer, a zstd frame's
    // content checksum. The tar terminator sits inside that last part, so a
    // reader stopping at the terminator never compares the check, and a
    // damaged final block would extract as though it were sound. Damaging the
    // check itself leaves every byte the archive decodes to intact, which is
    // what makes it the case only the check can catch.

    let mut tar = archive();
    tar.file("f", 0o644, b"the last file in the archive");
    let plain = tar.finish();

    let (gz, xz, zst) = (
        compress::gzip(&plain),
        compress::xz(&plain),
        compress::zstd(&plain),
    );

    // gzip's trailer is the CRC and the length, xz's footer ends with the
    // closing magic, and a zstd frame ends with its checksum.
    for (name, mut bytes, from_end) in [("gz", gz, 8), ("xz", xz, 1), ("zst", zst, 1)] {
        let rootfs = provision(&format!("extract-check-{name}"), &bytes);
        assert_eq!(
            fs::read(rootfs.join("f")).unwrap(),
            b"the last file in the archive",
            "format {name}: the undamaged stream extracts",
        );

        let at = bytes.len() - from_end;
        bytes[at] ^= 0x01;
        let err = provision_err(&format!("extract-check-{name}-damaged"), &bytes);
        assert!(
            matches!(err, ProvisionError::Archive { .. }),
            "format {name}: {err}"
        );
    }
}

#[test]
fn record_padding_after_the_archive_is_read_past_but_more_is_refused() {
    // `tar` pads an archive to whole records, ten kibibytes by default, so
    // zeros after the terminator are ordinary. The stream is read to its end
    // so that a compressed one's closing check is compared, and what follows
    // the terminator is decompressed only to be discarded: past sixteen
    // mebibytes of it, the stream is refused rather than decompressed on.

    use compress::gzip;
    let mut tar = archive();
    tar.file("f", 0o644, b"content");

    // The default record, and the two-mebibyte one `tar -b 4096` writes.
    for record in [10 * 1024, 2 << 20] {
        let mut padded = tar.finish();
        padded.resize(record, 0);
        let rootfs = provision(&format!("extract-record-padding-{record}"), &gzip(&padded));
        assert_eq!(fs::read(rootfs.join("f")).unwrap(), b"content");
    }

    let mut overlong = tar.finish();
    overlong.resize(overlong.len() + (16 << 20) + 1, 0);
    let err = provision_err("extract-overlong-trailer", &gzip(&overlong));
    let past = ferrotape::ErrorKind::TrailingLimit { limit: 16 << 20 };
    assert!(
        matches!(&err, ProvisionError::Archive { reason, .. } if *reason == past.to_string()),
        "{err}"
    );

    // A plain archive is read to its marker. What follows is no check, and is
    // not read, however much of it there is.
    let mut plain = tar.finish();
    plain.resize(plain.len() + (16 << 20) + 1, 0x55);
    let rootfs = provision("extract-plain-trailer", &plain);
    assert_eq!(fs::read(rootfs.join("f")).unwrap(), b"content");
}

/// The fixture the v7 tests extract, written into whichever builder is given.
///
/// A file, a nested directory with a file under it, and a symlink: enough that
/// the two formats' trees can differ if the v7 path reads any field wrong, and
/// nothing that only ustar can express.
fn v7_comparable_fixture(tar: &mut Tar) {
    tar.dir("nested", 0o755)
        .file("nested/data", 0o640, b"under a directory")
        .file("top", 0o644, b"at the root")
        .symlink("alias", "top");
}

#[test]
fn a_v7_archive_extracts_the_tree_a_ustar_one_does() {
    // v7 is the subset: the first 257 bytes are laid out identically and what
    // it lacks is everything after them. So the same fixture in both formats
    // has to produce the same tree, byte for byte and mode for mode -- that is
    // the whole claim the format support makes.
    let mut ustar = archive();
    v7_comparable_fixture(&mut ustar);
    let mut old = archive_v7();
    v7_comparable_fixture(&mut old);

    let from_ustar = provision("extract-v7-control", &ustar.finish());
    let from_v7 = provision("extract-v7", &old.finish());

    for entry in ["nested", "nested/data", "top", "alias"] {
        let (a, b) = (from_ustar.join(entry), from_v7.join(entry));
        let (ma, mb) = (
            fs::symlink_metadata(&a).unwrap(),
            fs::symlink_metadata(&b).unwrap(),
        );
        assert_eq!(
            ma.file_type(),
            mb.file_type(),
            "{entry} is a different kind"
        );
        assert_eq!(mode_of(&a), mode_of(&b), "{entry} has a different mode");
        if ma.file_type().is_file() {
            assert_eq!(fs::read(&a).unwrap(), fs::read(&b).unwrap(), "{entry}");
        }
        if ma.file_type().is_symlink() {
            assert_eq!(fs::read_link(&a).unwrap(), fs::read_link(&b).unwrap());
        }
    }
}

#[test]
fn an_archive_a_real_tar_wrote_as_v7_extracts() {
    // The fixtures above are written byte by byte, which is what lets this file
    // produce headers no tool would; the cost is that they prove the parser
    // agrees with this file's model of v7 rather than with a producer's. This
    // one closes that gap by asking GNU tar for the archive. It is skipped
    // where `tar` is absent or does not know the format, since the parser's
    // correctness is not conditional on a host tool being installed.
    let dir = common::scratch_dir("extract-v7-real");
    let source = dir.join("source");
    fs::create_dir_all(source.join("nested")).unwrap();
    fs::write(source.join("top"), b"at the root").unwrap();
    fs::write(source.join("nested/data"), b"under a directory").unwrap();
    std::os::unix::fs::symlink("top", source.join("alias")).unwrap();

    let archive = dir.join("v7.tar");
    let made = std::process::Command::new("tar")
        .arg("--format=v7")
        .arg("-cf")
        .arg(&archive)
        .arg("-C")
        .arg(&source)
        .arg(".")
        .status();
    let made = match made {
        Ok(status) => status,
        Err(err) => {
            common::require::premise_unmet(format!("no tar to write a v7 archive with: {err}"));
            return;
        }
    };
    assert!(made.success(), "tar did not write a v7 archive: {made}");

    let dest = dir.join("rootfs");
    assert_eq!(
        ensure(&dest, &mut Tarball::new(&archive)).unwrap(),
        Provisioned::Created
    );
    assert_eq!(fs::read(dest.join("top")).unwrap(), b"at the root");
    assert_eq!(
        fs::read(dest.join("nested/data")).unwrap(),
        b"under a directory"
    );
    assert!(dest.join("nested").is_dir());
    assert_eq!(fs::read_link(dest.join("alias")).unwrap(), Path::new("top"));
}

#[test]
fn a_v7_directory_marked_only_by_a_trailing_slash_extracts_as_one() {
    // An archive old enough to be v7 is old enough to have been written by
    // something that did not set the typeflag reliably, and the convention it
    // used instead was a trailing separator on the name.
    let mut tar = archive_v7();
    tar.header(b"olddir/", b'0', 0o755, 0, MTIME, b"");
    tar.file("olddir/inside", 0o644, b"beneath a slash-marked directory");
    let rootfs = provision("extract-v7-trailing-slash", &tar.finish());

    assert!(rootfs.join("olddir").is_dir(), "the entry made a directory");
    assert_eq!(
        fs::read(rootfs.join("olddir/inside")).unwrap(),
        b"beneath a slash-marked directory",
    );
}

#[test]
fn a_v7_entry_is_held_to_the_same_containment_rules() {
    // The rules are properties of the resolved path, not of the header format,
    // so accepting a new format must not open a new way through them.
    let mut absolute = archive_v7();
    absolute.file("/etc/evil-v7", 0o644, b"outside");
    let err = provision_err("attack-v7-absolute", &absolute.finish());
    assert!(matches!(err, ProvisionError::EntryUnsafe { .. }), "{err}");
    assert!(!Path::new("/etc/evil-v7").exists());

    let mut dotdot = archive_v7();
    dotdot.file("../escapee-v7", 0o644, b"outside");
    let (err, dest) = provision_err_at("attack-v7-dotdot", &dotdot.finish());
    assert!(matches!(err, ProvisionError::EntryUnsafe { .. }), "{err}");
    let escapee = dest.parent().unwrap().join("escapee-v7");
    assert!(!escapee.exists(), "the dotdot entry escaped to {escapee:?}");

    // A link resolves inside the root as the root resolves it, so one climbing
    // out names the root's own `outside`, which this archive never made: the
    // entry beneath it is refused as one beneath any dangling link is, and
    // nothing lands outside.
    let mut escape = archive_v7();
    escape
        .symlink("esc", "../../outside")
        .file("esc/pwn", 0o644, b"escaped");
    let (err, dest) = provision_err_at("attack-v7-symlink", &escape.finish());
    assert!(matches!(err, ProvisionError::EntryRefused { .. }), "{err}");
    assert!(!dest.parent().unwrap().join("outside").exists());
}

#[test]
fn a_malformed_archive_is_not_reported_as_an_escape_attempt() {
    // EntryUnsafe asserts that an entry reached outside the extraction root,
    // which is a claim about the caller's input worth keeping true. An archive
    // that ships `foo` as a file and `foo/bar` after it is an ordinary malformed
    // archive, and so is a symlink entry with no target; neither tried to escape
    // anything, and both are refused as what they are.
    let mut through_a_file = archive();
    through_a_file
        .file("foo", 0o644, b"a file, not a directory")
        .file("foo/bar", 0o644, b"beneath it");
    let err = provision_err("malformed-parent-not-a-dir", &through_a_file.finish());
    assert!(matches!(err, ProvisionError::EntryRefused { .. }), "{err}");
    assert!(
        err.to_string().contains("not a directory"),
        "the reason is carried through: {err}",
    );

    let mut empty_target = archive();
    empty_target.symlink("link", "");
    let err = provision_err("malformed-empty-symlink", &empty_target.finish());
    assert!(matches!(err, ProvisionError::EntryRefused { .. }), "{err}");

    // A hard link naming no entry names nothing outside the root either. The
    // reader refuses it, since the tar readers it is measured against link it
    // to the directory being extracted into, or to nothing, or read the member
    // as no link at all.
    let mut empty_hardlink = archive();
    empty_hardlink.hardlink("link", "");
    let err = provision_err("malformed-empty-hardlink", &empty_hardlink.finish());
    assert!(
        matches!(&err, ProvisionError::Archive { reason, .. } if *reason == ferrotape::ErrorKind::HardLinkWithoutTarget.to_string()),
        "{err}"
    );

    // A symbolic link whose target no filesystem can store is refused before
    // extraction, by the reader, as the malformed archive it is.
    let record = ferroday_cage_testkit::tar::pax_record("linkpath", "a\0b");
    let mut nul_target = archive();
    nul_target.pax(&record).symlink("link", "placeholder");
    let err = provision_err("malformed-nul-symlink", &nul_target.finish());
    assert!(matches!(err, ProvisionError::Archive { .. }), "{err}");
    assert!(err.to_string().contains("holds a NUL byte"), "{err}");
}

#[test]
fn garbage_is_reported_as_unrecognized() {
    let err = provision_err(
        "extract-garbage",
        b"this is not a tar archive, nor anything else",
    );
    assert!(
        matches!(err, ProvisionError::FormatUnrecognized { .. }),
        "{err}"
    );
}

#[test]
fn an_empty_stream_is_unrecognized_rather_than_published_as_an_empty_rootfs() {
    // A tar reader tolerates a missing terminator, which is what lets an
    // archive whose last two blocks never arrived still extract. Applied to a
    // stream that ended before its *first* header, the same tolerance reports a
    // complete archive of nothing: `ensure` then publishes the empty staging
    // tree, and every later call answers `Provisioned::Existing` without
    // consulting the source again. A failed producer, an empty download, and a
    // truncated cache entry all arrive as such a stream.
    let err = provision_err("extract-empty-plain", b"");
    assert!(
        matches!(err, ProvisionError::FormatUnrecognized { .. }),
        "{err}"
    );

    // The same holds one layer down: a well-formed compression stream whose
    // decoded payload is empty is not an archive either, and the emptiness is
    // only visible after the decoder has run.
    let (gz, xz, zst) = (compress::gzip(b""), compress::xz(b""), compress::zstd(b""));

    for (name, bytes) in [("gz", gz), ("xz", xz), ("zst", zst)] {
        let err = provision_err(&format!("extract-empty-{name}"), &bytes);
        assert!(
            matches!(err, ProvisionError::FormatUnrecognized { .. }),
            "format {name}: {err}"
        );
    }
}

#[test]
fn a_corrupt_first_header_is_reported_as_what_is_wrong_with_it() {
    // A first block carrying the ustar magic with a checksum that does not
    // match is a damaged tar archive, and the reason says so: calling it some
    // other format would send whoever reads the error looking for the wrong
    // problem.
    let mut tar = archive();
    tar.file("f", 0o644, b"x");
    let mut bytes = tar.finish();
    bytes[0] = b'g';
    let err = provision_err("extract-corrupt-first-header", &bytes);
    assert!(
        matches!(&err, ProvisionError::Archive { offset: 0, reason, .. } if *reason == ferrotape::ErrorKind::Checksum.to_string()),
        "{err}"
    );

    // A recognized compression whose payload is too short to be a tar archive
    // is not one, and the report does not claim the compression went
    // unrecognized.
    let err = provision_err(
        "extract-short-gzip-payload",
        &compress::gzip(b"a short text, not an archive"),
    );
    assert!(
        matches!(err, ProvisionError::FormatUnrecognized { .. }),
        "{err}"
    );
    assert!(err.to_string().contains("not a tar archive"), "{err}");
}

#[test]
fn a_terminated_empty_archive_publishes_an_empty_rootfs() {
    // The counterpart the rejection above must not take with it: two zero
    // blocks are what `tar cf empty.tar --files-from /dev/null` writes, and an
    // archive that says it holds nothing is an archive.
    let rootfs = provision("extract-empty-terminated", &[0u8; 1024]);
    assert_eq!(fs::read_dir(&rootfs).unwrap().count(), 0);
}

#[test]
fn truncation_is_reported_as_malformed() {
    let mut tar = archive();
    tar.file("f", 0o644, b"some content");
    let mut bytes = tar.finish();
    bytes.truncate(600); // inside f's data block
    let (err, dest) = provision_err_at("extract-truncated", &bytes);
    // The refusal names the archive it refuses.
    let archive = dest.with_file_name("archive.tar");
    assert!(
        matches!(&err, ProvisionError::Archive { path, .. } if *path == archive),
        "{err:?}"
    );
    assert!(err.to_string().contains(&format!("{archive:?}")), "{err}");
}

#[test]
fn a_stream_that_fails_is_the_hosts_failure_wherever_it_fails() {
    // A source that stops delivering, a reset connection under a streamed
    // download, is not a malformed archive: a caller that retries a transport
    // failure has to be able to tell the two apart. Where the failure comes
    // makes no difference, in the leading bytes the compression is read from
    // or in a later read, and neither does whether the stream is compressed.
    use std::io::Read;

    /// Serves its bytes, then fails as a reset connection does.
    struct Resetting(std::io::Cursor<Vec<u8>>);

    impl Read for Resetting {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            match self.0.read(buf)? {
                0 => Err(std::io::ErrorKind::ConnectionReset.into()),
                read => Ok(read),
            }
        }
    }

    let mut tar = archive();
    tar.file("f", 0o644, &[b'x'; 8192]);
    let plain = tar.finish();
    let gz = compress::gzip(&plain);

    let dir = common::scratch_dir("extract-failing-stream");
    for (name, bytes, cut) in [
        ("plain-first", &plain, 0),
        ("plain-later", &plain, 2048),
        ("gz-first", &gz, 0),
        ("gz-later", &gz, gz.len() / 2),
    ] {
        let dest = dir.join(name);
        let source = Resetting(std::io::Cursor::new(bytes[..cut].to_vec()));
        match ensure(&dest, &mut Tarball::from_reader(source)) {
            Err(ProvisionError::Io { path, source, .. }) => {
                assert_eq!(path, Path::new("<reader>"), "{name}");
                assert_eq!(source.kind(), std::io::ErrorKind::ConnectionReset, "{name}");
            }
            other => panic!("{name}: expected the host's failure, got {other:?}"),
        }
        assert!(!dest.exists(), "{name}: nothing is published");
    }
}

#[test]
fn a_compressed_stream_its_decoder_refuses_carries_the_decoders_reason() {
    use std::error::Error as _;

    let mut tar = archive();
    tar.file("f", 0o644, &[b'x'; 8192]);
    let mut gz = compress::gzip(&tar.finish());
    // The deflate data begins after the ten-byte header, with the first
    // block's header in its low three bits. A block type of 3 is reserved, and
    // the decoder refuses it before it decodes anything.
    gz[10] |= 0x06;
    let err = provision_err("extract-undecodable-gzip", &gz);
    assert!(
        matches!(
            &err,
            ProvisionError::Archive {
                source: Some(_),
                ..
            }
        ),
        "{err:?}"
    );
    assert!(
        err.to_string().contains("the gzip stream does not decode"),
        "{err}"
    );
    assert!(
        err.source().is_some(),
        "the decoder's own failure is the cause"
    );
}

/// What bsdtar 3.8.9 writes for one file when its compressed output goes to a
/// pipe: a gzip member of 123 bytes, padded with zeros to a ten-kibibyte record.
/// Captured from `bsdtar --uid 0 --gid 0 --uname root --gname root -czf - padded
/// | cat`, the file holding `written through a pipe` and a newline.
const BSDTAR_PIPED_MEMBER: &[u8] = &[
    0x1f, 0x8b, 0x08, 0x00, 0xc2, 0xca, 0xf6, 0x6a, 0x00, 0x03, 0xed, 0xcf, 0x31, 0x0a, 0x80, 0x30,
    0x0c, 0x05, 0xd0, 0xce, 0x9e, 0x22, 0x47, 0xf8, 0xad, 0x51, 0xcf, 0x53, 0x68, 0x51, 0x17, 0x5b,
    0x6a, 0xc4, 0xeb, 0x8b, 0xb8, 0x39, 0xe8, 0x54, 0x44, 0xc8, 0x5b, 0xfe, 0x90, 0x3f, 0xfc, 0x64,
    0x1f, 0x42, 0x0c, 0xa6, 0x2a, 0x00, 0x3d, 0x33, 0x9d, 0x09, 0xe0, 0x9e, 0x00, 0xdc, 0x40, 0xb6,
    0xb3, 0xae, 0x6b, 0x5b, 0x66, 0x80, 0x60, 0x9d, 0x1d, 0xd8, 0x10, 0xea, 0xce, 0xba, 0x6c, 0xab,
    0xf8, 0x62, 0x80, 0x92, 0x92, 0x3c, 0xf5, 0xde, 0xee, 0xf7, 0xe7, 0x7e, 0x62, 0x2f, 0xb3, 0x48,
    0x5c, 0x48, 0xa6, 0x92, 0xb6, 0x71, 0x22, 0x4f, 0x79, 0xce, 0xb1, 0xf9, 0x7a, 0x96, 0x52, 0x4a,
    0xa9, 0xca, 0x0e, 0x9d, 0x3c, 0x01, 0x37, 0x00, 0x08, 0x00, 0x00,
];

#[test]
fn a_gzip_tarball_bsdtar_wrote_through_a_pipe_extracts() {
    // bsdtar pads its compressed output to a whole record when it writes to a
    // pipe, so the stream ends in ten kilobytes of zeros after the gzip member.
    // gzip and GNU tar read it without a word.
    let mut stream = BSDTAR_PIPED_MEMBER.to_vec();
    stream.resize(10 * 1024, 0);
    let rootfs = provision("extract-bsdtar-piped", &stream);
    assert_eq!(
        fs::read(rootfs.join("padded")).unwrap(),
        b"written through a pipe\n"
    );
}

/// Whether the filesystem `dir` is on keeps a file's holes, which a test of
/// a sparse extraction's blocks needs: a file of a gibibyte holding nothing
/// takes no block there.
fn keeps_holes(dir: &Path) -> bool {
    let probe = dir.join("holes-probe");
    let file = fs::File::create(&probe).unwrap();
    file.set_len(1 << 30).unwrap();
    let kept = file.metadata().unwrap().blocks() == 0;
    drop(file);
    fs::remove_file(&probe).unwrap();
    kept
}

#[test]
fn a_sparse_member_extracts_with_its_holes() {
    // GNU's old form, which GNU tar writes with `--sparse`: a file of 8 GiB
    // holding four bytes at its start and four at its end, in an archive of
    // a few kilobytes. Its holes are written as holes, so the file takes the
    // blocks its data does and no more.
    const SIZE: u64 = 8 << 30;
    let mut tar = archive();
    tar.gnu_sparse_file(
        "big",
        0o640,
        &[(0, &b"head"[..]), (SIZE - 4, b"tail")],
        SIZE,
    );
    let archive = tar.finish();
    assert!(archive.len() < 4096);
    let rootfs = provision("extract-sparse", &archive);
    let file = fs::File::open(rootfs.join("big")).unwrap();
    let meta = file.metadata().unwrap();
    assert_eq!((meta.len(), meta.mode() & 0o7777), (SIZE, 0o640));
    let mut ends = [0u8; 4];
    std::os::unix::fs::FileExt::read_exact_at(&file, &mut ends, 0).unwrap();
    assert_eq!(&ends, b"head");
    std::os::unix::fs::FileExt::read_exact_at(&file, &mut ends, SIZE - 4).unwrap();
    assert_eq!(&ends, b"tail");
    std::os::unix::fs::FileExt::read_exact_at(&file, &mut ends, 1 << 30).unwrap();
    assert_eq!(ends, [0; 4]);
    if !keeps_holes(rootfs.parent().unwrap()) {
        ferroday_cage_testkit::require::FILESYSTEM
            .skip("this filesystem keeps no holes in a sparse file");
        return;
    }
    assert!(
        meta.blocks() * 512 <= 1 << 20,
        "{} bytes of blocks for 8 bytes of data",
        meta.blocks() * 512,
    );
}

#[test]
fn pax_sparse_members_extract_in_every_format() {
    // GNU tar's pax sparse formats write a regular file's `0` typeflag and say
    // the member is sparse only in `GNU.sparse.*` records. A tarball is read at
    // the compatible level, which reads each in the shapes GNU tar and bsdtar
    // write, so each extracts as the 10 MiB file holding 4 KiB of data it
    // stands for, under the name the records give. Each record set below is
    // the one GNU tar 1.35 writes in that format: its map ends in an empty
    // region at the real size.
    let packed = [b'd'; 4096];
    let mut map_then_data = b"2\n4997120\n4096\n10485760\n0\n".to_vec();
    map_then_data.resize(512, 0);
    map_then_data.extend_from_slice(&packed);
    // One format: its records, the name its member is stored under, and the
    // member's data.
    struct Format<'a> {
        name: &'a str,
        records: &'a [(&'a str, &'a str)],
        stored_name: &'a [u8],
        data: &'a [u8],
    }
    let formats = [
        Format {
            name: "0.0",
            records: &[
                ("GNU.sparse.size", "10485760"),
                ("GNU.sparse.numblocks", "2"),
                ("GNU.sparse.offset", "4997120"),
                ("GNU.sparse.numbytes", "4096"),
                ("GNU.sparse.offset", "10485760"),
                ("GNU.sparse.numbytes", "0"),
            ],
            stored_name: b"holes",
            data: &packed,
        },
        Format {
            name: "0.1",
            records: &[
                ("GNU.sparse.size", "10485760"),
                ("GNU.sparse.numblocks", "2"),
                ("GNU.sparse.name", "holes"),
                ("GNU.sparse.map", "4997120,4096,10485760,0"),
            ],
            stored_name: b"./GNUSparseFile.4242/holes",
            data: &packed,
        },
        Format {
            name: "1.0",
            records: &[
                ("GNU.sparse.major", "1"),
                ("GNU.sparse.minor", "0"),
                ("GNU.sparse.name", "holes"),
                ("GNU.sparse.realsize", "10485760"),
            ],
            stored_name: b"./GNUSparseFile.4242/holes",
            data: &map_then_data,
        },
    ];
    for Format {
        name: format,
        records,
        stored_name,
        data,
    } in formats
    {
        let records: Vec<u8> = records
            .iter()
            .flat_map(|(key, value)| ferroday_cage_testkit::tar::pax_record(key, value))
            .collect();
        let mut tar = archive();
        tar.pax(&records)
            .header(stored_name, b'0', 0o644, data.len() as u64, MTIME, b"")
            .body(data);
        let rootfs = provision(&format!("extract-pax-sparse-{format}"), &tar.finish());
        let file = fs::read(rootfs.join("holes")).unwrap();
        assert_eq!(file.len(), 10_485_760, "format {format}");
        assert_eq!(
            &file[4_997_120..4_997_120 + 4096],
            &packed[..],
            "format {format}"
        );
        assert_eq!(
            file.iter().filter(|byte| **byte != 0).count(),
            4096,
            "format {format}"
        );
    }
}

#[test]
fn pax_overflowing_sizes_are_rejected() {
    // A pax size in the top block-sized band of the u64 range has no
    // representable block-padded length; the parser must reject it as a
    // malformed archive rather than overflow.
    let record = ferroday_cage_testkit::tar::pax_record("size", u64::MAX.to_string());
    let mut tar = archive();
    tar.pax(&record);
    tar.header(b"victim", b'0', 0o644, 0, 0, b"");
    let err = provision_err("attack-pax-size", &tar.finish());
    assert!(matches!(err, ProvisionError::Archive { .. }), "{err}");
}

#[test]
fn dotdot_paths_are_rejected() {
    let mut tar = archive();
    tar.file("../escapee", 0o644, b"outside");
    let (err, dest) = provision_err_at("attack-dotdot", &tar.finish());
    assert!(matches!(err, ProvisionError::EntryUnsafe { .. }), "{err}");

    // A `..` entry aims at the extraction root's parent — the staging
    // directory's parent, i.e. the destination's parent — so check there, the
    // location the extraction actually used, not an unrelated scratch dir.
    let escapee = dest.parent().unwrap().join("escapee");
    assert!(!escapee.exists(), "the dotdot entry escaped to {escapee:?}");
}

#[test]
fn absolute_paths_are_rejected() {
    let mut tar = archive();
    tar.file("/etc/evil", 0o644, b"outside");
    let err = provision_err("attack-absolute", &tar.finish());
    assert!(matches!(err, ProvisionError::EntryUnsafe { .. }), "{err}");
    assert!(!Path::new("/etc/evil").exists());
}

#[test]
fn writes_through_links_naming_host_paths_stay_in_the_root() {
    // The classic: plant a symlink pointing out of the tree, then write a file
    // through it. The symlink itself extracts (it is data). It resolves as the
    // root filesystem resolves it, inside the root, so the write lands in the
    // root's own path of that name, or is refused where the root holds none.
    for (name, target) in [("relative", "../../outside"), ("absolute", "/tmp")] {
        let mut tar = archive();
        tar.symlink("esc", target)
            .file("esc/pwn", 0o644, b"escaped");
        let (err, dest) = provision_err_at(&format!("attack-symlink-{name}"), &tar.finish());
        assert!(
            matches!(err, ProvisionError::EntryRefused { .. }),
            "{name}: {err}"
        );
        assert!(!dest.parent().unwrap().join("outside").exists(), "{name}");
    }
    assert!(!Path::new("/tmp/pwn").exists());

    // An absolute link to a directory the root holds is a link of the root,
    // and the write goes where the root itself would put it.
    let mut tar = archive();
    tar.dir("tmp", 0o1777)
        .symlink("esc", "/tmp")
        .file("esc/pwn", 0o644, b"in the root");
    let rootfs = provision("symlink-absolute-in-root", &tar.finish());
    assert_eq!(fs::read(rootfs.join("tmp/pwn")).unwrap(), b"in the root");
    assert!(!Path::new("/tmp/pwn").exists());
}

#[test]
fn escaping_hardlink_targets_are_rejected() {
    for (name, target) in [("dotdot", "../outside-file"), ("absolute", "/etc/passwd")] {
        let mut tar = archive();
        tar.hardlink("grab", target);
        let err = provision_err(&format!("attack-hardlink-{name}"), &tar.finish());
        assert!(
            matches!(err, ProvisionError::EntryUnsafe { .. }),
            "{name}: {err}"
        );
    }
}

#[test]
fn hardlinks_resolved_through_links_to_host_paths_stay_in_the_root() {
    // A hardlink whose target path passes through a link naming a host path:
    // the target resolves inside the root, so it names the root's own
    // `etc/passwd`, never the host's. An archive that never made one has
    // nothing there to link to.
    let mut tar = archive();
    tar.symlink("esc", "/etc").hardlink("grab", "esc/passwd");
    let err = provision_err("attack-hardlink-symlink", &tar.finish());
    // Absence is the root's answer. The host's `/etc/passwd` is there, and a
    // link to it would fail otherwise, with `EPERM` where the kernel protects
    // another user's file from one.
    assert!(
        matches!(
            &err,
            ProvisionError::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound
        ),
        "{err:?}"
    );

    let mut tar = archive();
    tar.dir("etc", 0o755)
        .file("etc/passwd", 0o644, b"root:x:0:0::/root:/bin/sh\n")
        .symlink("esc", "/etc")
        .hardlink("grab", "esc/passwd");
    let rootfs = provision("hardlink-symlink-in-root", &tar.finish());
    use std::os::unix::fs::MetadataExt;
    assert_eq!(
        fs::metadata(rootfs.join("grab")).unwrap().ino(),
        fs::metadata(rootfs.join("etc/passwd")).unwrap().ino(),
    );
}

#[test]
fn provisioned_rootfs_runs_in_a_sandbox() {
    // End to end: provision a rootfs from a generated tarball and run a
    // command inside it. The "userland" is the statically-linked test
    // support binary alone.
    let Some(fixture) = common::fixture_rootfs() else {
        return;
    };

    // Borrow busybox and the musl loader it links against from the
    // fixture rootfs, so the generated tarball is a runnable userland.
    let busybox = fs::read(fixture.join("bin/busybox")).unwrap();
    let loader = fs::read_dir(fixture.join("lib"))
        .unwrap()
        .filter_map(|entry| entry.ok())
        .find(|entry| entry.file_name().to_string_lossy().starts_with("ld-musl-"))
        .expect("the fixture rootfs carries the musl loader");
    let loader_bytes = fs::read(loader.path()).unwrap();
    let loader_path = format!("lib/{}", loader.file_name().to_string_lossy());

    let mut tar = archive();
    tar.dir("bin", 0o755).dir("lib", 0o755);
    tar.header(b"bin/busybox", b'0', 0o755, busybox.len() as u64, 0, b"");
    tar.body(&busybox);
    tar.header(
        loader_path.as_bytes(),
        b'0',
        0o755,
        loader_bytes.len() as u64,
        0,
        b"",
    );
    tar.body(&loader_bytes);
    tar.symlink("bin/cat", "busybox");
    tar.file("etc/greeting", 0o644, b"hello from a provisioned rootfs\n");

    let dir = common::scratch_dir("provision-e2e");
    let tarball = dir.join("rootfs.tar");
    fs::write(&tarball, tar.finish()).unwrap();
    let rootfs = dir.join("rootfs");
    ensure(&rootfs, &mut Tarball::new(&tarball)).unwrap();

    let output = ferroday_cage::Cage::builder()
        .rootfs(&rootfs)
        .command("/bin/cat")
        .args(["/etc/greeting"])
        .build()
        .unwrap()
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"hello from a provisioned rootfs\n");
}

#[test]
fn extraction_reports_entries_and_byte_progress() {
    let mut tar = archive();
    tar.file("./etc/hostname", 0o644, b"cage\n")
        .dir("./usr/", 0o755)
        .file("./usr/marker", 0o600, b"x");
    let archive = tar.finish();

    let dir = common::scratch_dir("observe-progress");
    let source = dir.join("rootfs.tar");
    fs::write(&source, &archive).unwrap();

    #[derive(Default)]
    struct Record {
        entries: Vec<PathBuf>,
        reads: Vec<(u64, Option<u64>)>,
    }

    impl ProvisionObserver for Record {
        fn progress(&mut self, event: ProvisionEvent<'_>) {
            match event {
                ProvisionEvent::Entry { path, .. } => self.entries.push(path.to_path_buf()),
                ProvisionEvent::Read { done, total, .. } => self.reads.push((done, total)),
                _ => {}
            }
        }
    }

    let mut record = Record::default();
    let outcome = Provision::new(dir.join("rootfs"))
        .observe(&mut record)
        .run(&mut Tarball::new(&source))
        .expect("the archive extracts");
    assert_eq!(outcome, Provisioned::Created);

    assert_eq!(
        record.entries,
        [
            PathBuf::from("etc/hostname"),
            PathBuf::from("usr"),
            PathBuf::from("usr/marker"),
        ],
        "every extracted entry is reported, the ./ root excepted"
    );
    // The final report lands at end-of-file with the whole archive counted and
    // the file's own size as the total.
    let (done, total) = *record.reads.last().expect("progress is reported");
    assert_eq!(done, archive.len() as u64);
    assert_eq!(total, Some(archive.len() as u64));

    common::force_remove_dir_all(&dir);
}

/// Gives every directory of `root` back to its owner, so a test can read and
/// remove a tree it extracted at modes that deny it.
fn open_up(root: &Path) {
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if fs::symlink_metadata(&path).unwrap().is_dir() {
            common::set_mode(&path, 0o700);
            open_up(&path);
        }
    }
}

#[test]
fn a_directory_named_through_a_link_is_finished_before_those_above_it() {
    // A directory's mode is applied once everything beneath it has its own,
    // whatever path the archive named either by. A link makes a deep directory
    // a shallow name, and a shallow directory a deep one, so the length of the
    // name says nothing about which holds which.
    if !common::require::not_root(
        "the test needs a caller other than root, whom a directory's mode does not bind",
    ) {
        return;
    }
    // The link shortens: `s/d` is `a/b/c/d`, beneath a directory that refuses
    // its owner the search that reaches it.
    let mut tar = archive();
    tar.dir("a", 0o755)
        .dir("a/b", 0o755)
        .dir("a/b/c", 0o600)
        .symlink("s", "a/b/c")
        .dir("s/d", 0o750);
    let dest = provision("deferred-through-a-link", &tar.finish());
    assert_eq!(mode_of(dest.join("a/b/c")), 0o600);
    open_up(&dest);
    let made = fs::symlink_metadata(dest.join("a/b/c/d")).unwrap();
    assert_eq!(made.mtime(), MTIME as i64, "the entry's time was applied");
    common::force_remove_dir_all(dest.parent().unwrap());

    // The link lengthens: `x/y/z/s/d` is `a/d`, and the directory the link is
    // in is deeper than the one it names.
    let mut tar = archive();
    tar.dir("a", 0o755)
        .dir("x", 0o755)
        .dir("x/y", 0o755)
        .dir("x/y/z", 0o000)
        .symlink("x/y/z/s", "/a")
        .dir("x/y/z/s/d", 0o750);
    let dest = provision("deferred-past-a-link", &tar.finish());
    assert_eq!(mode_of(dest.join("x/y/z")), 0o000);
    assert_eq!(mode_of(dest.join("a/d")), 0o750);
    open_up(&dest);
    common::force_remove_dir_all(dest.parent().unwrap());
}

#[test]
fn a_directory_keeps_its_metadata_where_the_link_it_was_named_through_moves() {
    // The entry states the directory it was written to, and a later entry that
    // points the link elsewhere does not unsay it.
    let mut tar = archive();
    tar.dir("a", 0o755)
        .dir("other", 0o755)
        .symlink("s", "a")
        .dir("s/d", 0o711)
        .symlink("s", "other");
    let dest = provision("deferred-link-moved", &tar.finish());
    assert_eq!(fs::read_link(dest.join("s")).unwrap(), Path::new("other"));
    let made = fs::symlink_metadata(dest.join("a/d")).unwrap();
    assert_eq!(mode_of(dest.join("a/d")), 0o711);
    assert_eq!(made.mtime(), MTIME as i64);
    common::force_remove_dir_all(dest.parent().unwrap());
}

#[test]
fn a_cancelled_extraction_leaves_no_destination() {
    let mut tar = archive();
    tar.file("./first", 0o644, b"a")
        .file("./second", 0o644, &noise(1, 256 * 1024));
    let archive = tar.finish();

    // As it stands, and as an xz file of several blocks, which other threads
    // are decoding when the run is cancelled.
    for (name, archive) in [
        ("tar", archive.clone()),
        ("xz", compress::xz_blocks(&archive, 16 * 1024)),
    ] {
        a_run_cancelled_after_its_first_entry_leaves_nothing(name, &archive);
    }
}

/// Extracts `archive` and cancels once the first entry has been reported.
fn a_run_cancelled_after_its_first_entry_leaves_nothing(name: &str, archive: &[u8]) {
    let dir = common::scratch_dir(&format!("observe-cancel-{name}"));
    let source = dir.join("rootfs.tar");
    fs::write(&source, archive).unwrap();

    /// Cancels as soon as the first entry has been reported.
    #[derive(Default)]
    struct StopAfterFirst {
        seen: usize,
    }

    impl ProvisionObserver for StopAfterFirst {
        fn progress(&mut self, event: ProvisionEvent<'_>) {
            if matches!(event, ProvisionEvent::Entry { .. }) {
                self.seen += 1;
            }
        }

        fn cancelled(&mut self) -> bool {
            self.seen >= 1
        }
    }

    let dest = dir.join("rootfs");
    let mut observer = StopAfterFirst::default();
    let err = Provision::new(&dest)
        .observe(&mut observer)
        .run(&mut Tarball::new(&source))
        .unwrap_err();
    assert!(matches!(err, ProvisionError::Cancelled), "{name}: {err}");
    // A cancelled run is a failed run: the staging tree is removed and the
    // destination never appears.
    assert!(!dest.exists(), "{name}");
    assert!(!dir.join(".rootfs.staging").exists(), "{name}");

    common::force_remove_dir_all(&dir);
}

#[test]
fn a_cancellation_reaches_a_stretch_of_a_stream_that_holds_no_entry() {
    use std::io::Read;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// What the stream goes on with, past its archive.
    const TAIL: usize = 32 << 20;
    /// How far past its archive the run is cancelled.
    const CANCEL_AT: usize = 1 << 20;

    /// `head`, then `unit` repeated over [`TAIL`] bytes, counting what is read.
    struct Stream {
        head: Vec<u8>,
        unit: Vec<u8>,
        read: Arc<AtomicUsize>,
    }

    impl Read for Stream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let at = self.read.load(Ordering::Relaxed);
            let got = buf.len().min(self.head.len() + TAIL - at);
            for (offset, slot) in buf[..got].iter_mut().enumerate() {
                let at = at + offset;
                *slot = match self.head.get(at) {
                    Some(byte) => *byte,
                    None => self.unit[(at - self.head.len()) % self.unit.len()],
                };
            }
            self.read.store(at + got, Ordering::Relaxed);
            Ok(got)
        }
    }

    /// Cancels once the stream has been read far enough into its tail.
    struct StopAt {
        read: Arc<AtomicUsize>,
        at: usize,
    }

    impl ProvisionObserver for StopAt {
        fn cancelled(&mut self) -> bool {
            self.read.load(Ordering::Relaxed) >= self.at
        }
    }

    let mut tar = archive();
    tar.file("./marker", 0o644, b"x");
    // What follows an archive's end marker in each format that decodes to
    // nothing: it is passed over in one read of the decoded stream.
    let skippable = [
        &0x184D_2A50u32.to_le_bytes()[..],
        &4u32.to_le_bytes(),
        b"more",
    ]
    .concat();
    for (name, head, unit) in [
        ("gzip", compress::gzip(&tar.finish()), vec![0]),
        ("xz", compress::xz(&tar.finish()), vec![0]),
        // Several blocks, which another thread reads: it reads no further
        // into the padding than the run has seen it read.
        (
            "xz of several blocks",
            compress::xz_blocks(&tar.finish(), 2048),
            vec![0],
        ),
        ("zstd", compress::zstd(&tar.finish()), skippable),
    ] {
        let dir = common::scratch_dir(&format!("cancel-{}", name.replace(' ', "-")));
        let dest = dir.join("rootfs");
        let read = Arc::new(AtomicUsize::new(0));
        let at = head.len() + CANCEL_AT;
        let mut observer = StopAt {
            read: Arc::clone(&read),
            at,
        };
        let err = Provision::new(&dest)
            .observe(&mut observer)
            .run(&mut Tarball::from_reader(Stream {
                head,
                unit,
                read: Arc::clone(&read),
            }))
            .unwrap_err();
        assert!(matches!(err, ProvisionError::Cancelled), "{name}: {err}");
        let read = read.load(Ordering::Relaxed);
        assert!(read < at + (1 << 20), "{name}: {read} bytes were read");
        assert!(!dest.exists(), "{name}");
        common::force_remove_dir_all(&dir);
    }
}

/// `len` bytes that do not compress, which `seed` tells from another run of
/// them, so that an xz block of them is near the size its bytes are.
fn noise(seed: u32, len: usize) -> Vec<u8> {
    let mut state = seed;
    (0..len)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect()
}

/// A tar of forty files of noise, a link and a last small file, and the same
/// as an xz file of some forty blocks.
fn archive_of_several_blocks() -> (Vec<u8>, Vec<u8>) {
    let mut tar = archive();
    tar.dir("./data/", 0o755);
    for at in 0..40u32 {
        let name = format!("./data/{at}");
        tar.file(&name, 0o644, &noise(at, 50_000 + 1000 * at as usize));
    }
    tar.symlink("./data/link", "0")
        .file("./last", 0o600, b"the last entry\n");
    let tar = tar.finish();
    let xz = compress::xz_blocks(&tar, 64 * 1024);
    (tar, xz)
}

/// Every entry beneath `root`: its mode, and what a file holds or a link
/// points at.
fn listing(root: &Path) -> std::collections::BTreeMap<PathBuf, (u32, Vec<u8>)> {
    let mut entries = std::collections::BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            let holds = if meta.is_dir() {
                pending.push(path.clone());
                Vec::new()
            } else if meta.is_symlink() {
                fs::read_link(&path)
                    .unwrap()
                    .into_os_string()
                    .into_encoded_bytes()
            } else {
                fs::read(&path).unwrap()
            };
            let name = path.strip_prefix(root).unwrap().to_path_buf();
            entries.insert(name, (meta.mode(), holds));
        }
    }
    entries
}

#[test]
fn an_xz_archive_extracts_the_same_tree_however_many_threads_decode_it() {
    let (tar, xz) = archive_of_several_blocks();
    let dir = common::scratch_dir("xz-threads");
    let plain = dir.join("archive.tar");
    let source = dir.join("archive.tar.xz");
    fs::write(&plain, &tar).unwrap();
    fs::write(&source, &xz).unwrap();

    // What the archive holds, with no decoder at all.
    ensure(dir.join("plain"), &mut Tarball::new(&plain)).unwrap();
    let expected = listing(&dir.join("plain"));
    assert_eq!(expected.len(), 43);

    for concurrency in [1, 2, 3, 8] {
        let dest = dir.join(format!("rootfs-{concurrency}"));
        ensure(&dest, &mut Tarball::new(&source).concurrency(concurrency)).unwrap();
        assert!(listing(&dest) == expected, "{concurrency} at once");
    }
    // As many as the host has processors, and from a reader, which another
    // thread then reads.
    ensure(dir.join("default"), &mut Tarball::new(&source)).unwrap();
    assert!(listing(&dir.join("default")) == expected);
    let mut streamed = Tarball::from_reader(std::io::Cursor::new(xz)).concurrency(4);
    ensure(dir.join("streamed"), &mut streamed).unwrap();
    assert!(listing(&dir.join("streamed")) == expected);

    common::force_remove_dir_all(&dir);
}

#[test]
fn a_damaged_xz_archive_is_refused_alike_however_many_threads_decode_it() {
    let (_, xz) = archive_of_several_blocks();
    let dir = common::scratch_dir("xz-threads-damaged");
    let source = dir.join("archive.tar.xz");
    let end = xz.len();
    // A byte changed in the first block, a middle one and the last, in the
    // index and in the footer, and the file cut inside a block, before its
    // index and inside its footer.
    let changed = [end / 20, end / 2, end - 2000, end - 40, end - 6].map(|at| {
        let mut damaged = xz.clone();
        damaged[at] ^= 0x55;
        (format!("a byte changed at {at}"), damaged)
    });
    let cut = [end / 3, end - 400, end - 3].map(|at| (format!("cut at {at}"), xz[..at].to_vec()));
    for (damage, damaged) in changed.into_iter().chain(cut) {
        fs::write(&source, &damaged).unwrap();
        let refusals: Vec<String> = [1, 2, 8]
            .into_iter()
            .map(|concurrency| {
                let dest = dir.join(format!("rootfs-{concurrency}"));
                let err = ensure(&dest, &mut Tarball::new(&source).concurrency(concurrency))
                    .expect_err("a damaged archive is refused");
                assert!(!dest.exists(), "{damage}");
                ferroday_cage::ErrorChain::new(&err).to_string()
            })
            .collect();
        assert!(refusals[0].contains("xz"), "{damage}: {}", refusals[0]);
        assert_eq!(refusals[1], refusals[0], "{damage}, with two at once");
        assert_eq!(refusals[2], refusals[0], "{damage}, with eight at once");
    }

    common::force_remove_dir_all(&dir);
}

#[test]
fn byte_progress_reaches_the_sources_length_however_many_threads_decode_it() {
    /// Keeps the last count of the source it was told.
    #[derive(Default)]
    struct LastRead(Option<(u64, Option<u64>)>);

    impl ProvisionObserver for LastRead {
        fn progress(&mut self, event: ProvisionEvent<'_>) {
            if let ProvisionEvent::Read { done, total, .. } = event {
                assert!(self.0.is_none_or(|(before, _)| done >= before));
                self.0 = Some((done, total));
            }
        }
    }

    let (_, xz) = archive_of_several_blocks();
    let dir = common::scratch_dir("xz-threads-progress");
    let source = dir.join("archive.tar.xz");
    fs::write(&source, &xz).unwrap();
    for concurrency in [1, 4] {
        let mut observer = LastRead::default();
        Provision::new(dir.join(format!("rootfs-{concurrency}")))
            .observe(&mut observer)
            .run(&mut Tarball::new(&source).concurrency(concurrency))
            .unwrap();
        let length = xz.len() as u64;
        assert_eq!(observer.0, Some((length, Some(length))), "{concurrency}");
    }

    common::force_remove_dir_all(&dir);
}

#[test]
fn an_observer_launches_a_sandbox_while_other_threads_decode() {
    // A launch forks, and the fork's child runs with the one thread that
    // made it. The library is written for a caller with threads, and the
    // threads that decode an archive make its own run one.
    let Some(fixture) = common::fixture_rootfs() else {
        return;
    };

    /// Runs a command in a sandbox as each of the first entries is reported.
    struct Launches<'a> {
        rootfs: &'a Path,
        launched: usize,
    }

    impl ProvisionObserver for Launches<'_> {
        fn progress(&mut self, event: ProvisionEvent<'_>) {
            if matches!(event, ProvisionEvent::Entry { .. }) && self.launched < 3 {
                let output = ferroday_cage::Cage::builder()
                    .rootfs(self.rootfs)
                    .command("/bin/true")
                    .build()
                    .unwrap()
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{:?}", output.status);
                self.launched += 1;
            }
        }
    }

    let (_, xz) = archive_of_several_blocks();
    let dir = common::scratch_dir("xz-threads-launch");
    let source = dir.join("archive.tar.xz");
    fs::write(&source, &xz).unwrap();
    let mut observer = Launches {
        rootfs: fixture,
        launched: 0,
    };
    Provision::new(dir.join("rootfs"))
        .observe(&mut observer)
        .run(&mut Tarball::new(&source).concurrency(8))
        .unwrap();
    assert_eq!(observer.launched, 3);

    common::force_remove_dir_all(&dir);
}

#[test]
fn a_tarball_extracts_from_a_reader() {
    let mut tar = archive();
    tar.file("./etc/greeting", 0o644, b"from a stream\n");
    let archive = tar.finish();

    let dir = common::scratch_dir("reader-source");
    let dest = dir.join("rootfs");
    let mut tarball = Tarball::from_reader(std::io::Cursor::new(archive));
    assert_eq!(ensure(&dest, &mut tarball).unwrap(), Provisioned::Created);
    assert_eq!(
        fs::read_to_string(dest.join("etc/greeting")).unwrap(),
        "from a stream\n"
    );

    // The stream is spent; a second run says so rather than publishing an
    // empty rootfs.
    let err = ensure(dir.join("second"), &mut tarball).unwrap_err();
    let message = ferroday_cage::ErrorChain::new(&err).to_string();
    assert!(message.contains("consumed by an earlier"), "{message}");
    assert!(!dir.join("second").exists());

    common::force_remove_dir_all(&dir);
}

#[test]
fn a_reader_source_reports_progress_without_a_total() {
    let mut tar = archive();
    tar.file("./marker", 0o644, b"x");
    let archive = tar.finish();

    let dir = common::scratch_dir("reader-progress");
    let mut totals: Vec<Option<u64>> = Vec::new();
    let mut sink = |event: ProvisionEvent<'_>| {
        if let ProvisionEvent::Read { total, .. } = event {
            totals.push(total);
        }
    };
    Provision::new(dir.join("rootfs"))
        .observe(&mut sink)
        .run(&mut Tarball::from_reader(std::io::Cursor::new(archive)))
        .expect("the archive extracts");

    assert!(!totals.is_empty(), "a reader source still reports progress");
    assert!(
        totals.iter().all(Option::is_none),
        "a reader's length is unknown, so no total is claimed"
    );

    common::force_remove_dir_all(&dir);
}

/// A single-identity map is worth re-entering too: the tree's ids are the
/// caller's own, but a directory whose mode denies the write the deletion
/// needs refuses the plain path, and root of the mapped namespace holds the
/// `CAP_DAC_OVERRIDE` that clears it.
///
/// The counterpart of the range-mapped removal in the identity tests, and the
/// case that arises without any sandbox at all: an extraction of an archive
/// carrying a read-only directory leaves exactly this shape behind.
#[test]
fn a_single_mapped_removal_clears_a_directory_its_own_mode_locks() {
    if !common::require::userns() {
        return;
    }

    let dir = common::scratch_dir("single-map-remove");
    let tree = dir.join("tree");
    let locked = tree.join("locked");
    fs::create_dir_all(&locked).expect("the scratch tree is creatable");
    fs::write(locked.join("file"), b"x").expect("the entry is creatable");
    // Readable and searchable but not writable: the entry inside it cannot be
    // unlinked, so the tree cannot be removed by its own owner.
    common::set_mode(&locked, 0o500);

    // The plain recursive removal is the baseline: the test is about the case
    // where the caller's own attempt is refused.
    #[expect(clippy::disallowed_methods)]
    let plain = fs::remove_dir_all(&tree);
    if plain.is_ok() {
        // A privileged runner overrides the mode outright, leaving nothing for
        // the escalation to do.
        common::require::premise_unmet(
            "the caller can remove a mode-0500 directory's contents outright",
        );
        common::force_remove_dir_all(&dir);
        return;
    }

    ferroday_cage::provision::Remove::new(&tree)
        .identity_map(ferroday_cage::IdentityMap::Single)
        .run()
        .expect("the map-assisted removal succeeds");
    assert!(!tree.exists(), "the tree is gone");

    common::force_remove_dir_all(&dir);
}
