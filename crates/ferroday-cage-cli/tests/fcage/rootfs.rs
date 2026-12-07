//! Integration tests for the modes that take a provisioned tree whole:
//! `--export-rootfs` writes it to a tar archive, and `--remove-rootfs` deletes
//! it with the lock beside it.
//!
//! Each tree is laid out by the test and belongs to the calling user, and each
//! run re-enters it under the single identity map, which needs an unprivileged
//! user namespace; a test skips where the host has none.

use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use crate::common;

/// The built binary under test.
const FCAGE: &str = env!("CARGO_BIN_EXE_fcage");

/// How long one run of `fcage` may take before its test fails.
const PATIENCE: Duration = Duration::from_secs(60);

/// The tar block, the unit a header and an entry's data are written in.
const BLOCK: usize = 512;

/// Runs `fcage` with `args` to completion, within [`PATIENCE`].
fn fcage(args: &[&std::ffi::OsStr]) -> Output {
    common::run_bounded(
        Command::new(FCAGE)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
        PATIENCE,
    )
}

/// A tree holding `etc/hostname`, laid out at `root`.
fn tree(root: &Path) {
    std::fs::create_dir_all(root.join("etc")).expect("the tree is laid out");
    std::fs::write(root.join("etc/hostname"), "box\n").expect("a file in the tree");
}

/// Each entry of a tar archive, by name, with the modification time its header
/// records and the one an extended header before it records, where one does.
fn entries(archive: &[u8]) -> Vec<(String, u64, Option<u64>)> {
    let text = |field: &[u8]| {
        let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
        String::from_utf8(field[..end].to_vec()).expect("a UTF-8 field")
    };
    let octal = |field: &[u8]| u64::from_str_radix(text(field).trim(), 8).expect("an octal field");
    let mut entries = Vec::new();
    let mut extended = None;
    let mut at = 0;
    while at + BLOCK <= archive.len() && archive[at..at + BLOCK].iter().any(|&b| b != 0) {
        let header = &archive[at..at + BLOCK];
        let size = usize::try_from(octal(&header[124..136])).expect("a size");
        let data = &archive[at + BLOCK..at + BLOCK + size];
        match header[156] {
            // A pax extended header: its records hold for the entry after it.
            b'x' => {
                extended = String::from_utf8_lossy(data).lines().find_map(|record| {
                    let value = record.split_once(" mtime=")?.1;
                    let seconds = value.split_once('.').map_or(value, |(whole, _)| whole);
                    seconds.parse().ok()
                });
            }
            _ => {
                let prefix = text(&header[345..500]);
                let name = text(&header[..100]);
                let name = if prefix.is_empty() {
                    name
                } else {
                    format!("{prefix}/{name}")
                };
                let name = name
                    .trim_start_matches("./")
                    .trim_end_matches('/')
                    .to_string();
                entries.push((name, octal(&header[136..148]), extended.take()));
            }
        }
        at += BLOCK + size.div_ceil(BLOCK) * BLOCK;
    }
    entries
}

#[test]
fn an_export_writes_its_archive_to_the_file_named_with_its_times_clamped() {
    if !common::require::userns() {
        return;
    }
    let dir = common::scratch_dir("fcage-rootfs-export");
    let root = dir.join("root");
    tree(&root);
    let archive = dir.join("root.tar");
    let out = fcage(&[
        "--export-rootfs".as_ref(),
        root.as_os_str(),
        "--identity-map".as_ref(),
        "single".as_ref(),
        "--export-to".as_ref(),
        archive.as_os_str(),
        "--clamp-mtime".as_ref(),
        "86400".as_ref(),
    ]);
    assert!(out.status.success(), "{out:?}");
    assert!(
        out.stdout.is_empty(),
        "the archive goes to the file named, not to standard output"
    );

    let entries = entries(&std::fs::read(&archive).expect("the archive is written"));
    assert!(
        entries.iter().any(|(name, ..)| name == "etc/hostname"),
        "{entries:?}"
    );
    // Every entry changed after the ceiling, so each is stamped with it.
    for (name, mtime, extended) in &entries {
        assert_eq!(*mtime, 86_400, "{name}");
        assert!(
            extended.is_none_or(|mtime| mtime == 86_400),
            "{name}: {extended:?}"
        );
    }
}

#[test]
fn a_rootfs_removal_takes_the_lock_beside_it_unless_told_to_keep_it() {
    if !common::require::userns() {
        return;
    }
    let dir = common::scratch_dir("fcage-rootfs-remove");
    let (root, lock) = (dir.join("root"), dir.join("root.lock"));
    for keep_lock in [false, true] {
        tree(&root);
        std::fs::write(&lock, b"").expect("a lock beside the tree");
        let mut args: Vec<&std::ffi::OsStr> = vec![
            "--remove-rootfs".as_ref(),
            root.as_os_str(),
            "--identity-map".as_ref(),
            "single".as_ref(),
        ];
        if keep_lock {
            args.push("--keep-lock".as_ref());
        }
        let out = fcage(&args);
        assert!(out.status.success(), "{out:?}");
        assert!(!root.exists(), "the tree is removed");
        assert_eq!(lock.exists(), keep_lock, "keep_lock: {keep_lock}");
        let _ = std::fs::remove_file(&lock);
    }
}
