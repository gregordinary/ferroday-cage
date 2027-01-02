//! Integration tests for a provisioning run: the plan it prints in place of an
//! install, and how a signal ends it.
//!
//! The plans are resolved from `file://` archives the test writes.
//!
//! An interrupted run provisions from a tarball the test writes into a named pipe, so the
//! test decides where the run stands when its `SIGINT` arrives: past the
//! archive's first entry, with the rest not yet written. The interrupt asks the
//! run to stop at its next clean point, which removes what it staged, and
//! `fcage` then ends by the signal, as a process `^C` ends does.
//!
//! Nothing here builds a sandbox, so nothing skips. Every run is bounded, so a
//! run that never finishes fails its test rather than hanging the suite.

use std::ffi::OsStr;
use std::fs::File;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

use ferroday_cage::provision::{debian, file_url, gentoo};
use ferroday_cage_testkit::deb::{Pkg, deb, write_repo};
use ferroday_cage_testkit::tar::Tar;
use rustix::process::{Pid, Signal};

use crate::common::{self, PATIENCE, fcage_path};

/// The tar block, the unit a header and an entry's data are written in.
const BLOCK: usize = 512;

/// A provisioning run fed through a named pipe the test writes.
struct Run {
    /// Where the run publishes its root.
    root: PathBuf,
    /// The staging tree a run fills beside the root before it publishes.
    staging: PathBuf,
    fcage: Child,
    /// The pipe's writing end, once the run has opened its reading end.
    archive: File,
    /// The rest of the archive, written by [`Run::write_rest`].
    rest: Vec<u8>,
}

impl Run {
    /// Starts `fcage --provision-tar` from a named pipe, under `shell` where
    /// one is given, and writes the archive's first entry once the run has
    /// opened the pipe.
    fn start(name: &str, shell: Option<&str>) -> Run {
        Run::start_in(common::scratch_dir(name), shell, &[])
    }

    /// [`start`](Self::start), in the directory `dir`, with `args` besides.
    fn start_in(dir: PathBuf, shell: Option<&str>, args: &[&OsStr]) -> Run {
        let pipe = dir.join("root.tar");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &pipe,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .expect("the pipe is made");
        let root = dir.join("root");
        let archive = common::Tar::new()
            .dir("etc", 0o755)
            .file("etc/hostname", 0o644, b"interrupted\n")
            .file("etc/motd", 0o644, b"never published\n")
            .finish();
        let mut command = match shell {
            Some(script) => {
                let mut command = Command::new("/bin/sh");
                command.args(["-c", script, fcage_path()]);
                command
            }
            None => Command::new(fcage_path()),
        };
        command
            .arg("--rootfs")
            .arg(&root)
            .arg("--provision-tar")
            .arg(&pipe)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let fcage = common::spawn_grouped(&mut command);
        let mut archive_end = open_when_read(&pipe);
        // The first entry alone, a directory's header, which the run extracts
        // into its staging tree before it waits for the next.
        archive_end
            .write_all(&archive[..BLOCK])
            .expect("the first entry is written");
        Run {
            staging: dir.join(".root.staging"),
            root,
            fcage,
            archive: archive_end,
            rest: archive[BLOCK..].to_vec(),
        }
    }

    /// Waits until the run has extracted the first entry into its staging
    /// tree, so it is part way through the archive.
    fn await_first_entry(&self) {
        common::wait::until(PATIENCE, "the run never extracted its first entry", || {
            self.staging.join("etc").is_dir()
        });
    }

    /// Sends the run `SIGINT`.
    fn interrupt(&self) {
        self.signal(Signal::INT);
    }

    /// Sends the run `signal`.
    fn signal(&self, signal: Signal) {
        let pid = i32::try_from(self.fcage.id()).expect("a pid fits an i32");
        let pid = Pid::from_raw(pid).expect("a pid is positive");
        rustix::process::kill_process(pid, signal).expect("the run is signalled");
    }

    /// Waits until the run has taken the interrupt, which its hold's thread,
    /// named `interrupt`, records before it unblocks `SIGINT` on itself.
    ///
    /// The run reads the interrupt at its next clean point, and the rest of
    /// the archive is what brings it to one, so it is written only once the
    /// interrupt is known to be there to read.
    fn await_interrupt_taken(&self) {
        common::wait::until(PATIENCE, "the run never took its interrupt", || {
            self.interrupt_taken()
        });
    }

    /// Whether the run's `interrupt` thread no longer blocks `SIGINT`.
    fn interrupt_taken(&self) -> bool {
        let tasks = format!("/proc/{}/task", self.fcage.id());
        let Ok(tasks) = std::fs::read_dir(tasks) else {
            return false;
        };
        tasks.flatten().any(|task| {
            let named = std::fs::read_to_string(task.path().join("comm"))
                .is_ok_and(|comm| comm.trim_end() == "interrupt");
            named
                && std::fs::read_to_string(task.path().join("status")).is_ok_and(|status| {
                    status
                        .lines()
                        .find_map(|line| line.strip_prefix("SigBlk:"))
                        .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
                        .is_some_and(|mask| mask & (1 << (Signal::INT.as_raw() - 1)) == 0)
                })
        })
    }

    /// Writes the rest of the archive. A run that has stopped reading has
    /// closed the pipe, and the write then fails, which is the run's to
    /// report rather than this.
    fn write_rest(&mut self) {
        let _ = self.archive.write_all(&self.rest);
    }

    /// Closes the pipe and waits for the run to end.
    fn finish(self) -> (Output, PathBuf, PathBuf) {
        drop(self.archive);
        let output = common::finish_bounded(self.fcage, PATIENCE);
        (output, self.root, self.staging)
    }
}

/// Opens `pipe` for writing once a reader has opened it, failing the test
/// past [`PATIENCE`] rather than waiting on a run that never opens it.
fn open_when_read(pipe: &Path) -> File {
    let mut opened = None;
    common::wait::until(PATIENCE, "the run never opened its archive", || {
        // Without a reader, a non-blocking open of a pipe for writing fails
        // with `ENXIO` rather than waiting for one.
        match std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
            .open(pipe)
        {
            Ok(file) => opened = Some(file),
            Err(error) if error.raw_os_error() == Some(rustix::io::Errno::NXIO.raw_os_error()) => {}
            Err(error) => panic!("the pipe opens for writing: {error}"),
        }
        opened.is_some()
    });
    opened.expect("the pipe the wait opened")
}

#[test]
fn an_interrupted_run_removes_what_it_staged_and_ends_by_the_signal() {
    let mut run = Run::start("fcage-provision-interrupted", None);
    run.await_first_entry();
    run.interrupt();
    run.await_interrupt_taken();
    // The next entry is the run's next clean point, where it reads the
    // interrupt and stops.
    run.write_rest();
    let (output, root, staging) = run.finish();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.signal(),
        Some(Signal::INT.as_raw()),
        "{stderr}"
    );
    assert!(
        !staging.exists(),
        "the interrupted run left its staging tree"
    );
    assert!(!root.exists(), "the interrupted run published a root");
}

#[test]
fn a_second_interrupt_ends_a_run_that_has_not_reached_a_clean_point() {
    // The run waits on the pipe for its next entry, which never comes, so it
    // never reaches the point where it would stop. The second interrupt ends
    // it as an interrupt ends a process.
    let run = Run::start("fcage-provision-interrupted-twice", None);
    run.await_first_entry();
    run.interrupt();
    run.interrupt();
    // The first is read before the second arrives, by a thread that watches
    // for it, so the second has the signal's own effect. Until the first is
    // read both are held, and the run is sent another until it ends.
    common::wait::until(PATIENCE, "the run outlived two interrupts", || {
        let ended = ended(&run.fcage);
        if !ended {
            run.interrupt();
        }
        ended
    });
    let (output, _, _) = run.finish();
    assert_eq!(output.status.signal(), Some(Signal::INT.as_raw()));
}

#[test]
fn a_run_that_ignores_interrupts_is_not_stopped_by_one() {
    // A shell gives a command it runs in the background an ignored SIGINT,
    // and an ignored signal stops nothing.
    let mut run = Run::start(
        "fcage-provision-ignoring",
        Some("trap '' INT; exec \"$0\" \"$@\""),
    );
    run.await_first_entry();
    run.interrupt();
    run.write_rest();
    let (output, root, staging) = run.finish();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{}: {stderr}", output.status);
    assert!(root.join("etc/motd").is_file(), "the run did not publish");
    assert!(!staging.exists());
}

#[test]
fn a_root_still_to_be_provisioned_is_not_resolved_over() {
    let dir = common::scratch_dir("fcage-provision-resolved");
    let root = dir.join("root");
    let resolve = || {
        common::fcage(&[
            OsStr::new("--rootfs"),
            root.as_os_str(),
            OsStr::new("--provision-tar"),
            OsStr::new("/nonexistent.tar"),
            OsStr::new("--print-resolved"),
            OsStr::new("/bin/true"),
        ])
    };
    let output = resolve();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(125), "{stderr}");
    assert!(stderr.contains("is not provisioned yet"), "{stderr}");
    assert!(!root.exists(), "resolving provisioned the root");

    // A root that is there is resolved over, whatever would provision it.
    std::fs::create_dir(&root).expect("the root is made");
    let output = resolve();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
}

/// The document `--print-plan` printed, from a run that succeeded.
fn printed(output: &Output) -> &str {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    std::str::from_utf8(&output.stdout).expect("a plan document is text")
}

#[test]
fn a_printed_plan_installs_what_it_names_and_a_later_archive_does_not_change_it() {
    let dir = common::scratch_dir("fcage-print-plan");
    let repo = dir.join("repo");
    let package = |name: &str| {
        deb(&Tar::new()
            .file(&format!("./usr/share/{name}"), 0o644, b"")
            .finish())
    };
    let mut packages = vec![
        Pkg::required("base-files", package("base-files"), ""),
        Pkg::ordinary("tool", package("tool")).depending_on("libtool"),
        Pkg::ordinary("libtool", package("libtool")),
    ];
    write_repo(&repo, "trixie", "amd64", &packages);
    let mirror = file_url(&repo).expect("a scratch path has a URL");
    let archive = [
        "--provision-debian",
        "trixie",
        "--debian-arch",
        "amd64",
        "--debian-mirror",
        &mirror,
        "--debian-trust-unsigned",
    ];
    let resolving = [&archive[..], &["--debian-include", "tool"]].concat();

    let output = common::fcage(&[&resolving[..], &["--print-plan"]].concat());
    let document = printed(&output);
    let plan = debian::Plan::parse_document(document).expect("what is printed reads back");
    let mut names: Vec<&str> = plan.packages.iter().map(|each| &*each.name).collect();
    names.sort_unstable();
    assert_eq!(names, ["base-files", "libtool", "tool"]);
    // The progress is a provisioning run's own, and is kept off the document.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("fcage: resolving"), "{stderr}");

    // The archive gains a package the base would take in. The plan doesn't
    // have it, so neither does the root it installs.
    let kept = dir.join("kept.plan");
    std::fs::write(&kept, document).expect("the plan is written");
    packages.push(Pkg::required("newer", package("newer"), ""));
    write_repo(&repo, "trixie", "amd64", &packages);
    let again = common::fcage(&[&resolving[..], &["--print-plan"]].concat());
    assert!(printed(&again).contains("newer"));

    let root = dir.join("root");
    let (kept, at) = (kept.to_str().expect("UTF-8"), root.to_str().expect("UTF-8"));
    let installing = [
        "--debian-plan",
        kept,
        "--debian-extract-only",
        "--rootfs",
        at,
    ];
    let output = common::fcage(&[&archive[..], &installing].concat());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    for (name, there) in [("tool", true), ("libtool", true), ("newer", false)] {
        assert_eq!(root.join("usr/share").join(name).exists(), there, "{name}");
    }
}

#[test]
fn a_gentoo_plan_is_resolved_against_the_root_it_names() {
    let dir = common::scratch_dir("fcage-print-plan-gentoo");
    let index = dir.join("mirror/releases/amd64/binpackages/23.0/x86-64");
    std::fs::create_dir_all(&index).expect("the binhost is made");
    std::fs::write(
        index.join("Packages"),
        "TIMESTAMP: 1787145736\nCHOST: x86_64-pc-linux-gnu\nPACKAGES: 1\n\n\
         BUILD_ID: 1\nCPV: dev-vcs/git-2.54.0\nMD5: 6a539af72c5577fdce267834d3dfd2f1\n\
         PATH: dev-vcs/git/git-2.54.0-1.gpkg.tar\nSIZE: 8192000\n\
         RDEPEND: >=sys-libs/zlib-1.3\nREPO: gentoo\n",
    )
    .expect("the index is written");
    let root = dir.join("root");
    std::fs::create_dir(&root).expect("the root is made");
    let mirror = file_url(&dir.join("mirror")).expect("a scratch path has a URL");
    let resolve = || {
        common::fcage(&[
            "--provision-gentoo",
            "amd64",
            "--gentoo-mirror",
            &mirror,
            "--gentoo-binhost",
            "x86-64",
            "--gentoo-install",
            "dev-vcs/git",
            "--rootfs",
            root.to_str().expect("UTF-8"),
            "--print-plan",
        ])
    };

    // The binhost has no zlib, and neither does the root, so there is no plan.
    let output = resolve();
    assert_eq!(output.status.code(), Some(125), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");

    let zlib = root.join("var/db/pkg/sys-libs/zlib-1.3.1");
    std::fs::create_dir_all(&zlib).expect("the root's entry is made");
    std::fs::write(zlib.join("SLOT"), "0\n").expect("SLOT is written");
    let output = resolve();
    let plan = gentoo::Plan::parse_document(printed(&output)).expect("what is printed reads back");
    let names: Vec<&str> = plan.packages.iter().map(|each| &*each.name).collect();
    assert_eq!(names, ["dev-vcs/git"]);
}

#[test]
fn a_signal_that_ends_a_session_while_it_provisions_leaves_no_socket() {
    for signal in [Signal::INT, Signal::TERM, Signal::HUP] {
        let name = format!("fcage-provision-session-{}", signal.as_raw());
        let dir = common::scratch_dir(&name);
        common::set_mode(&dir, 0o700);
        let socket = dir.join("s.sock");
        let mut run = Run::start_in(dir, None, &[OsStr::new("--serve"), socket.as_os_str()]);
        run.await_first_entry();
        run.signal(signal);
        if signal == Signal::INT {
            // Taken by the run, which stops at its next clean point.
            run.await_interrupt_taken();
            run.write_rest();
        }
        let (output, _, _) = run.finish();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.signal(),
            Some(signal.as_raw()),
            "{signal:?}: {stderr}"
        );
        assert!(
            !socket.exists(),
            "{signal:?}: the session left a socket it never served on"
        );
    }
}

/// Whether `child` has exited, read from its `/proc` record without reaping
/// it.
fn ended(child: &Child) -> bool {
    matches!(common::process_state(child.id()), None | Some('Z'))
}
