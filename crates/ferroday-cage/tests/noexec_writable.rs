//! Integration tests for `CageBuilder::noexec_writable`, under which no mount
//! the command can write runs a program, and for `Bind::noexec`, under which one
//! bind runs none.
//!
//! The probe is this test binary, run again inside a sandbox on an empty root
//! holding the host's own userland, bound read-only. At each place the command
//! can write it puts a program and a script, and tries each way the kernel has
//! of executing one; then the ways that need no such place, a file in memory and
//! a filesystem of the command's own. The tests run it with the setting and
//! without, so that a way the host closes is told apart from one the sandbox
//! does.

mod common;

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::File;
use std::io::{Error, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use ferroday_cage::{Bind, Cage, CageBuilder, Exec, Mount, Overlay};

/// Set inside the sandbox to make the probe test probe rather than return: the
/// places to write at, separated by colons.
const PROBE: &str = "FERRODAY_CAGE_TEST_NOEXEC_WRITABLE_PROBE";

/// Set inside a sandbox to have [`launch_the_inner_sandbox`] launch another.
const INNER: &str = "FERRODAY_CAGE_TEST_NOEXEC_WRITABLE_INNER";

/// Where the test binary is bound inside the sandbox.
const PROBE_PATH: &str = "/probe";

/// The program the probe copies and runs, which does nothing and succeeds.
const PROGRAM: &str = "/usr/bin/true";

/// How long the suite waits for the probe before failing.
const PATIENCE: Duration = Duration::from_secs(60);

/// The dynamic loaders of the C libraries, by where each is installed.
const LOADERS: [&str; 6] = [
    "/lib64/ld-linux-x86-64.so.2",
    "/lib/ld-linux-aarch64.so.1",
    "/lib/ld-linux-armhf.so.3",
    "/lib/ld-linux-riscv64-lp64d.so.1",
    "/lib/ld-linux.so.2",
    "/lib64/ld64.so.2",
];

/// `MS_NOEXEC`, as a raw mount takes its flags on every architecture.
const MS_NOEXEC: u64 = 0x8;

/// `MFD_NOEXEC_SEAL` and `MFD_EXEC`, which kernels know from 6.3.
const NOEXEC_SEAL: libc::c_uint = 0x8;
const EXEC: libc::c_uint = 0x10;

/// What a way of running a program reported: that the program ran, or what
/// stopped it, an errno or a loader's own failure.
type Outcome = Result<(), i32>;

/// One probe run's outcomes, by the place and the way.
type Report = BTreeMap<(String, String), Outcome>;

/// Runs the program at `path`, and `Err` where it did not run.
fn execute(command: &mut Command) -> Outcome {
    match command.output() {
        Ok(output) if output.status.success() => Ok(()),
        // A loader that cannot map the program says so and exits.
        Ok(output) => Err(output.status.code().unwrap_or(-1)),
        Err(err) => Err(err.raw_os_error().unwrap_or(-1)),
    }
}

/// Maps the first page of `file` executable.
#[expect(unsafe_code)]
fn map(file: &File) -> Outcome {
    let protection = libc::PROT_READ | libc::PROT_EXEC;
    // SAFETY: a new private mapping of a file, at an address the kernel
    // chooses, which nothing refers to.
    let mapped = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            protection,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            0,
        )
    };
    if mapped == libc::MAP_FAILED {
        return Err(Error::last_os_error().raw_os_error().unwrap_or(-1));
    }
    Ok(())
}

/// A file in memory made with `flags`, holding the program.
#[expect(unsafe_code)]
fn memfd(flags: libc::c_uint) -> Result<File, i32> {
    let name = CString::new("probe").expect("no NUL");
    // SAFETY: the name outlives the call, which returns a new descriptor.
    let fd = unsafe { libc::memfd_create(name.as_ptr(), flags) };
    if fd < 0 {
        return Err(Error::last_os_error().raw_os_error().unwrap_or(-1));
    }
    // SAFETY: the descriptor is the one just made, and nothing else owns it.
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(&std::fs::read(PROGRAM).expect("the program reads"))
        .expect("the file takes the program");
    Ok(file)
}

/// Runs the program in a file in memory made with `flags`.
fn execute_memfd(flags: libc::c_uint) -> Outcome {
    let file = memfd(flags)?;
    execute(&mut Command::new(format!(
        "/proc/{}/fd/{}",
        std::process::id(),
        file.as_raw_fd()
    )))
}

/// Mounts a tmpfs on `/tmp`, after creating the namespaces of `flags`, in a
/// process of its own.
#[expect(unsafe_code)]
fn mount(flags: libc::c_int) -> Outcome {
    let (tmpfs, target) = (c"tmpfs", c"/tmp");
    // SAFETY: the child is a copy of the one thread the probe runs its test on,
    // and makes plain syscalls over strings that outlive them until it ends with
    // `_exit`. The status is an int of this frame's.
    let status = unsafe {
        let child = libc::fork();
        if child == 0 {
            let mounted = (flags == 0 || libc::unshare(flags) == 0)
                && libc::mount(
                    tmpfs.as_ptr(),
                    target.as_ptr(),
                    tmpfs.as_ptr(),
                    0,
                    std::ptr::null(),
                ) == 0;
            let errno = Error::last_os_error().raw_os_error().unwrap_or(-1);
            libc::_exit(if mounted { 0 } else { errno });
        }
        let mut status = 0;
        assert_eq!(libc::waitpid(child, &mut status, 0), child);
        status
    };
    match libc::WEXITSTATUS(status) {
        0 => Ok(()),
        errno => Err(errno),
    }
}

/// Every way of running the program written at `place`, by name.
fn at_place(place: &Path) -> Vec<(&'static str, Outcome)> {
    let runnable = |path: &Path| {
        std::fs::set_permissions(path, PermissionsExt::from_mode(0o755)).expect("a mode is set");
    };
    let program = place.join("program");
    std::fs::copy(PROGRAM, &program).expect("the place takes a program");
    runnable(&program);
    let script = place.join("script");
    std::fs::write(&script, "#!/bin/sh\nexit 0\n").expect("the place takes a script");
    runnable(&script);
    let mut ways = vec![
        ("exec", execute(&mut Command::new(&program))),
        ("map", map(&File::open(&program).expect("it opens"))),
        ("shebang", execute(&mut Command::new(&script))),
        // Read by an interpreter of the sandbox's, which nothing here refuses.
        ("script", execute(Command::new("/bin/sh").arg(&script))),
    ];
    if let Some(loader) = LOADERS.iter().find(|loader| Path::new(loader).exists()) {
        ways.push(("loader", execute(Command::new(loader).arg(&program))));
    }
    ways
}

#[test]
fn probe_the_ways() {
    let Ok(places) = std::env::var(PROBE) else {
        return;
    };
    println!();
    let mut report = Vec::new();
    for place in places.split(':') {
        for (way, outcome) in at_place(Path::new(place)) {
            report.push((place, way, outcome));
        }
    }
    let namespaces = libc::CLONE_NEWUSER | libc::CLONE_NEWNS;
    report.extend([
        ("memory", "unmarked", execute_memfd(0)),
        ("memory", "executable", execute_memfd(EXEC)),
        ("memory", "sealed", execute_memfd(NOEXEC_SEAL)),
        // The seal says nothing of a mapping.
        (
            "memory",
            "sealed-map",
            memfd(NOEXEC_SEAL).and_then(|file| map(&file)),
        ),
        ("mount", "own-namespace", mount(namespaces)),
        ("mount", "in-place", mount(0)),
    ]);
    for (place, way, outcome) in report {
        println!("way {place} {way} {}", outcome.err().unwrap_or(0));
    }
    println!("probe done");
}

/// What a probe that wrote `stdout` and `stderr` said.
fn read_report(stdout: &[u8], stderr: &[u8]) -> Report {
    let stdout = String::from_utf8_lossy(stdout);
    assert!(
        stdout.contains("probe done"),
        "the probe failed:\n{stdout}\n{}",
        String::from_utf8_lossy(stderr),
    );
    stdout
        .lines()
        .filter_map(|line| line.strip_prefix("way "))
        .map(|line| {
            let [place, way, code] = line
                .split(' ')
                .collect::<Vec<_>>()
                .try_into()
                .expect("a place, a way and its outcome");
            let outcome = match code.parse().expect("a number") {
                0 => Ok(()),
                code => Err(code),
            };
            ((place.to_string(), way.to_string()), outcome)
        })
        .collect()
}

/// Runs `cage`, whose command is the probe, and returns what the probe said.
fn run_probe(cage: &Cage) -> Report {
    let output = cage.output().expect("the sandbox launches");
    read_report(&output.stdout, &output.stderr)
}

/// A sandbox over the host's userland with the probe in it.
fn sandbox() -> CageBuilder {
    let exe = std::env::current_exe().expect("the test binary has a path");
    common::host_userland().bind_ro(&exe, PROBE_PATH)
}

/// `builder`, running the probe at `places`.
fn probing(builder: CageBuilder, places: &str) -> CageBuilder {
    builder
        .command(PROBE_PATH)
        .args(common::rerun_args(&common::test_name!(probe_the_ways)))
        .env(PROBE, places)
}

/// Whether this host can build a sandbox that installs the filters, reporting
/// the skip where it cannot.
fn host_runs_the_filters() -> bool {
    common::require::userns() && common::require::seccomp()
}

/// Whether this host's kernel knows [`NOEXEC_SEAL`], as 6.3 does.
fn kernel_seals() -> bool {
    memfd(NOEXEC_SEAL).is_ok()
}

/// Holds `report` to the places' mounts being `noexec`: at none of `places` did a
/// program run, whatever ran elsewhere.
fn assert_places_run_nothing(report: &Report, places: &str, what: &str) {
    let outcome = |place: &str, way: &str| report.get(&(place.to_string(), way.to_string()));
    for place in places.split(':') {
        for (way, expected) in [
            ("exec", Err(libc::EACCES)),
            ("map", Err(libc::EPERM)),
            ("shebang", Err(libc::EACCES)),
            ("script", Ok(())),
        ] {
            assert_eq!(
                outcome(place, way),
                Some(&expected),
                "{what}: {place} {way}: {report:?}"
            );
        }
        let loader = outcome(place, "loader");
        assert_ne!(loader, Some(&Ok(())), "{what}: {place}: {report:?}");
    }
}

/// Holds `report` to the setting: at none of `places` did a program run, nor in
/// memory, nor could the command mount a place of its own.
fn assert_nothing_runs(report: &Report, places: &str, what: &str) {
    assert_places_run_nothing(report, places, what);
    let outcome = |place: &str, way: &str| report.get(&(place.to_string(), way.to_string()));
    let (sealed, mapped) = match kernel_seals() {
        true => (Err(libc::EACCES), Ok(())),
        false => (Err(libc::EINVAL), Err(libc::EINVAL)),
    };
    for (place, way, expected) in [
        ("memory", "unmarked", Err(libc::EACCES)),
        ("memory", "executable", Err(libc::EACCES)),
        ("memory", "sealed", sealed),
        ("memory", "sealed-map", mapped),
        ("mount", "own-namespace", Err(libc::EPERM)),
        ("mount", "in-place", Err(libc::EPERM)),
    ] {
        assert_eq!(
            outcome(place, way),
            Some(&expected),
            "{what}: {place} {way}: {report:?}"
        );
    }
}

/// Holds `report` to a sandbox without the setting: at each of `places`, and in
/// memory, a program ran every way there is.
fn assert_everything_runs(report: &Report, places: &str, what: &str) {
    let ran = |place: &str| {
        report
            .iter()
            .filter(|((at, _), _)| at == place)
            .map(|(_, outcome)| outcome)
            .collect::<Vec<_>>()
    };
    for place in places.split(':') {
        let outcomes = ran(place);
        assert!(outcomes.len() >= 4, "{what}: {place}: {report:?}");
        assert!(
            outcomes.iter().all(|outcome| outcome.is_ok()),
            "{what}: {place}: {report:?}"
        );
    }
    let unmarked = &report[&("memory".to_string(), "unmarked".to_string())];
    assert_eq!(*unmarked, Ok(()), "{what}: {report:?}");
}

/// A writable tree on the host with a directory in it.
fn tree(tag: &str) -> PathBuf {
    let tree = common::scratch_dir(tag);
    std::fs::create_dir(tree.join("inner")).expect("the directory is made");
    tree
}

#[test]
fn no_mount_the_command_can_write_runs_a_program() {
    if !host_runs_the_filters() {
        return;
    }
    let tree = tree("noexec-writable-tree");
    let other = common::scratch_dir("noexec-writable-other");
    // Each kind of mount: the managed ones, a bind, a directory of one, a bind
    // within one, and a filesystem of the caller's.
    let places = "/tmp:/dev/shm:/tree:/tree/inner:/tree/bound:/raw";
    let builder = |noexec: bool| {
        let flags = if noexec { MS_NOEXEC } else { 0 };
        let raw = ferroday_cage::RawMount::new("/raw")
            .source("tmpfs")
            .fstype("tmpfs")
            .flags(flags);
        let builder = sandbox()
            .bind(&tree, "/tree")
            .bind(&other, "/tree/bound")
            .raw_mount(raw)
            .noexec_writable(noexec);
        probing(builder, places)
    };
    let own = || ferroday_cage::PresentedIdentity::Own;
    for (who, held, open) in [
        ("root inside", builder(true), builder(false)),
        (
            "the caller's own identity",
            builder(true).present_as(own()),
            builder(false).present_as(own()),
        ),
    ] {
        let held = held.build().expect("a valid sandbox configuration");
        assert_nothing_runs(&run_probe(&held), places, who);
        // The same probe finds every way open without the setting.
        let open = open.build().expect("a valid sandbox configuration");
        assert_everything_runs(&run_probe(&open), places, who);
    }
}

/// Run in a sandbox that has a filesystem mounted at `/tree/inner`: launches the
/// probe in a sandbox of its own, over a bind of `/tree`, and says what it said.
#[test]
fn launch_the_inner_sandbox() {
    let Ok(noexec) = std::env::var(INNER) else {
        return;
    };
    let bind = Bind::new("/tree", "/tree").noexec(noexec == "bind");
    let cage = probing(sandbox().mount(Mount::Bind(bind)), "/tree/inner")
        .noexec_writable(noexec == "setting")
        .build()
        .expect("a valid sandbox configuration");
    let output = cage.output().expect("the inner sandbox launches");
    print!("\n{}", String::from_utf8_lossy(&output.stdout));
    eprint!("{}", String::from_utf8_lossy(&output.stderr));
}

/// A bind brings the mounts beneath its source, and each of them takes the flag.
/// A sandbox makes the one here, since the host lets nobody but root.
#[test]
fn a_mount_beneath_a_bind_s_source_runs_nothing_either() {
    if !host_runs_the_filters() {
        return;
    }
    let tree = tree("noexec-writable-submount");
    for noexec in ["setting", "bind", "neither"] {
        let beneath = ferroday_cage::RawMount::new("/tree/inner")
            .source("tmpfs")
            .fstype("tmpfs");
        let outer = sandbox()
            .bind(&tree, "/tree")
            .raw_mount(beneath)
            // The inner launch makes a mount namespace.
            .mount_filter(false)
            .command(PROBE_PATH)
            .args(common::rerun_args(&common::test_name!(
                launch_the_inner_sandbox
            )))
            .env(INNER, noexec)
            .build()
            .expect("a valid sandbox configuration");
        let report = run_probe(&outer);
        match noexec {
            "setting" => assert_nothing_runs(&report, "/tree/inner", noexec),
            "bind" => assert_places_run_nothing(&report, "/tree/inner", noexec),
            _ => assert_everything_runs(&report, "/tree/inner", "a submount"),
        }
    }
    let left = std::fs::read_dir(tree.join("inner"))
        .expect("it lists")
        .count();
    assert_eq!(left, 0, "the probe wrote to the mount and not beneath it");
}

#[test]
fn an_overlay_runs_nothing_either() {
    let work = common::scratch_dir("noexec-writable-overlay");
    if !host_runs_the_filters() || !common::require::overlay(&work) {
        return;
    }
    let lower = tree("noexec-writable-lower");
    for noexec in [true, false] {
        let layers = Overlay::new()
            .lower(&lower)
            .upper(work.join(format!("upper-{noexec}")));
        let builder = sandbox()
            .overlay_at("/over", layers)
            .noexec_writable(noexec);
        let cage = probing(builder, "/over:/over/inner")
            .build()
            .expect("a valid sandbox configuration");
        let report = run_probe(&cage);
        match noexec {
            true => assert_nothing_runs(&report, "/over:/over/inner", "an overlay"),
            false => assert_everything_runs(&report, "/over:/over/inner", "an overlay"),
        }
    }
}

#[test]
fn a_further_command_runs_nothing_it_writes_either() {
    if !host_runs_the_filters() {
        return;
    }
    let tree = tree("noexec-writable-exec");
    let mut running = sandbox()
        .bind(&tree, "/tree")
        .noexec_writable(true)
        .stop_with_caller(true)
        .command("/bin/sleep")
        .arg("86399")
        .build()
        .expect("a valid sandbox configuration")
        .spawn()
        .expect("the sandbox launches");
    let exec = Exec::new(PROBE_PATH)
        .args(common::rerun_args(&common::test_name!(probe_the_ways)))
        .env(PROBE, "/tmp:/tree");
    let mut collected = common::Collect::default();
    let status = {
        let mut further = running
            .exec_with(&exec, &mut collected)
            .expect("the further command launches");
        common::outcome_within(&mut further, PATIENCE)
    };
    let report = String::from_utf8_lossy(&collected.stdout);
    assert!(status.success(), "{status:?}: {report}");
    assert_nothing_runs(
        &read_report(&collected.stdout, b""),
        "/tmp:/tree",
        "a further command",
    );
    running.kill().expect("the kill is delivered");
    running.wait().expect("the outcome is collected");
}

/// A directory of a writable tree bound read-only over itself runs what the
/// host put there, and the command changes none of it.
#[test]
fn a_read_only_bind_within_a_writable_one_runs_what_it_holds() {
    if !host_runs_the_filters() {
        return;
    }
    let tree = tree("noexec-writable-tools");
    std::fs::copy(PROGRAM, tree.join("inner/tool")).expect("the tool is copied");
    let script = "/tree/inner/tool && echo ran
        cp /tree/inner/tool /tree/tool && chmod 755 /tree/tool
        /tree/tool 2>/dev/null || echo refused
        (echo x > /tree/inner/tool) 2>/dev/null || echo kept";
    let output = sandbox()
        .bind(&tree, "/tree")
        .bind_ro(tree.join("inner"), "/tree/inner")
        .noexec_writable(true)
        .command("/bin/sh")
        .args(["-c", script])
        .build()
        .expect("a valid sandbox configuration")
        .output()
        .expect("the sandbox runs");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "ran\nrefused\nkept\n",
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A writable bind made `noexec` by itself runs nothing the command writes in
/// it, and the sandbox's other mounts run programs as they did.
#[test]
fn a_noexec_bind_runs_nothing_and_leaves_the_other_mounts() {
    if !host_runs_the_filters() {
        return;
    }
    let tree = tree("noexec-bind-writable");
    let bind = Bind::new(&tree, "/tree").noexec(true);
    let cage = probing(sandbox().mount(Mount::Bind(bind)), "/tree:/tree/inner:/tmp")
        .build()
        .expect("a valid sandbox configuration");
    let report = run_probe(&cage);
    assert_places_run_nothing(&report, "/tree:/tree/inner", "a noexec bind");
    assert_everything_runs(&report, "/tmp", "beside a noexec bind");
}

/// Input bound read-only and `noexec` is data: what the host put there does not
/// run, by its path or through the loader, and the command cannot clear the flag.
/// A bind of it without the flag runs it, and so does a copy where programs run.
#[test]
fn read_only_input_runs_only_without_the_flag() {
    if !host_runs_the_filters() {
        return;
    }
    let tree = tree("noexec-bind-input");
    std::fs::copy(PROGRAM, tree.join("inner/tool")).expect("the tool is copied");
    let loader = LOADERS
        .iter()
        .find(|loader| Path::new(loader).exists())
        .expect("the host has a dynamic loader");
    let script = format!(
        "says() {{ \"$@\" 2>/dev/null && echo ran || echo refused; }}
        says /in/inner/tool
        says {loader} /in/inner/tool
        says mount -o remount,bind,exec /in
        says umount /in
        says /in/inner/tool
        cp /in/inner/tool /tmp/tool
        says /tmp/tool"
    );
    for (noexec, expected) in [
        (true, "refused\nrefused\nrefused\nrefused\nrefused\nran\n"),
        // The remount succeeds only where it changes no locked flag.
        (false, "ran\nran\n"),
    ] {
        let bind = Bind::new(&tree, "/in").read_only(true).noexec(noexec);
        let output = sandbox()
            .mount(Mount::Bind(bind))
            .command("/bin/sh")
            .args(["-c", &script])
            .build()
            .expect("a valid sandbox configuration")
            .output()
            .expect("the sandbox runs");
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(
            said.starts_with(expected),
            "noexec {noexec}: {said}{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// A sandbox that shares the caller's PID namespace shows the caller's
/// processes in the host's `/proc`, and none of them lends the command its own
/// view of the host.
#[test]
fn a_process_of_the_host_s_lends_no_view_of_it() {
    if !host_runs_the_filters() {
        return;
    }
    let caller = std::process::id();
    let script = format!("ls /proc/{caller}/root/ >/dev/null 2>&1 && echo open || echo closed");
    let output = sandbox()
        .pid_namespace(false)
        .noexec_writable(true)
        .command("/bin/sh")
        .args(["-c", &script])
        .build()
        .expect("a valid sandbox configuration")
        .output()
        .expect("the sandbox runs");
    assert_eq!(String::from_utf8_lossy(&output.stdout), "closed\n");
}
