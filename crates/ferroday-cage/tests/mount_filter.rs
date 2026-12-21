//! Integration tests for the mount filter, which a sandbox carries where its
//! mounts rest on a name in a tree the command can write. The kernel keeps the
//! name of a mount point only from a process of the mount namespace the mount is
//! in, so the filter refuses every way out of it.
//!
//! The probe is this test binary, run again inside a sandbox on an empty root
//! holding the host's own userland, bound read-only, so the calls under test are
//! made directly. It tries each route out and then, from a descriptor of the
//! directory it opened before, renames the entry the mount stands at and puts
//! another in its place, which is what the filter is to prevent. The tests run
//! it with the filter and without, so a route the host's kernel closes is told
//! apart from one the filter does.

mod common;

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::io::Error;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ferroday_cage::{Cage, CageBuilder, Exec, Overlay};

/// Set inside the sandbox to make the probe test probe rather than return: the
/// name of the route to take, or [`EVERY`].
const PROBE: &str = "FERRODAY_CAGE_TEST_MOUNT_FILTER_PROBE";

/// Takes every route in one sandbox. Only under the filter, since a route that
/// is not refused moves the root of every process in the sandbox's namespace.
const EVERY: &str = "every";

/// Where the test binary is bound inside the sandbox.
const PROBE_PATH: &str = "/probe";

/// Where the writable tree is bound inside the sandbox.
const TREE: &str = "/tree";

/// How long the suite waits for the probe before failing.
const PATIENCE: Duration = Duration::from_secs(60);

/// What a route reported: the entry replaced, or the errno that stopped it.
type Outcome = Result<(), i32>;

/// One probe run's routes, by name.
type Report = BTreeMap<String, Outcome>;

/// `open_tree_attr`, under the number every architecture shares, which libc
/// does not name.
const SYS_OPEN_TREE_ATTR: libc::c_long = 467;
/// `UNSHARE_EMPTY_MNTNS`, `CLONE_EMPTY_MNTNS`, `OPEN_TREE_NAMESPACE` and
/// `FSMOUNT_NAMESPACE`, which libc does not name.
const UNSHARE_EMPTY_MNTNS: libc::c_long = 0x0010_0000;
const CLONE_EMPTY_MNTNS: u64 = 1 << 37;
const OPEN_TREE_NAMESPACE: libc::c_long = 1 << 1;
const FSMOUNT_NAMESPACE: libc::c_long = 1 << 1;
/// `MOVE_MOUNT_F_EMPTY_PATH` and `MOVE_MOUNT_BENEATH`, which libc does not name.
const MOVE_MOUNT_F_EMPTY_PATH: libc::c_long = 0x4;
const MOVE_MOUNT_BENEATH: libc::c_long = 0x200;
/// `FSCONFIG_CMD_CREATE`.
const FSCONFIG_CMD_CREATE: libc::c_long = 6;

/// `clone3`'s arguments, as far as its first version reads them.
#[repr(C)]
#[derive(Default)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
}

/// A route out of the mount namespace: what it does, in a process of its own,
/// before that process replaces the entry.
type Route = fn() -> Result<(), i32>;

/// Every route. A kernel without the calls of one answers it with an errno of
/// its own where the filter does not.
const ROUTES: [(&str, Route); 18] = [
    ("pivot", || {
        mount_tmpfs()?;
        pivot()
    }),
    ("pivot-new-api", || {
        move_tmpfs(c"/tmp", 0)?;
        pivot()
    }),
    ("beneath", || {
        move_tmpfs(c"/", MOVE_MOUNT_BENEATH)?;
        detach(c"/")
    }),
    ("unshare-pivot", || {
        unshare(NEW_USER_AND_MOUNT)?;
        mount_tmpfs()?;
        pivot()
    }),
    ("clone-pivot", || {
        child_of_clone(NEW_USER_AND_MOUNT)?;
        mount_tmpfs()?;
        pivot()
    }),
    ("clone3-pivot", || {
        child_of_clone3(NEW_USER_AND_MOUNT as u64)?;
        mount_tmpfs()?;
        pivot()
    }),
    ("unshare-empty", || {
        unshare(NEW_USER)?;
        unshare(UNSHARE_EMPTY_MNTNS)
    }),
    // The command is root in a user namespace of its own already, which
    // creating a mount namespace needs and nothing more.
    ("empty", || unshare(UNSHARE_EMPTY_MNTNS)),
    ("clone3-empty", || {
        unshare(NEW_USER)?;
        child_of_clone3(CLONE_EMPTY_MNTNS)
    }),
    ("open-tree-namespace", || {
        unshare(NEW_USER)?;
        let namespace = call(
            libc::SYS_open_tree,
            &[CWD, at(c"/tmp"), OPEN_TREE_NAMESPACE],
        )?;
        setns(namespace, NEW_MOUNT)
    }),
    ("open-tree-attr-namespace", || {
        unshare(NEW_USER)?;
        let namespace = call(SYS_OPEN_TREE_ATTR, &[CWD, at(c"/tmp"), OPEN_TREE_NAMESPACE])?;
        setns(namespace, 0)
    }),
    ("fsmount-namespace", || {
        let namespace = tmpfs(FSMOUNT_NAMESPACE)?;
        setns(namespace, NEW_MOUNT)
    }),
    // What follows is refused as a call, and loses no name by itself: the
    // probe's entry is still a mount point behind it.
    ("setns-mount", || join_own(NEW_MOUNT)),
    ("setns-any", || join_own(0)),
    ("unshare-mount", || unshare(NEW_USER_AND_MOUNT)),
    ("bind", || {
        let bind = libc::MS_BIND as libc::c_long;
        call(libc::SYS_mount, &[at(c"/tmp"), at(c"/tmp"), 0, bind]).map(drop)
    }),
    ("umount", || detach(c"/tmp")),
    ("mount-setattr", || {
        // A `struct mount_attr` that asks for nothing.
        let attr = [0u64; 4];
        let (asked, size) = (&raw const attr as libc::c_long, size_of_val(&attr));
        call(
            libc::SYS_mount_setattr,
            &[CWD, at(c"/tmp"), 0, asked, size as libc::c_long],
        )
        .map(drop)
    }),
];

/// The routes every kernel the tests run on has, so that one of them that loses
/// no name without the filter is a probe that does not work.
const ALWAYS_ESCAPES: [&str; 4] = ["pivot", "pivot-new-api", "unshare-pivot", "clone-pivot"];

/// `AT_FDCWD`, the flag of a user namespace, of a mount namespace, and both, as
/// a syscall takes them.
const CWD: libc::c_long = libc::AT_FDCWD as libc::c_long;
const NEW_USER: libc::c_long = libc::CLONE_NEWUSER as libc::c_long;
const NEW_MOUNT: libc::c_long = libc::CLONE_NEWNS as libc::c_long;
const NEW_USER_AND_MOUNT: libc::c_long = NEW_USER | NEW_MOUNT;

/// Makes the syscall `number` with `args`, zeroes after them, and returns what
/// it returned or the errno it failed with.
#[expect(unsafe_code)]
fn call(number: libc::c_long, args: &[libc::c_long]) -> Result<libc::c_long, i32> {
    let mut all = [0; 6];
    all[..args.len()].copy_from_slice(args);
    let [first, second, third, fourth, fifth, sixth] = all;
    // SAFETY: every pointer among the arguments of the calls the routes make is
    // to a string or a structure that outlives the call, and none of them writes
    // to the caller's memory.
    let returned = unsafe { libc::syscall(number, first, second, third, fourth, fifth, sixth) };
    match returned {
        -1 => Err(Error::last_os_error().raw_os_error().unwrap_or(0)),
        returned => Ok(returned),
    }
}

/// `path`, as a syscall takes it.
fn at(path: &CStr) -> libc::c_long {
    path.as_ptr() as libc::c_long
}

fn unshare(flags: libc::c_long) -> Result<(), i32> {
    call(libc::SYS_unshare, &[flags]).map(drop)
}

fn setns(namespace: libc::c_long, kind: libc::c_long) -> Result<(), i32> {
    call(libc::SYS_setns, &[namespace, kind]).map(drop)
}

/// Joins the mount namespace this process is already in, named as `kind`.
fn join_own(kind: libc::c_long) -> Result<(), i32> {
    let namespace = call(libc::SYS_openat, &[CWD, at(c"/proc/self/ns/mnt")])?;
    setns(namespace, kind)
}

/// Goes on in a child `flags` creates with `clone`, ending this process with
/// what the child ends with.
fn child_of_clone(flags: libc::c_long) -> Result<(), i32> {
    let flags = flags | libc::SIGCHLD as libc::c_long;
    in_child(call(libc::SYS_clone, &[flags])?)
}

/// [`child_of_clone`], with `clone3`.
fn child_of_clone3(flags: u64) -> Result<(), i32> {
    let args = CloneArgs {
        flags,
        exit_signal: libc::SIGCHLD as u64,
        ..CloneArgs::default()
    };
    let (asked, size) = (&raw const args as libc::c_long, size_of::<CloneArgs>());
    in_child(call(libc::SYS_clone3, &[asked, size as libc::c_long])?)
}

/// Returns in the child, and in the parent waits for it and ends as it did.
#[expect(unsafe_code)]
fn in_child(child: libc::c_long) -> Result<(), i32> {
    if child == 0 {
        return Ok(());
    }
    let mut status = 0;
    // SAFETY: the status is an int of this frame's, and `_exit` ends the process.
    unsafe {
        libc::waitpid(child as libc::pid_t, &mut status, 0);
        libc::_exit(libc::WEXITSTATUS(status))
    }
}

fn mount_tmpfs() -> Result<(), i32> {
    call(libc::SYS_mount, &[at(c"tmpfs"), at(c"/tmp"), at(c"tmpfs")]).map(drop)
}

/// A tmpfs mounted through the descriptor API, with `fsmount`'s `flags`.
fn tmpfs(flags: libc::c_long) -> Result<libc::c_long, i32> {
    let context = call(libc::SYS_fsopen, &[at(c"tmpfs")])?;
    call(libc::SYS_fsconfig, &[context, FSCONFIG_CMD_CREATE])?;
    call(libc::SYS_fsmount, &[context, flags])
}

/// Moves a tmpfs onto `target`, with `move_mount`'s `flags`.
fn move_tmpfs(target: &CStr, flags: libc::c_long) -> Result<(), i32> {
    let mount = tmpfs(0)?;
    let flags = MOVE_MOUNT_F_EMPTY_PATH | flags;
    call(
        libc::SYS_move_mount,
        &[mount, at(c""), CWD, at(target), flags],
    )
    .map(drop)
}

/// Makes the tmpfs on `/tmp` the root, and detaches the one it replaces.
fn pivot() -> Result<(), i32> {
    call(libc::SYS_chdir, &[at(c"/tmp")])?;
    call(libc::SYS_pivot_root, &[at(c"."), at(c".")])?;
    detach(c".")
}

fn detach(target: &CStr) -> Result<(), i32> {
    call(
        libc::SYS_umount2,
        &[at(target), libc::MNT_DETACH as libc::c_long],
    )
    .map(drop)
}

/// Takes `route` in a process of its own, and then replaces `entry` of the tree
/// from a descriptor opened before it, reporting the errno that stopped either.
#[expect(unsafe_code)]
fn attempt(entry: &str, route: Route) -> Outcome {
    let gone = CString::new(format!("{entry}.gone")).expect("no NUL");
    let entry = CString::new(entry).expect("no NUL");
    let tree = CString::new(TREE).expect("no NUL");
    // SAFETY: the child is a copy of the one thread the probe runs its test on,
    // and makes plain syscalls until it ends with `_exit`.
    let child = unsafe { libc::fork() };
    assert!(child >= 0, "fork: {}", Error::last_os_error());
    if child == 0 {
        let replaced = replace(&tree, &entry, &gone, route);
        // SAFETY: `_exit` ends the child.
        unsafe { libc::_exit(replaced.err().unwrap_or(0)) }
    }
    let mut status = 0;
    // SAFETY: the status is an int of this frame's.
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    assert!(libc::WIFEXITED(status), "a route was killed: {status:#x}");
    match libc::WEXITSTATUS(status) {
        0 => Ok(()),
        errno => Err(errno),
    }
}

/// Opens `tree`, takes `route`, and moves the entry to `gone` and makes another.
fn replace(tree: &CStr, entry: &CStr, gone: &CStr, route: Route) -> Outcome {
    let directory = (libc::O_RDONLY | libc::O_DIRECTORY) as libc::c_long;
    let dir = call(libc::SYS_openat, &[CWD, at(tree), directory])?;
    route()?;
    call(libc::SYS_renameat2, &[dir, at(entry), dir, at(gone)])?;
    let create = (libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY) as libc::c_long;
    call(libc::SYS_openat, &[dir, at(entry), create, 0o644]).map(drop)
}

#[test]
fn probe_the_routes() {
    let Ok(asked) = std::env::var(PROBE) else {
        return;
    };
    println!();
    for (name, route) in ROUTES {
        if asked != EVERY && asked != name {
            continue;
        }
        match attempt(name, route) {
            Ok(()) => println!("route {name} replaced"),
            Err(errno) => println!("route {name} errno {errno}"),
        }
    }
    // A thread and a child, which the C library starts with `clone3` where it
    // can. A route that was not refused leaves the probe no root to run one from.
    if asked != EVERY {
        println!("probe done");
        return;
    }
    std::thread::spawn(|| println!("thread ran"))
        .join()
        .expect("a thread runs");
    let status = std::process::Command::new("/bin/true")
        .status()
        .expect("a child runs");
    assert!(status.success());
    println!("child ran");
    println!("probe done");
}

/// Runs `cage`, whose command is the probe, and returns what the probe said.
fn run_probe(cage: &Cage) -> Report {
    let output = cage.output().expect("the sandbox launches");
    read_report(&output.stdout, &output.stderr)
}

/// What a probe that wrote `stdout` and `stderr` said.
fn read_report(stdout: &[u8], stderr: &[u8]) -> Report {
    let stdout = String::from_utf8_lossy(stdout);
    assert!(
        stdout.contains("probe done"),
        "the probe failed:
{stdout}
{}",
        String::from_utf8_lossy(stderr),
    );
    stdout
        .lines()
        .filter_map(|line| line.strip_prefix("route "))
        .map(|line| {
            let (route, outcome) = line.split_once(' ').expect("a route and its outcome");
            let outcome = match outcome.strip_prefix("errno ") {
                Some(errno) => Err(errno.parse().expect("an errno number")),
                None => Ok(()),
            };
            (route.to_string(), outcome)
        })
        .collect()
}

/// A sandbox over the host's userland with the probe in it.
fn sandbox() -> CageBuilder {
    let exe = std::env::current_exe().expect("the test binary has a path");
    common::host_userland().bind_ro(&exe, PROBE_PATH)
}

/// `builder`, running the probe over every route.
fn probing(builder: CageBuilder) -> CageBuilder {
    builder
        .command(PROBE_PATH)
        .args(common::rerun_args(&common::test_name!(probe_the_routes)))
        .env(PROBE, EVERY)
}

/// A sandbox that runs the probe over `tree`, bound writable.
fn probing_bound(tree: &Path) -> CageBuilder {
    probing(sandbox().bind(tree, TREE))
}

/// A tree holding an entry for each route, saying `host`.
fn tree(tag: &str) -> PathBuf {
    let tree = common::scratch_dir(tag);
    for (route, _) in ROUTES {
        std::fs::write(tree.join(route), b"host").expect("the entry is written");
    }
    tree
}

/// Whether `tree` is as [`tree`] left it.
fn untouched(tree: &Path) -> bool {
    let entries = std::fs::read_dir(tree).expect("the tree lists").count();
    entries == ROUTES.len()
        && ROUTES
            .iter()
            .all(|(route, _)| std::fs::read(tree.join(route)).expect("the entry reads") == b"host")
}

/// Holds `report` to the filter: every route stopped, at a call the filter
/// answers.
fn assert_refused(report: &Report, what: &str) {
    assert_eq!(report.len(), ROUTES.len(), "{what}: {report:?}");
    for (route, outcome) in report {
        let expected = match route.as_str() {
            "clone3-pivot" | "clone3-empty" => libc::ENOSYS,
            _ => libc::EPERM,
        };
        assert_eq!(*outcome, Err(expected), "{what}: {route}");
    }
}

/// Whether this host can build a sandbox that installs the filter, reporting
/// the skip where it cannot.
fn host_runs_the_filter() -> bool {
    common::require::userns() && common::require::seccomp()
}

/// A mount over each entry of the tree, of one kind.
type Cover = fn(CageBuilder, &Path) -> CageBuilder;

/// Every kind of mount that rests on the name of the entry it stands at.
const COVERS: [(&str, Cover); 4] = [
    ("read-only", |builder, _| read_only(builder)),
    ("hide", |builder, _| hide(builder)),
    ("bind-ro", |builder, other| {
        over_each(builder, |builder, entry| builder.bind_ro(other, entry))
    }),
    ("bind", |builder, other| {
        over_each(builder, |builder, entry| builder.bind(other, entry))
    }),
];

/// `builder` with a mount over each entry of the tree.
fn over_each(
    builder: CageBuilder,
    mount: impl Fn(CageBuilder, PathBuf) -> CageBuilder,
) -> CageBuilder {
    ROUTES.iter().fold(builder, |builder, (route, _)| {
        mount(builder, Path::new(TREE).join(route))
    })
}

/// `builder` with each entry of the tree made read-only.
fn read_only(builder: CageBuilder) -> CageBuilder {
    over_each(builder, |builder, entry| builder.read_only(entry))
}

/// `builder` with each entry of the tree hidden.
fn hide(builder: CageBuilder) -> CageBuilder {
    over_each(builder, |builder, entry| builder.hide(entry))
}

#[test]
fn a_name_a_mount_rests_on_is_kept_from_a_command_that_leaves_the_namespace() {
    if !host_runs_the_filter() {
        return;
    }
    let other = common::scratch_dir("mount-filter-other");
    let other = other.join("other");
    std::fs::write(&other, b"other").expect("the other file is written");
    for (kind, cover) in COVERS {
        let tree = tree("mount-filter-held");
        let held = cover(probing_bound(&tree), &other)
            .build()
            .expect("a valid sandbox configuration");
        assert!(held.resolved_inputs().mount_filter.is_some(), "{kind}");
        assert_refused(&run_probe(&held), kind);
        assert!(untouched(&tree), "{kind}");

        // Without the filter the same probe replaces the entry, so what the run
        // above saw is the filter's refusal.
        for route in ALWAYS_ESCAPES {
            let open = cover(probing_bound(&tree), &other)
                .mount_filter(false)
                .env(PROBE, route)
                .build()
                .expect("a valid sandbox configuration");
            assert_eq!(open.resolved_inputs().mount_filter, None, "{kind}");
            let report = run_probe(&open);
            assert_eq!(report[route], Ok(()), "{kind}: {route}: {report:?}");
            assert_eq!(
                std::fs::read(tree.join(route)).expect("the planted entry reads"),
                b"",
                "{kind}: {route}"
            );
        }
        assert!(!untouched(&tree), "{kind}");
    }
}

#[test]
fn an_unprivileged_command_is_kept_in_the_namespace_too() {
    if !host_runs_the_filter() {
        return;
    }
    // A command that holds no capability makes a user namespace to hold some in.
    let tree = tree("mount-filter-presented");
    let cage = read_only(probing_bound(&tree))
        .present_as(ferroday_cage::PresentedIdentity::Own)
        .build()
        .expect("a valid sandbox configuration");
    let report = run_probe(&cage);
    for (route, outcome) in &report {
        assert!(outcome.is_err(), "{route}: {report:?}");
    }
    for route in ["unshare-pivot", "clone-pivot", "unshare-empty"] {
        assert_eq!(report[route], Err(libc::EPERM), "{route}");
    }
    assert!(untouched(&tree));
}

#[test]
fn a_further_command_is_kept_in_the_namespace_too() {
    if !host_runs_the_filter() {
        return;
    }
    let tree = tree("mount-filter-exec");
    let mut running = read_only(sandbox().bind(&tree, TREE))
        .stop_with_caller(true)
        .command("/bin/sleep")
        .arg("86399")
        .build()
        .expect("a valid sandbox configuration")
        .spawn()
        .expect("the sandbox launches");
    let exec = Exec::new(PROBE_PATH)
        .args(common::rerun_args(&common::test_name!(probe_the_routes)))
        .env(PROBE, EVERY);
    let mut collected = common::Collect::default();
    let status = {
        let mut further = running
            .exec_with(&exec, &mut collected)
            .expect("the further command launches");
        common::outcome_within(&mut further, PATIENCE)
    };
    assert!(status.success(), "{status:?}");
    assert_refused(&read_report(&collected.stdout, b""), "a further command");
    assert!(untouched(&tree));
    running.kill().expect("the kill is delivered");
    running.wait().expect("the outcome is collected");
}

#[test]
fn a_sandbox_whose_mounts_rest_on_no_name_carries_no_filter() {
    if !host_runs_the_filter() {
        return;
    }
    // A writable bind on its own: what the command makes of it is its own
    // business, and a sandbox built in this one works.
    let tree = tree("mount-filter-none");
    for route in ["pivot", "unshare-pivot", "unshare-mount", "bind"] {
        let cage = probing_bound(&tree)
            .env(PROBE, route)
            .build()
            .expect("a valid sandbox configuration");
        assert_eq!(cage.resolved_inputs().mount_filter, None);
        let report = run_probe(&cage);
        assert_eq!(report[route], Ok(()), "{route}: {report:?}");
    }
}

#[test]
#[cfg(feature = "hardening")]
fn the_curated_seccomp_roster_refuses_a_mount_namespace_that_begins_empty() {
    use ferroday_cage::{SeccompPolicy, SeccompRules};

    if !host_runs_the_filter() {
        return;
    }
    // The roster refuses `unshare` every flag that creates a namespace,
    // `UNSHARE_EMPTY_MNTNS` among them, with no mount filter beside it.
    let tree = tree("mount-filter-curated");
    let cage = probing_bound(&tree)
        .env(PROBE, "empty")
        .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
        .build()
        .expect("a valid sandbox configuration");
    assert_eq!(cage.resolved_inputs().mount_filter, None);
    let report = run_probe(&cage);
    assert_eq!(report["empty"], Err(libc::EPERM), "{report:?}");
    assert!(untouched(&tree));
}

#[test]
fn what_a_hide_covers_is_not_in_the_next_sandbox_s_view() {
    if !host_runs_the_filter() {
        return;
    }
    let tree = tree("mount-filter-hide");
    let launch = |filter: bool, route: &str| {
        let cage = hide(probing_bound(&tree))
            .mount_filter(filter)
            .env(PROBE, route)
            .build()
            .expect("a valid sandbox configuration");
        run_probe(&cage)
    };
    let next = || {
        let mut output = common::Collect::default();
        let hidden = hide(common::host_userland().bind(&tree, TREE));
        let status = hidden
            .command("/bin/sh")
            .args(["-c", &format!("cat {TREE}/* 2>/dev/null; true")])
            .build()
            .expect("a valid sandbox configuration")
            .run_with(&mut output)
            .expect("the sandbox runs");
        assert!(status.success());
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    launch(true, EVERY);
    assert_eq!(next(), "", "the hidden entries are hidden still");
    launch(false, "pivot");
    assert!(next().contains("host"), "the probe moves what it can");
}

#[test]
fn an_overlay_s_names_are_kept_as_a_bind_s_are() {
    let work = common::scratch_dir("mount-filter-overlay");
    if !host_runs_the_filter() || !common::require::overlay(&work) {
        return;
    }
    let lower = tree("mount-filter-overlay-lower");
    let layers = Overlay::new().lower(&lower).upper(work.join("upper"));
    let builder = probing(sandbox().overlay_at(TREE, layers));
    let cage = hide(builder)
        .build()
        .expect("a valid sandbox configuration");
    assert_refused(&run_probe(&cage), "an overlay");
    let written = std::fs::read_dir(work.join("upper"))
        .expect("the upper lists")
        .count();
    assert_eq!(written, 0, "nothing moved in the upper");
}
