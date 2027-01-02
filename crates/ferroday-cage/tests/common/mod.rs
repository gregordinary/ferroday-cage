//! Shared helpers for the sandbox integration tests.
//!
//! Almost everything here comes from `ferroday-cage-testkit`, the workspace's
//! dev-only fixture crate, which both this suite and the CLI's read from. This
//! module is the re-export that lets a test say `common::fixture_rootfs()`
//! rather than name the crate.
//!
//! The rest is what needs a library feature, which the testkit cannot ask for
//! (its documentation says why): provisioning the fixture root through the
//! tarball provisioner, the hardening layer's host probes, and naming a
//! fixture repository by its `file://` URL. Each sits behind the feature it
//! needs, as the tests using it do.
//!
//! Compiled into each integration-test binary; not every binary uses every
//! helper.
#![allow(unused_imports, dead_code)]

pub use ferroday_cage_testkit::compress;
pub use ferroday_cage_testkit::delegate;
pub use ferroday_cage_testkit::dns;
pub use ferroday_cage_testkit::fd::{is_open, readable_by, with_standard_streams_closed};
pub use ferroday_cage_testkit::overlay;
pub use ferroday_cage_testkit::probe;
pub use ferroday_cage_testkit::process::{
    cgroup_of, controlling_terminal, finish_bounded, idle_over, oom_kills, own_group, pid_of,
    process_exists, process_group_of, process_name, process_parent, process_state, rerun,
    rerun_args, run_bounded, spawn_grouped, status_field, wait_gone,
};
pub use ferroday_cage_testkit::pty;
pub use ferroday_cage_testkit::require;
pub use ferroday_cage_testkit::sandbox::{Collect, Milestones, outcome_within, shell, sleeper};
pub use ferroday_cage_testkit::scratch::{
    FIXTURE_DIR, RangedScratch, cache_dir, download_cache, entries, force_remove_dir_all, mode_of,
    ranged_scratch, scratch_dir, set_mode, through_descriptor,
};
pub use ferroday_cage_testkit::tar::Tar;
pub use ferroday_cage_testkit::test_name;
pub use ferroday_cage_testkit::wait;
pub use ferroday_cage_testkit::xattr;

/// The signals a process can be sent that end or stop it at their default
/// dispositions, `SIGKILL` and `SIGSTOP` aside: what a process group receives
/// from a terminal or a shell, and what a process sharing a supervisor's user
/// can send it, the faults' signals and `SIGABRT` among them, all of which a
/// supervisor outside the sandbox must outlive.
pub const GROUP_SIGNALS: [rustix::process::Signal; 24] = {
    use rustix::process::Signal;
    [
        Signal::INT,
        Signal::QUIT,
        Signal::HUP,
        Signal::TSTP,
        Signal::TTIN,
        Signal::TTOU,
        Signal::TERM,
        Signal::USR1,
        Signal::USR2,
        Signal::ALARM,
        Signal::PIPE,
        Signal::VTALARM,
        Signal::PROF,
        Signal::XCPU,
        Signal::XFSZ,
        Signal::IO,
        Signal::POWER,
        Signal::SEGV,
        Signal::BUS,
        Signal::ILL,
        Signal::FPE,
        Signal::TRAP,
        Signal::SYS,
        Signal::ABORT,
    ]
};

/// The pinned Alpine minirootfs, provisioned through the library's own tarball
/// provisioner, or `None` when the sandbox tests should skip.
#[cfg(feature = "tarball")]
#[track_caller]
pub fn fixture_rootfs() -> Option<&'static std::path::Path> {
    ferroday_cage_testkit::fixture::fixture_rootfs(provision_fixture)
}

/// A writable copy of [`fixture_rootfs`] in a scratch directory named `name`,
/// or `None` when the sandbox tests should skip.
#[cfg(feature = "tarball")]
#[track_caller]
pub fn scratch_rootfs(name: &str) -> Option<std::path::PathBuf> {
    ferroday_cage_testkit::fixture::scratch_rootfs(name, provision_fixture)
}

/// Publishes the fixture root at `rootfs` from `tarball`, the way a caller
/// provisions any root from a tarball.
#[cfg(feature = "tarball")]
fn provision_fixture(
    tarball: &std::path::Path,
    rootfs: &std::path::Path,
) -> Result<ferroday_cage::provision::Provisioned, ferroday_cage::provision::ProvisionError> {
    ferroday_cage::provision::ensure(rootfs, &mut ferroday_cage::provision::Tarball::new(tarball))
}

/// An empty root holding the host's userland: `/usr` bound in read-only, and
/// the top-level directories beside it bound or linked as the host has them,
/// merged-`/usr` links included. A host binary, this test binary among them,
/// runs inside as it runs outside, which is how a test makes a call no tool in
/// the fixture root makes.
pub fn host_userland() -> ferroday_cage::CageBuilder {
    let mut builder = ferroday_cage::Cage::builder()
        .empty_rootfs()
        .bind_ro("/usr", "/usr");
    for top in ["/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32"] {
        let path = std::path::Path::new(top);
        let Ok(meta) = path.symlink_metadata() else {
            continue;
        };
        if meta.file_type().is_symlink() {
            let target = std::fs::read_link(path).expect("a readable host link");
            builder = builder.symlink(target, top);
        } else if meta.is_dir() {
            builder = builder.bind_ro(top, top);
        }
    }
    builder
}

/// `builder`, with this test binary bound at [`probe::PROBE_PATH`], for a probe
/// that a further command of the sandbox runs ([`probe_exec`]). A sandbox whose
/// own command is the probe comes from [`probing`], which binds it too.
pub fn with_probe(builder: ferroday_cage::CageBuilder) -> ferroday_cage::CageBuilder {
    let exe = std::env::current_exe().expect("the test binary has a path");
    builder.bind_ro(exe, probe::PROBE_PATH)
}

/// `builder`, running the test `test` of this binary as its command: a probe,
/// which `variable`, set to `asked`, asks to probe. `test` is the name
/// [`test_name!`] gives. [`probe_outcomes`] reads what it reported.
///
/// The binary runs on the host's userland, so `builder` is [`host_userland`]
/// or, through [`probing_host_root`], a sandbox on the host's own root.
pub fn probing(
    builder: ferroday_cage::CageBuilder,
    test: &str,
    variable: &str,
    asked: impl AsRef<std::ffi::OsStr>,
) -> ferroday_cage::CageBuilder {
    with_probe(builder)
        .command(probe::PROBE_PATH)
        .args(rerun_args(test))
        .env(variable, asked)
}

/// [`probing`], for a sandbox on the host's own root, which has no place for
/// the binary but [`probe::HOST_ROOT_PROBE_PATH`].
pub fn probing_host_root(
    builder: ferroday_cage::CageBuilder,
    test: &str,
    variable: &str,
    asked: impl AsRef<std::ffi::OsStr>,
) -> ferroday_cage::CageBuilder {
    let exe = std::env::current_exe().expect("the test binary has a path");
    builder
        .bind_ro(exe, probe::HOST_ROOT_PROBE_PATH)
        .command(probe::HOST_ROOT_PROBE_PATH)
        .args(rerun_args(test))
        .env(variable, asked)
}

/// [`probing`], under a restriction with no rule of its own yet. One that adds
/// a Landlock rule grants the binary's own directory beside the system trees
/// ([`grant_system_trees`]).
#[cfg(feature = "hardening")]
pub fn probing_restriction(
    test: &str,
    variable: &str,
    asked: impl AsRef<std::ffi::OsStr>,
) -> ferroday_cage::RestrictionBuilder {
    ferroday_cage::Restriction::builder()
        .command(std::env::current_exe().expect("the test binary has a path"))
        .args(rerun_args(test))
        .env(variable, asked)
}

/// [`probing`], as a further command of a running sandbox that
/// [`with_probe`] gave the binary.
pub fn probe_exec(
    test: &str,
    variable: &str,
    asked: impl AsRef<std::ffi::OsStr>,
) -> ferroday_cage::Exec {
    ferroday_cage::Exec::new(probe::PROBE_PATH)
        .args(rerun_args(test))
        .env(variable, asked)
}

/// What the probe a sandbox or a restriction ran as its command reported, as
/// [`probe::outcomes`] reads it.
#[track_caller]
pub fn probe_outcomes(
    output: &ferroday_cage::Output,
    what: impl std::fmt::Display,
) -> probe::Outcomes {
    probe::outcomes(ended(output.status), &output.stdout, &output.stderr, what)
}

/// How a run that came to `status` ended, as [`probe::outcomes`] takes it.
pub fn ended(status: ferroday_cage::ExitStatus) -> Result<(), ferroday_cage::ExitStatus> {
    match status.success() {
        true => Ok(()),
        false => Err(status),
    }
}

/// Adds the grants that make a dynamically linked host binary runnable under a
/// restriction: read and execute beneath the standard system trees, granting
/// only the ones this host has.
#[cfg(feature = "hardening")]
pub fn grant_system_trees(
    mut builder: ferroday_cage::RestrictionBuilder,
) -> ferroday_cage::RestrictionBuilder {
    use ferroday_cage::FsAccess;

    for tree in ["/usr", "/bin", "/lib", "/lib64", "/etc"] {
        if std::path::Path::new(tree).exists() {
            builder = builder.landlock_fs(FsAccess::READ | FsAccess::EXECUTE, tree);
        }
    }
    builder
}

/// Shell commands that wait until something in the sandbox's network namespace
/// listens on TCP port `port`, for a script to run between starting a listener
/// and connecting to it. The script exits with 90 where nothing has after some
/// twenty seconds.
///
/// They read the kernel's own list, so they need `/proc`, and no connection is
/// spent on asking: a script whose connection is to be refused learns that the
/// refusal is not a listener that was late.
pub fn await_listener(port: u16) -> String {
    // An address, its port, no peer, and the state LISTEN.
    let listening = format!(":{port:04X} 0*:0000 0A ");
    format!(
        "i=0; until busybox grep -qs '{listening}' /proc/net/tcp /proc/net/tcp6; do \
         i=$((i+1)); [ $i -lt 1000 ] || exit 90; busybox sleep 0.02; done; "
    )
}

/// A script that tries to lift the read-only bind at `/mnt` and to write its
/// `marker`, for [`assert_locked`] to read. It mounts a tmpfs first, which says
/// the command may mount, so a refusal of the remount is the bind's lock and
/// not a command without the capability, the call or the tool.
pub const REMOUNTS_A_READ_ONLY_BIND: &str = "\
    /bin/busybox mount -t tmpfs none /media && echo the command mounts; \
    /bin/busybox mount -o remount,bind,rw /mnt 2>&1 && echo the bind is writable; \
    { echo scribbled > /mnt/marker; } 2>&1 && echo the marker is written; \
    true";

/// Holds `output`, what [`REMOUNTS_A_READ_ONLY_BIND`] printed, to a bind the
/// sandbox's own root cannot lift: `EPERM` for the remount, and `EROFS` for the
/// write.
#[track_caller]
pub fn assert_locked(output: &ferroday_cage::Output) {
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{said}");
    let lines: Vec<&str> = said.lines().collect();
    assert!(
        matches!(
            lines[..],
            ["the command mounts", remount, write]
                if remount.contains("permission denied")
                    && write.contains("Read-only file system")
        ),
        "{said}"
    );
}

/// Whether the kernel offers Landlock. The probe is the hardening layer's,
/// and the skip goes through [`require`].
#[cfg(feature = "hardening")]
#[track_caller]
pub fn landlock() -> bool {
    require::landlock(ferroday_cage::host::landlock_abi())
}

/// Whether the kernel's Landlock enforces network rights.
#[cfg(feature = "hardening")]
#[track_caller]
pub fn landlock_net() -> bool {
    require::landlock_net(
        ferroday_cage::host::landlock_abi(),
        ferroday_cage::host::landlock_enforces_net(ferroday_cage::NetAccess::all()),
    )
}

/// Whether the kernel's Landlock ABI has the unix-socket right, reporting the
/// skip where it does not.
#[cfg(feature = "hardening")]
#[track_caller]
pub fn landlock_resolve_unix() -> bool {
    require::landlock_resolve_unix(
        ferroday_cage::host::landlock_abi(),
        ferroday_cage::host::landlock_enforces_fs(ferroday_cage::FsAccess::RESOLVE_UNIX),
    )
}

/// Whether the kernel's Landlock enforces scopes.
#[cfg(feature = "hardening")]
#[track_caller]
pub fn landlock_scope() -> bool {
    require::landlock_scope(
        ferroday_cage::host::landlock_abi(),
        ferroday_cage::LandlockScope::ALL
            .iter()
            .all(|scope| ferroday_cage::host::landlock_enforces_scope(*scope)),
    )
}

/// Builders for hermetic Debian fixtures: tar streams, `.deb` archives, and a
/// `file://` repository, all with correct digests, so the Debian provisioner
/// can be tested end to end without a network.
#[cfg(feature = "debian")]
pub mod deb_repo {
    pub use ferroday_cage_testkit::deb::{Pkg, deb, deb_with_control};
    pub use ferroday_cage_testkit::hex::sha256_hex;
    pub use ferroday_cage_testkit::tar::Tar;

    /// Writes an unsigned repository into `dir` and returns its mirror URL.
    ///
    /// The URL is built by the library's own `provision::file_url`, so a
    /// fixture addresses its repository in exactly the shape a caller's does.
    pub fn write_repo(dir: &std::path::Path, suite: &str, arch: &str, packages: &[Pkg]) -> String {
        ferroday_cage_testkit::deb::write_repo(dir, suite, arch, packages);
        ferroday_cage::provision::file_url(dir).expect("the fixture's path names a file:// URL")
    }
}
