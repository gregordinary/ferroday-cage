//! Integration tests for a virtual machine monitor in a sandbox: `/dev/kvm`
//! bound in, under the restrictions the guide's chapter on one applies.
//!
//! The probe is this test binary, run again inside a sandbox on an empty root
//! holding the host's own userland, which makes the requests a monitor starts
//! with: it opens the device, asks its version, and creates a virtual machine
//! and a processor in it. The tests skip explicitly where the host has no
//! `/dev/kvm` the user running them can open.

#![allow(unsafe_code)]

mod common;

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use ferroday_cage::{Cage, CageBuilder, FsAccess, Network, SeccompPolicy, SeccompRules};

/// Set inside the sandbox to make the probe test probe rather than return.
const PROBE: &str = "FERRODAY_CAGE_TEST_KVM_PROBE";

/// Where the test binary is bound inside the sandbox.
const PROBE_PATH: &str = "/probe";

/// The device under test, at the same path inside the sandbox as outside.
const DEVICE: &str = "/dev/kvm";

/// `KVM_GET_API_VERSION`, `KVM_CREATE_VM` and `KVM_CREATE_VCPU`, as
/// `linux/kvm.h` defines them. libc names none of them.
const KVM_GET_API_VERSION: u32 = 0xAE00;
const KVM_CREATE_VM: u32 = 0xAE01;
const KVM_CREATE_VCPU: u32 = 0xAE41;

/// The one version `KVM_GET_API_VERSION` has answered since Linux 2.6.22.
const KVM_API_VERSION: libc::c_long = 12;

/// Makes a KVM request that takes an integer, 0 here, and answers with one.
// `allow` rather than `expect`: widening an unsigned int to an unsigned long is
// the identity on a 32-bit target, where the conversion lint fires, and on no
// other.
#[allow(clippy::useless_conversion)]
fn request(fd: &impl AsRawFd, request: u32) -> std::io::Result<libc::c_long> {
    // SAFETY: each request above takes its argument by value and touches no
    // memory of ours.
    let answer = unsafe {
        libc::syscall(
            libc::SYS_ioctl,
            fd.as_raw_fd(),
            libc::c_ulong::from(request),
            libc::c_ulong::from(0u32),
        )
    };
    if answer < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(answer)
}

/// [`request`], for one that answers with a new descriptor.
// `allow` rather than `expect`: a long is an int on a 32-bit target, where the
// conversion lint fires, and on no other.
#[allow(clippy::useless_conversion)]
fn create(fd: &impl AsRawFd, number: u32) -> std::io::Result<OwnedFd> {
    let created = request(fd, number)?;
    let created = created.try_into().expect("a descriptor is an int");
    // SAFETY: the kernel has just made the descriptor, and nothing else holds
    // it.
    Ok(unsafe { OwnedFd::from_raw_fd(created) })
}

/// Opens the device and creates a virtual machine with one processor, or says
/// which step failed and with what errno.
fn create_virtual_machine() -> Result<(), String> {
    let failed = |step: &'static str| {
        move |err: std::io::Error| format!("{step} errno {}", err.raw_os_error().unwrap_or(0))
    };
    let device = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(DEVICE)
        .map_err(failed("open"))?;
    let version = request(&device, KVM_GET_API_VERSION).map_err(failed("version"))?;
    if version != KVM_API_VERSION {
        return Err(format!("version {version}"));
    }
    let machine = create(&device, KVM_CREATE_VM).map_err(failed("machine"))?;
    create(&machine, KVM_CREATE_VCPU).map_err(failed("processor"))?;
    Ok(())
}

#[test]
fn probe_monitor() {
    if std::env::var_os(PROBE).is_none() {
        return;
    }
    // A line of its own: under `--nocapture` the harness has printed
    // `test <name> ... ` without ending the line.
    println!();
    match create_virtual_machine() {
        Ok(()) => println!("kvm created"),
        Err(failure) => println!("kvm {failure}"),
    }
}

/// The chapter's sandbox without the device: an empty root holding the host's
/// userland and the probe, no network, the curated seccomp roster, and no
/// capability.
fn monitor() -> CageBuilder {
    let exe = std::env::current_exe().expect("the test binary has a path");
    common::host_userland()
        .bind_ro(exe, PROBE_PATH)
        .command(PROBE_PATH)
        .args(common::rerun_args(&common::test_name!(probe_monitor)))
        .env(PROBE, "1")
        .network(Network::None)
        .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
        .drop_all_capabilities()
}

/// What the probe reported from the sandbox `cage`.
#[track_caller]
fn reported(cage: Cage) -> String {
    let output = cage.output().expect("the sandbox launches");
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .lines()
        .find_map(|line| line.strip_prefix("kvm "))
        .unwrap_or_else(|| panic!("the probe reported nothing: {output:?}"))
        .to_string()
}

/// Whether this host runs the tests, reporting the skip where it does not.
#[track_caller]
fn host_runs_a_monitor() -> bool {
    common::require::userns() && common::require::seccomp() && common::require::kvm()
}

/// The errno `step` failed with, as the probe reports it.
fn refusal(step: &str, errno: libc::c_int) -> String {
    format!("{step} errno {errno}")
}

#[test]
fn a_monitor_creates_a_virtual_machine_only_where_the_device_is_bound() {
    if !host_runs_a_monitor() {
        return;
    }
    let build = |builder: CageBuilder| builder.build().expect("a valid sandbox configuration");
    assert_eq!(
        reported(build(monitor().bind(DEVICE, DEVICE))),
        "created",
        "with the device bound in"
    );
    assert_eq!(
        reported(build(monitor())),
        refusal("open", libc::ENOENT),
        "the managed /dev holds no KVM device"
    );
}

#[test]
fn a_landlock_domain_opens_the_device_only_under_a_grant_of_its_own() {
    if !host_runs_a_monitor() || !common::landlock() {
        return;
    }
    // Reading and executing everywhere, so the refusal is of the device alone.
    let granted = || {
        monitor()
            .bind(DEVICE, DEVICE)
            .landlock_fs(FsAccess::READ | FsAccess::EXECUTE, "/")
    };
    let build = |builder: CageBuilder| builder.build().expect("a valid sandbox configuration");
    assert_eq!(
        reported(build(granted())),
        refusal("open", libc::EACCES),
        "without a grant to write the device"
    );
    assert_eq!(
        reported(build(
            granted().landlock_fs(FsAccess::READ | FsAccess::WRITE, DEVICE)
        )),
        "created",
        "with one"
    );
}
