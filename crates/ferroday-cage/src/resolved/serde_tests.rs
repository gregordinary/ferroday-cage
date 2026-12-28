use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::PathBuf;

use ferroday_cage_testkit::scratch::Scratch;

use super::{
    ResolvedCgroup, ResolvedHardening, ResolvedIdentity, ResolvedInputs, ResolvedLandlockFs,
    ResolvedLandlockNet, ResolvedMemfdFilter, ResolvedMemfdRefusal, ResolvedMount,
    ResolvedMountFilter, ResolvedMountRefusal, ResolvedNetworkFilter, ResolvedPermittedFlags,
    ResolvedProcessFilter, ResolvedProcessRefusal, ResolvedRlimit, ResolvedRoot, ResolvedStdio,
    ResolvedStreams, ResolvedSyscallRefusal,
};
use crate::cgroup::CgroupLimit;
use crate::idmap::{IdRange, Identity};
use crate::limits::{Limit, Resource};
use crate::{Cage, CageBuilder, Network, RawMount};

/// The keys the records below render between them, in sorted order.
const EXPECTED_RECORD_KEYS: [&str; 101] = [
    "cgroup",
    "cgroup.kind",
    "cgroup.limits",
    "cgroup.limits.cpu-max",
    "cgroup.limits.cpu-max.period",
    "cgroup.limits.cpu-max.quota",
    "cgroup.limits.cpu-weight",
    "cgroup.limits.memory-max",
    "cgroup.limits.memory-swap-max",
    "cgroup.limits.pids-max",
    "cgroup.parent",
    "env",
    "env.SOURCE_DATE_EPOCH",
    "hardening",
    "hardening.keep-capabilities",
    "hardening.kind",
    "hardening.landlock-abi",
    "hardening.landlock-fs",
    "hardening.landlock-fs[].access",
    "hardening.landlock-fs[].path",
    "hardening.landlock-net",
    "hardening.landlock-net[].access",
    "hardening.landlock-net[].port",
    "hardening.landlock-resolve-unix",
    "hardening.landlock-scope",
    "hardening.seccomp-instructions",
    "hardening.seccomp-reports",
    "hostname",
    "identity",
    "identity.gid",
    "identity.gid[].count",
    "identity.gid[].inside",
    "identity.gid[].outside",
    "identity.kind",
    "identity.uid",
    "identity.uid[].count",
    "identity.uid[].inside",
    "identity.uid[].outside",
    "memfd-filter",
    "memfd-filter.refusals",
    "memfd-filter.refusals[].argument",
    "memfd-filter.refusals[].errno",
    "memfd-filter.refusals[].required",
    "memfd-filter.refusals[].syscall",
    "mount-filter",
    "mount-filter.refusals",
    "mount-filter.refusals[].errno",
    "mount-filter.refusals[].permitted",
    "mount-filter.refusals[].permitted.argument",
    "mount-filter.refusals[].permitted.flags",
    "mount-filter.refusals[].permitted.none",
    "mount-filter.refusals[].syscall",
    "mounts",
    "mounts[].contents",
    "mounts[].data",
    "mounts[].flags",
    "mounts[].fstype",
    "mounts[].kind",
    "mounts[].noexec",
    "mounts[].path",
    "mounts[].read-only",
    "mounts[].source",
    "mounts[].target",
    "network",
    "network-filter",
    "network-filter.refusals",
    "network-filter.refusals[].errno",
    "network-filter.refusals[].first-argument",
    "network-filter.refusals[].second-argument",
    "network-filter.refusals[].syscall",
    "network-filter.refusals[].third-argument",
    "no-new-privileges",
    "pid-namespace",
    "present-as",
    "present-as.gid",
    "present-as.uid",
    "process-filter",
    "process-filter.refusals",
    "process-filter.refusals[].errno",
    "process-filter.refusals[].one-process",
    "process-filter.refusals[].process-argument",
    "process-filter.refusals[].syscall",
    "rlimits",
    "rlimits[].hard",
    "rlimits[].resource",
    "rlimits[].soft",
    "root",
    "root.kind",
    "root.lower",
    "root.path",
    "root.read-only",
    "root.upper",
    "root.work",
    "run-as",
    "run-as.gid",
    "run-as.groups",
    "run-as.uid",
    "streams",
    "streams.stderr",
    "streams.stdin",
    "streams.stdout",
];

/// Records that between them hold every field and every variant the
/// record's types have, every optional field set.
///
/// Built directly rather than from a cage, because no one host builds them
/// all: an overlay root needs an unprivileged overlay, a host root a
/// restriction, and an unavailable hardening layer a build without the
/// feature. The struct literals name every field, so a field added to any
/// of the types fails to compile here until it is given a value.
fn every_shape() -> Vec<ResolvedInputs> {
    let extent = IdRange {
        inside: 0,
        outside: 100_000,
        count: 65_536,
    };
    let streams = ResolvedStreams {
        stdin: ResolvedStdio::Null,
        stdout: ResolvedStdio::Fd,
        stderr: ResolvedStdio::Inherit,
    };
    let everything = ResolvedInputs {
        root: ResolvedRoot::Plain {
            path: PathBuf::from("/srv/rootfs"),
            read_only: false,
        },
        env: vec![(
            OsString::from("SOURCE_DATE_EPOCH"),
            OsString::from("1700000000"),
        )],
        mounts: vec![
            ResolvedMount::Tmpfs {
                target: PathBuf::from("/tmp"),
                flags: 6,
                data: "mode=1777".to_string(),
            },
            ResolvedMount::Procfs {
                target: PathBuf::from("/proc"),
            },
            ResolvedMount::Devpts {
                target: PathBuf::from("/dev/pts"),
                data: "newinstance".to_string(),
            },
            ResolvedMount::Bind {
                source: PathBuf::from("/etc"),
                target: PathBuf::from("/usr/src"),
                read_only: true,
                noexec: false,
            },
            ResolvedMount::Raw {
                source: Some(PathBuf::from("none")),
                target: PathBuf::from("/dev/shm"),
                fstype: Some("tmpfs".to_string()),
                flags: 2,
                data: Some("size=1m".to_string()),
            },
            ResolvedMount::Symlink {
                path: PathBuf::from("/dev/fd"),
                target: PathBuf::from("/proc/self/fd"),
            },
            ResolvedMount::Hide {
                target: PathBuf::from("/home"),
            },
            ResolvedMount::ReadOnly {
                target: PathBuf::from("/work/.git/hooks"),
            },
            ResolvedMount::File {
                target: PathBuf::from("/etc/resolv.conf"),
                contents: "nameserver 10.0.2.3\n".to_string(),
            },
        ],
        identity: ResolvedIdentity::Ranged {
            uid: vec![extent],
            gid: vec![extent],
        },
        run_as: Some(Identity::new(1000, 1000).groups([1000, 27])),
        present_as: None,
        no_new_privileges: true,
        network: Network::Host,
        network_filter: Some(ResolvedNetworkFilter {
            refusals: vec![
                ResolvedSyscallRefusal {
                    syscall: "socket".to_string(),
                    first_argument: Some(2),
                    second_argument: None,
                    third_argument: Some(262),
                    errno: 93,
                },
                ResolvedSyscallRefusal {
                    syscall: "setsockopt".to_string(),
                    first_argument: None,
                    second_argument: Some(6),
                    third_argument: Some(31),
                    errno: 92,
                },
            ],
        }),
        process_filter: Some(ResolvedProcessFilter {
            refusals: vec![ResolvedProcessRefusal {
                syscall: "setpriority".to_string(),
                process_argument: 1,
                one_process: Some(0),
                errno: 1,
            }],
        }),
        mount_filter: Some(ResolvedMountFilter {
            refusals: vec![ResolvedMountRefusal {
                syscall: "setns".to_string(),
                errno: 1,
                permitted: Some(ResolvedPermittedFlags {
                    argument: 1,
                    flags: 0x1000_0000,
                    none: false,
                }),
            }],
        }),
        memfd_filter: Some(ResolvedMemfdFilter {
            refusals: vec![ResolvedMemfdRefusal {
                syscall: "memfd_create".to_string(),
                argument: 1,
                required: 8,
                errno: 13,
            }],
        }),
        pid_namespace: true,
        hostname: OsString::from("builder"),
        streams,
        rlimits: vec![ResolvedRlimit {
            resource: Resource::OpenFiles,
            soft: Limit::of(1024),
            hard: Limit::UNLIMITED,
        }],
        cgroup: Some(ResolvedCgroup::Applied {
            parent: PathBuf::from("/sys/fs/cgroup/delegated"),
            limits: vec![
                CgroupLimit::MemoryMax(1 << 30),
                CgroupLimit::MemorySwapMax(0),
                CgroupLimit::PidsMax(64),
                CgroupLimit::cpu_max(50_000, 100_000),
                CgroupLimit::CpuWeight(100),
            ],
        }),
        hardening: ResolvedHardening::Applied {
            landlock_fs: vec![ResolvedLandlockFs {
                path: PathBuf::from("/usr"),
                access: 1,
            }],
            landlock_net: vec![ResolvedLandlockNet {
                port: 443,
                access: 2,
            }],
            landlock_resolve_unix: true,
            landlock_scope: 3,
            seccomp_instructions: Some(4),
            seccomp_reports: true,
            keep_capabilities: Some(5),
            landlock_abi: Some(6),
        },
    };
    let overlaid = ResolvedInputs {
        root: ResolvedRoot::Overlay {
            lower: vec![PathBuf::from("/srv/base")],
            upper: PathBuf::from("/srv/upper"),
            work: PathBuf::from("/srv/.upper.work"),
            read_only: true,
        },
        identity: ResolvedIdentity::Single,
        run_as: None,
        present_as: Some(Identity::new(1000, 1000)),
        cgroup: Some(ResolvedCgroup::NotApplied {
            limits: vec![CgroupLimit::PidsMax(64)],
        }),
        hardening: ResolvedHardening::Unavailable,
        ..everything.clone()
    };
    let restricted = ResolvedInputs {
        root: ResolvedRoot::Host,
        identity: ResolvedIdentity::Caller,
        ..everything.clone()
    };
    let empty = ResolvedInputs {
        root: ResolvedRoot::Empty,
        ..everything.clone()
    };
    let host = ResolvedInputs {
        root: ResolvedRoot::HostReadOnly,
        ..everything.clone()
    };
    vec![everything, overlaid, restricted, empty, host]
}

/// Which variant of each of the record's enums a record holds.
///
/// Every match is exhaustive, with no wildcard, so a variant added to any of
/// them fails to compile here until it is named, and then fails
/// [`the_record_format_keys_are_what_they_are`] until [`every_shape`] holds
/// one.
fn variants(record: &ResolvedInputs) -> Vec<&'static str> {
    let root = match record.root {
        ResolvedRoot::Host => "root host",
        ResolvedRoot::Plain { .. } => "root plain",
        ResolvedRoot::Overlay { .. } => "root overlay",
        ResolvedRoot::Empty => "root empty",
        ResolvedRoot::HostReadOnly => "root host read-only",
    };
    let identity = match record.identity {
        ResolvedIdentity::Caller => "identity caller",
        ResolvedIdentity::Single => "identity single",
        ResolvedIdentity::Ranged { .. } => "identity ranged",
    };
    let hardening = match record.hardening {
        ResolvedHardening::Unavailable => "hardening unavailable",
        ResolvedHardening::Applied { .. } => "hardening applied",
    };
    let cgroup = record.cgroup.as_ref().map(|cgroup| match cgroup {
        ResolvedCgroup::Applied { .. } => "cgroup applied",
        ResolvedCgroup::NotApplied { .. } => "cgroup not applied",
    });
    let mounts = record.mounts.iter().map(|mount| match mount {
        ResolvedMount::Tmpfs { .. } => "mount tmpfs",
        ResolvedMount::Procfs { .. } => "mount procfs",
        ResolvedMount::Devpts { .. } => "mount devpts",
        ResolvedMount::Bind { .. } => "mount bind",
        ResolvedMount::Raw { .. } => "mount raw",
        ResolvedMount::Symlink { .. } => "mount symlink",
        ResolvedMount::Hide { .. } => "mount hide",
        ResolvedMount::ReadOnly { .. } => "mount read-only",
        ResolvedMount::File { .. } => "mount file",
        ResolvedMount::Overlay { .. } => "mount overlay",
    });
    [root, identity, hardening]
        .into_iter()
        .chain(cgroup)
        .chain(mounts)
        .collect()
}

/// Every key the serialized provenance record can carry.
///
/// The record is meant to be stored in an artifact's provenance and read
/// back by tools that never saw the build that wrote it, so its keys are a
/// format as much as the profile's are. They come from field names and
/// `rename_all` on each container, so a Rust-side rename, a changed
/// container attribute, and a newly added field all move a key silently.
/// This is what notices. A deliberate change to the format updates this
/// list, and the diff is the review.
#[test]
fn the_record_format_keys_are_what_they_are() {
    let records = every_shape();
    let held: BTreeSet<&str> = records.iter().flat_map(variants).collect();
    assert_eq!(
        held,
        BTreeSet::from([
            "cgroup applied",
            "cgroup not applied",
            "hardening applied",
            "hardening unavailable",
            "identity caller",
            "identity ranged",
            "identity single",
            "mount bind",
            "mount devpts",
            "mount file",
            "mount hide",
            "mount procfs",
            "mount raw",
            "mount read-only",
            "mount symlink",
            "mount tmpfs",
            "root empty",
            "root host",
            "root host read-only",
            "root overlay",
            "root plain",
        ]),
        "a variant the records do not hold has no keys pinned",
    );

    let mut keys = Vec::new();
    for record in &records {
        let rendered = toml::to_string(record).expect("the record serializes");
        keys.extend(crate::spec::fixture::profile_keys(&rendered));
    }
    keys.sort();
    keys.dedup();
    assert_eq!(keys, EXPECTED_RECORD_KEYS, "the record format's keys moved");
}

/// Every value a stream's disposition can take in the record.
///
/// The values come from `rename_all` as the keys do, and the match is
/// exhaustive, so a variant added later fails to compile here until its
/// spelling is pinned.
#[test]
fn the_stream_spellings_are_what_they_are() {
    let spelling = |stdio: ResolvedStdio| match stdio {
        ResolvedStdio::Inherit => "inherit",
        ResolvedStdio::Null => "null",
        ResolvedStdio::Fd => "fd",
    };
    for stdio in [
        ResolvedStdio::Inherit,
        ResolvedStdio::Null,
        ResolvedStdio::Fd,
    ] {
        let rendered = toml::Value::try_from(stdio).expect("a disposition serializes");
        assert_eq!(rendered.as_str(), Some(spelling(stdio)));
    }
}

/// The record a consumer stamps into provenance is a TOML document, and
/// its shape is what that consumer's own format has to accommodate.
#[test]
fn the_record_renders_as_a_provenance_document() {
    // Both opt-outs, which is the combination a reproducibility-focused
    // consumer runs and which keeps the document short enough to assert
    // whole. The managed profile's own contribution is covered below. The
    // raw mount is the procfs the nested user namespace's identity map is
    // established through, which an opted-out profile declares for itself.
    let cage = Cage::builder()
        .rootfs("/tmp")
        .managed_mounts(false)
        .base_env(false)
        .command("/bin/sh")
        .hostname("builder")
        .env("SOURCE_DATE_EPOCH", "1700000000")
        .bind_ro("/etc", "/usr/src")
        .raw_mount(RawMount::new("/proc").fstype("proc").flags(2))
        .build()
        .expect("a valid sandbox configuration");
    let rendered = toml::to_string(&cage.resolved_inputs()).expect("the record serializes");
    // The hardening block is the one part that depends on the build rather
    // than on the configuration, which is the whole point of the field
    // being present either way.
    #[cfg(feature = "hardening")]
    let hardening = "[hardening]\nkind = \"applied\"\nlandlock-fs = []\nlandlock-net = []\nlandlock-resolve-unix = false\nlandlock-scope = 0\nseccomp-reports = false\n";
    #[cfg(not(feature = "hardening"))]
    let hardening = "[hardening]\nkind = \"unavailable\"\n";
    // The isolated network's filter, which refuses `socketcall`'s socket
    // creation where the host's kernel family has the call.
    let socketcall = if cfg!(any(target_arch = "x86_64", target_arch = "x86")) {
        "[[network-filter.refusals]]\n\
             syscall = \"socketcall\"\n\
             first-argument = 1\n\
             errno = 97\n\
             \n"
    } else {
        ""
    };
    // TOML puts bare keys ahead of tables, so `no-new-privileges`,
    // `network`, `pid-namespace`, `hostname` and `rlimits` lead whatever
    // order the struct declares; the rest follow in declaration order. A
    // `None` renders as an absent key, which is what TOML has: no `run-as`
    // table here, and no Landlock ABI for a posture that asks nothing of
    // Landlock.
    assert_eq!(
        rendered,
        "no-new-privileges = false\n\
             network = \"isolated\"\n\
             pid-namespace = true\n\
             hostname = \"builder\"\n\
             rlimits = []\n\
             \n\
             [root]\n\
             kind = \"plain\"\n\
             path = \"/tmp\"\n\
             read-only = false\n\
             \n\
             [env]\n\
             SOURCE_DATE_EPOCH = \"1700000000\"\n\
             \n\
             [[mounts]]\n\
             kind = \"bind\"\n\
             source = \"/etc\"\n\
             target = \"/usr/src\"\n\
             read-only = true\n\
             noexec = false\n\
             \n\
             [[mounts]]\n\
             kind = \"raw\"\n\
             target = \"/proc\"\n\
             fstype = \"proc\"\n\
             flags = 2\n\
             \n\
             [identity]\n\
             kind = \"single\"\n\
             \n\
             [[network-filter.refusals]]\n\
             syscall = \"socket\"\n\
             first-argument = 40\n\
             errno = 97\n\
             \n\
             [[network-filter.refusals]]\n\
             syscall = \"socketpair\"\n\
             first-argument = 40\n\
             errno = 97\n\
             \n\
             [[network-filter.refusals]]\n\
             syscall = \"ioctl\"\n\
             second-argument = 1074311008\n\
             errno = 25\n\
             \n\
             [[network-filter.refusals]]\n\
             syscall = \"ioctl\"\n\
             second-argument = 1074048865\n\
             errno = 25\n\
             \n\
             [[network-filter.refusals]]\n\
             syscall = \"io_uring_setup\"\n\
             errno = 38\n\
             \n"
        .to_string()
            + socketcall
            + "[streams]\n\
                   stdin = \"inherit\"\n\
                   stdout = \"inherit\"\n\
                   stderr = \"inherit\"\n\
                   \n"
            + hardening,
    );
}

#[test]
fn a_plain_root_and_an_overlay_root_produce_different_records() {
    // The whole complaint this field answers: `mounts` is projected from
    // the plan's mount actions, and the root is not one of them, so before
    // this a plain root and an overlay over the same base recorded byte for
    // byte the same thing while describing two different builds.
    let scratch = Scratch::new("resolved-overlay");
    let base = scratch.join("base");
    let patches = scratch.join("patches");
    std::fs::create_dir_all(&base).expect("the base is creatable");
    std::fs::create_dir_all(&patches).expect("the patch layer is creatable");

    let plain = Cage::builder()
        .rootfs(&base)
        .managed_mounts(false)
        // The procfs the nested user namespace's identity map is
        // established through, which an opted-out profile declares itself.
        .bind("/proc", "/proc")
        .command("/bin/sh")
        .build()
        .expect("a plain root over the same base builds")
        .resolved_inputs();
    let built = Cage::builder()
        .overlay(
            crate::Overlay::new()
                .lower(&base)
                .lower(&patches)
                .upper(scratch.join("upper")),
        )
        .managed_mounts(false)
        // The procfs the nested user namespace's identity map is
        // established through, which an opted-out profile declares itself.
        .bind("/proc", "/proc")
        .command("/bin/sh")
        .build();
    let cage = match built {
        Ok(cage) => cage,
        // A host that cannot establish an unprivileged overlay refuses the
        // build; there is nothing to record and nothing to assert. Any
        // other refusal is this test's failure.
        Err(crate::Error::Config(crate::ConfigError::OverlayUnavailable { blocker })) => {
            ferroday_cage_testkit::require::OVERLAY.skip(format!(
                "an unprivileged overlay is unavailable here: {blocker}"
            ));
            return;
        }
        Err(err) => panic!("the overlay sandbox builds: {err}"),
    };
    let layered = cage.resolved_inputs();

    assert_ne!(plain.root, layered.root, "the two roots record differently");
    assert_eq!(plain.mounts, layered.mounts, "and it is not the mounts");

    let crate::ResolvedRoot::Plain { path, .. } = &plain.root else {
        panic!("a rootfs records as a plain root: {:?}", plain.root);
    };
    assert!(path.ends_with("base"), "{path:?}");

    let crate::ResolvedRoot::Overlay { lower, upper, .. } = &layered.root else {
        panic!("an overlay records as one: {:?}", layered.root);
    };
    assert_eq!(lower.len(), 2, "both lowers are recorded: {lower:?}");
    assert!(lower[0].ends_with("base"), "{lower:?}");
    assert!(lower[1].ends_with("patches"), "{lower:?}");
    assert!(upper.ends_with("upper"), "{upper:?}");
}

#[test]
fn every_posture_the_launch_applies_reaches_the_record() {
    // One cage carrying all four postures at once, so a field that stopped
    // being projected shows up here rather than in a consumer's provenance.
    let cage = Cage::builder()
        .rootfs("/tmp")
        .command("/bin/sh")
        .managed_mounts(false)
        // The procfs the nested user namespace's identity map is
        // established through, which an opted-out profile declares itself.
        .bind("/proc", "/proc")
        .base_env(false)
        .network(crate::Network::Host)
        .rlimit(crate::limits::Resource::OpenFiles, 1024, 4096)
        .rlimit(
            crate::limits::Resource::Processes,
            64,
            crate::limits::Limit::UNLIMITED,
        )
        .build()
        .expect("a valid sandbox configuration");
    let inputs = cage.resolved_inputs();

    assert_eq!(inputs.network, crate::Network::Host);
    assert_eq!(inputs.identity, crate::ResolvedIdentity::Single);
    assert_eq!(
        inputs.rlimits,
        [
            crate::ResolvedRlimit {
                resource: crate::limits::Resource::OpenFiles,
                soft: crate::limits::Limit::of(1024),
                hard: crate::limits::Limit::of(4096),
            },
            crate::ResolvedRlimit {
                resource: crate::limits::Resource::Processes,
                soft: crate::limits::Limit::of(64),
                hard: crate::limits::Limit::UNLIMITED,
            },
        ],
    );
}

/// A refusal of `syscall` where its first and third arguments are these,
/// answering `errno`.
fn refusal(
    syscall: &str,
    first_argument: Option<i32>,
    third_argument: Option<i32>,
    errno: i32,
) -> ResolvedSyscallRefusal {
    let word = |value: i32| u32::try_from(value).expect("a family or a protocol fits a u32");
    ResolvedSyscallRefusal {
        syscall: syscall.to_string(),
        first_argument: first_argument.map(word),
        second_argument: None,
        third_argument: third_argument.map(word),
        errno: u16::try_from(errno).expect("an errno fits a u16"),
    }
}

/// What the network filter refuses past a network namespace, the
/// sockets out of a filter's sight aside: a vsock socket, a pair, and the
/// requests that give a vhost-vsock device its guest's context id and
/// start its queues, `VHOST_VSOCK_SET_GUEST_CID` and
/// `VHOST_VSOCK_SET_RUNNING`.
fn vsock() -> Vec<ResolvedSyscallRefusal> {
    let mut refusals = ["socket", "socketpair"]
        .map(|syscall| refusal(syscall, Some(libc::AF_VSOCK), None, libc::EAFNOSUPPORT))
        .to_vec();
    for request in [0x4008_AF60, 0x4004_AF61] {
        refusals.push(ResolvedSyscallRefusal {
            second_argument: Some(request),
            ..refusal("ioctl", None, None, libc::ENOTTY)
        });
    }
    refusals
}

/// What the network filter refuses past the network rights, the sockets
/// out of a filter's sight aside: SMC by its family and by its protocol,
/// and Multipath TCP, created by `socket` and by `socketpair`, and an
/// upper-layer protocol attached to a TCP socket, which `socketcall` sets
/// out of sight where the host's kernel family has the call.
#[cfg(feature = "hardening")]
fn past_the_network_rights() -> Vec<ResolvedSyscallRefusal> {
    const AF_SMC: i32 = 43;
    const IPPROTO_SMC: i32 = 256;
    const SOL_TCP: u32 = 6;
    const TCP_ULP: i32 = 31;
    let mut refusals = Vec::new();
    for syscall in ["socket", "socketpair"] {
        refusals.push(refusal(syscall, Some(AF_SMC), None, libc::EAFNOSUPPORT));
        for family in [libc::AF_INET, libc::AF_INET6] {
            for protocol in [libc::IPPROTO_MPTCP, IPPROTO_SMC] {
                refusals.push(refusal(
                    syscall,
                    Some(family),
                    Some(protocol),
                    libc::EPROTONOSUPPORT,
                ));
            }
        }
    }
    refusals.push(ResolvedSyscallRefusal {
        second_argument: Some(SOL_TCP),
        ..refusal("setsockopt", None, Some(TCP_ULP), libc::ENOPROTOOPT)
    });
    if cfg!(any(target_arch = "x86_64", target_arch = "x86")) {
        // SYS_SETSOCKOPT, the call number socketcall sets an option under.
        refusals.push(refusal("socketcall", Some(14), None, libc::ENOPROTOOPT));
    }
    refusals
}

/// The sockets out of a filter's sight, which every form of the network
/// filter refuses.
fn out_of_sight() -> Vec<ResolvedSyscallRefusal> {
    let mut refusals = vec![refusal("io_uring_setup", None, None, libc::ENOSYS)];
    if cfg!(any(target_arch = "x86_64", target_arch = "x86")) {
        // SYS_SOCKET, the call number socketcall creates a socket under.
        refusals.push(refusal("socketcall", Some(1), None, libc::EAFNOSUPPORT));
    }
    refusals
}

/// The network filter reaches the record under every network, refusal by
/// refusal, and is absent where vsock is allowed.
#[test]
fn the_network_filter_reaches_the_record_where_the_launch_installs_it() {
    let record = |network: Network, allow: bool| {
        Cage::builder()
            .rootfs("/tmp")
            .command("/bin/sh")
            .network(network)
            .allow_vsock(allow)
            .build()
            .expect("a valid sandbox configuration")
            .resolved_inputs()
    };
    let expected = [vsock(), out_of_sight()].concat();
    for network in [Network::Isolated, Network::Host, Network::None] {
        let filter = record(network, false)
            .network_filter
            .unwrap_or_else(|| panic!("{network:?} records no network filter"));
        assert_eq!(filter.refusals, expected, "{network:?}");

        let allowed = record(network, true);
        assert_eq!(allowed.network_filter, None, "{network:?}");
        let rendered = toml::to_string(&allowed).expect("the record serializes");
        assert!(!rendered.contains("network-filter"), "{rendered}");
    }
}

/// A network grant has the filter refuse the sockets the grant does not
/// govern, under every network, beside vsock unless it is allowed.
#[cfg(feature = "hardening")]
#[test]
fn a_network_grant_reaches_the_record_as_the_network_filter_it_adds_to() {
    let record = |network: Network, allow: bool| {
        Cage::builder()
            .rootfs("/tmp")
            .command("/bin/sh")
            .network(network)
            .allow_vsock(allow)
            .landlock_net(crate::NetAccess::CONNECT, 443)
            .build()
            .expect("a valid sandbox configuration")
            .resolved_inputs()
            .network_filter
            .unwrap_or_else(|| panic!("{network:?} records no network filter"))
            .refusals
    };
    let refused = [vsock(), past_the_network_rights(), out_of_sight()].concat();
    let allowed = [past_the_network_rights(), out_of_sight()].concat();
    // A host-network grant the kernel cannot enforce is refused at build.
    let enforced = crate::host::landlock_enforces_net(crate::NetAccess::CONNECT);
    for network in [Network::Isolated, Network::None, Network::Host] {
        if network == Network::Host && !enforced {
            continue;
        }
        assert_eq!(record(network, false), refused, "{network:?}");
        assert_eq!(record(network, true), allowed, "{network:?}");
    }
}

/// A restriction installs the network filter unless vsock is allowed, and
/// where a network grant applies, and its record says so.
#[cfg(feature = "hardening")]
#[test]
fn a_restriction_records_the_network_filter_it_installs() {
    let record = |builder: crate::RestrictionBuilder| {
        builder
            .command("/bin/true")
            .build()
            .expect("a valid restriction")
            .resolved_inputs()
            .network_filter
            .map(|filter| filter.refusals)
    };
    let curated = || {
        crate::Restriction::builder()
            .seccomp(crate::SeccompPolicy::Rules(crate::SeccompRules::curated()))
    };
    assert_eq!(record(curated()), Some([vsock(), out_of_sight()].concat()));
    assert_eq!(record(curated().allow_vsock(true)), None);
    // A restriction's network grant the kernel cannot enforce is refused
    // at build.
    if crate::host::landlock_enforces_net(crate::NetAccess::CONNECT) {
        let granted = || crate::Restriction::builder().landlock_net(crate::NetAccess::CONNECT, 443);
        assert_eq!(
            record(granted()),
            Some([vsock(), past_the_network_rights(), out_of_sight()].concat())
        );
        assert_eq!(
            record(granted().allow_vsock(true)),
            Some([past_the_network_rights(), out_of_sight()].concat())
        );
    }
}

/// The process filter reaches the record wherever the signal scope holds a
/// command sharing the PID namespace of processes outside the sandbox, and
/// nowhere else: not behind a PID namespace of the sandbox's own, and not
/// with the scope off.
#[cfg(feature = "hardening")]
#[test]
fn the_process_filter_reaches_the_record_where_the_signal_scope_needs_it() {
    use crate::LandlockScope;

    let refusals = || {
        let pid_first = |syscall: &str| ResolvedProcessRefusal {
            syscall: syscall.to_string(),
            process_argument: 0,
            one_process: None,
            errno: 1,
        };
        let named_by = |syscall: &str, one_process: u32| ResolvedProcessRefusal {
            syscall: syscall.to_string(),
            process_argument: 1,
            one_process: Some(one_process),
            errno: 1,
        };
        vec![
            pid_first("prlimit64"),
            pid_first("sched_setaffinity"),
            pid_first("sched_setscheduler"),
            pid_first("sched_setparam"),
            pid_first("sched_setattr"),
            // PRIO_PROCESS and IOPRIO_WHO_PROCESS.
            named_by("setpriority", 0),
            named_by("ioprio_set", 1),
        ]
    };
    let cage = |pid_namespace: bool, scopes: &[LandlockScope]| {
        Cage::builder()
            .rootfs("/tmp")
            .command("/bin/sh")
            .pid_namespace(pid_namespace)
            .landlock_scope(scopes.iter().copied())
            .build()
            .map(|cage| cage.resolved_inputs().process_filter)
    };
    let restriction = |scopes: Option<&[LandlockScope]>| {
        let builder = crate::Restriction::builder()
            .command("/bin/true")
            .seccomp(crate::SeccompPolicy::Rules(crate::SeccompRules::curated()));
        let builder = match scopes {
            Some(scopes) => builder.landlock_scope(scopes.iter().copied()),
            None => builder,
        };
        builder
            .build()
            .expect("a valid restriction")
            .resolved_inputs()
            .process_filter
    };
    let signal = [LandlockScope::Signal];
    // Behind a PID namespace, or with the scope off, there is nothing to
    // complete.
    assert_eq!(cage(true, &signal).expect("a valid sandbox"), None);
    assert_eq!(cage(false, &[]).expect("a valid sandbox"), None);
    assert_eq!(restriction(Some(&[])), None);
    // A kernel without scopes refuses one that a restriction names.
    if crate::host::landlock_enforces_scope(LandlockScope::AbstractUnixSocket) {
        assert_eq!(
            restriction(Some(&[LandlockScope::AbstractUnixSocket])),
            None
        );
    }
    // A kernel without scopes drops a restriction's default ones and
    // refuses a sandbox's that no namespace bounds.
    let enforced = crate::host::landlock_enforces_scope(LandlockScope::Signal);
    let expected = enforced.then(|| ResolvedProcessFilter {
        refusals: refusals(),
    });
    assert_eq!(restriction(None), expected);
    match cage(false, &signal) {
        Ok(filter) => assert_eq!(filter, expected),
        Err(err) => assert!(!enforced, "{err}"),
    }
}

/// The mount filter reaches the record wherever the sandbox's mounts rest on a
/// name, unless the caller turned it off, and nowhere else; a further command's
/// plan, which holds none of the mounts, carries it too.
#[test]
fn the_mount_filter_reaches_the_record_where_a_mount_rests_on_a_name() {
    let tree = Scratch::new("resolved-mount-filter");
    std::fs::write(tree.join("held"), "held").expect("the held file is written");
    let cage = |configure: fn(CageBuilder) -> CageBuilder| {
        configure(
            Cage::builder()
                .rootfs("/tmp")
                .bind(&*tree, "/work")
                .command("/bin/sh"),
        )
        .build()
        .expect("a valid sandbox")
    };
    assert_eq!(cage(|builder| builder).resolved_inputs().mount_filter, None);
    let off = cage(|builder| builder.read_only("/work/held").mount_filter(false));
    assert_eq!(off.resolved_inputs().mount_filter, None);

    let held = cage(|builder| builder.read_only("/work/held"));
    let filter = held
        .resolved_inputs()
        .mount_filter
        .expect("the filter is recorded");
    let refusal = |syscall: &str| {
        filter
            .refusals
            .iter()
            .find(|refusal| refusal.syscall == syscall)
            .unwrap_or_else(|| panic!("{syscall} is refused: {filter:?}"))
    };
    for syscall in [
        "mount",
        "umount2",
        "pivot_root",
        "move_mount",
        "open_tree",
        "open_tree_attr",
        "fsmount",
        "mount_setattr",
    ] {
        let refusal = refusal(syscall);
        assert_eq!((refusal.errno, refusal.permitted), (1, None), "{syscall}");
    }
    // ENOSYS, so that the C library falls back to clone.
    assert_eq!(
        (refusal("clone3").errno, refusal("clone3").permitted),
        (38, None)
    );
    for (syscall, argument, none) in [
        ("clone", 0, true),
        ("unshare", 0, true),
        ("setns", 1, false),
    ] {
        let permitted = refusal(syscall).permitted.expect("it runs with some flags");
        assert_eq!(
            (permitted.argument, permitted.none),
            (argument, none),
            "{syscall}"
        );
        // CLONE_NEWNS is not among them, and CLONE_NEWUSER is.
        assert_eq!(permitted.flags & 0x0002_0000, 0, "{syscall}");
        assert_ne!(permitted.flags & 0x1000_0000, 0, "{syscall}");
    }
    let further = crate::Exec::new("/bin/true")
        .plan(held.plan())
        .expect("a further command's plan");
    assert!(further.ops.is_empty() && further.mount_filter);
}

/// A sandbox no writable mount of which runs a program records the memfd filter
/// and the mount filter, and `noexec` at every mount the command can write; a
/// further command's plan carries both filters.
#[test]
fn a_sandbox_whose_writable_mounts_run_nothing_records_what_holds_them() {
    let tree = Scratch::new("resolved-noexec-writable");
    let cage = |noexec: bool| {
        Cage::builder()
            .empty_rootfs()
            .noexec_writable(noexec)
            .bind(&*tree, "/work")
            .bind_ro("/usr", "/usr")
            .command("/usr/bin/true")
            .build()
            .expect("a valid sandbox")
    };
    // MS_NOEXEC, which `/dev` and `/dev/pts` have without the setting.
    let noexec = |cage: &Cage| -> Vec<(PathBuf, bool)> {
        cage.resolved_inputs()
            .mounts
            .iter()
            .filter_map(|mount| match mount {
                ResolvedMount::Tmpfs { target, flags, .. } => {
                    Some((target.clone(), flags & 0x8 != 0))
                }
                ResolvedMount::Bind { target, noexec, .. } if !target.starts_with("/dev") => {
                    Some((target.clone(), *noexec))
                }
                _ => None,
            })
            .collect()
    };
    let expected = |on: bool| {
        [
            ("/dev", true),
            ("/dev/shm", on),
            ("/tmp", on),
            ("/work", on),
            ("/usr", false),
        ]
        .map(|(target, noexec)| (PathBuf::from(target), noexec))
    };
    let open = cage(false);
    assert_eq!(noexec(&open), expected(false));
    let record = open.resolved_inputs();
    assert_eq!((record.memfd_filter, record.mount_filter), (None, None));

    let held = cage(true);
    assert_eq!(noexec(&held), expected(true));
    let record = held.resolved_inputs();
    assert!(record.mount_filter.is_some());
    assert_eq!(
        record
            .memfd_filter
            .expect("the filter is recorded")
            .refusals,
        [ResolvedMemfdRefusal {
            syscall: "memfd_create".to_string(),
            argument: 1,
            required: 8,
            errno: 13,
        }]
    );
    let further = crate::Exec::new("/usr/bin/true")
        .plan(held.plan())
        .expect("a further command's plan");
    assert!(further.mount_filter && further.noexec_writable);
}

/// A run-as identity reaches the record with the no-new-privileges flag the
/// launch sets alongside it, so two builds that differ only in the id they
/// run as record differently.
#[test]
fn a_run_as_identity_reaches_the_record_with_its_no_new_privileges() {
    let extent = crate::IdRange {
        inside: 0,
        outside: 100000,
        count: 65536,
    };
    let ranges = crate::ResolvedMap::new(vec![extent], vec![extent]);
    let record = |run_as: Option<crate::Identity>| {
        let builder = Cage::builder()
            .rootfs("/tmp")
            .command("/bin/sh")
            .identity_map(crate::IdentityMap::Subordinate)
            .id_mapper(crate::idmap::testing::Scripted::resolving(ranges.clone()));
        let builder = match run_as {
            Some(identity) => builder.run_as(identity),
            None => builder,
        };
        builder
            .build()
            .expect("a valid sandbox configuration")
            .resolved_inputs()
    };

    let unset = record(None);
    assert_eq!(unset.run_as, None);
    assert_eq!(unset.no_new_privileges, crate::idmap::no_new_privs());

    let root = record(Some(crate::Identity::new(0, 0)));
    let builder = record(Some(crate::Identity::new(1000, 1000).groups([1000, 27])));
    assert_eq!(unset.identity, builder.identity, "the map is the same");
    assert_ne!(root, builder, "the identity the build ran as is not");
    assert_eq!(
        builder.run_as,
        Some(crate::Identity::new(1000, 1000).groups([1000, 27])),
    );
    assert!(root.no_new_privileges && builder.no_new_privileges);

    let rendered = toml::to_string(&builder).expect("the record serializes");
    assert!(
        rendered.contains("no-new-privileges = true\n"),
        "{rendered}"
    );
    assert!(
        rendered.contains("[run-as]\nuid = 1000\ngid = 1000\ngroups = [1000, 27]\n"),
        "{rendered}"
    );
}

/// A presented identity reaches the record as the ids the command sees, the
/// caller's own resolved for `own`, and sets no-new-privileges. The map
/// itself is still the single-identity one.
#[test]
fn a_presented_identity_reaches_the_record_with_its_no_new_privileges() {
    let record = |presented: crate::PresentedIdentity| {
        Cage::builder()
            .rootfs("/tmp")
            .command("/bin/sh")
            .present_as(presented)
            .build()
            .expect("a valid sandbox configuration")
            .resolved_inputs()
    };

    let ids = record(crate::PresentedIdentity::Ids {
        uid: 1000,
        gid: 100,
    });
    assert_eq!(ids.identity, ResolvedIdentity::Single);
    assert_eq!(ids.present_as, Some(Identity::new(1000, 100)));
    assert_eq!(ids.run_as, None);
    assert!(ids.no_new_privileges);

    let own = record(crate::PresentedIdentity::Own);
    assert_eq!(
        own.present_as,
        Some(Identity::new(
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
        )),
    );

    let rendered = toml::to_string(&ids).expect("the record serializes");
    assert!(
        rendered.contains("[present-as]\nuid = 1000\ngid = 100\n"),
        "{rendered}"
    );
}

/// Any hardening control sets the no-new-privileges flag, which the record
/// states rather than leaving it to be inferred from the controls.
#[cfg(feature = "hardening")]
#[test]
fn a_hardening_control_records_its_no_new_privileges() {
    let inputs = Cage::builder()
        .rootfs("/tmp")
        .command("/bin/sh")
        .seccomp(crate::SeccompPolicy::Rules(crate::SeccompRules::curated()))
        .build()
        .expect("a valid sandbox configuration")
        .resolved_inputs();
    assert!(inputs.no_new_privileges);
    assert_eq!(inputs.run_as, None);
}

/// A hardening posture reaches the record: the grants by path and port, and
/// the seccomp filter by the one property that distinguishes two policies
/// without dumping thousands of instructions into a provenance document.
#[cfg(feature = "hardening")]
#[test]
fn a_hardening_posture_records_its_grants_and_its_filter_size() {
    use crate::{FsAccess, NetAccess, SeccompPolicy, SeccompRules};

    let cage = Cage::builder()
        .rootfs("/tmp")
        .command("/bin/sh")
        .managed_mounts(false)
        // The procfs the nested user namespace's identity map is
        // established through, which an opted-out profile declares itself.
        .bind("/proc", "/proc")
        .landlock_fs(FsAccess::READ, "/usr")
        .landlock_net(NetAccess::CONNECT, 443)
        .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
        .build()
        .expect("a valid sandbox configuration");
    let crate::ResolvedHardening::Applied {
        landlock_fs,
        landlock_net,
        seccomp_instructions,
        ..
    } = cage.resolved_inputs().hardening
    else {
        panic!("a build with the feature reports an applied posture");
    };

    assert_eq!(landlock_fs.len(), 1);
    assert_eq!(landlock_fs[0].path, std::path::Path::new("/usr"));
    assert_ne!(landlock_fs[0].access, 0, "the granted rights are recorded");
    assert_eq!(landlock_net.len(), 1);
    assert_eq!(landlock_net[0].port, 443);
    assert!(
        seccomp_instructions.is_some_and(|count| count > 0),
        "the curated policy compiles to a program: {seccomp_instructions:?}",
    );
}

/// The Landlock ABI is recorded beside a posture that asks for Landlock,
/// since the command stage masks the recorded requests to it, and not
/// beside one that asks nothing of Landlock, where it changes nothing.
#[cfg(feature = "hardening")]
#[test]
fn a_landlock_posture_records_the_abi_its_requests_are_masked_to() {
    let abi_of = |builder: crate::CageBuilder| {
        let cage = builder
            .rootfs("/tmp")
            .command("/bin/sh")
            .build()
            .expect("a valid sandbox configuration");
        let crate::ResolvedHardening::Applied { landlock_abi, .. } =
            cage.resolved_inputs().hardening
        else {
            panic!("a build with the feature reports an applied posture");
        };
        landlock_abi
    };
    let host = crate::host::landlock_abi();
    assert_eq!(
        abi_of(Cage::builder().landlock_fs(crate::FsAccess::READ, "/usr")),
        host,
    );
    assert_eq!(
        abi_of(Cage::builder().landlock_scope([crate::LandlockScope::Signal])),
        host,
    );
    assert_eq!(
        abi_of(
            Cage::builder().seccomp(crate::SeccompPolicy::Rules(crate::SeccompRules::curated()))
        ),
        None,
        "a posture without Landlock records no ABI",
    );
}

/// The UTS hostname and the PID namespace change what a build sees, so
/// both reach the record, the host's own name included where none is set.
#[test]
fn the_hostname_and_the_pid_namespace_reach_the_record() {
    let built = |builder: crate::CageBuilder| {
        builder
            .rootfs("/tmp")
            .command("/bin/sh")
            .build()
            .expect("a valid sandbox configuration")
            .resolved_inputs()
    };
    let named = built(Cage::builder().hostname("builder").pid_namespace(false));
    assert_eq!(named.hostname, "builder");
    assert!(!named.pid_namespace);

    let inherited = built(Cage::builder());
    let host = rustix::system::uname();
    assert_eq!(
        std::os::unix::ffi::OsStrExt::as_bytes(inherited.hostname.as_os_str()),
        host.nodename().to_bytes(),
        "an unset hostname is the host's",
    );
    assert!(inherited.pid_namespace);
}

/// A sandbox that hardens nothing still reports the layer as available.
///
/// The distinction the always-present field exists for: this is a build
/// that could have hardened and did not, which is not the same fact as a
/// build that could not.
#[cfg(feature = "hardening")]
#[test]
fn a_sandbox_that_hardens_nothing_is_not_a_build_that_cannot() {
    let inputs = Cage::builder()
        .rootfs("/tmp")
        .command("/bin/sh")
        .managed_mounts(false)
        // The procfs the nested user namespace's identity map is
        // established through, which an opted-out profile declares itself.
        .bind("/proc", "/proc")
        .build()
        .expect("a valid sandbox configuration")
        .resolved_inputs();
    assert!(
        matches!(inputs.hardening, crate::ResolvedHardening::Applied { .. }),
        "{:?}",
        inputs.hardening,
    );
}

/// Without the feature the record says so, rather than saying nothing.
#[cfg(not(feature = "hardening"))]
#[test]
fn a_build_without_the_hardening_layer_records_that_it_has_none() {
    let inputs = Cage::builder()
        .rootfs("/tmp")
        .command("/bin/sh")
        .managed_mounts(false)
        // The procfs the nested user namespace's identity map is
        // established through, which an opted-out profile declares itself.
        .bind("/proc", "/proc")
        .build()
        .expect("a valid sandbox configuration")
        .resolved_inputs();
    assert_eq!(inputs.hardening, crate::ResolvedHardening::Unavailable);
}

#[test]
fn the_managed_profile_records_its_symlinks() {
    // The five /dev symlinks are the part of the default profile no other
    // accessor can report, and the reason `get_mount_dev()` alone does not
    // tell a consumer what `/dev` will contain.
    let inputs = Cage::builder()
        .rootfs("/tmp")
        .command("/bin/sh")
        .build()
        .expect("a valid sandbox configuration")
        .resolved_inputs();
    let rendered = toml::to_string(&inputs).expect("the record serializes");
    for link in ["stdin", "stdout", "stderr", "fd", "ptmx"] {
        assert!(
            rendered.contains(&format!("path = \"/dev/{link}\"")),
            "missing /dev/{link} in:\n{rendered}",
        );
    }
}
