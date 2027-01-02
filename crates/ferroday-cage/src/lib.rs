//! Run a command inside an unprivileged Linux sandbox.
//!
//! ferroday-cage stands up a sandbox — a set of Linux namespaces and mounts —
//! and executes a command in it as the calling user mapped to root inside.
//! The command sees a root filesystem the caller provides, runs in an
//! isolated process space, and receives a clean, reproducible environment.
//!
//! The isolation is established by talking to the kernel directly, as an
//! ordinary unprivileged user, and the default build is self-contained: pure
//! Rust throughout, resting on the kernel alone. One opt-in feature reaches
//! beyond it — `subid` delegates uid/gid range maps to the shadow suite's
//! privileged `newuidmap`/`newgidmap` helpers, the standard subordinate-id
//! mechanism every rootless container runtime uses. `unsafe` is confined to
//! the kernel-facing core — the launch mechanism, the tap-device layer of the
//! optional native network stack, and the signal handling of the terminal
//! relay — and every consumer of the crate is safe Rust.
//!
//! # Example
//!
//! A sandbox is configured with a builder, validated by
//! [`build`](CageBuilder::build), and launched with [`run`](Cage::run):
//!
//! ```no_run
//! use ferroday_cage::Cage;
//!
//! # fn main() -> ferroday_cage::Result<()> {
//! let status = Cage::builder()
//!     .rootfs("/srv/rootfs/alpine")
//!     .command("/bin/sh")
//!     .args(["-c", "echo hello from the cage"])
//!     .build()?
//!     .run()?;
//! assert!(status.success());
//! # Ok(())
//! # }
//! ```
//!
//! # The sandbox
//!
//! A launch creates new user, mount, UTS, IPC, and cgroup namespaces, and by
//! default PID and network namespaces too. It maps the calling user to root
//! inside, assembles the mount profile over the configured root filesystem,
//! and pivots into it. With the default PID namespace it executes the command as PID 2
//! under a minimal init that collects orphaned descendants and tears the
//! namespace down when the command exits.
//!
//! By default the command sees the rootfs at `/` with a fresh `/proc`, a
//! minimal `/dev`, and a tmpfs `/tmp` assembled over it, plus any bind
//! mounts the caller configures; it runs in an isolated network namespace
//! whose only interface is loopback, keeps the host's hostname, starts in
//! `/` with inherited standard streams, default signal dispositions, an
//! empty signal mask, a descriptor table holding only its standard
//! streams, and a deterministic base environment (`PATH` and `HOME`) plus
//! the caller's variables. Every part of that profile is a builder call
//! away: mounts can be dropped, the host network shared, the hostname set,
//! the working directory, environment, and stream dispositions chosen, and
//! unmodeled mounts expressed through the [`RawMount`] escape hatch. One
//! property is not configurable: the command starts with a session keyring
//! of its own, so it possesses none of the keys the caller's session holds.
//! Where the kernel refuses the launch that keyring, the command can make no
//! key syscall at all.
//!
//! The isolation bounds what the command can reach, not what it can learn. Its
//! own mount table — `/proc/self/mountinfo` — names the host path of the rootfs
//! and of every bind source, so a command can read the calling user's name and
//! the layout of the build that started it. That is what a bind-mount-based
//! sandbox exposes; the guide's [what the sandbox does not
//! hide](https://gregordinary.github.io/ferroday-cage/how-the-sandbox-is-built.html#what-the-sandbox-does-not-hide)
//! sets out the whole of it.
//!
//! [`run`](Cage::run) returns the command's [`ExitStatus`] whenever the
//! command was executed — a non-zero exit is data, not an error. [`Error`]
//! is reserved for the library failing, and a setup failure inside the
//! sandbox names the exact step and the mount it concerned, with the OS error
//! as its [`source`](std::error::Error::source), rather than surfacing an
//! opaque exit. An error's own message does not repeat its cause, and
//! [`ErrorChain`] renders the two together on one line.
//!
//! # Streaming and the handle
//!
//! [`run_with`](Cage::run_with) streams the command's output to a
//! caller-supplied [`Observer`] as it is produced, which also receives the
//! library's own launch [`Progress`] milestones. [`spawn`](Cage::spawn)
//! and [`spawn_with`](Cage::spawn_with) return a [`Running`] handle that
//! waits with or without a deadline, requests graceful termination,
//! and kills the sandbox outright; a [`KillHandle`] does the latter two
//! from another thread. The library installs no signal handlers; the
//! defined behavior around caller signals and caller exit is documented
//! in the guide, with [`stop_with_caller`](CageBuilder::stop_with_caller)
//! tying the sandbox's lifetime to the caller's when asked.
//!
//! # Terminals
//!
//! [`spawn_terminal`](Cage::spawn_terminal) starts the command on a
//! pseudoterminal allocated for it and returns the caller's end as a [`Pty`]
//! beside the running handle. `isatty` is true on all three of the command's
//! standard streams, a full-screen program behaves, and a shell inside the
//! sandbox runs jobs of its own — against a terminal the caller does not
//! share, and reaching nothing of the caller's own. See [`Terminal`].
//!
//! [`relay`] drives an interactive session from the caller's own terminal:
//! [`Relay::run`](relay::Relay::run) is the byte loop, the signal discipline,
//! and raw mode with its restoration on every exit the process can observe.
//!
//! # Userspace networking
//!
//! The default network is an isolated namespace whose only interface is
//! loopback. To give the sandbox outbound connectivity while it keeps that
//! private namespace, a userspace network stack attaches at a seam:
//! [`spawn_pending`](Cage::spawn_pending) creates the sandbox but holds the
//! command before it runs and hands back a [`Pending`] whose
//! [`netns_pid`](Pending::netns_pid) names a process in the sandbox's
//! network namespace. The caller attaches a stack to that namespace, then
//! calls [`proceed`](Pending::proceed) to release the command — so the network
//! is up before the command's first instruction. A sandbox that needs one way
//! out rather than a network gets a listener on its loopback from
//! [`listen`](Pending::listen), and the caller accepts what the command
//! connects to there.
// The closing sentence names the netstack items when the feature provides
// them; without the feature the seam is all the library ships, and the text
// (with its intra-doc links) says so instead.
#![cfg_attr(
    not(feature = "netstack"),
    doc = "
An external stack (`pasta`, `slirp4netns`) is the caller's to run and
manage against that seam; the library ships the seam, not a stack.
"
)]
#![cfg_attr(
    feature = "netstack",
    doc = "
An external stack (`pasta`, `slirp4netns`) can attach there, and with
the `netstack` feature the library brings its own:
[`NetStack::attach`] creates a tap device inside the sandbox's
namespace and terminates the guest's TCP and UDP flows in the
caller's process, forwarding each over an ordinary host socket —
self-contained, unprivileged outbound connectivity, and inbound
connections to the ports the caller publishes.
"
)]
//!
//! # Profiles
//!
//! With the `serde` feature, [`CageBuilder`] serializes and deserializes
//! as the sandbox specification, so a profile — a sandbox described in a
//! TOML (or any serde-format) file — is a capability of any consumer.
//! Deserializing one into a `CageBuilder` trusts it as code-equivalent
//! configuration; a profile from an untrusted source is loaded through
//! `RestrictedProfile`, which forbids the operations that reach host
//! resources and the hardening that would widen the consumer's own. See the
//! [`CageBuilder`] "Trust" section.
//!
// The hardening and restriction-fallback sections describe feature-gated
// items, so their doc text (with its intra-doc links) is gated on the feature
// too: it appears in the canonical all-features build and is absent — links
// and all — when the feature is off, keeping a no-feature `cargo doc` clean.
#![cfg_attr(
    feature = "hardening",
    doc = "
# Hardening

With the `hardening` feature, the default rootless-convenience profile can
be tightened into a boundary against untrusted code. Opt-in Landlock
filesystem rules ([`landlock_fs`](CageBuilder::landlock_fs)) and TCP
port rules ([`landlock_net`](CageBuilder::landlock_net)), seccomp
syscall filters ([`seccomp`](CageBuilder::seccomp)), capability drops
([`drop_all_capabilities`](CageBuilder::drop_all_capabilities)), and a
fully denied network ([`Network::None`]) apply to the command and the
processes it starts. The restrictions are compiled at build time and
enforced in the command stage after the pivot, immediately before the
command executes.

# The restriction fallback

A host that disables unprivileged user namespaces cannot run the cage at
all; a launch there fails with [`Error::UsernsUnavailable`]. With the
`hardening` feature, [`Restriction`] is the degraded mode for such hosts:
it spawns a command directly on the host, confined by Landlock rules and
a seccomp filter. The command sees the host filesystem as far as the grants
allow, the host
network, and the host PID space, so a restriction is a weaker boundary
configured with host paths, sharing the cage's process model, streaming,
and handle. A caller that wants to degrade catches
[`Error::UsernsUnavailable`] from the cage and runs its separately
configured restriction.

"
)]
//! # Provisioning
//!
//! The [`provision`] module produces the rootfs a sandbox runs against:
//! a [`Provisioner`](provision::Provisioner) fills a staging directory
//! and [`ensure`](provision::ensure) publishes it atomically, so a rootfs
//! directory either does not exist or is complete.
#![cfg_attr(
    feature = "tarball",
    doc = "
With the `tarball` feature, [`Tarball`](provision::Tarball) provisions
from a tar archive (plain, gzip, xz, or zstd) with kernel-enforced
containment.
"
)]
#![cfg_attr(
    feature = "debian",
    doc = "
With the `debian` feature, [`Debian`](provision::debian::Debian)
bootstraps a Debian suite from the archive and configures it inside a
cage of its own.
"
)]
#![cfg_attr(
    feature = "alpine",
    doc = "
With the `alpine` feature, [`Alpine`](provision::alpine::Alpine)
bootstraps an Alpine or postmarketOS release from an apk repository,
running each package's scripts inside a sandbox of its own.
"
)]
#![cfg_attr(
    feature = "gentoo",
    doc = "
With the `gentoo` feature, [`Gentoo`](provision::gentoo::Gentoo)
bootstraps a root from a signed Gentoo stage3 and installs prebuilt
packages from a binary package host into it.
"
)]
//!
//! # Host requirements
//!
//! The sandbox requires Linux 5.6 or later with unprivileged user
//! namespaces enabled. Hosts commonly disable them; [`host`] probes for the
//! known blocking configurations, and a denied launch is reported as
//! [`Error::UsernsUnavailable`] with the identified cause rather than a raw
//! `EPERM`. A launch also installs a seccomp filter, which the host has to
//! allow.
// Gated as the section it refers to is: without `hardening` there is no
// restriction fallback above.
#![cfg_attr(
    feature = "hardening",
    doc = "On such hosts the restriction fallback above remains available: it needs \
           seccomp, and Landlock for any grant, but not user namespaces."
)]
//!
//! # Status
//!
//! The crate is under active development and the public API is not yet
//! stable.

/// The version of this library, as its manifest states it.
///
/// A containment defect lives here rather than in whatever binary linked the
/// crate, and a consumer versions independently of it, so a bug report needs
/// this number and cannot derive it from the tool's own. `fcage --version`
/// prints it beside its own for exactly that reason, and any other consumer can
/// do the same.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

mod cgroup;
mod command;
mod error;
mod exec;
mod explain;
mod failure;
mod file_capability;
mod glob;
// The guide's Rust blocks, compiled as doctests of this crate. Every feature is
// named because the guide documents the whole library, and the module is a
// test-time one either way: `doctest` collects the blocks, `test` runs the
// chapter-list guard beside them.
#[cfg(all(
    any(test, doctest),
    feature = "serde",
    feature = "tarball",
    feature = "debian",
    feature = "alpine",
    feature = "gentoo",
    feature = "hardening",
    feature = "netstack",
    feature = "subid",
))]
mod guide;
#[cfg(feature = "hardening")]
mod hardening;
pub mod host;
mod idmap;
pub mod limits;
mod lock;
mod mechanism;
#[cfg(feature = "netstack")]
mod netstack;

/// The library's readers of untrusted input, reached by the fuzz targets under
/// `fuzz/` and by nothing else: the module exists only where cargo-fuzz builds
/// with `--cfg fuzzing`, and in this crate's own test build, so no build a
/// consumer makes has it.
///
/// The test build runs every target over the files under `tests/fixtures`,
/// so an oracle's assertion is compiled and run on every change rather than
/// first meeting input in a fuzzing run.
#[cfg(any(test, fuzzing))]
#[doc(hidden)]
pub mod fuzzing {
    pub use crate::explain::fuzzing::explain_query;
    #[cfg(feature = "netstack")]
    pub use crate::netstack::fuzzing::{
        client_hello, destination_rule, dns_query, dns_stream, guest_frame, held_stream, http_head,
        quic_initial,
    };
    #[cfg(feature = "tarball")]
    pub use crate::provision::fuzzing::{decompress, tar_extraction};
    #[cfg(feature = "alpine")]
    pub use crate::provision::layer_fuzzing::{apk_installed, apk_metadata, apk_package};
    #[cfg(feature = "debian")]
    pub use crate::provision::layer_fuzzing::{deb, debian_indexes, dpkg_status};
    #[cfg(feature = "gentoo")]
    pub use crate::provision::layer_fuzzing::{gentoo_dependencies, gentoo_index, gpkg};
    #[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
    pub use crate::provision::layer_fuzzing::{http_response, stanza_document};
    #[cfg(feature = "serde")]
    pub use crate::spec::fuzzing::{ProfileFormat, restricted_profile};

    #[cfg(test)]
    mod tests {
        use std::path::{Path, PathBuf};

        /// A target the fuzz harness runs: its name there, and its reader.
        type Target = (&'static str, fn(&[u8]));

        /// The targets read from outside the archive layers, as this build's
        /// features provide them.
        const TARGETS: &[Target] = &[
            ("explain_query", super::explain_query),
            #[cfg(feature = "netstack")]
            ("dns_query", super::dns_query),
            #[cfg(feature = "netstack")]
            ("client_hello", super::client_hello),
            #[cfg(feature = "netstack")]
            ("http_head", super::http_head),
            #[cfg(feature = "netstack")]
            ("quic_initial", super::quic_initial),
            #[cfg(feature = "netstack")]
            ("held_stream", super::held_stream),
            #[cfg(feature = "netstack")]
            ("guest_frame", super::guest_frame),
            #[cfg(feature = "netstack")]
            ("dns_stream", super::dns_stream),
            #[cfg(feature = "netstack")]
            ("destination_rule", super::destination_rule),
            #[cfg(feature = "tarball")]
            ("decompress", super::decompress),
            #[cfg(feature = "tarball")]
            ("tar_extraction", super::tar_extraction),
            #[cfg(feature = "serde")]
            (
                "restricted_profile",
                super::restricted_profile::<crate::spec::fuzzing::Toml>,
            ),
        ];

        /// Every target the fuzz harness runs, as this build's features
        /// provide them: [`TARGETS`], and the archive layers' own.
        fn targets() -> Vec<Target> {
            [
                TARGETS,
                #[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
                crate::provision::layer_fuzzing::TARGETS,
            ]
            .concat()
        }

        /// Every file under `tests/fixtures`, in a stable order. Each is the
        /// format a suite reads it as, and to every other target it is input
        /// like any other.
        fn committed_fixtures() -> Vec<(PathBuf, Vec<u8>)> {
            let mut pending = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")];
            let mut files = Vec::new();
            while let Some(dir) = pending.pop() {
                for entry in std::fs::read_dir(&dir).expect("the fixtures are readable") {
                    let path = entry.expect("a fixture").path();
                    if path.is_dir() {
                        pending.push(path);
                    } else {
                        let bytes = std::fs::read(&path).expect("a fixture is readable");
                        files.push((path, bytes));
                    }
                }
            }
            files.sort();
            files
        }

        /// Each target over each fixture, whole and cut short at its first
        /// byte, its middle and its last, as a reader meets a truncated
        /// download: none may panic, and each oracle's assertions hold.
        #[test]
        fn every_target_holds_over_the_committed_fixtures() {
            let fixtures = committed_fixtures();
            assert!(!fixtures.is_empty(), "no committed fixtures were found");
            for (name, target) in targets() {
                for (path, bytes) in &fixtures {
                    let n = bytes.len();
                    for cut in [0, 1.min(n), n / 2, n.saturating_sub(1), n] {
                        let held = std::panic::catch_unwind(|| target(&bytes[..cut]));
                        assert!(held.is_ok(), "{name} over {} cut at {cut}", path.display());
                    }
                }
            }
        }

        /// What holds `fuzz/`, the harness, to this module, in the one build
        /// that has every target.
        #[cfg(all(
            feature = "netstack",
            feature = "tarball",
            feature = "debian",
            feature = "alpine",
            feature = "gentoo",
            feature = "serde"
        ))]
        mod harness {
            use std::path::Path;

            use super::targets;

            /// A file of the repository's as TOML.
            fn toml_of(path: &str) -> toml::Table {
                let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../..")
                    .join(path);
                let text = std::fs::read_to_string(&path).expect("the file is readable");
                text.parse().expect("the file is TOML")
            }

            /// The targets above are the ones `fuzz/Cargo.toml` declares, so a
            /// new one is run here too, and each directory of fixtures it
            /// starts one from is there.
            #[test]
            fn the_targets_run_here_are_the_harness_s() {
                let manifest = toml_of("fuzz/Cargo.toml");
                let mut declared: Vec<&str> = manifest["bin"]
                    .as_array()
                    .expect("a list of targets")
                    .iter()
                    .map(|bin| bin["name"].as_str().expect("a target's name"))
                    .collect();
                declared.sort_unstable();
                let mut run: Vec<&str> = targets().iter().map(|(name, _)| *name).collect();
                run.sort_unstable();
                assert_eq!(run, declared);

                let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
                let seeds = manifest["package"]["metadata"]["seeds"]
                    .as_table()
                    .expect("a table of seeds");
                for (target, directories) in seeds {
                    assert!(declared.contains(&target.as_str()), "{target} is no target");
                    for directory in directories.as_array().expect("a list of directories") {
                        let directory = directory.as_str().expect("a directory's name");
                        assert!(fixtures.join(directory).is_dir(), "{target}: {directory}");
                    }
                }
            }

            /// The harness has a lockfile of its own, and fuzzes the library
            /// over the versions the workspace's lockfile builds it with: every
            /// package the library reaches in the one is in the other.
            #[test]
            fn the_harness_builds_the_library_over_the_workspace_s_versions() {
                let packages = |path| match toml_of(path).remove("package") {
                    Some(toml::Value::Array(packages)) => packages,
                    other => panic!("{path} lists no packages: {other:?}"),
                };
                let named = |package: &toml::Value| {
                    let field = |key: &str| package[key].as_str().expect("a field").to_string();
                    (field("name"), field("version"))
                };
                let workspace: Vec<_> = packages("Cargo.lock").iter().map(named).collect();
                let harness = packages("fuzz/Cargo.lock");
                let mut pending = vec!["ferroday-cage".to_string()];
                let mut reached = Vec::new();
                while let Some(wanted) = pending.pop() {
                    // A dependency is written by its name, and by its version
                    // too where the lockfile holds several.
                    let mut words = wanted.split(' ');
                    let (name, version) = (words.next(), words.next());
                    for package in &harness {
                        let found = named(package);
                        let is_wanted = Some(&*found.0) == name
                            && version.is_none_or(|version| version == found.1);
                        if !is_wanted || reached.contains(&found) {
                            continue;
                        }
                        assert!(
                            workspace.contains(&found),
                            "fuzz/Cargo.lock has {} {}, and Cargo.lock has not",
                            found.0,
                            found.1,
                        );
                        reached.push(found);
                        let table = package.as_table().expect("a package");
                        let further = table.get("dependencies").and_then(toml::Value::as_array);
                        pending.extend(
                            further
                                .into_iter()
                                .flatten()
                                .filter_map(|dependency| dependency.as_str().map(str::to_owned)),
                        );
                    }
                }
                assert!(reached.len() > 10, "{reached:?}");
            }
        }
    }
}
mod number;
mod observer;
mod path;
mod placeholder;
mod poll;
pub mod provision;
#[cfg(any(feature = "netstack", feature = "hardening"))]
mod queue;
pub mod relay;
#[cfg(any(feature = "netstack", feature = "hardening"))]
mod reports;
mod resolved;
#[cfg(feature = "hardening")]
mod restrict;
mod roster;
mod running;
#[cfg(feature = "serde")]
mod serde_os;
mod serde_text;
mod spec;
mod status;
mod terminal;
mod wire;

pub use cgroup::{CgroupLimit, CgroupReach, CgroupRefusal, ParseCgroupLimitError};
pub use error::{ConfigError, Error, ListenRefusal, OverlayLayer, SetupStep};
pub use exec::Exec;
pub use explain::{
    AccessRefusal, Decision, DependsOn, Explanation, FileFacts, FileKind, FilterAnswer, Finding,
    LandingKind, LandlockDecision, LandlockState, Mechanism, MountDecision, ParsePathQueryError,
    ParseSyscallQueryError, PathAccess, PathLanding, PathQuery, Setting, SettingKind, Subject,
    SyscallDecision, SyscallQuery, Verdict,
};
#[cfg(feature = "netstack")]
pub use explain::{
    FlowDecision, FlowTo, NetworkReach, PortDecision, QuestionDecision, StackAnswer,
};
pub use failure::ErrorChain;
#[cfg(feature = "hardening")]
pub use hardening::{
    Capability, FsAccess, LandlockScope, NetAccess, ParseCapabilityError, ParseFsAccessError,
    ParseLandlockScopeError, ParseNetAccessError, ParseSeccompArgLenError, SeccompAction,
    SeccompArg, SeccompArgLen, SeccompCompare, SeccompCompareError, SeccompPolicy, SeccompReport,
    SeccompRules,
};
#[cfg(feature = "subid")]
pub use idmap::SubidMapper;
pub use idmap::{
    DirectMapper, IdMapError, IdMapper, IdRange, Identity, IdentityMap,
    ParsePresentedIdentityError, PresentedIdentity, ResolvedMap,
};
pub use limits::{Limit, ParseLimitError, ParseResourceError, Resource};
#[cfg(feature = "hardening")]
pub use mechanism::SockFilter;
#[cfg(feature = "netstack")]
pub use netstack::{
    DestinationQuery, DestinationRule, FlowAdmission, FlowRefusal, GuestSubnetV4, GuestSubnetV6,
    NetStack, NetStackBuilder, NetStackError, NetStackHandle, NetStackReport, NetStackRequest,
    NetStackRequests, ParseDestinationQueryError, ParseDestinationRuleError, ParseGuestSubnetError,
    RequestedDestination, Transport,
};
pub use observer::{Capped, Excerpt, Observer, Output, Progress};
#[cfg(any(feature = "netstack", feature = "hardening"))]
pub use reports::Reports;
pub use resolved::{
    ResolvedCgroup, ResolvedHardening, ResolvedIdentity, ResolvedInputs, ResolvedLandlockFs,
    ResolvedLandlockNet, ResolvedMemfdFilter, ResolvedMemfdRefusal, ResolvedMount,
    ResolvedMountFilter, ResolvedMountRefusal, ResolvedNetworkFilter, ResolvedPermittedFlags,
    ResolvedProcessFilter, ResolvedProcessRefusal, ResolvedRlimit, ResolvedRoot, ResolvedStdio,
    ResolvedStreams, ResolvedSyscallRefusal,
};
#[cfg(feature = "hardening")]
pub use restrict::{Restriction, RestrictionBuilder};
pub use running::{KillHandle, Pending, Running};
#[cfg(feature = "serde")]
pub use spec::RestrictedProfile;
pub use spec::{
    Bind, Cage, CageBuilder, Hide, HideMatching, Mount, Network, Overlay, OverlayMount, RawMount,
    ReadOnly, Stdio, Symlink,
};
pub use status::{ExitStatus, ResourceUsage};
pub use terminal::{Pty, Terminal};

/// Shorthand for a result whose error is [`Error`].
pub type Result<T> = std::result::Result<T, Error>;
