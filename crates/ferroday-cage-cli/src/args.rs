//! `fcage`'s command line: the table of every flag it takes, the help built
//! from it, and the parse that turns an argument list into an [`Invocation`],
//! with the parsers of each flag's value.
//!
//! [`FLAGS`] declares each flag once: its spelling, what it takes, the mode it
//! belongs to and what `--help` says of it. The parser, the help and the
//! suggestion of a flag's nearest spelling all read that one table.

mod flags;

pub(crate) use flags::Arity;

use std::ffi::{OsStr, OsString};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;
use std::time::Duration;

use ferroday_cage::provision::Protected;
use ferroday_cage::provision::debian::{Priority, Repository};
use ferroday_cage::{
    Capability, CgroupLimit, DestinationRule, ErrorChain, FsAccess, IdRange, Identity, IdentityMap,
    LandlockScope, Limit, Mount, NetAccess, Network, Overlay, PresentedIdentity, RawMount,
    Resource, SeccompArg, SeccompArgLen, SeccompCompare, SeccompPolicy, SeccompRules, Stdio,
};
use serde::Deserialize as _;

use crate::{
    DNS_PORT, Removal, client, forward, parse_apply_changes, parse_changes, parse_exec,
    parse_export, parse_gentoo_installed, parse_gentoo_keyring, parse_gentoo_packages,
    parse_gentoo_variants, parse_host_report, parse_removal,
};
use flags::{FLAGS, Flag, Mode, Section, Take};

/// What `--help` prints above the option sections.
const SYNOPSIS: &str = "\
Run a command inside an unprivileged Linux sandbox.

Usage: fcage [--rootfs DIR | --empty-rootfs | --overlay-lower DIR | --profile FILE | --restricted-profile FILE | --restrict] [OPTIONS] [--] [COMMAND [ARGS...]]
       fcage --remove-rootfs DIR [--identity-map M] [--keep-lock]
       fcage --remove-overlay-upper DIR [--identity-map M]
       fcage --export-rootfs DIR [--export-to FILE] [--identity-map M] [--clamp-mtime EPOCH]
       fcage --changes UPPER --overlay-lower DIR...
       fcage --apply-changes UPPER --overlay-lower DIR... --to DIR [--only PATH] [--protect PATH] [--protect-name NAME] [--no-protection] [--since EPOCH]
       fcage --exec SOCKET [--chdir DIR] [--setenv NAME VALUE]... [--path-lookup | --no-path-lookup] [--stdin MODE] [--timeout SECS] [--kill-after SECS] [--events PATH] [--] COMMAND [ARGS...]
       fcage --gentoo-variants ARCH [--gentoo-mirror URL] [--gentoo-mirror-fallback URL] [--gentoo-max-pointer-age DAYS]
       fcage --gentoo-packages ARCH --gentoo-binhost SUBARCH [--gentoo-mirror URL] [--gentoo-mirror-fallback URL]
       fcage --gentoo-installed ROOT
       fcage --gentoo-keyring-horizon
";

/// What `--help` prints below them.
///
/// Prose rather than entries, so it stays written out: it names flags in
/// sentences, and the fourteen counterpart toggles are documented here rather
/// than listed above. A test holds every name it uses to [`FLAGS`], which is
/// what stops it drifting from the vocabulary it describes.
const CLOSING: &str = "\
Each toggle has a counterpart to override a profile in the other direction:
--isolate-net, --pid-ns, --proc, --dev, --tmp, --resolv-conf,
--managed-mounts, --base-env, --no-stop-with-caller, --no-path-lookup,
--netstack-ipv4, --netstack-ipv6, --netstack-nameserver, and
--netstack-no-host-loopback.
A profile's [hardening] table composes with the hardening flags:
--landlock-ro, --landlock-rw, --landlock-unix, --landlock-bind, and
--landlock-connect add grants to it, while --landlock-scope,
--landlock-resolve-unix and --no-landlock-resolve-unix, --drop-caps,
--keep-caps, --seccomp-reports and --no-seccomp-reports, and the seccomp
flags that set a posture replace its scopes, unix-socket restriction,
capability posture, reports, or seccomp policy. Those
seccomp flags are mutually constrained: an allow side (--seccomp-allow,
--seccomp-allow-rule) cannot be mixed with a deny side (--seccomp-deny,
--seccomp-deny-rule), and --seccomp curated is a deny side the deny flags
extend. --seccomp-errno joins whichever policy stands, the flags' or else
the profile's, and with neither denies only what it names. --seccomp-relax
joins it the same way, and needs it to be the curated roster. A profile's
[netstack] table configures the stack --netstack attaches, and is unused
without it. --netstack-allow, --netstack-deny, --netstack-host-port, and
--netstack-publish add to its lists, and the other --netstack-* flags
replace its settings.

The command path is interpreted inside the sandbox (with --restrict, on the
host) and must be absolute, unless --path-lookup resolves a name with no
slash against the sandbox's PATH; a command given on the command line
replaces one named by the profile. The command runs with inherited standard
streams and a clean environment: PATH, HOME=/root where the command runs as
root in the sandbox, the host TERM when set, profile variables, and the
--setenv values. A command run as another identity (--run-as, --present-as)
gets no HOME, which fcage cannot know: a program that needs one reads its
passwd entry, or --setenv names it. With --restrict the base is PATH alone,
there being no sandbox root for HOME to name. --no-base-env drops the base,
and the host TERM with it, either way.

A standard stream that is a regular file or a block device is not handed
to the command. It gets a pipe instead, and fcage copies between the pipe
and the file, so the command cannot reopen the file through /proc/self/fd
with more access than the stream carried. The command cannot seek such a
stream or read its size. Input it does not read stays in the file for the
next reader, and a relayed standard input puts the command in a session
of its own, as --stdin null does. A pipe, a socket, or a character device
is handed over as it is, and any other kind of stream, such as a
directory, is refused.

Exit status: the command's own exit code, or 128 plus the signal number
when it is terminated by a signal, or 124 when --timeout expires. fcage
itself exits 125 when the sandbox cannot be built or launched, when a
standard stream is refused, or when a relayed stream could not be read or
delivered; 126 when the command exists but cannot be executed; 127 when
the command does not exist; 141 when a reader of fcage's own output or
diagnostics goes away before fcage is done; and 2 on usage errors.
";

/// A parsed command line.
pub(crate) enum Invocation {
    /// Launch a sandbox.
    Run(Box<Options>),
    /// Delete a provisioned rootfs or an overlay upper, under the identity map
    /// it was written under.
    Remove {
        dest: PathBuf,
        map: IdentityMap,
        /// What the tree at `dest` is, which decides what goes with it.
        removal: Removal,
    },
    /// Print the stage3 variants an architecture publishes.
    GentooVariants {
        architecture: String,
        /// The archive to read, or `None` for the library's default.
        ///
        /// Kept apart from the backstops, as a provisioning run keeps them, so
        /// that the two flags mean the same thing in both modes.
        mirror: Option<String>,
        fallbacks: Vec<String>,
        max_pointer_age: Option<Option<u64>>,
    },
    /// Print what the binhost publishes for an architecture.
    GentooPackages {
        architecture: String,
        /// The sub-architecture tree, which has no default: nothing signed
        /// enumerates them.
        binhost: String,
        mirror: Option<String>,
        fallbacks: Vec<String>,
    },
    /// Print what a Gentoo root already has installed, from its own database.
    GentooInstalled {
        root: PathBuf,
    },
    /// Print what each Gentoo release certificate the vendored keyring trusts
    /// can still be trusted to do, and until when.
    GentooKeyring,
    /// Print what this host offers a sandbox.
    HostReport {
        /// Whether the report is printed as JSON rather than TOML.
        json: bool,
    },
    /// Write a provisioned rootfs to a tar archive, under the identity map it
    /// was written under.
    Export {
        source: PathBuf,
        /// Where the archive goes; standard output when absent.
        dest: Option<PathBuf>,
        map: IdentityMap,
        /// The `SOURCE_DATE_EPOCH` ceiling that makes the archive
        /// byte-reproducible, when given.
        clamp_mtime: Option<i64>,
    },
    /// Print what a run wrote through an overlay.
    Changes {
        /// The overlay whose upper and lowers are read.
        overlay: Overlay,
        /// Whether the listing is printed as JSON rather than as text.
        json: bool,
    },
    /// Write what a run wrote through an overlay into a tree.
    ApplyChanges {
        overlay: Overlay,
        /// The tree written into.
        to: PathBuf,
        /// The protected paths: the library's defaults and the caller's, or
        /// the caller's alone.
        protected: Vec<Protected>,
        /// The paths whose changes are applied, with what lies beneath them;
        /// every change where empty.
        only: Vec<PathBuf>,
        /// The reference time, where one was given.
        since: Option<std::time::SystemTime>,
        /// Whether a symbolic link leading out of the tree is written rather
        /// than refused.
        links_leading_out: bool,
        /// Whether what the apply wrote or refused is printed as JSON rather
        /// than as text.
        json: bool,
    },
    /// Run a command in the sandbox a session holds.
    Exec {
        call: Box<client::Call>,
        /// `--events`: where the run says what it says, in place of standard
        /// error.
        events: Option<PathBuf>,
    },
    Help,
    Version,
}

/// Everything a `Run` invocation configures. Toggles are three-state:
/// `None` leaves the profile's (or library's) value in place.
pub(crate) struct Options {
    pub(crate) profile: Option<PathBuf>,
    /// Whether the profile is loaded under the restricted policy
    /// (`--restricted-profile`) rather than fully trusted (`--profile`).
    pub(crate) profile_restricted: bool,
    pub(crate) rootfs: Option<PathBuf>,
    /// `--empty-rootfs`.
    pub(crate) empty_rootfs: bool,
    pub(crate) host_rootfs: bool,
    /// The `--reveal` paths, in the order given.
    pub(crate) reveal: Vec<PathBuf>,
    pub(crate) provision_tar: Option<PathBuf>,
    pub(crate) provision_debian: Option<String>,
    pub(crate) debian_arch: Option<String>,
    pub(crate) debian_mirror: Option<String>,
    pub(crate) debian_components: Vec<String>,
    pub(crate) debian_include: Vec<String>,
    pub(crate) debian_exclude: Vec<String>,
    pub(crate) debian_plan: Option<PathBuf>,
    pub(crate) debian_pin: Option<PathBuf>,
    pub(crate) debian_extract_only: bool,
    pub(crate) debian_cache: Option<PathBuf>,
    pub(crate) debian_keyring: Option<PathBuf>,
    pub(crate) debian_mirror_fallback: Vec<String>,
    pub(crate) debian_snapshot_fallback: Vec<String>,
    pub(crate) debian_base_priority: Option<Priority>,
    pub(crate) debian_trust_unsigned: bool,
    pub(crate) debian_allow_stale_release: bool,
    pub(crate) debian_pre_configure_overlay: Option<PathBuf>,
    pub(crate) debian_source_date_epoch: Option<i64>,
    pub(crate) debian_identity_map: Option<IdentityMap>,
    pub(crate) debian_repositories: Vec<Repository>,
    pub(crate) provision_alpine: Option<String>,
    pub(crate) alpine_arch: Option<String>,
    pub(crate) alpine_mirror: Option<String>,
    pub(crate) alpine_components: Vec<String>,
    pub(crate) alpine_include: Vec<String>,
    pub(crate) alpine_exclude: Vec<String>,
    pub(crate) alpine_plan: Option<PathBuf>,
    pub(crate) alpine_pin: Option<PathBuf>,
    pub(crate) alpine_extract_only: bool,
    pub(crate) alpine_cache: Option<PathBuf>,
    pub(crate) alpine_keys: Option<AlpineKeys>,
    pub(crate) alpine_mirror_fallback: Vec<String>,
    pub(crate) alpine_pre_configure_overlay: Option<PathBuf>,
    pub(crate) alpine_identity_map: Option<IdentityMap>,
    pub(crate) alpine_source_date_epoch: Option<i64>,
    pub(crate) alpine_repositories: Vec<AlpineRepositorySpec>,
    pub(crate) provision_gentoo: Option<String>,
    pub(crate) gentoo_variant: Option<String>,
    pub(crate) gentoo_binhost: Option<String>,
    pub(crate) gentoo_install: Vec<String>,
    pub(crate) gentoo_prefer_use: Vec<String>,
    pub(crate) gentoo_plan: Option<PathBuf>,
    pub(crate) gentoo_build_id: Option<String>,
    pub(crate) gentoo_mirror: Option<String>,
    pub(crate) gentoo_mirror_fallback: Vec<String>,
    pub(crate) gentoo_cache: Option<PathBuf>,
    pub(crate) gentoo_max_pointer_age: Option<Option<u64>>,
    pub(crate) command_line: Vec<OsString>,
    pub(crate) path_lookup: Option<bool>,
    /// What the six mount flags spell, `--bind`, `--ro-bind`, `--raw-mount`,
    /// `--symlink`, `--hide` and `--read-only`, in one sequence, so they apply
    /// in the order they appear on the command line: the same
    /// declaration-order rule the library's `[[mount]]` array follows.
    pub(crate) mounts: Vec<Mount>,
    pub(crate) overlay_lowers: Vec<PathBuf>,
    pub(crate) overlay_upper: Option<PathBuf>,
    pub(crate) overlay_work: Option<PathBuf>,
    pub(crate) identity_map: Option<IdentityMap>,
    pub(crate) run_as: Option<Identity>,
    pub(crate) present_as: Option<PresentedIdentity>,
    pub(crate) rlimits: Vec<(Resource, Limit, Limit)>,
    pub(crate) cgroup_parent: Option<PathBuf>,
    pub(crate) cgroup_limits: Vec<CgroupLimit>,
    pub(crate) cgroup_required: Option<bool>,
    pub(crate) setenv: Vec<(OsString, OsString)>,
    pub(crate) hostname: Option<OsString>,
    pub(crate) chdir: Option<PathBuf>,
    pub(crate) stdin: Option<Stdio>,
    /// Whether to allocate a pseudoterminal for the sandbox and relay it.
    pub(crate) terminal: bool,
    pub(crate) timeout: Option<Duration>,
    pub(crate) kill_after: Duration,
    /// Whether `--kill-after` was given explicitly, to reject it without a
    /// `--timeout` to hang the grace period on.
    kill_after_given: bool,
    pub(crate) network: Option<Network>,
    pub(crate) pid_namespace: Option<bool>,
    pub(crate) mount_proc: Option<bool>,
    pub(crate) mount_dev: Option<bool>,
    pub(crate) mount_tmp: Option<bool>,
    pub(crate) resolv_conf: Option<bool>,
    pub(crate) nameservers: Vec<IpAddr>,
    pub(crate) managed_mounts: Option<bool>,
    pub(crate) base_env: Option<bool>,
    pub(crate) stop_with_caller: Option<bool>,
    /// The `--landlock-ro`, `--landlock-rw`, and `--landlock-unix` grants, in
    /// the order given.
    pub(crate) landlock: Vec<(PathBuf, FsAccess)>,
    pub(crate) landlock_net: Vec<(u16, NetAccess)>,
    pub(crate) landlock_scope: Option<Vec<LandlockScope>>,
    pub(crate) landlock_resolve_unix: Option<bool>,
    pub(crate) seccomp: Option<SeccompPolicy>,
    /// `--seccomp-reports` or `--no-seccomp-reports`, where given.
    pub(crate) seccomp_reports: Option<bool>,
    /// The seccomp flags as they were given, reconciled into
    /// [`seccomp`](Self::seccomp) once the whole command line has been read.
    ///
    /// The allow and deny sides, the curated roster among the latter, are
    /// mutually constrained, so they are gathered rather than applied: which of
    /// them is legal depends on what else was given, and the flag that decides
    /// can come last. They live here rather than beside the argument loop because a
    /// flag's own applier reaches exactly one value, and that value is this.
    seccomp_curated: bool,
    seccomp_allow: Vec<i64>,
    seccomp_deny: Vec<i64>,
    seccomp_allow_rules: Vec<(i64, Vec<SeccompArg>)>,
    seccomp_deny_rules: Vec<(i64, Vec<SeccompArg>)>,
    /// The `--seccomp-errno` answers, kept apart from [`seccomp`](Self::seccomp)
    /// until the launch: they join whichever policy stands, and with a profile
    /// that is not known until the profile is loaded.
    pub(crate) seccomp_errno: Vec<(i64, u16)>,
    /// The `--seccomp-relax` syscalls, kept apart for the reason
    /// [`seccomp_errno`](Self::seccomp_errno) is.
    pub(crate) seccomp_relax: Vec<i64>,
    pub(crate) caps: Option<CapsChoice>,
    pub(crate) restrict: bool,
    /// `--print-resolved`: print what the build resolves to rather than
    /// launching.
    pub(crate) print_resolved: bool,
    /// `--json`: print the resolved inputs as JSON rather than TOML.
    pub(crate) json: bool,
    /// `--events`: where the run says what it has to say, as events.
    pub(crate) events: Option<PathBuf>,
    /// `--serve`: the socket a session serves on, in place of a command.
    pub(crate) serve: Option<PathBuf>,
    /// `--serve-until-closed`: the input whose end ends the session.
    pub(crate) serve_until_closed: Option<PathBuf>,
    pub(crate) netstack: bool,
    pub(crate) netstack_cidr: Option<(Ipv4Addr, u8)>,
    pub(crate) netstack_cidr6: Option<(Ipv6Addr, u8)>,
    pub(crate) netstack_ipv4: Option<bool>,
    pub(crate) netstack_ipv6: Option<bool>,
    pub(crate) netstack_interface: Option<String>,
    pub(crate) netstack_mtu: Option<u16>,
    pub(crate) netstack_host_loopback: Option<bool>,
    pub(crate) netstack_nameserver: Option<bool>,
    pub(crate) netstack_upstream: Option<SocketAddr>,
    pub(crate) netstack_host_ports: Vec<u16>,
    pub(crate) netstack_publish: Vec<(SocketAddr, u16)>,
    pub(crate) netstack_allow: Vec<DestinationRule>,
    pub(crate) netstack_deny: Vec<DestinationRule>,
    pub(crate) netstack_log: bool,
    /// The `--forward-loopback` listeners, each with its target on the host.
    pub(crate) forwards: Vec<(SocketAddr, forward::Target)>,
}

/// The capability posture requested on the command line.
pub(crate) enum CapsChoice {
    /// Drop every capability.
    DropAll,
    /// Keep only these, dropping the rest.
    Keep(Vec<Capability>),
}

/// The help text, with its generated rosters filled in.
pub(crate) fn usage() -> String {
    /// The column an entry's description starts in, and the widest name that
    /// still shares a line with it.
    const DESCRIPTION: usize = 24;
    const NAME_ROOM: usize = DESCRIPTION - 2 - 1;

    let mut out = String::from(SYNOPSIS);
    for section in Section::ALL {
        let Some(heading) = section.heading() else {
            continue;
        };
        out.push('\n');
        out.push_str(heading);
        out.push_str(":\n");
        for flag in FLAGS.iter().filter(|flag| flag.section == *section) {
            let name = flag.spelled();
            let mut body = flag.help.iter();
            // A name too wide to leave room takes a line of its own, and the
            // description begins on the next.
            if name.len() <= NAME_ROOM
                && let Some(first) = body.next()
            {
                out.push_str(&format!(
                    "  {name:<width$}{first}\n",
                    width = DESCRIPTION - 2
                ));
            } else {
                out.push_str(&format!("  {name}\n"));
            }
            for line in body {
                out.push_str(&format!("{:DESCRIPTION$}{line}\n", ""));
            }
            if let Some(roster) = flag.roster {
                out.push_str(&wrapped(&roster()));
                out.push('\n');
            }
        }
    }
    out.push('\n');
    out.push_str(CLOSING);
    out
}

/// The usage error for an option the launch parser does not know, offering the
/// nearest flag the help documents when one is close.
///
/// The message may span two lines: the report, then the suggestion, which
/// [`main`] prints above its own `Try 'fcage --help'`. Nothing is offered when
/// nothing is close, so a string that resembles no flag is reported plainly
/// rather than answered with an arbitrary one.
///
/// [`main`]: crate::main
fn unrecognized_option(arg: &OsStr) -> String {
    let given = arg.to_string_lossy();
    // A `--flag=value` argument names its flag before the `=`; matching the
    // whole of it would weigh a value against a roster of flags and find
    // nothing near.
    let name = flag_name(&given);
    // A flag of another mode is not a misspelling. Suggesting it would offer
    // the spelling just refused; naming the mode that accepts it will not.
    if let Some(owner) = owning_mode_flag(name) {
        return format!(
            "unrecognized option {given}\n{name} is an option of {owner}, which is a mode of \
             its own.",
        );
    }
    // The candidates are the table itself, which the help is rendered from, so
    // the roster and the vocabulary are one list rather than two that have to
    // agree.
    let candidates: Vec<&str> = FLAGS
        .iter()
        .map(|flag| flag.long)
        .filter(|flag| owning_mode_flag(flag).is_none())
        .collect();
    match nearest_flag(name, &candidates) {
        Some(flag) => format!("unrecognized option {given}\nTry 'fcage {flag}'."),
        None => format!("unrecognized option {given}"),
    }
}

/// The flag an argument names: everything before a `=`, so the joined and
/// separated spellings of one option compare alike.
fn flag_name(arg: &str) -> &str {
    arg.split_once('=').map_or(arg, |(name, _)| name)
}

/// The mode flag that owns `flag`, when `flag` belongs to a mode of its own
/// rather than to a launch.
///
/// A flag of another mode is not a misspelling, so the suggester never offers
/// one; naming the flag that selects the owning mode is the useful answer.
fn owning_mode_flag(flag: &str) -> Option<&'static str> {
    let entry = FLAGS.iter().find(|entry| entry.long == flag)?;
    // A flag that *selects* its mode is not an option of another mode: it is
    // the mode, and typing it is how a caller asks for one. Only a flag that
    // belongs to a mode without selecting it -- `--export-to`, `--keep-lock`
    // -- is the case this answers.
    if entry.mode == Mode::Launch || entry.selects {
        return None;
    }
    FLAGS
        .iter()
        .find(|other| other.selects && other.mode == entry.mode)
        .map(|other| other.long)
}

/// The usage error for an argument a mode's parser does not accept.
///
/// A mode takes only its own options, so an unexpected one is usually a launch
/// flag given to the wrong invocation — reported as the conflict it is. A near
/// miss of one of the mode's own flags is a misspelling instead, and is answered
/// like any other: the launch parser's suggestion machinery, over this mode's
/// vocabulary.
pub(crate) fn mode_conflict(arg: &OsStr, mode: &str, vocabulary: &[&'static str]) -> String {
    let given = arg.to_string_lossy();
    match nearest_flag(flag_name(&given), vocabulary) {
        Some(flag) => format!("unrecognized option {given}\nTry 'fcage {flag}'."),
        None => format!("{given} cannot be used with {mode}"),
    }
}

/// The documented flag nearest `given`, or `None` when none is near enough to
/// be worth offering.
///
/// A candidate qualifies on a small edit distance or on a prefix relationship.
/// The prefix rule carries the cases the distance bound misses on a long name:
/// a flag typed short, and one typed with something appended. Ties break on the
/// flag's own spelling, so the suggestion for a given input never depends on
/// the order the help happens to list its options in.
fn nearest_flag<'a>(given: &str, flags: &[&'a str]) -> Option<&'a str> {
    /// Two edits is a transposition, a doubled letter, or a wrong one — the
    /// typos worth guessing at. Beyond it a suggestion is noise.
    const FURTHEST: usize = 2;

    // A run of dashes with nothing after it is every flag's prefix and names
    // none of them. The prefix rule below is about a flag typed short, and this
    // is not one typed at all: without this a mode parser meeting a bare `--`
    // answers it with whichever flag happens to sort first.
    if given.trim_start_matches('-').is_empty() {
        return None;
    }

    flags
        .iter()
        .filter_map(|flag| {
            let distance = edit_distance(given, flag);
            // An abbreviation of a flag outranks any small distance: `--net`
            // names `--netstack`, and answering it with the two-edit `--dev`
            // is worse than useless. A flag typed with something appended is
            // the weaker signal — `--seccomp-alow` extends `--seccomp` and
            // misspells `--seccomp-allow` — so it merely qualifies a
            // candidate, leaving the distance to choose.
            let abbreviates = flag.starts_with(given);
            let extends = given.starts_with(flag);
            (abbreviates || extends || distance <= FURTHEST).then_some((
                usize::from(!abbreviates),
                distance,
                *flag,
            ))
        })
        .min()
        .map(|(_, _, flag)| flag)
}

/// The Levenshtein distance between two strings: the fewest single-character
/// insertions, deletions, and substitutions that turn one into the other.
///
/// Two rows rather than the full matrix, since only the previous one is ever
/// read. Both inputs are short — a flag and something someone typed instead of
/// one — so this runs once, against a couple of hundred candidates, on a path
/// that is about to exit.
fn edit_distance(left: &str, right: &str) -> usize {
    let right: Vec<char> = right.chars().collect();
    // Row zero: turning an empty prefix of `left` into each prefix of `right`
    // costs one insertion per character.
    let mut previous: Vec<usize> = (0..=right.len()).collect();
    let mut current = vec![0; right.len() + 1];
    for (row, from) in left.chars().enumerate() {
        current[0] = row + 1;
        for (column, to) in right.iter().enumerate() {
            let substitute = previous[column] + usize::from(from != *to);
            let delete = previous[column + 1] + 1;
            let insert = current[column] + 1;
            current[column + 1] = substitute.min(delete).min(insert);
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous[right.len()]
}

/// Renders `items` as a comma-separated list, wrapped to the option-help
/// column and indented to it.
fn wrapped(items: &[&str]) -> String {
    /// The column option descriptions start in, and the width they wrap at.
    const INDENT: usize = 24;
    const WIDTH: usize = 78;

    let mut lines = vec![String::new()];
    for (position, item) in items.iter().enumerate() {
        let separator = if position + 1 == items.len() { "" } else { "," };
        let line = lines.last_mut().expect("the first line is always present");
        if !line.is_empty() && INDENT + line.len() + 1 + item.len() + separator.len() > WIDTH {
            lines.push(String::new());
        }
        let line = lines.last_mut().expect("a line was just ensured");
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(item);
        line.push_str(separator);
    }
    lines
        .iter()
        .map(|line| format!("{:INDENT$}{line}", ""))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The mode an invocation selects, and where the command begins.
///
/// A mode flag chooses the invocation, so it has to be found before the launch
/// vocabulary is parsed. What "before" means is the whole of this function: an
/// argument past the command belongs to the command, so a tool with an
/// `--export-rootfs` flag of its own must still be runnable inside a sandbox.
///
/// The command begins at `--`, or at the first argument that is neither an
/// option nor the value of one. Deciding the second half is why every flag is
/// in [`FLAGS`] whether a launch takes it or not: without each flag's arity
/// this walk would read `--export-to /tmp/out` as the command `/tmp/out` and
/// stop, or read a launch's command as a flag and go on.
fn selected_mode(args: &[OsString]) -> Option<Mode> {
    let mut selected = None;
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        if arg == "--" {
            break;
        }
        let Some(flag) = named(arg) else {
            if arg.as_bytes().starts_with(b"-") && arg != "-" {
                // An option this does not know: not a mode, and the launch
                // parser is where it is reported.
                continue;
            }
            // The command.
            break;
        };
        if flag.selects && selected.is_none() {
            selected = Some(flag.mode);
        }
        // A separated value is the flag's, not the command.
        if flag.arity() != Arity::Bare && !joined(arg) {
            let count = if flag.arity() == Arity::Two { 2 } else { 1 };
            for _ in 0..count {
                if rest.next().is_none() {
                    break;
                }
            }
        }
    }
    selected
}

/// Whether `arg` is a flag written with its value joined on.
fn joined(arg: &OsStr) -> bool {
    arg.as_bytes().contains(&b'=')
}

/// The flag `arg` names, whether it is written joined or separated.
///
/// A joined value is only split off for a flag that takes one value: `--bind=A`
/// would leave the pair's second half on the wrong side of the `=`, and
/// `--no-proc=1` names a flag that takes nothing. Both stay unrecognized, which
/// is what they were.
fn named(arg: &OsStr) -> Option<&'static Flag> {
    let text = arg.to_str()?;
    if let Some(flag) = FLAGS.iter().find(|flag| flag.long == text) {
        return Some(flag);
    }
    let (name, _) = text.split_once('=')?;
    FLAGS
        .iter()
        .find(|flag| flag.long == name && flag.arity() == Arity::One)
}

/// Applies one flag to the options a launch is being built from.
///
/// `joined` is the value written after an `=`, where it was; the lookup only
/// splits one off for a flag that takes exactly one value.
fn apply_flag(
    flag: &Flag,
    options: &mut Options,
    joined: Option<OsString>,
    args: &mut dyn Iterator<Item = OsString>,
) -> Result<(), String> {
    match flag.take {
        Take::Bare(set) => {
            set(options);
            Ok(())
        }
        Take::One(set) => {
            let value = match joined {
                Some(value) => value,
                None => value_for(flag.long, flag.needs, Arity::One, args)?,
            };
            set(options, flag.long, value)
        }
        Take::Two(set) => {
            let first = value_for(flag.long, flag.needs, Arity::Two, args)?;
            let second = value_for(flag.long, flag.needs, Arity::Two, args)?;
            set(options, flag.long, first, second)
        }
        // A flag of another mode, written before the command of a launch. The
        // pre-scan routed nothing here, so it is one that belongs to a mode
        // without selecting it -- and the message names the mode rather than
        // suggesting the spelling that was just refused.
        Take::Refused(_) => Err(unrecognized_option(OsStr::new(flag.long))),
    }
}

/// Parses the command line, excluding the program name.
pub(crate) fn parse(args: impl Iterator<Item = OsString>) -> Result<Invocation, String> {
    let args: Vec<OsString> = args.collect();
    // A mode is a program of its own behind the same name, so it is recognized
    // before the launch vocabulary is parsed and its parser accepts only its
    // own flags. Splitting it this way is what keeps the two in step: a flag
    // added to a launch is refused alongside --remove-rootfs by the same `else`
    // that refuses every other one, rather than being silently accepted and
    // then ignored by a removal that never reads it.
    match selected_mode(&args) {
        Some(Mode::GentooVariants) => return parse_gentoo_variants(args),
        Some(Mode::GentooPackages) => return parse_gentoo_packages(args),
        Some(Mode::GentooInstalled) => return parse_gentoo_installed(args),
        Some(Mode::GentooKeyring) => return parse_gentoo_keyring(args),
        Some(Mode::HostReport) => return parse_host_report(args),
        Some(Mode::Remove) => return parse_removal(args),
        Some(Mode::Export) => return parse_export(args),
        Some(Mode::Changes) => return parse_changes(args),
        Some(Mode::ApplyChanges) => return parse_apply_changes(args),
        Some(Mode::Exec) => return parse_exec(args),
        _ => {}
    }
    let mut args = args.into_iter();
    // The flags the loop below applied, in order, for the no-effect check at
    // the end. A value is the flag's, whatever it looks like, so only what the
    // loop took as a flag is a flag here.
    let mut applied: Vec<&'static Flag> = Vec::new();

    let mut options = Options {
        profile: None,
        profile_restricted: false,
        rootfs: None,
        empty_rootfs: false,
        host_rootfs: false,
        reveal: Vec::new(),
        provision_tar: None,
        provision_debian: None,
        debian_arch: None,
        debian_mirror: None,
        debian_components: Vec::new(),
        debian_include: Vec::new(),
        debian_exclude: Vec::new(),
        debian_plan: None,
        debian_pin: None,
        debian_extract_only: false,
        debian_cache: None,
        debian_keyring: None,
        debian_mirror_fallback: Vec::new(),
        debian_snapshot_fallback: Vec::new(),
        debian_base_priority: None,
        debian_trust_unsigned: false,
        debian_allow_stale_release: false,
        debian_pre_configure_overlay: None,
        debian_source_date_epoch: None,
        debian_identity_map: None,
        debian_repositories: Vec::new(),
        provision_alpine: None,
        alpine_arch: None,
        alpine_mirror: None,
        alpine_components: Vec::new(),
        alpine_include: Vec::new(),
        alpine_exclude: Vec::new(),
        alpine_plan: None,
        alpine_pin: None,
        alpine_extract_only: false,
        alpine_cache: None,
        alpine_keys: None,
        alpine_mirror_fallback: Vec::new(),
        provision_gentoo: None,
        gentoo_variant: None,
        gentoo_binhost: None,
        gentoo_install: Vec::new(),
        gentoo_prefer_use: Vec::new(),
        gentoo_plan: None,
        gentoo_build_id: None,
        gentoo_mirror: None,
        gentoo_mirror_fallback: Vec::new(),
        gentoo_cache: None,
        gentoo_max_pointer_age: None,
        alpine_pre_configure_overlay: None,
        alpine_identity_map: None,
        alpine_source_date_epoch: None,
        alpine_repositories: Vec::new(),
        command_line: Vec::new(),
        path_lookup: None,
        mounts: Vec::new(),
        overlay_lowers: Vec::new(),
        overlay_upper: None,
        overlay_work: None,
        identity_map: None,
        run_as: None,
        present_as: None,
        rlimits: Vec::new(),
        cgroup_parent: None,
        cgroup_limits: Vec::new(),
        cgroup_required: None,
        setenv: Vec::new(),
        hostname: None,
        chdir: None,
        stdin: None,
        terminal: false,
        timeout: None,
        kill_after: Duration::from_secs(10),
        kill_after_given: false,
        network: None,
        pid_namespace: None,
        mount_proc: None,
        mount_dev: None,
        mount_tmp: None,
        resolv_conf: None,
        nameservers: Vec::new(),
        managed_mounts: None,
        base_env: None,
        // `None` like every other toggle, so a profile's setting survives. The
        // default is applied where the profile is known rather than here: see
        // `stop_with_caller`.
        stop_with_caller: None,
        landlock: Vec::new(),
        landlock_net: Vec::new(),
        landlock_scope: None,
        landlock_resolve_unix: None,
        seccomp: None,
        seccomp_reports: None,
        seccomp_curated: false,
        seccomp_allow: Vec::new(),
        seccomp_deny: Vec::new(),
        seccomp_allow_rules: Vec::new(),
        seccomp_deny_rules: Vec::new(),
        seccomp_errno: Vec::new(),
        seccomp_relax: Vec::new(),
        caps: None,
        restrict: false,
        print_resolved: false,
        json: false,
        events: None,
        serve: None,
        serve_until_closed: None,
        netstack: false,
        netstack_cidr: None,
        netstack_cidr6: None,
        netstack_ipv4: None,
        netstack_ipv6: None,
        netstack_interface: None,
        netstack_mtu: None,
        netstack_host_loopback: None,
        netstack_nameserver: None,
        netstack_upstream: None,
        netstack_host_ports: Vec::new(),
        netstack_publish: Vec::new(),
        netstack_allow: Vec::new(),
        netstack_deny: Vec::new(),
        netstack_log: false,
        forwards: Vec::new(),
    };

    while let Some(arg) = args.next() {
        if arg == "-h" || arg == "--help" {
            return Ok(Invocation::Help);
        }
        if arg == "-V" || arg == "--version" {
            return Ok(Invocation::Version);
        }
        if arg == "--" {
            options.command_line.extend(args);
            break;
        }
        if let Some(flag) = named(&arg) {
            // The joined form's value, where the argument carries one. The
            // lookup only matches a joined argument against a flag that takes
            // exactly one value, so this is `Some` for those and nothing else.
            let joined = flag_value(&arg, format!("{}=", flag.long).as_bytes());
            apply_flag(flag, &mut options, joined, &mut args)?;
            applied.push(flag);
            continue;
        }
        if arg.as_bytes().starts_with(b"-") && arg != "-" {
            return Err(unrecognized_option(&arg));
        }
        // The first positional argument is the command; everything after it
        // belongs to the command, dashes included.
        options.command_line.push(arg);
        options.command_line.extend(args);
        break;
    }

    // Reconciled after the loop: the allow and deny sides are mutually
    // constrained, and the flag that decides can come last.
    options.seccomp = assemble_seccomp(
        options.seccomp_curated,
        std::mem::take(&mut options.seccomp_allow),
        std::mem::take(&mut options.seccomp_deny),
        std::mem::take(&mut options.seccomp_allow_rules),
        std::mem::take(&mut options.seccomp_deny_rules),
    )?;

    // --kill-after is the grace period before the SIGKILL that follows a
    // --timeout; without a timeout it has nothing to hang on and would be
    // silently ignored. A session's end is such a termination too, so a
    // session takes it alone.
    if options.kill_after_given && options.timeout.is_none() && options.serve.is_none() {
        return Err("--kill-after requires --timeout or --serve".to_string());
    }

    // A launch prints no listing but the resolved inputs, so `--json` has
    // nothing else to change. What a launch says of its own as JSON is the
    // event stream's.
    if options.json && !options.print_resolved {
        return Err(
            "--json requires --print-resolved, the one listing a launch prints; --events \
             writes what a launch says as JSON"
                .to_string(),
        );
    }

    // A terminal is all three of the command's standard streams, so a stated
    // disposition for any of them means two different things were asked for.
    // The library refuses the same combination at the launch; naming it here
    // makes it the usage error it is, and names both flags.
    if options.terminal && matches!(options.stdin, Some(Stdio::Null)) {
        return Err("--terminal cannot be used with --stdin null".to_string());
    }

    if options.restrict {
        // A restriction knows nothing of a rootfs or namespaces, so a flag
        // that configures one is a contradiction. The table says which flags a
        // restriction takes, and the help lists them from the same field.
        if let Some(flag) = applied.iter().find(|flag| !flag.restriction) {
            return Err(format!("{} cannot be used with --restrict", flag.long));
        }
        if options.command_line.is_empty() {
            return Err("no command given".to_string());
        }
        // A restriction with nothing to enforce would run a plain host process
        // while appearing to sandbox it. The library rejects that too, but as a
        // launch error; catching it here makes it the usage error it is.
        if options
            .landlock
            .iter()
            .all(|(_, access)| *access == FsAccess::RESOLVE_UNIX)
            && options.landlock_net.is_empty()
            && options.seccomp.is_none()
            && options.seccomp_errno.is_empty()
            && options.seccomp_relax.is_empty()
        {
            return Err(
                "--restrict requires at least one grant: a --landlock-ro, --landlock-rw, \
                 --landlock-bind or --landlock-connect rule, or a seccomp filter; \
                 --landlock-scope alone leaves the filesystem and the network open"
                    .to_string(),
            );
        }
        return Ok(Invocation::Run(Box::new(options)));
    }

    if options.serve_until_closed.is_some() && options.serve.is_none() {
        return Err("--serve-until-closed requires --serve".to_string());
    }
    // A session's commands are its exec requests, each with its own streams
    // and timeout, run in a sandbox an init of its own holds, so what states
    // a launch's command has nothing to state.
    if options.serve.is_some() {
        if !options.command_line.is_empty() {
            return Err("--serve takes no command: each exec request names its own".to_string());
        }
        let refused = [
            (
                options.terminal,
                "--terminal",
                "a terminal is an exec's own",
            ),
            (
                options.timeout.is_some(),
                "--timeout",
                "each exec request states its own",
            ),
            (
                options.stdin.is_some(),
                "--stdin",
                "each exec request states its own streams",
            ),
            (
                options.pid_namespace == Some(false),
                "--share-pid",
                "a session's sandbox is held by an init of its own",
            ),
            (
                options.print_resolved,
                "--print-resolved",
                "it prints a launch's inputs and starts nothing",
            ),
        ];
        if let Some((_, flag, why)) = refused.iter().find(|(given, _, _)| *given) {
            return Err(format!("--serve cannot be used with {flag}: {why}"));
        }
    }

    // The native stack configures the isolated network; sharing the host
    // network is the opposite request, denying the network is a request for
    // none, which a stack attached would give back, and the stack's sub-flags
    // mean nothing without it.
    if options.netstack && options.network == Some(Network::Host) {
        return Err("--netstack cannot be used with --share-net".to_string());
    }
    if options.netstack && options.network == Some(Network::None) {
        return Err("--netstack cannot be used with --deny-net".to_string());
    }
    if !options.netstack && family_given(&applied, NETSTACK_FLAGS) {
        return Err("the --netstack-* options require --netstack".to_string());
    }
    // A forward listens on the isolated network's loopback, which neither of
    // the other two networks gives the sandbox.
    if !options.forwards.is_empty() {
        match options.network {
            Some(Network::Host) => {
                return Err("--forward-loopback cannot be used with --share-net".to_string());
            }
            Some(Network::None) => {
                return Err("--forward-loopback cannot be used with --deny-net".to_string());
            }
            _ => {}
        }
    }

    // A plain rootfs, an overlay root, and an empty root are alternatives; the
    // last builder call would silently win, so name the contradiction here
    // instead.
    let overlay_given = !options.overlay_lowers.is_empty()
        || options.overlay_upper.is_some()
        || options.overlay_work.is_some();
    if overlay_given {
        if options.overlay_lowers.is_empty() {
            return Err("the --overlay-* options require at least one --overlay-lower".to_string());
        }
        if options.overlay_upper.is_none() {
            return Err("the --overlay-* options require --overlay-upper".to_string());
        }
        if options.rootfs.is_some() {
            return Err("--rootfs and the --overlay-* options are alternatives".to_string());
        }
    }
    if options.empty_rootfs {
        if options.rootfs.is_some() {
            return Err("--rootfs and --empty-rootfs are alternatives".to_string());
        }
        if overlay_given {
            return Err("--empty-rootfs and the --overlay-* options are alternatives".to_string());
        }
    }
    if options.host_rootfs {
        if options.rootfs.is_some() {
            return Err("--rootfs and --host-rootfs are alternatives".to_string());
        }
        if overlay_given {
            return Err("--host-rootfs and the --overlay-* options are alternatives".to_string());
        }
        if options.empty_rootfs {
            return Err("--empty-rootfs and --host-rootfs are alternatives".to_string());
        }
    }
    if options.rootfs.is_none()
        && options.profile.is_none()
        && !overlay_given
        && !options.empty_rootfs
        && !options.host_rootfs
    {
        return Err(
            "--rootfs, --empty-rootfs, --host-rootfs, --overlay-lower, --profile, \
             --restricted-profile, or --restrict is required"
                .to_string(),
        );
    }
    // One rootfs is provisioned one way, and by something that was told where
    // to put it. Both refusals name the flag rather than reporting "a
    // provisioner", so the two are enumerated once here.
    let provisioners: Vec<&str> = [
        (options.provision_tar.is_some(), "--provision-tar"),
        (options.provision_debian.is_some(), "--provision-debian"),
        (options.provision_alpine.is_some(), "--provision-alpine"),
        (options.provision_gentoo.is_some(), "--provision-gentoo"),
    ]
    .into_iter()
    .filter_map(|(given, flag)| given.then_some(flag))
    .collect();
    if let [first, second, ..] = provisioners[..] {
        return Err(format!("{first} and {second} are mutually exclusive"));
    }
    if let [only] = provisioners[..]
        && options.rootfs.is_none()
    {
        return Err(format!("{only} requires --rootfs to name the destination"));
    }
    if options.provision_debian.is_none() && family_given(&applied, DEBIAN_FLAGS) {
        return Err("the --debian-* options require --provision-debian".to_string());
    }
    if options.provision_alpine.is_none() && family_given(&applied, ALPINE_FLAGS) {
        return Err("the --alpine-* options require --provision-alpine".to_string());
    }
    if options.provision_gentoo.is_none() && family_given(&applied, GENTOO_FLAGS) {
        return Err("the --gentoo-* options require --provision-gentoo".to_string());
    }
    // A plan is a resolution that already happened, so a flag that shapes a
    // resolution has nothing to shape beside one. Every layer refuses such a
    // pair when it is built. Refused here as well, each is the usage error it
    // is, named by its flag rather than by the builder method it reaches.
    plan_alone(
        "--debian-plan",
        options.debian_plan.is_some(),
        &[
            (!options.debian_include.is_empty(), "--debian-include"),
            (!options.debian_exclude.is_empty(), "--debian-exclude"),
            (
                options.debian_base_priority.is_some(),
                "--debian-base-priority",
            ),
            (options.debian_pin.is_some(), "--debian-pin"),
        ],
    )?;
    plan_alone(
        "--alpine-plan",
        options.alpine_plan.is_some(),
        &[
            (!options.alpine_include.is_empty(), "--alpine-include"),
            (!options.alpine_exclude.is_empty(), "--alpine-exclude"),
            (options.alpine_pin.is_some(), "--alpine-pin"),
        ],
    )?;
    plan_alone(
        "--gentoo-plan",
        options.gentoo_plan.is_some(),
        &[
            (!options.gentoo_install.is_empty(), "--gentoo-install"),
            (!options.gentoo_prefer_use.is_empty(), "--gentoo-prefer-use"),
        ],
    )?;
    // A variant is what a bootstrap installs, and the archive publishes dozens
    // per architecture with no default among them. Refusing here rather than
    // letting the library refuse after two fetches is what makes the message
    // "name one" instead of "the resolution failed".
    if options.provision_gentoo.is_some()
        && options.gentoo_variant.is_none()
        && options.rootfs.is_some()
    {
        return Err(
            "--provision-gentoo requires --gentoo-variant; --gentoo-variants lists what an \
             architecture offers"
                .to_string(),
        );
    }
    // A provisioning run without a command provisions and exits; otherwise a
    // command (or a profile that names one) is required.
    let provisioning = options.provision_tar.is_some()
        || options.provision_debian.is_some()
        || options.provision_alpine.is_some()
        || options.provision_gentoo.is_some();
    if options.command_line.is_empty()
        && options.profile.is_none()
        && options.serve.is_none()
        && !provisioning
    {
        return Err("no command given".to_string());
    }
    // Nothing is launched, so a flag that configures a launch has nothing to
    // configure. Every other no-effect combination is refused above, and
    // silently dropping this one leaves a caller believing a sandbox was shaped
    // the way the command line said.
    if options.command_line.is_empty()
        && options.profile.is_none()
        && options.serve.is_none()
        && let Some(flag) = applied.into_iter().find(|flag| !provisions(flag.long))
    {
        return Err(format!(
            "{} configures a launch, and a provisioning run without a command does not \
             launch one",
            flag.long,
        ));
    }
    Ok(Invocation::Run(Box::new(options)))
}

/// Refuses `plan`, where it was given, beside any flag in `shaping` that was
/// given too: each shapes a resolution, which a plan replaces.
fn plan_alone(plan: &str, given: bool, shaping: &[(bool, &str)]) -> Result<(), String> {
    match shaping.iter().find(|(set, _)| given && *set) {
        Some((_, flag)) => Err(format!(
            "{plan} installs what a resolution already chose, so {flag}, which shapes a \
             resolution, has nothing to shape; give one of the two"
        )),
        None => Ok(()),
    }
}

/// Whether `flag` configures the provisioning rather than the launch.
///
/// The provisioning vocabulary is short enough to name: the destination, the
/// four provisioners, and each provisioner's family of modifiers. Everything
/// else shapes a sandbox, which a provision-and-exit run never builds.
fn provisions(flag: &str) -> bool {
    matches!(
        flag,
        "--rootfs"
            | "--provision-tar"
            | "--provision-debian"
            | "--provision-alpine"
            | "--provision-gentoo"
    ) || [DEBIAN_FLAGS, ALPINE_FLAGS, GENTOO_FLAGS]
        .iter()
        .any(|family| flag.starts_with(family))
}

/// The name prefix of the Debian bootstrap's modifier flags.
///
/// A family of modifiers is its prefix, here as in [`provisions`], so a flag
/// added to one counts as given, and as a provisioning flag, without a list
/// learning of it.
const DEBIAN_FLAGS: &str = "--debian-";
/// The name prefix of the Alpine bootstrap's modifier flags.
const ALPINE_FLAGS: &str = "--alpine-";
/// The name prefix of the Gentoo bootstrap's modifier flags.
const GENTOO_FLAGS: &str = "--gentoo-";
/// The name prefix of the native network stack's modifier flags.
const NETSTACK_FLAGS: &str = "--netstack-";

/// Whether a flag of the family `prefix` names, such as [`DEBIAN_FLAGS`], is
/// among the flags `applied`.
fn family_given(applied: &[&Flag], prefix: &str) -> bool {
    applied.iter().any(|flag| flag.long.starts_with(prefix))
}

/// Records the profile to load, refusing a mix of the two trust models.
///
/// Repeating one flag takes the last value, as repeating any other value option
/// does. Naming both is refused instead: the two load a file under different
/// trust, and there is no sensible way to choose between them.
fn set_profile(options: &mut Options, path: PathBuf, restricted: bool) -> Result<(), String> {
    if options.profile.is_some() && options.profile_restricted != restricted {
        return Err("--profile and --restricted-profile are alternatives".to_string());
    }
    options.profile = Some(path);
    options.profile_restricted = restricted;
    Ok(())
}

/// The help or version request `args` carries, wherever it appears.
///
/// A mode takes no positional argument, so nothing in one can legitimately be
/// the word `--help`. Answering it up front is what stops the destination arm
/// from consuming it: `fcage --remove-rootfs --help` would otherwise take it as
/// the tree to delete.
pub(crate) fn help_or_version(args: &[OsString]) -> Option<Invocation> {
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        return Some(Invocation::Help);
    }
    if args.iter().any(|arg| arg == "-V" || arg == "--version") {
        return Some(Invocation::Version);
    }
    None
}

/// The value `arg` gives `flag` in a mode's parser, written separated, as
/// `--flag VALUE`, or joined, as `--flag=VALUE`; `None` where `arg` is not
/// `flag` at all.
///
/// A mode's parser takes each of its flags in both forms, as a launch's does
/// through [`apply_flag`]. A separated value is the next argument, read by
/// [`value_for`], which refuses one that is a flag's spelling.
pub(crate) fn mode_value(
    flag: &str,
    arg: &OsStr,
    args: &mut dyn Iterator<Item = OsString>,
) -> Result<Option<OsString>, String> {
    if arg == flag {
        return value_for(flag, "a value", Arity::One, args).map(Some);
    }
    Ok(flag_value(arg, format!("{flag}=").as_bytes()))
}

/// A path relative to an apply's target that `flag` takes: one that names
/// something beneath the top, with no `..`.
pub(crate) fn relative_value(flag: &str, value: OsString) -> Result<PathBuf, String> {
    let path = PathBuf::from(&value);
    let plain = !path.as_os_str().is_empty()
        && path
            .components()
            .all(|component| matches!(component, std::path::Component::Normal(_)));
    if !plain {
        return Err(format!(
            "{flag} requires a path relative to the target's top, with no '..', and was \
             given {value:?}"
        ));
    }
    Ok(path)
}

/// Parses the Unix timestamp in seconds that `flag` takes: `--clamp-mtime`'s
/// ceiling, or the date a bootstrap's `--*-source-date-epoch` gives it.
///
/// Signed, because the ceiling is a plain timestamp rather than a duration and
/// a tree may legitimately be pinned to an instant before the epoch.
pub(crate) fn parse_epoch(flag: &str, value: &str) -> Result<i64, String> {
    value
        .parse::<i64>()
        .map_err(|_| format!("{flag}: {value:?} is not a Unix timestamp in whole seconds"))
}

/// Parses the date a `--debian-source-date-epoch` or `--alpine-source-date-epoch`
/// gives a bootstrap: a timestamp, as [`parse_epoch`] reads one, that is not
/// negative.
///
/// A second answer to whether a bootstrap's date is acceptable, and a
/// deliberate one. The library's answer is each bootstrap builder's own
/// refusal of a negative date when it is built, which `fcage` meets only once
/// it has assembled the builder, as a failure to provision. Asked here, the
/// mistake is the usage error it is, naming the flag. The rule is the
/// library's, and so is the reason given for it, and the builder still refuses
/// a date this lets past. `tools/idioms.toml` records the pair.
fn parse_source_date_epoch(flag: &str, value: &str) -> Result<i64, String> {
    let epoch = parse_epoch(flag, value)?;
    if epoch < 0 {
        return Err(format!(
            "{flag}: {epoch} is before 1970, and the tools that read SOURCE_DATE_EPOCH \
             date from the clock instead, as /etc/shadow records days since 1970"
        ));
    }
    Ok(epoch)
}

/// Parses `--gentoo-max-pointer-age`: a count of days, or `none` for no bound.
pub(crate) fn parse_pointer_age(value: &str) -> Result<Option<u64>, String> {
    if value == "none" {
        return Ok(None);
    }
    let days: u64 = value.parse().map_err(|_| {
        format!("--gentoo-max-pointer-age expects a number of days or 'none', not {value:?}")
    })?;
    Ok(Some(days))
}

/// Parses the address a listener of `fcage`'s binds: the host half of
/// `--netstack-publish`, or the sandbox half of `--forward-loopback`. Either is
/// an `ADDRESS:PORT`, with an IPv6 address in brackets, or a bare `PORT`, which
/// listens on `127.0.0.1`.
///
/// The bare form is the loopback because a listener is reachable by whatever
/// reaches its address, and the address that reaches least is the one to fall
/// back on. Anything wider is spelled out.
fn parse_host_address(flag: &str, value: &str) -> Result<SocketAddr, String> {
    if let Ok(port) = value.parse::<u16>() {
        return Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    }
    value
        .parse::<SocketAddr>()
        .map_err(|_| format!("{flag} expects ADDRESS:PORT or a bare PORT, not {value:?}"))
}

/// Parses the resolver `--netstack-upstream` names: an `ADDRESS:PORT`, with an
/// IPv6 address in brackets, or a bare `ADDRESS`, asked on port 53, the port
/// `resolv.conf` implies for every nameserver it names.
fn parse_upstream(flag: &str, value: &str) -> Result<SocketAddr, String> {
    if let Ok(address) = value.parse::<IpAddr>() {
        return Ok(SocketAddr::new(address, DNS_PORT));
    }
    value
        .parse::<SocketAddr>()
        .map_err(|_| format!("{flag} expects ADDRESS or ADDRESS:PORT, not {value:?}"))
}

/// Parses a destination rule for `--netstack-allow` or `--netstack-deny`, in
/// the grammar [`DestinationRule`] reads.
fn parse_destination_rule(flag: &str, value: &str) -> Result<DestinationRule, String> {
    value
        .parse::<DestinationRule>()
        .map_err(|error| format!("{flag}: {error}"))
}

/// Parses an IPv4 `address/prefix` for `--netstack-cidr`.
fn parse_cidr(value: &str) -> Result<(Ipv4Addr, u8), String> {
    let (address, len) = value
        .split_once('/')
        .ok_or_else(|| format!("--netstack-cidr expects ADDRESS/LEN, not {value:?}"))?;
    let address = address
        .parse::<Ipv4Addr>()
        .map_err(|_| format!("--netstack-cidr: {address:?} is not an IPv4 address"))?;
    let len = len
        .parse::<u8>()
        .map_err(|_| format!("--netstack-cidr: {len:?} is not a prefix length"))?;
    if len > 32 {
        return Err(format!(
            "--netstack-cidr: {len} is not an IPv4 prefix length (0-32)"
        ));
    }
    Ok((address, len))
}

/// Parses an IPv6 `address/prefix` for `--netstack-cidr6`.
///
/// A second answer to the question above. The two differ in the address type,
/// the prefix ceiling and the flag each message names, which is nearly all
/// either does. The library's profile reader is one parser, generic over the
/// address type, because it checks no ceiling: the builder holds each prefix
/// to its range when it builds ([`ipv4_cidr`], [`ipv6_cidr`]).
///
/// [`ipv4_cidr`]: ferroday_cage::NetStackBuilder::ipv4_cidr
/// [`ipv6_cidr`]: ferroday_cage::NetStackBuilder::ipv6_cidr
fn parse_cidr6(value: &str) -> Result<(Ipv6Addr, u8), String> {
    let (address, len) = value
        .split_once('/')
        .ok_or_else(|| format!("--netstack-cidr6 expects ADDRESS/LEN, not {value:?}"))?;
    let address = address
        .parse::<Ipv6Addr>()
        .map_err(|_| format!("--netstack-cidr6: {address:?} is not an IPv6 address"))?;
    let len = len
        .parse::<u8>()
        .map_err(|_| format!("--netstack-cidr6: {len:?} is not a prefix length"))?;
    if len > 128 {
        return Err(format!(
            "--netstack-cidr6: {len} is not an IPv6 prefix length (0-128)"
        ));
    }
    Ok((address, len))
}

/// Parses an interface MTU for `--netstack-mtu`.
fn parse_mtu(value: &str) -> Result<u16, String> {
    value
        .parse::<u16>()
        .map_err(|_| format!("--netstack-mtu: {value:?} is not a valid MTU"))
}

/// Splits a space-separated `key=value` specification into its pairs.
///
/// The shape `--seccomp-allow-rule` already uses, shared by `--raw-mount`,
/// `--debian-repository`, and the range form of `--identity-map`. A bare word
/// with no `=` is a flag, reported with an empty value.
fn spec_pairs<'a>(flag: &str, spec: &'a str) -> Result<Vec<(&'a str, &'a str)>, String> {
    let mut pairs = Vec::new();
    for field in spec.split_whitespace() {
        match field.split_once('=') {
            Some((key, value)) if !key.is_empty() => pairs.push((key, value)),
            Some(_) => return Err(format!("{flag}: {field:?} has an empty key")),
            None => pairs.push((field, "")),
        }
    }
    if pairs.is_empty() {
        return Err(format!("{flag} requires at least one key=value field"));
    }
    Ok(pairs)
}

/// Reads a field whose presence is the whole of its meaning, refusing one
/// written with a value.
///
/// A value cannot be honoured by a field that has no off state, and reading
/// `trust-unsigned=false` as the field being present turns archive signature
/// verification off — the opposite of what it says. Refused rather than
/// interpreted: `trust-unsigned` and `allow-stale-release` are spelled bare,
/// and a caller who wants the setting off leaves the field out.
fn bare_field(flag: &str, key: &str, value: &str) -> Result<bool, String> {
    if value.is_empty() {
        Ok(true)
    } else {
        Err(format!(
            "{flag}: {key} takes no value, and {key}={value} does not turn it off; write {key} on \
             its own, or leave it out"
        ))
    }
}

/// Parses a `--raw-mount` specification:
/// `target=/sys fstype=sysfs flags=0xE [source=...] [data=...]`.
fn parse_raw_mount(spec: &str) -> Result<RawMount, String> {
    let mut target = None;
    let mut source = None;
    let mut fstype = None;
    let mut data = None;
    let mut flags = 0u64;
    for (key, value) in spec_pairs("--raw-mount", spec)? {
        match key {
            "target" => target = Some(PathBuf::from(value)),
            "source" => source = Some(PathBuf::from(value)),
            "fstype" => fstype = Some(value.to_string()),
            "data" => data = Some(value.to_string()),
            "flags" => flags = parse_u64_literal("--raw-mount", "flags", value)?,
            other => {
                return Err(format!(
                    "--raw-mount: unknown field {other:?}; expected target, source, fstype, \
                     flags, or data"
                ));
            }
        }
    }
    let target = target.ok_or("--raw-mount requires a target= field".to_string())?;
    let mut mount = RawMount::new(target).flags(flags);
    if let Some(source) = source {
        mount = mount.source(source);
    }
    if let Some(fstype) = fstype {
        mount = mount.fstype(fstype);
    }
    if let Some(data) = data {
        mount = mount.data(data);
    }
    Ok(mount)
}

/// Parses an identity-map selector: `single`, `subordinate`, or the explicit
/// range form `uid=IN:OUT:COUNT[,...] gid=IN:OUT:COUNT[,...]`.
pub(crate) fn parse_identity_map(flag: &str, spec: &str) -> Result<IdentityMap, String> {
    match spec.trim() {
        "single" => return Ok(IdentityMap::Single),
        "subordinate" => return Ok(IdentityMap::Subordinate),
        _ => {}
    }
    let mut uid = Vec::new();
    let mut gid = Vec::new();
    for (key, value) in spec_pairs(flag, spec)? {
        let target = match key {
            "uid" => &mut uid,
            "gid" => &mut gid,
            other => {
                return Err(format!(
                    "{flag}: expected 'single', 'subordinate', or uid=/gid= extents, not {other:?}"
                ));
            }
        };
        for extent in value.split(',').filter(|extent| !extent.is_empty()) {
            target.push(parse_id_range(flag, extent)?);
        }
    }
    if uid.is_empty() || gid.is_empty() {
        return Err(format!(
            "{flag}: an explicit range map needs both uid= and gid= extents"
        ));
    }
    Ok(IdentityMap::ranges(uid, gid))
}

/// Parses one `INSIDE:OUTSIDE:COUNT` extent of an explicit range map.
fn parse_id_range(flag: &str, extent: &str) -> Result<IdRange, String> {
    let parts: Vec<&str> = extent.split(':').collect();
    let [inside, outside, count] = parts.as_slice() else {
        return Err(format!(
            "{flag}: {extent:?} is not an INSIDE:OUTSIDE:COUNT extent"
        ));
    };
    let field = |name: &str, text: &str| {
        text.parse::<u32>()
            .map_err(|_| format!("{flag}: {text:?} is not a valid {name}"))
    };
    Ok(IdRange {
        inside: field("inside id", inside)?,
        outside: field("outside id", outside)?,
        count: field("count", count)?,
    })
}

/// Parses a `--run-as` identity: `UID:GID[:GROUP[,GROUP...]]`.
fn parse_run_as(spec: &str) -> Result<Identity, String> {
    let mut fields = spec.splitn(3, ':');
    let id = |name: &str, text: Option<&str>| match text {
        Some(text) => text
            .parse::<u32>()
            .map_err(|_| format!("--run-as: {text:?} is not a valid {name}")),
        None => Err(format!("--run-as requires UID:GID, not {spec:?}")),
    };
    let uid = id("uid", fields.next().filter(|field| !field.is_empty()))?;
    let gid = id("gid", fields.next())?;
    let identity = Identity::new(uid, gid);
    match fields.next().filter(|groups| !groups.is_empty()) {
        None => Ok(identity),
        Some(groups) => {
            let groups = groups
                .split(',')
                .filter(|group| !group.is_empty())
                .map(|group| {
                    group
                        .parse::<u32>()
                        .map_err(|_| format!("--run-as: {group:?} is not a valid group id"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(identity.groups(groups))
        }
    }
}

/// Parses a `--rlimit` setting: `RESOURCE=SOFT[:HARD]`, where a value of
/// `unlimited` is the kernel's `RLIM_INFINITY` and an omitted hard limit
/// repeats the soft one.
fn parse_rlimit(spec: &str) -> Result<(Resource, Limit, Limit), String> {
    let (name, values) = spec
        .split_once('=')
        .ok_or_else(|| format!("--rlimit expects RESOURCE=SOFT[:HARD], not {spec:?}"))?;
    // Resolved through the library's own `Deserialize`, which is the same name
    // table a profile's `[rlimit]` keys use. A resource added to the library is
    // then spelled identically here without a change, and its rejection message
    // lists the accepted names.
    let resource = Resource::deserialize(serde::de::value::StrDeserializer::<
        serde::de::value::Error,
    >::new(name.trim()))
    .map_err(|error| format!("--rlimit: {error}"))?;
    let limit = |text: &str| -> Result<Limit, String> {
        if text == "unlimited" {
            return Ok(Limit::UNLIMITED);
        }
        text.parse::<u64>()
            .map(Limit::of)
            .map_err(|_| format!("--rlimit: {text:?} is not a limit value or 'unlimited'"))
    };
    let (soft, hard) = match values.split_once(':') {
        Some((soft, hard)) => (limit(soft)?, limit(hard)?),
        None => {
            let both = limit(values)?;
            (both, both)
        }
    };
    Ok((resource, soft, hard))
}

/// Parses one `--cgroup LIMIT=VALUE`: a cgroup limit named as the profile
/// format's `[cgroup]` table names it, in the units of the file it is written
/// to, as [`CgroupLimit`]'s own parse reads one.
fn parse_cgroup_limit(spec: &str) -> Result<CgroupLimit, String> {
    spec.parse().map_err(|error| format!("--cgroup: {error}"))
}

/// Parses a Debian priority floor for `--debian-base-priority`.
///
/// The library owns the name table — it is the same one that reads a
/// `Priority:` field out of an index — so this only prefixes the flag onto the
/// refusal.
fn parse_priority(value: &str) -> Result<Priority, String> {
    value
        .parse()
        .map_err(|err| format!("--debian-base-priority: {err}"))
}

/// The mirrors a repository specification names: its primary, and its backstops
/// in the order they were given.
///
/// The two fields are held apart rather than as one list, because neither a
/// repeated `mirror=` nor a lone `mirror-fallback=` is a spelling of something
/// the caller could have meant. One list read positionally makes both of them
/// mean something: a lone backstop becomes the primary, and a second `mirror=`
/// demotes the first to a backstop ahead of the declared ones. The first is the
/// one that matters — a repository's primary mirror is written into the finished
/// root, as `/etc/apk/repositories` or `sources.list`, so a typo-dropped
/// `mirror=` would leave that root permanently fetching from what the caller
/// meant as a fetch-time backstop.
#[derive(Debug, Default)]
struct MirrorSpec {
    primary: Option<String>,
    fallbacks: Vec<String>,
}

impl MirrorSpec {
    /// Records a `mirror=` field, refusing a second one.
    fn primary(&mut self, flag: &str, url: &str) -> Result<(), String> {
        if let Some(first) = &self.primary {
            return Err(format!(
                "{flag}: mirror= is given twice, as {first:?} and {url:?}; a repository has one \
                 primary mirror, and the rest are mirror-fallback="
            ));
        }
        self.primary = Some(fetchable_mirror(flag, url.to_string())?);
        Ok(())
    }

    /// Records a `mirror-fallback=` field.
    fn fallback(&mut self, flag: &str, url: &str) -> Result<(), String> {
        self.fallbacks
            .push(fetchable_mirror(flag, url.to_string())?);
        Ok(())
    }

    /// The primary and its backstops, refusing a spec that names only backstops.
    fn finish(self, flag: &str) -> Result<(Option<String>, Vec<String>), String> {
        if self.primary.is_none() && !self.fallbacks.is_empty() {
            return Err(format!(
                "{flag}: mirror-fallback= names a backstop for a mirror= that was not given; a \
                 repository is fetched from its primary mirror first"
            ));
        }
        Ok((self.primary, self.fallbacks))
    }
}

/// A mirror URL `fcage` can fetch from, refusing an `https://` one.
///
/// The library's own client speaks plain HTTP and reads `file://`, and an
/// `https://` mirror needs a fetcher that a program supplies as code, which a
/// command line cannot carry. Refused here, the mistake is a usage error naming
/// the flag, rather than a failure partway through a run that names a library
/// setting `fcage` has no flag for. Plain HTTP costs a signed archive nothing:
/// the signature authenticates whatever the transport delivers.
pub(crate) fn fetchable_mirror(flag: &str, url: String) -> Result<String, String> {
    if url
        .get(..8)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
    {
        return Err(format!(
            "{flag}: {url:?} is an https:// mirror, which fcage cannot fetch from; name the \
             archive over http://, which its signature authenticates, or a local copy over \
             file://"
        ));
    }
    Ok(url)
}

/// Parses a `--debian-repository` specification:
/// `suite=S mirror=URL [mirror-fallback=URL] [snapshot-fallback=URL]
/// [components=a,b] [keyring=PATH] [name=NAME] [trust-unsigned]
/// [allow-stale-release]`.
///
/// A `snapshot-fallback=` backstop is tried after every `mirror-fallback=`
/// one, as `--debian-snapshot-fallback` is after `--debian-mirror-fallback`.
fn parse_repository(spec: &str) -> Result<Repository, String> {
    let mut suite = None;
    let mut mirrors = MirrorSpec::default();
    let mut snapshots: Vec<String> = Vec::new();
    let mut components: Vec<String> = Vec::new();
    let mut keyring = None;
    let mut name = None;
    let mut trust_unsigned = false;
    let mut allow_stale = false;
    for (key, value) in spec_pairs("--debian-repository", spec)? {
        match key {
            "suite" => suite = Some(value.to_string()),
            "mirror" => mirrors.primary("--debian-repository", value)?,
            "mirror-fallback" => mirrors.fallback("--debian-repository", value)?,
            "snapshot-fallback" => {
                snapshots.push(fetchable_mirror("--debian-repository", value.to_string())?);
            }
            "components" => extend_comma(&mut components, value),
            "keyring" => keyring = Some(PathBuf::from(value)),
            "name" => name = Some(value.to_string()),
            "trust-unsigned" => trust_unsigned = bare_field("--debian-repository", key, value)?,
            "allow-stale-release" => allow_stale = bare_field("--debian-repository", key, value)?,
            other => {
                return Err(format!(
                    "--debian-repository: unknown field {other:?}; expected suite, mirror, \
                     mirror-fallback, snapshot-fallback, components, keyring, name, \
                     trust-unsigned, or allow-stale-release"
                ));
            }
        }
    }
    let suite = suite.ok_or("--debian-repository requires a suite= field".to_string())?;
    let (primary, fallbacks) = mirrors.finish("--debian-repository")?;
    if primary.is_none() && !snapshots.is_empty() {
        return Err(
            "--debian-repository: snapshot-fallback= names a backstop for a mirror= that was \
             not given; a repository is fetched from its primary mirror first"
                .to_string(),
        );
    }
    let mut builder = Repository::builder(suite)
        .trust_unsigned(trust_unsigned)
        .allow_stale_release(allow_stale);
    if let Some(primary) = primary {
        builder = builder.mirror(primary);
    }
    for fallback in fallbacks {
        builder = builder.mirror_fallback(fallback);
    }
    for snapshot in snapshots {
        builder = builder.snapshot_fallback(snapshot);
    }
    if !components.is_empty() {
        builder = builder.components(components);
    }
    if let Some(keyring) = keyring {
        builder = builder.keyring(keyring);
    }
    if let Some(name) = name {
        builder = builder.name(name);
    }
    builder
        .build()
        .map_err(|error| format!("--debian-repository: {}", ErrorChain::new(&error)))
}

/// Where an apk repository's trusted keys come from.
///
/// Resolved after the whole command line is read rather than as the flag is
/// parsed, because the bundled Alpine set is per architecture and
/// `--alpine-arch` may come later. The spelling is checked here; only the
/// lookup waits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AlpineKeys {
    /// The bundled Alpine set for the bootstrap's architecture.
    Alpine,
    /// The bundled postmarketOS key, which serves every architecture it
    /// publishes.
    PostmarketOs,
    /// A directory of PEM public keys, each held under its file name.
    Dir(PathBuf),
}

/// A `--alpine-repository` specification, read but not yet built.
///
/// Held in this shape for the same reason [`AlpineKeys`] is: a repository is
/// built once the architecture its keys are chosen by is known.
#[derive(Debug, Clone)]
pub(crate) struct AlpineRepositorySpec {
    pub(crate) release: String,
    /// The primary mirror, absent where the spec named none — which the library
    /// refuses, and is left to it so the refusal reads the same however the
    /// repository was configured.
    pub(crate) mirror: Option<String>,
    /// The backstops, in the order they were given.
    pub(crate) fallbacks: Vec<String>,
    pub(crate) components: Vec<String>,
    pub(crate) keys: AlpineKeys,
}

/// Reads a key-set selector: `alpine`, `postmarketos`, or a directory path.
///
/// A path is accepted without being examined, since whether a directory holds
/// usable keys is [`alpine_key_set`]'s question and its answer names the file.
/// An empty selector is not a path, though: read as one it names the working
/// directory, and the run ends at an io failure about a directory the caller
/// never typed rather than at the usage error it is.
///
/// [`alpine_key_set`]: crate::alpine_key_set
fn parse_alpine_keys(flag: &str, value: &str) -> Result<AlpineKeys, String> {
    Ok(match value {
        "alpine" => AlpineKeys::Alpine,
        "postmarketos" => AlpineKeys::PostmarketOs,
        "" => {
            return Err(format!(
                "{flag}: keys= names no key set; write 'alpine', 'postmarketos', or a directory \
                 of PEM public keys"
            ));
        }
        path => AlpineKeys::Dir(PathBuf::from(path)),
    })
}

/// Parses an `--alpine-repository` specification:
/// `release=R mirror=URL keys=SOURCE [mirror-fallback=URL] [components=a,b]`.
fn parse_alpine_repository(spec: &str) -> Result<AlpineRepositorySpec, String> {
    let mut release = None;
    let mut mirrors = MirrorSpec::default();
    let mut components: Vec<String> = Vec::new();
    let mut keys = None;
    for (key, value) in spec_pairs("--alpine-repository", spec)? {
        match key {
            "release" => release = Some(value.to_string()),
            "mirror" => mirrors.primary("--alpine-repository", value)?,
            "mirror-fallback" => mirrors.fallback("--alpine-repository", value)?,
            "components" => extend_comma(&mut components, value),
            "keys" => keys = Some(parse_alpine_keys("--alpine-repository", value)?),
            other => {
                return Err(format!(
                    "--alpine-repository: unknown field {other:?}; expected release, mirror, \
                     mirror-fallback, components, or keys"
                ));
            }
        }
    }
    let (primary, fallbacks) = mirrors.finish("--alpine-repository")?;
    Ok(AlpineRepositorySpec {
        release: release.ok_or("--alpine-repository requires a release= field".to_string())?,
        mirror: primary,
        fallbacks,
        components,
        // Unlike the primary, an additional repository has no default: its
        // signing key is its own, and the library refuses one without keys.
        keys: keys.ok_or(
            "--alpine-repository requires a keys= field, one of 'alpine', 'postmarketos', or a \
             directory of PEM public keys"
                .to_string(),
        )?,
    })
}

/// Consumes the next argument as the value a flag needs, or reports which flag
/// needed one.
///
/// A free function rather than a closure inside the main parser, because the
/// mode parsers are functions of their own and need the same message.
///
/// A value that names another flag is refused rather than consumed. `fcage
/// --remove-rootfs --identity-map=subordinate` would otherwise take the map's
/// spelling as the tree to delete, and report success having removed a path of
/// that name in the working directory instead. Every flag taking a separated
/// value has that shape, which is why the refusal is here rather than at any
/// one flag.
///
/// Only a name [`FLAGS`] holds is refused, so a value that merely begins with a
/// dash is still the caller's: `--gentoo-prefer-use -systemd` states a
/// preference against a flag and means what it looks like. A value that
/// genuinely is a flag's spelling is written joined, as `--export-to=--odd`.
/// `arity` decides whether the refusal offers that: a flag taking two values
/// has no joined form, so its refusal does not suggest one.
pub(crate) fn value_for(
    name: &str,
    needs: &str,
    arity: Arity,
    args: &mut dyn Iterator<Item = OsString>,
) -> Result<OsString, String> {
    let value = args
        .next()
        .ok_or_else(|| format!("{name} requires {needs}"))?;
    if named(&value).is_some() {
        let value = value.to_string_lossy();
        return Err(match arity {
            Arity::Two => format!(
                "{name} requires {needs}, and {value} names a flag; {name} has no joined \
                 form, so neither of its values can be spelled as a flag"
            ),
            Arity::Bare | Arity::One => format!(
                "{name} requires {needs}, and {value} names a flag; write it joined as \
                 {name}=VALUE where it is the value"
            ),
        });
    }
    Ok(value)
}

/// Converts a flag value to a `String`, requiring UTF-8.
///
/// The library's examples carry helpers answering the same questions as this,
/// [`value_for`], and [`flag_value`], and keep them because a crate's examples
/// cannot reach another crate's code, so sharing the argument-parsing functions
/// would mean publishing a crate for them. Each side owns the wording of its
/// own diagnostics.
pub(crate) fn into_string(name: &str, value: OsString) -> Result<String, String> {
    value
        .into_string()
        .map_err(|_| format!("{name} requires a valid UTF-8 value"))
}

/// Appends comma-separated items to `target`, trimming and dropping empties.
fn extend_comma(target: &mut Vec<String>, value: &str) {
    target.extend(
        value
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(str::to_string),
    );
}

/// Splits `--flag=value` syntax, preserving non-UTF-8 values.
pub(crate) fn flag_value(arg: &OsStr, prefix: &[u8]) -> Option<OsString> {
    arg.as_bytes()
        .strip_prefix(prefix)
        .map(|value| OsString::from_vec(value.to_vec()))
}

/// Parses a `--stdin` mode.
pub(crate) fn parse_stdin(value: &OsStr) -> Result<Stdio, String> {
    if value == "inherit" {
        Ok(Stdio::Inherit)
    } else if value == "null" {
        Ok(Stdio::Null)
    } else {
        Err(format!(
            "--stdin accepts 'inherit' or 'null', not {}",
            value.to_string_lossy()
        ))
    }
}

/// Parses a `--seccomp` value, which selects the curated posture.
fn parse_seccomp(value: &str, curated: &mut bool) -> Result<(), String> {
    match value {
        "curated" => {
            *curated = true;
            Ok(())
        }
        other => Err(format!(
            "--seccomp accepts 'curated', not {other:?}; name syscalls with \
             --seccomp-allow/--seccomp-deny or condition them with \
             --seccomp-allow-rule/--seccomp-deny-rule"
        )),
    }
}

/// Appends the comma-separated syscall names in `value` to `target`, resolved
/// to their numbers for the host architecture.
///
/// A value that names no syscall is refused, as `--seccomp-allow-rule ""` is.
/// It is almost always a variable that was never set, as in
/// `--seccomp-allow "$SYSCALLS"`, and reading it as an empty list would launch
/// without the filter the flag asked for, or under a profile's in its place.
fn parse_seccomp_names(flag: &str, value: &str, target: &mut Vec<i64>) -> Result<(), String> {
    let names: Vec<&str> = value
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .collect();
    if names.is_empty() {
        return Err(format!(
            "{flag} requires at least one syscall name, and {value:?} names none; an empty \
             value is what an unset variable expands to"
        ));
    }
    for name in names {
        target.push(resolve_syscall_name(flag, name)?);
    }
    Ok(())
}

/// Parses one `--seccomp-*-rule` value into a syscall number and its argument
/// conditions.
///
/// The value is a syscall name followed by comma-separated conditions, each a
/// space-separated set of `key=value` pairs mirroring a profile's `arg` entry:
/// `arg` (0 through 5, the entry's `index`), `len` (`dword` or `qword`), `op`
/// (`eq`, `ne`, `ge`, `gt`, `le`, `lt`, or `masked-eq`), `value`, and `mask`
/// (required only for `masked-eq`). Values are decimal or `0x`-prefixed hexadecimal. A rule
/// without conditions lists the syscall unconditionally.
fn parse_seccomp_rule(flag: &str, value: &str) -> Result<(i64, Vec<SeccompArg>), String> {
    let value = value.trim();
    let (name, rest) = match value.split_once(char::is_whitespace) {
        Some((name, rest)) => (name, rest.trim()),
        None => (value, ""),
    };
    if name.is_empty() {
        return Err(format!("{flag} requires a syscall name"));
    }
    let syscall = resolve_syscall_name(flag, name)?;
    let conditions = rest
        .split(',')
        .map(str::trim)
        .filter(|clause| !clause.is_empty())
        .map(|clause| parse_seccomp_condition(flag, clause))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((syscall, conditions))
}

/// Parses one `key=value` condition clause into a [`SeccompArg`].
fn parse_seccomp_condition(flag: &str, clause: &str) -> Result<SeccompArg, String> {
    let mut index: Option<u8> = None;
    let mut len: Option<SeccompArgLen> = None;
    let mut op: Option<String> = None;
    let mut value: Option<u64> = None;
    let mut mask: Option<u64> = None;

    for field in clause.split_whitespace() {
        let (key, raw) = field
            .split_once('=')
            .ok_or_else(|| format!("{flag}: expected key=value, not {field:?}"))?;
        match key {
            "arg" => {
                // A syscall has six argument registers; the library rejects a
                // larger index at build, but a parse-time check reports it
                // where the other usage errors are reported.
                let parsed = raw
                    .parse::<u8>()
                    .ok()
                    .filter(|index| *index <= 5)
                    .ok_or_else(|| format!("{flag}: arg must be 0 through 5, not {raw:?}"))?;
                index = Some(parsed);
            }
            "len" => {
                len = Some(match raw {
                    "dword" => SeccompArgLen::Dword,
                    "qword" => SeccompArgLen::Qword,
                    other => {
                        return Err(format!("{flag}: len must be dword or qword, not {other:?}"));
                    }
                });
            }
            "op" => op = Some(raw.to_string()),
            "value" => value = Some(parse_u64_literal(flag, "value", raw)?),
            "mask" => mask = Some(parse_u64_literal(flag, "mask", raw)?),
            other => return Err(format!("{flag}: unknown condition key {other:?}")),
        }
    }

    let index = index.ok_or_else(|| format!("{flag}: a condition needs arg="))?;
    let len = len.ok_or_else(|| format!("{flag}: a condition needs len= (dword or qword)"))?;
    let op = op.ok_or_else(|| format!("{flag}: a condition needs op="))?;
    let value = value.ok_or_else(|| format!("{flag}: a condition needs value="))?;

    // The mask belongs to masked-eq alone: required there, rejected elsewhere,
    // the same rule the profile applies.
    let compare = match op.as_str() {
        "masked-eq" => SeccompCompare::MaskedEq(
            mask.ok_or_else(|| format!("{flag}: op=masked-eq needs mask="))?,
        ),
        simple => {
            if mask.is_some() {
                return Err(format!("{flag}: mask= is only valid with op=masked-eq"));
            }
            match simple {
                "eq" => SeccompCompare::Eq,
                "ne" => SeccompCompare::Ne,
                "ge" => SeccompCompare::Ge,
                "gt" => SeccompCompare::Gt,
                "le" => SeccompCompare::Le,
                "lt" => SeccompCompare::Lt,
                other => {
                    return Err(format!(
                        "{flag}: op must be eq, ne, ge, gt, le, lt, or masked-eq, not {other:?}"
                    ));
                }
            }
        }
    };

    Ok(SeccompArg::new(index, len, compare, value))
}

/// Parses a decimal or `0x`-prefixed hexadecimal `u64` for a condition field.
fn parse_u64_literal(flag: &str, field: &str, raw: &str) -> Result<u64, String> {
    let parsed = match raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => raw.parse::<u64>(),
    };
    parsed.map_err(|_| format!("{flag}: {field} must be a number (decimal or 0x hex), not {raw:?}"))
}

/// Resolves a syscall name to its number for the host architecture, through
/// [`SeccompRules::syscall`], the table a profile's names resolve through.
fn resolve_syscall_name(flag: &str, name: &str) -> Result<i64, String> {
    SeccompRules::syscall(name).ok_or_else(|| format!("{flag}: unknown syscall {name:?}"))
}

/// Reconciles the seccomp flags into a single policy, or `None` when none were
/// given.
///
/// The curated roster is a deny-list, which the deny flags extend. An allow-list
/// and a deny-list are opposite postures and cannot be combined, the curated
/// roster included, the same constraint a profile enforces.
fn assemble_seccomp(
    curated: bool,
    allow: Vec<i64>,
    deny: Vec<i64>,
    allow_rules: Vec<(i64, Vec<SeccompArg>)>,
    deny_rules: Vec<(i64, Vec<SeccompArg>)>,
) -> Result<Option<SeccompPolicy>, String> {
    let allow_side = !allow.is_empty() || !allow_rules.is_empty();
    let deny_side = !deny.is_empty() || !deny_rules.is_empty();

    if curated && allow_side {
        return Err(
            "--seccomp curated is a deny-list, which --seccomp-allow and \
             --seccomp-allow-rule cannot extend"
                .to_string(),
        );
    }
    if allow_side && deny_side {
        return Err(
            "--seccomp-allow/--seccomp-allow-rule cannot be combined with \
             --seccomp-deny/--seccomp-deny-rule"
                .to_string(),
        );
    }

    let (bare, rules) = if allow_side {
        (SeccompRules::allowing(allow), allow_rules)
    } else if curated {
        let rules = deny
            .into_iter()
            .fold(SeccompRules::curated(), |rules, syscall| {
                rules.rule(syscall, [])
            });
        (rules, deny_rules)
    } else if deny_side {
        (SeccompRules::denying(deny), deny_rules)
    } else {
        return Ok(None);
    };
    let policy = rules
        .into_iter()
        .fold(bare, |rules, (syscall, conditions)| {
            rules.rule(syscall, conditions)
        });
    Ok(Some(SeccompPolicy::Rules(policy)))
}

/// What the seccomp flags add to whichever policy stands, rather than
/// replacing it: `--seccomp-errno`'s answers and `--seccomp-relax`'s
/// relaxations.
#[derive(Debug, Default)]
pub(crate) struct Joining {
    /// The `--seccomp-errno` answers.
    pub(crate) errnos: Vec<(i64, u16)>,
    /// The syscalls `--seccomp-relax` takes out of the curated roster.
    pub(crate) relaxed: Vec<i64>,
}

impl Joining {
    /// Whether nothing joins.
    fn is_empty(&self) -> bool {
        self.errnos.is_empty() && self.relaxed.is_empty()
    }
}

/// The seccomp policy a launch sets, or `None` to leave the one it has.
///
/// `flags` is the policy the allow, deny and curated flags assembled, which
/// replaces a profile's as every flag given beside a profile overrides it.
/// `joining` joins whichever policy then stands: the flags', or else the
/// profile's, `beneath`. An errno beside a profile's allow-list therefore
/// answers its syscall without discarding the list, and a relaxation beside a
/// profile's curated roster relaxes it. With neither policy, the errnos make a
/// deny side of their own, refusing only what they name; a relaxation needs a
/// roster to relax. A precompiled program, which neither the flags nor a
/// profile spell, cannot be extended by either.
pub(crate) fn compose_seccomp(
    flags: Option<SeccompPolicy>,
    joining: Joining,
    beneath: Option<&SeccompPolicy>,
) -> Result<Option<SeccompPolicy>, String> {
    if joining.is_empty() {
        return Ok(flags);
    }
    let rules = match (flags, beneath) {
        (Some(SeccompPolicy::Rules(rules)), _) => rules,
        (None, Some(SeccompPolicy::Rules(rules))) => rules.clone(),
        (None, None) if joining.relaxed.is_empty() => SeccompRules::denying([]),
        (None, None) => {
            return Err(
                "--seccomp-relax relaxes the curated roster: give --seccomp curated, \
                        or a profile whose seccomp policy starts from it"
                    .to_string(),
            );
        }
        _ => {
            return Err(
                "--seccomp-errno and --seccomp-relax cannot be added to a precompiled seccomp \
                 program"
                    .to_string(),
            );
        }
    };
    let rules = joining
        .errnos
        .into_iter()
        .fold(rules, |rules, (syscall, errno)| {
            rules.errno_for(syscall, errno)
        });
    let rules = joining
        .relaxed
        .into_iter()
        .fold(rules, |rules, syscall| rules.relax(syscall));
    Ok(Some(SeccompPolicy::Rules(rules)))
}

/// Parses one `--seccomp-errno` value, `SYSCALL=ERRNO`, into the syscall's
/// number and the errno's.
///
/// The errno is read by [`SeccompRules::errno`]: a name such as `ENOSYS`, in
/// any letter case, through the table a profile's `errno` entries resolve
/// through, or a number a failed syscall can report. Zero is refused, since the
/// command would read it as a success the syscall never performed.
fn parse_seccomp_errno(flag: &str, value: &str) -> Result<(i64, u16), String> {
    let (name, errno) = value
        .split_once('=')
        .ok_or_else(|| format!("{flag} expects SYSCALL=ERRNO, not {value:?}"))?;
    let syscall = resolve_syscall_name(flag, name.trim())?;
    let errno = errno.trim();
    let number = SeccompRules::errno(errno).ok_or_else(|| {
        format!(
            "{flag}: {errno:?} is not an errno a syscall can fail with; name one, such as \
             ENOSYS, or give its number, from 1 to 4095"
        )
    })?;
    Ok((syscall, number))
}

/// Parses a comma-separated `--landlock-scope` list into scopes; an empty
/// list is no scope at all.
fn parse_scopes(value: &str) -> Result<Vec<LandlockScope>, String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(|name| name.parse::<LandlockScope>().map_err(|err| err.to_string()))
        .collect()
}

/// Parses a port number: a `--landlock-bind` or `--landlock-connect` grant's
/// TCP port, a `--netstack-host-port` mapping's TCP and UDP port, or the guest
/// side of a `--netstack-publish`.
///
/// The value is a decimal port in `0..=65535`. What port 0 means is each flag's
/// own: with `--landlock-bind` it permits binding to a kernel-assigned
/// ephemeral port.
fn parse_port(flag: &str, value: &str) -> Result<u16, String> {
    value
        .parse::<u16>()
        .map_err(|_| format!("{flag} requires a port in 0..=65535, not {value:?}"))
}

/// Parses a comma-separated `--keep-caps` list into capabilities.
///
/// Each name is parsed by the library's [`Capability`] `FromStr`, which
/// accepts the kebab or snake form with or without a `cap-`/`cap_` prefix
/// (`net-bind-service`, `CAP_SYS_ADMIN`).
fn parse_caps(value: &str) -> Result<Vec<Capability>, String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(|name| name.parse::<Capability>().map_err(|err| err.to_string()))
        .collect()
}

/// Parses a positive decimal duration in seconds.
pub(crate) fn parse_seconds(name: &str, value: &OsStr) -> Result<Duration, String> {
    let seconds: f64 = value
        .to_str()
        .and_then(|value| value.parse().ok())
        .ok_or(format!("{name} requires a number of seconds"))?;
    duration_of_seconds(name, seconds)
}

/// `seconds` as a duration, where it is a positive number of seconds the clock
/// can hold and at least a nanosecond: what `--timeout` and `--kill-after` take,
/// and a session's exec request in its own `timeout` and `kill-after`. `name`
/// is what the refusal names.
pub(crate) fn duration_of_seconds(name: &str, seconds: f64) -> Result<Duration, String> {
    if !seconds.is_finite() || seconds <= 0.0 {
        return Err(format!("{name} requires a positive number of seconds"));
    }
    let duration =
        Duration::try_from_secs_f64(seconds).map_err(|_| format!("{name} is too large"))?;
    // A positive number below a nanosecond rounds to no time at all, which
    // would expire before the command started.
    if duration.is_zero() {
        return Err(format!("{name} requires at least a nanosecond"));
    }
    Ok(duration)
}

/// Helpers the unit tests of fcage's command line share: an argument list
/// parsed, refused, or taken as a run.
#[cfg(test)]
pub(crate) mod fixture {
    use std::ffi::OsString;

    use ferroday_cage::{NetStack, NetStackError, SeccompPolicy};

    use super::{Invocation, Options, parse, resolve_syscall_name};
    use crate::netstack_builder;

    /// Parses an argument list given as string slices.
    pub(crate) fn parse_args(args: &[&str]) -> Result<Invocation, String> {
        parse(args.iter().map(OsString::from))
    }

    /// The usage error `args` produces, panicking if it is accepted instead.
    pub(crate) fn parse_error(args: &[&str]) -> String {
        match parse_args(args) {
            Err(message) => message,
            Ok(_) => panic!("{args:?} should be refused"),
        }
    }

    /// The options of a parsed invocation, or a panic naming what went wrong.
    pub(crate) fn run_options(args: &[&str]) -> Box<Options> {
        match parse_args(args) {
            Ok(Invocation::Run(options)) => options,
            Ok(_) => panic!("{args:?} should parse as a run"),
            Err(error) => panic!("{args:?} should parse: {error}"),
        }
    }

    /// The syscall number for a name on the host, for test expectations.
    pub(crate) fn sysno(name: &str) -> i64 {
        resolve_syscall_name("--test", name).expect("a known syscall name")
    }

    /// The rules a composed policy holds, rendered for comparison.
    pub(crate) fn rules_of(policy: Option<SeccompPolicy>) -> String {
        match policy {
            Some(SeccompPolicy::Rules(rules)) => format!("{rules:?}"),
            Some(_) => panic!("the policy is not a rule set"),
            None => panic!("no policy was composed"),
        }
    }

    /// Parses a command line, expecting a run invocation.
    pub(crate) fn parse_run(args: &[&str]) -> Result<Options, String> {
        match parse(args.iter().map(|arg| OsString::from(*arg)))? {
            Invocation::Run(options) => Ok(*options),
            _ => panic!("expected a run invocation"),
        }
    }

    /// The stack the `--netstack-*` flags in `options` compose with no
    /// profile beneath them.
    pub(crate) fn flags_stack(options: &Options) -> Result<NetStack, NetStackError> {
        netstack_builder(options, NetStack::builder()).build()
    }
}

#[cfg(test)]
mod tests;
