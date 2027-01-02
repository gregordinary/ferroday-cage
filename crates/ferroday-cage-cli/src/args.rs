//! `fcage`'s command line: the table of every flag it takes, the help built
//! from it, and the parse that turns an argument list into an [`Invocation`],
//! with the parsers of each flag's value.
//!
//! [`FLAGS`] declares each flag once: its spelling, what it takes, the modes
//! that take it and what `--help` says of it. The parser, the help and the
//! suggestion of a flag's nearest spelling all read that one table.

mod flags;
mod help;
mod seccomp;
mod values;

pub(crate) use help::usage;
pub(crate) use seccomp::{Joining, compose_seccomp};
use values::comma_items;
pub(crate) use values::{
    AlpineKeys, AlpineRepositorySpec, DebianRepositorySpec, duration_of_seconds, parsed,
};

use std::ffi::{OsStr, OsString};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::time::Duration;

use ferroday_cage::provision::debian::Priority;
use ferroday_cage::{
    Capability, CgroupLimit, DestinationRule, FsAccess, Identity, IdentityMap, LandlockScope,
    Limit, Mount, NetAccess, Network, PresentedIdentity, Resource, SeccompArg, SeccompPolicy,
    Stdio,
};

use crate::forward;
use crate::launch::ExplainQuery;
use crate::modes::{
    ApplyChangesRequest, ApproveRequest, ChangesArgs, ChangesRequest, DebianKeyringRequest,
    ExecRequest, ExportArgs, ExportRequest, GentooInstalledRequest, GentooPackagesRequest,
    GentooVariantsRequest, HostReportRequest, ListingArgs, PrintProfileRequest, RemovalArgs,
    RemoveRequest, apply_changes_invocation, approve_invocation, changes_invocation,
    debian_keyring_invocation, exec_invocation, export_invocation, gentoo_installed_invocation,
    gentoo_packages_invocation, gentoo_variants_invocation, host_report_invocation,
    print_profile_invocation, removal_invocation,
};
use flags::{Arity, FLAGS, Flag, Mode, Take};
use help::{mode_conflict, unrecognized_option};
use seccomp::assemble_seccomp;

/// Sets on `$builder` each of the settings `$options` holds, by the method of
/// the option's name, or of the name after `as` where the two differ. A setting
/// no flag gave is left as the builder has it: a profile's, or the library's
/// default.
macro_rules! set_each {
    ($builder:ident, $options:expr, [$($option:ident $(as $setting:ident)?),+ $(,)?]) => {
        $(if let Some(value) = $options.$option {
            $builder = set_each!(@set $builder, value, $option $($setting)?);
        })+
    };
    (@set $builder:ident, $value:ident, $setting:ident) => {
        $builder.$setting($value)
    };
    (@set $builder:ident, $value:ident, $option:ident $setting:ident) => {
        $builder.$setting($value)
    };
}
pub(crate) use set_each;

/// A parsed command line.
pub(crate) enum Invocation {
    /// Launch a sandbox.
    Run(Box<Options>),
    /// Delete a provisioned rootfs or an overlay upper, under the identity map
    /// it was written under.
    Remove(RemoveRequest),
    /// Print the stage3 variants an architecture publishes.
    GentooVariants(GentooVariantsRequest),
    /// Print what the binhost publishes for an architecture.
    GentooPackages(GentooPackagesRequest),
    /// Print what a Gentoo root already has installed, from its own database.
    GentooInstalled(GentooInstalledRequest),
    /// Print what each Gentoo release certificate the vendored keyring trusts
    /// can still be trusted to do, and until when.
    GentooKeyring,
    /// Print what each certificate of the Debian archive keyring can still be
    /// trusted to do, and until when.
    DebianKeyring(DebianKeyringRequest),
    /// Print what this host offers a sandbox.
    HostReport(HostReportRequest),
    /// Print the one profile that several compose.
    PrintProfile(PrintProfileRequest),
    /// Write a provisioned rootfs to a tar archive, under the identity map it
    /// was written under.
    Export(ExportRequest),
    /// Print what a run wrote through an overlay.
    Changes(ChangesRequest),
    /// Write what a run wrote through an overlay into a tree.
    ApplyChanges(ApplyChangesRequest),
    /// Run a command in the sandbox a session holds.
    Exec(ExecRequest),
    /// Put what a run's network stack asks to a person at a terminal.
    Approve(ApproveRequest),
    Help,
    Version,
    /// Print the AppArmor profile this `fcage` ships with.
    AppArmorProfile,
}

/// What the flags say of the process a launch runs, the settings a sandbox's
/// command and a restriction's are given alike, which the launch applies to
/// either builder by one sequence.
#[derive(Default)]
pub(crate) struct ProcessArgs {
    /// The command and its arguments, as they followed the flags.
    pub(crate) command_line: Vec<OsString>,
    pub(crate) base_env: Option<bool>,
    pub(crate) setenv: Vec<(OsString, OsString)>,
    pub(crate) chdir: Option<PathBuf>,
    pub(crate) stdin: Option<Stdio>,
    pub(crate) rlimits: Vec<(Resource, Limit, Limit)>,
    pub(crate) cgroup_parent: Option<PathBuf>,
    pub(crate) cgroup_limits: Vec<CgroupLimit>,
    pub(crate) cgroup_required: Option<bool>,
    /// `--stop-with-caller` or `--no-stop-with-caller`, where given. `None`
    /// like every other toggle, so a profile's setting survives: the default
    /// is applied where the profile is known rather than at the parse.
    pub(crate) stop_with_caller: Option<bool>,
    pub(crate) allow_vsock: Option<bool>,
    /// The `--landlock-ro`, `--landlock-rw`, `--landlock-fs`, and
    /// `--landlock-unix` grants, in the order given.
    pub(crate) landlock: Vec<(PathBuf, FsAccess)>,
    pub(crate) landlock_net: Vec<(u16, NetAccess)>,
    pub(crate) landlock_scope: Option<Vec<LandlockScope>>,
    pub(crate) landlock_resolve_unix: Option<bool>,
    /// `--seccomp-reports` or `--no-seccomp-reports`, where given.
    pub(crate) seccomp_reports: Option<bool>,
}

/// What the flags say of a bootstrap from an archive of packages, which
/// Debian's flags and Alpine's say alike: each setting under the name both
/// layers' builders give it.
#[derive(Clone, Default)]
pub(crate) struct ArchiveArgs {
    pub(crate) architecture: Option<String>,
    pub(crate) mirror: Option<String>,
    pub(crate) mirror_fallback: Vec<String>,
    pub(crate) components: Vec<String>,
    pub(crate) include: Vec<String>,
    pub(crate) exclude: Vec<String>,
    /// The file the plan to install is read from.
    pub(crate) plan: Option<PathBuf>,
    /// The file the plan to hold versions to is read from.
    pub(crate) pin: Option<PathBuf>,
    pub(crate) extract_only: bool,
    pub(crate) cache_dir: Option<PathBuf>,
    pub(crate) pre_configure_overlay: Option<PathBuf>,
    pub(crate) identity_map: Option<IdentityMap>,
    pub(crate) source_date_epoch: Option<i64>,
}

/// Everything a command line configures: a launch's settings, and beside them
/// what each other mode takes of its own. Toggles are three-state: `None`
/// leaves the profile's (or library's) value in place.
#[derive(Default)]
pub(crate) struct Options {
    /// The `--profile` files, in the order given, or the one
    /// `--restricted-profile`.
    pub(crate) profiles: Vec<PathBuf>,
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
    /// `--tar-list-disagreement`.
    pub(crate) tar_list_disagreement: Option<ferroday_cage::provision::ListDisagreement>,
    pub(crate) provision_debian: Option<String>,
    /// What the `--debian-*` flags say that the `--alpine-*` ones say too.
    pub(crate) debian: ArchiveArgs,
    pub(crate) debian_keyring: Option<PathBuf>,
    pub(crate) debian_snapshot_fallback: Vec<String>,
    pub(crate) debian_base_priority: Option<Priority>,
    pub(crate) debian_trust_unsigned: bool,
    pub(crate) debian_allow_stale_release: bool,
    pub(crate) debian_repositories: Vec<DebianRepositorySpec>,
    pub(crate) provision_alpine: Option<String>,
    /// What the `--alpine-*` flags say that the `--debian-*` ones say too.
    pub(crate) alpine: ArchiveArgs,
    pub(crate) alpine_keys: Option<AlpineKeys>,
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
    /// What the flags say of the process the launch runs.
    pub(crate) process: ProcessArgs,
    pub(crate) path_lookup: Option<bool>,
    pub(crate) read_only_rootfs: Option<bool>,
    pub(crate) noexec_writable: Option<bool>,
    /// What the mount flags spell, `--bind`, `--ro-bind`, `--bind-noexec`,
    /// `--ro-bind-noexec`, `--raw-mount`, `--symlink`, `--hide`,
    /// `--hide-matching`, `--read-only` and `--overlay-tree`, in one sequence,
    /// so they apply in the order they appear on the command line: the same
    /// declaration-order rule the library's `[[mount]]` array follows.
    pub(crate) mounts: Vec<Mount>,
    pub(crate) overlay_lowers: Vec<PathBuf>,
    pub(crate) overlay_upper: Option<PathBuf>,
    pub(crate) overlay_work: Option<PathBuf>,
    pub(crate) identity_map: Option<IdentityMap>,
    pub(crate) run_as: Option<Identity>,
    pub(crate) present_as: Option<PresentedIdentity>,
    pub(crate) hostname: Option<OsString>,
    /// Whether to allocate a pseudoterminal for the sandbox and relay it.
    pub(crate) terminal: bool,
    pub(crate) timeout: Option<Duration>,
    /// `--kill-after`, where given: the grace between terminate and kill,
    /// which is [`KILL_AFTER`] where it is not.
    pub(crate) kill_after: Option<Duration>,
    /// Whether `fcage` ends when the process that started it does.
    pub(crate) die_with_parent: bool,
    pub(crate) network: Option<Network>,
    pub(crate) pid_namespace: Option<bool>,
    pub(crate) mount_proc: Option<bool>,
    pub(crate) mount_dev: Option<bool>,
    pub(crate) mount_tmp: Option<bool>,
    pub(crate) tmp_size: Option<u64>,
    pub(crate) shm_size: Option<u64>,
    pub(crate) resolv_conf: Option<bool>,
    pub(crate) nameservers: Vec<IpAddr>,
    pub(crate) resolver_wait: Option<Duration>,
    pub(crate) managed_mounts: Option<bool>,
    pub(crate) mount_filter: Option<bool>,
    pub(crate) seccomp: Option<SeccompPolicy>,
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
    /// `--print-plan`: print the packages the provisioning run resolves to
    /// rather than installing them.
    pub(crate) print_plan: bool,
    /// `--explain`: each thing to say what the launch would decide about,
    /// rather than launching.
    pub(crate) explain: Vec<ExplainQuery>,
    /// Every flag given, by its name in the table, in the order given, which
    /// an explanation names a setting's flag from.
    pub(crate) given: Vec<&'static str>,
    /// `--json`: print the resolved inputs, or the explanations, as JSON.
    pub(crate) json: bool,
    /// `--events`: where the run says what it has to say, as events.
    pub(crate) events: Option<PathBuf>,
    /// `--serve`: the socket a session serves on, in place of a command.
    pub(crate) serve: Option<PathBuf>,
    /// `--serve-until-closed`: the input whose end ends the session.
    pub(crate) serve_until_closed: Option<PathBuf>,
    pub(crate) netstack: bool,
    pub(crate) netstack_cidr: Option<ferroday_cage::GuestSubnetV4>,
    pub(crate) netstack_cidr6: Option<ferroday_cage::GuestSubnetV6>,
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
    pub(crate) netstack_report_servers: Option<bool>,
    /// `--netstack-learn`: the file the allow rules that admit what the run
    /// reached are written to.
    pub(crate) netstack_learn: Option<PathBuf>,
    /// `--netstack-ask`: the socket whose clients the stack asks before it
    /// refuses a destination no rule matches.
    pub(crate) netstack_ask: Option<PathBuf>,
    /// `--netstack-ask-timeout`: how long it waits for an answer.
    pub(crate) netstack_ask_timeout: Option<Duration>,
    /// `--approve`: the socket whose requests a person answers.
    pub(crate) approve: Option<PathBuf>,
    /// The `--forward-loopback` listeners, each with its target on the host.
    pub(crate) forwards: Vec<(SocketAddr, forward::Target)>,
    /// What the Gentoo listings take of their own.
    pub(crate) listing: ListingArgs,
    /// What a removal takes of its own.
    pub(crate) removal: RemovalArgs,
    /// What an export takes of its own.
    pub(crate) export: ExportArgs,
    /// What `--changes` and `--apply-changes` take of their own.
    pub(crate) changes: ChangesArgs,
    /// The serving session's socket an `--exec` names, the one setting it
    /// takes of its own.
    pub(crate) exec_socket: Option<PathBuf>,
}

/// The capability posture requested on the command line.
pub(crate) enum CapsChoice {
    /// Drop every capability.
    DropAll,
    /// Keep only these, dropping the rest.
    Keep(Vec<Capability>),
}

/// The grace between terminate and kill where `--kill-after` gives none, as
/// its help states it.
pub(crate) const KILL_AFTER: Duration = Duration::from_secs(10);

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
                // An option this does not know: not a mode, and the walk is
                // where it is reported.
                continue;
            }
            // The command.
            break;
        };
        if selected.is_none() {
            selected = flag.selected();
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
///
/// The argument is read as bytes, so a joined value that is not UTF-8, a path
/// as readily as any, reaches the flag it was given to, which takes it or
/// refuses it as it does a separated one.
fn named(arg: &OsStr) -> Option<&'static Flag> {
    let arg = arg.as_bytes();
    if let Some(flag) = FLAGS.iter().find(|flag| flag.long.as_bytes() == arg) {
        return Some(flag);
    }
    let name = &arg[..arg.iter().position(|&byte| byte == b'=')?];
    FLAGS
        .iter()
        .find(|flag| flag.long.as_bytes() == name && flag.arity() == Arity::One)
}

/// Applies one flag to the options the walk is building.
///
/// `joined` is the value written after an `=`, where it was; the lookup only
/// splits one off for a flag that takes exactly one value.
fn apply_flag(
    flag: &Flag,
    options: &mut Options,
    joined: Option<OsString>,
    args: &mut dyn Iterator<Item = OsString>,
) -> Result<(), String> {
    options.given.push(flag.long);
    match flag.take {
        Take::Bare(set) => {
            set(options);
            Ok(())
        }
        Take::One(set) => {
            let value = match joined {
                Some(value) => not_empty(flag, value)?,
                None => value_for(flag, args)?,
            };
            set(options, flag.long, value)
        }
        Take::Two(set) => {
            let first = value_for(flag, args)?;
            let second = value_for(flag, args)?;
            set(options, flag.long, first, second)
        }
        // The walk applies a flag only where its mode takes it, so this is a
        // flag a mode takes that the table gives nothing to do: refused as
        // what it is to every walk that meets it.
        Take::Refused(_) => Err(unrecognized_option(OsStr::new(flag.long))),
    }
}

/// Parses the command line, excluding the program name.
pub(crate) fn parse(args: impl Iterator<Item = OsString>) -> Result<Invocation, String> {
    let args: Vec<OsString> = args.collect();
    // A mode is a program of its own behind the same name, so it is recognized
    // before any flag is read, and the walk takes only the flags that name it
    // among their modes. That is what keeps the modes in step with the table:
    // a flag added to a launch is refused alongside --remove-rootfs, rather
    // than being silently accepted and then ignored by a removal that never
    // reads it.
    let mode = selected_mode(&args).unwrap_or(Mode::Launch);
    let (options, applied) = match walk(mode, args)? {
        Walked::Answered(invocation) => return Ok(invocation),
        Walked::Applied(options, applied) => (*options, applied),
    };
    match mode {
        Mode::Launch => launch_invocation(options, applied),
        Mode::GentooVariants => Ok(gentoo_variants_invocation(options)),
        Mode::GentooPackages => gentoo_packages_invocation(options),
        Mode::GentooInstalled => Ok(gentoo_installed_invocation(options)),
        // The keyring's horizon reads the keyring the crate vendors and nothing
        // else, so it takes no settings at all: there is no mirror to name and
        // no network to reach.
        Mode::GentooKeyring => Ok(Invocation::GentooKeyring),
        Mode::DebianKeyring => Ok(debian_keyring_invocation(options)),
        Mode::HostReport => host_report_invocation(options),
        Mode::PrintProfile => print_profile_invocation(options),
        Mode::Remove => removal_invocation(options),
        Mode::Export => Ok(export_invocation(options)),
        Mode::Changes => changes_invocation(options),
        Mode::ApplyChanges => apply_changes_invocation(options),
        Mode::Exec => exec_invocation(options),
        Mode::Approve => Ok(approve_invocation(options)),
        // The profile is the same text wherever it is printed, so the mode
        // takes no settings.
        Mode::AppArmorProfile => Ok(Invocation::AppArmorProfile),
    }
}

/// What the flag that selected a mode was given, which `setting` holds.
///
/// A mode is walked for only where [`selected_mode`] found a flag that selects
/// it, and it passes over exactly the arguments the walk takes as values. The
/// walk therefore either refused the command line before that flag or applied
/// it, and a mode's invocation is built only once it applied it.
pub(crate) fn selected<T>(setting: Option<T>) -> T {
    setting.expect("the walk applied the flag that selected its mode")
}

/// What a walk of a command line came to.
enum Walked {
    /// `--help` or `--version`, which is the whole of what the command line
    /// asks.
    Answered(Invocation),
    /// The options the flags built, and the flags, in the order they were
    /// applied.
    Applied(Box<Options>, Vec<&'static Flag>),
}

/// Walks a command line as `mode` reads it, applying each flag the mode takes
/// to one set of options.
///
/// A mode takes the flags that name it among their `modes`, each read as its
/// table entry says: its value, in either form, and what it does with it. Any
/// other argument is refused as the mode refuses it: a launch by the help's
/// suggestion over every flag a launch takes, and another mode by the same
/// suggestion over its own, naming itself.
///
/// A launch and `--exec` take a command after their flags, which begins at
/// `--` or at the first argument that is neither a flag nor a flag's value.
/// Everything from there on is the command's, so `--help` and `--version` are
/// answered only where they come before it. A mode without a command takes no
/// positional argument, so nothing in its command line can legitimately be
/// either word: it is answered wherever it is, which is what stops a flag from
/// taking it as its value, as `fcage --remove-rootfs --help` would otherwise
/// take it as the tree to delete.
fn walk(mode: Mode, args: Vec<OsString>) -> Result<Walked, String> {
    let takes_command = mode.takes_command();
    if !takes_command && let Some(answer) = help_or_version(&args) {
        return Ok(Walked::Answered(answer));
    }
    // The flags the walk applied, in order, for the checks a launch makes once
    // it is done. A value is the flag's, whatever it looks like, so only what
    // the walk took as a flag is a flag here.
    let mut applied: Vec<&'static Flag> = Vec::new();
    let mut options = Box::<Options>::default();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if takes_command {
            if arg == "-h" || arg == "--help" {
                return Ok(Walked::Answered(Invocation::Help));
            }
            if arg == "-V" || arg == "--version" {
                return Ok(Walked::Answered(Invocation::Version));
            }
            if arg == "--" {
                options.process.command_line.extend(args);
                break;
            }
        }
        let flag = named(&arg);
        if let Some(flag) = flag.filter(|flag| flag.modes.contains(&mode)) {
            // The joined form's value, where the argument carries one. The
            // lookup only matches a joined argument against a flag that takes
            // exactly one value, so this is `Some` for those and nothing else.
            let joined = joined_value(flag, &arg);
            apply_flag(flag, &mut options, joined, &mut args)?;
            applied.push(flag);
            continue;
        }
        let option = arg.as_bytes().starts_with(b"-") && arg != "-";
        if takes_command && !option {
            // The first positional argument is the command; everything after
            // it belongs to the command, dashes included.
            options.process.command_line.push(arg);
            options.process.command_line.extend(args);
            break;
        }
        return Err(match (mode, flag) {
            // A flag of another mode, written before a launch's command. The
            // pre-scan routed nothing here, so it is one that belongs to a mode
            // without selecting it, and the message names the mode rather than
            // suggesting the spelling that was just refused.
            (Mode::Launch, Some(flag)) => unrecognized_option(OsStr::new(flag.long)),
            (Mode::Launch, None) => unrecognized_option(&arg),
            _ => {
                let vocabulary: Vec<&str> = FLAGS
                    .iter()
                    .filter(|flag| flag.modes.contains(&mode))
                    .map(|flag| flag.long)
                    .collect();
                let name = mode_name(mode, &applied, args.as_slice());
                mode_conflict(&arg, name, &vocabulary)
            }
        });
    }
    Ok(Walked::Applied(options, applied))
}

/// How `mode` names itself in a refusal: the first flag given that selects it,
/// whole or joined, among those `applied` and then in the `rest` of the command
/// line, or else the first flag that does.
///
/// A mode two flags select, a removal's, is named by the one the caller
/// wrote.
fn mode_name(mode: Mode, applied: &[&'static Flag], rest: &[OsString]) -> &'static str {
    let given = applied.iter().copied();
    let to_come = rest.iter().filter_map(|arg| named(arg));
    given
        .chain(to_come)
        .chain(FLAGS)
        .find(|flag| flag.selected() == Some(mode))
        .map_or("", |flag| flag.long)
}

/// A launch's invocation, from the options its flags built and the flags, in
/// the order they were applied.
fn launch_invocation(
    mut options: Options,
    applied: Vec<&'static Flag>,
) -> Result<Invocation, String> {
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
    if options.kill_after.is_some() && options.timeout.is_none() && options.serve.is_none() {
        return Err("--kill-after requires --timeout or --serve".to_string());
    }

    // A launch prints no listing but the resolved inputs, so `--json` has
    // nothing else to change. What a launch says of its own as JSON is the
    // event stream's.
    if options.json && !options.print_resolved && options.explain.is_empty() {
        return Err(
            "--json requires --print-resolved or --explain, the listings a launch prints; \
             --events writes what a launch says as JSON"
                .to_string(),
        );
    }
    // Each prints in place of the launch, and one run prints one listing.
    if !options.explain.is_empty() {
        refused_beside(
            "--explain",
            &[(
                options.print_resolved,
                "--print-resolved",
                "each prints its own listing in place of the launch",
            )],
        )?;
    }

    // A terminal is all three of the command's standard streams, so a stated
    // disposition for any of them means two different things were asked for.
    // The library refuses the same combination at the launch; naming it here
    // makes it the usage error it is, and names both flags.
    if options.terminal && matches!(options.process.stdin, Some(Stdio::Null)) {
        return Err("--terminal cannot be used with --stdin null".to_string());
    }

    if options.restrict {
        // A restriction knows nothing of a rootfs or namespaces, so a flag
        // that configures one is a contradiction. The table says which flags a
        // restriction takes, and the help lists them from the same field.
        if let Some(flag) = applied.iter().find(|flag| !flag.restriction) {
            return Err(format!("{} cannot be used with --restrict", flag.long));
        }
        if options.process.command_line.is_empty() {
            return Err("no command given".to_string());
        }
        // A restriction with nothing to enforce would run a plain host process
        // while appearing to sandbox it. The library rejects that too, but as a
        // launch error; catching it here makes it the usage error it is.
        if options
            .process
            .landlock
            .iter()
            .all(|(_, access)| *access == FsAccess::RESOLVE_UNIX)
            && options.process.landlock_net.is_empty()
            && options.seccomp.is_none()
            && options.seccomp_errno.is_empty()
            && options.seccomp_relax.is_empty()
        {
            return Err(
                "--restrict requires at least one grant: a --landlock-ro, --landlock-rw, \
                 --landlock-fs, --landlock-bind or --landlock-connect rule, or a seccomp filter; \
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
        if !options.process.command_line.is_empty() {
            return Err("--serve takes no command: each exec request names its own".to_string());
        }
        refused_beside(
            "--serve",
            &[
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
                    options.process.stdin.is_some(),
                    "--stdin",
                    EXEC_STATES_STREAMS,
                ),
                (
                    options.pid_namespace == Some(false),
                    "--share-pid",
                    SESSION_HAS_AN_INIT,
                ),
                prints_and_starts_nothing(&options),
            ],
        )?;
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
    // Without the log only refusals are written, and the server a flow asks for
    // is not one.
    if options.netstack_report_servers == Some(true) && !options.netstack_log {
        return Err(
            "--netstack-report-servers requires --netstack-log, which writes what it reports"
                .to_string(),
        );
    }
    // A run that learns is held to no allow rule, and reads every flow for its
    // server, whatever a profile says of either. A flag that says otherwise
    // asks for two different runs.
    if options.netstack_learn.is_some() {
        refused_beside(
            "--netstack-learn",
            &[
                (
                    !options.netstack_allow.is_empty(),
                    "--netstack-allow",
                    "the run it learns from is held to no allow rule",
                ),
                (
                    options.netstack_report_servers == Some(false),
                    "--netstack-no-report-servers",
                    "it learns from the server each flow asks for",
                ),
                (
                    options.netstack_ask.is_some(),
                    "--netstack-ask",
                    "the run it learns from is held to no allow rule, so nothing is asked about",
                ),
                prints_and_starts_nothing(&options),
            ],
        )?;
    }
    if options.netstack_ask_timeout.is_some() && options.netstack_ask.is_none() {
        return Err("--netstack-ask-timeout requires --netstack-ask".to_string());
    }
    if options.netstack_ask.is_some() {
        refused_beside(
            "--netstack-ask",
            &[
                (
                    options.netstack_ask == options.serve,
                    "the same socket as --serve",
                    "a client that may answer for the sandbox need not be one that runs commands \
                     in it",
                ),
                prints_and_starts_nothing(&options),
            ],
        )?;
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
    if options.print_plan {
        check_print_plan(&options)?;
    }
    if options.rootfs.is_none()
        && !options.print_plan
        && options.profiles.is_empty()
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
    // provisioner".
    let mut selected = PROVISIONERS.iter().filter(|one| (one.given)(&options));
    if let Some(first) = selected.next() {
        if let Some(second) = selected.next() {
            return Err(format!(
                "{} and {} are mutually exclusive",
                first.flag, second.flag
            ));
        }
        if options.rootfs.is_none() && !options.print_plan {
            return Err(format!(
                "{} requires --rootfs to name the destination",
                first.flag
            ));
        }
    }
    for Provisioner {
        flag,
        family,
        given,
    } in &PROVISIONERS
    {
        if !given(&options) && family_given(&applied, family) {
            return Err(format!("the {family}* options require {flag}"));
        }
    }
    // A plan is a resolution that already happened, so a flag that shapes a
    // resolution has nothing to shape beside one. Every layer refuses such a
    // pair when it is built. Refused here as well, each is the usage error it
    // is, named by its flag rather than by the builder method it reaches.
    plan_alone(
        "--debian-plan",
        options.debian.plan.is_some(),
        &[
            (!options.debian.include.is_empty(), "--debian-include"),
            (!options.debian.exclude.is_empty(), "--debian-exclude"),
            (
                options.debian_base_priority.is_some(),
                "--debian-base-priority",
            ),
            (options.debian.pin.is_some(), "--debian-pin"),
        ],
    )?;
    plan_alone(
        "--alpine-plan",
        options.alpine.plan.is_some(),
        &[
            (!options.alpine.include.is_empty(), "--alpine-include"),
            (!options.alpine.exclude.is_empty(), "--alpine-exclude"),
            (options.alpine.pin.is_some(), "--alpine-pin"),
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
        && !options.print_plan
    {
        return Err(
            "--provision-gentoo requires --gentoo-variant; --gentoo-variants lists what an \
             architecture offers"
                .to_string(),
        );
    }
    if options.launches_nothing() {
        // A provisioning run without a command provisions and exits; otherwise
        // a command (or a profile that names one) is required.
        if !options.provisions() {
            return Err("no command given".to_string());
        }
        // Nothing is launched, so a flag that configures a launch has nothing
        // to configure. Every other no-effect combination is refused above, and
        // silently dropping this one leaves a caller believing a sandbox was
        // shaped the way the command line said.
        if let Some(flag) = applied
            .into_iter()
            .find(|flag| !is_for_provisioning(flag.long))
        {
            return Err(format!(
                "{} configures a launch, and a provisioning run without a command does not \
                 launch one",
                flag.long,
            ));
        }
    }
    Ok(Invocation::Run(Box::new(options)))
}

/// Refuses `flag` beside the first of `beside` that was given: each is whether
/// it was, what to call it, and why the two do not go together.
pub(crate) fn refused_beside(flag: &str, beside: &[(bool, &str, &str)]) -> Result<(), String> {
    match beside.iter().find(|(given, ..)| *given) {
        Some((_, other, why)) => Err(format!("{flag} cannot be used with {other}: {why}")),
        None => Ok(()),
    }
}

/// `--print-resolved` or `--explain`, whichever was given, as
/// [`refused_beside`] refuses it to a flag that says what a launch does once
/// it has started.
fn prints_and_starts_nothing(options: &Options) -> (bool, &'static str, &'static str) {
    match options.explain.is_empty() {
        true => (
            options.print_resolved,
            "--print-resolved",
            "it prints a launch's inputs and starts nothing",
        ),
        false => (
            true,
            "--explain",
            "it says what a launch would decide and starts nothing",
        ),
    }
}

/// Why `--serve` refuses a stream stated for the sandbox, by a flag or a
/// profile.
pub(crate) const EXEC_STATES_STREAMS: &str = "each exec request states its own streams";

/// Why `--serve` refuses a shared PID namespace, by a flag or a profile.
pub(crate) const SESSION_HAS_AN_INIT: &str = "a session's sandbox is held by an init of its own";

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

/// Checks that `--print-plan` has a resolution to print: a provisioner that
/// resolves packages, something for it to resolve, and nothing to launch.
fn check_print_plan(options: &Options) -> Result<(), String> {
    if options.provision_tar.is_some() {
        return Err(
            "--print-plan cannot be used with --provision-tar: a tarball holds a finished root, \
             so there are no packages to resolve"
                .to_string(),
        );
    }
    if !options.provisions() {
        return Err(
            "--print-plan requires --provision-debian, --provision-alpine or --provision-gentoo"
                .to_string(),
        );
    }
    if !options.launches_nothing() {
        return Err(
            "--print-plan prints what a provisioning run would install and starts nothing, so it \
             takes no command, --profile or --serve"
                .to_string(),
        );
    }
    let replaced = "a plan is already resolved";
    refused_beside(
        "--print-plan",
        &[
            (options.debian.plan.is_some(), "--debian-plan", replaced),
            (options.alpine.plan.is_some(), "--alpine-plan", replaced),
            (options.gentoo_plan.is_some(), "--gentoo-plan", replaced),
        ],
    )?;
    if options.provision_gentoo.is_some() {
        if options.rootfs.is_none() {
            return Err(
                "--print-plan with --provision-gentoo requires --rootfs to name a root that has \
                 its stage3, which the packages are resolved against"
                    .to_string(),
            );
        }
        if options.gentoo_install.is_empty() {
            return Err(
                "--print-plan with --provision-gentoo requires --gentoo-install to name the \
                 packages to resolve; a stage3 is not written as a plan"
                    .to_string(),
            );
        }
    }
    Ok(())
}

/// Whether `flag` has something to say to a run that provisions and exits,
/// rather than to a launch.
///
/// The provisioning vocabulary is short enough to name: the destination, and
/// each of the [`PROVISIONERS`] with its family of modifiers. `--events` is
/// beside it, since such a run reports its progress and its failure as any
/// other does, and so is `--print-plan`, which prints what one would install.
/// Everything else shapes a sandbox, which a provision-and-exit
/// run never builds.
fn is_for_provisioning(flag: &str) -> bool {
    matches!(flag, "--rootfs" | "--events" | "--print-plan")
        || PROVISIONERS
            .iter()
            .any(|one| flag == one.flag || flag.starts_with(one.family))
}

/// One way a root filesystem is provisioned.
struct Provisioner {
    /// The flag that selects it.
    flag: &'static str,
    /// The name prefix of the flags that modify it. A family of modifiers is
    /// its prefix, so a flag added to one counts as given, and as a
    /// provisioning flag, without a list learning of it.
    family: &'static str,
    /// Whether the options select it.
    given: fn(&Options) -> bool,
}

/// Every provisioner, in the order a refusal names two of them.
const PROVISIONERS: [Provisioner; 4] = [
    Provisioner {
        flag: "--provision-tar",
        family: "--tar-",
        given: |options| options.provision_tar.is_some(),
    },
    Provisioner {
        flag: "--provision-debian",
        family: "--debian-",
        given: |options| options.provision_debian.is_some(),
    },
    Provisioner {
        flag: "--provision-alpine",
        family: "--alpine-",
        given: |options| options.provision_alpine.is_some(),
    },
    Provisioner {
        flag: "--provision-gentoo",
        family: "--gentoo-",
        given: |options| options.provision_gentoo.is_some(),
    },
];

impl Options {
    /// Whether the run provisions its root filesystem.
    pub(crate) fn provisions(&self) -> bool {
        PROVISIONERS.iter().any(|one| (one.given)(self))
    }

    /// Whether the run has nothing to launch once its root filesystem is
    /// there: no command, no profile that could name one, and no session to
    /// serve.
    pub(crate) fn launches_nothing(&self) -> bool {
        self.process.command_line.is_empty() && self.profiles.is_empty() && self.serve.is_none()
    }
}

/// The name prefix of the native network stack's modifier flags.
const NETSTACK_FLAGS: &str = "--netstack-";

/// Whether a flag of the family `prefix` names, such as [`NETSTACK_FLAGS`], is
/// among the flags `applied`.
fn family_given(applied: &[&Flag], prefix: &str) -> bool {
    applied.iter().any(|flag| flag.long.starts_with(prefix))
}

/// Records a profile to load.
///
/// Several `--profile`s compose, so each is kept, in the order given. A
/// restricted profile composes with nothing: laid over another it would replace
/// settings its reader trusts, and the restricted policy bounds what a profile
/// states, not what it takes off. A second `--restricted-profile` is therefore
/// refused, and so are the two flags together.
fn set_profile(options: &mut Options, path: PathBuf, restricted: bool) -> Result<(), String> {
    if let Some(first) = options.profiles.first() {
        if options.profile_restricted != restricted {
            return Err("--profile and --restricted-profile are alternatives".to_string());
        }
        if restricted {
            return Err(format!(
                "--restricted-profile is given twice, as {first:?} and {path:?}; a run takes one \
                 restricted profile"
            ));
        }
    }
    options.profiles.push(path);
    options.profile_restricted = restricted;
    Ok(())
}

/// The help or version request `args` carries, wherever it appears.
///
/// A mode takes no positional argument, so nothing in one can legitimately be
/// the word `--help`. Answering it up front is what stops the destination arm
/// from consuming it: `fcage --remove-rootfs --help` would otherwise take it as
/// the tree to delete.
fn help_or_version(args: &[OsString]) -> Option<Invocation> {
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        return Some(Invocation::Help);
    }
    if args.iter().any(|arg| arg == "-V" || arg == "--version") {
        return Some(Invocation::Version);
    }
    None
}

/// Consumes the next argument as the value a flag needs, or reports which flag
/// needed one.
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
/// A flag taking two values has no joined form, so its refusal does not offer
/// one.
fn value_for(flag: &Flag, args: &mut dyn Iterator<Item = OsString>) -> Result<OsString, String> {
    let (name, needs) = (flag.long, flag.needs);
    let value = args
        .next()
        .ok_or_else(|| format!("{name} requires {needs}"))?;
    if named(&value).is_some() {
        let value = value.to_string_lossy();
        return Err(match flag.arity() {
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
    not_empty(flag, value)
}

/// Refuses an empty value for `flag`, unless an empty one says something to it
/// ([`Flag::empty`]).
///
/// An empty value is almost always a variable that was never set, as in
/// `--remove-rootfs "$ROOT"`, and names nothing the caller meant. It is a usage
/// error here, for every flag alike and before anything runs, rather than
/// whatever each flag would make of it: a tree that cannot be found, a library
/// refusal partway through a run, or a list that keeps nothing.
fn not_empty(flag: &Flag, value: OsString) -> Result<OsString, String> {
    if value.is_empty() && !flag.empty {
        return Err(format!(
            "{} requires {}, and was given an empty value, which is what an unset variable \
             expands to",
            flag.long, flag.needs,
        ));
    }
    Ok(value)
}

/// Converts a flag value to a `String`, requiring UTF-8.
///
/// The library's examples carry helpers answering the same questions as this,
/// [`value_for`], and [`joined_value`], and keep them because a crate's examples
/// cannot reach another crate's code, so sharing the argument-parsing functions
/// would mean publishing a crate for them. Each side owns the wording of its
/// own diagnostics.
fn into_string(name: &str, value: OsString) -> Result<String, String> {
    value
        .into_string()
        .map_err(|_| format!("{name} requires a valid UTF-8 value"))
}

/// Appends comma-separated items to `target`, trimming and dropping empties.
fn extend_comma(target: &mut Vec<String>, value: &str) {
    target.extend(comma_items(value).map(str::to_string));
}

/// The value `arg` joins to `flag`'s name, written `--flag=value`, UTF-8 or not.
fn joined_value(flag: &Flag, arg: &OsStr) -> Option<OsString> {
    let joined = arg.as_bytes().strip_prefix(flag.long.as_bytes())?;
    let value = joined.strip_prefix(b"=")?;
    Some(OsStr::from_bytes(value).to_os_string())
}

/// Helpers the unit tests of fcage's command line share: an argument list
/// parsed, refused, or taken as a run.
#[cfg(test)]
pub(crate) mod fixture {
    pub(crate) use super::seccomp::fixture::sysno;

    use std::ffi::{OsStr, OsString};

    use ferroday_cage::SeccompPolicy;

    use super::flags::{Arity, FLAGS, Flag};
    use super::{Invocation, Options, named, parse};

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

    /// The rules a composed policy holds, rendered for comparison.
    pub(crate) fn rules_of(policy: Option<SeccompPolicy>) -> String {
        match policy {
            Some(SeccompPolicy::Rules(rules)) => format!("{rules:?}"),
            Some(_) => panic!("the policy is not a rule set"),
            None => panic!("no policy was composed"),
        }
    }

    /// `flag` with a value it accepts, and anything else it needs beside it
    /// to parse.
    pub(super) fn given(flag: &Flag) -> Vec<&'static str> {
        let value: &[&'static str] = match flag.long {
            "--kill-after" => return vec!["--timeout", "1", "--kill-after", "1"],
            "--json" => return vec!["--print-resolved", "--json"],
            "--print-plan" => return vec!["--print-plan", "--provision-debian", "trixie"],
            "--netstack-ask-timeout" => {
                return vec!["--netstack-ask-timeout", "1", "--netstack-ask", "/srv/x"];
            }
            // A relaxation needs the curated roster it relaxes.
            "--seccomp-relax" => return vec!["--seccomp", "curated", "--seccomp-relax", "ptrace"],
            "--debian-base-priority" => &["required"],
            "--explain" => &["syscall:mount"],
            "--debian-source-date-epoch"
            | "--alpine-source-date-epoch"
            | "--gentoo-max-pointer-age"
            | "--timeout"
            | "--resolver-wait"
            | "--clamp-mtime"
            | "--since"
            | "--tmp-size"
            | "--shm-size" => &["1"],
            "--protect" | "--only" => &["etc/hostname"],
            "--protect-name" => &["cache"],
            "--debian-identity-map" | "--alpine-identity-map" | "--identity-map" => &["single"],
            "--debian-repository" => &["suite=trixie mirror=file:///srv/pool trust-unsigned"],
            "--alpine-keys" => &["alpine"],
            "--alpine-repository" => &["release=v3.23 keys=alpine"],
            "--raw-mount" => &["target=/sys"],
            "--run-as" => &["1000:1000"],
            "--present-as" => &["own"],
            "--rlimit" => &["open-files=64"],
            "--cgroup" => &["pids-max=8"],
            "--stdin" => &["null"],
            "--forward-loopback" => &["8080", "127.0.0.1:80"],
            "--netstack-cidr" => &["10.0.2.0/24"],
            "--netstack-cidr6" => &["fd00::/64"],
            "--netstack-mtu" => &["1400"],
            "--netstack-host-port" | "--landlock-bind" | "--landlock-connect" => &["80"],
            "--netstack-publish" => &["8080", "80"],
            "--netstack-upstream" | "--nameserver" => &["127.0.0.53"],
            "--netstack-allow" | "--netstack-deny" => &["192.0.2.0/24"],
            "--landlock-fs" => &["rx", "/srv/x"],
            "--landlock-scope" => &["signal"],
            "--seccomp" => &["curated"],
            "--seccomp-allow"
            | "--seccomp-deny"
            | "--seccomp-allow-rule"
            | "--seccomp-deny-rule" => &["ptrace"],
            "--seccomp-errno" => &["ptrace=EPERM"],
            "--keep-caps" => &["chown"],
            "--tar-list-disagreement" => &["refuse"],
            _ => match flag.arity() {
                Arity::Bare => &[],
                Arity::One => &["/srv/x"],
                Arity::Two => &["/srv/x", "/srv/y"],
            },
        };
        [&[flag.long][..], value].concat()
    }

    /// Each flag a restriction takes beside `--restrict`, with what [`given`]
    /// gives it: a value it accepts and anything it needs beside it.
    pub(crate) fn restriction_flags_given() -> Vec<(&'static str, Vec<&'static str>)> {
        FLAGS
            .iter()
            .filter(|flag| flag.restriction && flag.long != "--restrict")
            .map(|flag| (flag.long, given(flag)))
            .collect()
    }

    /// Whether `long` is the name of a flag `fcage` accepts.
    pub(crate) fn is_flag(long: &str) -> bool {
        named(OsStr::new(long)).is_some()
    }
}

#[cfg(test)]
mod tests;
