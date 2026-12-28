//! The flags `fcage` accepts, each declared once in [`FLAGS`]: its spelling,
//! the modes that take it, the section of `--help` that lists it and what it
//! says there, and what a launch does with it and what it takes.

use std::ffi::OsString;
use std::net::IpAddr;
use std::path::PathBuf;

use ferroday_cage::provision::Protected;
use ferroday_cage::{
    Bind, FsAccess, Hide, HideMatching, Mount, NetAccess, Network, Overlay, OverlayMount,
    PresentedIdentity, ReadOnly, Resource, Symlink,
};

use super::seccomp::{parse_seccomp, parse_seccomp_errno, parse_seccomp_names, parse_seccomp_rule};
use super::values::check_env_name;
use super::values::{
    fetchable_mirror, parse_alpine_keys, parse_alpine_repository, parse_bytes, parse_caps,
    parse_cgroup_limit, parse_destination_rule, parse_epoch, parse_host_address,
    parse_identity_map, parse_list_disagreement, parse_mtu, parse_pointer_age, parse_port,
    parse_priority, parse_raw_mount, parse_repository, parse_rlimit, parse_run_as, parse_scopes,
    parse_seconds, parse_since, parse_source_date_epoch, parse_stdin, parse_subnet, parse_upstream,
    protected_name, relative_value,
};
use super::{CapsChoice, Options, extend_comma, into_string, set_profile};
use crate::forward;
use crate::modes::Removal;
use crate::profile::preset_names;

/// What follows a flag's name on the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Arity {
    /// Nothing: the flag is the whole argument.
    Bare,
    /// One value, written `--flag VALUE` or `--flag=VALUE`.
    One,
    /// Two, written `--flag FIRST SECOND`. Only the bind, environment, and
    /// publication flags take a pair, and none of them has a joined form:
    /// `--bind=A B` would put one of the two on the wrong side of the `=`.
    Two,
}

/// An invocation a flag can be given to.
///
/// `fcage` is several programs behind one name, and each mode takes only the
/// flags that name it among their modes. What the modes share is where the
/// command begins, which is why every flag is here whether a launch takes it
/// or not: the pre-scan that routes an invocation has to walk past a flag's
/// value to find the first positional argument, and it can only do that if it
/// knows what each flag takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    /// The ordinary invocation: build a sandbox and run a command in it.
    Launch,
    /// `--remove-rootfs`.
    Remove,
    /// `--export-rootfs`.
    Export,
    /// `--changes`.
    Changes,
    /// `--apply-changes`.
    ApplyChanges,
    /// `--exec`.
    Exec,
    /// `--approve`.
    Approve,
    /// `--gentoo-variants`.
    GentooVariants,
    /// `--gentoo-packages`.
    GentooPackages,
    /// `--gentoo-installed`.
    GentooInstalled,
    /// `--gentoo-keyring-horizon`.
    GentooKeyring,
    /// `--debian-keyring-horizon`.
    DebianKeyring,
    /// `--host-report`.
    HostReport,
    /// `--apparmor-profile`.
    AppArmorProfile,
    /// `--print-profile`.
    PrintProfile,
}

impl Mode {
    /// Whether the mode takes a command after its flags: a launch, and
    /// `--exec`, whose command a session runs.
    pub(super) const fn takes_command(self) -> bool {
        matches!(self, Mode::Launch | Mode::Exec)
    }
}

/// Where `--help` lists a flag.
///
/// The order here is the order the sections are printed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Section {
    Provisioning,
    Profiles,
    Identity,
    Command,
    Networking,
    Hardening,
    Off,
    Help,
    /// Named in the closing prose rather than listed: the counterpart toggles,
    /// each of which overrides a profile in the direction its named partner
    /// does not.
    Counterpart,
}

impl Section {
    /// Every section, in the order `--help` prints them.
    pub(super) const ALL: &'static [Section] = &[
        Section::Provisioning,
        Section::Profiles,
        Section::Identity,
        Section::Command,
        Section::Networking,
        Section::Hardening,
        Section::Off,
        Section::Help,
        Section::Counterpart,
    ];

    /// The heading `--help` prints above it, or `None` for the flags the
    /// closing prose names instead of listing.
    pub(super) const fn heading(self) -> Option<&'static str> {
        match self {
            Section::Provisioning => Some("Provisioning the root filesystem"),
            Section::Profiles => Some("Profiles, overlays, and mounts"),
            Section::Identity => Some("Identity and limits"),
            Section::Command => Some("The command and its process"),
            Section::Networking => Some("Networking"),
            Section::Hardening => Some("Hardening"),
            Section::Off => Some("Turning off what is on by default"),
            Section::Help => Some("Help and version"),
            Section::Counterpart => None,
        }
    }
}

/// What a launch does with a flag, and what the flag takes.
///
/// The two are one field rather than two, so that a flag's arity is the shape
/// of the function that applies it and cannot disagree with it.
#[derive(Clone, Copy)]
pub(super) enum Take {
    /// A flag with nothing after it.
    Bare(fn(&mut Options)),
    /// A flag taking one value.
    One(fn(&mut Options, &'static str, OsString) -> Result<(), String>),
    /// A flag taking two.
    Two(fn(&mut Options, &'static str, OsString, OsString) -> Result<(), String>),
    /// A flag no walk applies, refused wherever one meets it: `--help` and
    /// `--version`, which the parse answers before any mode's flags are read,
    /// and the take a flag declared without one of its own falls back on, so
    /// that a forgotten take refuses the flag rather than accepting it to do
    /// nothing. The arity is still recorded, for the pre-scan, which walks
    /// past every flag's value.
    Refused(Arity),
}

/// One flag `fcage` accepts, wherever it accepts it.
///
/// This is the parser's vocabulary, the help's contents, and the suggester's
/// candidate list, declared once. None of the three is derived from another by
/// reading text, where a pattern that stopped matching would produce an empty
/// list that every check over it passes.
#[derive(Clone, Copy)]
pub(super) struct Flag {
    /// The name, with its leading dashes.
    pub(super) long: &'static str,
    /// A one-letter alias, where the flag has one.
    short: Option<&'static str>,
    /// What `--help` writes after the name: `DIR`, `SRC DEST`, or nothing.
    placeholder: &'static str,
    /// Where `--help` lists it.
    pub(super) section: Section,
    /// What `--help` says about it, one entry per line of the entry's body.
    ///
    /// Held as written rather than as a paragraph to wrap: the help is prose
    /// broken where it reads well rather than at a column, and re-wrapping it
    /// would move a line break the person who wrote the sentence chose.
    pub(super) help: &'static [&'static str],
    /// The names a roster generated from the code lists after the entry, where
    /// one follows it.
    pub(super) roster: Option<fn() -> Vec<&'static str>>,
    /// Whether a `--restrict` launch takes it.
    ///
    /// A restriction has no root filesystem and no namespace of its own, so
    /// only the flags that shape the command's process and its confinement
    /// apply to one. This is the parser's rule and the help's list both: the
    /// parser refuses every flag given beside `--restrict` that does not say
    /// so here, and `--restrict`'s entry lists every one that does.
    pub(super) restriction: bool,
    /// The invocations that take it.
    ///
    /// Most flags are a launch's alone. Some settings mean one thing in more
    /// than one mode, `--json` and the settings `--exec` shares with a launch
    /// among them, and those name every mode that takes them. `--help` and
    /// `--version` name none: the parse answers them before any mode's flags
    /// are read.
    pub(super) modes: &'static [Mode],
    /// Whether naming this flag is what selects its mode, which is then its
    /// only one.
    pub(super) selects: bool,
    /// What a missing value is reported as: `--flag requires {needs}`.
    pub(super) needs: &'static str,
    /// Whether an empty value says something to it. One given to any other
    /// flag is refused; see [`value_for`](super::value_for).
    pub(super) empty: bool,
    /// What a launch does with it, and what it takes.
    pub(super) take: Take,
}

impl Flag {
    /// The fields most flags share, so an entry states only what is its own.
    const DEFAULTS: Flag = Flag {
        long: "",
        short: None,
        placeholder: "",
        section: Section::Command,
        help: &[],
        roster: None,
        restriction: false,
        modes: &[Mode::Launch],
        selects: false,
        needs: "a value",
        empty: false,
        take: Take::Refused(Arity::Bare),
    };

    /// The mode naming this flag selects, where it selects one.
    pub(super) fn selected(&self) -> Option<Mode> {
        match (self.selects, self.modes) {
            (true, [mode]) => Some(*mode),
            _ => None,
        }
    }

    /// What follows this flag's name.
    pub(super) const fn arity(&self) -> Arity {
        match self.take {
            Take::Bare(_) => Arity::Bare,
            Take::One(_) => Arity::One,
            Take::Two(_) => Arity::Two,
            Take::Refused(arity) => arity,
        }
    }

    /// The name and its placeholder, as `--help` writes them.
    pub(super) fn spelled(&self) -> String {
        let mut out = String::new();
        if let Some(short) = self.short {
            out.push_str(short);
            out.push_str(", ");
        }
        out.push_str(self.long);
        if !self.placeholder.is_empty() {
            out.push(' ');
            out.push_str(self.placeholder);
        }
        out
    }
}

/// Every flag `fcage` accepts, in the order `--help` lists them.
pub(super) const FLAGS: &[Flag] = &[
    Flag {
        long: "--rootfs",
        section: Section::Provisioning,
        placeholder: "DIR",
        help: &["Directory to present as the sandbox root filesystem"],
        take: Take::One(|options, _flag, value| {
            options.rootfs = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--empty-rootfs",
        section: Section::Provisioning,
        help: &[
            "Root the sandbox on an empty filesystem of its own,",
            "composed with --ro-bind, --bind and --symlink and made",
            "read-only once they are in place. Nothing is written",
            "on the host. Alternative to --rootfs",
        ],
        take: Take::Bare(|options| {
            options.empty_rootfs = true;
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--host-rootfs",
        section: Section::Provisioning,
        help: &[
            "Root the sandbox on the host's own filesystem,",
            "read-only, with /home, /root, /run, /var/run and",
            "/var/tmp hidden (--reveal takes one back). Bind a",
            "working tree back in to write there. Nothing is",
            "created on the host. Alternative to --rootfs",
        ],
        take: Take::Bare(|options| {
            options.host_rootfs = true;
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--read-only-rootfs",
        section: Section::Provisioning,
        help: &[
            "Make the --rootfs or --overlay root read-only to the",
            "command. /tmp and each --bind stay writable",
        ],
        take: Take::Bare(|options| {
            options.read_only_rootfs = Some(true);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--noexec-writable",
        section: Section::Provisioning,
        help: &[
            "Run no program from a mount the command can write:",
            "/tmp, /dev/shm, each --bind and each overlay at a",
            "path. Needs --read-only-rootfs with --rootfs or an",
            "overlay root, and Linux 5.12. A script still runs",
            "where an interpreter reads it",
        ],
        take: Take::Bare(|options| {
            options.noexec_writable = Some(true);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--reveal",
        section: Section::Provisioning,
        placeholder: "PATH",
        help: &[
            "Show one of the paths --host-rootfs hides by default,",
            "read-only as the rest of the host (repeatable)",
        ],
        take: Take::One(|options, _flag, value| {
            options.reveal.push(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--provision-tar",
        section: Section::Provisioning,
        placeholder: "FILE",
        help: &[
            "Provision --rootfs from a tar archive (plain, gzip,",
            "xz, or zstd). Runs only when the directory does not",
            "exist yet: an existing one is reused as it stands,",
            "whatever it holds",
        ],
        take: Take::One(|options, _flag, value| {
            options.provision_tar = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--tar-list-disagreement",
        section: Section::Provisioning,
        placeholder: "ANSWER",
        help: &[
            "What --provision-tar gives a member whose mode and",
            "access control list disagree: refuse (the default),",
            "leave-list-out (no more than both allow), or",
            "list-wins (the list, as GNU tar --acls)",
        ],
        take: Take::One(|options, flag, value| {
            options.tar_list_disagreement =
                Some(parse_list_disagreement(flag, &into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--provision-debian",
        section: Section::Provisioning,
        placeholder: "SUITE",
        help: &[
            "Bootstrap --rootfs as a Debian SUITE (e.g. trixie)",
            "from the archive; given without a command, provision",
            "and exit. Runs only when the directory does not exist",
            "yet: an existing one is reused as it stands, whatever",
            "it holds",
        ],
        take: Take::One(|options, flag, value| {
            options.provision_debian = Some(into_string(flag, value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--debian-arch",
        section: Section::Provisioning,
        placeholder: "ARCH",
        help: &[
            "Target architecture for --provision-debian (default:",
            "the one a plan or a pin states, or the host's)",
        ],
        take: Take::One(|options, flag, value| {
            options.debian_arch = Some(into_string(flag, value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--debian-mirror",
        section: Section::Provisioning,
        placeholder: "URL",
        help: &["Archive mirror (default: http://deb.debian.org/debian)"],
        take: Take::One(|options, flag, value| {
            options.debian_mirror = Some(fetchable_mirror(flag, into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--debian-components",
        section: Section::Provisioning,
        placeholder: "L",
        help: &["Comma-separated components (default: main; repeatable)"],
        take: Take::One(|options, flag, value| {
            extend_comma(&mut options.debian_components, &into_string(flag, value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--debian-include",
        section: Section::Provisioning,
        placeholder: "L",
        help: &[
            "Extra packages to install (comma-separated, repeatable).",
            "NAME/RELEASE installs NAME from the repository",
            "configured with suite RELEASE",
        ],
        take: Take::One(|options, flag, value| {
            extend_comma(&mut options.debian_include, &into_string(flag, value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--debian-exclude",
        section: Section::Provisioning,
        placeholder: "L",
        help: &[
            "Packages to keep out of the resolution, with their",
            "dependents (comma-separated, repeatable)",
        ],
        take: Take::One(|options, flag, value| {
            extend_comma(&mut options.debian_exclude, &into_string(flag, value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--debian-plan",
        section: Section::Provisioning,
        placeholder: "FILE",
        help: &[
            "Install exactly the packages FILE names, resolving",
            "nothing. FILE is a plan document a previous resolution",
            "wrote. The flags that shape a resolution",
            "(--debian-include, --debian-exclude,",
            "--debian-base-priority, --debian-pin) cannot be given",
            "with it",
        ],
        take: Take::One(|options, _flag, value| {
            options.debian_plan = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--debian-pin",
        section: Section::Provisioning,
        placeholder: "FILE",
        help: &[
            "Hold the resolution to the versions the plan document",
            "FILE records, resolving everything it does not name.",
            "Where --debian-plan replaces a resolution, this",
            "constrains one",
        ],
        take: Take::One(|options, _flag, value| {
            options.debian_pin = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--debian-extract-only",
        section: Section::Provisioning,
        help: &[
            "Lay out files without configuring them (runs no",
            "maintainer scripts; for a foreign architecture)",
        ],
        take: Take::Bare(|options| {
            options.debian_extract_only = true;
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--debian-cache",
        section: Section::Provisioning,
        placeholder: "DIR",
        help: &["Cache downloaded packages in DIR, reused across runs"],
        take: Take::One(|options, _flag, value| {
            options.debian_cache = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--debian-keyring",
        section: Section::Provisioning,
        placeholder: "FILE",
        help: &[
            "Verify the archive with FILE, a binary OpenPGP keyring,",
            "not the embedded one",
        ],
        modes: &[Mode::Launch, Mode::DebianKeyring],
        take: Take::One(|options, _flag, value| {
            options.debian_keyring = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--debian-mirror-fallback",
        section: Section::Provisioning,
        placeholder: "URL",
        help: &[
            "A further URL for the same archive, tried when the",
            "primary mirror does not serve a resource (repeatable,",
            "in order)",
        ],
        take: Take::One(|options, flag, value| {
            options
                .debian_mirror_fallback
                .push(fetchable_mirror(flag, into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--debian-snapshot-fallback",
        section: Section::Provisioning,
        placeholder: "URL",
        help: &[
            "A further URL serving a past state of the archive,",
            "whose expired release is accepted (repeatable, in",
            "order, after every --debian-mirror-fallback)",
        ],
        take: Take::One(|options, flag, value| {
            options
                .debian_snapshot_fallback
                .push(fetchable_mirror(flag, into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--debian-base-priority",
        section: Section::Provisioning,
        placeholder: "P",
        help: &[
            "The priority floor the base set is drawn from:",
            "required (default), important, standard, optional,",
            "or extra",
        ],
        take: Take::One(|options, flag, value| {
            options.debian_base_priority = Some(parse_priority(&into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--debian-trust-unsigned",
        section: Section::Provisioning,
        help: &[
            "Accept the archive without verifying its signature.",
            "Every mirror must then be file://: an unsigned archive",
            "is taken only over a transport that authenticates what",
            "it serves, and fcage fetches nothing over https://",
        ],
        take: Take::Bare(|options| {
            options.debian_trust_unsigned = true;
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--debian-allow-stale-release",
        section: Section::Provisioning,
        help: &["Accept a signed release whose validity has expired"],
        take: Take::Bare(|options| {
            options.debian_allow_stale_release = true;
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--debian-pre-configure-overlay",
        section: Section::Provisioning,
        placeholder: "DIR",
        help: &[
            "Overlay DIR onto the root after the packages are",
            "unpacked and before the configure wave runs",
        ],
        take: Take::One(|options, _flag, value| {
            options.debian_pre_configure_overlay = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--debian-source-date-epoch",
        section: Section::Provisioning,
        placeholder: "EPOCH",
        help: &[
            "Give every maintainer script SOURCE_DATE_EPOCH, a",
            "Unix timestamp in seconds, so the accounts the",
            "install creates are dated by EPOCH rather than by",
            "the day the bootstrap ran",
        ],
        take: Take::One(|options, flag, value| {
            options.debian_source_date_epoch =
                Some(parse_source_date_epoch(flag, &into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--debian-identity-map",
        section: Section::Provisioning,
        placeholder: "M",
        help: &[
            "Identity map for the bootstrap's own cages, in the",
            "form --identity-map takes; a range map records real",
            "ownership instead of the single-map stubs",
        ],
        take: Take::One(|options, flag, value| {
            options.debian_identity_map =
                Some(parse_identity_map(flag, &into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--debian-repository",
        section: Section::Provisioning,
        placeholder: "SPEC",
        help: &[
            "An additional archive source, merged into the same",
            "resolution. SPEC is space-separated key=value fields:",
            "'suite=S mirror=URL [mirror-fallback=URL]",
            "[snapshot-fallback=URL] [components=a,b]",
            "[keyring=PATH] [name=NAME] [trust-unsigned]",
            "[allow-stale-release]'. Repeatable",
        ],
        take: Take::One(|options, flag, value| {
            options
                .debian_repositories
                .push(parse_repository(&into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--provision-alpine",
        section: Section::Provisioning,
        placeholder: "RELEASE",
        help: &[
            "Bootstrap --rootfs as an Alpine RELEASE (e.g. v3.23)",
            "from the archive; given without a command, provision",
            "and exit. Runs only when the directory does not exist",
            "yet: an existing one is reused as it stands, whatever",
            "it holds",
        ],
        take: Take::One(|options, flag, value| {
            options.provision_alpine = Some(into_string(flag, value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--alpine-arch",
        section: Section::Provisioning,
        placeholder: "ARCH",
        help: &[
            "Target architecture for --provision-alpine (default:",
            "the one a plan or a pin states, or the host's)",
        ],
        take: Take::One(|options, flag, value| {
            options.alpine_arch = Some(into_string(flag, value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--alpine-mirror",
        section: Section::Provisioning,
        placeholder: "URL",
        help: &[
            "Archive mirror (default:",
            "http://dl-cdn.alpinelinux.org/alpine)",
        ],
        take: Take::One(|options, flag, value| {
            options.alpine_mirror = Some(fetchable_mirror(flag, into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--alpine-components",
        section: Section::Provisioning,
        placeholder: "L",
        help: &["Comma-separated components (default: main; repeatable)"],
        take: Take::One(|options, flag, value| {
            extend_comma(&mut options.alpine_components, &into_string(flag, value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--alpine-include",
        section: Section::Provisioning,
        placeholder: "L",
        help: &[
            "Packages to install (comma-separated, repeatable).",
            "apk has no priority band, so nothing is installed that",
            "was not named here or required by something that was",
        ],
        take: Take::One(|options, flag, value| {
            extend_comma(&mut options.alpine_include, &into_string(flag, value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--alpine-exclude",
        section: Section::Provisioning,
        placeholder: "L",
        help: &[
            "Packages to keep out of the resolution (comma-separated,",
            "repeatable)",
        ],
        take: Take::One(|options, flag, value| {
            extend_comma(&mut options.alpine_exclude, &into_string(flag, value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--alpine-plan",
        section: Section::Provisioning,
        placeholder: "FILE",
        help: &[
            "Install exactly the packages FILE names, resolving",
            "nothing. FILE is a plan document a previous resolution",
            "wrote. The flags that shape a resolution",
            "(--alpine-include, --alpine-exclude, --alpine-pin)",
            "cannot be given with it",
        ],
        take: Take::One(|options, _flag, value| {
            options.alpine_plan = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--alpine-pin",
        section: Section::Provisioning,
        placeholder: "FILE",
        help: &[
            "Hold the resolution to the versions the plan document",
            "FILE records, resolving everything it does not name.",
            "Where --alpine-plan replaces a resolution, this",
            "constrains one",
        ],
        take: Take::One(|options, _flag, value| {
            options.alpine_pin = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--alpine-extract-only",
        section: Section::Provisioning,
        help: &[
            "Lay out files and register them without running any",
            "install script (for a foreign architecture)",
        ],
        take: Take::Bare(|options| {
            options.alpine_extract_only = true;
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--alpine-cache",
        section: Section::Provisioning,
        placeholder: "DIR",
        help: &["Cache downloaded packages in DIR, reused across runs"],
        take: Take::One(|options, _flag, value| {
            options.alpine_cache = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--alpine-keys",
        section: Section::Provisioning,
        placeholder: "SOURCE",
        help: &[
            "The keys the archive is verified against: 'alpine' (the",
            "bundled set for the target architecture, the default),",
            "'postmarketos', or a directory of PEM public keys named",
            "as the repository publishes them",
        ],
        take: Take::One(|options, flag, value| {
            options.alpine_keys = Some(parse_alpine_keys(flag, &into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--alpine-mirror-fallback",
        section: Section::Provisioning,
        placeholder: "URL",
        help: &[
            "A further URL for the same archive, tried when the",
            "primary mirror does not serve a resource (repeatable,",
            "in order)",
        ],
        take: Take::One(|options, flag, value| {
            options
                .alpine_mirror_fallback
                .push(fetchable_mirror(flag, into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--alpine-pre-configure-overlay",
        section: Section::Provisioning,
        placeholder: "DIR",
        help: &[
            "Overlay DIR onto the root after the files are laid",
            "out and before any install script runs",
        ],
        take: Take::One(|options, _flag, value| {
            options.alpine_pre_configure_overlay = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--alpine-identity-map",
        section: Section::Provisioning,
        placeholder: "M",
        help: &[
            "Identity map for the bootstrap's own cages, in the",
            "form --identity-map takes",
        ],
        take: Take::One(|options, flag, value| {
            options.alpine_identity_map =
                Some(parse_identity_map(flag, &into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--alpine-source-date-epoch",
        section: Section::Provisioning,
        placeholder: "EPOCH",
        help: &[
            "Give every install script SOURCE_DATE_EPOCH, a",
            "Unix timestamp in seconds, and date the accounts",
            "the install creates by EPOCH rather than by the",
            "day the bootstrap ran",
        ],
        take: Take::One(|options, flag, value| {
            options.alpine_source_date_epoch =
                Some(parse_source_date_epoch(flag, &into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--alpine-repository",
        section: Section::Provisioning,
        placeholder: "SPEC",
        help: &[
            "An additional archive source, merged into the same",
            "resolution. SPEC is space-separated key=value fields:",
            "'release=R mirror=URL keys=SOURCE [mirror-fallback=URL]",
            "[components=a,b]'. Naming no components selects the",
            "<release>/<architecture> layout postmarketOS publishes.",
            "Repeatable",
        ],
        take: Take::One(|options, flag, value| {
            options
                .alpine_repositories
                .push(parse_alpine_repository(&into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--provision-gentoo",
        section: Section::Provisioning,
        placeholder: "ARCH",
        help: &[
            "Bootstrap --rootfs from a signed Gentoo stage3 for",
            "ARCH (e.g. amd64); given without a command, provision",
            "and exit. Gentoo publishes one tree per architecture",
            "rather than a release, so ARCH is the coordinate.",
            "Runs only when the directory does not exist yet: an",
            "existing one is reused as it stands, whatever it holds",
        ],
        take: Take::One(|options, flag, value| {
            options.provision_gentoo = Some(into_string(flag, value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--gentoo-variant",
        section: Section::Provisioning,
        placeholder: "NAME",
        help: &[
            "The stage3 to install, as the archive spells it:",
            "'amd64-openrc', 'amd64-hardened-systemd', 'x32-openrc'.",
            "--gentoo-variants lists what an architecture offers",
        ],
        take: Take::One(|options, flag, value| {
            options.gentoo_variant = Some(into_string(flag, value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--gentoo-build-id",
        section: Section::Provisioning,
        placeholder: "ID",
        help: &[
            "Install the build in directory ID (e.g.",
            "20260810T204554Z) rather than the current one. The",
            "archive keeps about five weeks of builds, so a pinned",
            "id resolves against it for roughly a month, and after",
            "that from the digest document a provision kept in",
            "--gentoo-cache. It resolves only while the key that",
            "signed that document is in force, since every",
            "signature is checked at the current time",
        ],
        take: Take::One(|options, flag, value| {
            options.gentoo_build_id = Some(into_string(flag, value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--gentoo-binhost",
        section: Section::Provisioning,
        placeholder: "SUBARCH",
        help: &[
            "Install binary packages from the binhost tree for",
            "SUBARCH ('x86-64', 'x86-64-v3', 'x86-64_hardened',",
            "'x32'). There is no default: nothing signed enumerates",
            "the trees, so a wrong one is a 404 rather than a",
            "silently different userland",
        ],
        modes: &[Mode::Launch, Mode::GentooPackages],
        take: Take::One(|options, flag, value| {
            options.gentoo_binhost = Some(into_string(flag, value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--gentoo-install",
        section: Section::Provisioning,
        placeholder: "ATOM",
        help: &[
            "Install ATOM and its runtime dependencies from the",
            "binhost, in Gentoo's own dependency grammar:",
            "'dev-vcs/git', '>=dev-lang/python-3.12',",
            "'dev-libs/openssl:0'. Repeatable. A USE dependency in",
            "an atom is a constraint -- 'dev-vcs/git[keyring]'",
            "refuses to install a build without the flag",
        ],
        take: Take::One(|options, flag, value| {
            options.gentoo_install.push(into_string(flag, value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--gentoo-prefer-use",
        section: Section::Provisioning,
        placeholder: "FLAGS",
        help: &[
            "Prefer builds carrying these space-separated USE flags,",
            "and builds without the ones written '-flag'. A",
            "preference, not a constraint: it reorders the candidate",
            "builds and cannot make an atom unsatisfiable, though the",
            "build it picks can bring in a closure that does not",
            "resolve. Repeatable",
        ],
        take: Take::One(|options, flag, value| {
            options.gentoo_prefer_use.extend(
                into_string(flag, value)?
                    .split_ascii_whitespace()
                    .map(str::to_string),
            );
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--gentoo-plan",
        section: Section::Provisioning,
        placeholder: "FILE",
        help: &[
            "Install the packages FILE names, resolving nothing.",
            "FILE is a plan document a previous run wrote. The",
            "flags that shape a resolution (--gentoo-install,",
            "--gentoo-prefer-use) cannot be given with it. A",
            "package the root holds as the planned build is",
            "skipped, and one whose slot the root already holds,",
            "another build of that version among them, is refused",
        ],
        take: Take::One(|options, _flag, value| {
            options.gentoo_plan = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--gentoo-mirror",
        section: Section::Provisioning,
        placeholder: "URL",
        help: &["Archive mirror (default:", "http://distfiles.gentoo.org)"],
        modes: &[Mode::Launch, Mode::GentooVariants, Mode::GentooPackages],
        take: Take::One(|options, flag, value| {
            options.gentoo_mirror = Some(fetchable_mirror(flag, into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--gentoo-mirror-fallback",
        section: Section::Provisioning,
        placeholder: "URL",
        help: &[
            "A further URL for the same archive, tried when the",
            "primary mirror does not serve a resource (repeatable,",
            "in order)",
        ],
        modes: &[Mode::Launch, Mode::GentooVariants, Mode::GentooPackages],
        take: Take::One(|options, flag, value| {
            options
                .gentoo_mirror_fallback
                .push(fetchable_mirror(flag, into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--gentoo-cache",
        section: Section::Provisioning,
        placeholder: "DIR",
        help: &[
            "Cache the downloaded stage3, its digest document and",
            "the binary packages in DIR, reused across runs",
        ],
        take: Take::One(|options, _flag, value| {
            options.gentoo_cache = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--gentoo-max-pointer-age",
        section: Section::Provisioning,
        placeholder: "DAYS",
        help: &[
            "Refuse a signed pointer document regenerated more than",
            "DAYS ago (default: 30), or 'none' to accept one of any",
            "age. Gentoo publishes no expiry of any kind, so this",
            "timestamp is the only thing that says when a document",
            "stopped being current; clearing the bound accepts a",
            "replayed one, which is what an archived mirror needs.",
            "The key that signed it must still be in force",
        ],
        modes: &[Mode::Launch, Mode::GentooVariants],
        take: Take::One(|options, flag, value| {
            options.gentoo_max_pointer_age = Some(parse_pointer_age(&into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--gentoo-variants",
        section: Section::Provisioning,
        placeholder: "ARCH",
        help: &[
            "Print the stage3 variants ARCH publishes, from the",
            "signed enumeration, and exit. Takes --gentoo-mirror,",
            "--gentoo-mirror-fallback and --gentoo-max-pointer-age",
        ],
        modes: &[Mode::GentooVariants],
        selects: true,
        take: Take::One(|options, flag, value| {
            options.listing.architecture = Some(into_string(flag, value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--gentoo-packages",
        section: Section::Provisioning,
        placeholder: "ARCH",
        help: &[
            "Print what the binhost publishes for ARCH: every",
            "package name and its versions, and exit. Takes",
            "--gentoo-binhost, --gentoo-mirror and",
            "--gentoo-mirror-fallback",
        ],
        modes: &[Mode::GentooPackages],
        selects: true,
        take: Take::One(|options, flag, value| {
            options.listing.architecture = Some(into_string(flag, value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--gentoo-installed",
        section: Section::Provisioning,
        placeholder: "ROOT",
        help: &[
            "Print what the Gentoo root at ROOT already has",
            "installed, from its own package database, and exit.",
            "Reaches no network",
        ],
        modes: &[Mode::GentooInstalled],
        selects: true,
        needs: "a directory",
        take: Take::One(|options, _flag, value| {
            options.listing.installed = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--gentoo-keyring-horizon",
        section: Section::Provisioning,
        help: &[
            "Print the Gentoo release certificates the vendored",
            "keyring trusts: each one, whether it can still sign,",
            "and when its authority lapses. Reaches no network",
        ],
        modes: &[Mode::GentooKeyring],
        selects: true,
        // Naming the mode is all it does.
        take: Take::Bare(|_| {}),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--debian-keyring-horizon",
        section: Section::Provisioning,
        help: &[
            "Print the certificates the Debian archive keyring",
            "holds, embedded or --debian-keyring's: each one,",
            "whether it can still sign, and when its authority",
            "lapses. Reaches no network",
        ],
        modes: &[Mode::DebianKeyring],
        selects: true,
        // Naming the mode is all it does.
        take: Take::Bare(|_| {}),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--remove-rootfs",
        section: Section::Provisioning,
        placeholder: "DIR",
        help: &[
            "Delete the provisioned rootfs at DIR and exit,",
            "including one a range-mapped sandbox wrote and a plain",
            "'rm -rf' cannot remove. Give the --identity-map the",
            "tree was provisioned under; the default is",
            "'subordinate'. The sibling lock file DIR.lock goes with",
            "it, since provisioning wrote that file; --keep-lock",
            "leaves it. Removing a path that is not there succeeds,",
            "so the call is repeatable. Takes --identity-map and",
            "--keep-lock alone: it removes a rootfs rather than",
            "running a command in one",
        ],
        modes: &[Mode::Remove],
        selects: true,
        needs: "a directory",
        take: Take::One(|options, flag, value| {
            // The lock is the default; `--keep-lock` decides at the end.
            options
                .removal
                .target(flag, Removal::Rootfs { remove_lock: true }, value)
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--keep-lock",
        section: Section::Provisioning,
        help: &[
            "Leave the DIR.lock sibling in place when",
            "--remove-rootfs deletes DIR. Use it where DIR merely",
            "contains rootfs trees rather than being one, so that",
            "DIR.lock is an unrelated file the command never named",
        ],
        modes: &[Mode::Remove],
        take: Take::Bare(|options| options.removal.keep_lock = true),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--remove-overlay-upper",
        section: Section::Provisioning,
        placeholder: "DIR",
        help: &[
            "Delete the overlay upper at DIR and the work directory",
            "kept beside it, and exit: how a run on --overlay-upper",
            "is reverted. Give the --identity-map the sandbox ran",
            "under; the default is 'subordinate'. A work directory",
            "named with --overlay-work is removed with",
            "--remove-rootfs and --keep-lock. Removing a path that",
            "is not there succeeds. Takes --identity-map alone",
        ],
        modes: &[Mode::Remove],
        selects: true,
        needs: "a directory",
        take: Take::One(|options, flag, value| {
            options.removal.target(flag, Removal::OverlayUpper, value)
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--export-rootfs",
        section: Section::Provisioning,
        placeholder: "DIR",
        help: &[
            "Write the provisioned rootfs at DIR to a tar archive",
            "and exit, preserving the ownership the tree intends",
            "and the extended attributes a host-side 'tar' cannot",
            "read. Give the --identity-map the tree was provisioned",
            "under; the default is 'subordinate'. Takes --export-to,",
            "--identity-map and --clamp-mtime alone: it exports a",
            "rootfs rather than running a command in one",
        ],
        modes: &[Mode::Export],
        selects: true,
        needs: "a directory",
        take: Take::One(|options, _flag, value| {
            options.export.source = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--export-to",
        section: Section::Provisioning,
        placeholder: "FILE",
        help: &[
            "Where --export-rootfs writes. The default is standard",
            "output, so the archive pipes into a compressor without",
            "a temporary file; writing one to a terminal is refused",
        ],
        modes: &[Mode::Export],
        take: Take::One(|options, _, value| {
            options.export.dest = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--clamp-mtime",
        section: Section::Provisioning,
        placeholder: "EPOCH",
        help: &[
            "Cap every modification time --export-rootfs records at",
            "EPOCH, a Unix timestamp in seconds. With it the archive",
            "is byte-reproducible given the tree",
        ],
        modes: &[Mode::Export],
        take: Take::One(|options, flag, value| {
            options.export.clamp_mtime = Some(parse_epoch(flag, &into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--changes",
        section: Section::Provisioning,
        placeholder: "UPPER",
        help: &[
            "Print what a run wrote through an overlay whose upper",
            "is UPPER, against the lowers --overlay-lower names, one",
            "change a line, and exit: A added, M modified with what",
            "differs, D removed, T replaced by another type, each",
            "with its path quoted. Takes --overlay-lower and --json",
            "alone",
        ],
        modes: &[Mode::Changes],
        selects: true,
        needs: "a directory",
        take: Take::One(|options, _flag, value| {
            options.changes.upper = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--apply-changes",
        section: Section::Provisioning,
        placeholder: "UPPER",
        help: &[
            "Write what a run wrote through an overlay whose upper",
            "is UPPER, against the lowers --overlay-lower names,",
            "into the directory --to names, and exit. A change the",
            "target also made after the run began, one touching a",
            "protected path (.git and what it leads to, .envrc, git",
            "hook managers', mise's, editor, CI, shell startup, ssh,",
            "user session and git user configuration files, and a",
            "directory made into a repository), or a symbolic link",
            "leading out of the target refuses the whole apply,",
            "naming each; nothing is written then",
        ],
        modes: &[Mode::ApplyChanges],
        selects: true,
        needs: "a directory",
        take: Take::One(|options, _flag, value| {
            options.changes.upper = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--to",
        section: Section::Provisioning,
        placeholder: "DIR",
        help: &["Where --apply-changes writes: usually the lower the run started from"],
        modes: &[Mode::ApplyChanges],
        needs: "a directory",
        take: Take::One(|options, _flag, value| {
            options.changes.to = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--protect",
        section: Section::Provisioning,
        placeholder: "PATH",
        help: &[
            "Refuse an --apply-changes that changes PATH, relative",
            "to the target's top, or what lies beneath it (repeatable)",
        ],
        modes: &[Mode::ApplyChanges],
        take: Take::One(|options, flag, value| {
            options
                .changes
                .protected
                .push(Protected::path(relative_value(flag, value)?));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--protect-name",
        section: Section::Provisioning,
        placeholder: "NAME",
        help: &[
            "Refuse an --apply-changes that changes an entry named",
            "NAME at any depth, or what lies beneath one (repeatable)",
        ],
        modes: &[Mode::ApplyChanges],
        take: Take::One(|options, flag, value| {
            options.changes.protected.push(protected_name(flag, value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--no-protection",
        section: Section::Provisioning,
        help: &[
            "Drop the paths --apply-changes protects by default;",
            "--protect and --protect-name still add theirs",
        ],
        modes: &[Mode::ApplyChanges],
        take: Take::Bare(|options| options.changes.no_protection = true),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--only",
        section: Section::Provisioning,
        placeholder: "PATH",
        help: &[
            "Apply only the changes at PATH, relative to the",
            "target's top, and beneath it (repeatable)",
        ],
        modes: &[Mode::ApplyChanges],
        take: Take::One(|options, flag, value| {
            options.changes.only.push(relative_value(flag, value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--since",
        section: Section::Provisioning,
        placeholder: "EPOCH",
        help: &[
            "Hold the --apply-changes target to EPOCH, a Unix",
            "timestamp in seconds, rather than to when the run",
            "began, the upper's creation or the time a fork",
            "recorded on it: an entry it changed since is refused",
        ],
        modes: &[Mode::ApplyChanges],
        take: Take::One(|options, flag, value| {
            options.changes.since = Some(parse_since(flag, &into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--links-leading-out",
        section: Section::Provisioning,
        help: &[
            "Let --apply-changes write a symbolic link that leads",
            "out of the target, absolute or climbing above its top,",
            "which it refuses otherwise",
        ],
        modes: &[Mode::ApplyChanges],
        take: Take::Bare(|options| options.changes.links_leading_out = true),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--profile",
        section: Section::Profiles,
        placeholder: "FILE",
        help: &[
            "Load a sandbox profile: TOML, or JSON in the same",
            "schema where its first character is '{'. Flags given",
            "alongside override its settings, binds and variables",
            "extend it, and any [hardening] table it carries takes",
            "effect. A profile is trusted like a script: it can",
            "bind any host path, issue raw mounts, share the host",
            "network, and share the host PID namespace. Load only",
            "a profile you trust, or use --restricted-profile.",
            "Give it more than once to lay each profile over the",
            "ones before it. A profile's own extends = \"FILE\" lays",
            "it over that one, relative to its directory. A name",
            "that begins with a colon is a profile fcage holds,",
            "which --print-profile prints:",
        ],
        roster: Some(preset_names),
        modes: &[Mode::Launch, Mode::PrintProfile],
        take: Take::One(|options, _flag, value| {
            let path = PathBuf::from(value);
            set_profile(options, path, false)?;
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--restricted-profile",
        section: Section::Profiles,
        placeholder: "FILE",
        help: &[
            "Load a profile from an untrusted source: like",
            "--profile, but the operations that map host resources",
            "into the sandbox, write to the host, or share a host",
            "namespace are refused, and so is the hardening the",
            "flags would add to; the library's RestrictedProfile",
            "lists each. A [netstack] table and extends are refused",
            "as well.",
            "It names no root but an empty one: give the sandbox's",
            "root with --rootfs, --empty-rootfs, --host-rootfs or",
            "--overlay-lower. A run takes one",
        ],
        take: Take::One(|options, _flag, value| {
            let path = PathBuf::from(value);
            set_profile(options, path, true)?;
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--overlay-lower",
        section: Section::Profiles,
        placeholder: "DIR",
        help: &[
            "Root the sandbox on an overlay whose base is DIR",
            "(repeatable and ordered: the first is the base, each",
            "later one is laid over it). Alternative to --rootfs",
        ],
        modes: &[Mode::Launch, Mode::Changes, Mode::ApplyChanges],
        needs: "a directory",
        take: Take::One(|options, _flag, value| {
            options.overlay_lowers.push(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--overlay-upper",
        section: Section::Profiles,
        placeholder: "DIR",
        help: &[
            "Where the overlay's writes land; DIR persists after",
            "the sandbox exits, so discarding it with",
            "--remove-overlay-upper reverts the run. Required with",
            "--overlay-lower",
        ],
        take: Take::One(|options, _flag, value| {
            options.overlay_upper = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--overlay-work",
        section: Section::Profiles,
        placeholder: "DIR",
        help: &[
            "Override the overlay's work directory, which must sit",
            "on the same filesystem as the upper",
        ],
        take: Take::One(|options, _flag, value| {
            options.overlay_work = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--bind",
        section: Section::Profiles,
        placeholder: "SRC DEST",
        help: &["Bind-mount host path SRC read-write at DEST"],
        needs: "a source and a target",
        take: Take::Two(|options, _flag, value, second| {
            let source = value;
            let target = second;
            options.mounts.push(Mount::Bind(
                Bind::new(PathBuf::from(source), PathBuf::from(target)).read_only(false),
            ));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--ro-bind",
        section: Section::Profiles,
        placeholder: "SRC DEST",
        help: &["Bind-mount host path SRC read-only at DEST"],
        needs: "a source and a target",
        take: Take::Two(|options, _flag, value, second| {
            let source = value;
            let target = second;
            options.mounts.push(Mount::Bind(
                Bind::new(PathBuf::from(source), PathBuf::from(target)).read_only(true),
            ));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--bind-noexec",
        section: Section::Profiles,
        placeholder: "SRC DEST",
        help: &[
            "Bind-mount SRC read-write at DEST, where the command",
            "can run nothing in it",
        ],
        needs: "a source and a target",
        take: Take::Two(|options, _flag, source, target| {
            options.mounts.push(Mount::Bind(
                Bind::new(PathBuf::from(source), PathBuf::from(target)).noexec(true),
            ));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--ro-bind-noexec",
        section: Section::Profiles,
        placeholder: "SRC DEST",
        help: &[
            "Bind-mount SRC read-only at DEST, likewise, as for",
            "input that is data and nothing else",
        ],
        needs: "a source and a target",
        take: Take::Two(|options, _flag, source, target| {
            options.mounts.push(Mount::Bind(
                Bind::new(PathBuf::from(source), PathBuf::from(target))
                    .read_only(true)
                    .noexec(true),
            ));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--symlink",
        section: Section::Profiles,
        placeholder: "TARGET PATH",
        help: &[
            "Create a symbolic link at PATH inside the sandbox,",
            "pointing at TARGET, in its place among the mounts",
        ],
        needs: "a target and a path",
        take: Take::Two(|options, _flag, target, path| {
            options.mounts.push(Mount::Symlink(Symlink::new(
                PathBuf::from(target),
                PathBuf::from(path),
            )));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--hide",
        section: Section::Profiles,
        placeholder: "PATH",
        help: &[
            "Hide PATH inside the sandbox, in its place among the",
            "mounts: a directory reads empty, a file reads empty,",
            "and neither can be written. A missing PATH hides",
            "nothing (repeatable)",
        ],
        take: Take::One(|options, _flag, value| {
            options
                .mounts
                .push(Mount::Hide(Hide::new(PathBuf::from(value))));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--hide-matching",
        section: Section::Profiles,
        placeholder: "DIR PATTERN",
        help: &[
            "Hide each entry beneath DIR inside the sandbox whose",
            "name matches PATTERN, such as '.env*', as --hide",
            "does. One made after the launch is not hidden",
            "(repeatable)",
        ],
        needs: "a directory and a pattern",
        take: Take::Two(|options, flag, directory, pattern| {
            let pattern = pattern
                .into_string()
                .map_err(|pattern| format!("{flag}: {pattern:?} is not UTF-8"))?;
            options.mounts.push(Mount::HideMatching(HideMatching::new(
                PathBuf::from(directory),
                [pattern],
            )));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--read-only",
        section: Section::Profiles,
        placeholder: "PATH",
        help: &[
            "Make PATH inside the sandbox read-only where it stands,",
            "in its place among the mounts, such as a working",
            "tree's .git/hooks; PATH must exist (repeatable)",
        ],
        take: Take::One(|options, _flag, value| {
            options
                .mounts
                .push(Mount::ReadOnly(ReadOnly::new(PathBuf::from(value))));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--overlay-tree",
        section: Section::Profiles,
        placeholder: "DIR UPPER",
        help: &[
            "Overlay host directory DIR at its own path, in its",
            "place among the mounts: the command's writes there land",
            "in UPPER, and DIR is left as it was (repeatable). A",
            "profile's kind = \"overlay\" mount names another target,",
            "stacked lowers, or a work directory",
        ],
        needs: "a directory and an upper",
        take: Take::Two(|options, flag, value, second| {
            let tree =
                std::path::absolute(&value).map_err(|err| format!("{flag}: {value:?}: {err}"))?;
            options.mounts.push(Mount::Overlay(OverlayMount::new(
                &tree,
                Overlay::new().lower(&tree).upper(PathBuf::from(second)),
            )));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--raw-mount",
        section: Section::Profiles,
        placeholder: "SPEC",
        help: &[
            "A mount the typed options do not model, passed to the",
            "kernel as given. SPEC is space-separated key=value",
            "fields: 'target=/sys fstype=sysfs flags=0xE",
            "[source=...] [data=...]'. Only the target is validated",
            "and confined. Repeatable.",
            "Mounts apply in the order these flags appear, so a",
            "--raw-mount tmpfs followed by --bind flags into it",
            "builds a directory the sandbox owns outright",
        ],
        take: Take::One(|options, flag, value| {
            options
                .mounts
                .push(Mount::Raw(parse_raw_mount(&into_string(flag, value)?)?));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--tmp-size",
        section: Section::Profiles,
        placeholder: "BYTES",
        help: &[
            "Hold the sandbox's /tmp to BYTES (default half of the",
            "machine's memory); a write past it fails. The memory",
            "the command can take is --cgroup memory-max's to bound",
        ],
        take: Take::One(|options, flag, value| {
            options.tmp_size = Some(parse_bytes(flag, &into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--shm-size",
        section: Section::Profiles,
        placeholder: "BYTES",
        help: &["Hold the sandbox's /dev/shm to BYTES, likewise"],
        take: Take::One(|options, flag, value| {
            options.shm_size = Some(parse_bytes(flag, &into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--identity-map",
        section: Section::Identity,
        placeholder: "M",
        help: &[
            "How the user namespace maps identities: 'single'",
            "(default: root inside is you outside, and no other id",
            "exists), 'subordinate' (root plus your whole",
            "subordinate allocation, through newuidmap/newgidmap),",
            "or explicit extents,",
            "'uid=IN:OUT:COUNT[,...] gid=IN:OUT:COUNT[,...]'",
        ],
        modes: &[Mode::Launch, Mode::Remove, Mode::Export],
        take: Take::One(|options, flag, value| {
            options.identity_map = Some(parse_identity_map(flag, &into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--run-as",
        section: Section::Identity,
        placeholder: "UID:GID[:G,...]",
        help: &[
            "Run the command as a non-root identity inside the",
            "sandbox, with optional supplementary groups. Every id",
            "must be contained in the identity map; groups need a",
            "gid map wider than the caller's own gid",
        ],
        take: Take::One(|options, flag, value| {
            options.run_as = Some(parse_run_as(&into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--present-as",
        section: Section::Identity,
        placeholder: "UID:GID|own",
        help: &[
            "Under the single identity map, show yourself to the",
            "command as UID:GID rather than as root, or as your own",
            "ids with 'own'. The command runs as that identity and",
            "holds no capability beyond a --keep-caps set, but on",
            "the host it is still you. A uid of 0 is refused",
        ],
        take: Take::One(|options, flag, value| {
            let text = into_string(flag, value)?;
            options.present_as = Some(
                text.parse::<PresentedIdentity>()
                    .map_err(|error| format!("{flag}: {error}"))?,
            );
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--rlimit",
        section: Section::Identity,
        placeholder: "RES=SOFT[:HARD]",
        help: &[
            "Set a resource limit on the command, inherited by",
            "every process it starts. A value may be 'unlimited',",
            "and an omitted hard limit repeats the soft one.",
            "Repeatable (e.g. --rlimit processes=64 --rlimit",
            "address-space=536870912). RES is one of:",
        ],
        roster: Some(resource_names),
        restriction: true,
        take: Take::One(|options, flag, value| {
            options
                .process
                .rlimits
                .push(parse_rlimit(&into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--cgroup-parent",
        section: Section::Identity,
        placeholder: "DIR",
        help: &[
            "Run each launch in a cgroup of its own, created beneath",
            "DIR: a cgroup v2 directory this process may create",
            "cgroups in, such as a scope systemd-run --user --scope",
            "-p Delegate=yes gives it. The cgroup accounts for and",
            "kills the whole process tree",
        ],
        restriction: true,
        take: Take::One(|options, _flag, value| {
            options.process.cgroup_parent = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--cgroup",
        section: Section::Identity,
        placeholder: "LIMIT=VALUE",
        help: &[
            "Hold the whole process tree to a limit, through the",
            "--cgroup-parent cgroup. Repeatable. LIMIT is one of",
            "memory-max and memory-swap-max (bytes), pids-max,",
            "cpu-max (QUOTA[:PERIOD], microseconds, PERIOD default",
            "100000), and cpu-weight (1 to 10000)",
        ],
        restriction: true,
        take: Take::One(|options, flag, value| {
            options
                .process
                .cgroup_limits
                .push(parse_cgroup_limit(&into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--cgroup-required",
        section: Section::Identity,
        help: &[
            "Refuse a launch whose --cgroup limits have no",
            "--cgroup-parent to apply them beneath (the default;",
            "--no-cgroup-required runs it without them)",
        ],
        restriction: true,
        take: Take::Bare(|options| {
            options.process.cgroup_required = Some(true);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--path-lookup",
        section: Section::Command,
        help: &[
            "Resolve a command with no slash against the sandbox's",
            "PATH, the way a shell does",
        ],
        modes: &[Mode::Launch, Mode::Exec],
        take: Take::Bare(|options| {
            options.path_lookup = Some(true);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--setenv",
        section: Section::Command,
        placeholder: "NAME VALUE",
        help: &["Set an environment variable for the command"],
        needs: "a name and a value",
        // A variable may be set to nothing; its name may not be, which the
        // take refuses.
        empty: true,
        restriction: true,
        modes: &[Mode::Launch, Mode::Exec],
        take: Take::Two(|options, flag, value, second| {
            check_env_name(flag, &value)?;
            options.process.setenv.push((value, second));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--hostname",
        section: Section::Command,
        placeholder: "NAME",
        help: &["Set the hostname inside the sandbox"],
        take: Take::One(|options, _flag, value| {
            options.hostname = Some(value);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--chdir",
        section: Section::Command,
        placeholder: "DIR",
        help: &["Working directory inside the sandbox (default /)"],
        restriction: true,
        modes: &[Mode::Launch, Mode::Exec],
        take: Take::One(|options, _flag, value| {
            options.process.chdir = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--stdin",
        section: Section::Command,
        placeholder: "MODE",
        help: &[
            "Standard input: inherit (default) or null. With null",
            "the command also runs in a session of its own, so the",
            "terminal fcage was started from is not its controlling",
            "terminal; an interrupt there stops fcage, which stops",
            "the sandbox. Standard output and standard error still",
            "reach that terminal unless redirected, which a shell",
            "already spells and a profile carries as stdout/stderr",
        ],
        restriction: true,
        modes: &[Mode::Launch, Mode::Exec],
        take: Take::One(|options, _flag, value| {
            options.process.stdin = Some(parse_stdin(&value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--terminal",
        section: Section::Command,
        help: &[
            "Give the sandbox a pseudoterminal of its own and relay",
            "this terminal to it: interactive programs work, and the",
            "sandbox reaches nothing of the terminal fcage was",
            "started from. Under --restrict the command sees the",
            "host's /dev/pts, and only Landlock grants that leave it",
            "out keep it from opening that terminal by its path.",
            "TERM passes through as ever unless",
            "--no-base-env is given, and --setenv TERM overrides it.",
            "From a script, where fcage's own input is not a",
            "terminal, this degrades to a plain byte relay around a",
            "sandbox that still has a real terminal of its own, at",
            "80x24. With --exec the terminal is the command's alone,",
            "allocated in the session's sandbox and handed to this",
            "process, which relays to it the same way",
        ],
        restriction: true,
        modes: &[Mode::Launch, Mode::Exec],
        take: Take::Bare(|options| {
            options.terminal = true;
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--timeout",
        section: Section::Command,
        placeholder: "SECS",
        help: &[
            "Terminate the command after SECS seconds, kill it",
            "--kill-after seconds later, and exit 124",
        ],
        restriction: true,
        modes: &[Mode::Launch, Mode::Exec],
        take: Take::One(|options, flag, value| {
            options.timeout = Some(parse_seconds(flag, &value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--kill-after",
        section: Section::Command,
        placeholder: "SECS",
        help: &["Grace between terminate and kill (default 10)"],
        restriction: true,
        modes: &[Mode::Launch, Mode::Exec],
        take: Take::One(|options, flag, value| {
            options.kill_after = Some(parse_seconds(flag, &value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--stop-with-caller",
        section: Section::Command,
        help: &[
            "Stop the sandbox when fcage itself exits (the default;",
            "--no-stop-with-caller leaves it running)",
        ],
        restriction: true,
        take: Take::Bare(|options| {
            options.process.stop_with_caller = Some(true);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--events",
        section: Section::Command,
        placeholder: "PATH",
        help: &[
            "Write what fcage says of its own to PATH as events,",
            "one JSON object per line, and nothing of fcage's on",
            "standard error, which carries the command's alone. A",
            "program passes a pipe as /dev/fd/N; a file is appended",
            "to",
        ],
        restriction: true,
        modes: &[Mode::Launch, Mode::Exec],
        take: Take::One(|options, _flag, value| {
            options.events = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--serve",
        section: Section::Command,
        placeholder: "SOCKET",
        help: &[
            "Start the sandbox with no command and serve further",
            "commands in it on a unix socket that fcage creates at",
            "SOCKET, in a directory only you can write, and removes",
            "when done. fcage --exec, or a program that connects,",
            "runs commands in it, one at a time per connection,",
            "each confined as a launch's command; a process outside",
            "fcage's own user namespace, as a sandbox's is, is",
            "refused, and so is a connection past the 69 served at",
            "once. Takes no command. Ends on a stop request or",
            "SIGINT, SIGTERM, SIGHUP or SIGQUIT, terminating the",
            "sandbox and killing it --kill-after seconds later",
        ],
        take: Take::One(|options, _flag, value| {
            options.serve = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--serve-until-closed",
        section: Section::Command,
        placeholder: "PATH",
        help: &[
            "End the --serve session when PATH reaches end of",
            "file: a pipe whose write end the caller holds, passed",
            "as /dev/fd/N, so the session ends with its caller",
        ],
        take: Take::One(|options, _flag, value| {
            options.serve_until_closed = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--exec",
        section: Section::Command,
        placeholder: "SOCKET",
        help: &[
            "Run COMMAND in the sandbox an fcage --serve session",
            "holds on SOCKET, with this process's standard streams,",
            "a file relayed through a pipe, and exit as it does. A",
            "server of another user's, or in another user namespace,",
            "is refused. SIGINT, SIGTERM, SIGHUP and SIGQUIT are",
            "forwarded to the command, and with --terminal a second",
            "one kills it. This process's end ends it. Takes",
            "--chdir, --setenv, --path-lookup, --no-path-lookup,",
            "--stdin, --terminal, --timeout, --kill-after and",
            "--events, each as a launch takes it;",
            "--kill-after alone is the grace the session gives the",
            "command if this process goes. The timeout, and this",
            "process's end, end what the command started only",
            "where the session has --cgroup-parent; otherwise they",
            "end the command, and what it left running runs on",
        ],
        modes: &[Mode::Exec],
        selects: true,
        needs: "a socket",
        take: Take::One(|options, _flag, value| {
            options.exec_socket = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--share-net",
        section: Section::Networking,
        help: &["Share the host network (default: isolated loopback)"],
        take: Take::Bare(|options| {
            options.network = Some(Network::Host);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--allow-vsock",
        section: Section::Networking,
        help: &[
            "Let the command use vsock, which reaches a virtual",
            "machine's host, or this host's own services, past any",
            "network; under WSL2 it starts Windows programs. This",
            "also gives back io_uring, and a 32-bit glibc program's",
            "sockets, which are refused with it",
        ],
        restriction: true,
        take: Take::Bare(|options| {
            options.process.allow_vsock = Some(true);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--deny-net",
        section: Section::Networking,
        help: &[
            "Isolated network with loopback left down (no",
            "connectivity at all, not even 127.0.0.1)",
        ],
        take: Take::Bare(|options| {
            options.network = Some(Network::None);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--nameserver",
        section: Section::Networking,
        placeholder: "ADDRESS",
        help: &[
            "Name ADDRESS in the sandbox's resolv.conf, a file of",
            "its own in place of the rootfs's and the host's",
            "(repeatable, at most three)",
        ],
        take: Take::One(|options, flag, value| {
            let value = into_string(flag, value)?;
            let address = value
                .parse::<IpAddr>()
                .map_err(|_| format!("{flag} expects an IP address, not {value:?}"))?;
            options.nameservers.push(address);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--resolver-wait",
        section: Section::Networking,
        placeholder: "SECONDS",
        help: &[
            "Have the sandbox's resolver wait at least SECONDS for",
            "the nameservers to answer, or as long as it can where",
            "that is less: a minute for musl, two for glibc",
        ],
        take: Take::One(|options, flag, value| {
            options.resolver_wait = Some(parse_seconds(flag, &value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--forward-loopback",
        section: Section::Networking,
        placeholder: "PORT TARGET",
        help: &[
            "Listen on the sandbox's loopback at PORT, an",
            "ADDRESS:PORT or a bare PORT on 127.0.0.1, and carry",
            "each TCP connection the command makes there to TARGET",
            "on the host: an absolute path naming a unix socket,",
            "or an ADDRESS:PORT (repeatable). Needs the isolated",
            "network",
        ],
        needs: "a sandbox port and a target",
        take: Take::Two(|options, flag, value, second| {
            let address = parse_host_address(flag, &into_string(flag, value)?)?;
            // The library refuses both at the listen; refused here, each is
            // the usage error it is.
            if !address.ip().is_loopback() {
                return Err(format!(
                    "{flag}: {} is not a loopback address; the listener is on the \
                     sandbox's loopback",
                    address.ip()
                ));
            }
            if address.port() == 0 {
                return Err(format!(
                    "{flag}: the port must not be 0; it names the port the command connects to"
                ));
            }
            let target = forward::Target::parse(flag, &into_string(flag, second)?)?;
            options.forwards.push((address, target));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--netstack",
        section: Section::Networking,
        help: &[
            "Attach the native userspace network stack: IPv4 and",
            "IPv6 for the isolated network, outbound and to any",
            "--netstack-publish port, carried over host sockets",
            "with no external helper. The sandbox's resolv.conf",
            "names the stack's nameserver, unless --no-resolv-conf,",
            "--no-managed-mounts or --nameserver is given or a",
            "mount of the run's own claims the file. A profile's",
            "[netstack] table configures the stack",
        ],
        take: Take::Bare(|options| {
            options.netstack = true;
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--netstack-cidr",
        section: Section::Networking,
        placeholder: "V4/LEN",
        help: &[
            "IPv4 network for --netstack (default 10.0.2.0/24; the",
            "gateway is host 2, the guest host 15)",
        ],
        take: Take::One(|options, flag, value| {
            options.netstack_cidr = Some(parse_subnet(flag, &into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--netstack-cidr6",
        section: Section::Networking,
        placeholder: "V6/LEN",
        help: &[
            "IPv6 network for --netstack (default fd00::/64; the",
            "gateway is host 2, the guest host 15)",
        ],
        take: Take::One(|options, flag, value| {
            options.netstack_cidr6 = Some(parse_subnet(flag, &into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--netstack-no-ipv4",
        section: Section::Networking,
        help: &[
            "Run the stack without IPv4, for a workload or a host",
            "where it is unwanted. The guest is then given no IPv4",
            "address and the stack answers no IPv4 traffic",
        ],
        take: Take::Bare(|options| {
            options.netstack_ipv4 = Some(false);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--netstack-no-ipv6",
        section: Section::Networking,
        help: &[
            "Run the stack without IPv6, for a host that offers no",
            "IPv6 connectivity. The guest is then given no IPv6",
            "address and the stack answers no IPv6 traffic",
        ],
        take: Take::Bare(|options| {
            options.netstack_ipv6 = Some(false);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--netstack-interface",
        section: Section::Networking,
        placeholder: "NAME",
        help: &[
            "Name the stack's interface inside the sandbox (default",
            "tap0; 1 to 15 bytes, free of '/', ':', '%', and",
            "whitespace)",
        ],
        take: Take::One(|options, flag, value| {
            options.netstack_interface = Some(into_string(flag, value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--netstack-mtu",
        section: Section::Networking,
        placeholder: "N",
        help: &[
            "Interface MTU for --netstack (default 1500; from 576,",
            "or 1280 while IPv6 is enabled, to 65521)",
        ],
        take: Take::One(|options, flag, value| {
            options.netstack_mtu = Some(parse_mtu(&into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--netstack-host-loopback",
        section: Section::Networking,
        help: &[
            "Map connections to the gateway address onto the host's",
            "loopback, 127.0.0.1 or ::1, port preserved, to reach a",
            "service bound there (off by default; every other loopback",
            "destination stays blocked, including a resolver on",
            "another loopback address such as systemd-resolved's",
            "127.0.0.53 stub)",
        ],
        take: Take::Bare(|options| {
            options.netstack_host_loopback = Some(true);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--netstack-host-port",
        section: Section::Networking,
        placeholder: "PORT",
        help: &[
            "Map connections to the gateway address on PORT alone",
            "onto the host's loopback, the narrower form of",
            "--netstack-host-loopback (repeatable; TCP and UDP)",
        ],
        take: Take::One(|options, flag, value| {
            let port = parse_port(flag, &into_string(flag, value)?)?;
            options.netstack_host_ports.push(port);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--netstack-publish",
        section: Section::Networking,
        placeholder: "HOST GUEST_PORT",
        help: &[
            "Listen on HOST, an ADDRESS:PORT or a bare PORT on",
            "127.0.0.1, and carry each TCP connection to the",
            "sandbox's GUEST_PORT (repeatable). HOST decides who",
            "can connect: 0.0.0.0 admits the network. Port 0",
            "picks a free port, which fcage reports on stderr",
        ],
        needs: "a host address and a guest port",
        take: Take::Two(|options, flag, value, second| {
            let host = parse_host_address(flag, &into_string(flag, value)?)?;
            let guest_port = parse_port(flag, &into_string(flag, second)?)?;
            // The library refuses it at build; refused here, it is the usage
            // error it is. Port 0 on the host side asks the kernel for a free
            // port, and the guest side has no such meaning.
            if guest_port == 0 {
                return Err(format!(
                    "{flag}: the guest port must not be 0; it names the port the \
                     sandbox's service listens on"
                ));
            }
            options.netstack_publish.push((host, guest_port));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--netstack-no-nameserver",
        section: Section::Networking,
        help: &[
            "Serve no DNS from the stack, which otherwise answers",
            "on port 53 of 10.0.2.3 and fd00::3 by asking the",
            "host's resolver; the sandbox keeps its rootfs's own",
            "resolv.conf",
        ],
        take: Take::Bare(|options| {
            options.netstack_nameserver = Some(false);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--netstack-upstream",
        section: Section::Networking,
        placeholder: "ADDRESS",
        help: &[
            "Have the stack's nameserver ask the resolver at",
            "ADDRESS, or ADDRESS:PORT with an IPv6 address in",
            "brackets (default: the first nameserver of the",
            "host's resolv.conf, a loopback one included)",
        ],
        take: Take::One(|options, flag, value| {
            options.netstack_upstream = Some(parse_upstream(flag, &into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--netstack-allow",
        section: Section::Networking,
        placeholder: "RULE",
        help: &[
            "Carry the sandbox's traffic only to what RULE admits",
            "(repeatable): an ADDRESS or ADDRESS/LEN, @local for",
            "the private ranges and the host's own networks, or a",
            "NAME or *.NAME for the names below it, with :PORTS",
            "such as :443, :80,443 or :8000-8999 (an IPv6 address",
            "with ports in brackets), and tcp: or udp: for one",
            "transport. A name is resolved through the stack's",
            "nameserver, which refuses the names no rule admits,",
            "and admits TCP alone, whose TLS server name or HTTP",
            "host is held to the rules too. Once one is given,",
            "everything no allow rule admits is refused. Loopback,",
            "link-local and the sandbox's own network stay refused",
            "whatever the rules say",
        ],
        take: Take::One(|options, flag, value| {
            options
                .netstack_allow
                .push(parse_destination_rule(flag, &into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--netstack-deny",
        section: Section::Networking,
        placeholder: "RULE",
        help: &[
            "Refuse the sandbox's traffic to what RULE matches,",
            "whatever an allow rule admits (repeatable; the form",
            "--netstack-allow takes). With deny rules alone,",
            "everything else is carried. A name rule refuses the",
            "name's questions to the stack's nameserver, a flow to",
            "an address it resolved, a TCP flow whose TLS server",
            "name or HTTP host it matches, and a QUIC connection",
            "on a UDP flow whose server name it matches",
        ],
        take: Take::One(|options, flag, value| {
            options
                .netstack_deny
                .push(parse_destination_rule(flag, &into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--netstack-log",
        section: Section::Networking,
        help: &[
            "Write each flow the network stack carries or refuses,",
            "and each question its nameserver relays or refuses,",
            "on standard error, one line each, naming the rule",
            "that decided it. Under --netstack-allow or",
            "--netstack-deny, refusals are written without it",
        ],
        take: Take::Bare(|options| {
            options.netstack_log = true;
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--netstack-report-servers",
        section: Section::Networking,
        help: &[
            "Have --netstack-log, which this requires, write the",
            "server each flow asks for too: the TLS server name,",
            "over TCP or QUIC, or the host of each HTTP request.",
            "It tells apart the names that share an address, and",
            "refuses nothing. Name rules read the flows they hold",
            "without it",
        ],
        take: Take::Bare(|options| {
            options.netstack_report_servers = Some(true);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--netstack-learn",
        section: Section::Networking,
        placeholder: "FILE",
        help: &[
            "Write the allow rules that admit what the command",
            "reached to FILE, a new file, as a profile's [netstack]",
            "table to review: one for each server a flow asked for",
            "and its port, or for a name or address where it asked",
            "for none. The run is held to no allow rule, a",
            "profile's own set aside, and still to every deny rule",
        ],
        take: Take::One(|options, _flag, value| {
            options.netstack_learn = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--netstack-ask",
        section: Section::Networking,
        placeholder: "SOCKET",
        help: &[
            "Ask before refusing a destination that no rule",
            "matches: fcage --approve, or a program that connects",
            "to SOCKET, a unix socket fcage creates in a directory",
            "only you can write and removes when done, allows it or",
            "refuses it for the rest of the run. With no allow rule",
            "everything is asked about, and with nobody to answer",
            "it is refused. A destination a deny rule matches is",
            "refused unasked. A process of a sandbox cannot connect",
        ],
        take: Take::One(|options, _flag, value| {
            options.netstack_ask = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--netstack-ask-timeout",
        section: Section::Networking,
        placeholder: "SECONDS",
        help: &[
            "Refuse a destination nobody has answered about within",
            "SECONDS, in place of 120; requires --netstack-ask",
        ],
        take: Take::One(|options, flag, value| {
            options.netstack_ask_timeout = Some(parse_seconds(flag, &value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--approve",
        section: Section::Networking,
        placeholder: "SOCKET",
        help: &[
            "Answer an fcage --netstack-ask run on SOCKET from the",
            "terminal this is started on, in a window beside the",
            "run's. Each destination the run asks about is shown in",
            "turn, and y allows it or n refuses it for the rest of",
            "the run. Ends with the run, or on ^D. Reads no answer",
            "from a pipe or a file: a program connects to SOCKET",
            "itself. A server of another user's, or in another",
            "user namespace, is refused",
        ],
        modes: &[Mode::Approve],
        selects: true,
        needs: "a socket",
        take: Take::One(|options, _flag, value| {
            options.approve = Some(PathBuf::from(value));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--restrict",
        section: Section::Hardening,
        help: &[
            "Confine the command with Landlock and seccomp only:",
            "no namespaces, no root filesystem swap, and paths are",
            "host paths. The fallback for hosts without",
            "unprivileged user namespaces; requires a Landlock",
            "grant (--landlock-ro, --landlock-rw, --landlock-fs,",
            "--landlock-bind, --landlock-connect) or a seccomp",
            "flag, and takes only these flags beside it:",
        ],
        roster: Some(restriction_flags),
        restriction: true,
        take: Take::Bare(|options| {
            options.restrict = true;
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--landlock-ro",
        section: Section::Hardening,
        placeholder: "PATH",
        help: &[
            "Grant the command read and execute beneath PATH under",
            "a Landlock ruleset (repeatable; a read, write or",
            "execute grant denies every path not granted, and",
            "leaves TCP to the network grants)",
        ],
        restriction: true,
        take: Take::One(|options, _flag, value| {
            options
                .process
                .landlock
                .push((PathBuf::from(value), FsAccess::READ | FsAccess::EXECUTE));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--landlock-rw",
        section: Section::Hardening,
        placeholder: "PATH",
        help: &[
            "Grant read, write, and execute beneath PATH",
            "(repeatable)",
        ],
        restriction: true,
        take: Take::One(|options, _flag, value| {
            options.process.landlock.push((
                PathBuf::from(value),
                FsAccess::READ | FsAccess::WRITE | FsAccess::EXECUTE,
            ));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--landlock-fs",
        section: Section::Hardening,
        placeholder: "ACCESS PATH",
        help: &[
            "Grant the accesses ACCESS names beneath PATH: any of",
            "the letters r, w, x and u, as a profile's access key",
            "takes them. r reads, w writes, x executes, and u is",
            "what --landlock-unix grants (repeatable)",
        ],
        needs: "an access set and a path",
        restriction: true,
        take: Take::Two(|options, flag, value, second| {
            let access = value
                .to_str()
                .ok_or_else(|| format!("{flag}: invalid access set {value:?}"))?
                .parse::<FsAccess>()
                .map_err(|err| format!("{flag}: {err}"))?;
            options
                .process
                .landlock
                .push((PathBuf::from(second), access));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--landlock-resolve-unix",
        section: Section::Hardening,
        help: &[
            "Refuse the command a connection to a pathname unix",
            "socket it did not create, except beneath a",
            "--landlock-unix path. On by default with",
            "--host-rootfs and --restrict where the kernel",
            "enforces it. Needs Landlock ABI 9",
        ],
        restriction: true,
        take: Take::Bare(|options| {
            options.process.landlock_resolve_unix = Some(true);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--landlock-unix",
        section: Section::Hardening,
        placeholder: "PATH",
        help: &[
            "Allow the command to connect to the unix sockets",
            "beneath PATH past --landlock-resolve-unix",
            "(repeatable)",
        ],
        restriction: true,
        take: Take::One(|options, _flag, value| {
            options
                .process
                .landlock
                .push((PathBuf::from(value), FsAccess::RESOLVE_UNIX));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--landlock-bind",
        section: Section::Hardening,
        placeholder: "PORT",
        help: &[
            "Allow binding a TCP socket to PORT under a Landlock",
            "ruleset (repeatable; enrolling any network grant denies",
            "every TCP bind and connect not granted, and refuses",
            "Multipath TCP and SMC sockets; port 0 permits a",
            "kernel-assigned ephemeral port; needs Landlock ABI 4)",
        ],
        restriction: true,
        take: Take::One(|options, flag, value| {
            let value = into_string(flag, value)?;
            options
                .process
                .landlock_net
                .push((parse_port(flag, &value)?, NetAccess::BIND));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--landlock-connect",
        section: Section::Hardening,
        placeholder: "PORT",
        help: &["Allow connecting a TCP socket to PORT (repeatable)"],
        restriction: true,
        take: Take::One(|options, flag, value| {
            let value = into_string(flag, value)?;
            options
                .process
                .landlock_net
                .push((parse_port(flag, &value)?, NetAccess::CONNECT));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--landlock-scope",
        section: Section::Hardening,
        placeholder: "LIST",
        help: &[
            "Deny the command signals to, and abstract-socket",
            "connections with, processes outside its Landlock",
            "domain: LIST is comma-separated, from signal and",
            "abstract-unix-socket, or empty for none. Default: none,",
            "or both with --restrict. Needs Landlock ABI 6",
        ],
        empty: true,
        restriction: true,
        take: Take::One(|options, flag, value| {
            options.process.landlock_scope = Some(parse_scopes(&into_string(flag, value)?)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--seccomp",
        section: Section::Hardening,
        placeholder: "curated",
        help: &[
            "Apply the curated seccomp deny-list of dangerous",
            "syscalls to the command, which --seccomp-deny,",
            "--seccomp-deny-rule and --seccomp-errno extend",
        ],
        restriction: true,
        take: Take::One(|options, flag, value| {
            parse_seccomp(&into_string(flag, value)?, &mut options.seccomp_curated)?;
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--seccomp-allow",
        section: Section::Hardening,
        placeholder: "LIST",
        help: &[
            "Allow only these syscalls, denying the rest with EPERM",
            "(comma-separated names, repeatable; must name every",
            "syscall the command needs)",
        ],
        restriction: true,
        take: Take::One(|options, flag, value| {
            let value = into_string(flag, value)?;
            parse_seccomp_names(flag, &value, &mut options.seccomp_allow)?;
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--seccomp-deny",
        section: Section::Hardening,
        placeholder: "LIST",
        help: &[
            "Deny these syscalls with EPERM, allowing the rest",
            "(comma-separated names, repeatable)",
        ],
        restriction: true,
        take: Take::One(|options, flag, value| {
            let value = into_string(flag, value)?;
            parse_seccomp_names(flag, &value, &mut options.seccomp_deny)?;
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--seccomp-allow-rule",
        section: Section::Hardening,
        placeholder: "RULE",
        help: &[
            "Allow a syscall only when its arguments match; RULE is",
            "a syscall name and comma-separated conditions, each of",
            "the form 'arg=N len=dword|qword op=OP value=V', with",
            "op one of eq, ne, ge, gt, le, lt, or masked-eq (which",
            "also takes mask=M). Repeatable; repeating a syscall",
            "accepts any of the rules. Example:",
            "'ioctl arg=1 len=dword op=eq value=0x5413'",
        ],
        restriction: true,
        take: Take::One(|options, flag, value| {
            let value = into_string(flag, value)?;
            options
                .seccomp_allow_rules
                .push(parse_seccomp_rule(flag, &value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--seccomp-deny-rule",
        section: Section::Hardening,
        placeholder: "RULE",
        help: &[
            "Deny a syscall only when its arguments match, in the",
            "same form as --seccomp-allow-rule",
        ],
        restriction: true,
        take: Take::One(|options, flag, value| {
            let value = into_string(flag, value)?;
            options
                .seccomp_deny_rules
                .push(parse_seccomp_rule(flag, &value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--seccomp-errno",
        section: Section::Hardening,
        placeholder: "SYSCALL=ERRNO",
        help: &[
            "Answer every call of SYSCALL with ERRNO, by name or",
            "number (1 to 4095), ahead of every other seccomp rule.",
            "Joins the policy the other seccomp flags or a profile",
            "set rather than replacing it (repeatable; e.g.",
            "clone3=ENOSYS, which the C library answers by falling",
            "back to clone)",
        ],
        restriction: true,
        take: Take::One(|options, flag, value| {
            let value = into_string(flag, value)?;
            options
                .seccomp_errno
                .push(parse_seccomp_errno(flag, &value)?);
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--seccomp-relax",
        section: Section::Hardening,
        placeholder: "LIST",
        help: &[
            "Leave the curated roster's entries for these syscalls",
            "out, so they run (comma-separated names, repeatable).",
            "Joins the curated policy the flags or a profile set",
        ],
        restriction: true,
        take: Take::One(|options, flag, value| {
            let value = into_string(flag, value)?;
            parse_seccomp_names(flag, &value, &mut options.seccomp_relax)?;
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--seccomp-reports",
        section: Section::Hardening,
        help: &[
            "Write each call the seccomp filter refuses the",
            "command on standard error, answering it with the",
            "policy's errno. The policy must allow sendmsg, which",
            "hands the reports over",
        ],
        restriction: true,
        take: Take::Bare(|options| {
            options.process.seccomp_reports = Some(true);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--drop-caps",
        section: Section::Hardening,
        help: &["Drop every capability from the command"],
        take: Take::Bare(|options| {
            options.caps = Some(CapsChoice::DropAll);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--keep-caps",
        section: Section::Hardening,
        placeholder: "LIST",
        help: &[
            "Drop every capability except LIST (comma-separated,",
            "e.g. net-bind-service,sys-chroot); --drop-caps drops",
            "every one",
        ],
        take: Take::One(|options, flag, value| {
            options.caps = Some(CapsChoice::Keep(parse_caps(&into_string(flag, value)?)?));
            Ok(())
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--share-pid",
        section: Section::Off,
        help: &["Share the host PID namespace (default: isolated)"],
        take: Take::Bare(|options| {
            options.pid_namespace = Some(false);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--no-cgroup-required",
        section: Section::Off,
        help: &[
            "Run without the cgroup limits where no --cgroup-parent",
            "names a parent, saying so on standard error, rather",
            "than refuse the launch",
        ],
        restriction: true,
        take: Take::Bare(|options| {
            options.process.cgroup_required = Some(false);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--no-landlock-resolve-unix",
        section: Section::Off,
        help: &[
            "Leave the command's connections to pathname unix",
            "sockets unrestricted, as --host-rootfs and --restrict",
            "otherwise do not",
        ],
        restriction: true,
        take: Take::Bare(|options| {
            options.process.landlock_resolve_unix = Some(false);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--no-seccomp-reports",
        section: Section::Off,
        help: &["Do not report the seccomp filter's refusals"],
        restriction: true,
        take: Take::Bare(|options| {
            options.process.seccomp_reports = Some(false);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--no-proc",
        section: Section::Off,
        help: &[
            "Do not mount /proc. A cage needs a procfs from",
            "somewhere -- the nested user namespace that locks its",
            "mount flags establishes its identity map through one --",
            "so a run that sets this supplies its own with --bind",
        ],
        take: Take::Bare(|options| {
            options.mount_proc = Some(false);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--no-dev",
        section: Section::Off,
        help: &["Do not assemble the minimal /dev"],
        take: Take::Bare(|options| {
            options.mount_dev = Some(false);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--no-tmp",
        section: Section::Off,
        help: &["Do not mount a tmpfs on /tmp"],
        take: Take::Bare(|options| {
            options.mount_tmp = Some(false);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--no-resolv-conf",
        section: Section::Off,
        help: &[
            "Place no resolv.conf: neither the host's that",
            "--share-net binds nor the one naming --netstack's",
            "nameserver",
        ],
        take: Take::Bare(|options| {
            options.resolv_conf = Some(false);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--no-managed-mounts",
        section: Section::Off,
        help: &[
            "Establish no mount of the library's own, so the sandbox",
            "carries exactly the --bind and --raw-mount flags given.",
            "Unlike the individual --no-* toggles this also excludes",
            "any managed mount a later release adds. One of the flags",
            "given must supply a procfs; see --no-proc",
        ],
        take: Take::Bare(|options| {
            options.managed_mounts = Some(false);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--no-mount-filter",
        section: Section::Off,
        help: &[
            "Let the command mount, and enter mount namespaces of its",
            "own, where the sandbox's mounts rest on a name in a tree",
            "it can write: a path made read-only or hidden, or any",
            "mount inside a --bind. A command that builds a sandbox",
            "of its own needs it, and can then replace those names",
        ],
        take: Take::Bare(|options| {
            options.mount_filter = Some(false);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--no-base-env",
        section: Section::Off,
        help: &[
            "Give the command only the variables --setenv and a",
            "profile name, with no PATH, HOME, or host TERM",
            "supplied underneath them",
        ],
        restriction: true,
        take: Take::Bare(|options| {
            options.process.base_env = Some(false);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--isolate-net",
        section: Section::Counterpart,
        take: Take::Bare(|options| {
            options.network = Some(Network::Isolated);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--pid-ns",
        section: Section::Counterpart,
        take: Take::Bare(|options| {
            options.pid_namespace = Some(true);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--proc",
        section: Section::Counterpart,
        take: Take::Bare(|options| {
            options.mount_proc = Some(true);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--dev",
        section: Section::Counterpart,
        take: Take::Bare(|options| {
            options.mount_dev = Some(true);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--tmp",
        section: Section::Counterpart,
        take: Take::Bare(|options| {
            options.mount_tmp = Some(true);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--resolv-conf",
        section: Section::Counterpart,
        take: Take::Bare(|options| {
            options.resolv_conf = Some(true);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--managed-mounts",
        section: Section::Counterpart,
        take: Take::Bare(|options| {
            options.managed_mounts = Some(true);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--no-allow-vsock",
        section: Section::Counterpart,
        restriction: true,
        take: Take::Bare(|options| {
            options.process.allow_vsock = Some(false);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--mount-filter",
        section: Section::Counterpart,
        take: Take::Bare(|options| {
            options.mount_filter = Some(true);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--base-env",
        section: Section::Counterpart,
        restriction: true,
        take: Take::Bare(|options| {
            options.process.base_env = Some(true);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--no-read-only-rootfs",
        section: Section::Counterpart,
        take: Take::Bare(|options| {
            options.read_only_rootfs = Some(false);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--no-noexec-writable",
        section: Section::Counterpart,
        take: Take::Bare(|options| {
            options.noexec_writable = Some(false);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--no-path-lookup",
        section: Section::Counterpart,
        modes: &[Mode::Launch, Mode::Exec],
        take: Take::Bare(|options| {
            options.path_lookup = Some(false);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--no-stop-with-caller",
        section: Section::Counterpart,
        restriction: true,
        take: Take::Bare(|options| {
            options.process.stop_with_caller = Some(false);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--netstack-ipv4",
        section: Section::Counterpart,
        take: Take::Bare(|options| {
            options.netstack_ipv4 = Some(true);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--netstack-ipv6",
        section: Section::Counterpart,
        take: Take::Bare(|options| {
            options.netstack_ipv6 = Some(true);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--netstack-nameserver",
        section: Section::Counterpart,
        take: Take::Bare(|options| {
            options.netstack_nameserver = Some(true);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--netstack-no-host-loopback",
        section: Section::Counterpart,
        take: Take::Bare(|options| {
            options.netstack_host_loopback = Some(false);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--netstack-no-report-servers",
        section: Section::Counterpart,
        take: Take::Bare(|options| {
            options.netstack_report_servers = Some(false);
        }),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--help",
        section: Section::Help,
        short: Some("-h"),
        help: &["Print this help"],
        modes: &[],
        take: Take::Refused(Arity::Bare),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--version",
        section: Section::Help,
        short: Some("-V"),
        help: &["Print the fcage and library versions"],
        modes: &[],
        take: Take::Refused(Arity::Bare),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--host-report",
        section: Section::Help,
        help: &[
            "Print what this host offers a sandbox, as TOML, and",
            "exit: user namespaces, Landlock, seccomp, a procfs of",
            "the sandbox's own, range maps, this process's cgroup,",
            "and a security module's confinement. Some answers",
            "fork a child that leaves nothing behind",
        ],
        modes: &[Mode::HostReport],
        selects: true,
        // Naming the mode is all it does.
        take: Take::Bare(|_| {}),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--apparmor-profile",
        section: Section::Help,
        help: &[
            "Print the AppArmor profile this fcage ships with, and",
            "exit. On a host that restricts unprivileged user",
            "namespaces to programs a profile exempts, root",
            "installs it for an fcage only root can write",
        ],
        modes: &[Mode::AppArmorProfile],
        selects: true,
        // Naming the mode is all it does.
        take: Take::Bare(|_| {}),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--print-profile",
        section: Section::Help,
        help: &[
            "Print the one profile the --profile files compose,",
            "with what they extend, as TOML that loads as they do,",
            "and exit. Each setting is followed by a comment that",
            "names the file it came from",
        ],
        modes: &[Mode::PrintProfile],
        selects: true,
        // Naming the mode is all it does.
        take: Take::Bare(|_| {}),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--print-resolved",
        section: Section::Help,
        help: &[
            "Build the sandbox the flags and the profile describe,",
            "print the inputs it resolves to as TOML, with what",
            "fcage adds around it in an [fcage] table, and exit",
            "without provisioning the root or starting the command.",
            "The root is resolved over as it stands, so one that",
            "--provision-* names must be there already",
        ],
        restriction: true,
        take: Take::Bare(|options| options.print_resolved = true),
        ..Flag::DEFAULTS
    },
    Flag {
        long: "--json",
        section: Section::Help,
        help: &[
            "Print the listing of --host-report, --print-profile,",
            "--print-resolved, --changes or --apply-changes as one",
            "JSON document, on a line of its own, in place of its",
            "text",
        ],
        restriction: true,
        modes: &[
            Mode::Launch,
            Mode::Changes,
            Mode::ApplyChanges,
            Mode::HostReport,
            Mode::PrintProfile,
        ],
        take: Take::Bare(|options| options.json = true),
        ..Flag::DEFAULTS
    },
];

/// The resource names `--rlimit` takes, which its entry in the help lists.
///
/// They come from the library's own roster rather than a second copy here, so a
/// resource the library gains is offered by `--help` as soon as `--rlimit`
/// accepts it.
fn resource_names() -> Vec<&'static str> {
    Resource::ALL.iter().map(|r| r.spelling()).collect()
}

/// The flags a `--restrict` launch takes beside `--restrict` itself, which its
/// entry in the help lists: every one [`Flag::restriction`] marks, in the
/// order the help lists them.
fn restriction_flags() -> Vec<&'static str> {
    FLAGS
        .iter()
        .filter(|flag| flag.restriction && flag.long != "--restrict")
        .map(|flag| flag.long)
        .collect()
}
