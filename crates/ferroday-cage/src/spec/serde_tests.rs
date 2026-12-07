use super::*;

/// A value of the wrong type for a type a profile writes as text is
/// refused naming what was expected: a presented identity and a
/// destination rule name their grammar, and an access set a string.
#[test]
fn a_text_value_of_the_wrong_type_names_what_was_expected() {
    use serde::Deserialize as _;

    let wrong = || toml::Value::Integer(7);
    let expected = |error: toml::de::Error| error.to_string().trim_end().to_string();
    assert_eq!(
        expected(crate::PresentedIdentity::deserialize(wrong()).unwrap_err()),
        "invalid type: integer `7`, expected \"own\" or UID:GID"
    );
    #[cfg(feature = "netstack")]
    assert_eq!(
        expected(crate::DestinationRule::deserialize(wrong()).unwrap_err()),
        "invalid type: integer `7`, expected a destination rule: an address, a network or \
             a name, with optional ports"
    );
    #[cfg(feature = "hardening")]
    for refusal in [
        crate::FsAccess::deserialize(wrong()).unwrap_err(),
        crate::NetAccess::deserialize(wrong()).unwrap_err(),
    ] {
        assert_eq!(
            expected(refusal),
            "invalid type: integer `7`, expected a string"
        );
    }
}

/// Every key a rendered TOML document carries, as a sorted list of dotted
/// paths, with an array index rendered as `[]`.
///
/// The one reading behind each serde format's key pin: the profile format
/// here, which needs the hardening layer to name every key,
/// `NetStackBuilder`'s beside the network stack, and the resolved
/// provenance record's beside the record.
pub(crate) fn profile_keys(rendered: &str) -> Vec<String> {
    fn walk(value: &toml::Value, prefix: &str, into: &mut Vec<String>) {
        match value {
            toml::Value::Table(table) => {
                for (key, nested) in table {
                    let path = if prefix.is_empty() {
                        key.clone()
                    } else {
                        format!("{prefix}.{key}")
                    };
                    into.push(path.clone());
                    walk(nested, &path, into);
                }
            }
            toml::Value::Array(items) => {
                for item in items {
                    walk(item, &format!("{prefix}[]"), into);
                }
            }
            _ => {}
        }
    }

    let rendered: toml::Table =
        toml::from_str(rendered).expect("the rendering parses back as TOML");
    let mut keys = Vec::new();
    walk(&toml::Value::Table(rendered), "", &mut keys);
    keys.sort();
    keys.dedup();
    keys
}

/// A profile naming every field the format has, for the key-pinning test
/// below. Nothing here is a meaningful configuration; it exists so that
/// serializing it renders every key.
///
/// The `hardening` feature is required, and not because the test wants it:
/// a build without it refuses a profile that configures hardening, which is
/// a promise of its own that
/// [`a_hardening_profile_is_rejected_without_the_feature`] holds. A profile
/// naming every key therefore only parses where every key exists.
#[cfg(feature = "hardening")]
const EVERY_KEY_PROFILE: &str = r#"
rootfs = "/srv/rootfs"
command = "/bin/sh"
args = ["-c", "true"]
network = "host"
hostname = "builder"
workdir = "/build"
stdin = "null"
stdout = "inherit"
stderr = "null"
pid-namespace = false
managed-mounts = true
mount-proc = true
mount-dev = false
mount-tmp = true
resolv-conf = false
nameservers = ["10.0.2.3", "fd00::3"]
base-env = false
stop-with-caller = true
path-lookup = true
present-as = "1000:1000"
run-as = { uid = 1000, gid = 1000, groups = [10, 20] }

[identity-map.ranges]
uid = [{ inside = 0, outside = 100000, count = 65536 }]
gid = [{ inside = 0, outside = 100000, count = 65536 }]

[overlay]
lower = ["/srv/base"]
upper = "/var/tmp/upper"
work = "/var/tmp/work"

[cgroup]
parent = "/sys/fs/cgroup/delegated"
required = true
memory-max = 536870912
memory-swap-max = 0
pids-max = 64
cpu-max = { quota = 50000, period = 100000 }
cpu-weight = 100

[rlimit]
address-space = "unlimited"
core-dump = 0
cpu-time = { soft = 10, hard = "unlimited" }
data = "unlimited"
file-size = "unlimited"
locked-memory = 65536
open-files = 1024
pending-signals = 64
processes = 64
stack = 8388608

[env]
PATH = "/usr/bin"

[[mount]]
kind = "bind"
source = "/etc"
target = "/host-etc"
read-only = true

[[mount]]
kind = "raw"
target = "/raw"
fstype = "tmpfs"
flags = 6
data = "mode=0777"

[[mount]]
kind = "overlay"
target = "/work"
lower = ["/srv/work"]
upper = "/var/tmp/work-upper"
work = "/var/tmp/work-work"

[hardening]
seccomp = "curated"
keep-caps = ["net-bind-service"]
landlock-scope = ["signal"]
resolve-unix = true
seccomp-reports = true

[[hardening.landlock-fs]]
path = "/usr"
access = "rx"

[[hardening.landlock-net]]
port = 443
access = "c"
"#;

/// The hardening keys the profile above cannot carry beside its own,
/// because each names the other form of a value it already sets: dropping
/// every capability rather than keeping some, and a seccomp table rather
/// than the curated policy, once per side, since a table allows or denies
/// and never both.
#[cfg(feature = "hardening")]
const OTHER_FORM_PROFILES: [&str; 4] = [
    r#"
[hardening]
drop-caps = true

[hardening.seccomp]
allow = ["read", "write", "exit_group"]
errno = { clone3 = "ENOSYS" }

[[hardening.seccomp.allow-rule]]
syscall = "ioctl"
[[hardening.seccomp.allow-rule.arg]]
index = 1
len = "dword"
op = "masked-eq"
mask = 255
value = 21
"#,
    r#"
[hardening.seccomp]
curated = true
relax = ["ptrace"]
deny = ["sethostname"]

[[hardening.seccomp.deny-rule]]
syscall = "clone"
[[hardening.seccomp.deny-rule.arg]]
index = 0
len = "qword"
op = "eq"
value = 268435456
"#,
    r#"
empty-rootfs = true

[[mount]]
kind = "symlink"
target = "usr/bin"
path = "/bin"
"#,
    r#"
host-rootfs = true
reveal = ["/run"]

[[mount]]
kind = "hide"
target = "/home/user/.ssh"

[[mount]]
kind = "read-only"
target = "/work/.git/hooks"
"#,
];

/// Every value `network` can take, as a profile spells it.
///
/// The values come from `rename_all` as the keys do, and the match is
/// exhaustive, so a variant added later fails to compile here until its
/// spelling is pinned.
#[test]
fn the_network_spellings_are_what_they_are() {
    let spelling = |network: Network| match network {
        Network::Isolated => "isolated",
        Network::None => "none",
        Network::Host => "host",
    };
    for network in [Network::Isolated, Network::None, Network::Host] {
        let rendered = toml::Value::try_from(network).expect("a network serializes");
        assert_eq!(rendered.as_str(), Some(spelling(network)));
        let parsed: Network = rendered.try_into().expect("the spelling parses back");
        assert_eq!(parsed, network);
    }
}

/// The keys the profiles above render between them, in sorted order.
#[cfg(feature = "hardening")]
const EXPECTED_PROFILE_KEYS: [&str; 112] = [
    "args",
    "base-env",
    "cgroup",
    "cgroup.cpu-max",
    "cgroup.cpu-max.period",
    "cgroup.cpu-max.quota",
    "cgroup.cpu-weight",
    "cgroup.memory-max",
    "cgroup.memory-swap-max",
    "cgroup.parent",
    "cgroup.pids-max",
    "cgroup.required",
    "command",
    "empty-rootfs",
    "env",
    "env.PATH",
    "hardening",
    "hardening.drop-caps",
    "hardening.keep-caps",
    "hardening.landlock-fs",
    "hardening.landlock-fs[].access",
    "hardening.landlock-fs[].path",
    "hardening.landlock-net",
    "hardening.landlock-net[].access",
    "hardening.landlock-net[].port",
    "hardening.landlock-scope",
    "hardening.resolve-unix",
    "hardening.seccomp",
    "hardening.seccomp-reports",
    "hardening.seccomp.allow",
    "hardening.seccomp.allow-rule",
    "hardening.seccomp.allow-rule[].arg",
    "hardening.seccomp.allow-rule[].arg[].index",
    "hardening.seccomp.allow-rule[].arg[].len",
    "hardening.seccomp.allow-rule[].arg[].mask",
    "hardening.seccomp.allow-rule[].arg[].op",
    "hardening.seccomp.allow-rule[].arg[].value",
    "hardening.seccomp.allow-rule[].syscall",
    "hardening.seccomp.curated",
    "hardening.seccomp.deny",
    "hardening.seccomp.deny-rule",
    "hardening.seccomp.deny-rule[].arg",
    "hardening.seccomp.deny-rule[].arg[].index",
    "hardening.seccomp.deny-rule[].arg[].len",
    "hardening.seccomp.deny-rule[].arg[].op",
    "hardening.seccomp.deny-rule[].arg[].value",
    "hardening.seccomp.deny-rule[].syscall",
    "hardening.seccomp.errno",
    "hardening.seccomp.errno.clone3",
    "hardening.seccomp.relax",
    "host-rootfs",
    "hostname",
    "identity-map",
    "identity-map.ranges",
    "identity-map.ranges.gid",
    "identity-map.ranges.gid[].count",
    "identity-map.ranges.gid[].inside",
    "identity-map.ranges.gid[].outside",
    "identity-map.ranges.uid",
    "identity-map.ranges.uid[].count",
    "identity-map.ranges.uid[].inside",
    "identity-map.ranges.uid[].outside",
    "managed-mounts",
    "mount",
    "mount-dev",
    "mount-proc",
    "mount-tmp",
    "mount[].data",
    "mount[].flags",
    "mount[].fstype",
    "mount[].kind",
    "mount[].lower",
    "mount[].path",
    "mount[].read-only",
    "mount[].source",
    "mount[].target",
    "mount[].upper",
    "mount[].work",
    "nameservers",
    "network",
    "overlay",
    "overlay.lower",
    "overlay.upper",
    "overlay.work",
    "path-lookup",
    "pid-namespace",
    "present-as",
    "resolv-conf",
    "reveal",
    "rlimit",
    "rlimit.address-space",
    "rlimit.core-dump",
    "rlimit.cpu-time",
    "rlimit.cpu-time.hard",
    "rlimit.cpu-time.soft",
    "rlimit.data",
    "rlimit.file-size",
    "rlimit.locked-memory",
    "rlimit.open-files",
    "rlimit.pending-signals",
    "rlimit.processes",
    "rlimit.stack",
    "rootfs",
    "run-as",
    "run-as.gid",
    "run-as.groups",
    "run-as.uid",
    "stderr",
    "stdin",
    "stdout",
    "stop-with-caller",
    "workdir",
];

/// Every key a serialized profile can carry, as the profiles above render
/// them.
///
/// The profile format is a compatibility commitment, and a key's spelling
/// comes from `rename_all` on the container rather than from a `rename` on
/// every field — so a Rust-side field rename, a changed `rename_all`, a
/// typo in a container attribute, and a newly added field all move a key
/// silently. This is what notices. A deliberate change to the format
/// updates this list, and the diff is the review.
#[cfg(feature = "hardening")]
#[test]
fn the_profile_format_keys_are_what_they_are() {
    let mut keys = Vec::new();
    for profile in std::iter::once(EVERY_KEY_PROFILE).chain(OTHER_FORM_PROFILES) {
        let builder: CageBuilder = toml::from_str(profile).expect("the profile parses");
        let rendered = toml::to_string(&builder).expect("the builder serializes");
        keys.extend(profile_keys(&rendered));
    }
    keys.sort();
    keys.dedup();

    assert_eq!(
        keys, EXPECTED_PROFILE_KEYS,
        "the profile format's keys moved"
    );
}

/// Every operation the restricted policy refuses, in the order
/// [`RestrictedProfile`]'s list names them: a profile that uses it, and the
/// words the refusal names it in.
const RESTRICTED_REFUSALS: &[(&str, &str)] = &[
    (
        "[[mount]]\nkind = \"bind\"\nsource = \"/etc\"\ntarget = \"/host-etc\"\n",
        "a bind mount",
    ),
    (
        "[[mount]]\nkind = \"raw\"\ntarget = \"/raw\"\nsource = \"/dev/shm\"\n\
             fstype = \"tmpfs\"\nflags = 6\ndata = \"mode=0777\"\n",
        "a raw mount",
    ),
    (
        "[[mount]]\nkind = \"symlink\"\ntarget = \"/var/tmp/x.so\"\n\
             path = \"/etc/ld.so.preload\"\n",
        "a symbolic link",
    ),
    ("network = \"host\"\n", "host networking"),
    (
        "[overlay]\nlower = [\"/srv/base\"]\nupper = \"/var/tmp/upper\"\n\
             work = \"/var/tmp/work\"\n",
        "an overlay root",
    ),
    (
        "[[mount]]\nkind = \"overlay\"\ntarget = \"/work\"\nlower = [\"/srv/work\"]\n\
             upper = \"/var/tmp/upper\"\nwork = \"/var/tmp/work\"\n",
        "an overlay mount",
    ),
    ("host-rootfs = true\n", "the host's own root (host-rootfs)"),
    (
        "rootfs = \"/srv/rootfs\"\nreveal = [\"/run\"]\n",
        "a path the host's root hides taken back (reveal)",
    ),
    (
        "managed-mounts = false\n",
        "the managed mounts turned off (managed-mounts = false)",
    ),
    (
        "mount-proc = false\n",
        "the managed /proc turned off (mount-proc = false)",
    ),
    (
        "mount-dev = false\n",
        "the managed /dev turned off (mount-dev = false)",
    ),
    (
        "mount-tmp = false\n",
        "the managed /tmp turned off (mount-tmp = false)",
    ),
    ("pid-namespace = false\n", "the host PID namespace"),
    (
        "[cgroup]\nparent = \"/sys/fs/cgroup/delegated\"\n",
        "a cgroup parent",
    ),
    (
        "[cgroup]\nrequired = false\npids-max = 64\n",
        "the cgroup limits waived without a parent (required = false)",
    ),
    (
        "[cgroup]\ncpu-weight = 101\n",
        "a processor weight above the default (cpu-weight above 100)",
    ),
    #[cfg(feature = "hardening")]
    (
        "[[hardening.landlock-fs]]\npath = \"/\"\naccess = \"rwx\"\n",
        "a Landlock filesystem grant (landlock-fs)",
    ),
    #[cfg(feature = "hardening")]
    (
        "[[hardening.landlock-net]]\nport = 443\naccess = \"c\"\n",
        "a Landlock network grant (landlock-net)",
    ),
    #[cfg(feature = "hardening")]
    (
        "[hardening]\nkeep-caps = [\"dac-override\"]\n",
        "a kept capability set (keep-caps)",
    ),
    #[cfg(feature = "hardening")]
    (
        "[hardening]\nresolve-unix = false\n",
        "the unix-socket restriction turned off (resolve-unix = false)",
    ),
];

/// The restricted policy refuses each operation its list names, both where
/// a `RestrictedProfile` is deserialized and where a builder is converted,
/// and names it in the list's words.
#[test]
fn a_restricted_profile_refuses_each_operation_its_list_names() {
    for (profile, operation) in RESTRICTED_REFUSALS {
        let err = toml::from_str::<RestrictedProfile>(profile).unwrap_err();
        assert!(err.to_string().contains(operation), "{profile}\ngot: {err}");
        let builder: CageBuilder = toml::from_str(profile).expect("a trusted load accepts it");
        match RestrictedProfile::try_from(builder) {
            Err(ConfigError::ProfileOperationForbidden { operation: named }) => {
                assert_eq!(named, *operation, "{profile}");
            }
            other => panic!("{profile}: expected the refusal, got {other:?}"),
        }
    }
}

/// Profiles that between them carry every key of the profile format at a
/// value the restricted policy admits, where it admits one. Only the keys
/// the list refuses outright are missing.
#[cfg(feature = "hardening")]
const RESTRICTED_ADMITTED: [&str; 2] = [
    r#"
rootfs = "/srv/rootfs"
command = "/bin/sh"
args = ["-c", "true"]
network = "none"
hostname = "builder"
workdir = "/build"
stdin = "null"
stdout = "inherit"
stderr = "null"
managed-mounts = true
mount-proc = true
mount-dev = true
mount-tmp = true
resolv-conf = false
base-env = false
stop-with-caller = true
path-lookup = true
present-as = "1000:1000"
run-as = { uid = 1000, gid = 1000, groups = [10, 20] }

[identity-map.ranges]
uid = [{ inside = 0, outside = 100000, count = 65536 }]
gid = [{ inside = 0, outside = 100000, count = 65536 }]

[cgroup]
required = true
memory-max = 536870912
memory-swap-max = 0
pids-max = 64
cpu-max = { quota = 50000, period = 100000 }
cpu-weight = 100

[rlimit]
address-space = "unlimited"
core-dump = 0
cpu-time = { soft = 10, hard = "unlimited" }
data = "unlimited"
file-size = "unlimited"
locked-memory = 65536
open-files = 1024
pending-signals = 64
processes = 64
stack = 8388608

[env]
PATH = "/usr/bin"

[[mount]]
kind = "hide"
target = "/home/user/.ssh"

[[mount]]
kind = "read-only"
target = "/work/.git/hooks"

[hardening]
seccomp = "curated"
landlock-scope = ["signal"]
resolve-unix = true
seccomp-reports = true
"#,
    "empty-rootfs = true\nnameservers = [\"10.0.2.3\"]\n",
];

/// Every key of the profile format is either one a profile the restricted
/// policy refuses carries or one a profile it admits carries, so a key
/// added to the format is classified here as the policy classifies it,
/// and a refusal the list does not name fails an admitted profile.
#[cfg(feature = "hardening")]
#[test]
fn every_profile_key_is_one_the_restricted_policy_refuses_or_admits() {
    let admitted = RESTRICTED_ADMITTED
        .into_iter()
        .chain(OTHER_FORM_PROFILES[..2].iter().copied());
    for profile in admitted.clone() {
        toml::from_str::<RestrictedProfile>(profile)
            .unwrap_or_else(|err| panic!("{profile}\nrefused: {err}"));
    }
    let mut keys: Vec<String> = RESTRICTED_REFUSALS
        .iter()
        .map(|(profile, _)| *profile)
        .chain(admitted)
        .flat_map(|profile| {
            let builder: CageBuilder = toml::from_str(profile).expect("the profile parses");
            profile_keys(&toml::to_string(&builder).expect("the builder serializes"))
        })
        .collect();
    keys.sort();
    keys.dedup();
    assert_eq!(keys, EXPECTED_PROFILE_KEYS);
}

const FULL_PROFILE: &str = r#"
rootfs = "/srv/rootfs/alpine"
command = "/usr/bin/make"
args = ["-j4", "all"]
network = "host"
hostname = "builder"
workdir = "/build"
stdin = "null"
pid-namespace = false
mount-proc = true
mount-dev = false
mount-tmp = true
resolv-conf = false
stop-with-caller = true

[rlimit]
processes = 64
open-files = "unlimited"
cpu-time = { soft = 10, hard = "unlimited" }

[env]
CARGO_HOME = "/cache/cargo"
RUST_LOG = "debug"

[[mount]]
kind = "bind"
source = "/tmp"
target = "/build"

[[mount]]
kind = "raw"
target = "/raw"
fstype = "tmpfs"
flags = 6
data = "mode=0777"

[[mount]]
kind = "bind"
source = "/etc"
target = "/host-etc"
read-only = true
"#;

#[test]
fn a_full_profile_deserializes_into_the_builder() {
    let builder: CageBuilder = toml::from_str(FULL_PROFILE).unwrap();
    assert_eq!(
        builder.rootfs.as_deref(),
        Some(Path::new("/srv/rootfs/alpine"))
    );
    assert_eq!(builder.command.as_deref(), Some(Path::new("/usr/bin/make")));
    assert_eq!(builder.args, ["-j4", "all"]);
    assert_eq!(builder.network, Network::Host);
    assert_eq!(builder.hostname.as_deref(), Some(OsStr::new("builder")));
    assert_eq!(builder.workdir.as_deref(), Some(Path::new("/build")));
    assert!(matches!(builder.stdin, Stdio::Null));
    assert!(!builder.pid_namespace);
    // The profile states all four explicitly, so each reads back as an
    // explicit choice rather than as the default.
    assert_eq!(builder.mount_proc, Some(true));
    assert_eq!(builder.mount_dev, Some(false));
    assert_eq!(builder.mount_tmp, Some(true));
    assert_eq!(builder.resolv_conf, Some(false));
    assert_eq!(builder.stop_with_caller, Some(true));
    assert_eq!(builder.env.len(), 2);
    // Three mounts in one sequence, and the profile's declaration order is
    // preserved: the raw mount sits between the two binds.
    assert_eq!(builder.mounts.len(), 3);
    assert!(matches!(builder.mounts[0], Mount::Bind(_)));
    assert!(matches!(&builder.mounts[1], Mount::Raw(raw) if raw.flags == 6));
    assert!(matches!(&builder.mounts[2], Mount::Bind(bind) if bind.read_only));
}

#[test]
fn an_overlay_profile_round_trips() {
    // The overlay root is a table with an ordered `lower` array, so a
    // stacked profile survives a load-and-save cycle unchanged.
    let profile = "command = \"/bin/sh\"\n\n\
                       [overlay]\n\
                       lower = [\"/srv/base\", \"/srv/patches\"]\n\
                       upper = \"/var/tmp/scratch\"\n\
                       work = \"/var/tmp/work\"\n";
    let builder: CageBuilder = toml::from_str(profile).expect("the profile parses");
    let overlay = builder.overlay.as_ref().expect("the overlay is set");
    assert_eq!(
        overlay.lower,
        [Path::new("/srv/base"), Path::new("/srv/patches")],
    );
    assert_eq!(
        overlay.upper.as_deref(),
        Some(Path::new("/var/tmp/scratch"))
    );
    assert_eq!(overlay.work.as_deref(), Some(Path::new("/var/tmp/work")));
    // A plain rootfs and an overlay are alternatives; the profile named
    // only the overlay.
    assert!(builder.rootfs.is_none());

    let reparsed: CageBuilder = toml::from_str(&toml::to_string(&builder).unwrap())
        .expect("the serialized profile parses back");
    assert_eq!(reparsed.overlay, builder.overlay);
}

#[test]
fn an_unknown_overlay_key_is_rejected() {
    let profile = "command = \"/bin/sh\"\n\n[overlay]\nlower = [\"/srv/base\"]\n\
                       upperdir = \"/var/tmp/scratch\"\n";
    let err = toml::from_str::<CageBuilder>(profile).unwrap_err();
    assert!(err.to_string().contains("upperdir"), "{err}");
}

#[test]
fn a_profile_omitting_everything_is_the_default_builder() {
    let builder: CageBuilder = toml::from_str("").unwrap();
    assert!(builder.rootfs.is_none());
    assert!(builder.command.is_none());
    assert!(builder.pid_namespace);
    // Unstated in the profile, so unset on the builder — and each still
    // resolves to its documented default of `true`.
    assert!(builder.mount_proc.is_none() && builder.mount_dev.is_none());
    assert!(builder.mount_tmp.is_none() && builder.managed_mounts.is_none());
    assert!(builder.get_mount_proc() && builder.get_mount_dev() && builder.get_mount_tmp());
    assert!(builder.get_managed_mounts() && builder.get_base_env());
    assert_eq!(builder.network, Network::Isolated);
    assert!(matches!(builder.stdin, Stdio::Inherit));
    assert_eq!(builder.stop_with_caller, None);
    // And rendered, the unstated tie stays unstated, so a consumer whose
    // own default differs still applies it to the reloaded profile.
    let rendered = toml::to_string(&builder).unwrap();
    assert!(!rendered.contains("stop-with-caller"), "{rendered}");
}

/// `get_resolv_conf` is a consumer-facing opt-out signal, not only an
/// internal one: `fcage` reads it to decide whether to compose a
/// `resolv.conf` for a native-stack run, where the library's own bind does
/// not apply. Either toggle has to turn it off, from a profile as surely as
/// from a setter.
#[test]
fn either_toggle_turns_the_resolv_conf_bind_off() {
    let default: CageBuilder = toml::from_str("").unwrap();
    assert!(default.get_resolv_conf());

    assert!(!Cage::builder().resolv_conf(false).get_resolv_conf());
    assert!(!Cage::builder().managed_mounts(false).get_resolv_conf());

    let from_profile: CageBuilder = toml::from_str("resolv-conf = false").unwrap();
    assert!(!from_profile.get_resolv_conf());
    let managed_off: CageBuilder = toml::from_str("managed-mounts = false").unwrap();
    assert!(!managed_off.get_resolv_conf());
}

#[test]
fn the_builder_round_trips_through_toml() {
    let original: CageBuilder = toml::from_str(FULL_PROFILE).unwrap();
    let serialized = toml::to_string(&original).unwrap();
    let restored: CageBuilder = toml::from_str(&serialized).unwrap();
    assert_eq!(format!("{original:?}"), format!("{restored:?}"));
}

#[test]
fn a_profile_carries_resource_limits_in_both_forms() {
    let builder: CageBuilder = toml::from_str(FULL_PROFILE).unwrap();
    assert_eq!(
        builder.get_rlimits().collect::<Vec<_>>(),
        [
            (Resource::CpuTime, Limit::of(10), Limit::UNLIMITED),
            (Resource::OpenFiles, Limit::UNLIMITED, Limit::UNLIMITED),
            (Resource::Processes, Limit::of(64), Limit::of(64)),
        ],
    );
}

#[test]
fn a_limit_serializes_in_the_shorter_form_that_fits() {
    // The shorthand whenever the two agree, the table only when they
    // differ, so a rendered profile is no wordier than the setting needs.
    let builder = Cage::builder()
        .rlimit(Resource::Processes, 64, 64)
        .rlimit(Resource::OpenFiles, Limit::UNLIMITED, Limit::UNLIMITED)
        .rlimit(Resource::CpuTime, 10, Limit::UNLIMITED);
    let rendered: toml::Table = toml::to_string(&builder).unwrap().parse().unwrap();
    let rlimit = rendered["rlimit"].as_table().expect("an rlimit table");
    assert_eq!(rlimit["processes"].as_integer(), Some(64));
    assert_eq!(rlimit["open-files"].as_str(), Some("unlimited"));
    assert_eq!(
        rlimit["cpu-time"]
            .as_table()
            .map(|pair| (pair["soft"].as_integer(), pair["hard"].as_str())),
        Some((Some(10), Some("unlimited"))),
    );
}

#[test]
fn a_profile_with_no_limits_renders_no_rlimit_table() {
    let rendered = toml::to_string(&Cage::builder().rootfs("/r")).unwrap();
    assert!(!rendered.contains("rlimit"), "{rendered}");
}

#[test]
fn an_explicit_pair_may_agree_and_a_shorthand_may_be_unlimited() {
    // The two forms are alternatives everywhere, not each other's only
    // spelling: the table is accepted for equal limits too.
    let builder: CageBuilder =
        toml::from_str("[rlimit]\nprocesses = { soft = 8, hard = 8 }\nstack = \"unlimited\"\n")
            .unwrap();
    assert_eq!(
        builder.get_rlimits().collect::<Vec<_>>(),
        [
            (Resource::Processes, Limit::of(8), Limit::of(8)),
            (Resource::Stack, Limit::UNLIMITED, Limit::UNLIMITED),
        ],
    );
}

#[test]
fn a_malformed_limit_is_rejected_by_what_it_got_wrong() {
    for (profile, expected) in [
        ("[rlimit]\nnope = 5\n", "unknown variant `nope`"),
        (
            "[rlimit]\ncpu-time = { soft = 1, hrad = 2 }\n",
            "unknown field `hrad`",
        ),
        (
            "[rlimit]\ncpu-time = { soft = 1 }\n",
            "missing field `hard`",
        ),
        ("[rlimit]\ncpu-time = -1\n", "cannot be negative"),
        ("[rlimit]\ncpu-time = \"lots\"\n", "not \"lots\""),
        ("[rlimit]\ncpu-time = true\n", "invalid type: boolean"),
    ] {
        let err = toml::from_str::<CageBuilder>(profile).unwrap_err();
        assert!(err.to_string().contains(expected), "{profile}\ngot: {err}");
    }
}

#[test]
fn a_restricted_profile_accepts_resource_limits() {
    // A limit is set on the command process and can only narrow what the
    // caller already had, so it reaches nothing an untrusted profile is
    // kept away from.
    let restricted: RestrictedProfile =
        toml::from_str("rootfs = \"/srv/r\"\n[rlimit]\nprocesses = 64\n").unwrap();
    assert_eq!(
        restricted.into_builder().get_rlimits().collect::<Vec<_>>(),
        [(Resource::Processes, Limit::of(64), Limit::of(64))],
    );
}

#[test]
fn an_unknown_profile_key_is_rejected() {
    let err = toml::from_str::<CageBuilder>("rootfs = \"/r\"\nmispelled-key = true\n").unwrap_err();
    assert!(err.to_string().contains("mispelled-key"), "{err}");
}

#[test]
fn an_unknown_bind_key_is_rejected() {
    let profile = "[[mount]]\nkind = \"bind\"\nsource = \"/a\"\ntarget = \"/b\"\nwritable = true\n";
    let err = toml::from_str::<CageBuilder>(profile).unwrap_err();
    assert!(err.to_string().contains("writable"), "{err}");
}

#[test]
fn a_mount_without_a_kind_is_rejected() {
    // The tag is what selects the variant, so a mount table that omits it
    // is refused rather than guessed at from the fields present.
    let profile = "[[mount]]\nsource = \"/a\"\ntarget = \"/b\"\n";
    let err = toml::from_str::<CageBuilder>(profile).unwrap_err();
    assert!(err.to_string().contains("kind"), "{err}");
}

#[test]
fn an_unknown_mount_kind_is_rejected() {
    let profile = "[[mount]]\nkind = \"sideways\"\ntarget = \"/b\"\n";
    let err = toml::from_str::<CageBuilder>(profile).unwrap_err();
    assert!(err.to_string().contains("sideways"), "{err}");
}

#[test]
fn a_field_from_the_other_mount_kind_is_rejected() {
    // The tag narrows which fields are legal: `read-only` belongs to a
    // bind, and naming it under `kind = "raw"` is a mistake worth
    // reporting rather than silently dropping. (`source` and `target` are
    // common to both kinds, so only the distinctive field tests this.)
    let profile = "[[mount]]\nkind = \"raw\"\ntarget = \"/b\"\nread-only = true\n";
    let err = toml::from_str::<CageBuilder>(profile).unwrap_err();
    assert!(err.to_string().contains("read-only"), "{err}");
}

#[test]
fn the_mount_order_a_profile_declares_is_preserved() {
    // The whole point of one sequence: a raw mount written between two
    // binds is applied between them, which two kind-segregated arrays
    // could not express.
    let profile = "[[mount]]\nkind = \"raw\"\ntarget = \"/dev\"\nfstype = \"tmpfs\"\n\n\
                       [[mount]]\nkind = \"bind\"\nsource = \"/dev/null\"\ntarget = \"/dev/null\"\n";
    let builder: CageBuilder = toml::from_str(profile).unwrap();
    assert!(matches!(builder.mounts[0], Mount::Raw(_)));
    assert!(matches!(builder.mounts[1], Mount::Bind(_)));

    // And it survives a render-and-reload cycle, so a rendered profile
    // stays a complete record of what will run.
    let rendered = toml::to_string(&builder).unwrap();
    let reloaded: CageBuilder = toml::from_str(&rendered).unwrap();
    assert!(matches!(reloaded.mounts[0], Mount::Raw(_)));
    assert!(matches!(reloaded.mounts[1], Mount::Bind(_)));
}

#[test]
fn a_restricted_profile_accepts_a_host_mapping_free_profile() {
    // The sandbox-shaping fields are all permitted; only host-mapping
    // operations are forbidden.
    let profile = "rootfs = \"/srv/rootfs/alpine\"\ncommand = \"/bin/sh\"\n\
                       network = \"isolated\"\nworkdir = \"/work\"\n";
    let restricted: RestrictedProfile = toml::from_str(profile).unwrap();
    let builder = restricted.into_builder();
    assert_eq!(
        builder.rootfs.as_deref(),
        Some(Path::new("/srv/rootfs/alpine"))
    );
    assert_eq!(builder.command.as_deref(), Some(Path::new("/bin/sh")));
}

/// A profile is text, so a value that is not UTF-8 fails to serialize,
/// through whichever adapter carries it, naming what it is.
#[test]
fn a_value_that_is_not_utf8_fails_to_serialize() {
    let invalid = OsStr::from_bytes(b"\xff");
    for (builder, what) in [
        (Cage::builder().args([invalid]), "value"),
        (Cage::builder().hostname(invalid), "value"),
        (Cage::builder().env("NAME", invalid), "value"),
        (Cage::builder().env(invalid, "value"), "name"),
    ] {
        let err = toml::to_string(&builder).unwrap_err();
        assert!(
            err.to_string()
                .contains(&format!("a non-UTF-8 {what} cannot be serialized")),
            "{err}",
        );
    }
}

/// What a restricted profile states reaches an error, and the label a setup
/// error names its subject by, with its control characters escaped: the
/// profile is loaded under the policy because nothing vouches for it.
#[test]
fn a_restricted_profile_s_values_are_named_escaped() {
    use crate::failure::hostile::{TEXT, assert_escaped};

    // TOML carries a control character only as an escape, which the
    // value's own rendering writes.
    let quoted = |value: String| toml::Value::String(value).to_string();
    let load = |profile: String| -> CageBuilder {
        toml::from_str::<RestrictedProfile>(&profile)
            .expect("the restricted policy admits it")
            .into_builder()
    };
    let refused = |profile: String| {
        let err = load(profile).build().expect_err("the build refuses it");
        assert_escaped(&crate::ErrorChain::new(&err).to_string());
    };

    let sandbox = "rootfs = \"/tmp\"\ncommand = \"/bin/sh\"\n";
    refused(format!(
        "{sandbox}workdir = {}\n",
        quoted(format!("work{TEXT}"))
    ));
    refused(format!(
        "{sandbox}[[mount]]\nkind = \"hide\"\ntarget = {}\n",
        quoted(format!("home{TEXT}")),
    ));
    refused(format!(
        "command = \"/bin/sh\"\nrootfs = {}\n",
        quoted(format!("/nonexistent/{TEXT}")),
    ));
    refused(format!(
        "rootfs = \"/tmp\"\ncommand = {}\n",
        quoted(format!("bin/{TEXT}")),
    ));

    // A path the build accepts is named in the label of the step it fails.
    let cage = load(format!(
        "{sandbox}[[mount]]\nkind = \"hide\"\ntarget = {}\n\n\
             [[mount]]\nkind = \"read-only\"\ntarget = {}\n",
        quoted(format!("/home/{TEXT}")),
        quoted(format!("/work/{TEXT}")),
    ))
    .build()
    .expect("both are paths a launch can act on");
    let labels = &cage.plan.op_labels;
    let named: Vec<&String> = labels
        .iter()
        .filter(|label| label.starts_with("hiding") || label.ends_with("made read-only"))
        .collect();
    assert_eq!(named.len(), 2, "{labels:?}");
    for label in named {
        assert_escaped(label);
    }
    let searched = load(format!(
        "rootfs = \"/tmp\"\ncommand = \"sh\"\npath-lookup = true\n[env]\nPATH = {}\n",
        quoted(format!("/bin/{TEXT}")),
    ))
    .build()
    .expect("a PATH with an absolute entry");
    assert_escaped(&searched.plan.exec_label);
}

/// The `[cgroup]` table reads back as the limits it states, and a value the
/// kernel would refuse is refused at build.
#[test]
#[cfg(feature = "serde")]
fn a_cgroup_table_reads_back_as_its_limits() {
    let profile = "[cgroup]\nparent = \"/sys/fs/cgroup/delegated\"\nmemory-max = 1048576\n\
                       cpu-max = { quota = 50000, period = 100000 }\n";
    let builder: CageBuilder = toml::from_str(profile).expect("the table parses");
    assert_eq!(
        builder.get_cgroup_parent(),
        Some(Path::new("/sys/fs/cgroup/delegated"))
    );
    assert_eq!(
        builder.get_cgroup_limits(),
        [
            CgroupLimit::MemoryMax(1 << 20),
            CgroupLimit::cpu_max(50_000, 100_000)
        ],
    );
    assert!(toml::from_str::<CageBuilder>("[cgroup]\nmemory-limit = 1\n").is_err());
    let unparented: CageBuilder =
        toml::from_str("rootfs = \"/tmp\"\ncommand = \"/bin/sh\"\n[cgroup]\npids-max = 8\n")
            .expect("the table parses");
    let err = unparented.build().unwrap_err();
    assert!(
        matches!(err, Error::Config(ConfigError::CgroupLimitInvalid { .. })),
        "a limit without a parent: {err}",
    );
}

#[test]
fn the_profile_key_set_is_pinned() {
    // A deliberate second answer to `the_profile_format_keys_are_what_they_are`,
    // which pins the same interface from the other end. That one reads an
    // exhaustive profile *document* and walks what it renders back as dotted
    // paths; this one drives the *builder's setters* and reads the top level
    // and each nested table. Three things follow from the difference, and
    // each is why both are here:
    //
    // - The document-driven test needs `hardening` for its profile to
    //   parse, so it does not run at all in a build without that feature.
    //   This one does, and the keys it pins are the ones such a build has.
    // - A key reachable from the setters but not from a document, or the
    //   reverse, is a format that does not round-trip. Pinning each
    //   direction separately is what would notice.
    // - A dotted path unions an array's entries, so `mount[].fstype` says
    //   only that *some* mount carries it. Here each `[[mount]]` variant's
    //   key set is asserted on its own, which is what catches a bind entry
    //   that started rendering a raw mount's field.
    //
    // `rootfs`, `overlay`, and `empty-rootfs` are alternatives — setting any
    // clears the others — so the full key set is the union of a
    // plain-rooted, an overlay-rooted, and an empty-rooted profile. The
    // identity keys are rendered together though no build would accept
    // `present-as` beside a range map: a profile renders what it holds,
    // and the build is what refuses the combination.
    let builder = Cage::builder()
        .rootfs("/srv/rootfs")
        .command("/bin/sh")
        .args(["-c", "true"])
        .network(Network::Host)
        .hostname("box")
        .current_dir("/build")
        .stdin(Stdio::Null)
        .pid_namespace(false)
        .mount_proc(false)
        .mount_dev(false)
        .mount_tmp(false)
        .resolv_conf(false)
        .nameservers([IpAddr::from([10, 0, 2, 3])])
        .managed_mounts(true)
        .base_env(false)
        .stop_with_caller(true)
        .path_lookup(true)
        .rlimit(Resource::Processes, 64, 64)
        .rlimit(Resource::CpuTime, 10, Limit::UNLIMITED)
        .identity_map(IdentityMap::Subordinate)
        .run_as(Identity::new(250, 250).groups([250]))
        .present_as(PresentedIdentity::ids(1000, 1000))
        .env("K", "V")
        .bind("/host", "/guest")
        .bind_ro("/host-ro", "/guest-ro")
        .raw_mount(
            RawMount::new("/dev/shm")
                .source("/host-shm")
                .fstype("tmpfs")
                .flags(1)
                .data("mode=1777"),
        )
        .symlink("usr/bin", "/bin");
    let overlaid = builder.clone().overlay(
        Overlay::new()
            .lower("/srv/base")
            .upper("/tmp/upper")
            .work("/tmp/work"),
    );
    let emptied = builder.clone().empty_rootfs();

    let render = |builder: &CageBuilder| -> toml::Table {
        toml::to_string(builder)
            .expect("the builder serializes")
            .parse()
            .expect("the profile is valid TOML")
    };
    let table = render(&builder);
    let overlay_table = render(&overlaid);
    let empty_table = render(&emptied);

    let mut keys: Vec<&str> = table
        .keys()
        .chain(overlay_table.keys())
        .chain(empty_table.keys())
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    keys.dedup();
    assert_eq!(
        keys,
        [
            "args",
            "base-env",
            "command",
            "empty-rootfs",
            "env",
            "hostname",
            "identity-map",
            "managed-mounts",
            "mount",
            "mount-dev",
            "mount-proc",
            "mount-tmp",
            "nameservers",
            "network",
            "overlay",
            "path-lookup",
            "pid-namespace",
            "present-as",
            "resolv-conf",
            "rlimit",
            "rootfs",
            "run-as",
            "stderr",
            "stdin",
            "stdout",
            "stop-with-caller",
            "workdir",
        ],
    );

    // The nested tables are part of the same interface.
    let nested = |key: &str| -> Vec<String> {
        let source = if key == "overlay" {
            &overlay_table
        } else {
            &table
        };
        let mut keys: Vec<String> = match &source[key] {
            toml::Value::Table(t) => t.keys().cloned().collect(),
            toml::Value::Array(a) => match &a[0] {
                toml::Value::Table(t) => t.keys().cloned().collect(),
                other => panic!("{key} holds {other:?}"),
            },
            other => panic!("{key} is {other:?}"),
        };
        keys.sort();
        keys
    };
    assert_eq!(nested("overlay"), ["lower", "upper", "work"]);
    assert_eq!(nested("run-as"), ["gid", "groups", "uid"]);
    // The `[rlimit]` keys are resource names rather than a fixed set, so
    // what is pinned here is the pair of value forms: the shorthand for a
    // resource whose limits agree, the table for one whose limits differ.
    assert_eq!(nested("rlimit"), ["cpu-time", "processes"]);
    // The `[[mount]]` array is heterogeneous, so each variant's key set is
    // pinned separately, `kind` tag included: it is as much part of the
    // interface as the fields it selects between.
    let mount_entry = |index: usize| -> Vec<String> {
        let toml::Value::Array(mounts) = &table["mount"] else {
            panic!("mount is not an array");
        };
        let toml::Value::Table(entry) = &mounts[index] else {
            panic!("mount entry {index} is not a table");
        };
        let mut keys: Vec<String> = entry.keys().cloned().collect();
        keys.sort();
        keys
    };
    assert_eq!(mount_entry(0), ["kind", "read-only", "source", "target"]);
    assert_eq!(mount_entry(1), ["kind", "read-only", "source", "target"]);
    assert_eq!(
        mount_entry(2),
        ["data", "flags", "fstype", "kind", "source", "target"],
    );
    assert_eq!(mount_entry(3), ["kind", "path", "target"]);
    // Each alternative root renders only its own key, so the three are
    // never written into one profile.
    assert!(table.contains_key("rootfs") && !table.contains_key("empty-rootfs"));
    assert!(!empty_table.contains_key("rootfs") && !empty_table.contains_key("overlay"));
}

#[test]
fn a_profile_naming_both_roots_is_refused() {
    // The setters keep the two exclusive, but nothing stops a profile from
    // carrying both keys. Taking the rootfs would drop the overlay's whole
    // lower stack; taking the overlay would ignore the stated rootfs. The
    // contradiction is the author's to resolve.
    let profile = "rootfs = \"/srv/alpine\"\ncommand = \"/bin/sh\"\n\n\
                       [overlay]\n\
                       lower = [\"/srv/base\", \"/srv/patches\"]\n\
                       upper = \"/tmp/upper\"\n";
    let builder: CageBuilder = toml::from_str(profile).expect("the profile parses");
    let err = builder.build().unwrap_err();
    assert!(
        matches!(err, Error::Config(ConfigError::RootContradiction)),
        "{err}"
    );
}

#[test]
fn a_profile_naming_an_empty_root_beside_another_root_is_refused() {
    for other in [
        "rootfs = \"/srv/alpine\"\n",
        "[overlay]\nlower = [\"/srv/base\"]\n",
    ] {
        let profile = format!("empty-rootfs = true\ncommand = \"/bin/sh\"\n{other}");
        let builder: CageBuilder = toml::from_str(&profile).expect("the profile parses");
        let err = builder.build().unwrap_err();
        assert!(
            matches!(err, Error::Config(ConfigError::RootContradiction)),
            "{err}"
        );
    }
}

#[test]
fn a_restricted_profile_accepts_an_empty_root() {
    // A tmpfs of the sandbox's own maps nothing of the host in.
    let profile = "empty-rootfs = true\ncommand = \"/bin/sh\"\n";
    let builder = toml::from_str::<RestrictedProfile>(profile)
        .expect("the restricted policy admits an empty root")
        .into_builder();
    assert!(builder.get_empty_rootfs());
    let inputs = builder.build().expect("a valid sandbox").resolved_inputs();
    assert!(matches!(inputs.root, crate::ResolvedRoot::Empty));
}

#[test]
fn a_profile_naming_the_host_root_beside_another_root_is_refused() {
    for other in [
        "rootfs = \"/srv/alpine\"\n",
        "empty-rootfs = true\n",
        "[overlay]\nlower = [\"/srv/base\"]\n",
    ] {
        let profile = format!("host-rootfs = true\ncommand = \"/bin/sh\"\n{other}");
        let builder: CageBuilder = toml::from_str(&profile).expect("the profile parses");
        let err = builder.build().unwrap_err();
        assert!(
            matches!(err, Error::Config(ConfigError::RootContradiction)),
            "{err}"
        );
    }
}

/// The host's whole tree is a host resource mapped in, and a path taken
/// back from its hides would be honored by a consumer's own `host_rootfs`
/// after loading. A hidden path and a read-only one only take away.
#[test]
fn a_restricted_profile_rejects_the_host_root_and_admits_hiding() {
    for (profile, operation) in [
        (
            "host-rootfs = true\ncommand = \"/bin/sh\"\n",
            "the host's own root (host-rootfs)",
        ),
        (
            "rootfs = \"/srv/rootfs\"\nreveal = [\"/run\"]\ncommand = \"/bin/sh\"\n",
            "a path the host's root hides taken back (reveal)",
        ),
        #[cfg(feature = "hardening")]
        (
            "rootfs = \"/srv/rootfs\"\ncommand = \"/bin/sh\"\n\
                 [hardening]\nresolve-unix = false\n",
            "the unix-socket restriction turned off (resolve-unix = false)",
        ),
    ] {
        let builder: CageBuilder = toml::from_str(profile).expect("a trusted load accepts it");
        match RestrictedProfile::try_from(builder) {
            Err(ConfigError::ProfileOperationForbidden { operation: named }) => {
                assert_eq!(named, operation);
            }
            other => panic!("{profile}: {other:?}"),
        }
    }
    let profile = "empty-rootfs = true\ncommand = \"/bin/sh\"\n\
                       [[mount]]\nkind = \"hide\"\ntarget = \"/home\"\n\
                       [[mount]]\nkind = \"read-only\"\ntarget = \"/etc\"\n";
    let builder = toml::from_str::<RestrictedProfile>(profile)
        .expect("the restricted policy admits a hidden path and a read-only one")
        .into_builder();
    assert!(matches!(
        builder.get_mounts(),
        [Mount::Hide(_), Mount::ReadOnly(_)]
    ));
}

/// A link is made before any confinement applies, and on a plain rootfs it
/// stays on the host, so a restricted profile carries none, whatever root
/// it names.
#[test]
fn a_restricted_profile_rejects_a_symbolic_link() {
    let link = "[[mount]]\nkind = \"symlink\"\ntarget = \"/var/tmp/x.so\"\n\
                    path = \"/etc/ld.so.preload\"\n";
    for root in ["rootfs = \"/srv/rootfs\"\n", "empty-rootfs = true\n"] {
        let profile = format!("{root}command = \"/bin/sh\"\n{link}");
        let err = toml::from_str::<RestrictedProfile>(&profile).unwrap_err();
        assert!(err.to_string().contains("a symbolic link"), "{err}");

        let builder: CageBuilder = toml::from_str(&profile).expect("a trusted load accepts it");
        assert!(matches!(
            RestrictedProfile::try_from(builder),
            Err(ConfigError::ProfileOperationForbidden {
                operation: "a symbolic link"
            })
        ));
    }
}

/// What only removes stays allowed: a seccomp policy, a full capability
/// drop, and the Landlock scopes.
#[cfg(feature = "hardening")]
#[test]
fn a_restricted_profile_accepts_the_hardening_that_only_removes() {
    use crate::hardening::LandlockScope;

    for hardening in [
        "drop-caps = true\n",
        "seccomp = \"curated\"\n",
        "landlock-scope = [\"signal\"]\n",
        "[hardening.seccomp]\ndeny = [\"ptrace\"]\n",
    ] {
        let profile = format!("rootfs = \"/srv/rootfs\"\n[hardening]\n{hardening}");
        toml::from_str::<RestrictedProfile>(&profile)
            .unwrap_or_else(|err| panic!("{profile}\nrefused: {err}"));
    }

    let profile = "rootfs = \"/srv/rootfs\"\n[hardening]\ndrop-caps = true\n\
                       landlock-scope = [\"signal\", \"abstract-unix-socket\"]\n\
                       seccomp = \"curated\"\n";
    let builder = toml::from_str::<RestrictedProfile>(profile)
        .expect("each of these only removes")
        .into_builder();
    assert_eq!(builder.get_keep_capabilities(), Some(&[][..]));
    assert_eq!(
        builder.get_landlock_scope().count(),
        LandlockScope::ALL.len()
    );
    assert!(builder.get_seccomp().is_some());
}

#[test]
fn an_empty_root_and_its_links_round_trip() {
    let builder = Cage::builder()
        .empty_rootfs()
        .symlink("usr/lib", "/lib")
        .command("/bin/sh");
    let rendered = toml::to_string(&builder).expect("the builder serializes");
    assert!(rendered.starts_with("empty-rootfs = true\n"), "{rendered}");
    let reparsed: CageBuilder = toml::from_str(&rendered).expect("the profile parses back");
    assert!(reparsed.get_empty_rootfs());
    let [Mount::Symlink(symlink)] = reparsed.get_mounts() else {
        panic!("one symlink: {:?}", reparsed.get_mounts());
    };
    assert_eq!(symlink.get_target(), Path::new("usr/lib"));
    assert_eq!(symlink.get_path(), Path::new("/lib"));
    // A plain root renders no empty-rootfs key at all.
    let plain = toml::to_string(&Cage::builder().rootfs("/srv")).unwrap();
    assert!(!plain.contains("empty-rootfs"), "{plain}");
}

#[test]
fn profile_env_composes_with_builder_env_calls() {
    let builder: CageBuilder = toml::from_str("[env]\nA = \"profile\"\nB = \"profile\"\n").unwrap();
    let cage = builder
        .rootfs("/tmp")
        .command("/bin/sh")
        .env("B", "override")
        .build()
        .unwrap();
    let env: Vec<&str> = cage
        .plan
        .env
        .iter()
        .map(|entry| entry.to_str().unwrap())
        .collect();
    assert!(env.contains(&"A=profile"));
    assert!(env.contains(&"B=override"));
}

#[test]
fn a_deserialized_profile_builds_a_runnable_plan() {
    let profile = "rootfs = \"/tmp\"\ncommand = \"/bin/sh\"\nstdin = \"null\"\n";
    let builder: CageBuilder = toml::from_str(profile).unwrap();
    let cage = builder.build().unwrap();
    assert!(matches!(cage.plan.stdin, StdioPlan::Null));
}

#[test]
fn an_identity_map_profile_round_trips() {
    let profile = r#"
rootfs = "/tmp"
command = "/bin/sh"

[identity-map.ranges]
uid = [{ inside = 0, outside = 1000, count = 1 }, { inside = 1, outside = 100000, count = 65536 }]
gid = [{ inside = 0, outside = 1000, count = 1 }]

[run-as]
uid = 250
gid = 250
groups = [250, 100]
"#;
    let original: CageBuilder = toml::from_str(profile).unwrap();
    match &original.identity_map {
        IdentityMap::Ranges { uid, gid, .. } => {
            assert_eq!(uid.len(), 2);
            assert_eq!(uid[1].outside, 100000);
            assert_eq!(gid.len(), 1);
        }
        other => panic!("expected ranges, got {other:?}"),
    }
    let run_as = original.run_as.as_ref().unwrap();
    assert_eq!(run_as.uid, 250);
    assert_eq!(run_as.groups, [250, 100]);

    let serialized = toml::to_string(&original).unwrap();
    let restored: CageBuilder = toml::from_str(&serialized).unwrap();
    assert_eq!(format!("{original:?}"), format!("{restored:?}"));
    assert!(serialized.contains("identity-map"), "{serialized}");
    assert!(serialized.contains("run-as"), "{serialized}");
}

#[cfg(feature = "subid")]
#[test]
fn a_subordinate_identity_map_profile_round_trips() {
    let profile = "rootfs = \"/tmp\"\ncommand = \"/bin/sh\"\nidentity-map = \"subordinate\"\n";
    let original: CageBuilder = toml::from_str(profile).unwrap();
    assert_eq!(original.identity_map, IdentityMap::Subordinate);
    let serialized = toml::to_string(&original).unwrap();
    assert!(
        serialized.contains("identity-map = \"subordinate\""),
        "{serialized}"
    );
    let restored: CageBuilder = toml::from_str(&serialized).unwrap();
    assert_eq!(format!("{original:?}"), format!("{restored:?}"));
}

/// A subordinate profile loads in every build, and the build decides: a
/// configured delegate that reports an allocation establishes it, and
/// without one a build lacking the `subid` feature refuses it by name
/// rather than downgrading the identity posture.
#[test]
fn a_subordinate_profile_loads_and_the_build_decides() {
    let profile = "rootfs = \"/tmp\"\ncommand = \"/bin/sh\"\nidentity-map = \"subordinate\"\n";
    let builder: CageBuilder = toml::from_str(profile).expect("every identity form loads");
    assert_eq!(builder.identity_map, IdentityMap::Subordinate);
    builder
        .clone()
        .id_mapper(tests::FakeMapper)
        .build()
        .expect("a delegate that reports an allocation establishes it");

    #[cfg(not(feature = "subid"))]
    {
        let err = builder.build().unwrap_err();
        assert!(
            matches!(
                &err,
                Error::Config(ConfigError::IdentityMapUnavailable { reason, .. })
                    if reason.contains("`subid` feature")
            ),
            "{err}",
        );
    }
}

#[test]
fn the_default_identity_map_stays_out_of_the_profile() {
    let builder: CageBuilder = toml::from_str("rootfs = \"/r\"\ncommand = \"/c\"\n").unwrap();
    let serialized = toml::to_string(&builder).unwrap();
    assert!(!serialized.contains("identity-map"), "{serialized}");
    assert!(!serialized.contains("run-as"), "{serialized}");
}

#[test]
fn an_unknown_identity_map_form_is_rejected() {
    let profile = "rootfs = \"/r\"\ncommand = \"/c\"\nidentity-map = \"everything\"\n";
    let err = toml::from_str::<CageBuilder>(profile).unwrap_err();
    assert!(err.to_string().contains("everything"), "{err}");
}

/// A profile spells a presented identity as `own` or `UID:GID`, the form
/// the type renders and parses, and reads back what it wrote.
#[test]
fn a_presented_identity_round_trips_through_a_profile() {
    for (value, presented) in [
        ("own", PresentedIdentity::Own),
        (
            "1000:100",
            PresentedIdentity::Ids {
                uid: 1000,
                gid: 100,
            },
        ),
    ] {
        let profile = format!("rootfs = \"/r\"\ncommand = \"/c\"\npresent-as = \"{value}\"\n");
        let builder: CageBuilder = toml::from_str(&profile).expect("the profile parses");
        assert_eq!(builder.get_present_as(), Some(presented));
        let rendered = toml::to_string(&builder).expect("the builder serializes");
        assert!(
            rendered.contains(&format!("present-as = \"{value}\"\n")),
            "{rendered}"
        );
    }
    let err =
        toml::from_str::<CageBuilder>("rootfs = \"/r\"\ncommand = \"/c\"\npresent-as = \"root\"\n")
            .unwrap_err();
    assert!(err.to_string().contains("UID:GID"), "{err}");
}

#[test]
fn an_unknown_run_as_key_is_rejected() {
    let profile =
        "rootfs = \"/r\"\ncommand = \"/c\"\n[run-as]\nuid = 1\ngid = 1\nshell = \"/bin/sh\"\n";
    let err = toml::from_str::<CageBuilder>(profile).unwrap_err();
    assert!(err.to_string().contains("shell"), "{err}");
}

#[test]
fn an_unknown_id_range_key_is_rejected() {
    let profile = "rootfs = \"/r\"\ncommand = \"/c\"\n\
                       [identity-map.ranges]\n\
                       uid = [{ inside = 0, outside = 1000, count = 1, extra = 1 }]\n\
                       gid = [{ inside = 0, outside = 1000, count = 1 }]\n";
    let err = toml::from_str::<CageBuilder>(profile).unwrap_err();
    assert!(err.to_string().contains("extra"), "{err}");
}

/// A buildable profile carrying a full hardening posture: a capability
/// keep-list, a seccomp denylist named by syscall, and Landlock filesystem
/// and network grants.
#[cfg(feature = "hardening")]
const HARDENED_PROFILE: &str = r#"
rootfs = "/tmp"
command = "/bin/sh"

[hardening]
keep-caps = ["net-bind-service", "sys-chroot"]

[hardening.seccomp]
deny = ["mount", "ptrace"]

[[hardening.landlock-fs]]
access = "rx"
path = "/usr"

[[hardening.landlock-fs]]
access = "rwx"
path = "/work"

[[hardening.landlock-net]]
access = "c"
port = 443

[[hardening.landlock-net]]
access = "bc"
port = 8080
"#;

#[cfg(feature = "hardening")]
#[test]
fn a_hardening_profile_lowers_into_the_plan() {
    let builder: CageBuilder = toml::from_str(HARDENED_PROFILE).unwrap();
    let cage = builder.build().unwrap();
    let hardening = &cage.plan.hardening;
    // The filesystem and network grants each lower into rules and a ruleset
    // that governs the corresponding modeled access set.
    assert_eq!(hardening.landlock.len(), 2);
    assert_ne!(hardening.landlock_handled, 0);
    assert_eq!(hardening.landlock_net.len(), 2);
    assert_ne!(hardening.landlock_net_handled, 0);
    // The denylist compiled to a program, and the keep-list lowered to a
    // non-empty capability mask.
    assert!(hardening.seccomp.is_some());
    assert!(matches!(hardening.keep_caps, Some(bits) if bits != 0));
}

/// A consumer vetting a profile it did not write reads its hardening
/// posture back through the getters, as it reads every other setting.
#[cfg(feature = "hardening")]
#[test]
fn a_profiles_hardening_posture_reads_back_through_the_getters() {
    use crate::hardening::{Capability, FsAccess, LandlockScope, NetAccess, SeccompPolicy};

    let profile = format!("{HARDENED_PROFILE}\n");
    let profile = profile.replacen(
        "[hardening]\n",
        "[hardening]\nlandlock-scope = [\"abstract-unix-socket\", \"signal\"]\n",
        1,
    );
    let builder: CageBuilder = toml::from_str(&profile).expect("the profile loads");

    let fs: Vec<(FsAccess, &Path)> = builder.get_landlock_fs().collect();
    assert_eq!(
        fs,
        [
            (FsAccess::READ | FsAccess::EXECUTE, Path::new("/usr")),
            (
                FsAccess::READ | FsAccess::WRITE | FsAccess::EXECUTE,
                Path::new("/work")
            ),
        ],
    );
    let net: Vec<(NetAccess, u16)> = builder.get_landlock_net().collect();
    assert_eq!(
        net,
        [
            (NetAccess::CONNECT, 443),
            (NetAccess::BIND | NetAccess::CONNECT, 8080),
        ],
    );
    let scopes: Vec<LandlockScope> = builder.get_landlock_scope().collect();
    assert_eq!(
        scopes,
        [LandlockScope::Signal, LandlockScope::AbstractUnixSocket]
    );
    assert!(matches!(
        builder.get_seccomp(),
        Some(SeccompPolicy::Rules(_))
    ));
    assert_eq!(
        builder.get_keep_capabilities(),
        Some(&[Capability::NetBindService, Capability::SysChroot][..]),
    );

    // The defaults: nothing granted, scoped, filtered, or dropped.
    let plain = Cage::builder().rootfs("/tmp").command("/bin/sh");
    assert_eq!(plain.get_landlock_fs().count(), 0);
    assert_eq!(plain.get_landlock_net().count(), 0);
    assert_eq!(plain.get_landlock_scope().count(), 0);
    assert!(plain.get_seccomp().is_none());
    assert_eq!(plain.get_keep_capabilities(), None);
    // Dropping every capability reads back as keeping none.
    assert_eq!(
        plain.drop_all_capabilities().get_keep_capabilities(),
        Some(&[][..]),
    );
}

#[cfg(feature = "hardening")]
#[test]
fn a_hardening_profile_round_trips_through_toml() {
    let original: CageBuilder = toml::from_str(HARDENED_PROFILE).unwrap();
    let serialized = toml::to_string(&original).unwrap();
    let restored: CageBuilder = toml::from_str(&serialized).unwrap();
    assert_eq!(format!("{original:?}"), format!("{restored:?}"));
    // The seccomp rules table, the capability list, and both Landlock grant
    // arrays survive the trip.
    assert!(serialized.contains("[hardening.seccomp]"), "{serialized}");
    assert!(serialized.contains("keep-caps"), "{serialized}");
    assert!(serialized.contains("mount"), "{serialized}");
    assert!(
        serialized.contains("[[hardening.landlock-fs]]"),
        "{serialized}"
    );
    assert!(
        serialized.contains("[[hardening.landlock-net]]"),
        "{serialized}"
    );
    assert!(serialized.contains("port = 443"), "{serialized}");
}

#[cfg(feature = "hardening")]
#[test]
fn the_curated_and_drop_caps_forms_round_trip() {
    let profile = "rootfs = \"/tmp\"\ncommand = \"/bin/sh\"\n\
                       [hardening]\ndrop-caps = true\nseccomp = \"curated\"\n";
    let original: CageBuilder = toml::from_str(profile).unwrap();
    let serialized = toml::to_string(&original).unwrap();
    assert!(serialized.contains("drop-caps = true"), "{serialized}");
    assert!(serialized.contains("seccomp = \"curated\""), "{serialized}");
    let restored: CageBuilder = toml::from_str(&serialized).unwrap();
    assert_eq!(format!("{original:?}"), format!("{restored:?}"));
}

#[cfg(feature = "hardening")]
#[test]
fn an_allowlist_seccomp_profile_round_trips() {
    let profile = "rootfs = \"/tmp\"\ncommand = \"/bin/sh\"\n\
                       [hardening.seccomp]\nallow = [\"read\", \"write\", \"exit_group\"]\n";
    let original: CageBuilder = toml::from_str(profile).unwrap();
    let serialized = toml::to_string(&original).unwrap();
    let restored: CageBuilder = toml::from_str(&serialized).unwrap();
    assert_eq!(format!("{original:?}"), format!("{restored:?}"));
    assert!(serialized.contains("allow"), "{serialized}");
    assert!(serialized.contains("exit_group"), "{serialized}");
}

#[cfg(feature = "hardening")]
#[test]
fn an_unknown_syscall_name_is_rejected() {
    let profile = "rootfs = \"/tmp\"\ncommand = \"/bin/sh\"\n\
                       [hardening.seccomp]\ndeny = [\"not_a_syscall\"]\n";
    let err = toml::from_str::<CageBuilder>(profile).unwrap_err();
    assert!(err.to_string().contains("not_a_syscall"), "{err}");
}

#[cfg(feature = "hardening")]
#[test]
fn an_invalid_access_string_is_rejected() {
    let profile = "rootfs = \"/tmp\"\ncommand = \"/bin/sh\"\n\
                       [[hardening.landlock-fs]]\naccess = \"rq\"\npath = \"/usr\"\n";
    let err = toml::from_str::<CageBuilder>(profile).unwrap_err();
    assert!(err.to_string().contains("access"), "{err}");
}

#[cfg(feature = "hardening")]
#[test]
fn an_invalid_net_access_string_is_rejected() {
    let profile = "rootfs = \"/tmp\"\ncommand = \"/bin/sh\"\n\
                       [[hardening.landlock-net]]\naccess = \"z\"\nport = 443\n";
    let err = toml::from_str::<CageBuilder>(profile).unwrap_err();
    assert!(err.to_string().contains("access"), "{err}");
}

#[cfg(feature = "hardening")]
#[test]
fn a_net_port_above_the_u16_range_is_rejected() {
    // The profile's port is a u16, so a value the kernel would reject is
    // refused at deserialization instead.
    let profile = "rootfs = \"/tmp\"\ncommand = \"/bin/sh\"\n\
                       [[hardening.landlock-net]]\naccess = \"c\"\nport = 70000\n";
    let err = toml::from_str::<CageBuilder>(profile).unwrap_err();
    assert!(err.to_string().contains("70000"), "{err}");
}

#[cfg(feature = "hardening")]
#[test]
fn drop_caps_and_keep_caps_together_are_rejected() {
    let profile = "rootfs = \"/tmp\"\ncommand = \"/bin/sh\"\n\
                       [hardening]\ndrop-caps = true\nkeep-caps = [\"chown\"]\n";
    let err = toml::from_str::<CageBuilder>(profile).unwrap_err();
    assert!(err.to_string().contains("keep-caps"), "{err}");
}

#[cfg(feature = "hardening")]
#[test]
fn an_empty_keep_caps_list_is_rejected() {
    // An empty keep-list is ambiguous: it must not silently mean "keep
    // everything" when a reader might intend "drop everything".
    let profile = "rootfs = \"/tmp\"\ncommand = \"/bin/sh\"\n[hardening]\nkeep-caps = []\n";
    let err = toml::from_str::<CageBuilder>(profile).unwrap_err();
    assert!(err.to_string().contains("drop-caps"), "{err}");
}

#[cfg(feature = "hardening")]
#[test]
fn an_unknown_hardening_key_is_rejected() {
    let profile = "rootfs = \"/tmp\"\ncommand = \"/bin/sh\"\n[hardening]\nbogus = true\n";
    let err = toml::from_str::<CageBuilder>(profile).unwrap_err();
    assert!(err.to_string().contains("bogus"), "{err}");
}

#[cfg(feature = "hardening")]
#[test]
fn a_precompiled_seccomp_program_cannot_be_serialized() {
    use crate::{SeccompPolicy, SockFilter};
    let builder =
        Cage::builder()
            .rootfs("/tmp")
            .command("/bin/sh")
            .seccomp(SeccompPolicy::Program(vec![SockFilter {
                code: 6,
                jt: 0,
                jf: 0,
                k: 0,
            }]));
    let err = toml::to_string(&builder).unwrap_err();
    assert!(err.to_string().contains("precompiled"), "{err}");
}

#[cfg(feature = "hardening")]
#[test]
fn a_seccomp_policy_listing_no_syscall_cannot_be_serialized() {
    use crate::{SeccompPolicy, SeccompRules};
    // The table names its side by listing one, so a policy with neither
    // side populated renders as a bare `[hardening.seccomp]` -- a document
    // the reader then refuses. Reported on the way out instead, which is
    // what "a serialization error, never a silent omission" means.
    for policy in [
        SeccompPolicy::Rules(SeccompRules::allowing([])),
        SeccompPolicy::Rules(SeccompRules::denying([])),
    ] {
        let builder = Cage::builder()
            .rootfs("/tmp")
            .command("/bin/sh")
            .seccomp(policy);
        let err = toml::to_string(&builder).expect_err("an empty rule set is refused");
        assert!(err.to_string().contains("listing no syscall"), "{err}");
    }
}

#[cfg(feature = "hardening")]
#[test]
fn a_custom_action_seccomp_rule_cannot_be_serialized() {
    use crate::{SeccompAction, SeccompPolicy, SeccompRules};
    let builder = Cage::builder()
        .rootfs("/tmp")
        .command("/bin/sh")
        .seccomp(SeccompPolicy::Rules(
            SeccompRules::denying([1i64]).listed_action(SeccompAction::KillProcess),
        ));
    let err = toml::to_string(&builder).unwrap_err();
    assert!(err.to_string().contains("custom action"), "{err}");
}

#[cfg(feature = "hardening")]
#[test]
fn an_argument_conditioned_seccomp_profile_round_trips() {
    // An allowlist that names bare syscalls and one argument-conditioned
    // entry: ioctl is allowed only when its request argument equals a
    // value.
    let profile = "rootfs = \"/tmp\"\ncommand = \"/bin/sh\"\n\
                       [hardening.seccomp]\n\
                       allow = [\"read\", \"write\"]\n\
                       [[hardening.seccomp.allow-rule]]\n\
                       syscall = \"ioctl\"\n\
                       [[hardening.seccomp.allow-rule.arg]]\n\
                       index = 1\nlen = \"dword\"\nop = \"eq\"\nvalue = 21523\n";
    let original: CageBuilder = toml::from_str(profile).unwrap();
    let serialized = toml::to_string(&original).unwrap();
    let restored: CageBuilder = toml::from_str(&serialized).unwrap();
    assert_eq!(format!("{original:?}"), format!("{restored:?}"));
    assert!(serialized.contains("allow-rule"), "{serialized}");
    assert!(serialized.contains("ioctl"), "{serialized}");
    assert!(serialized.contains("21523"), "{serialized}");
}

#[cfg(feature = "hardening")]
#[test]
fn a_masked_eq_seccomp_profile_round_trips() {
    // clone is allowed only when the CLONE_NEWUSER bit is clear in its
    // flags argument: masked-eq against a value of 0.
    let profile = "rootfs = \"/tmp\"\ncommand = \"/bin/sh\"\n\
                       [[hardening.seccomp.allow-rule]]\n\
                       syscall = \"clone\"\n\
                       [[hardening.seccomp.allow-rule.arg]]\n\
                       index = 0\nlen = \"qword\"\nop = \"masked-eq\"\nvalue = 0\nmask = 268435456\n";
    let original: CageBuilder = toml::from_str(profile).unwrap();
    let serialized = toml::to_string(&original).unwrap();
    let restored: CageBuilder = toml::from_str(&serialized).unwrap();
    assert_eq!(format!("{original:?}"), format!("{restored:?}"));
    assert!(serialized.contains("masked-eq"), "{serialized}");
    assert!(serialized.contains("mask = 268435456"), "{serialized}");
}

#[cfg(feature = "hardening")]
#[test]
fn a_seccomp_profile_mixing_allow_and_deny_is_rejected() {
    let profile = "rootfs = \"/tmp\"\ncommand = \"/bin/sh\"\n\
                       [hardening.seccomp]\nallow = [\"read\"]\ndeny = [\"write\"]\n";
    let err = toml::from_str::<CageBuilder>(profile).unwrap_err();
    assert!(err.to_string().contains("allow and a deny"), "{err}");
}

#[cfg(feature = "hardening")]
#[test]
fn an_empty_seccomp_table_is_rejected() {
    let profile = "rootfs = \"/tmp\"\ncommand = \"/bin/sh\"\n[hardening.seccomp]\n";
    let err = toml::from_str::<CageBuilder>(profile).unwrap_err();
    assert!(err.to_string().contains("lists no syscalls"), "{err}");
}

#[cfg(feature = "hardening")]
#[test]
fn a_masked_eq_argument_without_a_mask_is_rejected() {
    let profile = "rootfs = \"/tmp\"\ncommand = \"/bin/sh\"\n\
                       [[hardening.seccomp.deny-rule]]\n\
                       syscall = \"socket\"\n\
                       [[hardening.seccomp.deny-rule.arg]]\n\
                       index = 0\nlen = \"dword\"\nop = \"masked-eq\"\nvalue = 0\n";
    let err = toml::from_str::<CageBuilder>(profile).unwrap_err();
    assert!(err.to_string().contains("requires a mask"), "{err}");
}

#[cfg(feature = "hardening")]
#[test]
fn a_mask_on_a_non_masked_argument_is_rejected() {
    let profile = "rootfs = \"/tmp\"\ncommand = \"/bin/sh\"\n\
                       [[hardening.seccomp.deny-rule]]\n\
                       syscall = \"socket\"\n\
                       [[hardening.seccomp.deny-rule.arg]]\n\
                       index = 0\nlen = \"dword\"\nop = \"eq\"\nvalue = 2\nmask = 15\n";
    let err = toml::from_str::<CageBuilder>(profile).unwrap_err();
    assert!(err.to_string().contains("masked-eq"), "{err}");
}

#[cfg(feature = "hardening")]
#[test]
fn a_seccomp_argument_without_a_width_is_rejected() {
    // The width has no safe default, so a profile must state it.
    let profile = "rootfs = \"/tmp\"\ncommand = \"/bin/sh\"\n\
                       [[hardening.seccomp.deny-rule]]\n\
                       syscall = \"socket\"\n\
                       [[hardening.seccomp.deny-rule.arg]]\n\
                       index = 0\nop = \"eq\"\nvalue = 2\n";
    let err = toml::from_str::<CageBuilder>(profile).unwrap_err();
    assert!(err.to_string().contains("len"), "{err}");
}

/// A build with `serde` but not `hardening` must refuse a profile that
/// configures hardening rather than silently discard the posture.
#[cfg(not(feature = "hardening"))]
#[test]
fn a_hardening_profile_is_rejected_without_the_feature() {
    let profile = "rootfs = \"/tmp\"\ncommand = \"/bin/sh\"\n[hardening]\nseccomp = \"curated\"\n";
    let err = toml::from_str::<CageBuilder>(profile).unwrap_err();
    assert!(err.to_string().contains("hardening"), "{err}");
    // A profile with no hardening table still loads.
    let ok: CageBuilder = toml::from_str("rootfs = \"/tmp\"\ncommand = \"/bin/sh\"\n").unwrap();
    assert_eq!(ok.command.as_deref(), Some(Path::new("/bin/sh")));
}
