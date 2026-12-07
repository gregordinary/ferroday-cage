//! Helpers the unit tests of the sandbox's specification share: a builder
//! that names a shell, an identity delegate, a null descriptor, the file a
//! launch places at a path, the keys of a rendered document, and the profiles
//! that between them carry every key of the profile format.

use std::os::fd::OwnedFd;
use std::path::Path;

use super::{Cage, CageBuilder, sandbox_path};
use crate::idmap::IdentityMap;
use crate::mechanism::MountAction;

pub(super) fn sh_in(rootfs: &str) -> CageBuilder {
    Cage::builder().rootfs(rootfs).command("/bin/sh")
}

/// What the file the plan places at `target` holds, if it places one.
pub(super) fn placed_file(cage: &Cage, target: &str) -> Option<String> {
    cage.plan.ops.iter().find_map(|op| match &op.action {
        MountAction::File {
            target: at,
            contents,
        } if sandbox_path(at) == Path::new(target) => {
            Some(String::from_utf8_lossy(contents).into_owned())
        }
        _ => None,
    })
}

/// Every key a rendered TOML document carries, as a sorted list of dotted
/// paths, with an array index rendered as `[]`.
///
/// The one reading behind each serde format's key pin: the profile format
/// here, which needs the hardening layer to name every key,
/// `NetStackBuilder`'s beside the network stack, and the resolved
/// provenance record's beside the record.
#[cfg(feature = "serde")]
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

/// An owned descriptor for `/dev/null`, for the descriptor disposition.
pub(super) fn open_null() -> OwnedFd {
    std::fs::File::open("/dev/null")
        .expect("/dev/null is openable")
        .into()
}

/// A test delegate resolving whatever it is asked, recording nothing:
/// the subordinate form resolves to a fixed allocation-shaped map.
#[derive(Debug)]
pub(super) struct FakeMapper;

impl crate::IdMapper for FakeMapper {
    fn resolve(&self, request: &IdentityMap) -> Result<crate::ResolvedMap, crate::IdMapError> {
        let fixed = |own| {
            vec![
                crate::IdRange {
                    inside: 0,
                    outside: own,
                    count: 1,
                },
                crate::IdRange {
                    inside: 1,
                    outside: 100000,
                    count: 65536,
                },
            ]
        };
        Ok(match request {
            IdentityMap::Ranges { uid, gid, .. } => {
                crate::ResolvedMap::new(uid.clone(), gid.clone())
            }
            _ => crate::ResolvedMap::new(fixed(1000), fixed(1000)),
        })
    }

    fn apply(&self, _pid: u32, _map: &crate::ResolvedMap) -> Result<(), crate::IdMapError> {
        Ok(())
    }
}

/// A profile naming every field the format has, for the tests that pin its
/// keys. Nothing here is a meaningful configuration; it exists so that
/// serializing it renders every key.
///
/// The `hardening` feature is required, and not because the test wants it:
/// a build without it refuses a profile that configures hardening, which is
/// a promise of its own that
/// [`a_hardening_profile_is_rejected_without_the_feature`] holds. A profile
/// naming every key therefore only parses where every key exists.
#[cfg(all(feature = "serde", feature = "hardening"))]
pub(super) const EVERY_KEY_PROFILE: &str = r#"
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
mount-filter = false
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
#[cfg(all(feature = "serde", feature = "hardening"))]
pub(super) const OTHER_FORM_PROFILES: [&str; 4] = [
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

/// The keys the profiles above render between them, in sorted order.
#[cfg(all(feature = "serde", feature = "hardening"))]
pub(super) const EXPECTED_PROFILE_KEYS: [&str; 113] = [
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
    "mount-filter",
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
