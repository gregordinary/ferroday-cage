//! Helpers the unit tests of the sandbox's specification share: a builder
//! that names a shell, a subordinate allocation's map, a null descriptor, the file a
//! launch places at a path, the keys of a rendered document and those a type
//! declares, and the profiles that between them carry every key of the profile
//! format.

use std::os::fd::OwnedFd;
use std::path::Path;

use super::{Cage, CageBuilder, sandbox_path};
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

/// The keys a profile table of type `T` declares: the field names its derived
/// `Deserialize` hands to `deserialize_struct`, spelled as a profile spells
/// them, `rename_all` applied and skipped fields left out.
///
/// What a key pin reads from a rendering covers only the fields a fixture
/// sets, since an unset optional field renders nothing; this reads them from
/// the type, so a test can hold the fixture to setting every one.
///
/// # Panics
///
/// Where `T` does not deserialize as a struct, which names no fields to read.
#[cfg(all(feature = "serde", feature = "hardening"))]
pub(crate) fn declared_keys<T: serde::de::DeserializeOwned>() -> &'static [&'static str] {
    use serde::de::{Error as _, Visitor, value::Error};

    /// A deserializer that answers nothing and records the field list a
    /// struct's `Deserialize` asks for.
    struct Capture(Option<&'static [&'static str]>);

    impl<'de> serde::Deserializer<'de> for &mut Capture {
        type Error = Error;

        fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Error> {
            Err(Error::custom("not a struct"))
        }

        fn deserialize_struct<V: Visitor<'de>>(
            self,
            _: &'static str,
            fields: &'static [&'static str],
            _: V,
        ) -> Result<V::Value, Error> {
            self.0 = Some(fields);
            Err(Error::custom("the fields are read"))
        }

        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf option unit unit_struct newtype_struct seq tuple
            tuple_struct map enum identifier ignored_any
        }
    }

    let mut capture = Capture(None);
    let _ = T::deserialize(&mut capture);
    capture
        .0
        .unwrap_or_else(|| panic!("{} deserializes as a struct", std::any::type_name::<T>()))
}

/// An owned descriptor for `/dev/null`, for the descriptor disposition.
pub(super) fn open_null() -> OwnedFd {
    std::fs::File::open("/dev/null")
        .expect("/dev/null is openable")
        .into()
}

/// The map a subordinate allocation resolves to, for a scripted delegate to
/// answer the subordinate form with: the caller's own id, 1000, at 0, and
/// 65536 subordinate ids from 100000 at 1.
pub(super) fn allocation() -> crate::ResolvedMap {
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
    crate::ResolvedMap::new(fixed(1000), fixed(1000))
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
read-only-rootfs = true
noexec-writable = true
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
tmp-size = 268435456
shm-size = 67108864
resolv-conf = false
nameservers = ["10.0.2.3", "fd00::3"]
resolver-wait = 60
allow-vsock = true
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

[[mount]]
kind = "hide-matching"
target = "/work"
names = [".env*", "*.pem"]
"#,
];

/// The keys the profiles above render between them, in sorted order.
#[cfg(all(feature = "serde", feature = "hardening"))]
pub(super) const EXPECTED_PROFILE_KEYS: [&str; 121] = [
    "allow-vsock",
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
    "mount[].names",
    "mount[].noexec",
    "mount[].path",
    "mount[].read-only",
    "mount[].source",
    "mount[].target",
    "mount[].upper",
    "mount[].work",
    "nameservers",
    "network",
    "noexec-writable",
    "overlay",
    "overlay.lower",
    "overlay.upper",
    "overlay.work",
    "path-lookup",
    "pid-namespace",
    "present-as",
    "read-only-rootfs",
    "resolv-conf",
    "resolver-wait",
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
    "shm-size",
    "stderr",
    "stdin",
    "stdout",
    "stop-with-caller",
    "tmp-size",
    "workdir",
];
