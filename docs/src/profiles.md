# Profiles

With the library's `serde` feature, the sandbox specification — the builder
itself — serializes and deserializes. A profile is a sandbox described in a
file: a versionable, reviewable artifact that any consumer can load, in any
serde format. The `fcage` binary loads TOML and JSON profiles with
`--profile`; a program does the same in three lines:

```rust,no_run
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let text = std::fs::read_to_string("build.toml")?;
let builder: ferroday_cage::CageBuilder = toml::from_str(&text)?;
let status = builder.build()?.run()?;
# Ok(())
# }
```

The library itself carries no TOML dependency; it implements the serde
traits and leaves the format to the consumer.

## The format

Keys are kebab-case, and each sets what a builder method sets. Most share the
method's name. `workdir` is set by `current_dir`, and `[[mount]]` entries by
`bind`, `bind_ro`, `raw_mount`, `symlink`, `hide`, `read_only` and
`overlay_at`. In `[hardening]`, `drop-caps` and `keep-caps` are set by
`drop_all_capabilities` and `keep_capabilities`.
Unknown keys are rejected — a typo in a profile is an error, not a silently
ignored setting. Every key is optional; an omitted key keeps the library
default.

```toml
rootfs = "/srv/rootfs/alpine"
command = "/usr/bin/make"
args = ["-j4", "all"]

network = "host"            # "isolated" (default) | "host" | "none"
hostname = "builder"
workdir = "/build"
read-only-rootfs = false    # default false; true makes the root read-only to
                            # the command, and leaves the mounts over it
noexec-writable = false     # default false; true runs no program from a mount
                            # the command can write, and needs a root it cannot
stdin = "null"              # "inherit" (default) | "null"
stdout = "inherit"          # "inherit" (default) | "null"; "null" discards
stderr = "null"             # the same, per stream

pid-namespace = true        # default true
mount-proc = true           # default true; see below before turning it off
mount-dev = true            # default true
mount-tmp = true            # default true
tmp-size = 268435456        # bytes; default the kernel's own limit, half the
                            # machine's memory
shm-size = 67108864         # the same, for /dev/shm
resolv-conf = true          # default true; binds the host resolv.conf with
                            # network = "host", or places the file below
nameservers = ["10.0.2.3"]  # default none; the sandbox's resolv.conf names
                            # these, at most three, under any network
resolver-wait = 60          # seconds; default the resolver's own time, often
                            # ten or less. It waits this long for the
                            # nameservers, where it can
managed-mounts = true       # default true; false establishes none of the four
                            # above, nor any managed mount a later release adds
allow-vsock = false         # default false; true lets the command use vsock,
                            # which reaches past any network, and io_uring
mount-filter = true         # default true; false lets the command replace the
                            # names its mounts rest on, and build a sandbox
                            # of its own
base-env = true             # default true; false gives the command exactly the
                            # [env] table, with no PATH or HOME underneath
stop-with-caller = false    # default false; true for a sandbox started with
                            # no command
path-lookup = false         # default false; true resolves a command with no
                            # slash against the sandbox's PATH

identity-map = "subordinate"  # "single" (default) | "subordinate" | ranges

[run-as]                    # a non-root identity for the command
uid = 250
gid = 250
groups = [250]              # default empty

[env]
CARGO_HOME = "/cache/cargo"
RUST_LOG = "debug"

[[mount]]
kind = "bind"
source = "/home/user/project"
target = "/build"

[[mount]]
kind = "bind"
source = "/home/user/cache"
target = "/cache"
read-only = true            # default false
noexec = true               # default false; true runs no program from the bind

[[mount]]
kind = "raw"
target = "/sys"
fstype = "sysfs"
flags = 14                  # raw MS_* bits: MS_NOSUID | MS_NODEV | MS_NOEXEC
```

An `[overlay]` table roots the sandbox on an overlay instead of a plain
`rootfs`; the two are alternatives, and a profile naming both is refused at
build time rather than silently taking one:

```toml
command = "/usr/bin/make"

[overlay]
lower = ["/srv/base", "/srv/patches"]  # ordered, base first; at least one
upper = "/srv/scratch/run-1"           # required; created if absent
work = "/srv/scratch/run-1-work"       # optional; defaults beside the upper
```

The first `lower` is the base the overlay mounts over and the rest stack on it,
base first — the reverse of the kernel's own option order, so the array reads
the way the layers were built. `upper` is where the sandbox's writes land, and
discarding it reverts them. The upper and the work directory lie outside every
lower, and no lower lies inside another. `build` refuses an overlap before it
creates anything on the host. Note that a `RestrictedProfile` refuses an overlay
root outright, as [Untrusted profiles](#untrusted-profiles) describes.

`empty-rootfs = true` roots the sandbox on an [empty
root](how-the-sandbox-is-built.md#an-empty-root) instead, which the `[[mount]]`
entries compose. It is the third alternative, refused beside either of the
others:

```toml
empty-rootfs = true
command = "/bin/sh"

[[mount]]
kind = "bind"
source = "/usr"
target = "/usr"
read-only = true

[[mount]]
kind = "symlink"
target = "usr/bin"   # what the link points at, as `ln -s` writes it
path = "/bin"        # the link itself, inside the sandbox
```

`host-rootfs = true` roots the sandbox on the [host's own
root](how-the-sandbox-is-built.md#the-hosts-own-root), read-only, and is the
fourth alternative. `reveal` takes back paths it hides by default:

```toml
host-rootfs = true
reveal = ["/var/tmp"]          # shown read-only, as the rest of the host
command = "/usr/bin/make"
workdir = "/home/user/project"

[[mount]]
kind = "bind"
source = "/home/user/project"
target = "/home/user/project"

[[mount]]
kind = "read-only"
target = "/home/user/project/.git"
```

`[env]` is a table of environment variables, added on top of the
deterministic base (`PATH`, and `HOME` for a command running as root inside) —
or the whole environment, where `base-env = false`.

`managed-mounts = false` and `base-env = false` are opt-outs rather than
toggles: each reduces the library's contribution to nothing, including
anything it may contribute in a later release. Setting `managed-mounts =
false` alongside an explicit `mount-dev = true` is a contradiction and is
refused at build time.

A profile that suppresses the managed `/proc` — with `managed-mounts = false`
or `mount-proc = false` — normally has to mount a procfs of its own, as a
`[[mount]]` entry. The nested user namespace the command enters establishes its
identity map through one, by path, so a container that reads one and has none is
refused at build time. See [The nested user
namespace](how-the-sandbox-is-built.md#the-nested-user-namespace) and [Identity
maps](identity-maps.md), which sets out the one configuration that reads none.

`[[mount]]` entries apply in the order they appear, after the managed mount
profile. The `kind` selects which fields the entry carries:

- `kind = "bind"` presents a host path inside the sandbox: `source`, `target`,
  and an optional `read-only` and `noexec`.
- `kind = "raw"` is the escape hatch for mounts the typed specification does
  not model: the target is validated and confined to the rootfs like every
  mount target, and the `source`, `fstype`, `flags` — the kernel's raw `MS_*`
  bits — and `data` string go to the kernel verbatim.
- `kind = "symlink"` makes a symbolic link at `path`, pointing at `target`. The
  link is not a mount, but it takes its place in the same order.
- `kind = "hide"` leaves `target` empty: a directory holds nothing and a file
  reads empty, and neither can be written. A `target` with nothing at it hides
  nothing, except inside a directory bound into the sandbox that held an entry
  there when the sandbox was built, where the launch fails instead.
- `kind = "hide-matching"` hides each entry beneath `target` whose name matches
  one of `names`, as `hide` hides a path. [Hiding files by
  name](how-the-sandbox-is-built.md#hiding-files-by-name) sets out the patterns
  and what they do not cover. A `RestrictedProfile` refuses it, since the build
  reads the whole tree for it.
- `kind = "read-only"` makes `target` read-only where it stands, mounts beneath
  it included from Linux 5.12, and holds its name: the directories above it, up
  to the nearest mount, cannot be renamed or removed. The `target` must exist.
- `kind = "overlay"` mounts an overlay at `target`, with the keys an
  `[overlay]` table takes beside it: `lower`, base first, `upper`, and an
  optional `work`. The sandbox's writes beneath `target` land in the upper, and
  the layers are held apart from every other overlay's as a root's are. A
  `RestrictedProfile` refuses it, as it refuses an overlay root.

A path made read-only, one hidden in a writable tree, and any mount inside a
writable bind also keep the command in the sandbox's mount namespace, where their
names hold, unless `mount-filter = false`. A command under [the mount
filter](how-the-sandbox-is-built.md#the-mount-filter) mounts nothing and builds no
sandbox that needs a mount namespace.

Every kind shares one array so that their relative order is expressible. It
matters whenever a mount covers a path an earlier one established: declaring a
`raw` tmpfs on a directory and then the binds that populate it builds a
directory whose contents the sandbox owns outright, and the reverse order
leaves the binds hidden beneath the tmpfs.

`identity-map` and `[run-as]` select the sandbox's [identity
map](identity-maps.md) and the identity the command runs as; explicit
ranges are spelled as an `[identity-map.ranges]` table, shown in that
chapter. Every identity form loads in every build, and `build` refuses one no
delegate can establish: `subordinate` on a build without the `subid` feature
needs a configured delegate that reports an allocation. The identity-map
delegate itself is code, not configuration, and has no profile key. Under the
single-identity map, `present-as` shows the caller to the command as another
identity, `own` or `UID:GID`, as that chapter describes.

## Inspecting a loaded profile

A consumer that loads configuration it did not write usually wants to look at
it before running it — to log what a group binds, to refuse one that shares the
host network, to show a user what a `RestrictedProfile` from an untrusted
source actually asks for. Every setting has a `get_` accessor on the builder,
so that is a read rather than a guess:

```rust,no_run
# fn main() -> Result<(), Box<dyn std::error::Error>> {
use ferroday_cage::{CageBuilder, Network};

let builder: CageBuilder = toml::from_str(&std::fs::read_to_string("build.toml")?)?;

if builder.get_network() == Network::Host {
    eprintln!("warning: this profile shares the host network");
}
for bind in builder.get_binds() {
    println!(
        "{} -> {}{}",
        bind.get_source().display(),
        bind.get_target().display(),
        if bind.is_read_only() { " (read-only)" } else { "" },
    );
}
// Or `get_mounts` for every mount in the order it will be applied, which is
// what a reviewer needs when one mount covers another. `mounts` takes the
// sequence back, so a reviewed one carries over to another builder whole.
for mount in builder.get_mounts() {
    println!("mounts at {}", mount.get_target().display());
}
# Ok(())
# }
```

The prefix is there because the setters own the bare names, the same
arrangement `std::process::Command` uses for `get_program` and `get_args`.

For a whole-configuration view rather than a field at a time, the builder
serializes as well as deserializes, so it round-trips back to the format it
came from. The rendering is the configuration, with the value of every
environment variable in it, a credential's included. `Debug` names each variable
and leaves its value out.

```rust,no_run
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let builder = ferroday_cage::Cage::builder();
// Render the requested configuration — profile plus the consumer's own
// calls — for a confirmation prompt.
println!("{}", toml::to_string(&builder)?);
# Ok(())
# }
```

One thing never appears there, because it is code rather than configuration:
an `id_mapper` delegate, which is set on the builder in a consumer's own code,
and which a profile naming the key is rejected for rather than silently
ignored. `Debug` is derived on the builder too, which prints the delegate as
well.

## Intent and effect

A profile records what its author asked for, not everything that will happen.
A key left out stays out through a render-and-reload cycle, so `mount-dev`
absent means "not stated" rather than "stated as `true`" — which is what lets
`managed-mounts = false` coexist with an unstated `mount-dev` instead of
contradicting it.

For what a configuration actually resolves to, build it and ask the cage:

```rust,no_run
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let builder = ferroday_cage::Cage::builder().rootfs("/srv/rootfs").command("/bin/sh");
let cage = builder.build()?;
// Every mount the sandbox will establish, managed profile included, and the
// command's whole environment with the library's base composed in.
println!("{}", toml::to_string(&cage.resolved_inputs())?);
# Ok(())
# }
```

The two answer different questions, and a consumer recording provenance wants
the second — see [Recording what a build ran
under](embedding.md#recording-what-a-build-ran-under).

## Resource limits in a profile

An `[rlimit]` table sets the kernel's per-process limits on the command, keyed
by resource name. One value sets the soft and hard limits alike; a
`{ soft, hard }` table sets them apart. Either position takes an amount in the
resource's own unit or `"unlimited"`.

```toml
[rlimit]
processes = 64                                # 64 processes, soft and hard
address-space = 536870912                     # 512 MiB of mapped address space
open-files = "unlimited"
cpu-time = { soft = 10, hard = 11 }           # SIGXCPU at 10 s, SIGKILL at 11 s
```

The resource names are the ones the [hardening
chapter](hardening.md#resource-limits) lists, and the same ones `fcage
--rlimit` takes. A soft limit above its hard limit is rejected when the builder
is built rather than when the profile is parsed, alongside every other
configuration error.

A limit is safe in an untrusted profile and `RestrictedProfile` permits it: it
is set on the command process, and can only lower a hard limit or move a soft
one within the hard limit the caller already had. Raising a hard limit takes
`CAP_SYS_RESOURCE` in the initial user namespace, which a process inside the
sandbox's does not hold, whoever launched it, so a profile that asks for it
fails the launch.

A `[cgroup]` table places each launch in a cgroup of its own and holds the whole
process tree to its limits, as the [hardening
chapter](hardening.md#limits-on-the-whole-tree) describes:

```toml
[cgroup]
parent = "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/sandboxes.scope"
memory-max = 536870912                        # 512 MiB for the whole tree
pids-max = 64
cpu-max = { quota = 50000, period = 100000 }  # half a processor
```

`RestrictedProfile` refuses a `parent`. It names a host directory each launch
creates a cgroup in, and whose controllers it enables for every cgroup beneath
it. A trusted caller sets the parent after loading, with
`CageBuilder::cgroup_parent`.

A limit with no parent is refused at build, unless the table sets `required =
false`. The launch then runs without the limits where no parent is named, and
the resolved inputs report them as not applied. The [hardening
chapter](hardening.md#limits-on-the-whole-tree) shows the pairing with an
`[rlimit]` table as the floor.

`RestrictedProfile` refuses `required = false` too, since it waives the
consumer's own limits as well as the profile's, and a `cpu-weight` above the
kernel's default of 100. A weight is a share against the sandbox's siblings
beneath the parent, so a higher one takes their processor time.

## Hardening in a profile

With the `hardening` feature, a profile carries the sandbox's Landlock,
seccomp, and capability posture in a `[hardening]` table, so the security
configuration is versioned and reviewed alongside the rest of the sandbox.

```toml
[hardening]
drop-caps = true                    # drop every capability...
# keep-caps = ["net-bind-service"]  # ...or keep only these, dropping the rest

landlock-scope = ["signal"]         # no signals to processes outside the sandbox
resolve-unix = true                 # no connections to unix sockets ungranted

seccomp-reports = true              # report each call the policy refuses
seccomp = "curated"                 # the curated deny-list of dangerous syscalls

[[hardening.landlock-fs]]
access = "rx"                       # the r, w, and x letters, like a file mode
path = "/usr"

[[hardening.landlock-fs]]
access = "rwx"
path = "/work"

[[hardening.landlock-fs]]
access = "u"                        # connecting to the unix sockets beneath it
path = "/run/egress"

[[hardening.landlock-net]]
access = "bc"                       # the b (bind) and c (connect) letters
port = 8080
```

`drop-caps` and `keep-caps` set the capability posture and are mutually
exclusive. Capabilities are named in kebab-case (`net-bind-service`). An empty
`keep-caps` is rejected, since `drop-caps = true` is how a profile drops every
capability.

An `[[hardening.landlock-fs]]` entry grants an `access` set beneath a `path`, in
the `r`, `w`, and `x` letters, and `u` for connecting to the unix sockets there.
An `[[hardening.landlock-net]]` entry grants an `access` set on a TCP `port`, in
the `b` (bind) and `c` (connect) letters. Paths are sandbox paths, resolved
after the pivot, and network rights require Landlock ABI 4.

Each kind of grant restricts its own kind. A filesystem entry granting `r`, `w`
or `x` denies every path not granted. A network entry denies every TCP bind and
connect not granted. A filesystem entry alone leaves TCP as open as before, and
a network entry alone leaves the filesystem open. A grant of `u` alone denies
nothing else.

`landlock-scope` lists the scopes, `signal` and `abstract-unix-socket`, that
confine those reaches to the sandbox's own processes. Scopes require Landlock
ABI 6.

`resolve-unix = true` refuses the command a connection to a pathname unix socket
it did not create, except beneath a path granted `u`, and needs Landlock ABI 9.
The [hardening chapter](hardening.md#landlock-and-unix-sockets) describes it. A
sandbox on the host's own root has it on unless `resolve-unix = false` turns it
off.

`seccomp-reports = true` reports each call the seccomp policy refuses the
command, as the [hardening chapter](hardening.md#reporting-the-filters-refusals)
describes, and `fcage` writes each on standard error.

`seccomp` is either the string `"curated"` or a table naming syscalls to
filter — a deny-list, or an allow-list that must name every syscall the command
needs. A deny-list table with `curated = true` extends the curated roster:

```toml
[hardening.seccomp]
deny = ["mount", "ptrace", "bpf"]     # these fail with EPERM, the rest allowed

# ...or an allow-list:
[hardening.seccomp]
allow = ["read", "write", "execve"]   # only these allowed, the rest fail EPERM

# ...or the curated roster and more:
[hardening.seccomp]
curated = true
deny = ["sethostname"]

# ...or the curated roster less what a command needs:
[hardening.seccomp]
curated = true
relax = ["unshare", "clone"]          # the roster's entries for these left out
```

A syscall may be narrowed by its arguments through an `allow-rule` or
`deny-rule` array-of-tables, so the listed action applies only when the
arguments match. Each entry names a syscall and a list of `arg` conditions,
every one of which must hold; each condition sets an argument `index` (0 through
5), a width `len` (`dword` for the low 32 bits, `qword` for all 64), an `op`,
and a `value`. The `masked-eq` operator also takes a `mask` and tests
`(arg & mask) == (value & mask)`:

```toml
[hardening.seccomp]
allow = ["read", "write", "exit_group"]

[[hardening.seccomp.allow-rule]]
syscall = "ioctl"
[[hardening.seccomp.allow-rule.arg]]
index = 1
len = "dword"
op = "eq"
value = 21523                         # TIOCGWINSZ; ioctl allowed only for this request
```

The width has no safe default — comparing the wrong one lets a value hide in the
bits that are not checked — so a condition must state it. An `allow` and a `deny`
side are mutually exclusive within one table.

An `errno` table answers a syscall with an errno of its own, named as the C
headers name it, ahead of either side. A table with `errno` alone is a deny-list
of what it names:

```toml
[hardening.seccomp]
errno = { clone3 = "ENOSYS" }         # the C library falls back to clone
```

Syscalls are named as the kernel names them (`exit_group`), resolved for the
host architecture. The precompiled-program escape hatch
(`SeccompPolicy::Program`) has no place in a declarative profile and cannot be
written to one.

A profile that configures hardening requires a library built with the
`hardening` feature; a build without it refuses such a profile rather than
loading it with the restrictions silently dropped.

## Untrusted profiles

Deserializing a profile straight into a `CageBuilder` trusts it as
code-equivalent configuration: it can bind any host path, issue raw mounts,
share the host network, and share the host PID namespace. A profile from a
source the consumer does not control — a repository, a download, a
multi-tenant store — is loaded through `RestrictedProfile` instead, in the same
serde format:

```rust,no_run
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let text = std::fs::read_to_string("untrusted.toml")?;
let restricted: ferroday_cage::RestrictedProfile = toml::from_str(&text)?;
let builder = restricted
    .into_builder()                           // extend with the consumer's own trusted calls
    .rootfs("/srv/sandboxes/job-17");         // the root is the consumer's to give
# let _ = builder;
# Ok(())
# }
```

The restricted policy refuses what would let a profile reach past the sandbox,
or past what the consumer configures after loading: the operations that map
host resources into the sandbox, write to the host outside it, or share a host
namespace, and the parts of `[hardening]` a consumer's own calls add to rather
than replace. It refuses `stop-with-caller` as well, since how long the sandbox
outlives its caller is the caller's to decide. [`RestrictedProfile`] lists each,
with the key that spells it and the reason it is refused.

Turning the managed mounts off is among them. A consumer can choose the host's
own root after loading, and the paths hidden there by default are managed mounts.
So is turning off the managed `/proc`, `/dev` or `/tmp` alone. The root's own
directory then stands in its place, and what the command writes there outlives
the sandbox. A `rootfs` is among them too: the root is the consumer's to give
after loading, and a profile can ask only for an empty one. Everything else is
admitted, so a restricted profile still names its command, environment, hidden
paths, limits, identity, and the hardening that only removes.

Deserializing a `RestrictedProfile` reports a refusal through the format's own
error, as text. A consumer that matches on the refusal deserializes a
`CageBuilder` and converts it with `RestrictedProfile::try_from` instead. The
conversion applies the same policy and returns
`ConfigError::ProfileOperationForbidden`, naming the operation.

The policy bounds what the profile maps in, not the host authority the command
wields, which remains the calling user's. The root filesystem the consumer
gives is presented read-write, and the launch leaves the mount points of its
managed mounts in it. The consumer therefore gives a directory it means the
command to have. `build` refuses the host's own root, by its path and as the
directory it is, a bind mount of `/` at another path included.

A range `identity-map` and a `run-as` identity pass the filter too. The bundled
delegates hold the outside ids a map names to the caller's own authority: its
capabilities and its namespace's map, or its subordinate allocation. A custom
delegate supplied with `id_mapper`, such as a privileged broker, must check them
itself. Otherwise a profile can map host ids the caller does not hold into the
sandbox, host root among them. [Identity maps](identity-maps.md#delegates)
states the delegate's duty.

## Profiles at the command line

`fcage --profile FILE` loads a profile. Given more than once, it lays each
profile over the ones before it, as [Profiles over
profiles](#profiles-over-profiles) describes. Flags given alongside compose
with the result:

- Scalar flags override the profile's value. Every toggle has both
  directions for this purpose — `--share-net`/`--isolate-net`,
  `--share-pid`/`--pid-ns`, `--proc`/`--no-proc`, and so on.
- `--bind`, `--ro-bind`, `--bind-noexec`, `--ro-bind-noexec`, `--raw-mount`,
  `--symlink`, `--hide`, `--hide-matching`, `--read-only`, `--reveal`, and `--setenv` extend the
  profile's lists.
- A command on the command line replaces the profile's `command` and
  `args` as a unit.
- `stop-with-caller` is the one key `fcage` defaults differently from the
  library: `fcage` waits for the command and exits with it, so a sandbox that
  outlived the process is never what a shell or a supervisor meant, and the tie
  is on unless something says otherwise. A profile stating the key is that
  something, so `stop-with-caller = false` holds — the flag still overrides
  either way. A profile loaded with `--restricted-profile` cannot state the
  key, which the restricted policy refuses. How long the command it confines
  outlives `fcage` is the caller's to decide, so the tie is on unless the
  command line turns it off.
- Hardening flags compose with a profile's `[hardening]` table. `--landlock-ro`,
  `--landlock-rw`, `--landlock-fs`, `--landlock-unix`, `--landlock-bind`, and
  `--landlock-connect` add grants to it. `--landlock-fs` takes the letters of the
  table's `access` key and a path, as in `--landlock-fs rw /work`. `--landlock-scope`, `--landlock-resolve-unix` and
  `--no-landlock-resolve-unix`, `--drop-caps`, `--keep-caps`,
  `--seccomp-reports` and `--no-seccomp-reports`, and the seccomp flags that
  set a posture replace its scopes, unix-socket restriction, capability
  posture, reports, or seccomp policy.
  `--seccomp-errno` and `--seccomp-relax` join the policy that stands instead,
  the flags' or else the profile's, and `--seccomp-relax` needs it to be the
  curated roster. The seccomp flags mirror the profile's seccomp table.
  `--seccomp-allow`, `--seccomp-deny` and `--seccomp-relax` take
  comma-separated syscall names.
  `--seccomp-allow-rule` and `--seccomp-deny-rule` take a syscall name with
  conditions in the `len`, `op`, `value` and `mask` of the table's `arg`
  entries, and the argument's `index` written `arg=`, as in `--seccomp-allow-rule
  'ioctl arg=1 len=dword op=eq value=0x5413'`. `--seccomp-errno` takes
  `SYSCALL=ERRNO`.
- A `[netstack]` table configures the [native network
  stack](userspace-networking.md#the-native-stack) that `--netstack` attaches,
  in the stack's own format, which [`NetStackBuilder`] reads. Without
  `--netstack` the table is unused, and `fcage` says so on standard error. The
  table cannot have the stack [ask before it
  refuses](asking-before-a-refusal.md), which is the command line's to turn on.
  `--netstack-allow`, `--netstack-deny`, `--netstack-host-port` and
  `--netstack-publish` extend its lists, and the other `--netstack-*` flags
  replace its settings. `--netstack-learn` [sets its allow rules
  aside](userspace-networking.md#learning-an-allowlist) for the run. The table is `fcage`'s. The library's sandbox format
  has no `netstack` key, since a stack is attached to a launch rather than set
  on its sandbox.

```sh
# The profile's sandbox, its command replaced for one run:
fcage --profile build.toml -- /bin/sh -c 'ls /build'

# The profile with the network cut off:
fcage --profile build.toml --isolate-net
```

### Profiles over profiles

`fcage` composes several profiles into one, a setting at a time. A later profile
states only what it adds or changes:

```sh
fcage --profile agent-tools.toml --profile local.toml -- cargo test
```

A profile can name the one it builds on instead, with `extends`:

```toml
extends = "agent-tools.toml"

[env]
RUST_LOG = "debug"
```

The path is relative to the directory of the profile that names it. A profile
extends one other, which can extend another in turn, up to eight in a chain. One
that several profiles extend is laid once, where the first of them names it.

Either way, what a later profile does to an earlier one depends on the key:

| The key | A later profile |
| --- | --- |
| `[env]`, `[rlimit]`, `[cgroup]` | Adds its entries, each replacing the earlier one of its name |
| `[[mount]]`, `reveal`, `[[hardening.landlock-fs]]`, `[[hardening.landlock-net]]`, and the stack's `allow`, `deny`, `publish` and `host-loopback-ports` | Adds its entries after the earlier ones |
| `rootfs`, `empty-rootfs`, `host-rootfs`, `overlay` | Replaces the root, whichever of them named it. Another root takes the host root's `reveal` with it |
| `command` | Replaces the command and its `args` together. `args` alone replaces the arguments |
| `drop-caps`, `keep-caps` | Replaces the capability posture, whichever of them set it |
| `hardening.seccomp` | Replaces the policy, unless it is a table of `errno` or `relax` alone, which joins the policy as `--seccomp-errno` and `--seccomp-relax` do |
| Every other key | Replaces the value, a list such as `nameservers` as a whole |

No profile takes an entry out of an earlier one's list, so a deny rule stays
whatever is laid over it. To have less, start from a profile that states less.

Each profile is checked by itself first, so an error names the file it is in.
The result is then checked as one profile. TOML and JSON profiles compose with
each other. `fcage` refuses a `--profile` that an earlier one already is or
extends.

#### Presets

`fcage` holds two profiles of its own. `--profile` and `extends` name them with a
leading colon:

| The preset | The sandbox |
| --- | --- |
| `:confined` | The host's own tree, read-only, with `/home`, `/root`, `/run`, `/var/run` and `/var/tmp` hidden. The command runs as the caller, with a `HOME` of its own in `/tmp`, an isolated network, the curated seccomp roster with its reports, and limits on memory and processes |
| `:registries` | `:confined`, with a `[netstack]` table that admits crates.io, PyPI, npm and the Go module proxy to a run that gives `--netstack` |

```sh
fcage --profile :confined --bind "$PWD" "$PWD" --chdir "$PWD" -- make test
```

A project's own profile states what it adds:

```toml
extends = ":registries"

[env]
CARGO_HOME = "/tmp/cargo"

[netstack]
allow = ["packages.example.com:443"]
```

A home directory outside `/home` and `/root` is in view. Hide it with
`--hide "$HOME"`, ahead of every other mount.

A preset can change with the version of `fcage`. `--print-profile` writes one
out, and a file that holds the output stays as it is. A file whose name begins
with a colon is named by a path that does not, as `./:name`.

#### Seeing the result

`fcage --print-profile` prints the one profile that the profiles given compose,
and exits. Each setting is followed by the file or preset it came from:

```sh
fcage --print-profile --profile :confined --profile local.toml
```

```toml
network = "isolated"  # :confined

[env]
HOME = "/tmp"  # :confined
RUST_LOG = "debug"  # local.toml
```

What it prints is a profile with no `extends` left in it, and loads as the files
do. It takes no flag of a launch. `--print-resolved` prints what a launch's flags
and profiles come to together, in the sandbox's own terms.

#### Where a profile comes from

A profile read from a descriptor, as `--profile /dev/fd/3`, has no directory, so
it extends another by an absolute path alone. A `--restricted-profile` composes
with nothing. A second one is refused, and so is a preset, which maps the host
in. So is `extends` in one, which would let its author choose which of the
caller's files `fcage` reads.

The composition is `fcage`'s, and `extends` its key. The library refuses it, and a
program that uses the library composes with builder calls, as below.

### Formats and trust

A profile whose first character past whitespace is `{` is JSON, in the same
schema, and any other is TOML. A program can pass one through a descriptor, as
`--profile /dev/fd/3`. A profile longer than 16 MiB is refused. A JSON profile
holds only what a TOML one can: a key stated twice, a `null`, and an integer
past TOML's range are refused. Its `[netstack]` table is a `netstack` member.

`--profile` trusts the file like a script: it can bind any host path, issue
raw mounts, share the host network, and share the host PID namespace. Load only
a profile you trust. `--restricted-profile FILE` loads under the restricted
policy instead, refusing what [Untrusted profiles](#untrusted-profiles)
describes for a profile from an untrusted source. It refuses a `[netstack]`
table too, whose settings reach the host's loopback and listen on its
addresses. Such a profile names no root but an empty one, so the command line
gives the sandbox's root: `--rootfs`, `--empty-rootfs`, `--host-rootfs`, or
`--overlay-lower`.

A profile is plain data: loading one performs no filesystem access and
grants nothing by itself. Validation happens at `build`, launch behavior is
identical to the equivalent builder calls, and the profile's paths are
interpreted exactly as if they had been passed to the builder.

The same composition is available to any consumer, because a profile is a
`CageBuilder`: scalar setters replace, `bind` and `env` extend, and
`clear_args` before `command` replaces a profile's command as a unit.
[Building an orchestrator](building-an-orchestrator.md) works this into a
group-based launcher.

[`RestrictedProfile`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.RestrictedProfile.html
[`NetStackBuilder`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackBuilder.html
