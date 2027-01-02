# Profiles

A profile is a file that describes a sandbox. You can keep it in version
control, review it, and load it from `fcage` or from your own program.

`fcage --profile` loads TOML and JSON profiles. In a program, turn on the
library's `serde` feature and load one like this:

```rust,no_run
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let text = std::fs::read_to_string("build.toml")?;
let builder: ferroday_cage::CageBuilder = toml::from_str(&text)?;
let status = builder.build()?.run()?;
# Ok(())
# }
```

The library doesn't depend on a TOML crate. It implements the serde traits for
the sandbox builder, so you can use any format that serde supports.

## The format

Every key is optional, and a missing one keeps the library's default. A key that
the library doesn't know is an error, so a typo can't silently turn a setting
off.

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

Keys use kebab-case, and each one corresponds to a builder method. Most have the
same name as the method. These don't:

| Key | Builder method |
| --- | --- |
| `workdir` | `current_dir` |
| `[[mount]]` | `bind`, `bind_ro`, `raw_mount`, `symlink`, `hide`, `hide_matching`, `read_only`, `overlay_at` and `mount` |
| `[cgroup]` | `cgroup_parent`, `cgroup_limit` and `cgroup_required` |
| `drop-caps`, in `[hardening]` | `drop_all_capabilities` |
| `keep-caps`, in `[hardening]` | `keep_capabilities` |
| `resolve-unix`, in `[hardening]` | `landlock_resolve_unix` |

### The root filesystem

A profile can set the root filesystem in one of four ways: `rootfs`,
`[overlay]`, `empty-rootfs` or `host-rootfs`. If it sets more than one, the
build fails.

An `[overlay]` table puts a writable layer over one or more read-only ones:

```toml
command = "/usr/bin/make"

[overlay]
lower = ["/srv/base", "/srv/patches"]  # ordered, base first; at least one
upper = "/srv/scratch/run-1"           # required; created if absent
work = "/srv/scratch/run-1-work"       # optional; defaults beside the upper
```

The layers in `lower` are in the order you'd build them, with the base first.
That's the opposite of the kernel's own option. Everything the sandbox writes
goes to `upper`, so deleting that directory undoes the changes.

The upper and work directories have to be outside every lower layer, and no
lower layer can be inside another. `build` checks this before it creates
anything.

`empty-rootfs = true` starts from an [empty
root](how-the-sandbox-is-built.md#an-empty-root), and the `[[mount]]` entries
add everything:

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

`host-rootfs = true` uses the [host's own
root](how-the-sandbox-is-built.md#the-hosts-own-root), read-only. Some paths are
hidden by default, and `reveal` brings them back:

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

### The environment and the managed mounts

`[env]` adds variables to the default environment. The default has `PATH`, and
also `HOME` if the command runs as root in the sandbox. With `base-env = false`,
the command gets only what's in `[env]`.

`managed-mounts = false` turns off all the mounts that the library adds,
including any that a later version might add. If you also turn one of them on,
such as with `mount-dev = true`, the build fails because the two contradict each
other.

If you turn off the managed `/proc`, with either `managed-mounts = false` or
`mount-proc = false`, you normally have to mount one yourself with a `[[mount]]`
entry. The command runs in a [nested user
namespace](how-the-sandbox-is-built.md#the-nested-user-namespace), and setting
that up needs a procfs. If there isn't one, the build fails. [Identity
maps](identity-maps.md) describes the one configuration that doesn't need it.

### Mounts

`[[mount]]` entries are applied in the order you write them, after the managed
mounts. `kind` says what type of entry it is:

| `kind` | What it does | Its other keys |
| --- | --- | --- |
| `bind` | Shows a host path inside the sandbox | `source`, `target`, and optionally `read-only` and `noexec` |
| `symlink` | Creates a symbolic link at `path` that points at `target` | `path`, `target` |
| `hide` | Makes a directory or file look empty, and stops anything from writing to it | `target` |
| `hide-matching` | Hides everything under `target` with a matching name | `target`, `names` |
| `read-only` | Makes a path read-only where it is | `target` |
| `overlay` | Mounts an overlay at `target` | `target`, `lower`, `upper`, and optionally `work` |
| `raw` | Makes any other mount, by passing your values straight to the kernel | `target`, and optionally `source`, `fstype`, `flags` and `data` |

Some kinds have details you might need:

- **`hide`** does nothing if there's nothing at `target`. The exception is a
  path inside a bound directory. If it existed when the sandbox was built and is
  gone at launch, the launch fails.
- **`hide-matching`** takes name patterns, which [Hiding files by
  name](how-the-sandbox-is-built.md#hiding-files-by-name) describes along with
  what they don't cover.
- **`read-only`** needs `target` to exist. From Linux 5.12, it also covers the
  mounts under it. The command can't rename or remove the directories above it,
  up to the nearest mount.
- **`overlay`** takes the same layers as an `[overlay]` table, and the same
  rules apply to them.
- **`raw`** takes the kernel's `MS_*` bits as `flags`. The library checks the
  target and keeps it inside the root, as it does for every mount. It doesn't
  check the other values.

The order matters if one mount covers another. For example, you can mount a
tmpfs on a directory with `raw` and then bind files into it. In the opposite
order, the tmpfs would hide the binds.

Some mounts depend on a name in a directory that the command can write to.
That's true of a read-only path, a hidden path in a writable tree, and any mount
inside a writable bind. To protect those, the sandbox gets [the mount
filter](how-the-sandbox-is-built.md#the-mount-filter). The command then can't
mount anything, or build a sandbox that needs its own mount namespace.
`mount-filter = false` turns the filter off, unless `noexec-writable` needs it.

### Identity

`identity-map` chooses which user and group IDs exist in the sandbox, and
`[run-as]` chooses the one the command runs as. To list the ranges yourself, use
an `[identity-map.ranges]` table. With the single-identity map, `present-as`
makes your user appear as another one, with `own` or `UID:GID`. [Identity
maps](identity-maps.md) explains all of these.

`subordinate` normally needs the library's `subid` feature. Without it, your
program has to supply a delegate that reports an allocation, or the build fails.
A delegate is code, so there's no key for it.

## Inspecting a loaded profile

If you didn't write a profile yourself, you might want to look at it before you
run it. For example, your program can log what it binds, refuse one that shares
the host's network, or show it to a user. Every setting has a method on the
builder that starts with `get_`:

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

The `get_` prefix is there because the plain names belong to the methods that
set the values. `std::process::Command` does the same with `get_program` and
`get_args`.

To see the whole configuration, write the builder back out in any serde format:

```rust,no_run
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let builder = ferroday_cage::Cage::builder();
// Render the requested configuration — profile plus the consumer's own
// calls — for a confirmation prompt.
println!("{}", toml::to_string(&builder)?);
# Ok(())
# }
```

The output includes the value of every environment variable, including any
passwords or tokens. `Debug` output only has the variables' names.

An `id_mapper` delegate isn't included, because it's code. If a profile has that
key, it's rejected. `Debug` does show the delegate.

## What a profile resolves to

If a key such as `mount-dev` is missing, writing the profile out again leaves it
missing. This is why you can set `managed-mounts = false` without a
contradiction: a missing `mount-dev` isn't the same as `mount-dev = true`. A few
keys, such as `network` and `stdin`, are always written, with their defaults if
they were missing.

To see what the sandbox will actually use, build it and call `resolved_inputs`:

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

If you're recording how something was built, use this second form. [Recording
what a build ran under](embedding.md#recording-what-a-build-ran-under) explains
it.

## Resource limits in a profile

An `[rlimit]` table sets limits on each process that the command runs. A single
value sets both the soft and the hard limit, and `{ soft, hard }` sets them
separately. Use a number in the resource's own unit, or `"unlimited"`:

```toml
[rlimit]
processes = 64                                # 64 processes, soft and hard
address-space = 536870912                     # 512 MiB of mapped address space
open-files = "unlimited"
cpu-time = { soft = 10, hard = 11 }           # SIGXCPU at 10 s, SIGKILL at 11 s
```

The [hardening chapter](hardening.md#resource-limits) lists the names, and
`fcage --rlimit` takes the same ones. A soft limit above the hard one is an
error when you build the sandbox, not when you load the profile.

A `[cgroup]` table gives each launch its own cgroup and limits all of its
processes together, as [Limits on the whole
tree](hardening.md#limits-on-the-whole-tree) describes:

```toml
[cgroup]
parent = "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/sandboxes.scope"
memory-max = 536870912                        # 512 MiB for the whole tree
pids-max = 64
cpu-max = { quota = 50000, period = 100000 }  # half a processor
```

If there's a limit but no `parent`, the build fails. With `required = false`,
the command runs without the limits instead, and the resolved inputs say that
they weren't applied. The hardening chapter shows how to add an `[rlimit]` table
for that case.

### Limits in an untrusted profile

[`RestrictedProfile`](#untrusted-profiles) accepts an `[rlimit]` table, because
a profile can't use it to raise a hard limit. It can move a soft limit up to the
hard one. Raising a hard limit takes `CAP_SYS_RESOURCE` in the host's own user
namespace. No process in the sandbox has that, so the launch fails.

It refuses three settings in a `[cgroup]` table:

- **`parent`** is a directory on the host, and each launch creates a cgroup in
  it and changes which controllers are on. Set it from your own code after
  loading, with `CageBuilder::cgroup_parent`.
- **`required = false`** would also turn off the limits that you set yourself,
  if you don't set a `parent`.
- **`cpu-weight` above 100** would take processor time from the other sandboxes
  under the same parent. 100 is the kernel's default.

## Hardening in a profile

With the `hardening` feature, a `[hardening]` table has the sandbox's Landlock,
seccomp and capability settings:

```toml
[hardening]
drop-caps = true                    # drop every capability...
# keep-caps = ["sys-chroot"]        # ...or keep only these, dropping the rest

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

If the library was built without that feature, it refuses the profile, so the
restrictions can't be dropped without you noticing.

### Capabilities

Use either `drop-caps` or `keep-caps`, not both. Names are in kebab-case, such
as `sys-chroot`. An empty `keep-caps` is rejected. To drop everything, use
`drop-caps = true`.

### Landlock

| Key | What it does | Landlock ABI |
| --- | --- | --- |
| `[[hardening.landlock-fs]]` | Grants access under a `path`, with the letters `r`, `w` and `x`. `u` allows connecting to unix sockets there | 1, or 9 for `u` |
| `[[hardening.landlock-net]]` | Grants access to a TCP `port`, with `b` to bind and `c` to connect | 4 |
| `landlock-scope` | Limits signals (`signal`) or abstract unix sockets (`abstract-unix-socket`) to the sandbox's own processes | 6 |
| `resolve-unix = true` | Refuses connections to unix sockets that have a path and that the command didn't create, except under a path with `u` | 9 |

Paths are the ones inside the sandbox.

A grant only restricts its own kind of access. If there's a file grant with `r`,
`w` or `x`, every other path is refused, but the network isn't affected. If
there's a network grant, every TCP bind and connection that isn't granted is
refused, but files aren't affected. A grant of only `u` doesn't restrict
anything else.

`resolve-unix` is on by default if you use the host's own root and the kernel
supports it. Set it to `false` to turn it off. [Landlock and unix
sockets](hardening.md#landlock-and-unix-sockets) has the details.

### Seccomp

`seccomp` is either `"curated"`, for the built-in deny-list, or a table. A table
can list what to refuse or what to allow, but not both. An allow-list has to
have every system call the command needs. With `curated = true`, the table
starts from the built-in list:

```toml
[hardening.seccomp]
deny = ["mount", "ptrace", "bpf"]     # these fail with EPERM, the rest allowed
```

Or an allow-list:

```toml
[hardening.seccomp]
allow = ["read", "write", "execve"]   # only these allowed, the rest fail EPERM
```

Or the built-in list and more:

```toml
[hardening.seccomp]
curated = true
deny = ["sethostname"]
```

Or the built-in list without what a command needs:

```toml
[hardening.seccomp]
curated = true
relax = ["unshare", "clone"]          # the list's entries for these left out
```

To match only some calls, use `allow-rule` or `deny-rule` entries with
conditions on the arguments. All the conditions in an entry have to match:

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

Each condition has these keys:

- **`index`** is the argument's position, from 0 to 5.
- **`len`** is how much of it to compare: `dword` for the low 32 bits, or
  `qword` for all 64. There's no default, because comparing too few bits lets a
  value hide in the rest.
- **`op`** is the comparison. `masked-eq` also takes a `mask`, and tests `(arg &
  mask) == (value & mask)`.
- **`value`** is what to compare with.

An `errno` table chooses the error for a system call. It can replace an entry of
the curated list. If your own lists name the same call, the build fails. By
itself, it's a deny-list of the calls in it:

```toml
[hardening.seccomp]
errno = { clone3 = "ENOSYS" }         # the C library falls back to clone
```

System calls have the kernel's names, such as `exit_group`, and are looked up
for the host's architecture. A profile can't contain a precompiled filter
(`SeccompPolicy::Program`).

`seccomp-reports = true` reports each call that the policy refuses, and `fcage`
prints the reports to standard error. Calls that fail with `ENOSYS` aren't
reported. See [Reporting the filter's
refusals](hardening.md#reporting-the-filters-refusals).

## Untrusted profiles

If you load a profile straight into a `CageBuilder`, you trust it as much as
code. It can bind any host path, make raw mounts, and share the host's network
and processes.

For a profile that you don't control, such as one from a repository or a
download, load it as a `RestrictedProfile`:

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

A restricted profile can choose the command, its environment, hidden and
read-only paths, limits, and identity. It can also turn on hardening that only
takes access away, such as a seccomp policy or `drop-caps`.

It's refused if it tries to do any of these:

| What | Keys | Why |
| --- | --- | --- |
| Use host files | `rootfs`, `host-rootfs`, `reveal`, `[overlay]`, and mounts of the kinds `bind`, `raw` and `overlay` | You choose what the sandbox can see. `empty-rootfs` is allowed |
| Create a link | Mounts of the kind `symlink` | The link stays in the root filesystem and can affect later sandboxes |
| Hide files by pattern | Mounts of the kind `hide-matching` | The build has to read the whole tree |
| Get past the sandbox's network | `network = "host"`, `allow-vsock = true` | The command could connect to services on the host |
| Share the host's processes | `pid-namespace = false` | The command could see and signal them |
| Turn off a protection | `managed-mounts`, `mount-proc`, `mount-dev`, `mount-tmp` or `mount-filter` set to `false` | See below |
| Affect other sandboxes, or your own limits | `parent`, `required = false`, or `cpu-weight` above 100, in `[cgroup]` | See [Limits in an untrusted profile](#limits-in-an-untrusted-profile) |
| Decide how long the sandbox runs | `stop-with-caller` | You decide whether it can outlive your program |
| Weaken your own hardening | `landlock-fs`, `landlock-net`, `keep-caps` and `resolve-unix = false`, in `[hardening]` | The grants would be added to yours, and `resolve-unix = false` would override a default. Kept capabilities would survive a non-root `run_as` that you set |

The managed mounts matter in two ways. If you use the host's own root, they hide
some of its paths. They also give the command a temporary `/tmp` and `/dev`.
Without those, it would write to the root's own directories, and the files would
still be there for the next sandbox. The mount filter also protects the mounts
that you add yourself.

[`RestrictedProfile`] has the full list, with the reason for each.

The error for a refused key comes from the format you're loading, as text. If
your program needs to know which operation was refused, load the profile as a
`CageBuilder` and convert it with `RestrictedProfile::try_from`. The rules are
the same, and the error is `ConfigError::ProfileOperationForbidden` with the
operation in it.

### What you still have to protect

The command still runs as your user, and it can write to the root filesystem
that you give it. The launch also leaves the mount points for the managed mounts
there. So only give it a directory that you're happy for the command to change.
`build` refuses the host's own root as a `rootfs`, even through a bind mount at
another path.

An untrusted profile can also set an `identity-map` with ranges, and a `run-as`
identity. The library's own delegates only map IDs that your user is allowed to
use. If you supply your own with `id_mapper`, it has to check that itself.
Otherwise a profile could map host IDs that aren't yours, including the host's
root. See [Delegates](identity-maps.md#delegates).

## Profiles at the command line

`fcage --profile FILE` loads a profile:

```sh
# The profile's sandbox, its command replaced for one run:
fcage --profile build.toml -- /bin/sh -c 'ls /build'

# The profile with the network cut off:
fcage --profile build.toml --isolate-net
```

You can combine it with other flags:

- **Flags with one value** replace the profile's value. Most on/off settings
  have a flag for each direction, such as `--share-net` and `--isolate-net`.
  `--nameserver` replaces the whole list, while `--rlimit` and `--cgroup` only
  replace the limit that they name.
- **Flags that add to a list** add to the profile's list. These are `--setenv`,
  `--reveal` and the mount flags, such as `--bind` and `--hide`.
- **A flag for the root** replaces the profile's root. If a different kind of
  root replaces the host's, the profile's `reveal` list goes too.
- **A command** replaces the profile's `command` and `args` together.
- **Hardening flags** either add or replace, as [the table
  below](#hardening-flags) shows.
- **Network stack flags** add to the profile's `[netstack]` table or replace
  values in it. See [The network stack's table](#the-network-stacks-table).

One key has a different default from the library's. `fcage` turns
`stop-with-caller` on, because it waits for the command, and a sandbox that
keeps running after `fcage` is rarely what you want. A profile can set
`stop-with-caller = false`, and the flag overrides the profile. A profile loaded
with `--restricted-profile` can't set it.

### Hardening flags

| Flags | What they do to the profile's `[hardening]` table |
| --- | --- |
| `--landlock-ro`, `--landlock-rw`, `--landlock-fs`, `--landlock-unix`, `--landlock-bind`, `--landlock-connect` | Add grants |
| `--landlock-scope` | Replaces the scopes |
| `--landlock-resolve-unix`, `--no-landlock-resolve-unix` | Replace `resolve-unix` |
| `--drop-caps`, `--keep-caps` | Replace the capability settings |
| `--seccomp-reports`, `--no-seccomp-reports` | Replace `seccomp-reports` |
| `--seccomp`, `--seccomp-allow`, `--seccomp-deny`, `--seccomp-allow-rule`, `--seccomp-deny-rule` | Replace the seccomp policy |
| `--seccomp-errno`, `--seccomp-relax` | Add to the seccomp policy, whether it comes from the flags or the profile. `--seccomp-relax` needs the curated list |

Their values look like the ones in a profile:

- `--landlock-fs` takes the letters and then the path, as in `--landlock-fs rw
  /work`.
- `--seccomp-allow`, `--seccomp-deny` and `--seccomp-relax` take system call
  names separated by commas.
- `--seccomp-allow-rule` and `--seccomp-deny-rule` take a name and its
  conditions, with `arg=` for the index: `--seccomp-allow-rule 'ioctl arg=1
  len=dword op=eq value=0x5413'`.
- `--seccomp-errno` takes `SYSCALL=ERRNO`.

### The network stack's table

A `[netstack]` table configures the [native network
stack](userspace-networking.md#the-native-stack) that `--netstack` attaches. It
has the format that [`NetStackBuilder`] reads. Without `--netstack`, the table
isn't used, and `fcage` says so on standard error. If the table has `allow` or
`deny` rules and the sandbox shares the host's network, `fcage` refuses to run.

`--netstack-allow`, `--netstack-deny`, `--netstack-host-port` and
`--netstack-publish` add to the table's lists. The other `--netstack-*` flags
replace its settings. `--netstack-learn` [ignores its allow
rules](userspace-networking.md#learning-an-allowlist) for that run.

The table can't turn on [asking before the stack
refuses](asking-before-a-refusal.md), which only the command line can do. The
library's own profile format doesn't have a `netstack` key, because a stack is
attached to a launch and isn't part of the sandbox.

### Profiles over profiles

You can give `--profile` more than once. Each profile is applied on top of the
ones before it, so a later one only needs what it adds or changes:

```sh
fcage --profile agent-tools.toml --profile local.toml -- cargo test
```

A profile can also say which one it builds on, with `extends`:

```toml
extends = "agent-tools.toml"

[env]
RUST_LOG = "debug"
```

The path is relative to the profile's own directory. A profile can extend one
other, which can extend another, up to eight in a chain. If several profiles
extend the same one, it's applied once, at the first place it's needed.

What a later profile does depends on the key:

| The key | A later profile |
| --- | --- |
| `[env]`, `[rlimit]`, `[cgroup]` | Adds its entries. An entry with the same name replaces the earlier one |
| `[[mount]]`, `reveal`, `[[hardening.landlock-fs]]`, `[[hardening.landlock-net]]`, and the stack's `allow`, `deny`, `publish` and `host-loopback-ports` | Adds its entries after the earlier ones |
| `rootfs`, `empty-rootfs`, `host-rootfs`, `overlay` | Replaces the root, whichever key set it. If a different kind of root replaces the host's, the earlier `reveal` list goes too |
| `command` | Replaces the command and its `args` together. `args` by itself only replaces the arguments |
| `drop-caps`, `keep-caps` | Replaces the capability settings, whichever key set them |
| `hardening.seccomp` | Replaces the policy. A table with only `errno` or `relax` is added to it instead, as `--seccomp-errno` and `--seccomp-relax` are |
| Every other key | Replaces the value. A list such as `nameservers` is replaced as a whole |

A later profile can't remove an entry from a list that it adds to, so the
network stack's `deny` rules always stay. If you want fewer entries, start from
a profile that has fewer.

`fcage` checks each profile separately first, so an error says which file it's
in. Then it checks the combined result. You can mix TOML and JSON. If you give
the same profile twice, or give one that an earlier profile already extends,
`fcage` refuses it.

#### Presets

`fcage` has two profiles built in. Their names start with a colon, and they work
with both `--profile` and `extends`:

| Preset | The sandbox |
| --- | --- |
| `:confined` | The host's own files, read-only, with `/home`, `/root`, `/run`, `/var/run` and `/var/tmp` hidden. The command runs as you, with `HOME` set to `/tmp`. The network is isolated, the curated seccomp policy is on with its reports, and there are limits on memory and processes |
| `:registries` | `:confined`, plus a `[netstack]` table that allows crates.io, PyPI, npm and the Go module proxy. It only applies if you also give `--netstack` |

```sh
fcage --profile :confined --bind "$PWD" "$PWD" --chdir "$PWD" -- make test
```

A project's own profile can extend one and add what it needs:

```toml
extends = ":registries"

[env]
CARGO_HOME = "/tmp/cargo"

[netstack]
allow = ["packages.example.com:443"]
```

If your home directory isn't under `/home` or `/root`, the presets don't hide
it. Add `--hide "$HOME"` before every other mount flag.

A preset can change when `fcage` is updated. To keep the current version, save
the output of `--print-profile` to a file. If you have a file whose name starts
with a colon, write it with a path, such as `./:name`.

#### Seeing the result

`fcage --print-profile` combines the profiles you give it, prints the result and
exits. A comment after each setting says which file or preset it came from:

```sh
fcage --print-profile --profile :confined --profile local.toml
```

```toml
network = "isolated"  # :confined

[env]
HOME = "/tmp"  # :confined
RUST_LOG = "debug"  # local.toml
```

The output is a complete profile, with no `extends`, and loading it gives the
same sandbox. It doesn't take the flags of a launch. To see what your flags and
profiles add up to together, use `--print-resolved`. To ask what that launch
would decide about one path, system call or destination, and which profile's
setting decides it, use [`--explain`](explaining-a-decision.md).

#### Where a profile comes from

A profile that you pass through a descriptor, such as `--profile /dev/fd/3`, has
no directory. It can only extend a preset, or another profile by an absolute
path.

`--restricted-profile` can't be combined with other profiles or with a preset,
and the profile it loads can't use `extends`. Otherwise its author could choose
which of your files `fcage` reads.

Combining profiles is a feature of `fcage`, not of the library. If you load a
profile that has `extends` with the library, it's refused. In a program, use
builder calls instead, as [Combining profiles in a
program](#combining-profiles-in-a-program) explains.

### Formats and trust

`fcage` reads a profile as JSON if its first character, ignoring whitespace, is
`{`. Otherwise it reads TOML. Both have the same keys. In JSON, `[netstack]` is
a member called `netstack`.

A JSON profile can't have anything that TOML can't express, such as a repeated
key, a `null`, or an integer that's too large for TOML. A profile can be up to
16 MiB.

Only load a profile with `--profile` if you'd run a script from the same source.
For anything else, use `--restricted-profile FILE`, which applies the rules in
[Untrusted profiles](#untrusted-profiles). It also refuses a `[netstack]` table,
because the stack can connect to services on the host and listen on its
addresses.

A restricted profile can only choose an empty root. For any other, give the root
on the command line, with `--rootfs`, `--host-rootfs` or `--overlay-lower`.
`--empty-rootfs` works too.

### Combining profiles in a program

Loading a profile doesn't touch the filesystem or start anything. The checks run
when you call `build`, and the sandbox behaves as if you'd made the same builder
calls yourself.

A loaded profile is a `CageBuilder`, so you can keep changing it. Methods for a
single value replace it, and `bind` and `env` add to their lists. To replace the
profile's command, call `clear_args` and then `command`. [Building an
orchestrator](building-an-orchestrator.md) uses this to build a launcher that
has groups of settings.

[`RestrictedProfile`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.RestrictedProfile.html
[`NetStackBuilder`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackBuilder.html
