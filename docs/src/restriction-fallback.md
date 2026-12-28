# The restriction fallback

Some hosts cannot run the sandbox at all: unprivileged user namespaces are
disabled, and with them every namespace facility the cage is built from. For
those hosts the library offers a degraded mode, the *restriction*: it spawns
the command directly on the host and confines it with the same Landlock
filesystem rules, Landlock network rules, and seccomp filters the hardening
layer provides, always under the no-new-privileges flag.

A restriction is a weaker boundary than a cage, and the difference is worth
stating plainly. The command runs as the calling user, on the host
filesystem (as far as the Landlock grants allow), with the host network and
the host PID space visible. What a restriction delivers is filesystem-access
and syscall confinement plus the library's process model — the clean
deterministic environment, output streaming, and the running handle — on
hosts where nothing stronger is possible.

The restriction is part of the `hardening` feature. It requires seccomp from the
kernel, and Landlock for a grant, not user namespaces.

## Configuring a restriction

[`Restriction`] mirrors the cage's builder shape. Because there is no
private rootfs, every path is a host path — including the grants that make
the command runnable at all: with any Landlock grant configured, reading and
executing a file needs a grant, so the command's own binary, its interpreter,
and its libraries need read and execute grants alongside the data paths it
works on. As in a sandbox, Landlock leaves a file's metadata ungoverned, as
[Hardening](hardening.md#what-this-boundary-does-not-cover) sets out.

A grant's path resolves as the host resolves it, through symbolic links, once,
when the restriction is built. A grant on a merged-`/usr` host's `/lib`
therefore covers `/usr/lib`. Each launch grants the path the build resolved,
and follows no link to reach it: a link an earlier run put on the way, in a
directory it could write, fails the launch rather than carrying the grant to
whatever it names. A grant on a path that does not resolve is refused at build.
A sandbox refuses a link on a grant's path at every launch, because its root
may not be trusted.

`/proc/self` and `/proc/net` resolve into the entry of the process that names
them, and the build is the caller's. A grant on either would reach the caller's
entry and not the command's, so it is refused with
[`ConfigError::LandlockGrantOwnProcess`]. A command that needs its own entry is
granted `/proc`. A link of the caller's that leads elsewhere, as
`/proc/self/fd/3` does, is followed as any other is.

```rust,no_run
# use ferroday_cage::{FsAccess, Restriction};
# fn main() -> ferroday_cage::Result<()> {
let status = Restriction::builder()
    .command("/usr/bin/sort")
    .args(["/work/input"])
    .landlock_fs(FsAccess::READ | FsAccess::EXECUTE, "/usr")
    .landlock_fs(FsAccess::READ | FsAccess::EXECUTE, "/lib")
    .landlock_fs(FsAccess::READ, "/etc")
    .landlock_fs(FsAccess::READ | FsAccess::WRITE, "/work")
    .build()?
    .run()?;
# let _ = status;
# Ok(())
# }
```

[`landlock_fs`], [`landlock_net`], and [`seccomp`] behave exactly as they do on
the cage builder, and at least one control must be configured: a restriction
that restricts nothing is rejected at build time rather than launching a plain
process that appears sandboxed.

[`landlock_net`] grants TCP bind and connect on a named port. Configuring any
grant — filesystem or network — enrolls the command in Landlock, so a
restriction whose only grant is a network one denies every TCP bind and connect
it did not name, and the filesystem stays open. It governs TCP sockets alone:
UDP, raw sockets, and other socket families, `AF_UNIX` among them, are
untouched.

A Multipath TCP or an SMC socket is not a TCP socket, and falls back to TCP
with a peer that does not speak it. A restriction with a network grant therefore
runs its command under [the network
filter](how-the-sandbox-is-built.md#the-network-filter), as a sandbox's does. The
filter refuses creating either, and attaching SMC's upper-layer protocol to a
TCP socket.

Network rights need Landlock ABI 4, where filesystem rights need only ABI 1. A
sandbox narrows a network grant away on an older kernel, with its network
namespace still behind it. A restriction has no such namespace, so a restriction
with any network grant is refused at build on that kernel, whatever filesystem
grants it also makes. The refusal is
[`ConfigError::RestrictionLandlockUnenforceable`].

The command starts in `/` (or the [`current_dir`]) with a deterministic base
environment plus the caller's variables. The base is `PATH` alone. It carries
no `HOME`, as a sandbox's does not for an identity other than root, because the
command runs as the real calling user, for whom `/root` would be wrong; set
`HOME` explicitly if the command needs one. Standard streams, the [`stdin`] disposition, output
streaming through an observer, a pseudoterminal of its own (see [A terminal of
the sandbox's own](terminal.md)), and the [`Running`] handle — wait, deadline,
terminate, kill, [`stop_with_caller`] — all work as they do for a cage.

The command starts with no capabilities. A restriction always drops to the
empty capability set, and the always-set no-new-privileges flag prevents a
set-user-ID or file-capabilities binary from acquiring any across the exec.
This matters when the caller is privileged — a root process on a host with
unprivileged user namespaces disabled is a plausible way to reach the
restriction fallback — which would otherwise pass its full capability set to
the command; when the caller is already unprivileged the drop is a no-op.

Because a restriction runs a host process with no namespace or root-swap
isolation, some host-reaching surfaces remain:

- **Signals.** The command shares the host's PID space as the calling user, so
  it can signal every process that user owns.
- **Abstract sockets.** It shares the host's network namespace, so it can reach
  the session bus and the X server through their abstract sockets. A Landlock
  network grant governs TCP alone, and seccomp cannot read a socket's address.
- **Pathname sockets.** It can connect to any unix socket at a path it can name:
  the session bus's and the user's service manager's under `/run/user`, an SSH
  agent's, a container runtime's. A Landlock filesystem grant governs files, not
  a `connect`. From Landlock ABI 9, the unix-socket restriction,
  [`landlock_resolve_unix`], confines it to the sockets the command created and
  those beneath a path granted `FsAccess::RESOLVE_UNIX`. A restriction applies
  it by default, and drops the default on an older kernel. One that asks for it
  is refused there instead. It is a filesystem right, and under one the kernel
  refuses the command any change to its mount tree, as under a filesystem
  grant, so a command that builds a sandbox of its own runs with it turned
  off.
- **Other processes' memory and environment.** Without a Landlock domain, it can
  `ptrace` the calling user's other processes and read their
  `/proc/<pid>/environ`.
- **Other processes' limits and scheduling.** The kernel lets it change the
  resource limits, scheduling and I/O priority of every process that user owns,
  through `prlimit64`, `setpriority`, the `sched_set*` calls and `ioprio_set`,
  and no Landlock scope governs them. Lowering a process's `RLIMIT_CPU` ends it.
  Under the signal scope the launch installs [the process
  filter](how-the-sandbox-is-built.md#the-process-filter), which refuses each
  where it names a process other than the command's own. It stays open without
  the scope.
- **Other processes' files in `/proc`.** For every process that user owns, it can
  write the files of `/proc/<pid>` that take no ptrace check. Raising a process's
  `oom_score_adj` makes it the out-of-memory killer's first choice, and
  `autogroup` demotes its share of the processor. `oom_adj`, `coredump_filter`
  and `clear_refs` are others. No scope and no filter governs a file write.

  Any grant of reading, writing or executing gives a restriction a Landlock
  domain that governs writing files. It refuses these wherever it grants no
  write beneath `/proc`. The domain the scopes alone create governs no file, and
  nor does one whose only grants are of `FsAccess::RESOLVE_UNIX`.
- **Vsock.** Vsock reaches a virtual machine's host, and the host's own services
  where it runs vsock loopback. [Under WSL2](host-requirements.md#under-wsl2) it
  starts Windows programs. No Landlock right or scope governs it, so [the network
  filter](how-the-sandbox-is-built.md#the-network-filter) refuses it, unless
  [`allow_vsock(true)`] or `--allow-vsock` allows it. The filter refuses io_uring
  and a 32-bit glibc program's sockets with it.
- **SysV IPC and POSIX message queues.** A restriction creates no IPC
  namespace, so the command shares the host's. It can attach to, read, write
  and remove every SysV shared memory segment, message queue and semaphore set
  whose permissions admit the calling user. It does so through `shmget`,
  `msgget`, `semget` and the calls beside them, and no Landlock right or scope
  governs them.

  It can open the user's POSIX message queues with `mq_open` as well, unless its
  Landlock domain governs files. A grant of reading, writing or executing
  refuses that open, since a queue lies beneath no path a grant can name. A
  seccomp policy that refuses the calls closes both, as [the recipe
  below](#refusing-sysv-ipc-and-posix-message-queues) does.

On a kernel with Landlock ABI 6 (Linux 6.12) or later, a restriction closes
signals, other processes' limits and scheduling, abstract sockets, and other
processes' memory and environment. Other processes' files in `/proc` it closes
only under a grant of reading, writing or executing, with none of writing
beneath `/proc`. Its default [`landlock_scope`] confines signals and
abstract-socket connections to the processes the command started,
and the signal scope brings the process filter with it. The scopes also give
every restriction a Landlock domain, and any domain refuses ptrace access to the
processes outside it. Name fewer scopes only for a command that needs that
reach. From ABI 9 it closes pathname sockets as well, through the unix-socket
restriction it applies by default.

SysV IPC stays open on every kernel, and no Landlock right or scope reaches it.
POSIX message queues stay open too, wherever no grant of reading, writing or
executing governs files.

On a kernel below ABI 6 the default scopes are dropped, and signals, other
processes' limits and scheduling, and abstract sockets stay open; below ABI 9
the default unix-socket restriction is dropped, and pathname sockets stay open.
The curated seccomp policy still denies `ptrace` and `process_vm_readv` there.

From ABI 2 (Linux 5.19) such a restriction still gets a Landlock domain, one
that refuses no file, rename or link. Other processes' memory and environment
therefore stay closed. Under that domain, as under a filesystem grant, the
kernel refuses the command any change to its mount tree. A restriction that
turns the scopes or the unix-socket restriction off gets no such domain. A
command that builds a sandbox of its own therefore still runs under one.

Scopes and a unix-socket restriction that a restriction names itself are refused
there instead, with [`ConfigError::LandlockScopeUnenforceable`] and
`ConfigError::LandlockResolveUnixUnenforceable`, since nothing else bounds those
reaches. A default sandbox closes signals, abstract sockets, the pathname
sockets the caller does not bind in, and other processes' memory and environment
through its PID, network and mount namespaces. Its IPC namespace closes SysV IPC
and POSIX message queues.

A reachable service manager is unconfined execution. The user's service
manager and the session bus listen on unix sockets: pathname ones under
`/run/user`, and on some hosts an abstract one. A command that reaches either
can ask it to start any command, as `systemd-run --user` does, and that command
runs as the calling user outside the restriction, held to none of its Landlock
rules, its seccomp filter, or its cgroup. A root caller's command reaches the
system's service manager the same way. Wherever pathname sockets stay
reachable, below Landlock ABI 9 or with the unix-socket restriction turned off,
or abstract ones without the abstract-socket scope, a restriction confines a
command only as far as the command does not ask.

The caller's terminal is not among them, because it is not a namespace question:
a controlling terminal is reached through the session, so a cage and a
restriction answer it identically, by the rule described in
[The dispositions and the caller's
terminal](streaming.md#the-dispositions-and-the-callers-terminal). A command that
inherits the caller's standard input shares the caller's terminal deliberately;
one that does not runs in a session of its own and cannot reach it at all.
Independently of the session, the curated seccomp policy denies `ioctl` for the
`TIOCSTI` and `TIOCLINUX` requests, the two that write to a terminal's input
queue.

Every launch of a sandbox or a restriction gives the command a fresh session
keyring in place of the one it inherited. The command therefore does not possess
the keys the caller's login session holds. Where the kernel refuses the launch
that keyring, the launch refuses the command every key syscall instead. A
restriction leaves more of the user's keys in reach than a sandbox does, though.
The user keyring, the user session keyring, and the persistent keyring belong to
the user rather than to the session. A restricted command runs as that user, so
it can link them into its own keyring and read every key they hold. That
includes a Kerberos ticket cache kept in the persistent keyring. The curated
seccomp policy denies `keyctl`, which closes this. See [The session
keyring](how-the-sandbox-is-built.md#the-session-keyring).

### Refusing SysV IPC and POSIX message queues

The curated policy leaves SysV IPC and POSIX message queues alone, since a
sandbox's IPC namespace makes them its own. A restriction whose command needs
neither refuses them by listing their calls beside the roster. A name the
host's architecture lacks resolves to no number and is left out, so the one
list serves every architecture. On 32-bit x86, SysV IPC goes through one call,
`ipc`, and 32-bit platforms add `_time64` forms of the timed calls.

```rust,no_run
# use ferroday_cage::{FsAccess, Restriction, SeccompPolicy, SeccompRules};
# fn main() -> ferroday_cage::Result<()> {
const IPC: [&str; 22] = [
    "ipc", "shmget", "shmat", "shmdt", "shmctl", "msgget", "msgsnd", "msgrcv",
    "msgctl", "semget", "semop", "semtimedop", "semtimedop_time64", "semctl",
    "mq_open", "mq_unlink", "mq_timedsend", "mq_timedsend_time64",
    "mq_timedreceive", "mq_timedreceive_time64", "mq_notify", "mq_getsetattr",
];
let rules = IPC
    .into_iter()
    .filter_map(SeccompRules::syscall)
    .fold(SeccompRules::curated(), |rules, call| rules.rule(call, []));
let status = Restriction::builder()
    .command("/usr/bin/sort")
    .args(["/work/input"])
    .landlock_fs(FsAccess::READ | FsAccess::EXECUTE, "/usr")
    .landlock_fs(FsAccess::READ | FsAccess::WRITE, "/work")
    .seccomp(SeccompPolicy::Rules(rules))
    .build()?
    .run()?;
# let _ = status;
# Ok(())
# }
```

On the command line, `--seccomp curated --seccomp-deny` with the names this
host has does the same.

## Falling back from a cage

A cage launch on a host without user namespaces fails with
[`Error::UsernsUnavailable`], naming the blocking configuration when the
probe identifies it. A program that wants to degrade catches that error and
runs its restriction:

```rust,no_run
# use ferroday_cage::{Cage, Error, FsAccess, Restriction};
# fn main() -> ferroday_cage::Result<()> {
# let cage = Cage::builder().rootfs("/srv/rootfs").command("/usr/bin/job").build()?;
let status = match cage.run() {
    Err(Error::UsernsUnavailable { .. }) => {
        // The degraded path: host paths, weaker guarantees.
        Restriction::builder()
            .command("/usr/bin/job")
            .landlock_fs(FsAccess::READ | FsAccess::EXECUTE, "/usr")
            .landlock_fs(FsAccess::READ | FsAccess::WRITE, "/var/lib/job")
            .seccomp(ferroday_cage::SeccompPolicy::Rules(
                ferroday_cage::SeccompRules::curated(),
            ))
            .build()?
            .run()?
    }
    outcome => outcome?,
};
# let _ = status;
# Ok(())
# }
```

The fallback is a second, deliberate configuration, not a translation of the
cage's. A cage describes a private mounted view; a restriction describes the
host. The paths differ, the trust model differs, and the decision to accept
the weaker boundary belongs to the caller, which is why the library never
degrades automatically.

## Process model

A restriction launch takes the same shape as a cage without a PID namespace:
a supervisor process watches the command from outside, and the same caveats
apply. Descendants of the command can outlive it. A kill reaches only the
command process itself, unless the restriction has a [cgroup](#cgroups) of its
own, through which it ends every process of the tree. When output is captured,
a surviving descendant that holds the streams keeps an unbounded wait blocked —
prefer a deadline wait for commands that may leave children behind. The
Landlock ruleset, the seccomp filter, and no-new-privileges are all inherited
by every process the command starts, so the confinement itself does extend to
descendants.

## Cgroups

[`cgroup_parent`] places each launch in a cgroup of its own beneath a
delegated cgroup v2 directory, [`cgroup_limit`] holds the command's whole
process tree to a limit on its memory, its processes, or its processor time,
and [`cgroup_required`] says whether a limit with no parent is refused or runs
without its limits. They behave as they do for a cage, as [Limits on the whole
tree](hardening.md#limits-on-the-whole-tree) describes: the launch stage joins
the cgroup before the command starts, [`ResourceUsage`] reports what the whole
tree used, and [`Running::kill`] ends every process of the tree through the
cgroup's `cgroup.kill`, descendants that left the command's process tree
included.

An [`rlimit`] bounds each process alone, so a command can stay under it and
still use as much as it likes by starting more processes. A cgroup's limits
bound the tree together, which is the bound a restriction otherwise lacks.

A cage keeps its command away from the cgroup's files with a cgroup namespace
of its own. A restriction's command shares the host's, and runs as the calling
user, and the kernel gives a cgroup's files to the user that created it. Left
to itself, the command could lift its limits by writing the files that hold
them, or leave the tree by writing its process id to the parent's
`cgroup.procs`. It could also start a process in another cgroup with `clone3`
and `CLONE_INTO_CGROUP`, which names the cgroup by a descriptor that may be
opened with `O_PATH`, an open Landlock does not check, or ask the user's service
manager to start one, as `systemd-run --user --scope` does. A restriction with a
cgroup parent or a limit therefore builds only where its confinement closes
each of these reaches:

- Its Landlock domain governs file writes, as any grant of reading, writing or
  executing has it do. No grant carrying write access reaches the cgroup v2
  hierarchy's files.

  Landlock binds a rule to the inode its path opens. It allows an access
  wherever a directory on a file's own walk to the root carries one. So a grant
  is judged by device and inode.

  A grant reaches the hierarchy where it opens a file or directory of it, or a
  mount of it in the caller's mount table. It also reaches it where it opens a
  directory above such a mount, or the directory one covers, by whatever name.
  A bind of `/` or of `/sys` without its submounts names the same directories.
  A grant there is refused as a grant on `/` is. A grant is judged at the path
  the build resolved it to, which is the path every launch grants.
- Its seccomp policy lets no call of `clone3` run: it answers it with an
  errno, or kills the thread or the process that makes it. The curated policy
  answers it with `ENOSYS`, which the C library reads as a kernel without
  `clone3`, falling back to `clone`. No other answer lets a program use it:
  glibc 2.34 and later starts threads and `posix_spawn` children through
  `clone3`, so under another errno a program that does either fails to, and
  under a kill it ends. A precompiled program is not read, so it does not
  count.
- Its Landlock domain keeps it from every unix socket a process outside it
  created, so no service manager is in reach: the unix-socket restriction is in
  force, which takes Landlock ABI 9, no grant carries `FsAccess::RESOLVE_UNIX`,
  and the abstract-socket scope is in force. Both are a restriction's defaults.

Otherwise the build fails with [`ConfigError::RestrictionCgroupReachable`], and
a [`CgroupReach`] naming the reach left open. Limits that are not required are
refused the same way, since what is refused is a cgroup the command could
escape rather than a missing parent. On the command line, a restriction that
meets all three:

```console
$ fcage --restrict \
    --landlock-ro /usr --landlock-ro /lib --landlock-ro /etc \
    --landlock-rw /work \
    --seccomp curated \
    --cgroup-parent "$parent" --cgroup pids-max=64 --cgroup memory-max=536870912 \
    -- /usr/bin/sort /work/input
```

## Host support

Landlock enforcement follows the running kernel's ABI, best-effort downward,
exactly as in the hardening layer. A kernel with no Landlock LSM refuses a
restriction with any Landlock grant at build, with
[`ConfigError::RestrictionLandlockUnenforceable`]. A kernel below ABI 4 refuses
one with a network grant the same way. A seccomp-only restriction runs on
either, without the default scopes a kernel below ABI 6 cannot enforce, and
without the default unix-socket restriction a kernel below ABI 9 cannot. One
that names its scopes is refused there instead, with
[`ConfigError::LandlockScopeUnenforceable`]. A restriction with a cgroup needs
the unix-socket restriction, and so ABI 9. A restriction installs the network
filter, which a host that cannot install a seccomp filter fails at launch. One
that allows vsock and has no network grant installs none.

[`host::landlock_abi`] reports the kernel's Landlock ABI,
[`host::landlock_enforces_scope`] and its siblings whether the kernel enforces a
scope or a right, and [`host::seccomp_available`] whether this process can
install a seccomp filter.

## On the command line

`--restrict` selects the restriction instead of the sandbox. The hardening
grant flags apply with host paths, and the flags that configure namespace
facilities are rejected:

```console
$ fcage --restrict \
    --landlock-ro /usr --landlock-ro /lib --landlock-fs r /etc \
    --landlock-fs rw /work \
    --seccomp curated \
    -- /usr/bin/sort /work/input
```

`--landlock-ro` grants reading and executing beneath a path and `--landlock-rw`
writing too. `--landlock-fs` grants what its letters name: `r`, `w`, `x`, and `u`
for a unix socket's connections.

`--landlock-scope` replaces the default scopes, and an empty list turns them
off. Scopes named this way are refused on a kernel that cannot enforce them.
The unix-socket restriction is on by default where the kernel enforces it,
`--no-landlock-resolve-unix` turns it off, and `--landlock-resolve-unix` and
`--landlock-unix PATH` restrict pathname sockets as they do for a sandbox. The flags that shape the command's process, its
environment, standard streams, terminal, timeout, resource limits, and cgroup,
behave as they do for a sandbox, and `fcage --help` lists every flag
`--restrict` takes. Resource limits matter more here than in a cage: without
namespaces, the [`rlimit`]s and a cgroup's limits are the only things bounding
what the command consumes. The `processes` limit counts every process of the
calling user's on the host, the caller's own among them, and holds nothing for
a root caller, whose build refuses one.

Under [the AppArmor profile it ships](apparmor-profile.md#commands), `fcage`
runs a restriction only with a Landlock domain. A restriction at its defaults has
one from Landlock ABI 2. A grant gives one too, and so does a scope or the
unix-socket restriction. The domain keeps the command from the
user's other `fcage` processes, which hold the profile's grant. A restriction
that turns those defaults off needs a grant there.

[`Restriction`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Restriction.html
[`landlock_fs`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.RestrictionBuilder.html#method.landlock_fs
[`allow_vsock(true)`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.RestrictionBuilder.html#method.allow_vsock
[`landlock_net`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.RestrictionBuilder.html#method.landlock_net
[`ConfigError::LandlockGrantOwnProcess`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.ConfigError.html
[`ConfigError::RestrictionLandlockUnenforceable`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.ConfigError.html
[`ConfigError::LandlockScopeUnenforceable`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.ConfigError.html
[`landlock_scope`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.RestrictionBuilder.html#method.landlock_scope
[`landlock_resolve_unix`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.RestrictionBuilder.html#method.landlock_resolve_unix
[`seccomp`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.RestrictionBuilder.html#method.seccomp
[`current_dir`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.RestrictionBuilder.html#method.current_dir
[`stdin`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.RestrictionBuilder.html#method.stdin
[`stop_with_caller`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.RestrictionBuilder.html#method.stop_with_caller
[`rlimit`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.RestrictionBuilder.html#method.rlimit
[`cgroup_parent`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.RestrictionBuilder.html#method.cgroup_parent
[`cgroup_limit`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.RestrictionBuilder.html#method.cgroup_limit
[`cgroup_required`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.RestrictionBuilder.html#method.cgroup_required
[`ConfigError::RestrictionCgroupReachable`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.ConfigError.html
[`CgroupReach`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.CgroupReach.html
[`ResourceUsage`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.ResourceUsage.html
[`Running::kill`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Running.html#method.kill
[`Running`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Running.html
[`Error::UsernsUnavailable`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.Error.html
[`host::landlock_abi`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.landlock_abi.html
[`host::landlock_enforces_scope`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.landlock_enforces_scope.html
[`host::seccomp_available`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.seccomp_available.html
