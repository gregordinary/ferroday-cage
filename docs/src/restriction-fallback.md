# The restriction fallback

Some hosts can't run a sandbox at all, because unprivileged user namespaces are
turned off and everything else in the sandbox depends on them. For those hosts,
the library has a fallback called a *restriction*. It runs the command directly
on the host, limited by the same Landlock rules and seccomp filters that the
hardening feature provides. The no-new-privileges flag is always on.

A restriction is weaker than a sandbox. The command runs as your user on the
host's own filesystem, and it can see the host's network and processes. Landlock
limits which files it can open, and seccomp limits which system calls it can
make. The rest works as it does for a sandbox: the clean environment, the output
streaming and the handle for the running command.

Restrictions are part of the `hardening` feature. The kernel has to support
seccomp, and also Landlock if you use any grants. User namespaces aren't needed.

## Configuring a restriction

[`Restriction`] has a builder much like the one for a sandbox. There's no
private root filesystem, so every path is a path on the host.

As soon as you grant access to any files, the command can only read and execute
what you've granted. That includes the command's own program file, its
interpreter and its libraries. They need read and execute access, as well as the
data the command works on. Landlock doesn't control access to a file's metadata,
as [Hardening](hardening.md#what-this-boundary-does-not-cover) explains.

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

[`landlock_fs`], [`landlock_net`] and [`seccomp`] work as they do for a sandbox.
You need at least one grant to read, write, execute or use a TCP port, or a
seccomp policy that refuses something. Without one, the build fails, so that you
don't end up running a plain process that only looks restricted.

### How grant paths are resolved

The build resolves each path once and follows symbolic links, as the host would.
On a host with a merged `/usr`, a grant on `/lib` therefore covers `/usr/lib`.
If the path doesn't exist, the build fails.

Each launch then uses the path that the build found, without following links. An
earlier run might have replaced part of the path with a link, if it could write
to the directory. In that case the launch fails, so the link can't redirect the
grant. A sandbox is stricter and never follows a link in a grant's path, because
its root filesystem might not be trusted.

`/proc/self` and `/proc/net` belong to whichever process looks them up. Here
that's your program and not the command, so a grant on either one is refused
with [`ConfigError::LandlockGrantOwnProcess`]. If the command needs its own
entry, grant `/proc`. Links in your own entry that lead somewhere else, such as
`/proc/self/fd/3`, work normally.

### Network grants

[`landlock_net`] lets the command bind or connect to a TCP port that you choose.
Once there's a network grant, every bind and connection that you didn't grant is
refused. If you only grant a bind, for example, the command can't make any TCP
connections. A network grant by itself leaves the filesystem open, just as a
file grant leaves the network open.

A network grant only controls TCP. It doesn't affect UDP, raw sockets or other
kinds of socket, such as `AF_UNIX`.

Multipath TCP and SMC sockets don't count as TCP either, but they fall back to
TCP if the other end doesn't support them. To close that gap, a restriction with
a network grant always runs its command under [the network
filter](how-the-sandbox-is-built.md#the-network-filter), as a sandbox does. The
filter refuses to create either kind of socket, or to turn a TCP socket into an
SMC one.

Network grants need Landlock ABI 4, while file grants only need ABI 1. On an
older kernel, an isolated sandbox can go without the network grant because it
still has its network namespace. A restriction doesn't have one, so the build
fails with [`ConfigError::RestrictionLandlockUnenforceable`].

### What the command starts with

The command starts in `/`, or in the directory you set with [`current_dir`]. Its
environment has a default `PATH` plus the variables you add. `HOME` isn't set,
because the command runs as your real user, and `/root` would be wrong. Set
`HOME` yourself if the command needs it.

These all work as they do for a sandbox:

- The standard streams, including the [`stdin`] setting
- Streaming output to an observer
- Giving the command [a terminal of its own](terminal.md)
- The [`Running`] handle, with its methods to wait, set a deadline, terminate
  and kill
- [`stop_with_caller`]

The command has no capabilities. The no-new-privileges flag also stops it from
getting any by running a set-user-ID program or one with file capabilities. This
matters if your program runs as root, because the command would otherwise get
all of root's capabilities.

## What a restriction leaves open

The command is an ordinary process on the host, with no namespaces around it.
This table shows what it can still get at, and what closes each gap:

| What the command can use | Closed by default from | Otherwise closed by |
| --- | --- | --- |
| [Signals to your other processes](#signals-and-other-processes) | Landlock ABI 6 | |
| [Their limits and scheduling](#signals-and-other-processes) | Landlock ABI 6 | |
| [Their memory and environment](#signals-and-other-processes) | Landlock ABI 2 | Any Landlock grant. The curated seccomp policy refuses `ptrace` and `process_vm_readv`, but not reading `/proc/<pid>/environ` |
| [Their files in `/proc`](#files-in-proc) | | A grant to read, write or execute, with no write access to `/proc` |
| [Abstract unix sockets](#unix-sockets) | Landlock ABI 6 | |
| [Unix sockets at a path](#unix-sockets) | Landlock ABI 9 | |
| [Vsock](#vsock) | Every kernel | |
| [SysV IPC](#sysv-ipc-and-message-queues) | | A seccomp policy that refuses its calls |
| [POSIX message queues](#sysv-ipc-and-message-queues) | | A seccomp policy that refuses its calls. A grant to read, write or execute stops the command from opening them, but not from deleting them |
| [Your keyrings](#your-keyrings) | | The curated seccomp policy |
| [Your terminal, by its path](#your-terminal) | | A grant to read, write or execute, with no access to `/dev/pts` |

`fcage --host-report` shows the kernel's Landlock ABI. ABI 6 came with Linux
6.12.

By default, a restriction turns on both Landlock scopes and the unix-socket
restriction. If the kernel is too old for one of these defaults, the restriction
runs without it. If you ask for one yourself and the kernel can't enforce it,
the build fails with [`ConfigError::LandlockScopeUnenforceable`] or
`ConfigError::LandlockResolveUnixUnenforceable`. Only turn a default off if the
command needs what it blocks.

A default sandbox closes nearly all of this. The main exception is a unix socket
under a path that you bind into it.

### Service managers

**A command that can connect to a service manager can escape the restriction.**
This is possible below Landlock ABI 9. It's also possible on a newer kernel if
you turn off the unix-socket restriction or the abstract-socket scope. A grant
of `FsAccess::RESOLVE_UNIX` on a directory with one of these sockets, such as
`/run/user`, allows it too.

Your user's service manager and the session bus listen on unix sockets under
`/run/user`, and on some hosts on an abstract socket. The command can ask either
one to run any program, as `systemd-run --user` does. That program then runs as
you, without the Landlock rules, the seccomp filter or the cgroup. If your
program runs as root, the command can use the system's service manager in the
same way.

### Signals and other processes

The command shares the host's process IDs and runs as your user. Without the
Landlock signal scope, it can send signals to all of your other processes.

It can also change their resource limits, scheduling and I/O priority, with
calls such as `prlimit64`, `setpriority` and `ioprio_set`. Lowering a process's
`RLIMIT_CPU` kills it, for example. Landlock has no rule for these calls. So if
the signal scope is on, the launch also installs [the process
filter](how-the-sandbox-is-built.md#the-process-filter).

The filter only allows them when a process refers to itself with an ID of 0.
Calls that name a thread, such as `pthread_setaffinity_np`, fail. If the command
needs those, turn the signal scope off.

Any Landlock domain stops the command from tracing processes outside it with
`ptrace`, or reading their `/proc/<pid>/environ`. From ABI 2 (Linux 5.19), a
restriction at its defaults always has a domain, even if the kernel is too old
for the scopes. In that case the domain doesn't restrict any files, renames or
links.

### Files in `/proc`

Some files in `/proc/<pid>` can be written by any process of the same user. The
command can use them on all of your processes. For example, it can raise a
process's `oom_score_adj`, so that the kernel kills it first when memory runs
out. It can write `autogroup` to reduce its share of the processor. `oom_adj`,
`coredump_filter` and `clear_refs` are writable too.

No Landlock scope and no filter covers these. A grant to read, write or execute
does, because the command can then only write where you allow it. Don't grant
write access to `/`, to `/proc` or to anything under it. A grant of only
`FsAccess::RESOLVE_UNIX` doesn't help, because it doesn't restrict file writes.

### Unix sockets

An abstract socket has a name but no file. The session bus and the X server can
have one, for example. The command shares the host's network namespace, so
without the abstract-socket scope it can connect to them. Network grants don't
help, because they only cover TCP, and a seccomp filter can't read a socket's
address.

Other unix sockets have a path. The command can connect to any that it can name.
An SSH agent, a container runtime and the session bus all have one. Landlock's
file grants don't cover connecting to a socket.

From Landlock ABI 9, the unix-socket restriction, [`landlock_resolve_unix`],
does. The command can then only connect to sockets that it created itself, and
to those under a path where you granted `FsAccess::RESOLVE_UNIX`.

While this restriction or any file grant applies, the kernel won't let the
command change its mounts. The domain that an older kernel gets has the same
effect. If the command needs to build a sandbox of its own, turn the unix-socket
restriction off and don't use file grants.

### Vsock

Vsock connects a virtual machine to its host, and it can also connect to
services on the same machine through vsock loopback. [Under
WSL2](host-requirements.md#under-wsl2), it can start Windows programs. Landlock
has no rule for it.

[The network filter](how-the-sandbox-is-built.md#the-network-filter) refuses
vsock, along with io_uring and nearly all sockets of 32-bit glibc programs. To
allow vsock, use [`allow_vsock(true)`] or `--allow-vsock`. This also allows the
other two, unless the restriction has a network grant.

### SysV IPC and message queues

A restriction has no IPC namespace, so the command shares the host's. It can
read, write and remove any SysV shared memory segment, message queue or
semaphore set that your user has access to. Landlock can't restrict this on any
kernel.

It can also open your user's POSIX message queues with `mq_open`. If you've
granted read, write or execute access to anything, that's refused, because a
queue isn't under any path that a grant can cover. The command can still delete
a queue with `mq_unlink`.

A seccomp policy can refuse both, as [the example
below](#refusing-sysv-ipc-and-posix-message-queues) shows.

### Your keyrings

Every launch gives the command a new session keyring. If the kernel refuses
that, the launch blocks every keyring call instead. So the command doesn't have
the keys from your login session.

A restriction still leaves more within the command's grasp than a sandbox does.
The user keyring, the user session keyring and the persistent keyring belong to
your user, not to the session. The command runs as your user, so it can link
them into its own keyring and read the keys in them. That can include a Kerberos
ticket. The curated seccomp policy closes this by refusing `keyctl`. See [The
session keyring](how-the-sandbox-is-built.md#the-session-keyring).

### Your terminal

A restriction treats your terminal exactly as a sandbox does. If the command
inherits your standard input, it shares your terminal. If it doesn't, it runs in
a session of its own, and `/dev/tty` doesn't open. It can still open your
terminal by its path in `/dev/pts`. To prevent that, use file grants that don't
include `/dev/pts`. [The dispositions and the caller's
terminal](streaming.md#the-dispositions-and-the-callers-terminal) has the
details.

The curated seccomp policy also refuses the `TIOCSTI` and `TIOCLINUX` requests
of `ioctl`, which can put input into a terminal.

### Refusing SysV IPC and POSIX message queues

The curated policy doesn't refuse SysV IPC or POSIX message queues, because a
sandbox has its own. If a restricted command doesn't need them, add their system
calls to the policy. The list below works on every architecture that seccomp
rules support, because names that don't exist on the host are left out.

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

On the command line, use `--seccomp curated` and list the names that exist on
your host with `--seccomp-deny`.

## Falling back from a sandbox

If a host doesn't have user namespaces, launching a sandbox fails with
[`Error::UsernsUnavailable`]. The error says which setting is responsible, if
the library can tell. To fall back, catch that error and run a restriction:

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

The library never falls back by itself. The restriction needs its own settings,
because its paths are the host's and not the sandbox's. It's also up to you
whether the weaker protection is acceptable.

## Process model

A restriction runs like a sandbox without a PID namespace. A supervisor process
watches the command from outside, and the same limits apply:

- Processes that the command starts can outlive it.
- A kill only ends the command itself, unless the restriction has a
  [cgroup](#cgroups). With one, the kill ends every process in the tree.
- If you capture output, a process left behind can keep the streams open, and a
  wait without a deadline then blocks. Use a deadline if the command might leave
  processes running.

Every process that the command starts has the same Landlock rules, seccomp
filter and no-new-privileges flag.

## Cgroups

An [`rlimit`] applies to each process separately, so a command can get around it
by starting more processes. A cgroup limits all of them together.

[`cgroup_parent`] gives each launch a cgroup of its own, inside a cgroup v2
directory that your user is allowed to manage. [`cgroup_limit`] limits the
memory, the number of processes or the processor time of the whole tree.
[`cgroup_required`] decides what happens if there's a limit but no parent:
either the build fails, or the command runs without the limit.

This works as it does for a sandbox, and [Limits on the whole
tree](hardening.md#limits-on-the-whole-tree) has the details. [`ResourceUsage`]
reports what the whole tree used, and [`Running::kill`] ends every process in
it.

### What a restriction with a cgroup needs

A sandbox hides the cgroup's files from its command. A restriction can't,
because the command shares the host's cgroup namespace and runs as your user,
who owns the files. Left alone, it could:

- Raise its limits by writing to the cgroup's files
- Leave the tree by writing its process ID to the parent's `cgroup.procs`
- Start a process in another cgroup with `clone3` and `CLONE_INTO_CGROUP`, which
  Landlock doesn't check
- Ask your user's service manager to start one, as `systemd-run --user --scope`
  does

So a restriction with a cgroup parent or a limit only builds if its settings
close all of these:

- **Landlock has to restrict file writes, with no write access to the cgroup
  files.** Any grant to read, write or execute does the first part. The next
  section covers the second.
- **The seccomp policy has to stop `clone3`,** by returning an error or by
  killing the thread or process. The curated policy returns `ENOSYS`, and the C
  library then uses `clone` instead. Use that error in your own policy too.
  Since glibc 2.34, starting a thread or calling `posix_spawn` goes through
  `clone3`, and both fail with any other error. A precompiled filter doesn't
  count, because the library doesn't read it.
- **Landlock has to block every unix socket created outside the restriction,**
  so that the command can't ask a service manager for help. Both defaults have
  to stay on: the unix-socket restriction, which needs Landlock ABI 9, and the
  abstract-socket scope. There can't be a grant of `FsAccess::RESOLVE_UNIX`.

If one of them is missing, the build fails with
[`ConfigError::RestrictionCgroupReachable`], and a [`CgroupReach`] says which.
This also applies to limits that aren't required, because the problem is a
cgroup that the command could escape from.

This command meets all three conditions:

```console
$ fcage --restrict \
    --landlock-ro /usr --landlock-ro /lib --landlock-ro /etc \
    --landlock-rw /work \
    --seccomp curated \
    --cgroup-parent "$parent" --cgroup pids-max=64 --cgroup memory-max=536870912 \
    -- /usr/bin/sort /work/input
```

### Grants that reach the cgroup files

Landlock ties a grant to the directory itself and not to its name. So the build
checks each write grant by device and inode, at the path it resolved to. It
refuses a grant if that path is:

- A file or directory in the cgroup v2 filesystem, or a place where that
  filesystem is mounted
- A directory above one of those mounts, such as `/` or `/sys`
- The directory that one of those mounts covers

Using another name for the same directory doesn't help. A bind mount of `/` or
`/sys` at another path is refused as well, even if it was made without the
mounts beneath it.

## Host support

A restriction uses the Landlock features that the running kernel has. If
something you asked for is missing, the build fails:

| The restriction has | It needs | Otherwise |
| --- | --- | --- |
| Any Landlock grant | Landlock | [`ConfigError::RestrictionLandlockUnenforceable`] |
| A network grant | Landlock ABI 4 | [`ConfigError::RestrictionLandlockUnenforceable`] |
| Scopes that you set | Landlock ABI 6 | [`ConfigError::LandlockScopeUnenforceable`] |
| The unix-socket restriction, set by you | Landlock ABI 9 | `ConfigError::LandlockResolveUnixUnenforceable` |
| A cgroup | Landlock ABI 9 | [`ConfigError::RestrictionCgroupReachable`] |

A restriction with only a seccomp policy works without Landlock, and then runs
without the defaults that need it.

A restriction also installs the network filter, unless you allow vsock and have
no network grant. If the host can't install a seccomp filter, the launch fails.

You can check all of this before a launch. [`host::landlock_abi`] returns the
kernel's Landlock ABI. [`host::landlock_enforces_scope`] and the functions next
to it say whether the kernel enforces a scope or a right.
[`host::seccomp_available`] says whether your process can install a filter.

## On the command line

`--restrict` runs a restriction instead of a sandbox. The hardening flags take
host paths, and flags that only make sense with namespaces are refused:

```console
$ fcage --restrict \
    --landlock-ro /usr --landlock-ro /lib --landlock-fs r /etc \
    --landlock-fs rw /work \
    --seccomp curated \
    -- /usr/bin/sort /work/input
```

These flags set the Landlock grants and defaults:

| Flag | What it does |
| --- | --- |
| `--landlock-ro PATH` | Grants reading and executing under a path |
| `--landlock-rw PATH` | Grants reading, executing and writing |
| `--landlock-fs LETTERS PATH` | Grants what the letters say: `r`, `w`, `x`, and `u` for connecting to unix sockets |
| `--landlock-bind PORT` | Lets the command listen on a TCP port |
| `--landlock-connect PORT` | Lets the command connect to a TCP port |
| `--landlock-scope LIST` | Replaces the default scopes, as [`landlock_scope`] does. An empty list turns them off |
| `--no-landlock-resolve-unix` | Turns the unix-socket restriction off |
| `--landlock-resolve-unix` | Requires the unix-socket restriction |
| `--landlock-unix PATH` | Lets the command connect to the unix sockets under a path |

The flags for the environment, standard streams, terminal, timeout, resource
limits and cgroup work as they do for a sandbox. `fcage --help` lists every flag
that `--restrict` accepts.

Resource limits matter more here than in a sandbox, because nothing else limits
what the command uses. The `processes` limit counts all of your user's processes
on the host, including your own program. It has no effect on root, so the build
refuses it if your program runs as root.

If you run `fcage` under [the AppArmor profile it ships
with](apparmor-profile.md#commands), it only runs a restriction that has a
Landlock domain. Without one, the command could interfere with your other
`fcage` processes, which are allowed to create user namespaces. From Landlock
ABI 2, the default settings always give it one. If you turn off the scopes or
the unix-socket restriction, add a grant, because there might be no domain left.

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
