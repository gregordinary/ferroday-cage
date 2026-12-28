# How the sandbox is built

This chapter describes what happens after you launch a sandbox and before your
command starts. It also describes what the sandbox looks like from the inside.
You don't need it to use the library. Read it if you want to know exactly what
each part protects, or why a launch failed at a certain step.

The library prepares as much as it can before it forks. It assembles the command
line, and resolves and checks the path of the root filesystem. After the fork,
the setup doesn't allocate memory. It makes its system calls directly, through
the rustix and `syscalls` crates. The only one that goes through the C library
is the `close` for a descriptor that's no longer needed, which is safe there.

Your program does the whole setup itself. The one exception is a range identity
map, with the `subid` feature. For that, your program runs the shadow suite's
helpers, outside the sandbox.

The setup uses a short chain of processes: the launch stage, the sandbox's init,
and the command. This is because a process that creates a PID namespace isn't in
it. Only the next process that it forks is. [The process
model](process-model.md) describes these processes and how long each one lives.

## The setup sequence

Without a PID namespace, there's no init. The launch stage then forks the
command's process at step 7, and that process does the remaining steps. The
launch stage stays outside the sandbox as its supervisor.

These are the steps for a default sandbox, which has a PID namespace:

1. **[Reset the signals](#signals).** Every signal goes back to its default
   behavior.
2. **Join the cgroup,** if the launch has one from `cgroup_parent`. Your program
   has already created it and set its limits. The launch stage moves itself into
   the inner cgroup before any namespace exists. Every later process is then
   held to the limits, and the sandbox's cgroup namespace starts below them. See
   [Limits on the whole tree](hardening.md#limits-on-the-whole-tree).
3. **[Create the namespaces](#the-namespaces),** with a single `unshare` call.
4. **[Close the inherited descriptors](#descriptors).**
5. **Replace the session keyring** with a new, empty one. See [The session
   keyring](#the-session-keyring).
6. **[Write the identity map](#the-identity-map).**
7. **Fork the init.** The launch stage opens a pidfd for it and passes that to
   your program. `kill` uses the pidfd, so it can't hit another process that got
   the same process ID later. The init does the remaining steps, inside the new
   namespaces.
8. **[Leave your program's process group](#the-process-group).**
9. **Set the hostname,** if you configured one. Otherwise, the sandbox has the
   host's name. Either way, a change inside the sandbox doesn't affect the host.
10. **Bring up loopback.** An isolated network namespace only has a loopback
    interface, and it starts turned off. To give the sandbox access to other
    networks, attach a [userspace network stack](userspace-networking.md).
11. **Make mounts private,** so that nothing done here shows up on the host.
    `pivot_root` needs this too.
12. **[Mount the root filesystem](#mounting-the-root).**
13. **[Make the other mounts](#making-the-mounts)** in order: `/proc`, `/dev`,
    `/tmp`, your own, and then `resolv.conf`.
14. **Pivot.** `pivot_root` makes the new root the sandbox's `/`. The init then
    detaches the old root, and the host's filesystem can't be accessed anymore.
15. **[Fork and execute the command](#starting-the-command).**

### Signals

If your program ignores a signal, the command would normally ignore it too. And
a signal handler from your program must never run in these processes. So all
signals are blocked during the first fork, and then reset.

The launch stage keeps them blocked until it starts supervising. In a sandbox
with no PID namespace, or in a restriction, it then ignores every signal except
`SIGCHLD`. The init only blocks `SIGCHLD`, which it reads from a descriptor.

The command's process keeps every signal blocked until its identity maps are
written. It then marks itself as not dumpable, and unblocks the signals before
it executes the command. A signal that arrives in between can therefore never
write your program's memory to a core dump.

### The namespaces

The launch stage creates user, mount, UTS, IPC and cgroup namespaces. It also
creates a PID namespace, unless the sandbox shares your program's, and a network
namespace, unless it uses the host's network.

The process has every capability in the new user namespace, and that namespace
owns all the others. This is what lets an unprivileged process make mounts, set
a hostname and bring up a network interface.

### Descriptors

The launch closes every descriptor that it inherited, except its own channels
and the standard streams. The command then starts with only its streams, and the
supervisor doesn't keep any of your program's files open while the sandbox runs.

If one of your program's standard streams is closed, the launch puts a
placeholder there first. Otherwise, a descriptor that the setup opens could get
that number, and connecting the command's streams would replace it.

### The identity map

By default, the launch stage writes the map itself. It writes `deny` to
`/proc/self/setgroups`, then one line for the group and one for the user. These
map your program's effective user and group to root. The kernel only lets an
unprivileged process write its own group map after `setgroups` is denied.

A process can't write a [range map](identity-maps.md) for itself. For one of
those, the launch stage waits while your program writes the map, or a helper
that it starts, and `setgroups` stays allowed. In both cases, the map is
complete before anything else is forked.

### The process group

What happens here depends on the command's standard input:

- **If the command doesn't inherit your program's standard input,** or has a
  terminal of its own, the sandbox starts a new session with `setsid`.
- **If it does inherit it,** the sandbox stays in your program's session but has
  its own process group. A signal that the sandbox sends to its own group then
  doesn't affect your program. Without a PID namespace, the command stays in
  your program's process group too.

If your user is running the command interactively, the init also makes its group
the terminal's foreground group. That's when standard input and output are both
your program's controlling terminal, and your program is in the foreground. Your
program takes the terminal back after it collects the result. See [Signals and
the caller](process-model.md#signals-and-the-caller).

### Mounting the root

`pivot_root` needs the new root to be a mount point. A plain root filesystem is
bind-mounted onto itself, and an overlay root is mounted over its base. An
[empty root](#an-empty-root) is a new tmpfs.

The build resolves the path and checks it. The launch then opens the resolved
path inside the new namespace, and refuses a symbolic link in any part of it.
There were none when it was checked, so somebody must have added one since. The
mount is made on the open directory, and every later step uses a descriptor of
that mount. The path is never resolved again.

The launch can't open the path before it creates the mount namespace, because
the kernel only makes binds from the current one.

The other layers of an overlay are opened in the same way, and the kernel gets
descriptors instead of paths. From Linux 6.13, that uses `fsconfig`. Before
that, the mount options contain the descriptors' paths in `/proc/self/fd`.

### Making the mounts

The sources of your binds are host paths. The build resolves them, and the
launch opens them in the same way as the root, while the host's filesystem is
still mounted.

Mount targets are resolved inside the new root with `openat2`. A symbolic link
in the root can't lead a mount to the host, even if it's absolute. If the target
is under an earlier mount, it's looked up [from that
mount](#where-a-mount-target-leads).

Most mounts are created detached and then attached with `move_mount`, so nobody
can see one that's half set up. The new `/proc`, tmpfs and `devpts` mounts are
created with `fsopen` and `fsmount`, and a bind is a copy of its source. A raw
mount uses `mount(2)` with the values you gave.

If a mount target is missing, the launch creates it. A directory stays
afterwards, and a file doesn't. See [What a launch leaves in the
root](#what-a-launch-leaves-in-the-root).

A read-only bind is made read-only while it's still detached, along with every
mount under it. This uses `mount_setattr`, which needs Linux 5.12. The
restriction becomes permanent at step 15, as [A read-only bind is a
boundary](#a-read-only-bind-is-a-boundary) explains.

Before Linux 5.12, the bind is attached first and then made read-only, so it's
writable for a moment. Mounts under it keep their own flags. The launch decides
this from the kernel's version. If a newer kernel returns `ENOSYS`, that comes
from a seccomp policy, and the launch fails at `SetupStep::RemountReadOnly`.

After all the mounts are made, an empty root becomes read-only. So does any
other root if you asked for [a read-only root](#a-read-only-root).

### Starting the command

The init changes to the working directory. If the sandbox got its own process
group at step 8, the init then waits until the launch stage has exited. It then
forks the command's process, which has process ID 2. That process does the
following:

1. Connect the standard streams.
2. Set the [resource limits](hardening.md#resource-limits), except the one on
   open files. That one waits until the launch has opened its own.
3. Enter [a nested user namespace](#the-nested-user-namespace).
4. Install [the network filter](#the-network-filter), and any others that this
   sandbox needs.
5. Apply the [hardening](hardening.md#order-and-interaction), and switch to the
   [run-as identity](identity-maps.md#running-as-a-non-root-identity) if you set
   one.
6. Execute the command, with a path inside the new root.

The command's environment has `PATH`, `HOME` if the command is root inside the
sandbox, and the variables that you set. It has nothing from the host. The init
stays as the supervisor.

## Where a mount target leads

A mount target can go through symbolic links. The setup follows each one the way
the command would. An absolute link starts at the sandbox's root. `..` can lead
out of a mount into the directory above it.

For example, take a tree bound at `/work` where `.env` is a link to
`/work/config/env.local`. If you hide one of them, the other is hidden too. The
same goes for making it read-only or mounting over it. If a target's links lead
to the root itself, the launch fails.

The init keeps a descriptor of each mount that has a later target under it, and
looks up the target from there. The target is then right even if another process
renames a directory above it during the launch.

### Links in `/proc`

The one kind of link that this can't follow is `self` in a procfs, because it
leads to whichever process reads it. The same is true of `thread-self`, `mounts`
and `net`, which go through it. If you hid `/proc/self/mountinfo`, the init
would hide its own, and the command would still see the command's. The setup
can't mount over the command's entry, because it doesn't know that process ID
yet.

So a target that goes through one of these links is refused:

- **The build** refuses it with `ConfigError::MountTargetOwnProcess`, if it can
  tell from the path or from a link that it can read. The `/etc/mtab` that many
  roots have is one, because it's a link to `../proc/mounts`.
- **The launch** refuses it at `SetupStep::FollowMountTargetIntoProc`, if a link
  leads the target into a procfs.

A path with a number, such as `/proc/1/cmdline`, is the same for every process,
so it's allowed.

The build follows the same links to decide which mounts need [the mount
filter](#the-mount-filter). It also uses them to decide what has to exist
already in the host's own root, and which files to remove after the launch. It
goes by the files as they are at that point.

## The nested user namespace

The command doesn't run in the user namespace that the sandbox was built in. It
first enters a second one, with a mount namespace of its own.

The reason is how the kernel protects mounts. When it copies mounts *into* a new
user namespace, it locks their flags. If the command ran in the namespace that
created the mounts, nothing would be locked. As root there, it could make a
read-only mount writable again. In the nested namespace, every mount that it
sees is a locked copy.

The nested namespace has the same user and group IDs as the sandbox, so the
command doesn't notice the difference. The only exception is a [presented
identity](identity-maps.md#presenting-the-caller-as-another-identity). There,
the command sees the ID that you chose instead of 0.

### How its map is written

With the single-identity map, the process writes its own map. With a [range
map](identity-maps.md), the sandbox's init normally writes it, because it has to
be root in the sandbox's namespace.

Both ways write the map through a procfs in the sandbox. The build refuses a
sandbox without one, with `ConfigError::NestedUsernsNeedsProcfs`. The exception
is a range map with `pid_namespace(false)`. The launch stage writes that one
from outside, through the host's procfs. See [Identity maps](identity-maps.md).

The launch checks that the directory really is a procfs. It opens the map files
without leaving that procfs or crossing into another mount, so nothing in the
root filesystem can redirect the write.

### Why it happens at this point

Entering a user namespace resets a process's credentials. The securebits go back
to their defaults, the process gets its capabilities back, and the inheritable
and ambient sets are cleared. Any hardening from before that would be undone, so
the hardening comes afterwards.

The resource limits aren't affected, so they're set before it. A [network
stack](userspace-networking.md) is also attached before it, to the sandbox's own
namespaces.

### What the command gives up

The command is root in a namespace that only owns its own mount namespace. It
has no capabilities over the sandbox's other namespaces:

- **Mounts.** It can't change a locked flag or the access-time setting of a
  mount that it inherited, and can't unmount one to see what's under it. It can
  still make mounts of its own, unless it has [the mount
  filter](#the-mount-filter). Those are private to it.
- **Network.** It can't listen on a TCP port below 1024, open a raw socket or
  send ICMP, so `ping` doesn't work. Ordinary connections, higher ports and the
  [userspace network stack](userspace-networking.md) work as usual.
- **System settings.** It can't change the sandbox's hostname or its network
  interfaces.

### The host requirement

Every running sandbox uses two user namespaces and two mount namespaces. They
count toward the `user.max_*_namespaces` limits of every user namespace above
them.

[`host::userns_blocker`](host-requirements.md) therefore reports a
`user.max_user_namespaces` of `1` as a problem. A higher limit can also be used
up by other namespaces, which only a launch can find out. It then fails with
`Error::NamespaceLimitReached` and lists the limits.

## The network filter

A network namespace doesn't cover every way to communicate, and neither does
Landlock. A seccomp filter closes the gaps. It's installed right after the
command enters its nested user namespace, or at the same point in a restriction.

There are two gaps:

- **Vsock, which ignores network namespaces.** It connects a virtual machine to
  its host, and can also connect to services on the same machine. [Under
  WSL2](host-requirements.md#under-wsl2), it can start Windows programs. The
  filter refuses it whichever network you choose, in a sandbox and in a
  restriction.
- **Sockets that Landlock doesn't see as TCP.** A [Landlock network
  grant](hardening.md#landlock-network-rules) only covers TCP sockets. Multipath
  TCP and SMC sockets aren't TCP sockets, but they fall back to TCP if the other
  end doesn't support them. If you use a grant, the filter refuses both.

Bluetooth and NFC aren't covered by network namespaces either. But the kernel
only allows those sockets in the host's own network namespace, so there's
nothing to refuse in a sandbox with its own.

### What the network filter refuses

"Always" in this table means unless you allow vsock. "With a grant" means that
there's a Landlock network grant. "Either" means that one of the two applies.

| Call | Why it's refused | When | Error |
| --- | --- | --- | --- |
| `socket` with `AF_VSOCK` | Vsock can connect to the host of a virtual machine, or to the host's own services | Always | `EAFNOSUPPORT` |
| `ioctl` with `VHOST_VSOCK_SET_GUEST_CID` or `VHOST_VSOCK_SET_RUNNING` | A process that can open `/dev/vhost-vsock` can act as a virtual machine, and connect to the host's vsock services without a socket. The device does nothing without these two calls | Always | `ENOTTY` |
| `socket` with `AF_SMC` | SMC falls back to TCP | With a grant | `EAFNOSUPPORT` |
| `socket` with `AF_INET` or `AF_INET6`, and `IPPROTO_MPTCP` or `IPPROTO_SMC` | Both fall back to TCP | With a grant | `EPROTONOSUPPORT` |
| `socketpair` with any of these families and protocols | A pair doesn't connect to anything, but creating one loads a kernel module | As for `socket` | As for `socket` |
| `setsockopt` at `SOL_TCP` with `TCP_ULP` | It can turn a TCP socket into an SMC one. The protocol's name is behind a pointer, so the filter can't tell which it is | With a grant | `ENOPROTOOPT` |
| `io_uring_setup` | A ring can create and connect sockets without any system call that a filter could see | Either | `ENOSYS` |
| `socketcall` that creates a socket, on x86 | The family and protocol are behind a pointer. 64-bit code can use this call too, through `int 0x80` | Either | `EAFNOSUPPORT` |
| `socketcall` that sets a socket option, on x86 | The option is behind a pointer | With a grant | `ENOPROTOOPT` |

Kernels from about Linux 5.17 to early 2026 can turn a TCP socket into an SMC
one with `TCP_ULP`. After that, the feature was removed.

Each error is the one that a kernel without the feature would return, so
programs treat it as not available. A program that asks for Multipath TCP, for
example, goes on with plain TCP, which the grant covers.

### What still works

TCP, UDP and every other kind of socket work as usual. A grant only limits TCP.
With one, a program can't use kernel TLS, because that's set up with `TCP_ULP`
too. OpenSSL and GnuTLS do the encryption themselves in that case.

Two kinds of program are affected:

- **32-bit x86 programs that use glibc** can't create any sockets, not even unix
  sockets, because glibc uses `socketcall` for them. Programs that use musl try
  `socket` first, so they work, and so do 64-bit programs. A program that only
  wants a socket for something optional carries on without it. The shadow
  suite's account tools do, for example, so a 32-bit Debian bootstrap can still
  create its system accounts.
- **Programs that need io_uring** can't use it.

If a command needs either, allow vsock and don't use a network grant. The filter
then isn't installed.

A pair of sockets that's made through `socketcall` isn't refused. The filter
can't see the family there, and 32-bit glibc programs need unix socket pairs to
talk to their child processes. A pair doesn't connect to anything else. The one
effect is that asking for one can load a kernel module, if the host has it.

### Allowing vsock

To allow vsock, use [`allow_vsock(true)`], `allow-vsock = true` in a profile, or
`fcage --allow-vsock`. The filter is then only installed if there's a network
grant. A `RestrictedProfile` can't set it.

### Details of the network filter

- **It only compares the low 32 bits** of the values, because that's what the
  kernel uses. Setting the high bits doesn't get around it.
- **It covers every way to make a system call** on the host's architecture. On
  x86, that's the 64-bit, x32 and 32-bit interfaces. A call for any other
  architecture kills the process.
- **Your [seccomp policy](hardening.md#seccomp-syscall-filters) is installed
  after it.** If both refuse a call, the command gets your policy's error.
- **It doesn't need the no-new-privileges flag** in a sandbox, because the
  process has the capability it needs in the nested user namespace. The flag is
  only set if you use hardening, a run-as identity or a presented identity. A
  restriction always sets it before it installs the filter.
- **`Cage::resolved_inputs` lists what it refuses** in `network_filter`.

If a host can't install the filter, the launch fails at
`SetupStep::InstallNetworkFilter`. See [Host
requirements](host-requirements.md).

## The process filter

[Landlock's signal scope](hardening.md#landlock-scopes) stops a command from
sending signals to processes outside its sandbox. But the kernel also lets a
process change the resource limits, scheduling and I/O priority of any other
process with the same user. No Landlock rule covers that, and lowering a
process's `RLIMIT_CPU` ends it just like a signal does.

So if a command has the signal scope and shares a PID namespace with your user's
other processes, it gets a second filter. That's the default in a
[restriction](restriction-fallback.md), and applies to a sandbox with
`pid_namespace(false)` and that scope. With its own PID namespace, the command
can't name another process, so it doesn't need the filter.

| Call | Allowed for | Error otherwise |
| --- | --- | --- |
| `prlimit64`, `sched_setaffinity`, `sched_setscheduler`, `sched_setparam`, `sched_setattr` | A process ID of 0, which is the calling process | `EPERM` |
| `setpriority` | `PRIO_PROCESS` with an ID of 0 | `EPERM` |
| `ioprio_set` | `IOPRIO_WHO_PROCESS` with an ID of 0 | `EPERM` |

`setrlimit`, `getrlimit` and `nice` all use 0, so they work. So do `taskset` and
`ionice` when they start a command.

The filter can't tell the process's own ID, or that of one of its threads, from
any other. A call that uses one is therefore refused. This affects
`pthread_setaffinity_np`, `pthread_setschedparam` and `pthread_setschedprio`. If
a command needs them, turn the signal scope off, which also turns off this
filter.

Like the network filter, it compares the low 32 bits and covers every way to
make a system call. Both `Cage::resolved_inputs` and
`Restriction::resolved_inputs` list what it refuses in `process_filter`. If a
host can't install it, the launch fails at `SetupStep::InstallProcessFilter`.

## The mount filter

A mount protects what's under it, but it depends on its name staying where it
is. The kernel refuses to rename or remove a mount point, but only for processes
in the same mount namespace.

Without this filter, a command could open the directory, enter a new mount
namespace without that mount, and rename the entry. The mount's content would
still be protected, but the name would be free. The command could put its own
`.git` or `.envrc` there, for example, and the host's tools would use it. Or it
could rename a hidden file, and the next sandbox would show it under its new
name.

So if any of your mounts depend on a name, the command gets a filter that keeps
it in its mount namespace. That's the case if the sandbox has any of these:

- A path made [read-only](#a-read-only-bind-is-a-boundary) in place.
- A hidden path in a tree that the command can write to, including a writable
  root.
- Any other mount inside a writable bind, an overlay mounted at a path, or a
  tree from a raw mount.
- [`noexec_writable`](#writable-mounts-that-run-nothing). There, the filter
  stops the command from mounting a filesystem of its own and executing programs
  from it.

Other mounts don't need it:

- **A mount in the root itself**, because [the command can change the root's
  contents](hardening.md#what-this-boundary-does-not-cover) anyway.
- **A mount in a read-only bind, a [read-only root](#a-read-only-root) or the
  host's own root**, because the command can't change names there.
- **A mount in one of the sandbox's own filesystems**, because nothing outside
  reads it.

The build decides this after following [every symbolic
link](#where-a-mount-target-leads) in the target's path. If `/lib` is a link to
`usr/lib`, `/lib/app/key` counts as being inside a bind at `/usr/lib/app`. If a
path can't be followed, the build assumes that it's in a writable tree, as long
as the sandbox has one.

### What the mount filter refuses

| Call | Allowed | Error otherwise |
| --- | --- | --- |
| `mount`, `umount`, `umount2`, `pivot_root`, `move_mount`, `open_tree`, `open_tree_attr`, `fsmount`, `mount_setattr` | Never | `EPERM` |
| `clone` | Without `CLONE_NEWNS` | `EPERM` |
| `unshare` | With flags for other kinds of namespace, and flags that aren't about namespaces | `EPERM` |
| `setns` | With a type that names other kinds of namespace. A type of 0 means any kind, so it's refused | `EPERM` |
| `clone3` | Never | `ENOSYS` |

The filter can't read the flags of `clone3`, because they're in memory. With
`ENOSYS`, the C library uses `clone` instead.

The command can still create every other kind of namespace. A browser's own
sandbox works, because it uses user, PID and network namespaces. One that needs
a mount namespace, like `bwrap`, fails with `EPERM`.

### Turning the mount filter off

If you trust the command with those trees, use [`mount_filter(false)`],
`mount-filter = false` in a profile, or `fcage --no-mount-filter`. The build
refuses this together with `noexec_writable(true)`.

### Details of the mount filter

- **Landlock doesn't replace it.** A process with a Landlock file rule can't
  change mounts, but on some kernels it can create a mount namespace that starts
  out empty. The filter is installed either way.
- **The curated seccomp policy refuses the same calls** and more. If you use it,
  the command gets that policy's errors.
- **It covers every command in the sandbox**, including any [further
  ones](process-model.md#further-commands), and every way to make a system call.
- **It compares the low 32 bits** of the flags of `clone` and the type of
  `setns`, which is all that the kernel reads. For `unshare`, any higher bit is
  refused.
- **`Cage::resolved_inputs` lists what it refuses** in `mount_filter`.

If a host can't install the filter, the launch fails at
`SetupStep::InstallMountFilter`.

## The memfd filter

`memfd_create` makes a file that only exists in memory. It isn't on any of the
sandbox's mounts, so their `noexec` flag doesn't apply to it. A command could
write a program to it and execute that.

If you use [`noexec_writable`](#writable-mounts-that-run-nothing), another
filter closes this gap. It refuses `memfd_create` with `EACCES`, unless the
flags include `MFD_NOEXEC_SEAL`. A file created with that flag can never be made
executable.

The flag is new in Linux 6.3. On an older kernel, using it fails with `EINVAL`,
so the command can't create files in memory at all. On any kernel, programs that
don't use the flag yet find that `memfd_create` fails.

The `vm.memfd_noexec` sysctl can do the same for a whole PID namespace, if it's
set to 2, but only an administrator can set it. With the sysctl, a file that was
created with neither `MFD_EXEC` nor `MFD_NOEXEC_SEAL` is sealed. A filter can't
change a call, so it refuses that one.

Like the others, the filter covers every way to make a system call, and every
command in the sandbox. `Cage::resolved_inputs` lists what it refuses in
`memfd_filter`. If a host can't install it, the launch fails at
`SetupStep::InstallMemfdFilter`.

## The session keyring

The kernel can store keys for your login session, such as Kerberos tickets, keys
for encrypted directories, and secrets from your desktop. A process inherits the
session keyring from its parent, and namespaces don't change that. By default, a
process can read every key that's in its session keyring.

So the launch stage joins a new, empty session keyring before it forks anything.
The command then doesn't have your session's keys. A restriction does the same.

### What's still visible

- **Keys with wider permissions.** By default, only a process that has a key in
  its keyring can read it. But a key's permissions can also let its owner read
  it, and the command runs as that owner. It can read such a key by its serial
  number.
- **Descriptions in `/proc/keys`.** This file lists the keys that you own, if
  their permissions let the owner see them. The command can't read what's in
  them. See [What the sandbox does not hide](#what-the-sandbox-does-not-hide).
- **Your user's other keyrings, in a [restriction](restriction-fallback.md).**
  The user, user-session and persistent keyrings belong to your user and not to
  a session. A sandbox's user namespace has its own, but a restriction doesn't
  have a user namespace. Its command can link yours and read their keys.

The curated seccomp policy refuses `keyctl`, which stops the command from
reading any of these keys.

### The key quota

The new keyring counts toward your user's key quota until the sandbox ends. If
the sandbox has a terminal, that lasts until you drop your end, the `Pty`.

The quota is set by `kernel.keys.maxkeys` and `kernel.keys.maxbytes`, which are
200 keys and 20,000 bytes by default. Your other keys count too. If there's no
room, the launch fails with `Error::KeyQuotaExhausted`, which names both
sysctls. `host::key_quota` tells you how much is left. See [Too many
keys](host-requirements.md#too-many-keys).

### When the join is refused

The kernel refuses the new keyring with `ENOSYS` if it was built without key
support. A seccomp policy around your program can refuse it too. Docker's
default profile refuses every `keyctl` call with `EPERM`. In both cases, the
sandbox still has your session keyring.

A policy could refuse the join but still allow reading keys. So if the join
fails with either error, the launch stage installs a filter before it forks
anything:

| Call | Error |
| --- | --- |
| `add_key` | `ENOSYS` |
| `request_key` | `ENOSYS` |
| `keyctl`, every operation | `ENOSYS` |

A program then sees a kernel with no key support. No process in the sandbox can
read, link, search for or add a key, whatever the outer policy allows. The
filter covers every way to make a system call, as [the network
filter](#the-network-filter) does. A call for another architecture kills the
process.

Two effects remain, because the sandbox still has the keyring:

- `/proc/keys` also lists the keys in it.
- A kernel service that uses keys for a process still finds them. A network
  filesystem can still find the credentials that it logs in with, for example.

Installing the filter doesn't turn on no-new-privileges for a sandbox, because
the launch stage has `CAP_SYS_ADMIN` in its new user namespace. A restriction
always has that flag, and sets it first.

If the filter can't be installed, or the join fails with any other error, the
launch fails at `SetupStep::ReplaceSessionKeyring`. If your [seccomp
policy](hardening.md#seccomp-syscall-filters) refuses the same calls, the
command gets that policy's error. `Cage::resolved_inputs` doesn't list this
filter, because only the launch finds out whether it's needed.

## The mount profile

By default, the library adds three mounts to the root filesystem. You can turn
each one off, but without `/proc`, you usually have to mount a procfs yourself.
[The nested user namespace](#how-its-map-is-written) needs one.

### `/proc`

The sandbox gets a new procfs for its PID namespace, so it only shows the
sandbox's own processes.

With `pid_namespace(false)`, the sandbox uses the host's procfs instead. A new
one would show the same processes. The kernel also often refuses to mount one,
because many hosts have something mounted over part of `/proc`.

In both cases, `/proc/net` and `/proc/sys/net` show the sandbox's network,
because they depend on which process reads them.

### `/dev`

This is a small tmpfs with these entries:

- The host's `null`, `zero`, `full`, `random`, `urandom` and `tty` devices, as
  binds. An unprivileged user can't create device nodes.
- Links for `stdin`, `stdout`, `stderr`, `fd` and `ptmx`.
- A new `devpts` on `/dev/pts`.
- A tmpfs on `/dev/shm`.

The tmpfs is `nosuid`, `nodev` and `noexec`, and it's limited to 1 MiB and 1,024
entries. Because of `nodev`, only the devices that are bound there work.

`tty` is different from the others. Opening it gives a process its own
controlling terminal, so what the command gets depends on the sandbox's session.
See [The dispositions and the caller's
terminal](streaming.md#the-dispositions-and-the-callers-terminal), and [A
terminal of the sandbox's own](terminal.md) for a sandbox with its own terminal.

### `/tmp`

This is a new tmpfs.

By default, `/tmp` and `/dev/shm` can each use up to half of the machine's
memory. To limit them, use `CageBuilder::tmp_size` and `shm_size`, or
`--tmp-size` and `--shm-size`. The size is in bytes. It also limits the number
of entries, to one for every 4 KiB plus 1,024. Writing more fails with `ENOSPC`.

A size only limits that one mount. A cgroup's `memory-max` limits all of the
command's memory, including what it writes to these two.

### Your own mounts

Your mounts come after the library's, in the order you add them. This includes
binds, links and raw mounts, which [Profiles](profiles.md) describes. A later
mount can therefore cover an earlier one on purpose. For example, a raw tmpfs
with binds inside it gives you a directory that belongs only to the sandbox.

A sandbox can have at most 4,096 of your mounts, hidden paths, read-only paths
and links. Each entry [hidden by name](#hiding-files-by-name) counts as one. The
build refuses more, with `ConfigError::TooManyMounts`. If the entries hidden by
name go over the limit, the error is `ConfigError::HideMatchingTooMany`. Each
one is checked against all of those before it, so a long list gets slow.

**Links** are created when their turn comes. On a plain root filesystem, the
link stays there after the sandbox ends. If the same link already exists, it's
left alone. If something else is there, the launch fails.

### Hiding a path

[`hide`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.hide)
makes a path look empty:

- **A directory** is covered with an empty tmpfs. It's read-only to the command,
  but you can put later mounts inside it.
- **A file** is covered with an empty, read-only file.
- **If nothing is there,** nothing is hidden, so you can use the same list on
  different hosts.

If the path is in a directory that you bound, and it existed at the build, it
also has to exist at the launch. Otherwise the launch fails, because the file
was probably renamed and would be visible under its new name.

A host program that replaces the file while the sandbox runs uncovers it. [When
the host replaces a protected file](#when-the-host-replaces-a-protected-file)
explains why, and how to avoid it.

### Making a path read-only

[`read_only`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.read_only)
makes a path in the sandbox read-only, along with every mount under it. Use it
for a path inside a writable bind, such as a project's `.git`.

The path has to exist, because the command could create a missing one itself.
Before Linux 5.12, only the top mount becomes read-only, as with a [read-only
bind](#making-the-mounts).

As with a hidden file, this ends if [the host replaces the
file](#when-the-host-replaces-a-protected-file).

### An overlay at a path

[`overlay_at`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.overlay_at)
mounts an overlay on a directory, with any kind of root. The command sees the
lower layers combined, and its changes go to the upper one. For example, you can
keep a project unchanged while the command writes to it:

```rust,no_run
use ferroday_cage::{Cage, Overlay};

# fn main() -> ferroday_cage::Result<()> {
let tree = "/home/user/project";
let cage = Cage::builder()
    .host_rootfs()
    .overlay_at(
        tree,
        Overlay::new()
            .lower(tree)
            .upper("/home/user/.cache/runs/1/upper"),
    )
    .current_dir(tree)
    .command("/usr/bin/make")
    .build()?;
# let _ = cage;
# Ok(())
# }
```

This also works with the host's own root, which can't be a lower layer of an
overlay root.

The layers have the same rules as those of an overlay root. The build also
refuses two overlays in one sandbox if one would write to a layer of the other.
A bind that you add after the overlay goes inside it.

Don't change the lower layers while a sandbox is using them. The kernel doesn't
define what the overlay shows if you do.

On the command line, `--overlay-tree DIR UPPER` puts an overlay on a directory
at its own path. For another path, several lower layers or a different work
directory, use a `kind = "overlay"` mount in a profile.

### `resolv.conf`

The library's `resolv.conf` comes after your mounts. What it contains depends on
your settings:

- **With
  [`nameservers`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.nameservers),**
  it's a new, read-only file with those servers, whichever network you use.
  [`resolver_wait`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.resolver_wait)
  adds an `options` line, so that the resolver waits longer.
- **With the host's network and no `nameservers`,** the host's file is bound
  read-only onto `/etc/resolv.conf`.
- **Otherwise,** the library doesn't add one.

If you put something at that path yourself, the library doesn't add its own. Any
kind of mount counts, and so does a link. A bind, an overlay or a link at a
directory above it, such as `/etc`, counts too. A tmpfs there doesn't, and the
file is created inside it.

One kind of mount comes even later. If you make that path or a directory above
it read-only, that's done after the file is added, so the file is read-only too.

### Hiding files by name

[`hide_matching`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.hide_matching)
hides everything under a directory whose name matches a pattern. Use it if you
know what the files with your credentials are called, but not where they are:

```rust,no_run
# fn main() -> ferroday_cage::Result<()> {
let tree = "/home/user/project";
let cage = ferroday_cage::Cage::builder()
    .host_rootfs()
    .bind(tree, tree)
    .hide_matching(tree, [".env*", ".npmrc", ".pypirc", ".netrc", "*.pem"])
    .current_dir(tree)
    .command("/usr/bin/make")
    .build()?;
# let _ = cage;
# Ok(())
# }
```

On the command line, use `--hide-matching DIR PATTERN` once for each pattern.
Quote the pattern so that the shell doesn't expand it:

```sh
fcage --host-rootfs --bind "$PWD" "$PWD" --chdir "$PWD" \
    --hide-matching "$PWD" '.env*' --hide-matching "$PWD" '*.pem' -- make
```

In a profile, it's a kind of mount:

```toml
[[mount]]
kind = "hide-matching"
target = "/home/user/project"
names = [".env*", ".npmrc", ".pypirc", ".netrc", "*.pem"]
```

A pattern is compared with a single name, at any depth, by the rules of
`fnmatch(3)`. `*` matches any characters, including a dot at the start. `?`
matches any one byte, and `[a-z]` matches one in a set. Upper and lower case are
different. A `\` inside a set is refused, because not every `fnmatch` reads it
the same way. To put a `-` in a set, write it last, as in `[_-]`.

A directory that matches is hidden completely. For a symbolic link, the file
that it leads to is hidden. A link that leads nowhere, or back to itself, is
skipped.

The build looks for the files, and hides each one. `Cage::resolved_inputs` and
`fcage --print-resolved` list them. These stay visible:

- **Files created after the build**, by the command or by anything else. A
  session's sandbox is only built once, so this applies to all of its commands.
- **The same content under another name**, such as a backup, a hard link, or a
  copy in a repository's history.
- **A file that the host replaces** while the sandbox runs, as [many editors
  do](#when-the-host-replaces-a-protected-file).

A hidden file looks empty to every program. If Git tracks one, it shows up as
modified, and `git commit -a` commits it empty. `.env*` also matches
`.env.example`, for example, so use a narrower pattern if that's a problem.

Add these after your binds, because the search doesn't look into mounts that
come later. If the build can't read a directory, it can't tell what's in it, so
it fails with `ConfigError::HideMatchingUnread`. To fix that, hide the whole
directory first. With the default identity map, a directory that belongs to
another user and is closed to you is skipped. The command can't read it either.
With a range map, the build fails there too.

### A read-only bind is a boundary

The command can't write to a read-only bind, and it can't make the bind writable
again. A write fails with `EROFS`. This is true even if the command is root in
its namespace, with `CAP_SYS_ADMIN` and no seccomp policy.

That's because the kernel locks the flags of every mount that it copies into
[the nested user namespace](#the-nested-user-namespace). The lock covers
`nosuid`, `nodev` and `noexec` too, and the command can't unmount anything that
it inherited. It can still make its own mounts, but they're private to it.

#### How the name is protected

A mount protects its content everywhere, but its name only within its mount
namespace. [The mount filter](#the-mount-filter) keeps the command in there.

A mount point can't be renamed or removed, and that fails with `EBUSY`. But a
directory above it could be, and then the name would be free for something else.
So the launch does more for a path that's made read-only in place, inside a
writable bind. It also binds each directory between the path and the nearest
mount above it onto itself. Those can't be renamed either, but you can still
write inside them.

This has some side effects:

- **Removing the whole tree fails** at the last step, for example with `rm -rf`.
- **Renaming or linking a file** from one of these directories into another
  fails with `EXDEV`. `mv` copies the file instead.
- **There are more mounts.** Each of these directories adds one, and another for
  each mount below it.

#### When the host replaces a protected file

The command can't move a protected file, but a program on the host can. The
sandbox's mount covers the file that was there at the launch, not its name. If
the host puts a different file at that name, the kernel removes the mount, or it
moves away with the old file. Either way, the running command can then read the new
file, or write to it.

This is easy to do by accident. Many editors save by writing a new file and
renaming it over the old one, and `git checkout` replaces each file it changes.
Deleting a file and creating it again has the same effect, and so does moving it
aside. Writing to the existing file in place doesn't.

It applies to a path that you hide or make read-only inside a bound directory.
It also applies to a single file bound over another one there. To avoid it:

- **Protect the directory that holds the file** instead of the file, where you
  can. The host can then replace files in it, and the new ones are protected too.
- **Keep secrets out of the directory you bind**, so there's nothing to uncover.
- **Don't change protected files while a sandbox is running.** This matters most
  for a [session](driving-fcage-from-a-program.md#a-session), which can run for a
  long time. A new launch protects whatever is there when it starts.

### The root is `nosuid`

A set-user-ID or set-group-ID program in the root filesystem runs without its
special rights, and file capabilities are ignored. Most distributions include
some of these programs, and they belong to root. Without this, a command with a
non-root [run-as identity](identity-maps.md#running-as-a-non-root-identity)
could use one to become root in the sandbox. The command can't remove the flag.

It covers the root and any mounts that come with it. Your own binds keep the
flags of their source, because you could be binding a directory for the programs
in it. For a bind that only has data, use `noexec`, as [Writable mounts that run
nothing](#writable-mounts-that-run-nothing) shows.

Before Linux 5.12, only the root mount itself has the flag. A non-root command
always has no-new-privileges, which has the same effect everywhere. On a newer
kernel, an `ENOSYS` comes from a seccomp policy, and the launch fails at
`SetupStep::NosuidRootfs`.

### A read-only root

By default, the command can write to the root filesystem, or to the upper layer
of an overlay root. To prevent that, use [`read_only_rootfs(true)`],
`read-only-rootfs = true` in a profile, or `fcage --read-only-rootfs`. A write
then fails with `EROFS`, and the command can't undo it.

The root becomes read-only after all the mounts are made, so the launch can
still create missing mount points. The mounts themselves aren't affected. The
command can still write to `/tmp`, `/dev/shm` and your writable binds.

A plain root filesystem can have other host mounts inside it. Each of those is
made read-only first, so if a mount point is missing in one, the launch fails at
`SetupStep::CreateMountTarget`. Before Linux 5.12, they keep their own flags. If
anything can't be made read-only, the launch fails at `SetupStep::ReadOnlyRoot`.

This only affects the sandbox's own view. Programs on the host can still change
the files, and so can the command if a writable bind shows the same directory.
An empty root and the host's own root are always read-only, so the setting
changes nothing there.

### Writable mounts that run nothing

By default, a command can execute any file that it can write. With
[`noexec_writable(true)`], `noexec-writable = true` in a profile, or `fcage
--noexec-writable`, it can't. It can then only execute what's in the read-only
root and the read-only binds, and nothing that it wrote or downloaded.

```toml
rootfs = "/srv/rootfs/alpine"
read-only-rootfs = true
noexec-writable = true
command = "/usr/bin/python3"
args = ["/work/report.py"]

[[mount]]
kind = "bind"
source = "/home/user/project"
target = "/work"
```

[Running only the root's programs](hardening.md#running-only-the-roots-programs)
has a complete profile that uses this.

The setting puts the `noexec` flag on `/tmp`, `/dev/shm`, every writable bind
with the mounts under it, and every overlay mounted at a path. Executing a file
there fails with `EACCES`, and loading one as a shared library fails with
`EPERM`. Read-only binds keep the flags of their source, so you can still bind a
directory of tools read-only.

#### Ways around it that are closed

- **Mounting a filesystem.** [The mount filter](#the-mount-filter) is always
  installed with this setting, so the command can't mount one without the flag.
- **Files in memory.** [The memfd filter](#the-memfd-filter) refuses executable
  ones.
- **The same directory in two places.** If it's writable in one place and
  executable in another, the command could write in the first and execute from
  the second. The build refuses this with `ConfigError::NoexecWritableAliased`,
  which names both. A place that's covered by another mount or hidden doesn't
  count. You can still use the host's own root and bind a project writable at
  its own path.

The build also refuses two other things:

- **A root that isn't [read-only](#a-read-only-root)**, if it's a plain or an
  overlay one.
- **A raw mount that doesn't have the flag.** The library can't add it there. A
  new filesystem needs `MS_NOEXEC` or `MS_RDONLY`. A remount needs `MS_NOEXEC`.
  A raw bind or move is always refused.

#### What it doesn't stop

The setting controls which files the kernel executes. There are other ways to
run code:

- **Scripts.** `sh /work/script` and `python3 /work/x.py` work, because the
  interpreter only reads the file. If the command must not run scripts, leave
  the interpreters out of the root.
- **Code in memory.** A program can write machine code to its own memory and run
  it, as a just-in-time compiler does. It can also load code from a file in
  memory that can't be executed.
- **Files that you pass as a standard stream.** An open file has the flags of
  the mount where it was opened. If you give the library a regular file as a
  stream, the command can load code from it through `/proc/self/fd`. `fcage`
  passes a pipe instead.
- **Two paths to the same file that the build can't match.** The build compares
  paths on the host. It doesn't notice if a bind mount on the host shows the
  same directory twice, or if two hard links lead to the same file. It also
  doesn't look inside a raw mount.

#### One bind only

To make a single bind `noexec`, use [`Bind::noexec(true)`], `noexec = true` on a
bind in a profile, or `--bind-noexec` and `--ro-bind-noexec`. This works with or
without the setting above. It's meant for a read-only bind that only has data.
By itself, it doesn't stop the command from copying a program to another mount
and executing it there.

Both need Linux 5.12. On an older kernel, a bind with `noexec` fails the launch
at `SetupStep::NoexecMount`. With `noexec_writable`, the launch can fail at an
earlier step. For a plain root, that's `SetupStep::NosuidRootfs`.

### An empty root

With
[`empty_rootfs`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.empty_rootfs),
the sandbox starts with an empty tmpfs instead of a directory on the host. Use
it if you want to put the sandbox together from binds. For example, you can bind
the host's `/usr` read-only and a project writable, and add the links that a
merged `/usr` needs. The launch doesn't create anything on the host.

After the mounts are made, the root itself becomes read-only. Writable binds and
`/tmp` stay writable. If the command needs to write anywhere else, add a mount
there: a bind, or a tmpfs as a raw mount.

The tmpfs goes on top of the host's root, not over a directory in it. It
therefore doesn't cover the source of any bind.

### The host's own root

With
[`host_rootfs`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.host_rootfs),
the command sees the host's own filesystem, read-only. Most sandboxes for coding
agents work this way.

The launch copies all of the host's mounts and makes them read-only, `nosuid`
and `nodev`. It then adds its own `/proc`, `/dev` and `/tmp`, and your mounts.
The command can only write to `/tmp`, `/dev/shm` and what you bind writable.

Because of `nodev`, a device only works if the managed `/dev` has it, or if you
bind it yourself. Otherwise, the command could use `/dev/vhost-vsock`, for
example, to connect to the host's vsock services.

This needs Linux 5.12, because older kernels can't make a whole tree of mounts
read-only. There, the launch fails at `SetupStep::MountHostRoot`.

#### What's hidden

The host has your credentials and its running services' sockets. A read-only
mount doesn't stop the command from connecting to a socket. So these directories
are hidden by default: `/home`, `/root`, `/run`, `/var/run` and `/var/tmp`. If
you turn off the managed `/proc`, `/dev` or `/tmp`, the host's own is hidden
too.

You can bind a directory inside a hidden one, such as a project in your home
directory. The mount point is created in the sandbox.

To show a directory again, use
[`reveal`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.reveal).
On most hosts, `/var/run` is a link to `/run`, so you have to reveal both to see
`/run`. `managed_mounts(false)` turns off all of these hides. The [resolved
inputs](embedding.md#recording-what-a-build-ran-under) list the ones that apply.

#### What stays visible

- **`/sys`**, read-only. It describes the host's devices and kernel settings. It
  also contains the cgroup filesystem. On a host that mounts it without
  `nsdelegate`, that would let a sandbox with a cgroup start a process outside
  it. The build refuses that combination unless the command can't use `clone3`.
  See [Limits on the whole tree](hardening.md#limits-on-the-whole-tree).
- **Sockets outside the hidden directories.** With the `hardening` feature,
  Landlock's [unix-socket restriction](hardening.md#landlock-and-unix-sockets)
  is on by default with this root, and the command can't connect to them. This
  needs Landlock ABI 9. On an older kernel, the command can still connect.

#### Mount points

The launch doesn't create anything on the host. So a mount target has to exist
already, unless it's inside a filesystem of the sandbox's own. That's a hidden
directory, `/tmp`, another tmpfs, or an overlay mounted at a path. If the target
doesn't exist, the build fails with `ConfigError::MountTargetMissing`. The same
is true of where a link leads: a target that goes through a host link into the
hidden `/run` is created there. You can also only create links inside one of
those filesystems.

#### Name resolution

With `Network::Host`, the sandbox uses the host's `/etc/resolv.conf`. On many
hosts, that's a link into `/run`, which is hidden. To make it work, bind the
file that it leads to at its own path. If you use `nameservers` instead, the
library puts its file there for you.

## What a launch leaves in the root

A mount needs something to be mounted on. If the target is missing in the root
filesystem, the launch creates it.

A **directory** stays there afterwards. Its mode is `1777` for `/tmp` and
`/dev/shm`, and `0755` for anything else.

A **file**, such as `/etc/resolv.conf`, is created empty with mode `0644`, and
removed when the sandbox is gone. This also happens if the launch failed. It's
only removed if it's still the same file and still empty. If anything else has
its name, or it has content, it stays.

The handle does the removing, after the sandbox has ended. It can't do it
earlier, because removing a file that has a bind on it also removes the bind. If
you drop the handle while the sandbox is still running, the file stays. Without
a PID namespace, the sandbox counts as gone when the command exits. If a process
that it started is still running, that one loses the bind.

### Several sandboxes on one root

Two sandboxes can use the same root, and need the same file. The first one
creates it. Each has a shared lock on it, and it's only removed if nobody else
has one, so neither breaks the other's bind. If the second sandbox is still
using it, the file stays.

Without a PID namespace, the second sandbox only has its lock until its command
starts, so there's no protection after that. If a launch finds that a file is
just being removed, it waits up to a second and then creates it again.

If two overlay sandboxes share an upper layer, their locks don't affect each
other. The file is removed from the upper layer when the first one ends, but the
second one's bind still works.

### What isn't removed

Something that's already in the root is never changed. If the target is a link,
the mount follows it. Many hosts have an `/etc/resolv.conf` that links to a file
that only exists while a resolver service is running. If your root has such a
link and the file isn't there, the launch fails and names that mount. It doesn't
create the file.

If the missing file is inside another mount, it's created there and not in the
root. If that mount is one of your binds, the empty file stays in your
directory. With an overlay, it's created in the upper layer and removed from
there again. If the command deleted a file from the overlay earlier, the upper
layer has a marker for that. The launch replaces the marker, and puts it back
afterwards.

## Failure reporting

If a step fails, you get an error that names the step and what it was working
on. That's the mount, the resource limit, or the path of the command.

Every process in the setup has one end of a pipe, and your program has the
other. A step that fails writes a 12-byte record to it, with the step, the error
number and the index of the mount or limit. The pipe closes when the command is
executed. If your program reads the end of the file without a record, it knows
that the command is running.

`spawn` waits for this. If it returns a handle, the command has started. The
command's exit status comes separately, through another pipe from the
supervisor. An exit code and a signal are always kept apart.

### Reading an `ENOENT` from the exec step

```console
sandbox setup failed while executing the command ("/usr/bin/build"): \
    No such file or directory (os error 2)
```

The kernel returns this error in two cases:

- **The command doesn't exist.** This is the usual one. Check the path in the
  message for a typo.
- **The command's loader doesn't exist.** A dynamically linked program names a
  loader, such as `/lib/ld-musl-x86_64.so.1` or `/lib64/ld-linux-x86-64.so.2`.
  If that's missing, the kernel reports it as if the program were.

To find out which one it is:

1. Check that the command exists, with `ls -l` inside the sandbox.
2. If it does, run `readelf -l` on it on the host. The `INTERP` segment names
   the loader.
3. Check that the loader's path exists in the root filesystem.

These are the usual reasons for a missing loader:

- The root filesystem doesn't include it.
- The program was built for a different C library.
- A link that its path goes through, such as `/lib64`, is missing.

## The scope of the isolation

By default, the command has its own mount, PID, UTS, IPC, cgroup and network
namespaces. It's root inside the sandbox, and your user outside. It can change
the root filesystem wherever your user can.

This is meant for code that you trust. For hostile code, you also need [the
hardening settings](hardening.md).

### What the sandbox does not hide

The sandbox limits what the command can do, but it doesn't hide everything about
the host:

**Host paths.** The command can read its mount table in `/proc/self/mountinfo`
or `/proc/mounts`. Each line has the path that the mount came from:

```text
263 191 252:1 /home/alice/build/alpine-rootfs / rw,nosuid,noatime - ext4 ...
408 263 252:1 /tmp/build-inputs         /ro    ro,noatime         - ext4 ...
```

This can show your user name, how your build is laid out, and where each bind
came from. The same is true of Docker and bubblewrap. This can matter if, for
example, a build must not include such a path in its output. In that case, bind
your files at fixed paths inside the sandbox, but assume that the command can
still read the table.

**Your keys' descriptions.** `/proc/keys` lists the keys that you own. The
command can only read the content of a key if its permissions allow that for the
owner. If the kernel refused the sandbox its own keyring, the keys of your
session are listed too. The command can't use any key system calls in that case.
See [The session keyring](#the-session-keyring).

**Your program's command line.** The sandbox's init is a copy of your program's
process. The command can read your program's name and arguments in
`/proc/1/comm` and `/proc/1/cmdline`. So don't pass a secret to your program as
an argument. Use a file or a descriptor. Unless the host's `/proc` is mounted
with `hidepid`, every other user on it can read the arguments too.

In other places, the library does avoid passing on information from the host.
For example, the command doesn't get any of the host's environment variables, so
you have to set `TERM` yourself. A [`Terminal`](terminal.md) doesn't use the
host's window size.

[`allow_vsock(true)`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.allow_vsock
[`mount_filter(false)`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.mount_filter
[`read_only_rootfs(true)`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.read_only_rootfs
[`Bind::noexec(true)`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Bind.html#method.noexec
[`noexec_writable(true)`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.noexec_writable
