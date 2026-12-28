# How the sandbox is built

A launch is a fork followed by a fixed setup sequence, ending in `execve`.
Everything the setup needs is prepared and validated in the caller
beforehand — the command line marshaled, the rootfs path resolved and
checked — so the post-fork windows perform no allocation and no fallible
preparation of their own. The stages issue their syscalls directly against the
kernel, through rustix and the `syscalls` crate. The one call that passes
through the C library is the `close` the standard library makes for a dropped
descriptor, a single async-signal-safe syscall. The default build drives the
whole sequence itself; the one opt-in exception — the `subid` feature's
range-map delegation to the shadow suite's helpers — runs in the caller,
outside the sandbox.

The setup runs across a short chain of forked stages — the launch stage,
the sandbox init, and the command process — because a process that unshares
a PID namespace does not enter it: only its next child process becomes the
namespace's PID 1. [The process model](process-model.md) describes the
resulting process tree and its lifetimes; this chapter follows the setup
sequence itself.

## The setup sequence

The sequence is that of a sandbox with a PID namespace, the default. Without
one there is no init: at step 7 the launch stage forks the command process
itself, which carries out the remaining steps before it executes, and the
launch stage stays outside the sandbox as its supervisor, as [The process
model](process-model.md) describes.

1. **Reset the signal state.** Every signal disposition returns to its
   default immediately after the first fork, which leaves every signal
   blocked until then. The caller's ignored dispositions would otherwise
   survive into the command, and an inherited signal handler must never run
   inside these tightly constrained processes. The launch stage keeps every
   signal blocked until it supervises, and outside the sandbox it then ignores
   every one but `SIGCHLD`. Each process it forks sets its own mask: the init
   blocks only `SIGCHLD`, which it reads from a descriptor, and the command
   keeps every signal blocked until its identity maps are written, is then made
   not dumpable, and unblocks them before it executes, so a signal sent to it
   meanwhile dumps none of the caller's memory.
2. **Join the sandbox's cgroup**, where the launch has one from
   `cgroup_parent`. The caller created the cgroup and wrote its limits before
   the fork, and created a leaf beneath it. The launch stage moves itself into
   the leaf through the leaf's `cgroup.procs`, before any namespace exists, so
   every process forked from here on is charged to the cgroup and held to its
   limits, and the cgroup namespace created next is rooted at the leaf, below
   them. [Limits on the whole tree](hardening.md#limits-on-the-whole-tree)
   gives the detail.
3. **Unshare.** One `unshare` call creates user, mount, UTS, IPC, and cgroup
   namespaces, a PID namespace unless the sandbox shares the caller's, and a
   network namespace unless the host network is shared. The user namespace is
   owned by the process with full
   capabilities over it, and every other namespace is owned by that user
   namespace — the ownership is what lets an unprivileged process perform
   the mount, hostname, and network steps below.
4. **Sweep the descriptors.** The launch closes every descriptor it
   inherited except the launch channels and the standard streams. The
   sandbox processes are forked from the swept table, so the command starts
   with only its streams and the supervisor pins no caller resource for the
   sandbox's lifetime. The launch channels sit above the standard streams'
   numbers, and before the launch stage opens anything, it holds each
   standard stream the caller left closed with a close-on-exec placeholder.
   No descriptor the setup opens lands on a standard stream's number, so
   wiring the streams replaces nothing of the launch's.
5. **Replace the session keyring.** The launch joins a fresh, anonymous session
   keyring in place of the one it inherited from the caller. A keyring is a
   credential rather than a descriptor, so the sweep does not reach it. No
   namespace partitions it either. Where the kernel refuses the join, the launch
   installs a seccomp filter that refuses the sandbox the key syscalls instead.
   See [The session keyring](#the-session-keyring).
6. **Identity map.** The launch stage establishes the map of its freshly
   created user namespace, per the configured
   [identity map](identity-maps.md). The default single-identity map is
   written in process: `deny` to `/proc/self/setgroups`, then a one-line
   gid map, then a one-line uid map, assigning the calling user's effective
   ids to root — denying `setgroups` first is what the kernel requires
   before an unprivileged process may write its own gid map. A range map
   cannot be self-written, so the stage instead signals ready on an
   internal gate and blocks while the caller's delegate writes the map
   against its pid, leaving `setgroups` at `allow`; the gate closes before
   anything else is forked. Either way the map is complete before the next
   step, so every process the caller can observe lives in a fully mapped
   namespace.
7. **Publish the supervisor.** The launch stage forks the sandbox init,
   opens a pidfd for it, and passes it back to the caller — the anchor for
   `kill`, immune to pid reuse. The remaining steps run in the init, inside
   all the new namespaces.
8. **Leave the caller's process group.** A launch that does not inherit the
   caller's standard input, and every terminal launch, starts a session of
   its own with `setsid`. One that inherits it stays in the caller's session
   and moves into a process group of its own with `setpgid`, so a signal the
   sandbox sends its own group stays in the sandbox. For an interactive run,
   whose standard input and standard output are both the caller's controlling
   terminal while the caller's group holds its foreground, the init then gives
   its own group the foreground with `tcsetpgrp`, before the command exists.
   The caller takes it back once the outcome is collected. See [Signals and the
   caller](process-model.md#signals-and-the-caller).
9. **Hostname.** When a hostname is configured, `sethostname` sets it in the
   new UTS namespace; otherwise the sandbox keeps the host's hostname, and
   either way a change inside the sandbox never reaches the host.
10. **Loopback.** In an isolated network namespace the only interface is
   loopback, which starts down; the init brings it up with the
   interface-flags ioctls on a throwaway datagram socket. To give the
   isolated namespace outbound connectivity, a caller attaches a userspace
   network stack at the seam described in
   [Userspace networking](userspace-networking.md).
11. **Privatize propagation.** Mount propagation for the inherited tree is
    made recursively private, so nothing done here propagates back to the
    host, and because `pivot_root` refuses to operate under shared mounts.
12. **Mount the root.** `pivot_root` requires the new root to be a mount
    point. A plain root filesystem is bind-mounted onto itself, recursively,
    which makes it one without a staging directory. An overlay root is mounted
    over its base. The canonical path validated at build time is opened here,
    inside the new namespace, refusing a symbolic link at any component. The
    path held none when it was validated, so a link there was put in place
    since, by whatever can write a directory the path runs through, and the
    launch fails rather than mount what the link names. The root is mounted onto
    that descriptor, and the init carries on through a descriptor of the new
    mount, so the path is not resolved again. An overlay's other layers, its
    stacked lowers, its upper and its work directory, are opened the same way,
    and the kernel is handed each descriptor rather than its path: through
    `fsconfig` from Linux 6.13, and before it as the descriptor's
    `/proc/self/fd` path in the mount options, which the overlay follows to the
    directory the descriptor holds open. The kernel requires bind sources
    and targets to be attached in the caller's own mount namespace, so a
    descriptor opened before the unshare cannot anchor this step. An [empty
    root](#an-empty-root) has no path: it is a tmpfs created for the launch.
13. **The mount profile.** The init executes the frozen mount operations in
    order: the fresh `/proc`, the minimal `/dev`, the `/tmp` tmpfs, the
    caller's own mounts, and the managed `resolv.conf`, as configured. Bind
    sources are host paths, canonical at build time, and are opened as the
    root's path is, refusing a symbolic link, while the host tree is still
    mounted; each bind is cloned from that descriptor. Targets resolve inside
    the new root with `openat2`, so a symlink inside the root, even an absolute
    one, can never address the host. A target beneath an earlier mount of the
    profile resolves [from that mount](#where-a-mount-target-leads). A mount the
    profile stacks on another's root,
    by reaching it through a link, takes the targets beneath it, as it does
    what the command sees there, and so does one that covers a directory the
    other stands beneath. Each mount is made detached and attached onto
    the resolved target's descriptor with `move_mount`: the fresh `/proc`, the
    tmpfs and `devpts` mounts are created through `fsopen` and `fsmount`, and
    a bind is a clone of its source. A raw mount is the exception, made with
    `mount(2)` as given, which reaches the target through its `/proc/self/fd`
    path. Missing mount targets are created; a directory stays afterwards, a
    file does not (see [What a launch leaves in the
    root](#what-a-launch-leaves-in-the-root)). A read-only bind is cloned
    detached, made read-only with `mount_setattr` and `AT_RECURSIVE` while
    still detached, and only then attached, so the bind and every mount
    beneath it are read-only from the moment a path can reach them. On a
    kernel before 5.12, which lacks `mount_setattr`, the bind is attached
    first and its top mount then remounted read-only through the clone's
    descriptor (carrying along the flags the user namespace holds locked): it
    is writable for that moment, and any submounts of the source keep their
    own flags. The kernel's release, read before the launch forks, says
    which kernel it is. Every kernel from 5.12 on has the call, so an
    `ENOSYS` from one is a seccomp policy's answer. The launch then fails at
    `SetupStep::RemountReadOnly` rather than leave the submounts writable.
    The restriction becomes a boundary at step 15, where the
    command enters a nested user namespace and the kernel locks it — see [A
    read-only bind is a boundary](#a-read-only-bind-is-a-boundary). An empty
    root is made read-only once the profile is in place, and so is a plain or an
    overlay one where the sandbox asks for [a read-only
    root](#a-read-only-root).
14. **Pivot.** The init enters the new mount and calls
    `pivot_root(".", ".")`, stacking the old root on the same mount point,
    then lazily detaches the old root and changes directory to the new `/`.
    When the step completes, the host filesystem is no longer reachable
    from the sandbox's view.
15. **Fork and exec.** After changing to the configured working directory,
    the init forks the command process — PID 2. Where step 8 gave the sandbox
    a process group of its own, it waits for the launch stage to exit first.
    The command wires its standard
    streams per the configuration, applies the configured [resource
    limits](hardening.md#resource-limits), and enters a nested user namespace
    (below). The limit on open files waits until the launch has opened its own.
    With that map written, it makes itself not dumpable and unblocks its
    signals, as step 1 says. It then installs the [network
    filter](#the-network-filter), applies any hardening, and calls `execve`, resolved inside the new root. The hardening layer applies in two
    halves around the switch to the configured [run-as
    identity](identity-maps.md#running-as-a-non-root-identity), when one is set:
    securebits, no-new-privileges, and Landlock before it, the capability drop
    and the seccomp filter after. The command receives the composed environment:
    the deterministic base (`PATH`, and `HOME` where the command runs as root
    inside) plus the caller's variables, nothing from the host. The init remains
    as the namespace's supervisor.

## Where a mount target leads

The init keeps a descriptor of each mount a later target lies beneath, and
resolves the target from it. The target lands in that mount even where another
process sharing the root renames a directory above it during the launch. The
rename would otherwise carry the mount away to another name.

The command follows every symbolic link from where it stands: an absolute one
from the sandbox's root, and a `..` past a mount's own root into the directory
above. Where a link leaves the mount a target lies in, the init follows it the
same way, and looks up what it names as it does any other target. In a tree
bound at `/work`, a `.env` linked to `/work/config/env.local` is that file.
Hiding the one hides the other, and making it read-only or mounting over it
works alike. A target whose links lead to the root itself fails the launch at
opening it.

A procfs's `self` is the one link the two cannot follow alike. It leads to the
entry of the process that reads it. So do `thread-self`, `mounts` and `net`,
through it. The init would therefore land a target on its own entry while the
command reads its own. A hide of `/proc/self/mountinfo` would hide nothing of
the command's. No mount can cover the command's entry, since the setup does not
know its process id.

A target that runs through one of these links is refused. The build refuses it
with `ConfigError::MountTargetOwnProcess` where the profile's path, or a link
the build can read, shows it. The `/etc/mtab` that many roots link to
`../proc/mounts` is such a link. Otherwise the launch refuses it, at
`SetupStep::FollowMountTargetIntoProc`, wherever a link leads a target into a
procfs. An entry
named by its process id, such as `/proc/1/cmdline`, is the same entry for both,
and is taken.

The build follows the same links, over the trees as they stand then, for what it
decides from where a target leads: which mounts need [the mount
filter](#the-mount-filter), what the host's own root must already hold, and which
files the launch takes away again.

## The nested user namespace

The command does not execute in the user namespace the sandbox was built in.
Between the resource limits and the hardening layer it enters a second one, of
its own, with a fresh mount namespace alongside it.

The reason is that the kernel locks a mount's flags exactly when it copies a
mount tree *into* a new user namespace. A sandbox built the other way round —
create the namespace, then build the mounts inside it — carries no locks at all,
and root of the namespace that owns a mount may lift any restriction on it. The
nested entry makes the kernel perform the copy, and every mount the command
inherits comes across locked.

The nested namespace's map is the sandbox's own map reflected onto its inside
ids: for each extent `inside outside count` of the sandbox's map, a line
`inside inside count`. The command therefore sees exactly the ids it saw
before, under the same names. A [presented
identity](identity-maps.md#presenting-the-caller-as-another-identity) is the one
departure. The single-identity map's one line then reads `UID 0 1`, so the
command sees the caller as the presented uid rather than as 0.

The map is established the same way the sandbox's own is. It is written in
process under the single-identity map, and by a delegate under a [range
map](identity-maps.md). The delegate here is the sandbox init rather than the
caller, since only a process inside the sandbox's namespace is root of it. It is
reached through a procfs, which is why a sandbox that mounts none is refused at
build time — except where the delegate is outside the sandbox and reads the
host's own, which [Identity maps](identity-maps.md) sets out. The delegate
writes through the procfs the profile mounted, by the descriptor the init kept
of it; a command writing its own map opens the procfs by its path. Either way
the launch refuses a directory that is not a procfs, and opens the map files
beneath it without crossing a mount or following a magic link, so nothing put at
the procfs's path takes the map's bytes in its place.

The entry sits where it does because the kernel re-derives the whole credential
for a new user namespace: securebits return to their defaults, the capability
bounding set is refilled, and the inheritable and ambient sets are cleared. Any
hardening applied before it would be silently undone. The [launch
gate](userspace-networking.md) stays above it, so a caller attaches its network
stack against the namespaces it already knows, and the resource limits stay
above it because they are unaffected either way.

### What the command gives up

Past the entry the command is root of a namespace that owns nothing but its own
mount namespace. It therefore holds no capability over the namespaces the
sandbox created, which the sandbox's user namespace still owns:

- It cannot clear a locked flag on any mount it inherited, cannot change atime
  behaviour on one — the kernel locks atime on every copied mount, whatever it
  was — and cannot unmount one to reveal what is beneath. It can still mount
  whatever it likes in its own namespace, unless it runs under [the mount
  filter](#the-mount-filter); those mounts are its own, unlocked, and private
  to it.
- It cannot bind a TCP port below 1024 (`CAP_NET_BIND_SERVICE`), open a raw
  socket, or send ICMP — so `ping` does not work inside a sandbox. Ordinary
  sockets are unaffected: connecting out, listening above 1024, and everything
  the [userspace network stack](userspace-networking.md) carries all behave as
  before.
- It cannot change the sandbox's hostname, and cannot reconfigure the network
  interfaces the setup brought up.

### The host requirement

Every launch holds two user namespaces and two mount namespaces, and a namespace
is charged against its `user.max_*_namespaces` count at every level up to the
initial namespace. [`host::userns_blocker`](host-requirements.md) reports a
`user.max_user_namespaces` of `1` as a blocker for that reason. The check is
necessary and not sufficient. A host whose ceiling is four with three namespaces
already live fails the same way. The launch itself therefore reports a refused
namespace as `Error::NamespaceLimitReached`, naming the limits.

## The network filter

A launch can give a command's network two boundaries, and each leaves routes
open. The command closes them with a seccomp filter, installed right after it
enters its nested user namespace, or at the same step in a restriction, which
enters none.

Under `Network::Isolated` and `Network::None`, the sandbox has a network
namespace of its own. The namespace governs every address family that routes
through it. Vsock passes through no network namespace at all, by a socket or by
the host's vhost-vsock device where a bind brings `/dev/vhost-vsock` into view.
Bluetooth and NFC are not divided among namespaces either, and the kernel
answers `EAFNOSUPPORT` to a socket of either in any but the host's, so the
filter has nothing to refuse there.

The filter therefore refuses vsock under every network, `Network::Host` and a
restriction's among them. What answers on it runs outside the sandbox. [Under
WSL2](host-requirements.md#under-wsl2), it starts Windows programs.

A [Landlock network grant](hardening.md#landlock-network-rules), under any
network and in a [restriction](restriction-fallback.md), holds the command to
Landlock's network rights. They govern the bind and connect of a TCP socket and
of no other. A Multipath TCP socket and an SMC socket are not TCP sockets, and
each falls back to plain TCP with a peer that does not speak it, so either
reaches every TCP service whatever the grant says. SMC also has a TCP
upper-layer protocol, which kernels carried from about Linux 5.17 until its
removal in early 2026. There, a TCP socket turns into an SMC one when
`setsockopt` names `smc` at `SOL_TCP` with `TCP_ULP`.

The filter refuses what the boundaries a launch has leave open:

| Route | Why the boundary misses it | Where | Answer |
| --- | --- | --- | --- |
| `socket` with `AF_VSOCK` | vsock reaches the hypervisor's host from a virtual machine guest, and the host's own services where the host runs vsock loopback, whatever the namespace | Unless allowed | `EAFNOSUPPORT` |
| `ioctl` with `VHOST_VSOCK_SET_GUEST_CID` or `VHOST_VSOCK_SET_RUNNING` | A process that opens `/dev/vhost-vsock` plays a virtual machine's driver, and the device carries its connections to the host's vsock services with no socket created. Without its guest's context id and its start it carries none | Unless allowed | `ENOTTY` |
| `socket` with `AF_SMC` | An SMC socket falls back to TCP | A grant | `EAFNOSUPPORT` |
| `socket` with `AF_INET` or `AF_INET6` and `IPPROTO_MPTCP` or `IPPROTO_SMC` | A Multipath TCP socket falls back to TCP, and so does an SMC one created this way | A grant | `EPROTONOSUPPORT` |
| `socketpair`, with any of the families and protocols above | No such pair connects anywhere, but creating one loads its family's module, so the call is held to `socket`'s tests | As for `socket` | As for `socket` |
| `setsockopt` at `SOL_TCP` with `TCP_ULP` | The call names the upper-layer protocol by pointer, which a filter cannot read, and SMC's turns a TCP socket into an SMC one | A grant | `ENOPROTOOPT` |
| `io_uring_setup` | A ring creates and connects sockets itself, out of any syscall filter's sight | Either | `ENOSYS` |
| `socketcall` creating a socket, on x86 | The call passes the address family and the protocol by pointer, which a filter cannot read, and 64-bit code reaches it through `int 0x80` | Either | `EAFNOSUPPORT` |
| `socketcall` setting a socket's option, on x86 | The call passes the level and the option by pointer as well | A grant | `ENOPROTOOPT` |

Each answer is the one a kernel without the facility gives. A program that
probes for vsock or io_uring therefore reads it as absent, and one that asks for
Multipath TCP where it can have it goes on with plain TCP, which the grant
governs. TCP, UDP and every other family are created as usual, and a grant leaves
all but TCP as open as the network it runs on. Under a grant, attaching any
upper-layer protocol to a TCP socket is refused, kernel TLS's `tls` with SMC's. A
TLS library that asks for kernel TLS where the kernel refuses it does TLS itself,
as OpenSSL and GnuTLS do.

The filter compares only the low 32 bits of a socket's family and protocol, of
an option's level and name, and of an `ioctl`'s request. The kernel reads each
as an `int` or an `unsigned int`. A family with
high bits set is still `AF_VSOCK`, and is refused. The filter checks every entry
point the host's kernel presents: the 64-bit ABI, x32, and the 32-bit compat
layer. A syscall under any other architecture kills the process, and no kernel
the build runs on makes one.

The `socketcall` refusal has a cost. A 32-bit x86 program built against glibc
creates every socket through `socketcall`, so under the filter it creates none,
a Unix-domain socket included. A program built against musl tries the direct
`socket` call first, and a 64-bit program always makes it, so neither is
affected.

[`allow_vsock(true)`] allows vsock, as do `allow-vsock = true` in a profile and
`fcage --allow-vsock`. A `RestrictedProfile` refuses the key. The launch then
installs the filter only where a network grant applies. A 32-bit glibc userland
that needs sockets runs with vsock allowed and no network grant, and so does a
command that needs io_uring.

The refusal answers `EAFNOSUPPORT`, as `socket` does for a family the kernel
does not offer, so a program that opens a socket only for an optional facility
carries on without it. The shadow suite's account tools open the kernel's audit
socket that way. A 32-bit Debian bootstrap therefore still creates the system
accounts its packages' scripts ask for.

A pair made through `socketcall` is not refused. 32-bit glibc makes every
`socketpair` that way, and the filter cannot tell one family from another there.
A refusal would take the Unix-domain pairs a program talks to its children over.
A pair connects to nothing outside the process that made it, and no family the
filter closes makes one. What stays open is that asking for one loads the
family's kernel module, where the host has it and has not loaded it.

`Cage::resolved_inputs` reports the filter's refusals in `network_filter`, so a
provenance record shows which calls a command under it cannot make.

The filter is installed before anything sets no-new-privileges. The hardening
layer and the identity switch set it later, and only for a hardening control, a
run-as identity, or a presented identity. Creating the nested user namespace
grants the capability the kernel requires in its place. A restriction creates
no namespace, and runs under no-new-privileges whatever it configures, so it sets
the flag before the install.

A [seccomp policy](hardening.md#seccomp-syscall-filters) is installed after the
filter. Where both refuse a syscall with an errno, the command sees the
policy's. A host that cannot install the filter fails the launch at
`SetupStep::InstallNetworkFilter`. [Host requirements](host-requirements.md)
covers the hosts that cannot.

[`allow_vsock(true)`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.allow_vsock

## The process filter

The Landlock signal scope keeps a command from signalling a process outside its
domain. It is what bounds a command that shares the PID namespace of the calling
user's other processes: a [restriction](restriction-fallback.md), whose default
it is, and a sandbox under `pid_namespace(false)` that names it. The kernel also
lets a process change the resource limits, the scheduling, and the I/O priority
of any process of the same user, and no Landlock hook governs that. Lowering a
process's `RLIMIT_CPU` ends it as surely as a signal. Wherever the scope holds
such a command, the command therefore carries a second filter of the launch's
own, installed beside the network filter:

| Call | Runs where it names | Answer otherwise |
| --- | --- | --- |
| `prlimit64`, `sched_setaffinity`, `sched_setscheduler`, `sched_setparam`, `sched_setattr` | the caller: a pid of 0 | `EPERM` |
| `setpriority` | the caller: `PRIO_PROCESS` and an id of 0 | `EPERM` |
| `ioprio_set` | the caller: `IOPRIO_WHO_PROCESS` and an id of 0 | `EPERM` |

`EPERM` is what the kernel answers for a process the caller may not change. The C
library's `setrlimit` and `getrlimit`, `nice`, and `taskset` or `ionice` running a
command all name the caller with an id of 0, and work. A filter cannot tell the
caller's own pid, or a thread's id, from another process's, so a call naming one
is refused as well. `pthread_setaffinity_np`, `pthread_setschedparam` and
`pthread_setschedprio` name a thread by its id, and fail under the filter. A
command that needs them runs with the signal scope turned off, which turns the
filter off with it. Behind a PID namespace of the sandbox's own there is no
process outside it to name, and the filter is not installed. The filter compares
the low 32 bits of each argument and checks every entry point the host's kernel
presents, as the network filter does.

`Cage::resolved_inputs` and `Restriction::resolved_inputs` report the filter's
refusals in `process_filter`. A host that cannot install the filter fails the
launch at `SetupStep::InstallProcessFilter`.

## The mount filter

A mount inside a tree the command can write stands at an entry of that tree. The
kernel answers renaming or removing the entry with `EBUSY`, and asks whether it is
a mount point in the caller's own mount namespace and no other. A command that
opens the directory, leaves the namespace, and renames the entry through the
descriptor is refused nothing. What the mount covers stays covered, since the lock
the nested user namespace puts on it is not the namespace's. The name is lost. The
host's tools then read what the command put in the entry's place, a `.git` or an
`.envrc`, say. A hidden file moved to another name is in the next sandbox's view,
whose hide covers the name it had.

Where the sandbox's mounts rest on a name, the command therefore carries a filter
of the launch's own, installed beside the network filter. They rest on one where
the profile holds:

- a path made [read-only](#a-read-only-bind-is-a-boundary);
- a hidden path in a tree the command can write, a writable root included; or
- any other mount inside a directory bound writable, an overlay mounted at a path,
  or a tree a raw mount brought. A bind over an entry keeps the entry from the
  command as much as it shows the command another.

The command carries it too wherever [no writable mount runs a
program](#writable-mounts-that-run-nothing), whatever the mounts rest on, since a
filesystem the command mounts for itself would run one.

A mount placed in the root itself rests on none, since the root's contents [are the
command's to change](hardening.md#what-this-boundary-does-not-cover). Nor does one
in a read-only bind, a [read-only root](#a-read-only-root) or the host's own, whose
names the command cannot change, or in a filesystem of the sandbox's own, which
nothing outside reads.

A mount is in the tree the command finds it in, with [every symbolic
link](#where-a-mount-target-leads) on the way followed. `/lib/app/key` in a root
whose `lib` leads to `usr/lib` is inside a directory bound at `/usr/lib/app`. It
is as much inside one bound at `/lib/app` when the hidden path is spelled
`/usr/lib/app/key`. The trees are read as they stand when the sandbox is built.
A path that cannot be followed through them is taken to lie in a writable tree
wherever the profile brings one.

The filter refuses every way out of the mount namespace:

| Call | Runs | Answer otherwise |
| --- | --- | --- |
| `mount`, `umount`, `umount2`, `pivot_root`, `move_mount`, `open_tree`, `open_tree_attr`, `fsmount`, `mount_setattr` | never | `EPERM` |
| `clone` | without `CLONE_NEWNS` | `EPERM` |
| `unshare` | with the flags of every other kind of namespace, and of what is no namespace | `EPERM` |
| `setns` | with the types of every other kind of namespace, and not with none, which names any | `EPERM` |
| `clone3` | never | `ENOSYS` |

`clone3` passes its flags in memory, where a filter cannot read them. The answer is
the one a kernel without the call gives, on which the C library falls back to
`clone`. User namespaces, and every kind but mount namespaces, are the command's as
before. A browser's own sandbox, which makes user, PID and network namespaces,
therefore works under the filter, and one that makes a mount namespace, as
`bwrap`'s does, fails with `EPERM`. [`mount_filter(false)`] leaves the filter out,
for a profile whose trees the command is trusted with, as does `mount-filter =
false` in a profile and `fcage --no-mount-filter`. `build` refuses it beside
`noexec_writable(true)`.

Landlock closes part of the same way. A process under any of its filesystem rights
changes no mount of its namespace. It can still create a namespace that begins
with none, on a kernel that has the calls, so the filter is installed beside
Landlock as without it. The curated seccomp roster refuses the same calls and
more, `unshare` with any flag that creates a namespace among them. A command
under it sees the roster's answers.

The filter reads the low 32 bits of `clone`'s flags and `setns`'s type, which is all
the kernel reads, and refuses `unshare` any bit above them. It checks every entry
point the host's kernel presents, as the network filter does, and holds every
command the sandbox runs, a [further one](process-model.md#further-commands)
included. `Cage::resolved_inputs` reports its refusals in `mount_filter`. A host that
cannot install the filter fails the launch at `SetupStep::InstallMountFilter`.

[`mount_filter(false)`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.mount_filter

## The memfd filter

`memfd_create` makes a file in memory. The file is on a mount of the kernel's own,
which no flag of the sandbox's mounts reaches, and it runs what is written to it.
Where [no writable mount runs a program](#writable-mounts-that-run-nothing), the
command therefore carries a filter that refuses the call with `EACCES` unless its
flags hold `MFD_NOEXEC_SEAL`. That flag, new in Linux 6.3, makes the file without
an execute permission and seals it so that none can be added. Below 6.3 the kernel
answers it `EINVAL`, and the command has no file in memory at all.

The kernel's `vm.memfd_noexec` sysctl set to 2 refuses an executable file in memory
the same way, for a whole PID namespace, and only the host's administrator can set
it. It seals a file whose creator asked for neither kind. The filter cannot change a
call and refuses that one, so a program that has not learned the flag finds that
`memfd_create` fails.

The filter checks every entry point the host's kernel presents, as [the network
filter](#the-network-filter) does, and holds every command the sandbox runs, a
[further one](process-model.md#further-commands) included.
`Cage::resolved_inputs` reports its refusal in `memfd_filter`. A host that cannot
install it fails the launch at `SetupStep::InstallMemfdFilter`.

## The session keyring

A forked process inherits its parent's session keyring, and no namespace a
launch creates changes that. A process *possesses* every key reachable from its
session keyring, and possession is what the default key permissions grant reading
to. A command holding the caller's session keyring can therefore read every key
the caller's login session holds. That includes a Kerberos ticket cache, an
fscrypt or eCryptfs key, and any secret a desktop cached there.

The launch stage joins a fresh, anonymous session keyring before it forks
anything. Every process of the sandbox starts with that keyring, and none
possesses the caller's. The restriction fallback does the same.

Possession is what the fresh keyring takes away, and it is not the only way to a
key. A key's permissions can grant reading to its owner as well as to its
possessor, and the sandbox's processes are that owner. Such a key stays readable
from the sandbox by its serial number. The default permissions grant the owner
only *view*, so a key keeps that exposure only where its permissions were
widened.

The user keyring, the user session keyring, and the persistent keyring belong to
the user rather than to the session. A sandbox's user namespace gives its
processes keyrings of their own in their place. A
[restriction](restriction-fallback.md) has no user namespace, so its command can
link the caller's into its own keyring and read every key they hold. The curated
seccomp policy denies `keyctl`, which closes both reaches.

The kernel still lists in `/proc/keys` every key whose permissions let its owner
view it, and the sandbox's processes are that owner. A key's description
therefore stays visible, as the mount table does. See [What the sandbox does not
hide](#what-the-sandbox-does-not-hide).

The fresh keyring counts against the calling user's key quota until the sandbox
has ended. The caller's end of a sandbox's terminal, a `Pty`, holds it for longer,
until it is dropped. The quota is
`kernel.keys.maxkeys` keys and `kernel.keys.maxbytes` bytes, 200 and 20000 by
default. Every other key the user holds counts against it too. A launch that
finds the quota spent reports `Error::KeyQuotaExhausted`, which names both
sysctls. `host::key_quota` reads what is left, as [Host
requirements](host-requirements.md#how-a-blocked-host-surfaces) describes.

### When the join is refused

A kernel built without key support refuses the join with `ENOSYS`. A seccomp
policy the launch runs under can refuse it too: moby's default profile, the one
Docker applies, refuses every `keyctl` call with `EPERM`. Either way the
caller's session keyring stays, and the sandbox possesses every key it reaches.

A refusal of the join says nothing about the rest of `keyctl`. A policy can
refuse the join and allow `KEYCTL_READ`. So where the join is refused with
`EPERM` or `ENOSYS`, the launch stage installs a seccomp filter of its own
before it forks anything:

| Call | Answer |
| --- | --- |
| `add_key` | `ENOSYS` |
| `request_key` | `ENOSYS` |
| `keyctl`, every operation | `ENOSYS` |

Each answer is the one a kernel without key support gives, so a program that
probes for the keyring reads it as absent. Every process of the sandbox
inherits the filter. None can read, link, search, or add a key through any
operation, whatever the policy allows. The filter checks every entry point the
host's kernel presents, as [the network filter](#the-network-filter) does, and
a syscall under any other architecture kills the process.

The kernel accepts the install from a process holding no-new-privileges, or
holding `CAP_SYS_ADMIN` in its user namespace. A sandbox's launch stage holds
the capability in the user namespace it has just created, so the filter changes
nothing about whether the sandbox runs under no-new-privileges. A restriction
always runs under no-new-privileges, and its launch stage sets the flag before
the install. A launch that cannot install the filter fails at
`SetupStep::ReplaceSessionKeyring`. So does a join refused with any other
errno.

Under the filter, the sandbox still possesses the caller's session keyring, and
two things follow from possession alone. `/proc/keys` lists every key that
keyring reaches whose permissions let a possessor view it, which the default
permissions do. A kernel service that uses the caller's keys on the sandbox's
behalf still finds them, as a network filesystem finds the credentials it
authenticates with. No syscall reaches a key's payload.

A [seccomp policy](hardening.md#seccomp-syscall-filters) is installed after the
filter. Where both refuse a call with an errno, the command sees the policy's.
`Cage::resolved_inputs` does not report the filter, since whether a launch
installs it depends on what the kernel answers the launch.

## The mount profile

The default profile assembles three mounts over the rootfs, each of which
can be disabled:

- **`/proc`** is a fresh procfs instance, mounted from inside the new PID
  namespace, so it presents the sandbox's processes and nothing else.
  With `pid_namespace(false)` it is instead the host's procfs, bind-mounted
  with its submounts: without a new PID namespace a fresh instance would
  present the same processes anyway, and the kernel refuses to mount one in
  a user namespace when the host `/proc` carries overmounts, as common host
  configurations do. Either way, `/proc/net` and `/proc/sys/net` resolve
  through the reading process's own network namespace, so they reflect the
  sandbox's network, not the host's.
- **`/dev`** is a tmpfs holding the host's `null`, `zero`, `full`, `random`,
  `urandom`, and `tty` devices — bind-mounted read-write, since `mknod` for
  character devices is denied in an unprivileged user namespace — together
  with the `stdin`, `stdout`, `stderr`, `fd`, and `ptmx` symlinks, a fresh
  `devpts` instance on `/dev/pts`, and a tmpfs on `/dev/shm`. The `/dev`
  tmpfs is `nosuid`, `nodev` and `noexec`, and holds a mebibyte and 1,024
  entries at most. Each device node is a bind of its own, and
  the kernel decides whether a node may be opened by the mount it is reached
  through, so the bound nodes work while a node made in the tmpfs itself
  would not. The bound nodes are the host's own, not fresh nodes the sandbox
  could use to reach an arbitrary device. `tty` is the exception to "the host's
  own": it is the character device `5:0`, whose open returns the *opening
  process's* controlling terminal rather than the inode the bind carries, so
  what the sandbox reaches through it follows from the sandbox's session. See
  [The dispositions and the caller's
  terminal](streaming.md#the-dispositions-and-the-callers-terminal), and
  [A terminal of the sandbox's own](terminal.md) for the posture where it
  resolves to a terminal the caller does not share.
- **`/tmp`** is a fresh tmpfs.

`/tmp` and `/dev/shm` hold what the kernel lets a tmpfs hold, half the machine's
memory each. `CageBuilder::tmp_size` and `shm_size`, or `fcage`'s `--tmp-size`
and `--shm-size`, hold each to a size in bytes, and to one entry for each 4 KiB
of it and 1,024 more. A write past either fails with `ENOSPC`. A size bounds that
mount alone: a cgroup's `memory-max` bounds the memory the command takes, and
counts what it writes to either.

The caller's own mounts apply after the managed profile, in configuration
order. The managed `resolv.conf` is the one exception: it comes after them. Only
a path the caller makes read-only at it or above it comes later, and takes the
file in.

A sandbox takes at most 4,096 of the caller's mounts, hides, paths made
read-only and links. The build refuses more with `ConfigError::TooManyMounts`.
Each entry [hidden by name](#hiding-files-by-name) is one of them.
The build and the launch place each against those before it, so their cost
grows with the square of the count.

Binds, raw mounts (see [Profiles](profiles.md) for the escape hatch), and
symbolic links share one sequence rather than being applied kind by kind. A
mount that covers a path an earlier one established can then be ordered
deliberately. A raw tmpfs followed by the binds that populate it yields a
directory the sandbox owns outright. The managed `/dev` is assembled that way.

A link is made where the sequence reaches it, in whatever holds its path then.
On a plain root filesystem it stays on the host after the sandbox exits. A path
already holding a link with the same target is left as it is, so the next
launch over that root succeeds. Anything else at the path fails the launch.

Two kinds take something away rather than add it, on any root.
[`hide`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.hide)
leaves a path empty. A directory is covered with an empty tmpfs of the
sandbox's own, mounted `nosuid`, `nodev` and `noexec`, and made read-only once
the profile is in place, so a later mount can still land beneath it. A file is
covered with an empty regular file bound from a tmpfs of its own, read-only from
the start. A path with nothing at it hides nothing, so one list serves hosts
that hold different subsets of it. A later mount beneath such a path lands
where it would with no hide. Inside a directory bound into the sandbox, a path
that held an entry when the sandbox was built must hold one when it launches.
An entry moved since is under a name the hide does not reach, so the launch
fails there rather than hide nothing.
[`read_only`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.read_only)
binds the tree at a path onto itself, read-only, mounts beneath it included. It
protects a path inside a writable bind, such as a working tree's `.git`,
without naming the host path the bind came from. Before Linux 5.12, which
lacks `mount_setattr`, only the top mount of that tree is made read-only, as
with a read-only bind. From 5.12 on an `ENOSYS` from the call fails the launch,
as there. Its path must exist when the sequence reaches it: a path left writable
because it was missing is one the command could create.

[`overlay_at`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.overlay_at)
mounts an overlay at a path, in a root of any kind. The command sees the lowers
merged there, and its writes land in the upper, as in an overlay root. No
overlay root can take the host's own root as a lower. An overlay at a working
tree's own path keeps the tree as it was while the command writes:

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

Its layers are checked as an overlay root's are, and the upper and its work
directory are created the same way. No overlay a sandbox mounts writes into
another's layers: two overlays writing one upper, or one writing into another's
lower, are refused at build. A bind declared after the overlay lands inside it.
Leave the lowers alone while a sandbox has them mounted. The kernel does not
define what an overlay shows of a lower that changes beneath it.

On the command line, `--overlay-tree DIR UPPER` overlays a directory at its own
path. A profile's `kind = "overlay"` mount can name another target, stacked
lowers, or a work directory.

After the caller's mounts comes the managed `resolv.conf`. Only a path made
read-only at it or above it comes later, and it makes the file read-only with
the rest of its tree. A mount of the caller's that covers it with another tree
stays before it, so the file lands in that tree. Where
[`nameservers`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.nameservers)
names some, it is a file of the sandbox's own, under every network. The file
holds a `nameserver` line for each, and an `options` line where
[`resolver_wait`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.resolver_wait)
has the resolver wait longer for them. It is bound read-only from a tmpfs of its
own as a hidden file is. Otherwise the host's `resolv.conf`, resolved to its
real file, is bound read-only onto `/etc/resolv.conf` when the host network is
shared.

Neither is placed where the caller mounted that target themselves. A mount of
their own there replaces this one rather than sitting under it. Applying it
last therefore does not take back the rule that among the caller's mounts the
order is theirs.

Every kind of mount counts, a raw mount as much as a bind, and so does a
link of the caller's at the target. A bind or a link of the caller's at a
directory above the target, such as `/etc`, counts too. That directory is the
caller's own, or where the link sends it, and the target would otherwise be
created there. A tmpfs there is the sandbox's own, and the file lands in it.

### Hiding files by name

[`hide_matching`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.hide_matching)
hides every entry beneath a directory whose name matches a pattern. It is for a
tree whose credentials are in files of a known name, wherever in it they are:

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

On the command line it is `--hide-matching DIR PATTERN`, once for each pattern.
Quote the pattern, or the shell expands it:

```sh
fcage --host-rootfs --bind "$PWD" "$PWD" --chdir "$PWD" \
    --hide-matching "$PWD" '.env*' --hide-matching "$PWD" '*.pem' -- make
```

In a profile it is a mount of its own kind:

```toml
[[mount]]
kind = "hide-matching"
target = "/home/user/project"
names = [".env*", ".npmrc", ".pypirc", ".netrc", "*.pem"]
```

A pattern is matched against one name, at any depth, as `fnmatch(3)` matches it.
`*` is any run of characters, a leading dot included. `?` is any one byte, and
`[a-z]` is a set. Case counts. An entry of any kind matches. A directory is
hidden whole, and a symbolic link has what it leads to hidden.

The build finds the entries, and each becomes a hide of its own.
`Cage::resolved_inputs` lists them, as `fcage --print-resolved` does. What the
patterns do not cover stays in view:

- **A file made after the build.** One the command creates, or that appears in
  the tree while it runs, is not hidden. A session's sandbox is built once, so
  this holds for every command in it.
- **The same content under another name.** A backup, a hard link, or a copy in a
  repository's history does not match.

A hidden file reads empty to every program. Git in the sandbox therefore reports
one it tracks as modified, such as the `.env.example` that `.env*` matches, and
`git commit -a` commits it empty. Name such a pattern more narrowly.

A mount later in the sequence is not looked into, so the hides go after the
binds. Where the build cannot list and search a directory, it cannot tell what
is there to hide. It refuses with `ConfigError::HideMatchingUnread`, which names
the directory. Hide that directory first, and it is not looked into. A directory another user has closed
to the caller is passed over instead, since a command with the caller's identity
alone cannot search it either.

### A read-only bind is a boundary

A read-only bind establishes both what the sandbox *sees* and what the command
*can do*. The command cannot remount it read-write, and a write to it answers
`EROFS`.

The kernel locks a mount's flags when it copies a mount tree into a new user
namespace, and [the nested user namespace](#the-nested-user-namespace) the
command enters before it execs is that copy. The lock is unconditional: it needs
no hardening, no capability drop, and no non-root identity, and it holds against
a command that is root of its own namespace with `CAP_SYS_ADMIN` and an
unfiltered `mount` syscall.

The same lock covers every restriction the sandbox's mounts carry — `nosuid` on
the root, `nodev` and `noexec` where the profile sets them — and it holds for
unmounting too: the command cannot detach an inherited mount to reveal what is
beneath it. What the command remains free to do is mount things of its own; those
mounts are its own, unlocked, and private to its mount namespace.

A mount protects what it covers wherever the command goes. It protects the name
it stands at from a process of its mount namespace alone, and only as far as the
directories above it hold still. [The mount filter](#the-mount-filter) keeps the
command in the namespace. The rest is the profile's. Renaming or removing a mount point fails with `EBUSY`, but
the kernel asks that only of the entry renamed. Renaming a directory above it
carries the mount away and frees the name for a new entry. So a path made
read-only where it stands, inside a writable bind, has its name held too. Once
the profile is in place, each directory between the path and the nearest mount
above it is bound onto itself, the topmost first. Renaming or removing one of
them then fails with `EBUSY`, and what is inside it stays as writable as it was.
A tree whose directories are held cannot be removed whole, so an `rm -rf` of one
fails at its last step. Each held directory is a mount of its own, so a `rename`
or a `link` from one into another fails with `EXDEV`, which `mv` answers with a
copy. A hold carries a copy of every mount beneath its directory, so a path adds
a mount for each directory held and one more for each mount beneath each of
them.

### The root is `nosuid`

The root mount carries `nosuid`, so a set-user-ID or set-group-ID binary in the
rootfs confers nothing on the command that executes it, and a file capability
recorded on one is ignored. This matters because a provisioned rootfs applies
the tree's permission bits verbatim: a Debian or Alpine root ships set-user-ID
binaries owned by in-namespace uid 0, which a non-root [run-as
identity](identity-maps.md#running-as-a-non-root-identity) would otherwise be
able to execute its way back through. The flag is locked by the nested entry
like every other, so the command cannot clear it.

The scope is the root and whatever the root bind carried with it. A caller's own
`bind` and `bind_ro` mounts keep inheriting their source's flags: a caller who
binds a host tree in order to run what is in it is entitled to a different
answer than the rootfs gets. A bind of what is only read takes `noexec` of its
own, as [Writable mounts that run nothing](#writable-mounts-that-run-nothing)
describes. Below Linux 5.12, which lacks `mount_setattr`, only
the root mount itself takes the flag, and a mount the root bind carried keeps
its own. No-new-privileges, which every non-root command runs with, covers both.
From 5.12 on, an `ENOSYS` from the call is a seccomp policy's, and the launch
fails at `SetupStep::NosuidRootfs`.

### A read-only root

A plain or an overlay root is mounted read-write, so what the command writes in it
stays in the tree or in the overlay's upper. [`read_only_rootfs(true)`], or
`read-only-rootfs = true` in a profile and `fcage --read-only-rootfs`, makes the
root read-only to the command. A write to it fails with `EROFS`, as root and as any
other identity, and the nested user namespace locks the flag as it locks a
read-only bind's.

The root becomes read-only once the profile is in place, so the launch still makes
the mount points missing in it. The mounts over it keep their own flags: `/tmp`,
`/dev/shm` and each writable bind stay writable, and are where such a command
writes.

A mount the host has beneath a plain rootfs comes with the bind. Each is made
read-only before the profile is mounted, so a mount point missing in one fails the
launch at `SetupStep::CreateMountTarget`. Below Linux 5.12, which lacks
`mount_setattr`, only the root mount itself is made read-only, and those keep their
own flags. A failure to make either read-only is `SetupStep::ReadOnlyRoot`.

The flag is on the sandbox's mount and not on the files. The tree on the host is as
writable as it was, to the host's own processes and to the command through a
writable bind that shows it part of the same tree. An empty root and the host's own
are read-only without the setting, which changes nothing there.

[`read_only_rootfs(true)`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.read_only_rootfs

### Writable mounts that run nothing

A command that can write a file can by default run it. [`noexec_writable(true)`], or
`noexec-writable = true` in a profile and `fcage --noexec-writable`, makes every
mount the command can write `noexec`. The command then runs what the sandbox was
given, from the read-only root and the read-only binds, and no program it wrote or
downloaded. [Running only the root's
programs](hardening.md#running-only-the-roots-programs) gives a profile built on it.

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

The managed `/tmp` and `/dev/shm`, each writable bind with every mount beneath it,
and each overlay mounted at a path take the flag. The nested user namespace locks it
there as it locks the others. Executing a file on such a mount fails with `EACCES`,
and mapping one executable fails with `EPERM`, which is how a shared library is
loaded. A read-only bind keeps its source's flags, and a tool directory bound
read-only over its own place in a writable tree runs as before.

`noexec` alone leaves the command three ways around it, which the launch and `build`
close:

- **A filesystem of its own.** A command that is root in a user namespace mounts one
  without the flag. It carries [the mount filter](#the-mount-filter), whatever its
  mounts rest on.
- **A file in memory.** It carries [the memfd filter](#the-memfd-filter).
- **A second view.** The flag is a mount's and not a directory's, so what is written
  at one mount runs wherever another shows the same directory without it. `build`
  refuses a profile that shows a host directory at one path writable and at another
  executable, with `ConfigError::NoexecWritableAliased`, which names both. A view
  that another mount or a hide covers is none, so a project bound writable at its own
  path in the host's root builds.

`build` also refuses a plain or an overlay root that is not [read-only](#a-read-only-root),
and a raw mount the setting does not reach. The kernel takes a raw mount's flags as
they are given, and none for a bind or a move, so a raw bind is refused, and so is a
filesystem or a remount without `MS_NOEXEC`. A filesystem mounted `MS_RDONLY` is
taken.

It governs what the kernel executes, which is less than what a command can be made
to do:

- An interpreter reads a script as data. `sh /work/script` and `python3 /work/x.py`
  run where `/work/script` does not. A sandbox that must run no script holds no
  interpreter.
- A program can write machine code into its own memory and jump to it, as a
  just-in-time compiler does. A sealed file in memory cannot be executed and can
  still be mapped executable, so a program can load code from one.
- A descriptor the command is handed keeps the flags of the mount it was opened on.
  A regular file given to the library as a standard stream, inherited or through
  `Stdio::Fd`, can be mapped executable through `/proc/self/fd`. `fcage` hands the
  command a pipe in place of a file.
- `build` compares host paths. Two paths that lead to one directory through a bind
  mount of the host's, or to one file through a hard link, are two to it, and it does
  not see into a raw mount.

[`Bind::noexec(true)`], or `noexec = true` in a profile's bind and `fcage`'s
`--bind-noexec` and `--ro-bind-noexec`, makes one bind `noexec` with every mount
beneath it, with this setting or without. It is for a read-only bind of input that
is data, which would otherwise run. By itself it says nothing of the sandbox's other
mounts: the command can copy a program out of the bind to one that runs it.

Either needs Linux 5.12. Below it `mount_setattr` is missing, a remount reaches
only the top mount of a bind, and the launch fails at `SetupStep::NoexecMount`, or at
`SetupStep::RemountReadOnly` for a read-only bind.

[`Bind::noexec(true)`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Bind.html#method.noexec
[`noexec_writable(true)`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.noexec_writable

### An empty root

[`empty_rootfs`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.empty_rootfs)
roots the sandbox on a tmpfs of its own rather than a host directory. It suits a
sandbox composed entirely from binds: the host's `/usr` read-only, a working
tree read-write, and the links a merged `/usr` layout expects. The launch writes
nothing on the host, and what it creates in the root goes with the sandbox.

The tmpfs is created detached and attached on top of the inherited root.
Mounted over a host directory instead, it would hide any bind source beneath
that directory. A lookup by absolute path does not cross a mount stacked on its
starting root, so every source still resolves on the host until the pivot.

Once the profile is in place, the root mount itself is made read-only, and only
it. The mounts the profile made keep their own flags. A writable bind and the
managed `/tmp` stay writable, and the command can write nowhere else. A place to
write elsewhere is a mount of its own: a bind, or a tmpfs added as a raw mount.

### The host's own root

[`host_rootfs`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.host_rootfs)
roots the sandbox on the host's own filesystem, the layout most agent sandboxes
are built on. Inside the sandbox's own mount namespace the launch clones the
host's mount tree, every mount in it included. It makes every mount of the clone
read-only, `nosuid` and `nodev`, and attaches the clone over the inherited root,
as the empty root is attached. The managed `/proc`, `/dev` and `/tmp` are
mounted over the host's, and the caller's mounts go on top. A working tree bound
writable is where the command writes, and nowhere else is writable but the
managed `/tmp`.

A device node of the host's opens only where a bind names it. A bind takes its
source from the host's tree as the namespace holds it, not from the clone. The
managed `/dev`'s devices and any the caller binds therefore work. A device left
in view by the clone alone does not open. The host's own `/dev` is left in view
that way where the managed one is off. One such device, `/dev/vhost-vsock`,
would otherwise reach the host's vsock services past the sandbox's network.

The host's tree holds the user's credentials and live sockets, and a read-only
mount does not stop a `connect` to a socket. So this root hides `/home`,
`/root`, `/run`, `/var/run`, and `/var/tmp` by default, as the first mounts after
the managed profile. A working tree beneath one of them is bound back in, and
its mount point is made inside the hidden directory. The managed `/proc`, `/dev`
and `/tmp` cover the host's own, and where one of them is turned off, the
host's is hidden in its place. The default hides are
listed in the [resolved inputs](embedding.md#recording-what-a-build-ran-under),
[`reveal`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.reveal)
takes one back, and `managed_mounts(false)` takes them all. Where `/var/run`
links to `/run`, as it does on most hosts, hiding `/var/run` hides `/run` too,
so the host's `/run` is shown only with both taken back.

Two parts of the host stay in view, and are disclosed rather than hidden. `/sys`
is the host's sysfs, read-only: it describes the host's devices and kernel
settings, and bubblewrap-based tools leave it in place too. It holds the host's
cgroup filesystem. On a host that does not mount it `nsdelegate`, that lets a
sandbox with a cgroup start a process outside it. Such a sandbox is refused
unless its seccomp policy refuses `clone3`, as [Limits on the whole
tree](hardening.md#limits-on-the-whole-tree) describes.

A socket anywhere outside the hidden paths stays in view through the read-only
tree. With the `hardening` feature, Landlock's [unix-socket
restriction](hardening.md#landlock-and-unix-sockets) is on by default for this
root and refuses a connection to it. On a kernel below Landlock ABI 9 the
default is dropped, and such a socket stays connectable.

Nothing is created on the host. A mount target outside every filesystem the
sandbox mounts must already exist, and `build` refuses one missing from the host
with `ConfigError::MountTargetMissing`. A target inside a hidden directory, the
managed `/tmp`, or another tmpfs of the sandbox's own is created as on any root.
It is made where its links lead. A target named through a link of the host's
into the hidden `/run` is made there, though nothing stands at the link's end. A
symbolic link of the caller's is made only inside such a filesystem.

With `Network::Host`, the host's `/etc/resolv.conf` is the sandbox's own and no
`resolv.conf` is bound. A `resolv.conf` that links into `/run` reads through the
hidden `/run`, and binding the file it links to at its own path brings it back.
`nameservers` places its file at that path, inside the hidden `/run`. The
sandbox reads it through the link, whether or not the host's own file is there.

The clone and its read-only marking need `mount_setattr`, which arrived in Linux
5.12. An older kernel fails the launch at `SetupStep::MountHostRoot`, since a
remount by path reaches only the top mount of a tree and would leave the rest of
the host writable.

## What a launch leaves in the root

A mount needs its target to exist, so the sandbox creates any that is
missing. What it creates divides in two.

A missing *directory* is a mount point, and it stays. It is created at the
mode of the directory it stands for — `1777` for `/tmp` and `/dev/shm`,
`0755` otherwise — so the tree is left holding the directory it would have
shipped, rather than one the mount's own mode happened to hide.

A missing *file* target is content the root never had — an empty
`/etc/resolv.conf`, an empty file where a binary is bound — present only for
its mount to cover. It is created at `0644` exactly, independent of the
launching process's umask. The sandbox reports each file it creates, and the
handle removes it once the sandbox is gone. That holds whether the sandbox ran
to completion, failed at launch, or never proceeded. Only that same file, still
empty and still a regular file, is removed. Anything that took its name or
gained content belongs to whoever put it there. The rule covers the managed
`resolv.conf` bind and the caller's own file binds alike.

Removal waits for the sandbox, because unlinking a file a bind covers unmounts
the bind in every mount namespace. A handle dropped while the sandbox runs
therefore leaves the file in the root. With a PID namespace the sandbox is gone
when its init exits. Without one it is gone when the command exits, and a
descendant still running then loses the bind.

Two sandboxes on one root can bind onto one such target. The first creates it,
and the second finds it. Each holds a shared lock on the file, and the handle
removes a file only under an exclusive lock, so neither unmounts the other's
bind. The file then stays in the root, since the sandbox that found it did not
create it. Without a PID namespace the second sandbox holds its lock only until
its command executes, so the protection ends there. A launch that finds the
lock refused, by a teardown removing the file, waits up to a second for it to
go and creates the file anew.

Two sandboxes on overlays sharing one upper take their locks on their own
overlays' files, which the handle's lock on the upper's file does not meet, so
the first sandbox's handle removes the file from the upper. The second keeps
its bind all the same: the bind stands on its own overlay's entry, which
removing the upper's file does not unmount.

A target the root already ships is never touched, whatever kind of entry it
is. A symbolic link is one such entry, and it is left as it is rather than
created through: the mount resolves it as the root intends. A root that ships
a link to a path it does not have — the shape `/etc/resolv.conf` takes on a
host running a resolver daemon — therefore has no target to bind onto, and the
launch reports a failed mount naming that bind rather than creating a file
somewhere the root did not ask for.

Two targets are outside the rule, because neither is a file in the root: one
created inside an earlier mount — under the `/tmp` tmpfs, or under a bind of
the caller's own — belongs to that mount rather than to the root, and for an
overlay root the created file lands in the upper, where the merged view's
writes go, and is removed from there. A target beneath an overlay mounted at a
path lands in that overlay's upper, and is removed from there the same way.

For an overlay, whether a target is already there is what the merged view
shows. A whiteout or an opaque directory in a higher layer hides what a lower
layer holds. A target created over a whiteout in the upper replaces it, and the
whiteout is restored once the target is removed.

## Failure reporting

Every stage shares a close-on-exec report pipe that the launch stage makes
before anything else. The caller is handed its read end alone, so nothing the
caller forks on another thread can hold the pipe open. If any step fails, the
failing stage writes a single 12-byte record —
the step, the `errno`, and the index of the item it concerned, all
little-endian — and exits; the write is atomic at that size, and the caller
surfaces it as a typed error naming the failed step and its subject: for a
mount step the mount it was assembling, for a resource limit the limit, and
for the exec step the command path. When `execve` succeeds, close-on-exec
closes the last write end: the caller reads end-of-file and knows the
command is running.

### Reading an `ENOENT` from the exec step

```console
sandbox setup failed while executing the command ("/usr/bin/build"): \
    No such file or directory (os error 2)
```

`execve` answers `ENOENT` in two distinct situations, and the kernel does
not distinguish them:

- **The command is not there.** The usual case, and the error names the path
  so a typo is visible in the message reporting it.
- **The command's ELF interpreter is not there.** A dynamically linked
  binary names its loader — `/lib/ld-musl-x86_64.so.1`, `/lib64/ld-linux-x86-64.so.2`
  — and the kernel reports a missing loader as `ENOENT` against the binary,
  not against the loader. So a command that plainly exists inside the rootfs
  can still fail this way: the rootfs is missing the loader, or the binary
  was built against a different libc than the rootfs provides, or a merged-usr
  symlink the loader path resolves through is absent.

The second reading is the one to reach for when the named path is present.
`ls -l` the path inside the sandbox to confirm it is there, then check the
interpreter the binary asks for — `readelf -l` on the host names it in the
`INTERP` segment — and confirm that path resolves inside the rootfs.

`spawn` blocks until the report pipe settles, so a returned handle always
means a running command, and a setup failure is always a typed error at the
point of launch. The command's exit status travels separately, over a
status pipe written by the supervisor, with full fidelity — an exit code
and a fatal signal are never conflated.

## The scope of the isolation

The sandbox presents the rootfs as `/` with the mount profile assembled
over it, and maps the calling user to root inside. The rootfs itself is
writable by the command wherever the calling user could write it, and mount
point directories created during setup persist there — see [What a launch
leaves in the root](#what-a-launch-leaves-in-the-root). The mount, PID, UTS, IPC,
cgroup, and — by default — network spaces are isolated.

The default profile is a rootless convenience for code you trust: a
controlled filesystem view, isolated namespaces, and a clean environment.
Hostile code calls for [the hardening layer](hardening.md); the default
profile alone is not a boundary against it.

### What the sandbox does not hide

Isolation is about what the command can *reach*, not about what it can learn.
The command reads its own mount table — `/proc/self/mountinfo`, and the
`/proc/mounts` symlink to it — and every line carries the host path the mount
came from:

```text
263 191 252:1 /home/alice/build/alpine-rootfs / rw,nosuid,noatime - ext4 ...
408 263 252:1 /tmp/build-inputs         /ro    ro,noatime         - ext4 ...
```

So a sandboxed command can read the calling user's name, the layout of the
build that started it, and the host path behind each bind. This is what every
bind-mount-based sandbox exposes — Docker and bubblewrap alike — and it follows
from binding host paths at all; closing it would take a mount over `mountinfo`
in a `/proc` of the sandbox's own, which is a larger mechanism than the
disclosure warrants.

`/proc/keys` is a disclosure of the same kind. It lists the description of every
key the calling user owns, wherever the key's permissions let its owner view it.
The command possesses none of those keys. It reads the contents only of one whose
permissions grant its owner reading. A launch the kernel refuses a keyring of its
own leaves the command possessing the caller's session keys, and listing them,
and refuses it every key syscall instead. See [The session
keyring](#the-session-keyring).

The init is a third. It is a fork of the calling process that runs no program
of its own, so `/proc/1/cmdline` and `/proc/1/comm` show the caller's command
line and name. A secret an application takes as an argument is therefore
readable inside the sandbox. On a host whose `/proc` has no `hidepid`, every
local user reads it too. Pass a secret through a file or a descriptor instead.

It is called out because the rest of the crate leans the other way. A
[`Terminal`](terminal.md) refuses to read the host's window size, `base_env`
exists so that no host variable reaches the command unasked, and `TERM` is the
caller's to state. None of that extends to the mount table: a command that wants
to know where it is running can find out. Where that matters — a build whose
output must not embed a path, code whose behaviour should not vary with one —
bind the inputs at stable in-sandbox paths and treat the mount table as one more
thing the command may read.
