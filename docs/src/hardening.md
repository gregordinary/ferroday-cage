# Hardening

The default sandbox is meant for code you trust. It gives the command its own
view of the filesystem, a clean environment and its own namespaces, but that
isn't enough to contain hostile code.

This chapter covers the settings that you add for untrusted code:

| Setting | What it limits |
| --- | --- |
| [Landlock](#landlock-filesystem-rules) | Which files, TCP ports and unix sockets the command can use |
| [Seccomp](#seccomp-syscall-filters) | Which system calls it can make |
| [Capability drops](#capability-drops) | What it can do as root inside the sandbox |
| [Denied network](#denied-network) | All network access, including loopback |
| [Resource limits](#resource-limits) | How much memory, processor time and so on it can use |

The first three need the library's `hardening` feature. The others are always
available. Each one is off until you set it, and applies to the command and
everything it starts.

[What this boundary does not cover](#what-this-boundary-does-not-cover) lists
what's left even with all of them on.

## Landlock filesystem rules

[`landlock_fs`] grants access to the files under a path. As soon as you grant
read, write or execute access to anything, the command can only do what your
grants allow. That includes listing, creating, removing and renaming entries.

```rust,no_run
# use ferroday_cage::{Cage, FsAccess};
# fn main() -> ferroday_cage::Result<()> {
let status = Cage::builder()
    .rootfs("/srv/rootfs/alpine")
    .command("/usr/bin/build")
    .landlock_fs(FsAccess::READ | FsAccess::EXECUTE, "/usr")
    .landlock_fs(FsAccess::READ | FsAccess::EXECUTE, "/lib")
    .landlock_fs(FsAccess::READ | FsAccess::WRITE, "/work")
    .build()?
    .run()?;
# let _ = status;
# Ok(())
# }
```

You can combine these kinds of access with `|`:

| [`FsAccess`] | What it allows |
| --- | --- |
| `READ` | Reading files and listing directories |
| `WRITE` | Writing files, and creating, removing and renaming entries |
| `EXECUTE` | Executing files |
| `RESOLVE_UNIX` | Connecting to the unix sockets under the path. See [Landlock and unix sockets](#landlock-and-unix-sockets) |

A file grant doesn't affect the network. Use a [network
rule](#landlock-network-rules) for that. Landlock also doesn't control a file's
metadata, as [What this boundary does not
cover](#what-this-boundary-does-not-cover) explains.

### Paths in a grant

Paths are the ones inside the sandbox, so they also cover your binds and the
`/proc`, `/dev` and `/tmp` mounts. For example, a grant to read and write `/tmp`
covers the sandbox's own `/tmp`. You can also grant a single file or device,
such as `/etc/hostname` or `/dev/null`.

No part of the path can be a symbolic link. Otherwise, a link in a root
filesystem that you don't fully trust could point the grant somewhere else. The
launch fails with `ELOOP` and says which grant it was. On a root with a merged
`/usr`, `/lib` is a link to `usr/lib`, so grant `/usr` instead.

### Older kernels

Landlock gained features over several kernel versions, called ABIs. If the
kernel doesn't support a file access right that you use, the rule is reduced to
what the kernel can enforce. If the kernel has no Landlock at all, the launch
fails. [`host::landlock_abi`] returns the kernel's ABI, or `None` if there's no
Landlock.

## Landlock network rules

[`landlock_net`] grants access to a TCP port. As soon as there's a network
grant, the command can only listen on and connect to the ports that you granted
for that. The filesystem isn't affected.

```rust,no_run
# use ferroday_cage::{Cage, FsAccess, NetAccess};
# fn main() -> ferroday_cage::Result<()> {
let status = Cage::builder()
    .rootfs("/srv/rootfs/alpine")
    .command("/usr/bin/proxy")
    .landlock_fs(FsAccess::READ | FsAccess::EXECUTE, "/usr")
    .landlock_fs(FsAccess::READ | FsAccess::EXECUTE, "/lib")
    .landlock_net(NetAccess::BIND, 8080)
    .landlock_net(NetAccess::CONNECT, 443)
    .build()?
    .run()?;
# let _ = status;
# Ok(())
# }
```

[`NetAccess`] has two values: `BIND` to listen on the port, and `CONNECT` to
connect to it. In the example, the command can listen on 8080 and connect to
HTTPS services on 443. A `BIND` grant for port `0` lets the kernel choose a free
port.

### What a network rule doesn't cover

A network grant only controls TCP. UDP, `AF_UNIX` and every other kind of socket
work as they would without the grant. Newer kernels also have Landlock rights for
UDP, but the library doesn't use them.

Multipath TCP and SMC sockets aren't covered either, but they fall back to TCP
if the other end doesn't support them. To close that gap, a network grant always
comes with [the network filter](how-the-sandbox-is-built.md#the-network-filter).
It refuses to create those sockets, and refuses the two system calls that could
create one without the filter seeing it.

The filter also stops a program from attaching an upper-layer protocol to a TCP
socket, because SMC can be turned on that way. This means that kernel TLS isn't
available with a network grant. The filter needs seccomp, even if the sandbox
uses the host's network.

### Older kernels

Network rules need Landlock ABI 4. If the kernel has an older Landlock, an
isolated sandbox starts without the network rule, because it still has its own
network namespace. If it has no Landlock at all, the launch fails. If your
command must not run without the rule, check [`host::landlock_enforces_net`]
first.

If nothing else limits the command's network access, the library refuses to go
on without the rule:

- With the host's network, or in a restriction, the build fails.
- With the [native network stack](userspace-networking.md),
  [`NetStack::attach`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStack.html#method.attach)
  fails, and so does `fcage --netstack`. The stack gives the namespace TCP
  access to the outside.

## Landlock scopes

The sandbox's namespaces stop the command from doing two things to your other
processes: sending them signals, and connecting to their abstract unix sockets.
If you turn off a namespace, the command can do one of them again:

- With [`pid_namespace(false)`], it can send signals to all of your user's
  processes, including your program.
- With [`Network::Host`], it can connect to abstract sockets on the host.

[`landlock_scope`] closes these again:

```rust,no_run
# use ferroday_cage::{Cage, LandlockScope};
# fn main() -> ferroday_cage::Result<()> {
let status = Cage::builder()
    .rootfs("/srv/rootfs/alpine")
    .command("/usr/bin/build")
    .pid_namespace(false)
    .landlock_scope([LandlockScope::Signal])
    .build()?
    .run()?;
# let _ = status;
# Ok(())
# }
```

[`LandlockScope`] has two values. `Signal` refuses signals to processes outside
the sandbox, and `AbstractUnixSocket` refuses connections to abstract sockets
that they created. The command and the processes it starts can still use both
among themselves. A scope isn't a grant, so it doesn't restrict files or ports.

Scopes need Landlock ABI 6 (Linux 6.12). If a namespace also covers the same
thing, a kernel with an older Landlock runs without the scope. If nothing else
does, the build fails with [`ConfigError::LandlockScopeUnenforceable`]. That's
the case for `Signal` with [`pid_namespace(false)`], and for
`AbstractUnixSocket` with [`Network::Host`]. [`host::landlock_enforces_scope`]
says whether the kernel supports a scope.

The [restriction fallback](restriction-fallback.md) has no namespaces, so it
turns both scopes on by default. On an older kernel, it runs without them. If
you set the scopes yourself, the build fails there instead.

### What a scope doesn't cover

A process can change the resource limits, scheduling and I/O priority of any
other process with the same user. No scope covers that. A command could lower
your program's `RLIMIT_CPU`, for example, and the kernel would then kill it. So
if the command shares the host's process IDs and has the `Signal` scope, the
launch also installs [the process
filter](how-the-sandbox-is-built.md#the-process-filter), which refuses these
calls. It also refuses them for the command's own threads and child processes,
unless a process refers to itself with an ID of 0. With a PID namespace, the
command can't name such a process, so there's no filter.

Some files in `/proc/<pid>` can also be written by any process with the same
user. `oom_score_adj` and `oom_adj` can make the kernel kill a process first
when memory runs out. `autogroup` can reduce its share of the processor.
`coredump_filter` and `clear_refs` are writable too.

Only a Landlock file rule stops that. If the command shares the host's process
IDs, grant read, write or execute access to something, and don't grant write
access under `/proc`. A grant of only `FsAccess::RESOLVE_UNIX` doesn't help,
because it doesn't restrict files.

## Landlock and unix sockets

Making a path read-only doesn't stop the command from connecting to a unix
socket there, and hiding a path only covers that one path. So the command can
connect to any other socket it can see, such as one in a directory that you
bound.

[`landlock_resolve_unix`] refuses those connections, for sockets that have a
path. Abstract sockets need a [scope](#landlock-scopes) instead. The command can
then only connect to these sockets:

- Those that it created, or that a process it started did.
- Those under a path where you granted [`FsAccess::RESOLVE_UNIX`].

```rust,no_run
# use ferroday_cage::{Cage, FsAccess};
# fn main() -> ferroday_cage::Result<()> {
let status = Cage::builder()
    .rootfs("/srv/rootfs/alpine")
    .bind("/run/egress", "/run/egress")
    .landlock_resolve_unix(true)
    .landlock_fs(FsAccess::RESOLVE_UNIX, "/run/egress")
    .command("/usr/bin/agent")
    .build()?
    .run()?;
# let _ = status;
# Ok(())
# }
```

This uses Landlock's `LANDLOCK_ACCESS_FS_RESOLVE_UNIX` right. It covers
`connect`, and `sendmsg` with an address, and a refused call gets `EACCES`.
Granting it doesn't restrict any other access to files.

If you have no grants to read, write or execute, renaming or linking a file from
one directory into another still works. The exception is moving something into a
path with this grant from outside it, which fails with `EXDEV`. Otherwise the
command could move a socket under the grant and then connect to it.

This setting is off by default in a sandbox. It's on for [the host's own
root](how-the-sandbox-is-built.md#the-hosts-own-root) and for a
[restriction](restriction-fallback.md), because the command can see the host's
sockets there.

It needs Landlock ABI 9. If you turn it on and the kernel doesn't support it,
the build fails with [`ConfigError::LandlockResolveUnixUnenforceable`]. To use
it only if it's available, check [`host::landlock_enforces_fs`] with
`FsAccess::RESOLVE_UNIX` first. Where it's on by default, it's just left out on
an older kernel, and the [resolved
inputs](embedding.md#recording-what-a-build-ran-under) say whether it applies.

## Seccomp syscall filters

[`seccomp`] limits which system calls the command can make. A [`SeccompPolicy`]
is one of these:

- **`Rules`**, a list of system calls made with [`SeccompRules`]. A deny-list
  refuses the calls in it. An allow-list refuses everything else, so it has to
  include every call that the command needs.
- **`Program`**, a compiled BPF program made of [`SockFilter`] instructions.
  It's installed as it is, for policies that come from another tool.

System calls are identified by their number on the host's architecture.
[`SeccompRules::syscall`] looks one up by name, such as `clone3`.

### The curated policy

[`SeccompRules::curated`] is a built-in deny-list of system calls that are
dangerous and that few programs need. It refuses mounting, creating or joining
namespaces, loading kernel modules, using the keyring, tracing, setting the
clock, reading the kernel log and more:

```rust,no_run
# use ferroday_cage::{Cage, SeccompPolicy, SeccompRules};
# fn main() -> ferroday_cage::Result<()> {
let status = Cage::builder()
    .rootfs("/srv/rootfs/alpine")
    .command("/usr/bin/convert")
    .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
    .build()?
    .run()?;
# let _ = status;
# Ok(())
# }
```

Most refused calls fail with `EPERM`. Three entries depend on the arguments:

- **`ioctl`** is only refused for `TIOCSTI` and `TIOCLINUX`, which can put input
  into a terminal.
- **`clone`** is only refused if it creates a namespace. Starting processes and
  threads works.
- **`unshare`** is refused if it creates a namespace, or has a flag that the
  list doesn't know. A kind of namespace added in a newer kernel is therefore
  refused too.

`clone3` fails with `ENOSYS`, for the reason that [Argument
conditions](#argument-conditions) gives.

This list is a convenient starting point. It doesn't contain hostile code by
itself. It can also grow in a new version of the library, if more calls turn out
to need refusing.

You can add your own rules to it. If you set an error for a call that's already
on the list, yours is used. It then applies to every use of the call, whatever
its arguments. To leave a call out, use [`SeccompRules::relax`]. For example, a
program that builds its own sandbox, such as a browser, needs `unshare` and
`clone`, and a debugger needs `ptrace`.

In a sandbox, the command also can't read the kernel log through `/dev/kmsg`,
because the managed `/dev` doesn't have it. A
[restriction](restriction-fallback.md) uses the host's `/dev`. If
`kernel.dmesg_restrict` is off, the command can read the log there, unless
Landlock rules prevent it.

### Argument conditions

With [`SeccompRules::rule`], a rule only applies if the call's arguments match.
An allow-list can allow `ioctl` for one request, and a deny-list can refuse
`socket` only for `AF_INET`:

```rust,no_run
# use ferroday_cage::{Cage, SeccompArg, SeccompPolicy, SeccompRules};
# const TIOCGWINSZ: u64 = 0x5413;
# fn main() -> ferroday_cage::Result<()> {
// Allow read, write, and ioctl, but ioctl only for the TIOCGWINSZ request.
let rules = SeccompRules::allowing([libc::SYS_read, libc::SYS_write])
    .rule(libc::SYS_ioctl, [SeccompArg::eq_dword(1, TIOCGWINSZ)]);
let status = Cage::builder()
    .rootfs("/srv/rootfs/alpine")
    .command("/usr/bin/convert")
    .seccomp(SeccompPolicy::Rules(rules))
    .build()?
    .run()?;
# let _ = status;
# Ok(())
# }
```

A real allow-list needs more calls than this one. It has to include `execve`,
because the launch uses that to start the command.

Each condition is a [`SeccompArg`], with the argument's position (0 to 5), a
width, a comparison and a value. If you list a call several times with different
conditions, any of them can match. If you also list it without conditions, it
always matches.

Choose the width that matches the argument's type in the kernel. Use the
`_dword` methods for an `int` or 32-bit flags, which compare the low 32 bits.
Use the `_qword` methods for a pointer or a 64-bit value. With the wrong width,
a value can hide in the bits that aren't compared. A `dword` value or mask that
doesn't fit in 32 bits is refused at build. The `masked_eq_*` methods test
individual flags, such as `CLONE_NEWUSER` in the flags of `clone`.

A filter can only see the arguments themselves, not the memory they point to.
`clone3` takes its flags in memory, so a rule on `clone` doesn't cover it.
Refusing `clone3` with `EPERM` breaks starting threads in glibc 2.34 and later.
Use [`SeccompRules::errno_for`] to return `ENOSYS` instead. The C library then
uses `clone`, where your rule applies:

```rust,no_run
# use ferroday_cage::{Cage, SeccompArg, SeccompPolicy, SeccompRules};
# const CLONE_NEWUSER: u64 = 0x1000_0000;
# fn main() -> ferroday_cage::Result<()> {
// No new user namespace through clone or unshare, and clone3's callers sent
// to clone.
let new_user_namespace = [SeccompArg::masked_eq_qword(0, CLONE_NEWUSER, CLONE_NEWUSER)];
let rules = SeccompRules::denying([])
    .rule(libc::SYS_clone, new_user_namespace)
    .rule(libc::SYS_unshare, new_user_namespace)
    .errno_for(libc::SYS_clone3, libc::ENOSYS as u16);
let status = Cage::builder()
    .rootfs("/srv/rootfs/alpine")
    .command("/usr/bin/build")
    .seccomp(SeccompPolicy::Rules(rules))
    .build()?
    .run()?;
# let _ = status;
# Ok(())
# }
```

You can't list the same call both here and as a rule, because only one of the
two could apply. The error has to be between 1 and 4095, both here and in
`SeccompAction::Errno`. The C library would take zero for success, and a larger
number for a result.

### Architectures

A `Rules` policy works on 64-bit hosts: `x86_64`, `aarch64` and `riscv64`. On
x86 and 32-bit arm, the build refuses one with
`ConfigError::SeccompUnsupportedArch`, but Landlock rules and capability drops
work.

A `Rules` policy only accepts system calls for the host's own architecture. If a
program makes a call for another one, it's killed. This happens to a 32-bit
program on a 64-bit host at its first call. [Host
requirements](host-requirements.md#architecture) has more on that.

If you write a `Program` yourself, check the architecture first, as the
library's own filters do. The library doesn't add that check.

If you run a root filesystem for another architecture through `qemu-user`, the
filter works. The system calls come from the emulator, which is a host program.
But the emulator can make different calls from the program itself, so an
allow-list that works natively can be too short. The curated policy works with
the example in [A foreign-architecture test
run](cross-architecture.md#where-the-architecture-is-decided-and-where-it-is-not).

[`host::seccomp_available`] says whether your process can install a filter at
all.

### The library's own filters

Every sandbox and restriction already has [the network
filter](how-the-sandbox-is-built.md#the-network-filter), unless you allow vsock
with `allow_vsock` and have no network grant. Your policy is installed after it.
If both refuse a call, the command gets your policy's error. For example,
`io_uring_setup` fails with `EPERM` with the curated policy, and with `ENOSYS`
without it.

### Reporting the filter's refusals

With [`seccomp_reports`], your program finds out about each call that the policy
refuses. The command still gets the same error as it would without the reports.
[`Running::take_seccomp_reports`] gives you the receiving end:

```rust,no_run
# use ferroday_cage::{Cage, SeccompPolicy, SeccompRules};
# fn main() -> ferroday_cage::Result<()> {
let cage = Cage::builder()
    .rootfs("/srv/rootfs")
    .command("/usr/bin/job")
    .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
    .seccomp_reports(true)
    .build()?;
let mut running = cage.spawn()?;
let reports = running.take_seccomp_reports().expect("the reports are made");
let reader = std::thread::spawn(move || {
    while let Ok(report) = reports.recv() {
        // denied mount to thread 48213 (mount): EPERM
        eprintln!("{report}");
    }
});
let status = running.wait()?;
reader.join().expect("the reader finishes");
# let _ = status;
# Ok(())
# }
```

If your program has an event loop, it can wait for the reports there instead of
on a thread, as [Reports and requests](embedding.md#reports-and-requests) shows.

Each [`SeccompReport`] has the system call, its six arguments as plain numbers,
and the error. It also says which thread made the call, and which program that
thread is running. Your program can use this to tell someone what stopped a
command. If the curated policy refused the call, you can offer to run the
command again with that call allowed by [`SeccompRules::relax`].

Some refusals aren't reported:

- **Calls that fail with `ENOSYS`.** That error tells the command that the call
  doesn't exist, so that it tries something else. The curated policy does this
  for `clone3`.
- **Calls that end the process or thread.** If your policy kills the command for
  a call, there's no report of it.
- **Calls that the library's own filters refuse.** Those filters take priority
  over a reported call, so the command gets their error. With reports on,
  `io_uring_setup` therefore fails with `ENOSYS` instead of `EPERM`.
- **Landlock's refusals.** The kernel only records those in its audit log, which
  needs privileges to read. The command sees `EACCES`, or `EXDEV` if it renames
  something across the edge of a grant.

A report also doesn't follow pointers. If an argument is a pointer, you only get
its value, because the command could change what it points to.

Reports have some costs and requirements:

- **Refused calls are slower.** Each takes about 4 µs instead of 1. After a
  burst of a thousand, your program handles a thousand a second, and the command
  waits. So a command that keeps making refused calls slows itself down and
  doesn't use up your processor time.
- **The policy has to allow `sendmsg`.** The launch uses it once, after the
  filter is installed, to send your program the descriptor for the reports. The
  build refuses a policy that doesn't allow it, or that depends on arguments the
  launch can't promise, such as the message's address. The curated policy allows
  it.
- **A process can only have one filter with reports.** If your program already
  runs under one, the launch fails with [`Error::SeccompListenerHeld`].
- **Your program has to keep running.** If it exits, refused calls still fail,
  but with `ENOSYS`.

The reports end when no process is left under the filter and you've read
everything in the queue. With a PID namespace, that's when the sandbox ends.
Without one, a process that the command left behind keeps them open.

This needs Linux 5.8. On an older kernel, the reports only end when your program
exits, so don't wait for the reader thread there.

The queue holds 1,024 reports. If it's full, new reports are dropped and
counted, so a slow reader never holds anything up. [`Reports::dropped`] returns
the count.

## Capability drops

By default, the command is root in its own user namespace and has every
capability there. They don't give it any power over the host, but they do inside
the sandbox. [`drop_all_capabilities`] removes all of them, and
[`keep_capabilities`] keeps only the ones you list:

```rust,no_run
# use ferroday_cage::{Cage, Capability};
# fn main() -> ferroday_cage::Result<()> {
let status = Cage::builder()
    .rootfs("/srv/rootfs/alpine")
    .command("/usr/sbin/service")
    .keep_capabilities([Capability::SysChroot])
    .build()?
    .run()?;
# let _ = status;
# Ok(())
# }
```

Some capabilities have no effect in a sandbox. Keeping `net-bind-service`, for
example, doesn't let the command listen on a port below 1024. [What the command
gives up](how-the-sandbox-is-built.md#what-the-command-gives-up) explains why.

The command can't get a dropped capability back by running another program. All
the capabilities that the running kernel has are dropped, even ones that are
newer than the library.

### What a drop changes for files

`CAP_DAC_OVERRIDE` and `CAP_DAC_READ_SEARCH` let a process ignore a file's
permissions. The kernel only allows that if the file's owner and group are both
in the [identity map](identity-maps.md). With the single-identity map, that
means files that belong to your own user and group. A range map adds the files
of the subordinate IDs.

So with these capabilities, the command can read a file of yours that its mode
doesn't let you read, even through a read-only bind. If your program doesn't run
as root, it can't do that with files that belong to the host's root, such as
`/etc/shadow`. If your program does run as root, it can.

Without them, the command has to follow the mode. But it can still change the
mode of your files with `chmod`, if it can write to them through a bind.

### What a drop doesn't cover

A command can create a new user namespace, and it has every capability in there.
They only apply to what that namespace creates, not to the sandbox. The [curated
seccomp policy](#seccomp-syscall-filters) stops the command from creating one.

### With a run-as identity

If you [run the command as a user other than
root](identity-maps.md#running-as-a-non-root-identity), it loses its
capabilities anyway. To let it have some, use `keep_capabilities` as well. The
build refuses `CAP_SETUID`, `CAP_SETGID` and `CAP_SETPCAP` in that case, because
the command could use them to become root in the sandbox again.

## Denied network

By default, the sandbox has its own network namespace with only a loopback
interface, so programs inside it can talk to each other. [`Network::None`]
leaves loopback off too. The command then can't use the network at all, not even
`127.0.0.1`. It can still connect to unix sockets that it can see, unless you
use [`landlock_resolve_unix`](#landlock-and-unix-sockets):

```rust,no_run
# use ferroday_cage::{Cage, Network};
# fn main() -> ferroday_cage::Result<()> {
let status = Cage::builder()
    .rootfs("/srv/rootfs/alpine")
    .command("/usr/bin/analyze")
    .network(Network::None)
    .build()?
    .run()?;
# let _ = status;
# Ok(())
# }
```

Both settings also have [the network
filter](how-the-sandbox-is-built.md#the-network-filter), which covers what a
network namespace doesn't.

## Resource limits

The settings above limit what the command can access. They don't limit how much
it can use. A command with no network, no capabilities and a strict seccomp
policy can still start processes without end, use up memory and fill the disk.

[`rlimit`] sets the kernel's limits for each process. Every process that the
command starts has the same limits:

```rust,no_run
# use ferroday_cage::{Cage, Resource, SeccompPolicy, SeccompRules};
# fn main() -> ferroday_cage::Result<()> {
let status = Cage::builder()
    .rootfs("/srv/rootfs/alpine")
    .command("/usr/bin/analyze")
    .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
    .drop_all_capabilities()
    // 64 processes, 512 MiB of address space, 64 MiB of file, 10 CPU seconds.
    .rlimit(Resource::Processes, 64, 64)
    .rlimit(Resource::AddressSpace, 512 << 20, 512 << 20)
    .rlimit(Resource::FileSize, 64 << 20, 64 << 20)
    .rlimit(Resource::CpuTime, 10, 10)
    .build()?
    .run()?;
# let _ = status;
# Ok(())
# }
```

Each call takes a [`Resource`] with a soft and a hard limit, in that resource's
unit. Use `Limit::UNLIMITED` for no limit. The build refuses a soft limit above
the hard one. If you set the same resource twice, the last one counts.

A command can raise its soft limit up to the hard one, as `ulimit -S` does. It
can't raise the hard limit. So to hold a command to a limit, set both to the
same value, as the example does. A lower soft limit is for a command that
cooperates. For example, `cpu-time` sends `SIGXCPU` at the soft limit, which a
program can catch, and `SIGKILL` at the hard one.

These are the resources. A profile's `[rlimit]` table and the `--rlimit` flag
use the same names:

| Name | Kernel limit | Unit |
| --- | --- | --- |
| `address-space` | `RLIMIT_AS` | bytes of mapped address space |
| `core-dump` | `RLIMIT_CORE` | bytes |
| `cpu-time` | `RLIMIT_CPU` | seconds of CPU time |
| `data` | `RLIMIT_DATA` | bytes of heap and anonymous mappings |
| `file-size` | `RLIMIT_FSIZE` | bytes, the largest file created |
| `locked-memory` | `RLIMIT_MEMLOCK` | bytes lockable into RAM |
| `open-files` | `RLIMIT_NOFILE` | one past the highest descriptor |
| `pending-signals` | `RLIMIT_SIGPENDING` | queued signals |
| `processes` | `RLIMIT_NPROC` | processes and threads |
| `stack` | `RLIMIT_STACK` | bytes of main-thread stack |

Three of them can surprise you:

- **`address-space`** counts everything that's mapped, not the memory in use.
  Many language runtimes map far more than they use, and hit this limit early.
- **`open-files`** has to be at least 24 if you use [reports of seccomp
  refusals](#reporting-the-filters-refusals). Without a PID namespace, it can
  need to be higher. The build refuses a limit that's too low, and the error
  says what it needs.
- **`processes`** isn't always counted for the sandbox by itself, as the next
  section explains.

### What the process limit counts

The kernel counts processes per user. Which ones it includes depends on the
kernel and the sandbox:

| Where the command runs | What's counted |
| --- | --- |
| A sandbox, from Linux 5.14 | The sandbox's own processes |
| A sandbox, on Linux 5.6 to 5.13 | All of the processes on the host with the same user ID. By default, that includes your own |
| A restriction | All of your user's processes on the host |

On the older kernels, a [range identity map](identity-maps.md) with a non-root
run-as identity gives the command a host user ID of its own. `pending-signals`
is counted in the same way.

The kernel doesn't apply this limit to the host's root. If your program runs as
root, the command does too, both with the single-identity map and in a
restriction. The build then refuses a `processes` limit with
`ConfigError::RlimitRootExempt`. Use a cgroup's `pids-max` instead.

### Setting limits outside the builder

On the command line, use `--rlimit RESOURCE=SOFT[:HARD]` as often as you need.
For example, `--rlimit processes=64 --rlimit cpu-time=10:11` sends `SIGXCPU`
after ten seconds and `SIGKILL` after eleven.

In a [profile](profiles.md#resource-limits-in-a-profile), use an `[rlimit]`
table. One value sets both limits, and `{ soft, hard }` sets them separately.
You can also use `"unlimited"`:

```toml
[rlimit]
processes = 64
address-space = 536870912
file-size = 67108864
cpu-time = 10
```

### Limits on the whole tree

An `rlimit` applies to each process by itself, so it can't limit what all of
them use together. A cgroup can. It limits the memory, the number of processes
and the processor time of the whole tree.

[`cgroup_parent`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.cgroup_parent)
gives each launch its own cgroup, inside a directory that your user is allowed
to manage.
[`cgroup_limit`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.cgroup_limit)
sets the limits:

```rust,no_run
# use ferroday_cage::{Cage, CgroupLimit};
# fn main() -> ferroday_cage::Result<()> {
let output = Cage::builder()
    .rootfs("/srv/rootfs/alpine")
    .command("/usr/bin/analyze")
    .cgroup_parent("/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/sandboxes.scope")
    .cgroup_limit(CgroupLimit::MemoryMax(512 << 20))
    .cgroup_limit(CgroupLimit::MemorySwapMax(0))
    .cgroup_limit(CgroupLimit::PidsMax(64))
    .cgroup_limit(CgroupLimit::cpu_max(50_000, 100_000))
    .build()?
    .output()?;
if let Some(usage) = output.usage {
    println!("peak memory of the whole tree: {:?}", usage.cgroup_peak_memory_bytes);
    println!("OOM kills: {:?}", usage.cgroup_oom_kills);
    println!("processes refused at pids-max: {:?}", usage.cgroup_refused_processes);
}
# Ok(())
# }
```

These are the limits. A profile's `[cgroup]` table and `fcage --cgroup` use the
same names:

| Name | File | Unit |
| --- | --- | --- |
| `memory-max` | `memory.max` | bytes the tree uses at most |
| `memory-swap-max` | `memory.swap.max` | bytes of swap the tree uses at most |
| `pids-max` | `pids.max` | processes and threads at once |
| `cpu-max` | `cpu.max` | microseconds of processor time per period |
| `cpu-weight` | `cpu.weight` | a share against siblings, from 1 to 10000 |

```toml
[cgroup]
parent = "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/sandboxes.scope"
memory-max = 536870912
pids-max = 64
cpu-max = { quota = 50000, period = 100000 }
```

#### Getting a cgroup

The parent has to be a cgroup v2 directory where your user can create cgroups.
You don't need root for that. `systemd-run --user --scope -p Delegate=yes` runs
a command in one.

A cgroup can't both contain processes and turn on controllers for the cgroups
inside it. So if your program runs in the parent, move it into a child cgroup
first. The library doesn't do this for you.
[`host::own_cgroup`](https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.own_cgroup.html)
returns the cgroup that your process is in. In a shell, read
`/proc/self/cgroup`:

```sh
systemd-run --user --scope -p Delegate=yes sh -c '
    parent=/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)
    mkdir "$parent/caller"
    echo 0 > "$parent/caller/cgroup.procs"
    exec fcage --cgroup-parent "$parent" --cgroup memory-max=536870912 \
        --cgroup pids-max=64 --rootfs /srv/rootfs/alpine -- /usr/bin/analyze'
```

If your program has several threads, one that's already exiting stays behind in
the parent until it's gone, and the launch fails until then. Wait until the
parent's `cgroup.threads` is empty before you launch.

#### If the limits can't be applied

A launch never quietly runs without its limits. It fails with
`Error::CgroupRefused`, and a `CgroupRefusal` says why:

- The parent doesn't exist, or isn't in a cgroup v2 filesystem.
- The cgroup filesystem is mounted read-only. This is the default [inside a
  container](running-in-a-container.md#a-read-only-cgroup-filesystem).
- Your user isn't allowed to manage the parent.
- The parent doesn't have a controller that a limit needs, or it contains
  processes.
- The kernel doesn't have the file for a limit.
- Your program can't move a process into the parent. The kernel only allows that
  if you can write to `cgroup.procs` in the nearest cgroup that contains both
  your program and the parent.

To check before a launch, call
[`host::cgroup_blocker`](https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.cgroup_blocker.html).
It creates a cgroup, moves a short-lived process into it, and removes it again.

The build refuses a value that the kernel wouldn't accept, and a limit with no
parent.

If some of your hosts don't have a cgroup for you, turn off that last check with
[`cgroup_required(false)`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.cgroup_required).
In a profile, that's `required = false`, and on the command line it's
`--no-cgroup-required`. If there's no parent, the command then runs without the
limits. The [resolved inputs](embedding.md#recording-what-a-build-ran-under)
report them as `ResolvedCgroup::NotApplied`, and `fcage` says so on standard
error. If that's all you want to know, call
[`Cage::resolved_cgroup`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Cage.html#method.resolved_cgroup).
If you do name a parent, it still has to work.

You can add `[rlimit]` limits for the hosts without a cgroup:

```toml
[rlimit]
data = 4294967296
processes = 1024

[cgroup]
required = false
memory-max = 4294967296
pids-max = 1024
```

#### What else the cgroup gives you

- **Usage of the whole tree.** `ResourceUsage` also has the tree's processor
  time, peak memory, peak number of processes, and how often the kernel killed
  one for using too much memory. This includes processes that ended up outside
  the sandbox. It works for a sandbox that you killed too. Peak memory needs
  Linux 5.19. If the kernel or the parent can't provide a number, it's `None`.
- **A kill that ends every process.** From Linux 5.14, `Running::kill` and
  `KillHandle::kill` also use `cgroup.kill`. Without a PID namespace, this is
  what ends the processes that the command left behind.
- **Pausing.** `Running::pause` stops every process in the sandbox at once, and
  `Running::resume` lets them continue. See [Pausing a
  sandbox](process-model.md#pausing-a-sandbox).

#### Removing the cgroup

The handle removes the cgroup when the command has finished and no processes are
left in it.

Without a PID namespace, some can still be running at that point, and the cgroup
stays. If you kill the sandbox, the last handle to be dropped, including the
kill handles, waits up to five seconds for them to exit. It removes the cgroup
once they have. This needs Linux 5.14. The same happens if you tied the sandbox
to your program with `stop_with_caller`.

If neither applies and processes are still running when the last handle is
dropped, the cgroup stays, and you have to remove it. Wait for the processes to
end, or write `1` to its `cgroup.kill`. Then use `rmdir` on the `sandbox`
directory inside it, and on the cgroup itself.

#### How the limits are protected

Each launch creates two cgroups: `fcage-<unique>`, which has the limits, and
`sandbox` inside it, where the processes run. The launch moves itself into the
inner one before it creates any namespace, so the sandbox's cgroup namespace
starts there.

This matters because the files of a cgroup belong to the user who created it,
and on the host the command runs as your user. If the command mounts the cgroup
filesystem itself, the inner cgroup is all it can see. It can't change the
limits or move itself out.

The command can create cgroups of its own inside the inner one. There can be up
to 512 cgroups below `fcage-<unique>`, up to 16 levels deep. Past that, creating
one fails with `EAGAIN`. If the command leaves one behind, the launch's cgroups
can't be removed.

Showing the host's cgroup filesystem to the command weakens this protection:

- **A writable bind** lets the command change its limits and leave the cgroup.
  Don't do this.
- **A read-only view** can let it start a process in another cgroup, with
  `clone3` and `CLONE_INTO_CGROUP`. The [host's own
  root](how-the-sandbox-is-built.md#the-hosts-own-root) includes such a view,
  and so does a bind of a directory at, above or below a cgroup mount.

Most hosts prevent the second one, because systemd mounts the cgroup filesystem
with the `nsdelegate` option. If a host doesn't, the build only accepts such a
view if the command can't use `clone3`. The curated seccomp policy and the mount
filter both take care of that. Otherwise, it fails with
`ConfigError::CgroupHierarchyInView`, which says which view is the problem.

A [restriction](restriction-fallback.md#cgroups) shares the host's cgroup
namespace, so it has its own rules.

## Running only the root's programs

Some services run a few programs that they know on input that they don't, such
as converting an uploaded file. You can set up a sandbox that has those programs
and won't execute any others. This doesn't suit a compiler or a coding agent,
which have to run what they create.

It takes three settings:

- **A provisioned root filesystem** with only the packages you need, and what
  they depend on.
- **[`read_only_rootfs`](how-the-sandbox-is-built.md#a-read-only-root)**, so
  that the command can't change it.
- **[`noexec_writable`](how-the-sandbox-is-built.md#writable-mounts-that-run-nothing)**,
  so that nothing can be executed from the places where the command can write.

### What it does not stop

- **Scripts.** If the root filesystem has an interpreter, it can run any script
  that it can read. A shell is one, and most distributions' packages include
  one.
- **Code in memory.** If an attacker takes over a program, their code can run
  without ever being in a file. The same is true of an interpreter that can call
  C functions.
- **Programs in a read-only bind.** `noexec_writable` only covers the places
  where the command can write. If other people can put files in a directory that
  you bind read-only, the command can execute them. [Passing the
  input](#passing-the-input) shows how to avoid that.

So these three settings don't contain a program that's been taken over. For
that, also use the denied network, a seccomp policy and the limits in this
chapter.

### What each restriction refuses

This table compares `noexec_writable` with other settings, each used by itself.
The rows are ways to run a program that the command wrote to a writable
directory:

| | [`noexec_writable`] | Landlock without `EXECUTE` | Curated seccomp | No capabilities |
| --- | --- | --- | --- | --- |
| Execute the file | refused | refused | runs | runs |
| Give the file to the dynamic loader | refused | runs | runs | runs |
| Load it as a shared library | refused | runs | runs | runs |
| Execute a file in memory | refused | runs | runs | runs |
| Mount a filesystem and execute from it | refused | refused | refused | refused |
| The same, in a new user namespace | refused | refused | refused | runs |
| Give a script to its interpreter | runs | runs | runs | runs |

`noexec_writable` includes [the mount
filter](how-the-sandbox-is-built.md#the-mount-filter), which refuses both of the
rows about mounting. A sandbox can have that filter for other reasons too. The
other columns are for a sandbox without it.

Landlock is still useful along with `noexec_writable`, because it can limit
which of the root's own programs the command can execute. These grants only
allow `pdftotext`, and the loader that starts it:

```toml
[[hardening.landlock-fs]]
access = "r"
path = "/"

[[hardening.landlock-fs]]
access = "rw"
path = "/job"

[[hardening.landlock-fs]]
access = "rx"
path = "/usr/bin/pdftotext"

[[hardening.landlock-fs]]
access = "rx"
path = "/lib/ld-musl-x86_64.so.1"
```

Executing `/bin/sh` then fails with `EACCES`. But the command can still pass
another program in the root to the loader, and that works.

### A profile for it

The repository has a ready-made profile,
`crates/ferroday-cage/examples/fixed-programs.toml`. It combines the last two
settings with no network, the curated seccomp policy, a size for `/tmp` and
`/dev/shm`, and resource limits.

Create the root filesystem once:

```sh
fcage --rootfs "$ROOT" --provision-alpine v3.23 --alpine-include poppler-utils
```

Then launch a new sandbox for each file, with a directory for the input and the
output:

```sh
fcage --profile crates/ferroday-cage/examples/fixed-programs.toml \
    --rootfs "$ROOT" --bind "$JOB" /job --timeout 60 \
    -- pdftotext /job/report.pdf /job/report.txt
```

The profile's cgroup limits only apply if you add `--cgroup-parent`. Without it,
`fcage` tells you that they don't, and the memory limit applies to each process
separately. See [Limits on the whole tree](#limits-on-the-whole-tree).

### Passing the input

`/job` is writable, so nothing in it can be executed, but the command can change
the input file. If it shouldn't, bind the file read-only and `noexec`:

```sh
--ro-bind-noexec "$FILE" /in/report.pdf
```

Don't use a plain `--ro-bind` for input, because the command could then execute
it. If the same file or directory is also in a writable bind, the build refuses
`--ro-bind` and only accepts `--ro-bind-noexec`.

If the program can read standard input, you don't need a mount at all. Use
`--stdin inherit` and redirect the file. `fcage` passes it on through a pipe.

### What stops working

A program that writes code to a file and then executes it fails:

- `go run`, a compiler's output, and a `cargo` build with a build script or
  tests, if they write to `/tmp` or a writable bind.
- A shared library in a writable place, such as a Python package with a compiled
  extension that the command installs itself. Install it in the root filesystem,
  or bind it read-only.
- A script executed by its path. `sh script` works, but `./script` doesn't.
- `memfd_create` without `MFD_NOEXEC_SEAL`, in programs that don't use the flag
  yet.

These all still work: Python's `ctypes` callbacks and `multiprocessing`, a
virtual environment whose `python` is a link to the root's, and Node's
just-in-time compiler.

## What this boundary does not cover

Even with all five settings from the table at the top of this chapter, these
four things are left:

- **Disk space and disk speed.** The limits cover memory, processes and
  processor time. To limit disk speed, set the `io` controller on the cgroup
  parent. To limit disk space, use quotas on the filesystem that has the root.
- **The root filesystem.** The command is root in the sandbox and can change
  anything in the root filesystem that you could change on the host. To prevent
  it, use [`read_only_rootfs`](how-the-sandbox-is-built.md#a-read-only-root), or
  an [overlay](provisioning.md#keeping-a-provisioned-root-pristine) that you can
  throw away. Landlock grants can also limit where it writes. If the command
  makes a file set-user-ID, that has no effect in the sandbox. On the host it
  does, as [Who can reach a root](provisioning.md#who-can-reach-a-root)
  explains.
- **Programs that the command writes.** By default, the command can execute
  anything it can write, including programs it downloads. A Landlock rule
  without execute access isn't enough, because the command can pass the file to
  the dynamic loader. [Running only the root's
  programs](#running-only-the-roots-programs) shows how to stop it for native
  programs. Scripts still run if there's an interpreter.
- **File metadata, under Landlock.** Landlock controls what's in a file, but not
  its mode, owner, extended attributes or timestamps. For example, with a
  read-only grant over a writable bind of your home directory, the command can
  still make your files world-writable. If the metadata matters, bind the
  directory read-only, or don't bind it at all.

Landlock also doesn't control truncating a file before ABI 3 (Linux 6.2), or
`ioctl` on devices before ABI 5 (Linux 6.10).

## In a profile

With the `serde` feature, you can put all of these settings in a
[profile](profiles.md) and keep it in version control:

```toml
[hardening]
keep-caps = ["sys-chroot"]
seccomp = "curated"

[[hardening.landlock-fs]]
access = "rx"
path = "/usr"

[[hardening.landlock-net]]
access = "c"
port = 443
```

[Hardening in a profile](profiles.md#hardening-in-a-profile) describes the whole
table. A library that was built without the `hardening` feature refuses the
profile, so the restrictions aren't lost without you noticing.

## On the command line

| Flag | What it does |
| --- | --- |
| `--landlock-fs LETTERS PATH` | Grants file access. The letters are `r`, `w`, `x` and `u`, for `READ`, `WRITE`, `EXECUTE` and `RESOLVE_UNIX` |
| `--landlock-ro PATH`, `--landlock-rw PATH` | The same as `rx` and `rwx` |
| `--landlock-unix PATH` | The same as `u` |
| `--landlock-bind PORT`, `--landlock-connect PORT` | Grant access to a TCP port |
| `--landlock-scope LIST` | Sets the scopes |
| `--landlock-resolve-unix`, `--no-landlock-resolve-unix` | Turns the unix-socket restriction on or off |
| `--seccomp curated` | Uses the curated policy. The deny flags add to it |
| `--seccomp-allow LIST` | Allows only these system calls, and refuses all others. Can't be combined with `curated` or the deny flags |
| `--seccomp-deny LIST` | Refuses these system calls |
| `--seccomp-allow-rule`, `--seccomp-deny-rule` | The same two, with conditions: `'ioctl arg=1 len=dword op=eq value=0x5413'` |
| `--seccomp-errno clone3=ENOSYS` | Chooses the error for one call |
| `--seccomp-relax LIST` | Leaves calls out of the curated policy |
| `--seccomp-reports` | Prints each refused call to standard error |
| `--drop-caps`, `--keep-caps LIST` | Set the capabilities |
| `--deny-net` | Turns off all networking |

The conditions use the same words as a profile's `arg` entries, except that
`arg=` is the position, which a profile calls `index`.

## Order and interaction

The settings are applied just before the command starts, after the sandbox has
its new root. They only affect the command, not the sandbox's init or
supervisor. The order is:

1. The command enters its [nested user
   namespace](how-the-sandbox-is-built.md#the-nested-user-namespace). This
   resets its capabilities, so the capability drop has to come later.
2. The library's own filters are installed, such as the network filter.
3. If a non-root identity keeps some capabilities, the settings that allow this
   are locked.
4. The no-new-privileges flag is set, and the Landlock rules are applied. This
   happens while the process is still root in the sandbox, so that it can open
   the paths in your grants.
5. The command switches to its run-as identity, if you set one. The switch sets
   the no-new-privileges flag as well, so a sandbox with an identity and no
   hardening has it too.
6. Capabilities are dropped.
7. The seccomp policy is installed last, so it doesn't apply to any of the steps
   before it.

The limits from `rlimit` are set before the seccomp policy, so the policy can't
block them. The limit on open files is set after the other limits, once the
launch has opened its own files.

If a host doesn't support user namespaces, the launch fails. You can use [the
restriction fallback](restriction-fallback.md) there instead, which applies
Landlock rules and seccomp policies without a sandbox.

[`noexec_writable`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.noexec_writable
[`landlock_fs`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.landlock_fs
[`landlock_net`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.landlock_net
[`FsAccess`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.FsAccess.html
[`NetAccess`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetAccess.html
[`seccomp`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.seccomp
[`SeccompPolicy`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.SeccompPolicy.html
[`SeccompRules`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.SeccompRules.html
[`SeccompRules::relax`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.SeccompRules.html#method.relax
[`seccomp_reports`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.seccomp_reports
[`Running::take_seccomp_reports`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Running.html#method.take_seccomp_reports
[`SeccompReport`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.SeccompReport.html
[`Error::SeccompListenerHeld`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.Error.html#variant.SeccompListenerHeld
[`Reports::dropped`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Reports.html#method.dropped
[`SeccompRules::rule`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.SeccompRules.html#method.rule
[`SeccompRules::curated`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.SeccompRules.html#method.curated
[`SeccompRules::syscall`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.SeccompRules.html#method.syscall
[`SeccompArg`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.SeccompArg.html
[`SockFilter`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.SockFilter.html
[`drop_all_capabilities`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.drop_all_capabilities
[`keep_capabilities`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.keep_capabilities
[`Network::None`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.Network.html
[`Network::Host`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.Network.html
[`pid_namespace(false)`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.pid_namespace
[`rlimit`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.rlimit
[`Resource`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/limits/enum.Resource.html
[`landlock_scope`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.landlock_scope
[`LandlockScope`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.LandlockScope.html
[`SeccompRules::errno_for`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.SeccompRules.html#method.errno_for
[`ConfigError::LandlockScopeUnenforceable`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.ConfigError.html
[`landlock_resolve_unix`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.landlock_resolve_unix
[`FsAccess::RESOLVE_UNIX`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.FsAccess.html#associatedconstant.RESOLVE_UNIX
[`ConfigError::LandlockResolveUnixUnenforceable`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.ConfigError.html#variant.LandlockResolveUnixUnenforceable
[`host::landlock_abi`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.landlock_abi.html
[`host::landlock_enforces_fs`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.landlock_enforces_fs.html
[`host::landlock_enforces_net`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.landlock_enforces_net.html
[`host::landlock_enforces_scope`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.landlock_enforces_scope.html
[`host::seccomp_available`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.seccomp_available.html
