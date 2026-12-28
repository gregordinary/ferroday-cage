# Host requirements

ferroday-cage needs Linux 5.6 or later, with unprivileged user namespaces turned
on. It doesn't install a setuid program or run a daemon, so the kernel has to
let an ordinary user create the namespaces.

Linux 5.6 is the minimum because of the `openat2` system call. The library uses
it to keep mounts inside the sandbox's root filesystem, and to stop an archive
from writing outside the directory it's unpacked into.

To check a host, run `fcage --host-report` on it. The report says what works,
and gives a reason for anything that doesn't. [Checking a
host](#checking-a-host) explains the output.

## What a launch needs

A default sandbox needs four things from the host: user namespaces, seccomp
filters, a program that the kernel considers dumpable, and [a fully visible
procfs](#a-fresh-procfs).

### User namespaces

Most desktop and server distributions allow unprivileged user namespaces. These
settings block them:

| Configuration | Effect |
| --- | --- |
| `kernel.unprivileged_userns_clone = 0` | Blocks them completely. This setting is a patch found on Debian and related distributions. |
| `user.max_user_namespaces = 0` | Blocks them completely, by setting the limit to zero. |
| `user.max_user_namespaces = 1` | Allows the sandbox's own user namespace but not the nested one that its command runs in. Every running sandbox uses two. See [The nested user namespace](how-the-sandbox-is-built.md#the-nested-user-namespace). |
| `kernel.apparmor_restrict_unprivileged_userns = 1` | Only lets programs use them if an AppArmor profile allows it. Other programs can create one, but they have no capabilities in it, so the launch fails at the first step that needs one. This is the default on Ubuntu 23.10 and later. `fcage` ships with [an AppArmor profile](apparmor-profile.md) that allows it. |
| Container seccomp profiles | Most container runtimes refuse `unshare` with `EPERM` by default, so a sandbox can't start inside the container. [Running inside a container](running-in-a-container.md) shows what to add to the profile. |

### Seccomp filters

Every sandbox and every restriction installs a seccomp filter that refuses
vsock, because network namespaces don't cover it. If you turn that off with
`allow_vsock`, the filter is still installed if you have a Landlock network
grant. It then refuses the kinds of socket that the grant doesn't cover. See
[The network filter](how-the-sandbox-is-built.md#the-network-filter).

The launch fails at `SetupStep::InstallNetworkFilter` if the kernel was built
without `CONFIG_SECCOMP_FILTER`, or if a container's seccomp profile refuses the
`seccomp` system call. To check for both, call
[`host::seccomp_available`](https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.seccomp_available.html),
which tries to install a filter in a short-lived child process. The Debian and
Alpine provisioners run package scripts in sandboxes like these, so they make
the same check before they download anything.

Four other filters are only installed in some cases:

- **[The mount filter](how-the-sandbox-is-built.md#the-mount-filter)** is for
  sandboxes with a mount inside a tree that the command can write to, such as a
  read-only path in a writable bind. Sandboxes with `noexec_writable` have it
  too. If it can't be installed, the launch fails at
  `SetupStep::InstallMountFilter`.
- **[The memfd filter](how-the-sandbox-is-built.md#the-memfd-filter)** is for
  sandboxes with `noexec_writable`. If it can't be installed, the launch fails
  at `SetupStep::InstallMemfdFilter`.
- **[The process filter](how-the-sandbox-is-built.md#the-process-filter)** is
  for commands that have the Landlock signal scope and share a PID namespace
  with other processes. If it can't be installed, the launch fails at
  `SetupStep::InstallProcessFilter`.
- **A keyring filter** is for hosts where the kernel can't give the sandbox its
  own session keyring. Either the kernel doesn't support keys, or a seccomp
  policy refuses `keyctl`. This applies to restrictions too. If it can't be
  installed, the launch fails at `SetupStep::ReplaceSessionKeyring`. See [When
  the join is refused](how-the-sandbox-is-built.md#when-the-join-is-refused).

### A dumpable caller

A process can stop the kernel from dumping its memory. It does this by setting
`PR_SET_DUMPABLE` to 0, or by changing its credentials the way a set-user-ID
program does. The files under `/proc/<pid>` then belong to root, both for that
process and for any that it forks. Setting up an identity map means writing some
of those files.

If your program is in that state, a launch fails with `Error::NotDumpable`
before it forks anything. Exporting a root filesystem, copying files into one
and removing one fail too, with `ProvisionError::NotDumpable`, if you use the
single-identity map. The exception is a program that's root in its user
namespace. A restriction doesn't have an identity map, so it isn't affected.

### Optional features

Some features need more from the host. You only need these if you use them:

| Feature | What it needs | How to check |
| --- | --- | --- |
| A [range of user and group IDs](identity-maps.md), if your program isn't privileged | `newuidmap` and `newgidmap` from the shadow suite, and a subordinate ID allocation | [`host::range_map_blocker`](https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.range_map_blocker.html) |
| An [overlay root](#overlay-roots) | A kernel that allows unprivileged overlay mounts, and a filesystem with `user.*` extended attributes for the upper layer | [`host::overlay_blocker`](https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.overlay_blocker.html) |
| [Limits on the whole tree](hardening.md#limits-on-the-whole-tree) | A cgroup v2 directory that your user is allowed to manage | [`host::cgroup_blocker`](https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.cgroup_blocker.html) |
| The [native network stack](userspace-networking.md#the-native-stack) | `/dev/net/tun` | `host::tun_blocker` |

## Where it runs

Each row of this table was tested by launching sandboxes there:

- **Sandbox** is a full launch, with namespaces, seccomp and a cgroup namespace.
- **Network** is the [native network
  stack](userspace-networking.md#the-native-stack).
- **Restriction** is the [restriction fallback](restriction-fallback.md), which
  doesn't need namespaces.

| Place | Sandbox | Network | Restriction | What you have to set | Last tested |
| --- | --- | --- | --- | --- | --- |
| Ubuntu 24.04, on x86_64 and aarch64 | Yes | Yes | Yes | [An AppArmor profile](apparmor-profile.md), or the sysctl it replaces | Every change |
| [Docker](running-in-a-container.md#docker) | Yes | Yes | Yes | A seccomp profile, no AppArmor profile, and an unmasked procfs. The host's AppArmor sysctl at 0 | Every change |
| [Podman, run by root](running-in-a-container.md#podman) | Yes | Yes | Yes | No AppArmor profile, and an unmasked procfs. The host's AppArmor sysctl at 0 | Every change |
| [Podman, rootless](running-in-a-container.md#podman) | Yes | Yes | Yes | An unmasked procfs | Every change |
| [A Firecracker microVM](#in-a-virtual-machine) | Yes | Yes | Yes | A kernel with the right options, and a root that isn't the initramfs | Every change |
| [Kubernetes](running-in-a-container.md#kubernetes) | Yes | Yes | Yes | The pod settings in that section. The node's AppArmor sysctl at 0 | Every week |
| [gVisor](running-in-a-container.md#gvisor) | Yes | No | Yes | Two options of its runtime, and a seccomp profile | Every week |
| [Incus](running-in-a-container.md#incus) | Yes | Yes | Yes | `security.nesting=true` | Once, in December 2026, with Incus 6.0.0 |
| [WSL2](#under-wsl2) | Yes | Yes | Yes | Nothing | Once, in December 2026, with WSL 3.0.5 |

These points apply to the table:

- **The AppArmor sysctl** is `kernel.apparmor_restrict_unprivileged_userns`.
  Only Ubuntu 23.10 and later have it.
- **In a container, the network stack also needs `/dev/net/tun`.** A container
  doesn't have it by default, except under Incus. [The tun
  device](running-in-a-container.md#the-tun-device) shows how to add it.
- **The restriction needs none of these settings, with two exceptions.** gVisor
  only offers Landlock with `--landlock=enabled`, and a microVM's kernel has to
  include Landlock.
- **On aarch64,** CI only tests with the AppArmor sysctl at 0.
- **You can keep the procfs masked** if the sandbox shares the PID namespace of
  its container. [Sharing the PID
  namespace](running-in-a-container.md#sharing-the-pid-namespace) says what that
  costs you.

## When a host blocks a launch

The error depends on which of the [settings above](#user-namespaces) is
responsible:

- **A sysctl or AppArmor** gives `Error::UsernsUnavailable`, which names the
  setting and how to fix it.
- **A seccomp profile** gives the same error, but it can't name the cause.
- **A limit that's too low** gives `Error::NamespaceLimitReached`.

You can check the settings without launching anything, by calling
`host::userns_blocker`. Test suites use it to skip sandbox tests on hosts that
can't run them. If the AppArmor restriction is on, the check has to create a
user namespace in a child process and use a capability in it. That's the only
way to find out whether your program's AppArmor profile allows it.

The check can't find everything. A seccomp filter or another security module can
refuse the namespace without leaving a trace. A launch can then fail even though
the check found nothing.

If you can't change the host, and you have the `hardening` feature, [the
restriction fallback](restriction-fallback.md) limits a command with only
Landlock and seccomp. It doesn't need user namespaces.

### Too many namespaces

Every running sandbox uses two user namespaces, and `user.max_user_namespaces`
limits how many there can be. The check above reports a limit of `1`, because
that's never enough. It can't tell whether a higher limit is already used up. If
it is, the launch fails with `Error::NamespaceLimitReached`, which lists the
limits.

### Too many keys

Every running sandbox also has its own [session
keyring](how-the-sandbox-is-built.md#the-session-keyring). It counts toward your
user's limit, `kernel.keys.maxkeys`, which is 200 by default. When there's no
room left, a launch fails with `Error::KeyQuotaExhausted`.

`host::key_quota` returns how much of the limit is in use, and
`KeyQuota::sandboxes_left` returns how many more sandboxes can run at once. Your
user's other keys count too, so the number can change before you launch.

To run more sandboxes as one user, raise the limits:

```sh
sysctl kernel.keys.maxkeys=2000 kernel.keys.maxbytes=200000
```

The host's root has limits of its own, `kernel.keys.root_maxkeys` and
`kernel.keys.root_maxbytes`.

## Checking a host

`fcage --host-report` runs most of the checks in this chapter and prints the
results as TOML, with a table for each one. It doesn't check for overlay
support, whether you can use a cgroup, or whether your program is dumpable. Add
`--json` to get JSON.

```toml
[key-quota]
available = true
bytes = 46
keys = 4
max-bytes = 20000
max-keys = 200
sandboxes-left = 196

[landlock]
abi = 6

[procfs]
available = false
reason = "..."

[tun]
available = true

[user-namespaces]
available = true
```

`available` says whether a feature works, and `reason` explains why not. The
report also shows the Landlock ABI, the cgroup that `fcage` is in, and the
security module that confines it.

Some of the tables need more explanation:

- **`seccomp-listener`** says whether seccomp refusals can be
  [reported](hardening.md#reporting-the-filters-refusals). They can't if `fcage`
  already runs under a filter that has a listener, or if the kernel doesn't
  support listeners.
- **`tun`** says whether `--netstack` can open `/dev/net/tun`. [A container
  often doesn't have it](running-in-a-container.md#the-tun-device).
- **`key-quota`** shows how many keys and bytes your user has, the maximum of
  each, and how many more sandboxes that leaves room for. If the answer is none,
  it isn't `available`.
- **`apparmor-profile`** shows what `fcage` can find out about its own AppArmor
  profile. See [Checking the install](apparmor-profile.md#checking-the-install).

The report changes nothing, except that the kernel can load its tun module. The
procfs check creates namespaces in a child process. The check for ID ranges only
reads the helpers' files and your process's capabilities. It looks up your
allocation with `id` and `getsubids`, or in the subordinate ID files.

## In a virtual machine

A virtual machine has the same requirements as any other host. Two things are
often different, especially in a microVM.

**The kernel's configuration.** A small guest kernel can be missing features
that a sandbox needs:

| To use | The kernel needs |
| --- | --- |
| A default sandbox | The user, mount, PID, network, UTS, IPC and cgroup namespaces, `CONFIG_SECCOMP_FILTER` and `CONFIG_TMPFS` |
| An overlay root | `CONFIG_OVERLAY_FS` |
| The [native network stack](userspace-networking.md#the-native-stack) | `CONFIG_TUN` |
| Landlock rules, or the [restriction fallback](restriction-fallback.md) with Landlock | `CONFIG_SECURITY_LANDLOCK` |

In the guest, `fcage --host-report` checks for seccomp, Landlock and the tun
device. It can't check for all of the namespaces, so launch a test sandbox too.

**The root filesystem.** The kernel doesn't allow `pivot_root` if the current
root is the initramfs. A launch then fails with `Invalid argument` at the step
that changes the root. In the guest's init, mount a filesystem and make it the
root with `switch_root` before you launch a sandbox. The restriction fallback
works from an initramfs too.

On every change, CI runs `tools/check-microvm.sh`. It launches sandboxes in a
[Firecracker](https://firecracker-microvm.github.io/) microVM: a hardened one
with a network stack, one with an overlay root, and one with a cgroup limit.

## Under WSL2

Sandboxes and restrictions work under WSL2 with no setup, both as root and as
another user. The network stack, overlays and Landlock all work on the 6.18
kernel that comes with WSL 3.0. You can also use a directory on a Windows drive,
such as one under `/mnt/c`, as a root filesystem or a bind.

WSL can start Windows programs from Linux, through a feature called interop. A
program started that way runs as your Windows user, outside the sandbox. Interop
uses vsock, which [the network
filter](how-the-sandbox-is-built.md#the-network-filter) refuses. A command in a
sandbox therefore can't start one, unless you turn on `allow_vsock`.

Interop also listens on a unix socket under `/run/WSL`. A sandbox can't see it
unless you bind that directory, or use the host's own root and show `/run`. A
[restriction](restriction-fallback.md) can use it if the kernel's Landlock ABI
is below 9, and the 6.18 kernel's is. If you use restrictions for commands you
don't trust, turn interop off in the distribution's `/etc/wsl.conf`:

```ini
[interop]
enabled = false
```

Then run `wsl --shutdown` in Windows. The change applies when the distribution
next starts.

## A fresh procfs

By default, a sandbox has its own PID namespace and mounts a new procfs for it.
The kernel only allows that if a procfs that's already mounted is fully visible,
with nothing mounted over any part of it. Mounts on a few directories that are
always empty, such as `/proc/sys/fs/binfmt_misc`, don't count.

An ordinary host meets that condition. A container usually doesn't, because its
runtime hides entries such as `/proc/kcore` and `/proc/sys` by mounting over
them.

The launch then fails with `Error::ProcfsRefused`, which lists the mounts in the
way. There are two ways to fix it:

1. **Unmask the container's procfs.** Use `--security-opt
   systempaths=unconfined` in Docker, or `--security-opt 'unmask=/proc/*'` in
   Podman. In Kubernetes, use `procMount: Unmasked`, which also needs
   `hostUsers: false`.
2. **Share the PID namespace,** with
   [`CageBuilder::pid_namespace(false)`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.pid_namespace)
   or `fcage --share-pid`. The sandbox then uses the existing `/proc`, including
   its masks.

If you share the PID namespace, the command can see the processes outside the
sandbox. It can also send signals to those that run as the same user. With the
`hardening` feature, `LandlockScope::Signal` blocks the signals, and any
Landlock rule blocks `ptrace`.

You can also bind the existing `/proc` into a sandbox that has its own PID
namespace, but it isn't recommended. The process IDs in `/proc` then belong to a
different namespace from the command's own, so they don't match.

To check before a launch, call
[`host::procfs_blocker`](https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.procfs_blocker.html).
It tries the mount in a short-lived child process, because the kernel also
compares the read-only and access-time flags of the existing procfs. If the
mount fails, it reads the mount table to find out what's in the way.

[Running inside a container](running-in-a-container.md) has the settings for
each runtime.

## An AppArmor profile

If your program runs under an AppArmor profile in enforce mode, the profile has
to allow what a launch does. That takes `userns`, `capability`, `mount`,
`remount`, `umount` and `pivot_root` rules. The most common case is a
container's default profile, and [Running inside a
container](running-in-a-container.md#the-apparmor-profile) explains what to do
about that.

If the profile refuses a mount, the launch fails with `Error::MountRefused`. The
error has the profile's name and mode, which the library reads from
`/proc/self/attr/apparmor/current`. In two cases, you get the setup step's own
`EACCES` instead:

- Before Linux 5.8, that file doesn't exist.
- Some steps also open a path that you gave, such as the source of a bind.
  There, `EACCES` can also mean that your user can't search a directory on the
  path.

If the profile refuses the user namespace itself, the launch fails earlier, with
`Error::UsernsUnavailable`. If it refuses the capabilities in the namespace, you
get `Error::Setup` with the step that failed.

## Where to keep the root filesystem

Keep the root filesystem in a directory that only your user can write to. Don't
use a shared directory such as `/tmp`, or a path that goes through a directory
that another user can write to.

The kernel keeps the sandbox and unpacked archives inside the root filesystem.
That only helps if the path you gave still leads to the right directory. Another
user who can write to a directory on that path could swap in a directory of
their own. If they do it between `build` and the launch, the sandbox runs on
their files.

The library limits how much can go wrong. `build` resolves the path and checks
what it finds. The launch then opens that resolved path once, refuses any
symbolic link in it, and uses the open directory for every later step. It can't
open the directory any earlier, because the mount has to be made inside the new
mount namespace.

The same advice applies in two other places:

- [`provision::ensure`](https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/fn.ensure.html)
  puts its lock file and staging directory next to the destination.
- The upper layer of an [overlay root](#overlay-roots) has its work directory
  next to it, and the library's check for overlay support also runs there.

## Overlay roots

[`CageBuilder::overlay_rootfs`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.overlay_rootfs)
puts a writable upper layer over a read-only lower one. The command can change
anything, and you can throw the changes away afterwards. This needs two things
from the host:

- **Unprivileged overlay mounts.** The sandbox mounts the overlay in its own
  user namespace, which needs Linux 5.11 or later.
- **`user.*` extended attributes** on the filesystem that has the upper layer.
  The overlay uses them to record deleted files and replaced directories.
  Filesystems on disk, such as ext4, xfs and btrfs, support them. On tmpfs, you
  need Linux 6.6 or later.

The upper layer can't be on an overlay itself, because the kernel doesn't allow
that. A container's root is usually an overlay, so inside a container, put the
upper layer on a volume or a bind mount.

Avoid putting the lower layer on an overlay as well, because older kernels
restrict that. It only comes up if you store the base on a filesystem that's
already an overlay, as in some containers.

If the host can't mount the overlay, the build fails and says what's missing.
You can run the same check with
[`host::overlay_blocker`](https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.overlay_blocker.html),
which tests the filesystem you give it. It tries a temporary mount in a
short-lived child process. A mount can still fail later, even if the check
passed.

### Occasional missing files in parallel builds

A build that does a lot in parallel on an overlay root can fail with `ENOENT`
for a file that exists in the upper layer. If you run it again right away, it
works. The failure can't be reproduced on demand, and its cause isn't confirmed.

All the failures seen so far have these things in common:

- The file is in the upper layer, in a directory that both layers have. Files
  from the lower layer haven't failed, even though the same processes open them
  far more often.
- The overlay was just mounted. Each command had its own sandbox over a shared
  upper layer, so the build was the first thing to look up files in it.

If you run several commands over one upper layer, run them in the same sandbox.
That avoids the problem.

The repository's `overlay-race` example tries to trigger the failure. It mounts
an overlay, looks up files from many processes at once, unmounts it and repeats.
It looks for a file that's only in the upper layer, and one in a directory
that's only in the upper layer. It also looks for one that's only in the lower
layer. With `--warm`, it lists the directory once first, to test whether the new
mount is the cause.

## Architecture

The library builds for x86_64, x86, aarch64, 32-bit arm and riscv64 Linux, and
not for anything else. During a launch, it makes its own system calls without
libc, and those are the architectures it has them for.

The programs in the root filesystem have to run on the host's CPU. That includes
other architectures it supports directly, such as i386 programs on an amd64
host. For any other architecture, register a `qemu-user` binfmt handler.

### 32-bit x86 programs on a 64-bit host

An i386 root filesystem works on an amd64 host, with two exceptions:

- **Sockets.** A 32-bit glibc program can't create sockets, except for pairs
  made with `socketpair`. That's because glibc uses the `socketcall` system call
  for the others, and [the network
  filter](how-the-sandbox-is-built.md#the-network-filter) refuses that with
  `EAFNOSUPPORT`. The error means that the address family isn't supported, so a
  program that doesn't really need the socket carries on. That's why a 32-bit
  Debian bootstrap can still create its system accounts. The filter is there
  unless you allow vsock and have no Landlock network grant.
- **Seccomp policies.** A `Rules` policy only accepts system calls made in the
  host's 64-bit form. A 32-bit program is killed with `SIGSYS` at its first
  system call. Run it without a policy, or use a precompiled
  `SeccompPolicy::Program` that handles the 32-bit architecture.

Programs that run through `qemu-user` have neither problem. The emulator is a
host program, and it makes ordinary 64-bit system calls for them.

### Debian for another architecture

A full Debian bootstrap runs the target architecture's own `dpkg` and package
scripts. If the host can't run them directly, it needs a `qemu-user` handler
that was registered with the fix-binary flag, `F`. With that flag, the kernel
loads the emulator in advance, so it doesn't have to be in the root filesystem.
The bootstrap only treats i386 on amd64 as able to run directly. An armhf
bootstrap on arm64 always needs a handler.

The bootstrap checks for this, and the error says what to do if a handler is
missing. If several enabled handlers match, all of them need the flag. The
kernel uses the one that was registered last, and there's no way to see which
one that is.

Extract-only mode just unpacks the files, so it doesn't need a handler.
