# Host requirements

ferroday-cage requires Linux 5.6 or later with unprivileged user namespaces
enabled. The sandbox is built entirely from unprivileged facilities — there
is no setuid helper and no daemon — so the kernel must permit an ordinary
user to create user namespaces. The 5.6 floor comes from `openat2`, which
the sandbox uses to confine mount-target resolution to the rootfs and the
tarball provisioner uses to confine extraction to its destination.

A launch also needs seccomp filtering. Every sandbox and every restriction
installs a filter that refuses vsock, which no network namespace covers, unless
`allow_vsock` allows it. One with a Landlock network grant installs the filter
either way, for the sockets the grant does not govern. [The network
filter](how-the-sandbox-is-built.md#the-network-filter) describes it.

A kernel built without `CONFIG_SECCOMP_FILTER` fails such a launch at
`SetupStep::InstallNetworkFilter`. So does a container runtime whose seccomp
profile refuses the `seccomp` syscall.
[`host::seccomp_available`](https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.seccomp_available.html)
reports whether this process can install a filter. It installs one in a
short-lived child, so it answers for both cases. A Debian or Alpine bootstrap
runs its packages' scripts in such sandboxes, and asks the same before it
downloads anything.

A sandbox whose mounts rest on a name in a tree the command can write, such as a
path made read-only in a writable bind, installs [the mount
filter](how-the-sandbox-is-built.md#the-mount-filter) under any network. It needs
the same, and fails at `SetupStep::InstallMountFilter` where it cannot.

Any launch, a restriction's included, installs another filter where the kernel
refuses it a session keyring of its own: on a kernel built without key support,
and under a seccomp policy that refuses `keyctl`. [When the join is
refused](how-the-sandbox-is-built.md#when-the-join-is-refused) describes it.
Such a launch on a host that cannot install a filter fails at
`SetupStep::ReplaceSessionKeyring`.

A sandbox needs a caller the kernel dumps, unless the caller is root of its user
namespace. A process that set `PR_SET_DUMPABLE` to 0, or changed its
credentials as a set-user-ID program does, has its `/proc/<pid>` files given to
root, and so does every process it forks, the files that establish an identity
map among them. A launch from it fails with `Error::NotDumpable` before it
forks, and an export, a copy in or a removal under the single-identity map with
`ProvisionError::NotDumpable`. A restriction writes no identity map, and
launches from such a caller.

Three opt-in capabilities have host requirements of their own. A [uid/gid range
map](identity-maps.md) requested by an unprivileged caller needs the shadow
suite's `newuidmap` and `newgidmap` helpers and a subordinate-id allocation,
and [`host::range_map_blocker`](https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.range_map_blocker.html)
reports what a host is missing. An [overlay-rooted cage](#overlay-rooted-cages)
needs a kernel that permits an unprivileged overlay mount and an upper layer on a
filesystem that records `user.*` extended attributes, and
[`host::overlay_blocker`](https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.overlay_blocker.html)
reports what a host is missing. [Limits on the whole
tree](hardening.md#limits-on-the-whole-tree) need a cgroup v2 directory
delegated to the caller, and
[`host::cgroup_blocker`](https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.cgroup_blocker.html)
reports why one cannot hold a sandbox's cgroup. None is used unless requested;
a plain, single-identity cage needs nothing beyond this page.

Most desktop and server distributions permit this by default, but several
common configurations disable it:

| Configuration | Effect |
| --- | --- |
| `kernel.unprivileged_userns_clone = 0` | Denies creation outright. An out-of-tree sysctl found on Debian-derived kernels. |
| `user.max_user_namespaces = 0` | Denies creation outright by setting the namespace limit to zero. |
| `user.max_user_namespaces = 1` | Admits the sandbox's own user namespace and refuses the nested one its command enters. Every launch holds two; see [The nested user namespace](how-the-sandbox-is-built.md#the-nested-user-namespace). |
| `kernel.apparmor_restrict_unprivileged_userns = 1` | Restricts user namespaces to programs an AppArmor profile exempts. Any other program still creates one, and is moved into a profile that refuses it every capability there, so the launch fails at its first step that uses one. The default on Ubuntu 23.10 and later. [An AppArmor profile for fcage](apparmor-profile.md) gives the profile `fcage` ships for it. |
| Container seccomp profiles | Container runtimes commonly deny `unshare` with `EPERM` in their default seccomp profiles, so sandboxes nested inside such containers fail unless the profile permits it. [Running inside a container](running-in-a-container.md) gives the profile's additions. |

## Where it runs

Each row of this table was tested by launching sandboxes there. "Sandbox" is a
full launch, with namespaces, seccomp and a cgroup namespace. "Network" is the
[native network stack](userspace-networking.md#the-native-stack). "Restriction"
is the [restriction fallback](restriction-fallback.md), which needs no
namespaces.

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

- **The AppArmor sysctl** is `kernel.apparmor_restrict_unprivileged_userns`. Only
  Ubuntu 23.10 and later have it.
- **In a container, the network stack also needs `/dev/net/tun`.** A container
  doesn't have it by default, except under Incus. [The tun
  device](running-in-a-container.md#the-tun-device) shows how to add it.
- **The restriction needs none of these settings.** The one exception is gVisor,
  which only offers Landlock with `--landlock=enabled`.
- **You can keep the procfs masked** if the sandbox shares the PID namespace of
  its container. [Sharing the PID
  namespace](running-in-a-container.md#sharing-the-pid-namespace) says what that
  costs you.

If your host isn't in the table, run `fcage --host-report` on it. It checks what
a launch needs, and gives a reason for each part that's missing.

## How a blocked host surfaces

A launch on a host that denies user namespaces fails with
`Error::UsernsUnavailable`. The library probes the configurations above and
names the one responsible, together with the remedy, rather than surfacing a
raw `EPERM`. AppArmor's restriction is named the same way, although its
refusal comes once the namespace exists, at the launch's first step that uses
a capability in it. `fcage` ships a profile that exempts it, which [An
AppArmor profile for fcage](apparmor-profile.md) installs.

The probe is also available directly as `host::userns_blocker`, which returns
the first blocking configuration it identifies. Test suites use it to skip
sandbox tests explicitly on hosts that cannot run them. Where AppArmor's
restriction is enabled, the probe creates a user namespace in a forked child
and uses a capability in it, because a program whose AppArmor profile exempts
it is not blocked and nothing but a namespace says so. The probe is
best-effort: a clear result does not guarantee creation succeeds, since a
seccomp filter or LSM policy can deny it invisibly.

The namespace budget is the clearest case of that. A ceiling of `1` is
reportable, because it cannot admit the two namespaces a launch holds; a
ceiling of four with three namespaces already live cannot be, because only the
launch can know how many are in use. That one surfaces at launch as
`Error::NamespaceLimitReached`, which names the limits.

The kernel key quota is a second budget of the same kind. Every running sandbox
holds a session keyring of its own (see [The session
keyring](how-the-sandbox-is-built.md#the-session-keyring)), charged against the
calling user's `kernel.keys.maxkeys`, 200 by default. A launch that finds the
quota spent reports `Error::KeyQuotaExhausted`. `host::key_quota` reads how much
of it is used, and `KeyQuota::sandboxes_left` gives how many more sandboxes can
run at once before it is spent. Every other key the user holds counts against it
too, so the answer can change before a launch asks. Raise the limits for a user
that runs more:

```sh
sysctl kernel.keys.maxkeys=2000 kernel.keys.maxbytes=200000
```

`host::tun_blocker` answers for the [native network
stack](userspace-networking.md#the-native-stack), which opens `/dev/net/tun`. It
opens the device as a launch does and says why where it cannot, as in [a
container that was not given it](running-in-a-container.md#the-tun-device).

A host that cannot be unblocked is not entirely without options: with the
`hardening` feature, [the restriction fallback](restriction-fallback.md)
confines a command with Landlock and seccomp alone, which need no user
namespace.

`fcage --host-report` asks every such probe at once and prints the answers as
TOML, a table for each facility. `--json` prints the same document as JSON. A
facility a launch can be refused says whether it is `available`, and gives the
probe's `reason` where it is not. The report also gives the Landlock ABI, this
process's cgroup, and the security module's confinement.

`seccomp-listener` says whether a launch whose seccomp filter's refusals are
reported can hold the listener it needs. A filter this process already runs
under can hold it instead, or the kernel can offer none. The procfs answer forks
a child that unshares namespaces of its own and leaves nothing behind. The
range-map answer creates no namespace. It reads the caller's capabilities and the helpers' files. It
asks `id` and `getsubids`, or the subordinate files, for the caller's
allocation.

`tun` says whether `--netstack` can have the device it needs. `key-quota` gives
the keys and bytes the calling user holds and may hold, and the number of
sandboxes that leaves room for. It is not `available` where that is none.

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

`apparmor-profile` says what `fcage` can tell of its AppArmor profile's
install, which [Checking the install](apparmor-profile.md#checking-the-install)
describes.

## In a virtual machine

A guest, a microVM's included, needs what any host does, and two things about it
often differ.

**Its kernel's configuration.** A guest kernel built for a small machine can
leave out what a sandbox uses. A launch needs the user, mount, PID, network, UTS,
IPC and cgroup namespaces, `CONFIG_SECCOMP_FILTER` and `CONFIG_TMPFS`. An overlay
root needs `CONFIG_OVERLAY_FS`, the [native network
stack](userspace-networking.md#the-native-stack) `CONFIG_TUN`, and Landlock rules
and the [restriction fallback](restriction-fallback.md)
`CONFIG_SECURITY_LANDLOCK`. `fcage --host-report`, run in the guest, says which
are there.

**Its root filesystem.** The kernel refuses `pivot_root` to a process whose root
is the initramfs. A launch from there fails with `Invalid argument` at the step
that changes the root. Have the guest's init mount a filesystem and make it
the root with `switch_root` first. The restriction fallback launches from an
initramfs too.

CI launches a hardened sandbox with a network stack, an overlay root and a cgroup
limit inside a [Firecracker](https://firecracker-microvm.github.io/) microVM,
with `tools/check-microvm.sh`.

## Under WSL2

A sandbox and a restriction launch under WSL2 with no setup, as root and as
another user. The network stack, overlays and Landlock work, on the kernel WSL
3.0 ships, 6.18. A directory of a Windows drive, such as one beneath `/mnt/c`,
serves as a root or a bind.

WSL's interop starts Windows programs from Linux. A Windows program runs as the
Windows user, outside every restriction the command is held to. Interop reaches
Windows over vsock, which [the network
filter](how-the-sandbox-is-built.md#the-network-filter) refuses, so a command
cannot start one unless `allow_vsock` allows vsock.

Interop also listens on a unix socket beneath `/run/WSL`. A sandbox does not
have it unless a bind brings it into view. A
[restriction](restriction-fallback.md) leaves it reachable on a kernel below
Landlock ABI 9, WSL's 6.18 among them. Turn interop off for a distribution that
runs commands you do not trust in a restriction, in its `/etc/wsl.conf`:

```ini
[interop]
enabled = false
```

`wsl --shutdown`, run in Windows, applies the change at the next start.

## A fresh procfs

A sandbox with a PID namespace of its own, the default, mounts a procfs for
that namespace. The kernel lets a process inside a user namespace mount one
only where its mount namespace already holds a procfs that is fully visible.
That means a procfs mounted at its own root, with no mount on any of its entries
except the permanently empty directories the kernel keeps for mounting on, such
as `/proc/sys/fs/binfmt_misc`. A host's own `/proc` qualifies. The procfs of a
container started with its runtime's defaults does not: the runtime masks
entries such as `/proc/kcore` and `/proc/sys` by mounting over them. Inside such
a container every launch with a PID namespace of its own fails, whatever the
sandbox does.

The launch reports this as `Error::ProcfsRefused`, which names the mounts lying
on the procfs and the remedies, rather than a bare `EPERM`:

1. **Unmask the runtime's procfs.** Docker's `--security-opt
   systempaths=unconfined` does, and so do Podman's `--security-opt
   'unmask=/proc/*'` and Kubernetes' `procMount: Unmasked`, which needs
   `hostUsers: false`.
2. **Share the caller's PID namespace**, with
   [`CageBuilder::pid_namespace(false)`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.pid_namespace)
   or `fcage --share-pid`. The managed profile then binds the existing `/proc`,
   masks included, and needs no fresh one. The command can then see the
   processes of the caller's PID namespace, and signal those that run as the
   same user. The `hardening` feature's `LandlockScope::Signal` refuses the
   signals, and any Landlock domain refuses `ptrace` of a process outside it.

A third arrangement is accepted and not recommended: binding the existing
`/proc` under a PID namespace of the sandbox's own. That procfs presents the
caller's PID namespace, so the command's view of itself is incoherent: its own
pid and the pids under `/proc` belong to different namespaces.

[`host::procfs_blocker`](https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.procfs_blocker.html)
answers the same question before a launch. It forks a short-lived child that
mounts a procfs in namespaces of its own, as a launch does. A mount table cannot
answer it alone, since the rule also weighs the existing procfs's read-only and
access-time flags. It then reads the mount table to name the mounts in the way.
[Running inside a container](running-in-a-container.md) gives each runtime's
configuration.

## An AppArmor profile

A process confined by an AppArmor profile in enforce mode can do only what the
profile's rules allow. A launch creates a user namespace and mounts, remounts,
unmounts and pivots into its root, so a profile it runs under needs `userns`,
`capability`, `mount`, `remount`, `umount` and `pivot_root` rules, or the
process needs no confinement. A container runtime's default profile is the
common case; [Running inside a
container](running-in-a-container.md#the-apparmor-profile) gives its remedies.

A profile refuses a mount with `EACCES`. The launch reports
`Error::MountRefused`, which names the profile and its mode, read from
`/proc/self/attr/apparmor/current`. Two refusals are reported as the setup
step's own `EACCES` instead:

- one below Linux 5.8, which has no such file;
- one at a step that also opens a path the caller named, such as a bind's
  source, since a directory the caller cannot search answers `EACCES` there too.

A profile that refuses the user namespace, or the capabilities a namespace
needs, refuses the launch earlier, as `Error::UsernsUnavailable`.

## Where the rootfs lives

The rootfs must sit under a directory the calling user controls — not a
world-writable one such as a shared `/tmp`, and not one whose path passes
through a directory another local user can write to.

Inside the sandbox, containment is kernel-enforced. Mount targets and extraction
both resolve inside the root, so nothing the sandbox or an archive contains can
reach past it. What those guarantees rest on is the host path naming that root.

`build` resolves the path and checks what it finds. The launch opens the resolved
path once, inside the new mount namespace, because a descriptor opened before
`unshare` cannot anchor a mount there. The mount, the mount targets and the pivot
all use that one descriptor. The launch refuses a symbolic link at any component.
A local user able to write a directory on the path can still put another
directory in place of one. A sandbox built before that launches on a tree that
user chose.

The same requirement applies to
[`provision::ensure`](https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/fn.ensure.html),
which places its lock file and staging directory beside the destination, and to
an [overlay-rooted cage](#overlay-rooted-cages)'s upper layer, whose sibling work
directory and preflight probe live beside it.

## Overlay-rooted cages

[`CageBuilder::overlay_rootfs`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.overlay_rootfs)
roots a cage on an overlay of a read-only lower and a writable upper, so the
sandbox runs against a base whose changes it can discard. The overlay is mounted
unprivileged, from inside the cage's user namespace, which two host properties
gate:

- **An unprivileged overlay mount.** Mounting `overlay` inside a user namespace
  requires Linux 5.11 or later. Below it the mount is refused.
- **`user.*` extended attributes on the upper's filesystem.** An unprivileged
  overlay records its metadata — whiteouts and opaque markers — in `user.*`
  xattrs, so the filesystem holding the upper layer must support them. An on-disk
  filesystem such as ext4, xfs, or btrfs does throughout; tmpfs gained support
  only in Linux 6.6, so an upper on a tmpfs needs that kernel while an on-disk
  upper does not.

The upper layer cannot sit on an overlay itself, which the kernel refuses as it
does an unprivileged mount. A container's own root is usually an overlay, so
inside a container put the upper on a volume or a bind mount.

The build refuses an overlay-rooted cage a host cannot establish, naming the
missing property rather than failing at launch. The probe is also available
directly as
[`host::overlay_blocker`](https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.overlay_blocker.html),
which tests a given filesystem and returns the first blocker it identifies; test
suites use it to skip overlay tests on hosts that cannot run them. It is
best-effort — it forks a short-lived child that attempts a throwaway mount — and
a clear result does not guarantee a later mount succeeds.

The base rootfs (the lower) should not itself sit on an overlay: a nested overlay
is restricted on older kernels. This matters only when the base is cached on a
filesystem that is already an overlay, as inside some container runtimes; a base
on an ordinary filesystem is unaffected.

### A transient on a parallel first touch

A heavily parallel build on an overlay root can fail with `ENOENT` on a file the
upper layer holds, and pass on immediate retry. The file is momentarily
unfindable rather than absent. The fault does not reproduce on demand, and its
cause is unconfirmed.

Its observed shape is narrow. Each failure is an upper-side path in a directory
both layers carry, one overlayfs assembles from both. Lower-side paths, opened
far more often by the same processes, do not fail. Each failure comes from a
parallel build in a fresh mount: one cage per command over a shared upper, so
the build's lookups are the first its superblock sees.

The `overlay-race` example in the repository probes for it. It mounts, releases
a storm of parallel first-touch lookups, unmounts, and repeats. Each storm probes
an upper-only file, a file in an upper-only subdirectory, and a lower-only file,
so a fault that misses all three evenly reads as a different one. `--warm` adds
one serial lookup in the same mount before the storm, which tests the fresh
mount as the cause.

Where a pipeline runs several commands over one overlay upper, running them in
one cage rather than one cage each avoids the condition at no cost.

## Architecture

ferroday-cage builds for x86_64, x86, aarch64, 32-bit arm, and riscv64 Linux.
The launch issues its own system calls after the fork without libc, and those
are the architectures it states them for. The build fails on any other. The
binaries inside the rootfs must be ones the host CPU executes — its own
architecture, or one it runs natively, such as i386 on an amd64 host — or a
matching `qemu-user` binfmt handler must be registered for them.

An i386 userland runs on an amd64 host as it would on its own, with two
exceptions:

- **Sockets under the network filter.** The filter applies unless vsock is
  allowed, and under a Landlock network grant. There a 32-bit program built against glibc creates no socket but the pairs
  `socketpair` makes.
  That C library creates every socket through `socketcall`, which [the network
  filter](how-the-sandbox-is-built.md#the-network-filter) refuses with
  `EAFNOSUPPORT`, the answer for an address family the kernel does not offer. A
  program that opens a socket only for an optional facility carries on without
  it. A 32-bit Debian bootstrap creates its system accounts for that reason.
- **A seccomp policy of the hardening layer.** A `Rules` policy is compiled for
  the host's 64-bit syscall ABI and kills a process that makes a syscall under
  any other audit architecture. A 32-bit program makes every syscall through
  the 32-bit compat layer, so under any such policy `SIGSYS` kills it at its
  first one. A 32-bit userland runs without a policy, or under a precompiled
  `SeccompPolicy::Program` that handles the 32-bit architecture itself.

A userland emulated through `qemu-user` meets neither: the emulator is a host
binary, and it makes the host's own syscalls on the guest's behalf.

A full Debian bootstrap for an architecture the host does not run natively runs
that architecture's dpkg and maintainer scripts, so the `qemu-user` handler must
be registered with the fix-binary (`F`) flag — the form that preloads the
interpreter so nothing is copied into the rootfs. The bootstrap checks whether
the host runs the target natively, requires a suitable handler only when it does
not, and reports an actionable error when one is missing; extract-only mode lays
out the files without running any foreign binary and needs no handler. Where
several enabled handlers run the target's binaries, every one of them must carry
the flag. The kernel runs the one registered last, and `binfmt_misc` does not
show which that is. So a bootstrap is refused where only some carry it.
