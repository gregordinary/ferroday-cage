# Running inside a container

A sandbox can run inside a container, such as a build step in a CI job. A
harness deployed as a pod can confine the tools it runs the same way. A
container runtime's defaults refuse what a sandbox is built from, in four
places, and two more refuse what a sandbox can be given. This chapter says what
each refuses and why, then gives the remedies for Docker, Podman, Kubernetes,
gVisor and Incus.

Where none of them can be applied, [the restriction
fallback](restriction-fallback.md) needs none. `fcage --restrict` confines a
command with Landlock and seccomp in a container started with no options at all.
gVisor is the exception: it offers Landlock only [when told to](#gvisor).

[Where it runs](host-requirements.md#where-it-runs) has a table of the places
that sandboxes were tested in, and what each one needs.

## The seccomp profile

A runtime's default seccomp profile allows creating namespaces and mounting only
to a container that holds `CAP_SYS_ADMIN`, which a default container does not.
Moby's default profile, the one Docker applies, refuses `pivot_root` and
`keyctl` to every container. A launch then fails at its first namespace, and
reports `Error::UsernsUnavailable`, since the kernel answered with `EPERM`.

Podman's default profile allows every syscall a launch makes but one,
`sethostname`. A sandbox under it needs no other profile unless it sets a
hostname.

These are the syscalls a launch makes that such a profile refuses, with what the
launch makes each one for:

```toml
{{#include ../../tools/seccomp-additions.toml}}
```

`tools/seccomp-profile.py` adds them to whatever default profile the runtime
uses, and leaves the rest of that profile as it is:

```sh
python3 tools/seccomp-profile.py default.json > fcage-seccomp.json
```

For Docker, `default.json` is moby's `default.json`, from the
[moby/profiles](https://github.com/moby/profiles) repository. For Podman, it is
the installed `/usr/share/containers/seccomp.json`. Docker, Podman and
CRI-O read profiles in moby's format, which grants some syscalls only to a
container holding a capability. The containerd runtime reads the OCI runtime
specification's format, which has no such conditions, so give it a profile
written in that format. The generator reads and writes either, since both keep their rules in
one `syscalls` list.

A default profile answers `clone3` with `ENOSYS` rather than `EPERM`, which is
harmless. The library forks with `clone`, without namespace flags, and a C
library that creates a thread with `clone3` falls back to `clone` on `ENOSYS`.

## The AppArmor profile

Docker's `docker-default` profile denies `mount`, and so does containerd's
`cri-containerd.apparmor.d`, which is built from the same template. Under either
profile, the sandbox's first mount is refused. So it is under
`containers-default`, with a version after the name, which Podman applies when
root runs it. Rootless Podman applies no profile. The launch reports
`Error::MountRefused`, which names the profile and its mode. Run the container
unconfined, or under an AppArmor profile of your own that allows `mount`,
`remount`, `umount` and `pivot_root`.

## The masked procfs

A runtime masks entries of the container's procfs, such as `/proc/kcore` and
`/proc/sys`, by mounting over them. The kernel then refuses the fresh procfs a
sandbox with a PID namespace of its own mounts. The launch reports
`Error::ProcfsRefused`, which names the mounts in the way and the two remedies:
unmasking the procfs, or sharing the container's PID namespace. [A fresh
procfs](host-requirements.md#a-fresh-procfs) states the kernel's rule, and
[`host::procfs_blocker`](https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.procfs_blocker.html)
answers the same question before a launch.

A launcher that runs both inside and outside containers can ask first, and share
the PID namespace only where the procfs leaves no choice. That is a weaker
sandbox, as [Sharing the PID namespace](#sharing-the-pid-namespace) says, so the
choice belongs to the launcher:

```rust,no_run
use ferroday_cage::{Cage, host};

# fn main() -> Result<(), ferroday_cage::Error> {
let masked = host::procfs_blocker().is_some();
let status = Cage::builder()
    .rootfs("/srv/rootfs")
    .pid_namespace(!masked)
    .command("/bin/true")
    .build()?
    .run()?;
assert!(status.success());
# Ok(())
# }
```

## The host's sysctls

A container cannot change a host sysctl, so two of them are the node's to set.
`user.max_user_namespaces` has to admit two user namespaces for every running
sandbox, as [Host requirements](host-requirements.md) says. On Ubuntu 23.10 and
later, `kernel.apparmor_restrict_unprivileged_userns` refuses user namespaces to
a process no AppArmor profile grants them to. That includes a container run
unconfined. Set it to `0` on the node, or run the container under a profile
that grants `userns`.

A rootless Podman container is not refused. Ubuntu ships a profile that grants
`userns` to the program that starts it, and the container runs under that
profile.

## A read-only cgroup filesystem

A runtime mounts the container's cgroup filesystem read-only, unless the
container is privileged. A sandbox inside then has no directory to create a
cgroup in, so the [cgroup limits](hardening.md#limits-on-the-whole-tree) do
not apply inside a default container, and a launch that names a parent there
is refused with `CgroupRefusal::ReadOnly`. Limit the container itself instead,
through the runtime's own resource settings.

Podman's `--security-opt unmask=ALL` makes the cgroup filesystem writable. A
sandbox can then have a cgroup of its own. First move the container's processes
into a child cgroup, and enable in its root cgroup the controllers the limits
need.

## The tun device

The [native network stack](userspace-networking.md#the-native-stack) opens
`/dev/net/tun`, which a runtime leaves out of a container's `/dev`. A launch
with `fcage --netstack` then exits 125 with `could not open /dev/net/tun`, and
`NetStack::attach` fails with `NetStackError::TapOpen`. The [install
profiles](installing-dependencies.md) fetch through the stack, so they need the
device too.

Give the container the device. It needs no capability: the stack creates its
interface in the sandbox's own network namespace. `CAP_NET_ADMIN` without the
device does not help. `fcage --host-report`, run in the container, says under
`tun` whether it has the device.

## Ranges of ids

A sandbox with [a range map](identity-maps.md) runs the `newuidmap` and
`newgidmap` of the container's image. The image also holds the subordinate-id
allocation, which has to lie inside the ids the container has.

Debian installs the helpers set-user-ID root. They then write the map only for a
sandbox the container's root launches. For another user's they are refused,
unless the container holds `CAP_SYS_ADMIN`. With file capabilities in place of
the set-user-ID bit they write both:

```sh
chmod u-s /usr/bin/newuidmap /usr/bin/newgidmap
setcap cap_setuid=ep /usr/bin/newuidmap
setcap cap_setgid=ep /usr/bin/newgidmap
```

## Docker

The generated seccomp profile, no AppArmor confinement, and an unmasked procfs:

```sh
docker run \
    --security-opt seccomp=fcage-seccomp.json \
    --security-opt apparmor=unconfined \
    --security-opt systempaths=unconfined \
    IMAGE fcage --rootfs /srv/rootfs -- /bin/true
```

`systempaths=unconfined` unmasks the container's whole procfs and lifts the
read-only binds the runtime puts on `/proc/sys` and `/sys/firmware`. The
container's own processes can then read and write what those masks covered, as
far as the container's capabilities allow. Where that is too much, leave the
procfs masked and share the PID namespace instead, with `fcage --share-pid` or
`CageBuilder::pid_namespace(false)`.

For a sandbox with a network stack, add the tun device:

```sh
docker run \
    --security-opt seccomp=fcage-seccomp.json \
    --security-opt apparmor=unconfined \
    --security-opt systempaths=unconfined \
    --device /dev/net/tun \
    IMAGE fcage --rootfs /srv/rootfs --netstack -- /bin/true
```

## Podman

Rootless Podman needs only an unmasked procfs:

```sh
podman run \
    --security-opt 'unmask=/proc/*' \
    IMAGE fcage --rootfs /srv/rootfs -- /bin/true
```

Run by root, Podman confines the container with an AppArmor profile as well,
where the host has AppArmor:

```sh
sudo podman run \
    --security-opt apparmor=unconfined \
    --security-opt 'unmask=/proc/*' \
    IMAGE fcage --rootfs /srv/rootfs -- /bin/true
```

`unmask=/proc/*` leaves the masks beneath `/sys` in place. Podman takes Docker's
`systempaths=unconfined` too, and `unmask=ALL`, which unmask everything. To
leave the procfs masked, share the PID namespace instead, as under Docker.

Both take `--device /dev/net/tun` for a sandbox with a network stack, and
`--security-opt seccomp=fcage-seccomp.json` for one that sets a hostname.

## Kubernetes

A `Localhost` seccomp profile is a file on every node, under the kubelet's
seccomp directory, `/var/lib/kubelet/seccomp` by default. `procMount: Unmasked`
is accepted only for a pod in a user namespace of its own, with `hostUsers:
false`. That needs a cluster that supports user namespaces:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: harness
spec:
  hostUsers: false
  containers:
    - name: harness
      image: IMAGE
      securityContext:
        procMount: Unmasked
        seccompProfile:
          type: Localhost
          localhostProfile: fcage-seccomp.json
        appArmorProfile:
          type: Unconfined
```

On a cluster without user namespaces, leave out `hostUsers` and `procMount`, and
share the PID namespace in the sandbox instead.

A pod's specification has no counterpart of Docker's `--device`. For a sandbox
with a network stack, mount the node's own device as a volume:

```yaml
      volumeMounts:
        - name: tun
          mountPath: /dev/net/tun
  volumes:
    - name: tun
      hostPath:
        path: /dev/net/tun
        type: CharDevice
```

This works where the node's runtime admits the tun device to every container, as
runc 1.4 does. A policy can refuse `hostPath` volumes, and a runtime the device.
A device plugin on the node then offers the device to the pods that request it.

The node of a [kind](https://kind.sigs.k8s.io/) cluster is a container itself,
and kind mounts over the machine's product name and UUID in its `/sys`. A pod
with `hostUsers: false` then stays in `ContainerCreating`, with `error mounting
"sysfs"` among its events, whatever it runs. Unmount them on the node first:

```sh
docker exec kind-control-plane sh -c \
    'umount /sys/devices/virtual/dmi/id/product_name /sys/devices/virtual/dmi/id/product_uuid'
```

## gVisor

gVisor runs a container on a kernel of its own, which offers a sandbox what it
needs once two options of its runtime are set. `--in-sandbox-cgroup=v2` gives
the container a cgroup v2 hierarchy, without which gVisor refuses the cgroup
namespace of every launch. `--landlock=enabled` offers Landlock, for
`fcage --restrict` and for a sandbox with Landlock rules. Register the runtime
with both:

```sh
sudo runsc install --runtime=runsc-cage -- --in-sandbox-cgroup=v2 --landlock=enabled
sudo systemctl restart docker
```

A launch then needs the generated seccomp profile alone. gVisor applies no
AppArmor profile. Its procfs is its own, so a fresh one mounts whatever the
runtime masks:

```sh
docker run --runtime=runsc-cage \
    --security-opt seccomp=fcage-seccomp.json \
    IMAGE fcage --rootfs /srv/rootfs -- /bin/true
```

Two things a sandbox can be given do not work under gVisor:

- **Reports of the seccomp filter's refusals.** gVisor installs no filter with a
  listener. `fcage --host-report` says so under `seccomp-listener`.
- **The native network stack.** gVisor does not set a tap interface's hardware
  address.

## Incus

An Incus system container needs `security.nesting`:

```sh
incus launch images:debian/13 harness -c security.nesting=true
```

Without it, the container's AppArmor profile refuses the sandbox's first mount,
and the launch fails with `Permission denied` while mounting its root. The
profile is not named, since the container sees itself unconfined. The option also
gives the container a second procfs, with none of the mounts LXCFS lays over the
first. A sandbox can then mount a fresh one.

With it, a launch needs nothing more, and neither does a network stack, since
the container has `/dev/net/tun`. The container's cgroup filesystem is writable,
so [cgroup limits](hardening.md#limits-on-the-whole-tree) apply once its root
cgroup holds no process and enables the controllers. Where the host restricts
user namespaces with AppArmor, the container's root can launch a sandbox and its
other users cannot.

## Sharing the PID namespace

With `pid_namespace(false)`, the managed profile binds the container's `/proc`,
masks included, and the sandbox needs no fresh procfs. The command then runs in
the container's PID namespace. It can see the container's processes, the
harness that launched it among them. It can signal those that run as the same
user outside the sandbox.

Two Landlock controls close that. A Landlock domain refuses `ptrace` of any
process outside it, so a sandbox with any Landlock rule cannot trace the
harness. `LandlockScope::Signal`, or `fcage --landlock-scope signal`, refuses
signals to processes outside the domain. Both need the `hardening` feature. See
[Hardening](hardening.md).

## What CI checks

The repository's CI runs `fcage` from a stock image inside Docker, inside Podman
run by root, and inside rootless Podman, on every change. `tools/check-container.sh`
asserts what this chapter says of each:

- The restriction fallback works in a container started with no options, as root
  and as another user. The command writes where it is granted, and is refused a
  write elsewhere.
- With the masked procfs, a default launch fails with `Error::ProcfsRefused`,
  naming the remedies.
- Sharing the PID namespace launches, and so does an unmasked procfs, as root
  and as another user.
- Docker's own seccomp profile refuses the sandbox's namespaces, and Podman's
  refuses a hostname alone.
- Docker's own AppArmor profile refuses the sandbox's mounts, as does Podman's
  for root, and the launch names it.
- A network stack is refused without `/dev/net/tun`, and attaches with
  `--device /dev/net/tun`, as root and as another user.
- The container's cgroup filesystem is read-only.

Rootless Podman is checked with
`kernel.apparmor_restrict_unprivileged_userns` at 1, and the other two with it at
0.

Two more run weekly, against the current release of each. The same script checks
gVisor, and `tools/check-kubernetes.py` checks Kubernetes, in a kind cluster:

- The pod above, read from this chapter, launches a sandbox, as root and as
  another user. A sandbox in it attaches a network stack with the device mounted,
  and is refused one without.
- With the procfs masked, or without user namespaces, only a sandbox that shares
  the PID namespace launches.
- Under the runtime's own seccomp profile no sandbox launches, and the
  restriction fallback works.
- Under gVisor, a sandbox launches with the two options, and is refused without
  them. What the section above says does not work is refused.

What the chapter says of Incus was measured with Incus 6.0 on Ubuntu 24.04, and
no job checks it.
