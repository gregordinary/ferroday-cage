# Running inside a container

You can run a sandbox inside a container. A CI job might do this, or a pod whose
program isolates the tools it runs. Container runtimes block some of what a
sandbox needs by default, so you usually have to change a few settings first.

The first half of this chapter explains what gets blocked and why. The second
half has the settings for [Docker](#docker), [Podman](#podman),
[Kubernetes](#kubernetes), [gVisor](#gvisor) and [Incus](#incus).

If you can't change the settings, use [the restriction
fallback](restriction-fallback.md). `fcage --restrict` limits a command with
Landlock and seccomp, and it works in a container with no extra options. The
only exception is gVisor, which has Landlock [turned off by default](#gvisor).

[Where it runs](host-requirements.md#where-it-runs) has a table of the places
where sandboxes were tested, and what each one needs.

## The seccomp profile

Every runtime has a default seccomp profile. Most only allow creating namespaces
and mounting if the container has `CAP_SYS_ADMIN`, which it normally doesn't.
Docker's default profile also refuses `pivot_root` and `keyctl` in every
container. The launch then fails when it creates its first namespace, and
reports `Error::UsernsUnavailable`.

Podman's default profile allows everything a launch needs except `sethostname`.
You only need another profile if your sandbox sets a hostname.

These are the system calls that a launch makes and that such a profile refuses,
with the reason for each:

```toml
{{#include ../../tools/seccomp-additions.toml}}
```

`tools/seccomp-profile.py` adds them to your runtime's default profile and
leaves the rest of it alone:

```sh
python3 tools/seccomp-profile.py default.json > fcage-seccomp.json
```

Where to get `default.json` depends on the runtime:

- **Docker:** use `default.json` from the
  [moby/profiles](https://github.com/moby/profiles) repository.
- **Podman:** use the installed `/usr/share/containers/seccomp.json`.
- **The containerd runtime, which many Kubernetes nodes use:** use a profile in
  the OCI runtime specification's format. Docker, Podman and CRI-O use a format
  with rules that depend on the container's capabilities, and containerd doesn't
  read those.

The script can read and write both formats.

Default profiles return `ENOSYS` for `clone3`, and that's fine. The library uses
`clone`, and so do C libraries when `clone3` isn't available.

## The AppArmor profile

If the host uses AppArmor, the runtime's default profile blocks `mount`, so the
sandbox's first mount fails. This applies to Docker's `docker-default`,
containerd's `cri-containerd.apparmor.d`, and the `containers-default` profile
that Podman uses when root runs it. Rootless Podman doesn't use a profile.

The launch reports `Error::MountRefused`, with the name of the profile and its
mode. Run the container unconfined, or write a profile of your own with [the
rules that a launch needs](host-requirements.md#an-apparmor-profile).

## The masked procfs

A runtime hides parts of the container's `/proc`, such as `/proc/kcore` and
`/proc/sys`, by mounting over them. The kernel then refuses to let the sandbox
mount a new procfs, which it needs if it has its own PID namespace.

The launch reports `Error::ProcfsRefused`. The error lists the mounts that are
in the way, and says what you can do: unmask the procfs, or share the
container's PID namespace. [A fresh procfs](host-requirements.md#a-fresh-procfs)
explains the kernel's rule. To check before launching, call
[`host::procfs_blocker`](https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.procfs_blocker.html).

If your program runs both inside and outside containers, it can check first, and
only share the PID namespace if it has to. This makes the sandbox weaker, as
[Sharing the PID namespace](#sharing-the-pid-namespace) explains, so decide
whether that's acceptable:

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

Two settings can only be changed on the host, or on the node in a cluster:

- **`user.max_user_namespaces`** has to allow two user namespaces for each
  running sandbox. See [Host requirements](host-requirements.md).
- **`kernel.apparmor_restrict_unprivileged_userns`** exists on Ubuntu 23.10 and
  later. It blocks user namespaces unless an AppArmor profile allows them, even
  in an unconfined container. Set it to `0`, or run the container under a
  profile that allows `userns`.

The AppArmor setting doesn't block rootless Podman, because Ubuntu comes with a
profile for it that allows `userns`.

## A read-only cgroup filesystem

In Docker, Podman and Kubernetes, a container's cgroup filesystem is read-only
unless the container is privileged. A sandbox inside can't create a cgroup
there, so you can't use [cgroup limits](hardening.md#limits-on-the-whole-tree).
If you set a cgroup parent, the launch fails with `CgroupRefusal::ReadOnly`. Use
the runtime's own resource settings to limit the whole container.

With Podman, `--security-opt unmask=ALL` makes the cgroup filesystem writable,
so the sandbox can have its own cgroup. First, move the container's processes
into a child cgroup. Then enable the controllers that your limits need in the
container's root cgroup.

## The tun device

The [native network stack](userspace-networking.md#the-native-stack) needs
`/dev/net/tun`, and most runtimes leave it out of the container. `fcage
--netstack` then exits with 125 and says `could not open /dev/net/tun`. In the
library, `NetStack::attach` fails with `NetStackError::TapOpen`. The [install
profiles](installing-dependencies.md) use the network stack, so they need the
device too.

Add the device to the container. You don't need to add a capability, because the
stack creates its interface in the sandbox's own network namespace. Adding
`CAP_NET_ADMIN` without the device doesn't help.

To check, run `fcage --host-report` in the container and look at `tun`.

## Ranges of ids

If your sandbox uses [a range map](identity-maps.md), the container's image has
to include `newuidmap` and `newgidmap`. It also needs a subordinate ID
allocation, within the IDs that the container has.

Debian installs the two helpers as set-user-ID root. In a container, that only
works if the container's root starts the sandbox. For any other user, the
helpers fail unless the container has `CAP_SYS_ADMIN`. To make them work for
every user, use file capabilities instead:

```sh
chmod u-s /usr/bin/newuidmap /usr/bin/newgidmap
setcap cap_setuid=ep /usr/bin/newuidmap
setcap cap_setgid=ep /usr/bin/newgidmap
```

## Docker

Use the generated seccomp profile, turn off AppArmor, and unmask the procfs:

```sh
docker run \
    --security-opt seccomp=fcage-seccomp.json \
    --security-opt apparmor=unconfined \
    --security-opt systempaths=unconfined \
    IMAGE fcage --rootfs /srv/rootfs -- /bin/true
```

`systempaths=unconfined` unmasks all of the container's `/proc`, and makes
`/proc/sys` writable. It also removes the mask from `/sys/firmware`. Everything
else in the container can then use those paths too, as far as its capabilities
allow. If that's too much, leave the procfs masked and share the PID namespace
instead, with `fcage --share-pid` or `CageBuilder::pid_namespace(false)`.

If the sandbox uses the network stack, add the tun device:

```sh
docker run \
    --security-opt seccomp=fcage-seccomp.json \
    --security-opt apparmor=unconfined \
    --security-opt systempaths=unconfined \
    --device /dev/net/tun \
    IMAGE fcage --rootfs /srv/rootfs --netstack -- /bin/true
```

## Podman

Rootless Podman only needs an unmasked procfs:

```sh
podman run \
    --security-opt 'unmask=/proc/*' \
    IMAGE fcage --rootfs /srv/rootfs -- /bin/true
```

If root runs Podman on a host with AppArmor, turn off the AppArmor profile too:

```sh
sudo podman run \
    --security-opt apparmor=unconfined \
    --security-opt 'unmask=/proc/*' \
    IMAGE fcage --rootfs /srv/rootfs -- /bin/true
```

`unmask=/proc/*` doesn't unmask anything under `/sys`. To unmask everything, use
`unmask=ALL`, or Docker's `systempaths=unconfined`, which Podman also accepts.
You can also leave the procfs masked and share the PID namespace, as with
Docker.

Two more options apply to both kinds of Podman:

- If the sandbox uses the network stack, add `--device /dev/net/tun`.
- If it sets a hostname, add `--security-opt seccomp=fcage-seccomp.json`.

## Kubernetes

Put the seccomp profile on every node, in the kubelet's seccomp directory. The
default is `/var/lib/kubelet/seccomp`. Then refer to it from the pod:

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

`procMount: Unmasked` only works if the pod has its own user namespace, which is
what `hostUsers: false` gives it. If your cluster doesn't support that, leave
out both settings, and share the PID namespace in the sandbox instead.

Pods don't have an option like Docker's `--device`. If the sandbox uses the
network stack, mount the node's device as a volume:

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

This works if the node's runtime lets every container use the tun device, as
runc 1.4 does. Your runtime might not, and a cluster policy can refuse
`hostPath` volumes. In that case, run a device plugin on the node, and have the
pod request the device from it.

### Testing with kind

A [kind](https://kind.sigs.k8s.io/) cluster needs an extra step. Its nodes are
containers, and kind mounts over the machine's product name and UUID in `/sys`.
Any pod with `hostUsers: false` then stays in `ContainerCreating`, with an
`error mounting "sysfs"` event. Unmount them on the node first:

```sh
docker exec kind-control-plane sh -c \
    'umount /sys/devices/virtual/dmi/id/product_name /sys/devices/virtual/dmi/id/product_uuid'
```

## gVisor

gVisor runs containers on a kernel of its own. A sandbox works on it if you set
two options:

- `--in-sandbox-cgroup=v2` gives the container a cgroup v2 filesystem. Without
  it, gVisor refuses the cgroup namespace that every launch creates.
- `--landlock=enabled` turns Landlock on. You need it for `fcage --restrict`,
  and for a sandbox with Landlock rules.

Register the runtime with both options:

```sh
sudo runsc install --runtime=runsc-cage -- --in-sandbox-cgroup=v2 --landlock=enabled
sudo systemctl restart docker
```

A launch then only needs the generated seccomp profile. gVisor doesn't use
AppArmor. It also has a `/proc` of its own, so a sandbox can mount a new one
even if the runtime's is masked:

```sh
docker run --runtime=runsc-cage \
    --security-opt seccomp=fcage-seccomp.json \
    IMAGE fcage --rootfs /srv/rootfs -- /bin/true
```

Two features don't work under gVisor:

- **Reports of seccomp refusals.** gVisor doesn't support them, and `fcage
  --host-report` says so under `seccomp-listener`.
- **The native network stack.** gVisor can't set the hardware address of the
  stack's interface.

## Incus

An Incus system container needs `security.nesting`:

```sh
incus launch images:debian/13 harness -c security.nesting=true
```

Without that option, the container's AppArmor profile refuses the sandbox's
first mount. The launch fails with `Permission denied` while mounting its root.
The error can't tell you which profile it was, because the container sees itself
as unconfined.

The option also gives the container a second procfs without the usual LXCFS
mounts on it. That's what lets a sandbox mount a new one.

You don't need any other settings. The network stack works too, because the
container already has `/dev/net/tun`.

The container's cgroup filesystem is writable, so you can use [cgroup
limits](hardening.md#limits-on-the-whole-tree). First, move all processes out of
the container's root cgroup and enable the controllers there.

If the host restricts user namespaces with AppArmor, only the container's root
can launch a sandbox.

## Sharing the PID namespace

With `pid_namespace(false)`, the sandbox uses the container's own `/proc`,
including its masks, so it doesn't have to mount a new one. In return, the
command can see the container's other processes, including your program. It can
also send signals to any of them that run as the same user.

Two Landlock settings protect your program from the command. Both need the
`hardening` feature:

- **Any Landlock rule** stops the command from tracing processes outside the
  sandbox with `ptrace`.
- **`LandlockScope::Signal`**, or `fcage --landlock-scope signal`, stops it from
  sending them signals.

See [Hardening](hardening.md) for the details.

## What CI checks

The project's CI tests this chapter. On every change, `tools/check-container.sh`
runs `fcage` from a stock image in Docker, in Podman run by root, and in
rootless Podman. It checks that:

- The restriction fallback works in a container with no extra options, both as
  root and as another user. The command can write where you allow it, and
  nowhere else.
- With the masked procfs, a default launch fails with `Error::ProcfsRefused` and
  says what to do.
- A launch works if it shares the PID namespace or if the procfs is unmasked, as
  root and as another user.
- Docker's default seccomp profile refuses the sandbox's namespaces, and
  Podman's only refuses setting a hostname.
- The default AppArmor profile of Docker, and of Podman run by root, refuses the
  sandbox's mounts. The error names the profile.
- The network stack fails without `/dev/net/tun`, and works with `--device
  /dev/net/tun`, as root and as another user.
- The container's cgroup filesystem is read-only.

Rootless Podman is tested with `kernel.apparmor_restrict_unprivileged_userns`
set to 1. The other two are tested with it set to 0.

Every week, CI also tests the current release of gVisor, with the same script.
It tests Kubernetes with `tools/check-kubernetes.py`, in a kind cluster. These
tests check that:

- The pod shown above can launch a sandbox, as root and as another user. The
  network stack works if the device is mounted, and fails if it isn't.
- With a masked procfs, or without user namespaces, only a sandbox that shares
  the PID namespace can launch.
- With the runtime's default seccomp profile, no sandbox can launch, but the
  restriction fallback works.
- Under gVisor, a sandbox needs the two options. The features listed as not
  working are refused.

CI doesn't test Incus. That section describes Incus 6.0 on Ubuntu 24.04.
