# Confining a virtual machine monitor

A virtual machine monitor, such as QEMU, Firecracker or a program built on
libkrun, runs a guest through the host's `/dev/kvm`. It's an ordinary process
that runs as your user. If a guest breaks out of its virtual machine, it has
control of that process. Running the monitor in a sandbox limits what the guest
can get at from there.

## The sandbox

The monitor needs its own program and libraries, the guest's files, and
`/dev/kvm`. This sandbox gives it those and nothing else from the host:

```rust,no_run
use ferroday_cage::{Cage, Network, SeccompPolicy, SeccompRules};

# fn main() -> ferroday_cage::Result<()> {
let status = Cage::builder()
    .empty_rootfs()
    .bind_ro("/usr", "/usr")
    .symlink("usr/bin", "/bin")
    .symlink("usr/lib", "/lib")
    .symlink("usr/lib64", "/lib64")
    .bind_ro("/srv/vm", "/vm")
    .bind("/dev/kvm", "/dev/kvm")
    .network(Network::None)
    .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
    .drop_all_capabilities()
    .command("/usr/bin/qemu-system-x86_64")
    .args(["-M", "microvm,accel=kvm", "-cpu", "host", "-m", "512"])
    .args(["-nodefaults", "-no-user-config", "-no-reboot"])
    .args(["-display", "none", "-serial", "stdio"])
    .args(["-kernel", "/vm/vmlinuz", "-append", "console=ttyS0 panic=-1"])
    .build()?
    .run()?;
# let _ = status;
# Ok(())
# }
```

The same sandbox with `fcage`:

```sh
fcage --empty-rootfs \
    --ro-bind /usr /usr \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
    --ro-bind /srv/vm /vm \
    --bind /dev/kvm /dev/kvm \
    --deny-net --seccomp curated --drop-caps \
    -- /usr/bin/qemu-system-x86_64 -M microvm,accel=kvm -cpu host -m 512 \
        -nodefaults -no-user-config -no-reboot -display none -serial stdio \
        -kernel /vm/vmlinuz -append 'console=ttyS0 panic=-1'
```

The symbolic links match a host with a merged `/usr`. `/srv/vm` contains the
guest's kernel and is read-only. If the guest writes to a disk image, add a
writable bind for the image.

## The device

The sandbox's own `/dev` doesn't include `/dev/kvm`, so you have to bind it.
Whether the monitor can then open it depends on three things:

- **Your own access.** The device keeps the host's owner, mode and access
  control list, and the sandbox gives no extra access to it. If you can open it
  on the host, you can open it in the sandbox. It doesn't matter whether that's
  through the `kvm` group or an access control list entry.
- **The command's identity.** Run the monitor as the sandbox's root, which is
  your own user. If you switch to a [run-as
  identity](identity-maps.md#running-as-a-non-root-identity) that isn't your own
  user on the host, it doesn't have your access.
- **Landlock.** If you use [filesystem
  grants](hardening.md#landlock-filesystem-rules), `/dev/kvm` needs one for
  reading and writing: `--landlock-rw /dev/kvm`.

Binding the device read-only doesn't restrict anything. It can still be opened
for writing.

## What each restriction does here

- **`--deny-net`** gives the guest no network. If a monitor passes its guest's
  connections through its own sockets, the sandbox's network limits both of
  them. The [network filter](how-the-sandbox-is-built.md#the-network-filter)
  also refuses a guest's vsock if you bind `/dev/vhost-vsock`.
- **`--seccomp curated`** doesn't affect KVM requests, but it refuses new
  namespaces. If the monitor builds a sandbox of its own, turn off the monitor's
  sandbox, or use a [policy that allows
  it](hardening.md#seccomp-syscall-filters).
- **`--drop-caps`** makes the monitor obey the mode of every file it can see.
  Without it, the monitor has every capability in the sandbox's user namespace,
  and can read files of yours whose mode would refuse it. [Capability
  drops](hardening.md#capability-drops) explains which files those are.

## What stays in view

The sandbox doesn't protect everything:

- `/dev/kvm` is an interface to the host's kernel. The monitor can make every
  request that you could make yourself, so it can still use a flaw in the host's
  KVM.
- The guest's memory is part of the monitor's. A cgroup's `memory-max` limits
  the two together, as [Limits on the whole
  tree](hardening.md#limits-on-the-whole-tree) describes.
- The monitor can read every file you bind, and so can a guest that takes over
  the monitor. This example binds all of `/usr`. A statically linked monitor
  only needs its own file.
