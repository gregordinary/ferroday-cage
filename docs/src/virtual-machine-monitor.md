# Confining a virtual machine monitor

A virtual machine monitor such as QEMU, Firecracker or a program built on
libkrun runs a guest through the host's `/dev/kvm`, as an ordinary process of
the calling user's. A guest that breaks out of its virtual machine lands in that
process. A sandbox around the monitor bounds what it reaches from there.

## The sandbox

The monitor needs its own program and libraries, the guest's files, and
`/dev/kvm`. The sandbox holds those and nothing else of the host:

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

The links are those of a merged-`/usr` host. `/srv/vm` holds the guest's kernel,
and is bound read-only. A disk image the guest writes to needs a writable bind
of its own.

## The device

The managed `/dev` holds no `/dev/kvm`, so the monitor has it only where a bind
names it. Three things decide whether it opens:

- **The calling user's access.** The node keeps the host's owner, mode and
  access control list, and the sandbox adds no access to them. A user who opens
  it on the host, by an access control list entry or as a member of the `kvm`
  group, opens it in the sandbox.
- **The command's identity.** A [run-as
  identity](identity-maps.md#running-as-a-non-root-identity) other than the
  calling user's is another user to the host, with none of the caller's access.
  The monitor therefore runs as the sandbox's root, which is the calling user.
- **Landlock.** Where a [filesystem
  grant](hardening.md#landlock-filesystem-rules) applies, `/dev/kvm` needs one
  for reading and writing: `--landlock-rw /dev/kvm`.

A read-only bind of the node opens it for writing all the same, and restricts
nothing.

## What each restriction does here

- **`--deny-net`** leaves the guest no network. A monitor that carries its
  guest's connections through sockets of its own is held to the sandbox's
  network, and so is the guest. The [network
  filter](how-the-sandbox-is-built.md#the-network-filter) also refuses a guest's
  vsock through a bound `/dev/vhost-vsock`.
- **`--seccomp curated`** leaves KVM's requests alone. It refuses creating a
  namespace. A monitor that builds a sandbox of its own runs with that sandbox
  turned off, or under a [policy that allows
  it](hardening.md#seccomp-syscall-filters).
- **`--drop-caps`** holds the monitor to the mode of each file in view. Without
  it, the monitor holds every capability in the sandbox's user namespace, and
  reads files of the calling user's whose mode refuses it. [Capability
  drops](hardening.md#capability-drops) sets out which files those are.

## What stays in view

- `/dev/kvm` is an interface to the host's kernel. A sandboxed monitor can make
  every request of it that the calling user can, and a flaw in the host's KVM is
  within its reach.
- The guest's memory is the monitor's. A cgroup's `memory-max` bounds the two
  together, as [Limits on the whole
  tree](hardening.md#limits-on-the-whole-tree) describes.
- The files bound in are the monitor's to read, and so a guest's that takes it
  over. The recipe binds the whole of `/usr`. A monitor linked statically needs
  its own file alone.
