# Introduction

ferroday-cage is a Rust library for running a command in a Linux sandbox. The
command gets its own root filesystem, its own namespaces and a clean
environment. It doesn't need root or a daemon. A default build is pure Rust and
runs no other programs on the host.

You describe the sandbox with a builder, start the command, and get its output
and exit status back. The [quick start](quick-start.md) builds a first sandbox
in a few minutes.

The `fcage` command-line tool provides the same sandbox from a shell. It's built
with every feature turned on, so it can load any profile the library accepts.
Nearly every setting of the launch builder has a flag. The exceptions are the
settings that a command line can't express, such as an open descriptor for the
command's standard input. The [features
chapter](features.md#in-the-command-line-tool) lists what the tool covers. If
your program isn't written in Rust, it can run `fcage` instead of linking the
library, as [Driving fcage from a program](driving-fcage-from-a-program.md)
explains.

The basic sandbox needs no Cargo features. Provisioning, hardening, profiles and
the network stack are optional. The chapter on each one says which feature it
needs, and [Cargo features](features.md) lists them all.

## Isolation model

The sandbox is built from unprivileged user namespaces, and your user becomes
root inside it. By default, the command gets:

- Your root filesystem at `/`, with a fresh `/proc`, a minimal `/dev`, a tmpfs
  `/tmp` and your bind mounts on top.
- PID, mount, UTS, IPC, cgroup and network namespaces of its own. It runs as PID
  2, under a small init that collects orphaned processes.
- A clean environment, default signal handling, and no open descriptors except
  its standard streams.

The command also runs in a second user namespace, nested inside the sandbox's
own. That locks the flags of every mount the setup made, so the command can't
make a read-only bind writable. Setuid files in the root have no effect. [How
the sandbox is built](how-the-sandbox-is-built.md) describes the mechanism, and
[The process model](process-model.md) covers processes, lifetimes and signals.

### Output and control

You can collect the command's output whole, or receive it live through an
observer. While the command runs, a handle lets you wait for it, set a deadline,
ask it to stop, or kill it. With the `serde` feature, you can also save a
sandbox's settings to a profile file and load them again. These chapters have
the details:

- [Streaming output](streaming.md)
- [Profiles](profiles.md)
- [Embedding in a runtime](embedding.md), for a thread pool or an async runtime
- [Building an orchestrator](building-an-orchestrator.md), a complete example
  that uses profiles

### Network access

By default, the sandbox has only a loopback interface. To give it network
access, attach a userspace network stack. The sandbox keeps its private network
namespace, and the host's network configuration doesn't change.

The library includes a stack of its own, which needs no privileges and no other
program. It supports outbound IPv4 and IPv6, with rules that limit the
destinations by address or by name, and inbound connections to the ports you
publish. An external stack such as `pasta` or `slirp4netns` can be attached the
same way. See [Userspace networking](userspace-networking.md).

### The root filesystem

You provide the root filesystem, and any directory laid out like a Linux root
works. The library can also [create one](provisioning.md) from a tar archive. Or
it can download [Debian](debian.md), [Alpine or postmarketOS](alpine.md), or
[Gentoo](gentoo.md) from the distribution's own archive. Three chapters work
through a complete example:

- [An ebuild development sandbox](ebuild-sandbox.md) sets up a Gentoo stage3 and
  builds a package in it.
- [Building a Debian package](building-a-debian-package.md) creates a Debian
  root and builds a `.deb` from source.
- [A foreign-architecture test run](cross-architecture.md) builds and runs arm64
  binaries on an x86_64 host, through the `qemu-user` binfmt handler.

### Running code you don't trust

The default sandbox is meant for code you trust. It gives the command a
controlled view of the filesystem, separate namespaces and a clean environment,
but it is not a boundary against hostile code.

For untrusted code, turn on the `hardening` feature and choose the restrictions
to apply: Landlock filesystem rules, seccomp system call filters, and dropped
capabilities. [Hardening](hardening.md) explains each one, and [Confining an
agent's tool commands](agent-tools.md) applies them to a coding agent. If a host
can't create user namespaces at all, [the restriction
fallback](restriction-fallback.md) can still limit what a command does.

## Requirements

- Rust 1.91 or later. [Stability and
  versioning](stability.md#minimum-supported-rust-version) explains when that
  minimum can change.
- Linux 5.6 or later, with unprivileged user namespaces turned on.
- Permission to install a seccomp filter, which every launch does.

[Host requirements](host-requirements.md) has the full list. The [restriction
fallback](restriction-fallback.md) is the exception. It doesn't need user
namespaces, only seccomp, and Landlock if you use any grants.

## Status

ferroday-cage is under active development, and the API can still change during
the 0.x releases. [Stability and versioning](stability.md) explains what you can
rely on in each interface.
