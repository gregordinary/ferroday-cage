# ferroday-cage

ferroday-cage is a Rust library for running a command in a Linux sandbox. The command gets its own
root filesystem, its own namespaces and a clean environment. It doesn't need root or a daemon.

You describe the sandbox with a builder, start the command, and get its output and exit status back.
There are also calls to wait for a running command, set a deadline, ask it to stop, or kill it.

The `fcage` command-line tool provides the same sandbox from a shell.

## Try it

The examples below need a directory with a Linux root filesystem in it. The
[quick start](https://gregordinary.github.io/ferroday-cage/quick-start.html) shows how to download a
small Alpine one.

Add the library to a project:

```sh
cargo add ferroday-cage
```

Build a sandbox and run a command in it:

```rust,no_run
use ferroday_cage::Cage;

fn main() -> ferroday_cage::Result<()> {
    let status = Cage::builder()
        .rootfs("/srv/rootfs/alpine")
        .command("/bin/sh")
        .args(["-c", "echo hello from the cage"])
        .build()?
        .run()?;
    assert!(status.success());
    Ok(())
}
```

Or install `fcage` and do the same from a shell:

```sh
cargo install ferroday-cage-cli
fcage --rootfs /srv/rootfs/alpine -- /bin/sh -c 'echo hello from the cage'
```

If your root filesystem is somewhere else, such as the `alpine-root` directory from the quick start,
use that path in place of `/srv/rootfs/alpine`.

## Running code you don't trust

The default sandbox is meant for code you trust. It separates the command from the host's files,
processes and network, but that isn't enough to contain hostile code.

For untrusted code, turn on the `hardening` feature and choose the restrictions to apply. The
[hardening chapter](https://gregordinary.github.io/ferroday-cage/hardening.html) explains what each one
does and what it doesn't cover.

## Requirements

- Rust 1.91 or later
- Linux 5.6 or later, with unprivileged user namespaces turned on
- Permission to install a seccomp filter, which the default network setting needs

If your system blocks user namespaces, the error says which setting is responsible and how to
fix it. Ubuntu 23.10 and later restrict them by default. The
[AppArmor chapter](https://gregordinary.github.io/ferroday-cage/apparmor-profile.html) explains how to
allow `fcage` or another program.

A seccomp filter can fail to install if the kernel was built without `CONFIG_SECCOMP_FILTER`, or
inside a container that blocks it.

Overlay mounts need a newer kernel: Linux 5.11, or 6.6 if the upper directory is on tmpfs. The
[host requirements](https://gregordinary.github.io/ferroday-cage/host-requirements.html) chapter has
the full list.

## Getting a root filesystem

Any directory laid out like a Linux root will work. If you don't have one, the library can create
one from a tar archive, or by downloading packages from Debian, Alpine, postmarketOS or Gentoo.

The library checks the signatures and works out the package dependencies itself, so `debootstrap` and
other distribution tools aren't needed.

## Features

The basic sandbox needs no Cargo features. It includes namespaces, mounts, user and group ID mapping,
process control, output streaming and resource limits.

Everything else is optional:

| Feature | What it adds |
| --- | --- |
| [`hardening`](https://gregordinary.github.io/ferroday-cage/hardening.html) | Limits on what the command can do: Landlock rules for files and TCP ports, seccomp filters for system calls, and dropped capabilities. Also adds a fallback for systems where user namespaces are turned off |
| [`tarball`](https://gregordinary.github.io/ferroday-cage/provisioning.html) | Create a root filesystem from a tar archive (plain, gzip, xz or zstd), or export one with its ownership and extended attributes. The kernel stops an archive from writing outside its destination |
| [`debian`](https://gregordinary.github.io/ferroday-cage/debian.html) | Build a Debian root filesystem from a package mirror, in place of `debootstrap`. Packages are configured inside a sandbox |
| [`alpine`](https://gregordinary.github.io/ferroday-cage/alpine.html) | Build an Alpine or postmarketOS root filesystem, choosing packages the way `apk add` does. Install scripts run inside a sandbox |
| [`gentoo`](https://gregordinary.github.io/ferroday-cage/gentoo.html) | Set up a Gentoo root filesystem from a signed stage3, and install prebuilt packages into it |
| [`netstack`](https://gregordinary.github.io/ferroday-cage/userspace-networking.html) | Give an isolated sandbox IPv4 and IPv6 access, with control over which destinations it can reach and which of its ports are published |
| [`serde`](https://gregordinary.github.io/ferroday-cage/profiles.html) | Save and load sandbox settings as profile files, with a restricted mode for untrusted profiles |
| [`subid`](https://gregordinary.github.io/ferroday-cage/identity-maps.html) | Use more than one user or group ID inside the sandbox, with the `newuidmap` and `newgidmap` tools |

For example, to add hardening and tar support:

```sh
cargo add ferroday-cage --features hardening,tarball
```

All the dependencies are written in Rust, and none of them needs a C compiler. Only `subid` runs other
programs on the host: `newuidmap` and `newgidmap`, from the shadow suite.

## How it compares

[bubblewrap](https://github.com/containers/bubblewrap) uses the same kernel features: user and mount
namespaces, `pivot_root` and seccomp. The difference is that ferroday-cage is a library, so your
program sets up and controls the sandbox directly instead of starting a separate command.

It isn't a container runtime. There are no images or registries, and it doesn't implement the OCI
runtime specification.

Using it never requires `unsafe` code. The library does use `unsafe` internally, in three modules
listed in [CONTRIBUTING.md](CONTRIBUTING.md).

## Status

The API can still change. Until version 1.0, a release with breaking changes gets a new minor version,
such as 0.7 to 0.8. Automated checks compare the API with a saved copy and with the last release, so
that a breaking change isn't made by accident. The
[stability chapter](https://gregordinary.github.io/ferroday-cage/stability.html) explains what you can
rely on.

## Contributing and security

[CONTRIBUTING.md](CONTRIBUTING.md) explains how to build, test and propose changes. If you find a way
out of the sandbox or another security problem, please follow [SECURITY.md](SECURITY.md) instead of
opening an issue. [CHANGELOG.md](CHANGELOG.md) lists what changed in each release.

The repository has three parts:

- `crates/ferroday-cage`: the library
- `crates/ferroday-cage-cli`: the `fcage` command-line tool, built on the library's public API
- `docs/`: the [guide](https://gregordinary.github.io/ferroday-cage/), an
  [mdBook](https://rust-lang.github.io/mdBook/)

## License

<!-- prose-lint: off -- license text, quoted verbatim. -->

Licensed under either of

- Apache License, Version 2.0
  ([LICENSE-APACHE](https://github.com/gregordinary/ferroday-cage/blob/main/LICENSE-APACHE)
  or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license
  ([LICENSE-MIT](https://github.com/gregordinary/ferroday-cage/blob/main/LICENSE-MIT)
  or <http://opensource.org/licenses/MIT>)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.

<!-- prose-lint: on -->
