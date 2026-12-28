# Cargo features

The crate has **no default features**. Without any, you get the basic sandbox:
namespaces, mounts, the root filesystem, identity maps, process control, output
streaming and resource limits. It's pure Rust and needs nothing from the host
except the kernel.

Everything else is optional, so you only compile what you use:

```sh
# The sandbox alone.
cargo add ferroday-cage

# A typical consumer: profiles, a tarball-provisioned rootfs, and hardening.
cargo add ferroday-cage --features serde,tarball,hardening
```

## The features

| Feature | What it adds | Dependencies it adds |
| --- | --- | --- |
| [`serde`](profiles.md) | Saving and loading sandbox settings as profile files. `CageBuilder` can be serialized and deserialized, and `RestrictedProfile` loads a profile from an untrusted source | `serde` |
| [`tarball`](provisioning.md#the-tarball-provisioner) | The `Tarball` provisioner, which creates a root filesystem from a tar archive and detects gzip, xz and zstd by content. Also adds `export_tar`, which writes one with its ownership | `miniz_oxide`, `lzma-rust2`, `ruzstd`, `ferrotape` |
| [`debian`](debian.md) | The Debian provisioner, which builds a root filesystem for a suite and architecture from the archive. It checks signatures and resolves dependencies. Includes `tarball` | `irongall`, `sha2`, and those of `tarball` |
| [`alpine`](alpine.md) | The Alpine provisioner, which installs a set of packages from an apk repository. It checks signatures and resolves dependencies the way apk does. It also works with postmarketOS's repositories. Includes `tarball` | `ferrata`, `irongall`, `sha2`, and those of `tarball` |
| [`gentoo`](gentoo.md) | The Gentoo provisioner, which finds the current build of a stage3 variant and extracts it. It can then install prebuilt packages from the archive's binary package host. It checks signatures against a keyring included in the crate. Includes `tarball` | `irongall`, `sha2`, `md-5`, and those of `tarball` |
| [`hardening`](hardening.md) | Landlock filesystem and network rules, seccomp system call filters, dropped capabilities, and the [restriction fallback](restriction-fallback.md) for hosts without user namespaces | `seccompiler` |
| [`netstack`](userspace-networking.md) | A userspace TCP/IP stack that runs in your process and gives an isolated sandbox IPv4 and IPv6, both outbound and through published ports | `smoltcp`, `aes`, `aes-gcm`, `hkdf`, `sha2` |
| [`subid`](identity-maps.md) | Ranges of user and group ids inside the sandbox, set up with the shadow suite's `newuidmap` and `newgidmap` | None |

All of these dependencies are pure Rust. Where one offers a C backend, it's
turned off, so you never need a C compiler.

Two of them use the `libc` crate, which is a set of bindings to the C library
your target already has. `seccompiler`, which `hardening` adds, uses it on every
target. `cpufeatures` uses it on aarch64, to ask which processor extensions the
hashes and ciphers can use. It comes with `tarball`, all three distribution
features and `netstack`. Both run in your own process, and the sandbox doesn't
call either of them after the fork.

`subid` adds no dependency, but it's the only feature that makes the library run
other programs on the host. The [`DirectMapper`](identity-maps.md#delegates)
delegate doesn't need them. It's in every build, and the library tries it first
unless you supply a delegate of your own.

## Choosing a set

- **Running a command in a root filesystem you already have:** no features. The
  library only needs a directory, however you created it.
- **Running untrusted code:** `hardening`, for its Landlock, seccomp and
  capability settings. It also has the restriction fallback, in case user
  namespaces are turned off on some of your hosts.
- **Loading sandbox settings from files:** `serde`.
- **Creating the root filesystem too:** `tarball` for an archive, `debian` for
  Debian, `alpine` for Alpine or postmarketOS, or `gentoo` for a signed Gentoo
  stage3. The distribution features add little to what `tarball` compiles. All
  three add `irongall`, `alpine` adds `ferrata`, and `gentoo` adds `md-5`.
  `irongall` and `ferrata` have no dependencies of their own.
- **Giving the sandbox network access:** `netstack`, for the library's own
  stack. You can [attach an external stack](userspace-networking.md) without any
  feature.
- **Using more than one user or group id in the sandbox:** `subid`. The host
  also needs the shadow helpers and a subordinate id allocation.

## In the command-line tool

`fcage` is built with every feature turned on, so it can load any profile the
library accepts. It's the quickest way to try some settings before you choose
features for your own `Cargo.toml`.

It covers most of the library:

| Part of the library | In `fcage` |
| --- | --- |
| The launch builder, and the restriction fallback through `--restrict` | Every setting, except the two that a command line can't express: an open descriptor as the command's standard input, and an identity-map delegate, which is code. Standard output and standard error have no flags, because the shell can already redirect them. |
| The network stack | Every setting, as `--netstack-*`. |
| Creating a root filesystem with a provisioner | Nearly every setting, including plan and pin documents, so a reproducible install works from the command line. A custom transport and an identity-map delegate are code, so they aren't available. For a Gentoo stage3 that you have already resolved, use `--gentoo-build-id`. |
| Layered provisioning | Not available. A provisioner with a base layer writes its increment to a disposable overlay upper, and `fcage` only creates complete root filesystem directories. |
| Exporting a root filesystem | The identity map and the limit on modification times, as `--identity-map` and `--clamp-mtime`. `--export-to` says where to write. The two settings that take code aren't available: an identity-map delegate, and the filter that chooses what the archive contains. |
| Looking at an archive without installing | For Gentoo: stage3 variants, binary packages, an installed set, and when each certificate in the included keyring stops being valid. For Debian: the same for the certificates in a keyring. Not available for Alpine. |

The full record is `tools/parity.toml` in the repository. For every setting of
every public builder, it gives the matching flag or the reason there isn't one.
A CI check compares the record with the library and with the tool. The check
finds the builders in the API itself, so a new one can't be missed. The last row
of the table isn't part of that record, because it doesn't come from a builder.

## Documentation

docs.rs builds the crate with all features, so the published API documentation
covers everything. If you run `cargo doc` yourself, you only see the items for
the features you turned on. Sections about the other features are left out along
with their links, so there are no broken links.
