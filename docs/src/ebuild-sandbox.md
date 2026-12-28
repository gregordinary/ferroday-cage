# An ebuild development sandbox

Building a Gentoo package needs a clean root filesystem, the package tree to
build from, and the network to download sources. You don't want any of that to
change your host. This chapter walks through an example that builds packages in
a sandbox instead. It sets up a Gentoo stage3, binds a portage tree into it, and
runs `emerge`.

[Building an orchestrator](building-an-orchestrator.md) starts from a root
filesystem you already have. This example creates its own, using the [Gentoo
provisioner](gentoo.md) and the [provisioning](provisioning.md) module:

```sh
ebuild-sandbox --variant amd64-openrc --rootfs ./gentoo \
    --repo /var/db/repos/gentoo --distfiles ./distfiles \
    app-misc/hello
```

`--variant` names one of the stage3s that Gentoo publishes. The provisioner
finds the current build of that variant through a signed pointer. It checks the
tarball against the SHA-512 in a signed digest document, and extracts it.

To use a tarball you already have, give `--stage3 FILE` instead. You need this
on a machine without network access, or for a stage3 that you built yourself.

## The build posture

The example sets up the sandbox with ordinary `CageBuilder` calls:

- **The root is created once.** `provision::ensure` extracts the stage3 into the
  `--rootfs` directory and publishes it atomically. Only the first run downloads
  and extracts it, and later runs use what is there, so you can leave
  `--variant` in the command. If you create more than one root from the same
  build, `--stage3-cache` keeps the downloaded tarball between runs.
- **The portage tree is read-only.** `--repo` binds a tree from the host at
  `/var/db/repos/gentoo`. The build can read its ebuilds and eclasses but can't
  change them.
- **The caches are read-write.** `--distfiles` and `--binpkgs` bind host
  directories at `/var/cache/distfiles` and `/var/cache/binpkgs`. Downloaded
  sources and finished binary packages are then kept between runs. Create both
  directories before the first run, because the example doesn't.
- **The network is the host's.** `emerge` needs it to download sources. If
  everything is already in the distfiles cache, use `--offline` to turn the
  network off. Creating the root from `--variant` still uses it.

If you name packages, the sandbox runs `emerge --oneshot` on them. If you give a
command after `--`, it runs that instead. For example, you can start a shell in
the same sandbox and work on an ebuild interactively.

## Why no hardening

The example uses no [hardening](hardening.md). Installing a package writes all
over the tree, changes file ownership and runs helper programs. The sandbox's
namespaces and private root are the boundary here, and a system call filter
wouldn't add a useful one.

The example also turns off portage's own sandboxing, through its default
`FEATURES`. Portage's `sandbox`, `usersandbox` and `*-sandbox` features exist to
create a boundary where there isn't one. Here there is one already, and the two
get in each other's way. If a build really needs one of those features, set your
own value with `--env FEATURES '...'`. Your value replaces the whole default, so
repeat the parts you want to keep.

## Portage and the identity map

Portage expects more than one user to exist. When it starts, it gives its state
directories to the `portage` group. Its `userpriv` and `userfetch` features
switch to the unprivileged `portage` user to build and to download. The
library's default single-identity map has no such ids, so all of this would
fail. The first failure would come before a build even starts.

The example therefore uses the [subordinate identity map](identity-maps.md),
which has root and all of your subordinate ids. The `portage` user and group are
then real, and portage works without any changes to its configuration. The
example's default `FEATURES` turns `userpriv` on, so builds run as
`portage:portage`, as they would on a host.

This map needs the `subid` feature, the `newuidmap` and `newgidmap` helpers, and
a subordinate id allocation for your user. If your host is missing one of them,
[`host::range_map_blocker`](https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.range_map_blocker.html)
says which. The example prints the same message if the sandbox can't be built.

### Deleting the root

Portage's state and cache directories belong to subordinate ids on the host, so
an ordinary `rm -rf` fails inside them. Delete the tree with
`provision::Remove`, which goes back into the same map if an ordinary removal is
refused:

```rust,no_run
use ferroday_cage::IdentityMap;
use ferroday_cage::provision::Remove;

# fn main() -> Result<(), ferroday_cage::provision::ProvisionError> {
Remove::new("./gentoo-root").identity_map(IdentityMap::Subordinate).run()?;
# Ok(())
# }
```

From a shell, `fcage` does the same. It assumes the subordinate map, which is
the one this example uses. For a tree from another map, add `--identity-map`:

```sh
fcage --remove-rootfs ./gentoo-root
```

## Running the example

The example is `crates/ferroday-cage/examples/ebuild-sandbox.rs`. It needs the
`gentoo` feature for the provisioner and the `subid` feature for the identity
map:

```sh
cargo run --example ebuild-sandbox --features gentoo,subid -- --help
```

It downloads the stage3 itself, but you have to provide a portage tree. Download
the `gentoo-latest.tar.xz` snapshot from the `snapshots/` directory of a Gentoo
mirror. It extracts to a directory with a date in its name, such as
`gentoo-20261227`. Rename that to `gentoo`, or give its path to `--repo`. Create
the `distfiles` directory too.

```sh
# Provision the root and build a package into it:
cargo run --example ebuild-sandbox --features gentoo,subid -- \
    --variant amd64-openrc --rootfs ./gentoo-root \
    --stage3-cache ./stage3-cache \
    --repo ./gentoo --distfiles ./distfiles \
    app-misc/hello

# A shell in the same posture, for interactive work:
cargo run --example ebuild-sandbox --features gentoo,subid -- \
    --rootfs ./gentoo-root --repo ./gentoo -- /bin/bash
```

The example exits with the command's exit code, so you can use it in scripts.

## A note on clean builds

The sandbox can write to its root, so each build starts from what the last one
left. That's convenient while you work on one ebuild, but it isn't a fresh root
each time.

For a clean root for every build, put an
[overlay](provisioning.md#keeping-a-provisioned-root-pristine) over the stage3.
The stage3 becomes a read-only lower layer, and everything the build writes goes
to a separate upper directory. One stage3 can then serve any number of clean
builds, without extracting or copying it again. This example shows only the
overlay. Add the identity map, the portage tree and the network, as above:

```rust,no_run
# use ferroday_cage::Cage;
# fn main() -> ferroday_cage::Result<()> {
let cage = Cage::builder()
    .overlay_rootfs("./gentoo-root", "./builds/hello")
    .command("/usr/bin/emerge")
    .args(["--oneshot", "app-misc/hello"])
    .build()?;
# let _ = cage;
# Ok(())
# }
```

You can also keep the upper. That gives you a build root of its own for each
piece of work, on top of the shared stage3.

To delete an upper, use `provision::Remove::overlay_upper` with the identity map
that the build used, or `fcage --remove-overlay-upper DIR`. The `fcage` flag
assumes the subordinate map too. Don't use `rm -rf`. The overlay also has a
hidden work directory, in which the kernel leaves a directory with mode `0`, and
these calls remove both.
