# Building a Debian package

Building a Debian package from source needs the build tools, the package's build
dependencies and the source tree. You probably don't want all of those on your
host. This chapter walks through an example that creates a Debian root
filesystem with the tools in it, and runs `dpkg-buildpackage` there.

It's the Debian version of the [ebuild sandbox](ebuild-sandbox.md). That example
uses the [Gentoo provisioner](gentoo.md), and this one uses the [Debian
provisioner](debian.md) to install a Debian suite from the archive:

```sh
deb-build --rootfs ./trixie-build --cache ./deb-cache \
    --source ./hello-2.10 --output ./out
```

## The build posture

The example sets up the sandbox with ordinary `CageBuilder` calls:

- **The root is created once, with the build environment in it.** The first run
  installs the Debian build tools and the build dependencies of your source
  tree. Later runs find the root in place and skip that step, so you can leave
  `--rootfs` in the command.
- **The source is read-only.** `--source` binds the unpacked source tree at
  `/src`. `dpkg-buildpackage` writes files all over the tree it builds, so the
  build works on a copy inside the sandbox and your own tree doesn't change.
- **The root doesn't change either.** The build runs in an
  [overlay](provisioning.md#keeping-a-provisioned-root-pristine) over it.
  Everything it writes, including the copy of the source, goes to a separate
  directory beside `--rootfs`, and the example removes that when the run ends.
  Two builds can use the same root.
- **The output is read-write.** `--output` binds a directory from the host at
  `/out`. Create it first, because the example doesn't. Only the finished
  packages are copied there, with their `.changes` and `.buildinfo` files.
- **The network is off, except for loopback.** The build dependencies are
  already installed, and a build that follows Debian policy doesn't need the
  network. If yours does, `--network` shares the host's. Creating the root
  always uses the host's network, because the packages come from the archive.

By default, the sandbox runs `dpkg-buildpackage -us -uc -b` on the copy of the
source and collects the packages. If you give a command after `--`, it runs that
instead. For example, you can start a shell and work on the packaging
interactively. Anything you change in the root is gone when the run ends.

## Build dependencies are discovered, then baked

A source package lists its build dependencies in `debian/control`. The example
reads them with [`debian::build_depend_names`], which returns the package names
from the `Build-Depends`, `Build-Depends-Arch` and `Build-Depends-Indep` fields.
It adds those to the packages to install, along with the build tools. To install
something that the source package doesn't list, use `--build-dep`.

You only get the names that apply to the architecture of the root, which is the
host's in this example. An alternative for another architecture, such as
`libhurd-dev [hurd-any]`, is skipped and the next one is used. Debian's own
build machines do the same. Build profiles, such as `<!nocheck>`, aren't
checked, so the list can include a package that your build doesn't need.

The provisioner downloads from the archive and resolves the whole set itself:
the build tools, the build dependencies, and everything they need. The build
that follows can then run offline. The root's `sources.list` has no `deb-src`
line, so `apt-get build-dep` doesn't work inside the sandbox, but the build
doesn't need it.

An existing root is used as it is, with whatever the first run installed. If the
build dependencies change, create a new root with another `--rootfs`. If one is
missing, `dpkg-buildpackage` says which. Add it with `--build-dep` and create a
new root.

## Why no hardening

The example uses no [hardening](hardening.md). A package build compiles code,
writes all over a tree and runs helper programs. The sandbox's namespaces and
private root are the boundary here, and a system call filter wouldn't add a
useful one.

## The identity map

The example uses the default identity map, which has only your user, as root.
That's enough for a Debian build. The owner of each file is stored inside the
package, and `dpkg` applies it when the package is installed. The build itself
doesn't have to change any file to an owner that the map lacks.

Many modern packages, `hello` among them, declare `Rules-Requires-Root: no`.
`dpkg-buildpackage` then builds them without emulating root at all, and packages
every file as `root:root`. Other packages still need root for the packaging
step, which used to be the default. For those, `dpkg-buildpackage` uses
`fakeroot`, which is one of the installed tools. It only pretends to change
ownership, so the kernel never sees a real change.

A Gentoo build is different. Portage gives its state directories to a dedicated
`portage` user, so it needs the [subordinate
map](ebuild-sandbox.md#portage-and-the-identity-map).

## Provisioning progress

Creating the root is the slow part of a first run. The example connects an
[`observe`] sink to the provisioner and prints each event, so you can see what
is happening. The sink is attached to the `Debian` provisioner and not to its
builder, and the result is itself a `Provisioner`:

```rust,ignore
let mut sink = print_event;
provision::ensure(rootfs, &mut debian.observe(&mut sink))?;
```

This sink receives the Debian provisioner's own events: downloads, dependency
resolution and the output of dpkg. A
[`Provision::observe`](provisioning.md#progress-and-cancellation) observer only
receives the events that all provisioners have in common. Both can stop the run.

### Stopping a bootstrap

The sink is a `DebianObserver`. A closure or a function is enough to receive
events, and that's what the example uses. To be able to stop the bootstrap too,
implement the trait and its `cancelled` method:

```rust,ignore
impl DebianObserver for Progress {
    fn progress(&mut self, event: DebianEvent<'_>) {
        eprintln!("{event:?}");
    }

    fn cancelled(&mut self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }
}
```

The provisioner calls `cancelled` at these points:

- Before each request to a mirror for a release, an index or a package
- During each download
- Before each package that it unpacks
- Before each dpkg wave

A stopped bootstrap fails with `ProvisionError::Cancelled` and leaves no root
behind.

You can also use the sink to cancel `Debian::observe(...).resolve()` or
`.available()`. These don't run as part of a `Provision`, so there is no other
observer. They check before each request to a mirror, and fail with
`DebianError::Cancelled`.

## Running the example

The example is `crates/ferroday-cage/examples/deb-build.rs`. It needs the
`debian` feature:

```sh
cargo run --example deb-build --features debian -- --help
```

You also need an unpacked Debian source tree. Get one with `dpkg-source`, or
with `apt-get source` if your host is Debian or based on it:

```sh
# Fetch and unpack a source package to build:
apt-get source hello        # leaves ./hello-2.10/ (version may differ)

# Provision the build root and build the package into ./out:
cargo run --example deb-build --features debian -- \
    --rootfs ./trixie-build --cache ./deb-cache \
    --source ./hello-2.10 --output ./out

# A shell in the same posture, for interactive packaging work:
cargo run --example deb-build --features debian -- \
    --rootfs ./trixie-build --source ./hello-2.10 --output ./out -- /bin/bash
```

The first run shows the progress of the bootstrap. When a default build
succeeds, the example lists the packages in `./out`, including any from earlier
runs. The example exits with the command's exit code, so you can use it in
scripts.

[`debian::build_depend_names`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/fn.build_depend_names.html
[`observe`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.Debian.html#method.observe
