# A Debian userland

With the `debian` feature, you can create a Debian root filesystem and run a
sandbox in it, to build or run Debian software. You choose a suite and an
architecture, and the library downloads the packages from the archive and
installs them. It's a pure-Rust replacement for `debootstrap` and `mmdebstrap`.
It talks to the archive directly, and configures the packages by running dpkg
inside a sandbox of its own.

```rust,no_run
use ferroday_cage::provision::{self, debian::Debian};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut debian = Debian::builder("trixie")
    .include(["build-essential", "git"])
    .cache_dir("/var/cache/fcage/debs")
    .build()?;
provision::ensure("/var/lib/machines/trixie", &mut debian)?;
# Ok(())
# }
```

`Debian` implements [`Provisioner`](provisioning.md), so `provision::ensure`
publishes the result in one atomic step. The destination directory either
doesn't exist or holds a complete, configured tree.

[Building a Debian package](building-a-debian-package.md) shows a complete
example. It bootstraps a suite with build tools, then builds a `.deb` from
source inside a sandbox, and the host isn't touched.

## How it works

A bootstrap has four stages:

1. **The signed release.** It fetches `InRelease` and verifies its OpenPGP
   signature against the archive keyring. It checks that the release is for the
   suite you asked for and hasn't expired. The release contains the digests of
   every package index: SHA-256, SHA-512, or both.
2. **The package set.** It fetches the package indexes, verifies them, and works
   out which packages to install.
3. **Download and extract.** It downloads each package, verifies every digest
   that the index records for it, and extracts its files into a staging tree.
4. **Configuration.** It runs dpkg inside a sandbox in the staging tree, so this
   needs no privilege on the host. When every package is installed, the tree is
   published.

### The package set

Each component has a `Packages` index. It's verified against every digest that
the release records for it, as apt does, so a mismatch in any of them refuses
the index. A repository can also keep its `Architecture: all` packages in a
separate index, and that one is read too. Debian's archive doesn't, and says so
in `No-Support-for-Architecture-all: Packages`.

The set of packages to install is the base system plus the packages in
`include`, with all of their dependencies. The base system is every package that
the primary repository marks as essential or required, plus `apt`. No two
packages in the set conflict.

If the library can't use an entry in the index, it leaves the entry out.
`DebianEvent::Index` reports how many were left out. An entry is left out for
any of these reasons:

- Its package name or version has characters that Debian policy doesn't allow.
- It lacks a field that's needed to fetch the package.
- It has no SHA-256 or SHA-512 digest in the right form.
- Its pool path would lead out of the mirror.

### The staging tree

Packages are extracted with the same kernel-enforced containment as in the
tarball provisioner. The merged-usr symlinks are created first, so packages that
ship `/usr`-native paths resolve correctly.

The staging tree's own directory has mode `0755`, the mode that `base-files`
gives `/`. Every `.deb` also has an entry for the root that it's unpacked into,
but that entry isn't used. Otherwise the root's mode would depend on which
package was extracted last.

### Configuration and apt sources

dpkg configures the packages in waves, modeled on a second-stage bootstrap.

The bootstrap also writes the tree's `sources.list`, so you can use apt in the
finished tree. Each line has a `signed-by` keyring, which depends on how the
release was verified:

- **With the embedded archive keyring.** The line refers to
  `/usr/share/keyrings/debian-archive-keyring.gpg`. That file belongs to the
  `debian-archive-keyring` package, which `apt` depends on. The bootstrap
  doesn't write over it, and upgrades of the package bring the new keys when the
  archive changes them. If the tree doesn't have the package, the bootstrap
  writes the embedded keyring to
  `/usr/share/keyrings/fcage-archive-keyring.gpg`, and the line refers to that
  file.
- **With your own keyring, from [`keyring`].** It's written to
  `/usr/share/keyrings/fcage-archive-keyring.gpg`, a path that no package uses.
  You have to keep it up to date yourself.

A repository that [allows a stale release](#repositories) gets
`check-valid-until=no` in its line. That way, `apt-get update` in the tree
accepts the expired release that the tree was built from. A repository on a
`file://` mirror gets no line and no keyring. Its URL is a directory on the
host, which a sandbox in the tree can't see. A source that can't be read makes
every update fail.

Under the single-identity map, the bootstrap also configures apt to run its
download methods as root. Normally, apt switches to the `_apt` user for that,
but this map doesn't have that user. Under a range map, apt keeps its default
sandbox.

At the end, the bootstrap removes the logs and other records of its own run, and
empties any machine id that a package generated. [What a bootstrap does not
keep](#what-a-bootstrap-does-not-keep) lists them.

### Name resolution in the tree

A bootstrapped tree has no `/etc/resolv.conf`, because the resolver
configuration depends on where you deploy the tree. `apt-get update` in a
sandbox can still resolve names, because host networking binds the host's
`resolv.conf` into it. The bind creates an empty file to mount onto, and removes
it once the sandbox is gone. The tree still doesn't have one afterwards:

```rust,no_run
# use ferroday_cage::{Cage, Network};
# fn main() -> ferroday_cage::Result<()> {
Cage::builder()
    .rootfs("/var/lib/myapp/debian")
    .network(Network::Host)
    .command("/usr/bin/apt-get")
    .args(["update"])
    .build()?
    .run()?;
# Ok(())
# }
```

If you plan to export the tree, [What a launch leaves in the
tree](provisioning.md#what-a-launch-leaves-in-the-tree) explains what else a
sandbox can leave in it.

## The package cache

Use `cache_dir` to keep the downloaded packages in a directory. A later
bootstrap that needs the same version uses the file from there and doesn't
download it again. The cache directory is yours: the library creates it if it
doesn't exist, and never removes it.

Entries are stored by digest, and a file in your cache is verified against its
digest every time it's used. A truncated or altered entry is downloaded again, from any of
the mirrors that the package's repository lists. The same happens to an entry
that another user could write to, because they own it or because its mode allows
it. A new download is writable only by its owner.

Without a cache directory, packages are downloaded into a directory beside the
tree, and that directory is deleted when the run ends. That's true even if the
run fails, so a failed bootstrap leaves nothing beside the tree it didn't
publish. The run creates the directory itself, readable only by you, and first
removes anything that already has that name. The name is predictable, so if
other users can write to the parent directory, one of them could have created
it. A package in that directory is verified once, as it arrives. It's only
verified again if the file has changed by the time it's extracted.

With a cache directory, the packages for a run are first copied from the cache
into that same private directory. Extraction verifies the copy, and dpkg only
reads the copy. A cache is shared and outlives the run, so someone could replace
a package in it after it was verified. That package would never get to dpkg.

A package is never kept in memory. The download is written to a staging file as
it arrives, then read back to compute its digest. It's only renamed into the
cache if the digest matches the one that the archive recorded. Installing also
streams the package, from the decompressor straight into the extractor. A 90 MB
kernel package therefore needs no more memory than a shell script. A file never
gets its final name in the cache before it's verified.

Any number of bootstraps can use one cache directory at the same time, from one
process or several. Each writer stages an entry under its own unique name and
publishes it with a rename. If two bootstraps download the same package at once,
both succeed and both end up with the same file. If you build several trees in
parallel, you can use a single cache for all of them.

### The newest release seen

A cache also protects you from a mirror that goes back in time. For each mirror
and suite, it records the date of the newest release that a run accepted. A
later run refuses a release from that mirror with an earlier date.

A signed release still verifies long after it was signed. A mirror could
therefore serve an old release and the old packages in it. Over plain HTTP, so
could anyone who can answer in the mirror's place. `Valid-Until` only prevents
that if the release has one, and Debian's stable suite doesn't.

The record covers every release that has to be fresh. That's a release from a
signed repository, on a mirror that isn't a snapshot, without
[`allow_stale_release`]. Mirrors are told apart by URL, so two mirrors that are
an update apart each have their own date. A backstop that hasn't served anything
yet has no date to meet.

The record also keeps the release's `Codename`, and a release with a different
one, or without one, is refused. [Trust](#trust) explains why. The codename
applies to the whole repository, so a release from one mirror must also match
what's recorded for the others. A snapshot backstop's release must match it too,
although it has no date to meet. Failing over from the primary to a backstop
therefore can't take you back to an earlier series.

Without a cache directory, nothing is recorded, and only `Valid-Until` limits
the age of a release. Each record is a hidden file beside the packages. Its name
is `.fcage-release.` followed by a digest of the mirror and the suite. Delete
the file to forget that mirror's date and series.

The run fails with `DebianError::Io` if another user could write to a record, or
if you can't read it. The error says which record it was. A run never leaves a
record like that, so its date can't be trusted. Treating it as missing would let
an old release through.

Keep the cache in a place where no other user can write. Someone who can delete
files there can make the next run forget the date.

## Selecting packages

The set of packages to install starts with the base system and the packages in
`include`. All of their dependencies are added, and the packages in `exclude`
are left out.

The base system is chosen by priority, not from a fixed list. `base_priority`
sets the least essential `Priority` that still belongs to the base. The base is
then every essential package, plus every package with that priority or a more
essential one. Only the primary repository is used for this, as `debootstrap`
only uses one archive. The default is `Priority::Required`, which is
`debootstrap`'s minbase: only essential and required packages. You can choose a
less essential priority to get a larger base:

```rust,no_run
use ferroday_cage::provision::debian::{Debian, Priority};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let debian = Debian::builder("trixie")
    .base_priority(Priority::Important)
    .build()?;
# let _ = debian;
# Ok(())
# }
```

`Priority::Important` adds packages such as `cron` and `logrotate`, so you don't
have to list them in `include`. It matches the corresponding bootstrap variant.
The base also stays in step with the archive: if the archive gives a package
that priority, you get it without changing your code. Priorities below
`Priority::Standard` add most of the archive, so they aren't useful for a base
system.

Use `exclude` to keep a package out. An excluded package isn't part of the base,
and it's skipped as an alternative for a dependency. For example,
`network-manager | isc-dhcp-client` resolves to the package that isn't excluded.
It works like `pkgname-` in apt:

```rust,no_run
use ferroday_cage::provision::debian::Debian;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let debian = Debian::builder("trixie")
    .include(["network-manager"])
    .exclude(["isc-dhcp-client", "dhcpcd-base"])
    .build()?;
# let _ = debian;
# Ok(())
# }
```

The exclusion applies while the packages are being selected, so the resolved
plan and the finished tree agree. If you purged a package after the install
instead, it would be installed first. If a hard dependency can only be met by an
excluded package, the bootstrap fails and doesn't produce a broken set. It also
fails if you exclude a package that's in `include`.

### Architecture qualifiers

A dependency can have an architecture qualifier, and so can an entry in
`Conflicts` or `Breaks`. It's read as apt reads it for one architecture:

- The bootstrap's own architecture and `:native` mean the same as no qualifier.
- `:any`, as in `perl:any`, only matches a package that is `Multi-Arch:
  allowed`. It matches by the package's own name or by a name it provides.
- Any other architecture matches nothing in the set, so nothing satisfies a
  dependency on `libc6:i386`.

### Choosing a provider

Several packages can provide the same virtual name. A dependency on such a name
gets the provider that apt would choose. If a provider is already selected, that
one is used. Otherwise they're ranked by these rules, in order:

1. An essential provider comes first.
2. Next comes one marked `Important` or `Protected`.
3. Next comes the one with the more essential `Priority`.
4. If they're still equal, the winner is the one whose name first appears latest
   in the indexes.

For example, `devscripts` depends on `sopv | gpgv`, and that gets `sopv-gpgv`,
as it does in apt. `dpkg-dev` mentions every other provider of `sopv` earlier.

### What a resolution refuses

If nothing can satisfy a dependency, the resolution fails. That happens in five
cases:

- No configured archive has the name.
- The archives only have the name at a version that the dependency doesn't
  accept.
- A hard dependency needs a package that you excluded.
- A [pin](#holding-a-resolution-to-a-plans-versions) fixes the package at a
  version that the dependency doesn't accept.
- In a [layered build](#layered-build-roots), nothing that the base keeps or the
  increment installs satisfies it. For example, the increment might replace the
  version it needs.

dpkg configures with `--force-depends`, so the install would succeed anyway and
leave you with packages that can't work. That's why the resolution refuses.

Relations are read as apt reads them. A version without an operator, such as `bb
(2.0)`, means exactly that version, like `bb (= 2.0)`. A `Provides` entry gives
a name with the version after an `=`, or with no version. Debian Policy doesn't
allow any other operator there, and an entry that has one provides nothing.

You see every problem at once, so you can correct an install list with four
mistakes in one pass. Each problem is reported as a
`DebianEvent::Unsatisfiable`, which says what's missing, which package needs it,
and why it couldn't be supplied. The final error lists them all. If the pin
caused any of them, the error is `DebianError::Pin`, and it lists every package
that the pin couldn't hold.

After a problem, the resolution continues without the dependency it couldn't
satisfy, so the other results aren't affected. If two packages need the same
missing name, you get two reports, because both packages have to change.

### Conflicts and Breaks

As in apt, no two packages in the set can conflict, which means that one has a
`Conflicts` or `Breaks` entry for the other. An entry matches a package in the
same way as a dependency does. It matches by name, at a version that it accepts,
or through a `Provides`. An unversioned `Conflicts: mail-transport-agent`
therefore matches every provider of that name. [Architecture
qualifiers](#architecture-qualifiers) work the same way too.

A package never conflicts with itself. That's why a package can list the same
virtual name in `Conflicts`, `Provides` and `Replaces` to keep out every other
provider.

Conflicts are avoided when an alternative is chosen, so the order matters. The
resolution uses the same order as apt. It first selects the whole install list.
Then it goes through the list in order and follows each package's dependencies
depth first, with `Pre-Depends` before `Depends`.

For each group of alternatives, it takes the first one that doesn't conflict
with anything selected so far. It tries the package that the alternative names,
then each of its providers, and then the next alternative. If `postfix` is
selected, `default-mta | mail-transport-agent` therefore never adds a second
mail transport agent.

An alternative can turn out not to be installable. Something it depends on might
be excluded, or missing from the archive, or conflict with a package that's
already selected. The resolution then takes the next alternative. If there's none
left, the package that needed them can't be installed either, and it's passed
over in the same way. A package that was passed over isn't tried again.

This is how apt does it too. The resolution only fails once a package that you
listed in `include`, or one of the base system, can't be installed. The error
then names the dependency or the conflict that's in the way.

A package that's selected later can conflict with an earlier one. The earlier
one is dropped if both of these are true:

- The later package is the one that states the conflict.
- The earlier package was only added by a dependency. You didn't list it in
  `include`, and a base layer doesn't keep it.

The packages that only the dropped one needed are dropped too, and any
dependencies it satisfied are resolved again. That's what apt does when it
unmarks a package. In every other case, the later package can't be installed.
Like apt, the resolution doesn't go back and choose again for the earlier one.

Each conflict is reported as a `DebianEvent::Conflict`, which gives the entry,
the package that states it, and the package it matches. The final error lists
all of the conflicts, together with every dependency that couldn't be satisfied.

## Repositories

A bootstrap uses one or more repositories. If you only need one mirror, set the
primary repository with
[`mirror`](https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.DebianBuilder.html#method.mirror)
and the setters that go with it. To add more, use [`repository`]. Each
[`Repository`] has an ordered list of mirror URLs, so you can use it for
separate sources, or for several URLs of the same source.

The built-in transport only supports `http://` and `file://`. For an `https://`
mirror, you need to supply your own transport through [`fetcher`], as
[Trust](#trust) explains. Packages are authenticated by the archive's signature
and not by the transport.

### Separate sources

You can combine several sources in one resolution, such as a local pool of your
own `.deb`s and one or more signed repositories. Each one is a separate
repository with its own way of being trusted, and they all contribute packages
to the same set:

```rust,no_run
use ferroday_cage::provision::{self, debian::{Debian, Repository}};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let local = Repository::builder("trixie")
    .mirror("file:///srv/my-debs")
    .trust_unsigned(true)
    .name("local")
    .build()?;

let mut debian = Debian::builder("trixie")
    .include(["my-package"])
    .repository(local)
    .build()?;
provision::ensure("/var/lib/machines/trixie", &mut debian)?;
# Ok(())
# }
```

Each name resolves to one version across all of the repositories, chosen the way
apt does by default. Between repositories of the same
[rank](#releases-ranked-below-the-rest), the higher version wins. A repository
with a higher version of a package therefore replaces the mirror's. If only the
local pool has a package, it comes from there, and its dependencies can still
come from the mirror. If two repositories have exactly the same version, the
earlier one is used, and the primary comes first.

The local pool has the `dists/` layout, which apt also reads and which mirrors
use. It's trusted without a signature, like `[trusted=yes]` in apt. That suits a
build that regenerates a pool of its own `.deb`s on each run.

Each additional repository gets its own `/etc/apt/sources.list.d/<name>.list` in
the finished tree. If it has a keyring, that's written to
`/usr/share/keyrings/<name>.gpg`, and the source is signed by it. The names have
to be different, so the builder refuses two additional repositories that would
write the same files. If you don't set a [`name`], one is generated from the
repository's position. Your own names can't be the same as a generated one
either.

A local pool on a `file://` mirror writes neither file, because the tree can't
see the host path. If you want `apt` in a sandbox to use the pool, bind the pool
into the sandbox read-only. Then write a `deb [trusted=yes] file:///<path>` line
with the path where you bound it.

### Several URLs for one source

A repository can also have backstops: more URLs for the same source, for when
the live mirror can't serve something. A common one is `snapshot.debian.org`.
[`mirror_fallback`] adds a backstop to the primary. For any other repository,
use
[`Repository::builder`](https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.Repository.html#method.builder)
and its own
[`mirror_fallback`](https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.RepositoryBuilder.html#method.mirror_fallback).

Backstops are tried in order, in any of these cases:

- The live mirror doesn't have the file, for example because the version is no
  longer in the live pool.
- The transport fails.
- The mirror returns an unsuccessful HTTP status.

In this example the backstop is a snapshot, so it's added with
[`snapshot_fallback`]. The next section explains what's different about those:

```rust,no_run
use ferroday_cage::provision::debian::Debian;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let _debian = Debian::builder("trixie")
    .mirror("http://deb.debian.org/debian")
    .snapshot_fallback("http://snapshot.debian.org/archive/debian/20250101T000000Z")
    .build()?;
# Ok(())
# }
```

An index is first requested from the mirror that served the release, and must
match that release. If that mirror can't serve it, another one is asked. That
mirror might have a different state of the archive. If its index isn't the one
that the release records, the next mirror is asked.

If no mirror has the right index, the run fails, and the error gives the first
mirror whose index was different. That's `DebianError::Digest`, or
`DebianError::Fetch` if the index was longer than the release says.

### Snapshot mirrors

A snapshot's release has normally expired. If you add a backstop with
[`snapshot_fallback`], its release is accepted past its `Valid-Until`, but the
signature is still verified. The live mirror's release still has to be fresh.
Neither the live mirror nor anyone answering in its place can therefore give you
an expired release.

If the whole repository is a past state, use [`allow_stale_release`], which
turns the freshness check off for all of its mirrors. A backstop is only used
while fetching. The finished tree's `sources.list` has the live mirror in it,
not the snapshot.

For a snapshot, the expiry can't tell you which past release you got, but the
URL can. A `snapshot.debian.org` or `snapshot.ubuntu.com` URL ends in the moment
when the snapshot was taken. A release from such a mirror must be dated no later
than that moment. If it has a `Valid-Until`, it must also have been valid at
that moment.

Over a plain transport, nobody can therefore give you a release that was signed
after the snapshot. If the suite uses `Valid-Until`, they can't give you one
that had already expired by then either. Debian's stable suite doesn't use it,
so there's only an upper limit on the date. Any earlier release signed by the
same key is accepted. The same is true for a live mirror if no
[cache](#the-package-cache) has recorded its newest release. If a mirror's URL
ends in anything else, its release isn't checked against a moment.

### What adding a repository means for trust

Every check runs separately for each repository. The signature is checked
against that repository's keyring, and the release must be for the right suite.
With `trust_unsigned`, the transport has to be one that's allowed.

Package names aren't divided between repositories, though. Any repository can
replace any package by offering a higher version at the same rank. That includes
`debian-archive-keyring`, and the finished tree's primary source uses the
keyring from that package, whichever repository it came from. When you add a
repository, you therefore trust its signer with the whole tree, just as you do
when you add a source to apt.

The `deb-multirepo` example creates a root from the archive mirror and a local
trusted pool. Its `--snapshot` option adds a snapshot backstop. The backstop's
expired release is accepted, and the live mirror's still has to be fresh.

### Releases ranked below the rest

A release can ask to be ranked below others, and apt gives it a lower priority.
`experimental` sets `NotAutomatic`, which apt ranks at 1. A backports suite also
sets `ButAutomaticUpgrades`, which apt ranks at 100. Every other release ranks
at 500. A version from a higher-ranked release always wins, whatever the version
numbers are. A lower-ranked release therefore only supplies packages that no
other repository has.

If you add `experimental` to get one package, nothing else in the root changes.
To take a package from it, write the release after the package's name in
`include`, as in apt's `apt install name/release`:

```rust,no_run
use ferroday_cage::provision::debian::{Debian, Repository};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let backports = Repository::builder("trixie-backports")
    .mirror("http://deb.debian.org/debian")
    .keyring("/usr/share/keyrings/debian-archive-keyring.gpg")
    .name("backports")
    .build()?;
let debian = Debian::builder("trixie")
    .repository(backports)
    .include(["linux-image-amd64/trixie-backports"])
    .build()?;
# let _ = debian;
# Ok(())
# }
```

`name/release` takes the highest version of the package from the repository that
you configured with that suite. If that package has a versioned dependency that
the other candidates can't satisfy, the dependency comes from the same release,
and so on down. That's also how apt resolves the request. You only get what the
entry needs from that release. If no repository has that suite, the builder
refuses the entry. If the release doesn't have the package, the resolution
fails.

Most releases don't ask for a lower rank. If you add a newer Debian release, or
a vendor's archive, each package that it has at a higher version replaces yours.
To add one for only a few packages, give it a rank with [`rank`]:

```rust,no_run
use ferroday_cage::provision::debian::{Debian, Repository, RepositoryRank};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let forky = Repository::builder("forky")
    .mirror("http://deb.debian.org/debian")
    .keyring("/usr/share/keyrings/debian-archive-keyring.gpg")
    .name("forky")
    .rank(RepositoryRank::OnRequest)
    .build()?;
let debian = Debian::builder("trixie")
    .repository(forky)
    .include(["cmake/forky"])
    .build()?;
# let _ = debian;
# Ok(())
# }
```

`OnRequest` ranks the repository as `experimental` is ranked, and
`AutomaticUpgrades` as a backports suite is. The choice only matters in a layered
build, which the next paragraph describes. A rank can't raise a repository: a
release that asks for a lower rank keeps it.

The rank applies while you provision. The finished tree's `apt` doesn't know
about it, and ranks the repository as its release asks. If you keep the tree and
upgrade it with `apt`, add a file to `/etc/apt/preferences.d` that gives the
release a lower priority:

```text
Package: *
Pin: release n=forky
Pin-Priority: 1
```

In a layered build, the packages installed in the base rank at 100, as installed
versions do in apt. A base package is only replaced if a dependency needs a
newer version, and only by a version that apt would upgrade to:

- A newer version from a default release can replace it.
- A backports version can only replace it if no default release has the
  installed version, which means that it came from backports.
- An `experimental` version never replaces it.
- Nothing is ever downgraded.

## Publishing a local pool

[`Pool`] creates the kind of local trusted pool that the previous section uses.
It takes a set of `.deb`s, and creates or updates a repository with the `dists/`
layout. If your pipeline builds several packages, it can use each one when it
resolves the next.

```rust,no_run
use ferroday_cage::provision::debian::Pool;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
Pool::at("/srv/my-debs")
    .suite("trixie")
    .publish(["build/my-package_1.0_amd64.deb"])?;
# Ok(())
# }
```

The component defaults to `main`, and the architecture to the host's. You can
set both. They select what this call writes, and [a suite can have more than one
of either](#a-suite-accumulates). `publish` takes anything that iterates over
paths. You can call it repeatedly on the same `Pool`, and each call adds to
what's already there.

For each `.deb`, the call reads the control stanza and copies the file into the
pool under `pool/`. Then it regenerates the component's `Packages` index, with
its `.gz`, and the suite's `Release`. The index keeps the highest version of
each package, which is the same rule that a resolution uses. You can therefore
publish the same packages again, or a larger set that includes them.

If the index already has a higher version of a package, the lower one is neither
indexed nor copied. The path in the pool leaves out the epoch, as in the Debian
archive, so `1:1.0-1` and `1.0-1` have the same file name. Copying the lower
version would replace the file that the index describes.

Several indexes can refer to the same file in the pool. Each suite that
publishes a package into one component stores it at the same path. The same is
true of each architecture's index for an `Architecture: all` package.

A publish could replace such a file with different contents, at the same version
or at a higher one that only differs in its epoch. If another index refers to
the current contents, the publish fails with `DebianError::Deb`, because that
index would no longer match the file. A refused publish changes nothing. You can
still publish the same `.deb` into each index, or publish a new version.

If you publish an empty set, you get a valid, empty repository. Its `Release`
still lists the architecture and component. You can therefore create the pool
before the first `.deb` exists and refer to it from the start. It resolves as an
empty package set and not as a missing repository.

The pool is trusted, not signed. It's a `file://` repository that you control,
like `[trusted=yes]` in apt. No OpenPGP signature is written, and none is
expected.

### A suite accumulates

A suite can have many components and architectures, and its `Release` describes
all of them. Each publish scans `dists/<suite>` for indexes and writes the
release from what it finds. If you publish a second architecture or component,
the first one is still there.

```rust,no_run
use ferroday_cage::provision::debian::Pool;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
Pool::at("build/pool")
    .suite("trixie")
    .architecture("amd64")
    .publish(["build/tool_1.0_amd64.deb"])?;

Pool::at("build/pool")
    .suite("trixie")
    .architecture("arm64")
    .publish(["build/tool_1.0_arm64.deb"])?;
# Ok(())
# }
```

The release that the second call writes lists both architectures, and the
indexes of both:

```text
Architectures: amd64 arm64
Components: main
```

A client reads the release first. It verifies every index against a digest in
the release. If the release doesn't list an index, the client can't use it, even
if the file is there. The `by-hash` copies don't help either, for the same
reason. If a release only described the latest publish, each publish would make
the previous ones unusable.

The scan computes the digest of every index in the suite, not only the new one.
Indexes are small compared with the packages. The scan runs under the publish
lock, like the rest of the call, so parallel publishes take turns as they
already do.

### Names in a pool

A component can be a path, such as `main/debian-installer` in the Debian
archive. It's listed in `Components` under its full path, because that's the
name a client has to ask for. A suite can be a path too, since Debian's security
archive published `buster/updates` for years.

Both therefore accept a slash inside the name. They refuse a value that would
lead somewhere else: a leading `/`, a `..` segment, or an empty or `.` segment.
An architecture is always a single directory name, so it can't have a slash at
all.

All three also refuse whitespace and control characters. `Architectures` and
`Components` are lists separated by whitespace, so a component with a space in
it would be read as two components. Each refusal is a configuration error that
gives the field and the value.

The same rule applies when you read from a repository. A [`Repository`]'s suite
and components, and the bootstrap's architecture, are used in every URL and in
the `deb` line in the finished tree. They're checked when you build the
repository or the builder. A `..` segment would lead out of the mirror's root,
which for a `file://` mirror means reading other local files. A control
character would split the request line.

Any other character that a URL path can't contain as it is gets refused too,
such as `%`, `?`, `#`, or anything outside ASCII. A server would decode `%2e%2e`
as `..`.

### What a published `.deb` must declare

`publish` gets a package's path in the pool from the package's own control
stanza, and writes it to the index as `Filename`. A `.deb` therefore has to meet
three requirements. If it doesn't, you get a `DebianError::Deb` that gives the
file and what's wrong with it. A normal `.deb` always meets them. `dpkg-deb`
builds a control file with one paragraph, and a control file has no reason to
have the archive's own fields.

**`Package` and `Version` only have the characters that Debian policy allows.**
A name has lowercase letters, digits, `+`, `-` and `.`. It's at least two
characters long and starts with a letter or a digit. A version has letters,
digits, `.`, `+`, `-`, `:` and `~`. Neither can contain a path separator, so the
file stays where the pool puts it. Without this check, a package with the name
`../../..` could write a file outside the pool, as the user who publishes it.

**The control file is a single paragraph without `Filename`, `Size`, `SHA256` or
`SHA512`.** An entry in the index is the control file as it is, with the first
three fields added at the end. A deb822 reader uses the first occurrence of a
field, so a package that already has one would override the pool's value. It
could then state a digest that doesn't come from the file, or the `Filename` of
another package. The pool doesn't write `SHA512`, so a package could state one
that nothing has checked.

A second paragraph would have a similar effect. The fields are added to the last
paragraph, and that one is read as the entry, with whatever name and version it
states. A pool is used as `[trusted=yes]` and ranks with the primary archive,
where the higher version wins. A package could therefore write an entry that
replaces one of the primary archive's packages.

**The control archive has the control file exactly once, as a regular file.**
`dpkg` unpacks the archive and reads the file that's there afterwards, so if
there are two, it installs the later one. An index entry made from the earlier
one would offer one package and install another.

### The pool's own layout

A pool can tell you its paths, so your code doesn't need to know how an archive
is laid out. [`Pool::mirror_url`] gives the `file://` URL to use in a
[`Repository`]. [`Pool::release_path`] gives the suite's `Release`, and
[`Pool::dists_dir`] the directory it's in. If the pool's root is a relative
path, the URL has the absolute one. The pool doesn't have to exist yet for any
of these, so you can set up a pipeline before its first publish.

```rust,no_run
use ferroday_cage::provision::debian::{Pool, Repository};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let pool = Pool::at("build/pool").suite("trixie");
pool.publish(["build/my-package_1.0_amd64.deb"])?;

let repository = Repository::builder("trixie")
    .mirror(pool.mirror_url()?)
    .trust_unsigned(true)
    .name("build-pool")
    .build()?;
# let _ = repository;
# Ok(())
# }
```

### Dating a release

The `Release` has a `Date` field, which says when the pool was published. A
client uses it to tell how old a snapshot is, and to compare its own clock with
the archive's. A release without a `Date` gets a warning from apt. A bootstrap
refuses one from a snapshot mirror, because it can't tell whether the release is
from before the snapshot.

The release doesn't have the optional `Valid-Until` field, so it never expires.
You can use a pool for as long as you want its packages. The `Date` has no
effect on that, because only `Valid-Until` makes a release expire.

By default, the date is the time of the publish. It's the only part of a pool
that differs if you publish the same packages twice. Set it with [`Pool::date`]
to make a publish byte-reproducible. If the date is more than 10 seconds ahead
of a client's clock, apt refuses the release as not valid yet. A bootstrap does
the same.

```rust,no_run
use ferroday_cage::provision::debian::Pool;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
Pool::at("build/pool")
    .suite("trixie")
    // The same timestamp a reproducible build pins everything else to.
    .date(1_700_000_000)
    .publish(["build/my-package_1.0_amd64.deb"])?;
# Ok(())
# }
```

The value is a plain Unix timestamp and isn't read from the environment. If your
pipeline already has a fixed build date, you can use the same number here and in
[`Export::clamp_mtime`].

### Naming a pool

You can set `Origin`, `Label` and `Description` in a release, to say who made
the archive, what it is, and what's in it. None of them has a default, and a
pool without them is a valid archive.

```rust,no_run
use ferroday_cage::provision::debian::Pool;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
Pool::at("build/pool")
    .suite("trixie")
    .origin("Example")
    .label("Example build pool")
    .description("Packages built by the example pipeline")
    .publish(["build/my-package_1.0_amd64.deb"])?;
# Ok(())
# }
```

These fields are only informational, and nothing is resolved by them. They
change how a client shows the archive: `apt policy` lists a repository under its
origin and label. You can also use them for pinning, and `Pin: release
o=Example` is the first form in apt's own documentation. Without them, you can
still pin a pool by suite or codename.

All three are free text, with spaces and punctuation, but without control
characters. A field in a release ends at a newline, so a value with one could
add more fields. An empty value is refused too. If you don't want an `Origin`,
don't set it.

### Signing a pool

If a pool leaves the machine that built it, you need to sign it. Sign the file
at `release_path`, and put the signature in `dists_dir`. The signature has to be
an inline, cleartext-signed `InRelease`, because that's what the provisioner
reads for a repository with a [`keyring`]. It doesn't fetch a detached
`Release.gpg`. A signed pool doesn't need a `Valid-Until`. Without one, its
release never expires, like Debian stable's.

Sign the pool again after every publish. Publishing removes any signature that's
already there, in both forms, so an old signature is never left beside a new
`Release`. The `by-hash` index copies are never removed, so with an old but
valid signature, a client wouldn't fail. It would resolve the old package set
without telling you. If the pool has no signature, a client with a keyring for
it refuses it instead.

### What publishing costs

Publishing a 90 MB kernel package takes no more memory than publishing a shell
script. A package is never loaded into memory. The control stanza is read by
seeking to it in the `.deb`'s `ar` container. The digest is computed in chunks,
and the payload is copied without buffering it.

If the build tree and the pool are on one filesystem that can share extents, the
payload is cloned. That works on btrfs, on XFS formatted with reflink, and on
bcachefs. A clone only changes metadata, so it takes no extra disk space, and
its time doesn't depend on the size of the package. Otherwise the bytes are
copied, for example on ext4, or if the pool is on a different filesystem. The
pool is the same either way.

The pool never uses a hard link. That would share the file with your build tree,
so rebuilding a package in place would also change the pool. A client that was
resolving that package would then fail its digest check. A clone only shares
storage, so a published file doesn't change when you rebuild.

The index describes the pool's own copy, not the file you passed in. The control
stanza and the digest are both read from the published copy. A `SHA256` in the
index therefore always matches the file in the pool. If the pool already has the
same `.deb`, the digests are compared and nothing is written.

A publish doesn't follow symbolic links when it reads what's in the pool, and it
only opens regular files. If there's a link or a named pipe where a package or
an index copy belongs, the publish replaces it. If there's one where the merged
index belongs, the publish fails, because it can't continue without that index.

### Publishing in parallel

If your pipeline builds components in parallel, it can publish each one as soon
as it's finished. It can also resolve from the pool while other components are
being published. You don't have to coordinate any of this yourself.

A publish locks `.lock` in the pool's root for the whole call, so only one runs
at a time. Without the lock, two publishes could start from the same index, and
the later one would lose the earlier one's packages.

Readers don't take the lock. A reader uses the pool as an ordinary repository
and doesn't know that it's a pool. A publish therefore becomes visible all at
once:

- Every file is written atomically.
- The indexes are also written under `by-hash/SHA256/<digest>`, and those copies
  are never rewritten or removed.
- The `Release` that lists those digests is written last.

Once a bootstrap has read a `Release`, it can keep using the indexes in it,
however many publishes happen in the meantime.

There's one exception. If you publish a version that's already in the pool, but
with *different* contents, the file at that path is replaced. The same happens
with a higher version that only differs in its epoch, because both have the same
path. A reader that's resolving the old contents then fails its digest check. In
a build pipeline, that means two components made the same version of a package.
Publishing *identical* contents again is normal and rewrites nothing.

## The resolved plan

Use [`resolve`] to see what a bootstrap would install, without installing it. It
reads the signed release and the package index and resolves the dependencies.
You get the exact set of packages, each with its version, its architecture, and
the digest from the verified index. It doesn't download any packages:

```rust,no_run
use ferroday_cage::provision::debian::Debian;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut debian = Debian::builder("trixie").include(["build-essential"]).build()?;
let plan = debian.resolve()?;
for package in &plan.packages {
    println!("{} {} {}", package.name, package.version, package.digest.hex());
}
# Ok(())
# }
```

A bootstrap uses the same code, so it installs this same set if the archive
hasn't changed. The plan also works as a key for a build cache. Every digest
chains back to the release's signature, so you're trusting the archive and not
the mirror. `resolve` doesn't run anything from the packages. It needs neither a
`qemu-user` binfmt handler nor a host that can set up the identity map. You can
therefore also use it for an architecture that the host can't run.

A bootstrap reports the same plan as it runs. It emits `DebianEvent::Resolved`
with the plan, before the first download. If you read it there with an
[observer](provisioning.md#progress-and-cancellation), you can key a build cache
without a separate call to `resolve`.

### The archive state a plan resolved against

The same suite can resolve to different versions a week apart. `plan.archives`
therefore records the state that each repository was in. It has one entry for
each repository, with the primary first:

```rust,no_run
use ferroday_cage::provision::debian::Debian;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut debian = Debian::builder("trixie").build()?;
let plan = debian.resolve()?;

for archive in &plan.archives {
    println!(
        "{} {} released {} (verified by {})",
        archive.mirror,
        archive.suite,
        archive.date.as_deref().unwrap_or("an unstated date"),
        archive.signed_by.join(", "),
    );
}
// Which archive answered for a package when the plan was resolved.
for package in &plan.packages {
    println!("{} <- {}", package.name, plan.archives[package.archive].mirror);
}
# Ok(())
# }
```

An entry has these details:

- **The mirror** is the URL that was used, not the list you configured. With a
  [`snapshot_fallback`] backstop, it tells you which of the URLs served the
  release.
- **The release digest** is the digest of the release file that the mirror
  served. For a signed repository, that's `InRelease` as it was fetched, with
  its signature. For an unsigned one, it's `Release`. You can check it by
  running `sha256sum` on the file, for as long as the archive still has that
  state.
- **`signed_by`** is the fingerprint of the certificate's primary key. A keyring
  entry goes by this fingerprint, and it's the one to use if you pin a
  repository to a key.
- **`signing_key`** is the fingerprint of the key that made the signature.
  Debian's archive keys sign with a separate signing subkey, so the two are
  normally different. If the archive changes that subkey, `signed_by` stays the
  same.

Both fingerprints are in uppercase hex, as the OpenPGP tools print them. For a
[`trust_unsigned`] repository they're empty, because nothing was verified. If
several archive keys signed the release, you get the first signature in the
release that was acceptable.

`package.archive` is an index into `plan.archives`. Each package resolves to one
version across all of the repositories, ranked as in [Releases ranked below the
rest](#releases-ranked-below-the-rest). If you have more than one repository,
only this field tells you which one the package comes from.

## Installing a plan without resolving again

Pass a `Plan` that you resolved earlier to [`plan`], and the bootstrap installs
exactly those packages. It fetches them by the digests in the plan, and doesn't
read a release or a package index:

```rust,no_run
use ferroday_cage::provision::{self, debian::Debian};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
// Once, when the build is first cut.
let plan = Debian::builder("trixie").include(["build-essential"]).build()?.resolve()?;
# let stored = plan.clone();

// Later, to reproduce it exactly.
let mut debian = Debian::builder("trixie").plan(stored).build()?;
provision::ensure("/srv/images/replay", &mut debian)?;
# Ok(())
# }
```

Without this, a pipeline that calls `resolve` for its cache key and then
provisions resolves twice, and the archive could publish something in between.
With a plan, there's no second resolution and no difference to deal with. You
also save the index download of roughly 9 MB, which takes most of that time.

### The trust model changes

If you install from a plan, the package digests aren't checked against an
archive signature at install time. **The plan becomes the trust anchor.** The
library checked it against the archive's signature when it was made. By
installing from it, you're saying that nobody has changed it since. Each `.deb`
is still verified against the digest in the plan, so a tampered mirror is still
caught. What's no longer checked is that the plan still matches the archive.

That's what you want if you're reproducing an earlier build, but not for an
ordinary one. You therefore have to ask for it. A builder without a plan always
resolves, and checks every digest back to a repository's signature at install
time.

### What a plan fixes, and what it does not

A plan is a finished resolution, so any setting that would change the resolution
contradicts it. The builder refuses these with `DebianError::Config`:

- `include`, `exclude` and `base_priority`.
- A plan with a different suite or architecture. If you don't set an
  architecture, the plan's is used.
- A plan that refers to more archives than you have repositories.

The settings that affect *how* the packages are installed still work:
`cache_dir`, `identity_map`, `pre_configure_overlay`, `source_date_epoch`, the
repositories, and the fetcher. Each package is fetched from the repository at
its `archive` index. If you configure a snapshot mirror there, you can install
the same plan from it.

You get the versions in the plan, even if the archive has newer ones by now. If
the mirror no longer has one of the `.deb`s, the fetch fails, and the error
gives the URL. Nothing is wrong with the plan in that case.

### Keeping a plan

You can pass a `Plan` straight to `plan` within one process. If you want to
resolve on Monday and install the same thing in a month, you need to save it.
Use `to_document` to write it and `parse_document` to read it:

```rust,no_run
use ferroday_cage::provision::debian::{Debian, Plan};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
// Resolve now, and keep what was resolved.
let plan = Debian::builder("trixie").build()?.resolve()?;
std::fs::write("trixie.plan", plan.to_document()?)?;

// Replay later, against a snapshot mirror.
let kept = Plan::parse_document(&std::fs::read_to_string("trixie.plan")?)?;
let mut debian = Debian::builder("trixie")
    .mirror("http://snapshot.debian.org/archive/debian/20260802T000000Z")
    .plan(kept)
    .build()?;
# let _ = &mut debian;
# Ok(())
# }
```

The document is deb822, the control format that the archive uses for `Release`
and `Packages`. You can read it in a terminal and compare two versions in a
review:

```text
Format: ferroday-cage-plan 3
Kind: whole-root
Suite: trixie
Architecture: arm64

Archive: 0
Mirror: http://deb.debian.org/debian
Suite: trixie
Components: main
Release-SHA256: 9f3a9f3a9f3a9f3a9f3a9f3a9f3a9f3a9f3a9f3a9f3a9f3a9f3a9f3a9f3a9f3a
Date: Sat, 02 Aug 2026 08:14:33 UTC
Valid-Until: Sat, 09 Aug 2026 08:14:33 UTC
Signed-By: 04B54C3CDCA79751B16BC6B5225629DF75B188BD
Signing-Key: B8E5F13176D2A7A75220028078DBA3BC47EF2265

Archive: 1
Mirror: file:///srv/pool
Suite: trixie
Components: main
Release-SHA256: 1c0f1c0f1c0f1c0f1c0f1c0f1c0f1c0f1c0f1c0f1c0f1c0f1c0f1c0f1c0f1c0f
Date: Sat, 02 Aug 2026 09:02:11 UTC
Signed-By:
Signing-Key:

Package: base-files
Version: 13.6
Architecture: arm64
SHA256: 7b217b217b217b217b217b217b217b217b217b217b217b217b217b217b217b21
Filename: pool/main/b/base-files/base-files_13.6_arm64.deb
Archive: 0
Installed-Size: 340
Size: 69412

Package: local-tool
Version: 2.4-1
Architecture: all
SHA256: e0d5e0d5e0d5e0d5e0d5e0d5e0d5e0d5e0d5e0d5e0d5e0d5e0d5e0d5e0d5e0d5
Filename: pool/main/l/local-tool/local-tool_2.4-1_all.deb
Archive: 1
Source: local-suite
```

In this example, archive 0 has both the archive's certificate and the signing
subkey. Archive 1 is a local [pool](#publishing-a-local-pool) with
`trust_unsigned`, so nothing verified its release and both fields are empty. It
has no `Valid-Until` either, so that field is left out. `local-tool` has
`Archive: 1`, so it's fetched from the pool and not from the Debian mirror.

### The fields of a plan document

**`Kind`** is `whole-root` for a plan from `resolve`, and `increment` for one
that `resolve_layer` made over a base. A bootstrap and `resolve` refuse an
increment, and `stage_layer` and `resolve_layer` refuse a whole root. They do
that before fetching anything, so you can't install an increment as a root by
mistake. A document in an earlier format doesn't have this field, so it's
refused. Resolve the plan again to get one in the current format.

**`SHA256` or `SHA512`** is the digest that an install checks the package
against. Each package has exactly one: its `SHA256` if the index records one,
and otherwise its `SHA512`. Debian's and Ubuntu's archives record a SHA-256 for
every package. Ubuntu's development series only records SHA-512, so a package
from there has a `SHA512` field, which comes after `Size`. A reader from version
0.5 refuses such a package because it has no `SHA256`. A resolution checks a
download against every digest in the index, as apt does, but the plan only keeps
one.

**`Installed-Size`** is optional. It's the archive's own number, in kibibytes as
[Debian Policy
5.6.20](https://www.debian.org/doc/debian-policy/ch-controlfields.html#installed-size)
defines it, so you can compare it directly with a mirror's value. It's an
estimate from when the package was built. It doesn't measure an installed
filesystem, and it doesn't account for the block size of yours. A total over a
plan is the archive's figure and not the size of an image.

**`Size`** is optional too. It's the length of the `.deb` in bytes, from the
index. An install from a plan doesn't fetch an index, so this is what limits the
download before its digest is checked. Without it, only the fetcher's own limit
applies, which is a weaker one.

**`Source`** is the source package that the package was built from, without any
source version in parentheses. It's optional, and left out if the source has the
same name as the package, as in the archive. With it, you can tell which
packages come from the same source.

A plan from a resolution never has a `Source` that's the same as the package's
name. A document that you edited by hand can have one, and it's kept as it is.
To group packages by source, use the source name if there is one, and the
package's name if there isn't. Don't rely on whether the field is there.

### Compatibility between versions

Both lists in a plan have a fixed order, so writing the same plan twice gives
the same bytes. If the plan changes, you see the change in a diff.

If a reader doesn't know a field, it keeps the field and writes it back after
the ones it does know. You can therefore read a document from a later version of
the library and write it again without losing anything. The `Format` version has
to be the same. That's useful if you copy plans into a provenance record, or
normalize a file that you commit.

The `Format` version is currently 3. It only changes if an older reader would
misunderstand the document. That's the case when a field keeps its name but
changes its meaning, or when a reader has to act on a field. Adding any other
field doesn't change it. A document with a different version is refused. To get
one in the current version, resolve again from the same archive.

Within one `Format` version, reading a document and writing it again gives the
same bytes, including any unknown fields. That's also true between two versions
of this library, in both directions. A new field is always written after the
ones that older readers know, because that's where they put a field they don't
know. That's why `Installed-Size`, `Source` and `Size` come after `Archive`.

Another implementation of the format could put its own fields between the known
ones, and then the order would change. If you need bytes that never change,
compute the digest of the document you were given, and don't write it again
first.

No line ends in whitespace, so editors and pre-commit hooks that strip it don't
change a plan. An empty field is written with nothing after the colon, such as
`Signed-By:` for an unsigned repository, or `Components` if there are none.

### What a reader refuses

A document is refused if it would be read as a *different* plan:

- A package refers to an archive that isn't in the document.
- The archive entries are numbered out of order.
- A required field is missing.

Writing refuses a value that doesn't fit on one line. It also refuses one that
starts or ends with whitespace, because a reader would strip it.

`Package` and `Version` can only have the characters that Debian policy allows,
as in an archive's index. A bootstrap uses the name in its reports, and a pin
uses the version in its errors.

Two more fields have to have the right form, because an install uses them
directly:

- **`Filename`** becomes part of the URL that the `.deb` is fetched from, so it
  follows the same rule as in an archive's index. It must be a relative path to
  a file, without a `..` component. It must be printable ASCII without `?`, `#`
  and `\`, which would ask a server for something else. The rule applies to the
  path as it's written, and also as a server would read it after
  percent-decoding. A path such as `./hello.deb`, which the generator of a flat
  repository writes, is accepted and requested as it is.
- **`SHA256` or `SHA512`** must be lowercase hex, with 64 or 128 characters. The
  downloaded file is compared with this value. A package with both, or with
  neither, is refused.

In code, a digest is a `Digest`, which always has the right form. A plan that
you edit in memory therefore can't have a malformed one.

These checks don't protect you from a malicious plan, because the document is
the trust anchor. They catch a mistake in a hand-edited plan, which would
otherwise look like a mirror that served the wrong file. The pool path is
checked again by the builder, because a `Plan` that you change in memory never
goes through the reader.

## Holding a resolution to a plan's versions

[`pin`] also takes a `Plan`, but uses it differently. A [`plan`] *replaces* a
resolution, and a pin *limits* one. The bootstrap still fetches and verifies
every release and index, and resolves from what the archives have now. But each
package in the pin is selected at the pinned version, not at the highest one.

```rust,no_run
use ferroday_cage::provision::debian::{Debian, Plan, Repository};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
// The committed document, covering the archives and nothing else.
let kept = Plan::parse_document(&std::fs::read_to_string("archives.plan")?)?;

let mut debian = Debian::builder("trixie")
    .repository(Repository::builder("trixie")
        .mirror("file:///srv/pool")
        .trust_unsigned(true)
        .build()?)
    .include(["build-essential", "kernel-image"])
    .pin(kept)
    .build()?;
# let _ = &mut debian;
# Ok(())
# }
```

### When this is the one that fits

Use a pin if some of your packages don't come from an archive. Say your build
compiles some packages and publishes them to a local
[pool](#publishing-a-local-pool). A plan installs every package by its digest,
so it only works if those builds are byte-reproducible. If one of them differs
by a timestamp, it no longer matches the plan.

Instead, pin only the packages from the archives. The document then fixes the
versions that a mirror served, which a source-level lock can't do. Your own
packages resolve to whatever is in the pool now, with the digest from the pool's
index, like any other package.

### The trust model does not change

With a pin, you still trust the archive's signature and not the document. Every
digest is read from an index, and the digest of that index is in a verified
release. A pinned bootstrap is therefore as trustworthy as an ordinary one. The
pin only decides which version is selected. It never decides what's in the
package.

If the pin has a different digest from the archive's for the same version, the
resolution refuses it. It happens if somebody published one version twice with
different contents, which is what a recorded digest is there to catch. Both
digests have to use the same algorithm. If the archive no longer has one for the
pin's algorithm, they can't be compared, and the package is refused with
`UnheldReason::DigestNotOffered`.

### What composes, and what is refused

You can use `include`, `exclude` and `base_priority` with a pin, but not with a
plan. A plan lists every package to install. A pin only says which version a
package has if it's selected. Your repositories can also be different from the
ones that the pin was resolved from, because the archives in the pin aren't
read.

The builder refuses these with `DebianError::Config`:

- A pin together with a `plan`, because a plan doesn't resolve anything.
- A pin with a different suite or architecture. If you don't set an
  architecture, the pin's is used.
- A pin that has the same package twice.
- A pin with an entry that a plan document couldn't have, such as a digest that
  isn't lowercase hex of the right length. It's reported as malformed, and not
  as an archive that has moved on.

### Every route to a version

A package can get its version in other ways than as the highest one available.
An `include` entry can be `name/release`, and a versioned dependency of that
package comes from the same release. A layered build can upgrade a package in
the base because a dependency needs a newer version. A pinned package gets its
pinned version in all of these cases.

Two situations fail the resolution with `DebianError::Pin`, and you have to
change the pin or the install list:

- An entry refers to a release that only has the pinned package at another
  version. Using the release's version would ignore the pin, and using the
  pinned version from another release would ignore the entry.
- The pinned version doesn't meet a versioned dependency, and no other
  alternative does.

A layered build only upgrades a pinned package to its pinned version, and only
if that's higher than the installed one. The rank of the release doesn't matter
here. If nothing upgrades a package in the base, it keeps the base's version.
The pin only applies to packages that a resolution selects, and it doesn't
select the base.

### When the archives have moved past it

If the archives can't supply a pinned version, the resolve or the bootstrap
fails with `DebianError::Pin`. That happens before any package is downloaded.
One publish usually changes many packages, so the error lists all of the ones
that couldn't be held, in name order. For each one, it gives the reason:

- The archives have another version.
- The archives don't have the package at all.
- The archives have different contents for the pinned version.
- The archives have no digest for the pin's algorithm.
- An entry written as `name/release` refers to a release that has another
  version.
- A selected package depends on a version that the pin doesn't meet.

The first four are checked before the dependencies are resolved, and the last
two while they're being resolved.

A live mirror usually has only one version of a package in each suite, so it
moves past a pin as soon as it publishes. To keep a pin working, use a [snapshot
mirror](#installing-a-plan-without-resolving-again), configured the same way as
for a plan.

## A reproducible root

A plan fixes which packages are installed, but not what they write when they're
configured. The maintainer scripts run tools that record the current date. In a
bootstrap, those are the ones that create accounts. `useradd`, `pwconv` and
`systemd-sysusers` write the day of each account's last password change to
`/etc/shadow`.

Use [`source_date_epoch`] to set that date yourself. Every maintainer script
gets it as `SOURCE_DATE_EPOCH`, the reproducible-builds convention, so each
account has that day and not the day of the bootstrap.

If your epoch is in the first day of 1970, the field is left empty. In
`/etc/shadow`, day zero means that the user has to choose a new password. The
shadow suite's tools already leave the field empty for that day, but
`systemd-sysusers` writes a zero. Once the scripts have run, the bootstrap
empties each zero that they wrote.

```rust,no_run
use ferroday_cage::IdentityMap;
use ferroday_cage::provision::{self, Export, debian::{Debian, Plan}};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
// One date for the whole build: the time of the source's last change.
const EPOCH: i64 = 1_700_000_000;

let kept = Plan::parse_document(&std::fs::read_to_string("trixie.plan")?)?;
let mut debian = Debian::builder("trixie")
    .plan(kept)
    .identity_map(IdentityMap::Subordinate)
    .source_date_epoch(EPOCH)
    .build()?;
provision::ensure("/srv/images/trixie", &mut debian)?;

Export::new("/srv/images/trixie")
    .identity_map(IdentityMap::Subordinate)
    .clamp_mtime(EPOCH)
    .write_to_path("trixie.tar")?;
# Ok(())
# }
```

The epoch is a plain timestamp, and you can use the same number for
[`Export::clamp_mtime`] and [`Pool::date`]. The epoch sets the dates that the
scripts write, and the clamp limits the modification times in the archive. With
both, two bootstraps of one plan export byte-identical archives, even on
different days and at different paths. The exception is a package that generates
its own secret. A layered build passes the epoch to its scripts in the same way.
On the command line, use `--debian-source-date-epoch EPOCH`.

The epoch has to be in the past, because the shadow tools refuse one that's
later than the host's clock. A negative epoch is refused by the builder with
`DebianError::Config`. The account tools read the variable as unsigned, and
would use the clock instead.

### What a bootstrap does not keep

Some files differ between runs whatever the date is. Every bootstrap removes
these after its last configure wave, with or without an epoch:

- `/var/log/dpkg.log` and `/var/log/alternatives.log`, which have a timestamp
  for every action.
- `/var/cache/ldconfig/aux-cache`, which records the inode and change time of
  every library that `ldconfig` read. `ldconfig` rebuilds it on its next run.
- `/var/lib/dbus/machine-id`, D-Bus's copy of the machine id. If it's missing,
  D-Bus reads `/etc/machine-id`.

`mmdebstrap` removes the same files by default. It also removes the apt logs,
but a bootstrap runs dpkg directly and never writes those. A layered build
removes the same files from its upper. If the increment's run deleted the base's
copy, the upper records that deletion. The record is kept, so the base's copy
stays hidden.

If a package wrote `/etc/machine-id`, as `systemd` does, the file is emptied but
not removed. It keeps the owner and mode that the package gave it. The id is
random, and otherwise every machine deployed from the root would have the same
one. An empty file is one of the two states that `machine-id(5)` allows for a
generic image. `systemd` then generates a new id at boot, but doesn't treat that
boot as a first boot. If you want first-boot behavior, such as unit presets and
`ConditionFirstBoot=` units, remove the file.

A sandbox doesn't boot like that, so a program in it that asks for the machine
id finds none until you generate one. Run `systemd-machine-id-setup` in the root
to write `/etc/machine-id`, which D-Bus reads too. In a root without `systemd`,
run `dbus-uuidgen --ensure` to write D-Bus's own copy.

### What stays the caller's

Some packages generate a secret for their own service when they're configured.
The root then differs on every run, whatever date you set. The common one is
`openssh-server`, which generates the SSH host keys. Every machine deployed from
the root would have the same keys.

You decide whether to remove them, because something has to generate new ones
before `sshd` starts. On trixie, `sshd-keygen.service` does that on a first
boot. If you remove the keys, remove `/etc/machine-id` too.

## Asking what an archive carries

[`available`] tells you which package names the configured archives have. It
doesn't tell you what a bootstrap would install. It reads each repository's
signed release and index, as `resolve` does, and returns the merged set of
names:

```rust,no_run
use ferroday_cage::provision::debian::Debian;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut debian = Debian::builder("trixie").build()?;
let available = debian.available()?;

for name in ["build-essential", "awk", "no-such-package"] {
    println!("{name}: {}", available.contains(name));
}
// A virtual name reports what satisfies it.
for provider in available.providers("awk") {
    println!("awk is provided by {provider}");
}
# Ok(())
# }
```

You can't use `resolve` for this, because it *fails* if a name can't be
satisfied. That covers a name in `include` that doesn't exist, and a dependency
that nothing supplies. The error does list all of them, so you can use it to
correct your list. But a package that's available can also be in that error,
because something else that it depends on is missing.

It's also slower. One call to `available` covers any number of names, but
`resolve` would fetch and parse the index again for each one. A `Packages.xz`
for trixie amd64 is around 9 MB, and `cache_dir` caches `.deb` files but not
indexes.

`contains` only tells you that the archives have a name. It doesn't tell you
that they have a version that satisfies a particular constraint. A resolution
does check the version constraints of dependencies, for example against a base
that was provisioned from an earlier state of the archive. But that depends on
the whole set of packages, and `available` doesn't work one out.

`available` uses the suite, the architecture, the repositories and the fetcher
from the builder. `include`, `exclude` and `base_priority` have no effect on it.
`Available` is a snapshot. The archive can publish at any time, so it tells you
what was there when the index was read.

## Layered build roots

If you build many packages on one shared base, you don't have to provision the
base each time. Provision it once, with the system and the build tools. Then,
for each component, install its build dependencies as a layer on top that you
throw away afterwards. [`stage_layer`] takes the base and a directory for an
overlay upper. It installs only the packages that the base doesn't already have,
and only into the upper, so the base stays as it was.

```rust,no_run
use ferroday_cage::Cage;
use ferroday_cage::provision::{self, debian::Debian};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
// Provision the shared base once: system plus build toolchain.
let base = "/var/cache/build/base-trixie";
provision::ensure(
    base,
    &mut Debian::builder("trixie").include(["build-essential"]).build()?,
)?;

// Per component, stage only its build-dependencies over the base.
let layer = Debian::builder("trixie")
    .include(["libssl-dev", "pkg-config"])
    .build()?
    .stage_layer(base, "/var/cache/build/component-upper")?;

// Build against the merged base-plus-increment view.
let status = Cage::builder()
    .overlay_rootfs(base, layer.path())
    .command("/usr/bin/dpkg-buildpackage")
    .build()?
    .run()?;
# let _ = status;

// Dropping the layer discards the increment; the base stays pristine.
drop(layer);
# Ok(())
# }
```

The complete example is `crates/ferroday-cage/examples/deb-layer-pipeline.rs`.
It has one shared base and a layer for each component. With a local pool, each
component can build with the packages from the ones before it.

`stage_layer` returns a [`BuildLayer`]. Run your build in a sandbox on
[`overlay_rootfs`], with the base as the read-only lower and the layer's
`path()` as the writable upper. The build sees both together, and everything it
writes goes into the upper.

If you drop the `BuildLayer`, the upper and its overlay work directory are
removed, and the base is ready for the next component. That's true even if the
upper existed before you called `stage_layer`, so don't use a directory with
files that you want to keep.

If `stage_layer` fails, it removes an upper that it created, but leaves one that
already existed. An existing upper is only used if it's a directory that you
own, like any overlay layer at a launch. The upper has to be separate from the
base. If it's the base itself, is inside it or contains it, `stage_layer`
refuses before it creates anything.

An upper can have only one layer. If it already has a dpkg database from an
earlier increment, `stage_layer` refuses it with `DebianError::Config`.

### What a layer resolves against

The increment is resolved against the packages that are *already installed* in
the base, read from the base's own dpkg status database. Every configured
package counts as satisfied, and so do the virtual packages it provides. Most
components share most of their build dependencies with the base, so the
increment is usually small.

A package that you list in `include` by its own name is different. If the base
only has another package that provides the name, the one you listed is installed.
For example, `include(["vim"])` installs `vim` on a base with `vim-nox`, like
`apt install vim`.

Use [`resolve_layer`] to see the increment without installing it, for example as
the key for a cache. It's to a layer what [`resolve`] is to a whole root. Both
layer methods take the base as an argument, so you can use one provisioner for a
root and for the layers on it.

To reproduce a layer, keep the plan that [`resolve_layer`] returned and pass it
to [`plan`]. Then stage it over the same base. `stage_layer` installs those
packages at those versions without fetching a release or an index, just as when
you [install a plan](#installing-a-plan-without-resolving-again) as a whole
root.

### Upgrading a package of the base

If the increment needs a newer version of a package in the base, that package is
upgraded in the increment, as apt would do it. The new version replaces the old
one and every name that it supplied, including those in `Provides`.

The finished root has to meet every hard dependency, both of the packages that
the increment installs and of those that the base keeps. If an upgrade breaks a
dependency of a base package, that package is upgraded too, if the archives have
a version that apt would take. A layer never removes anything from its base, so
if a dependency still isn't met, the resolution refuses.

[Conflicts](#conflicts-and-breaks) follow the same idea. A package that the base
keeps is treated the way apt treats an essential one, which it can't remove. An
alternative that conflicts with it is skipped, and the next one is tried.
There's one exception: if apt would upgrade the base package to a version that
conflicts with nothing, the resolution does that instead.

Some conflicts can't be avoided, for example if something in your install list
`Breaks` a base package that nothing upgrades. There, apt would remove the base
package, but the resolution refuses. It also refuses if packages in the base
already conflict with each other, because apt won't work on a broken system
either.

If a dependency isn't met, the error gives the package and the dependency as
it's declared. It also says what the root has for it, and which upgrade removed
the old version. The finished root is what's checked, so the order of your
install list doesn't matter.

### Where the increment's files go

The increment's files are in the upper where a mounted overlay would put them:

- A directory from the increment never hides a link in the base.
- The base decides the layout. No merged-usr links are added to the upper, and a
  package's `/bin` entry goes wherever the base's `/bin` leads.
- If the increment writes into a directory of the base, the directory keeps its
  owner, group, mode and extended attributes in the upper. If it writes through
  a link, the link keeps its owner and group. The overlay does the same when it
  copies something up.

Extracting the increment doesn't write over files under `/etc` in the base. That
applies if the increment upgrades their package, and if it brings the first
package that ships them. `dpkg` decides what happens to them, as it does in a
whole root. If a conffile was changed in the base, it's kept, and the package's
version is written beside it as `<path>.dpkg-dist`.

### What the base and the host need

- **The base must be a full, configured bootstrap**, not an
  [`extract_only`](#extract-only-and-foreign-architectures) tree. Configuring
  the increment reads the dpkg database from the base.
- **The base and its layers must have the same suite, architecture, and
  [identity map](identity-maps.md).** Under a different map, the ownership in
  the base and in the layer wouldn't match. A base whose own `dpkg` is for
  another architecture is refused.
- **The increment is always configured**, because that's what registers it in
  dpkg's database. `stage_layer` therefore refuses a provisioner built with
  `extract_only`.
- **A foreign architecture needs a `qemu-user` binfmt handler**, as for a full
  bootstrap, because configuring runs programs from the packages.
- **The host must support unprivileged overlays.** [Overlay
  roots](host-requirements.md#overlay-roots) has the details, and
  [`host::overlay_blocker`] tells you what's missing. If the host can't do it,
  `stage_layer` refuses before it downloads anything.

## The pre-configure overlay

Use [`pre_configure_overlay`] to add your own configuration files before the
packages are configured. The directory is copied into the tree once every
package is unpacked, so the configuration scripts see your values. That works
for a debconf pre-seed, a choice of locale, or a guard against hardware probing:

```rust,no_run
use ferroday_cage::provision::{self, debian::Debian};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut debian = Debian::builder("trixie")
    .pre_configure_overlay("./rootfs-config")
    .build()?;
provision::ensure("/var/lib/machines/trixie", &mut debian)?;
# Ok(())
# }
```

The directory is laid out like a root, so `./rootfs-config/etc/locale.gen`
becomes `/etc/locale.gen`. File modes and symlinks are kept. Your file replaces
the package's copy at the same path, so you can use this to override a conffile.
Configuring keeps your file, and `dpkg` leaves the package's version beside it
as `<path>.dpkg-dist`. The files are copied with the same kernel-enforced
containment as the packages, so nothing can be written outside the destination.
The directory can be at most 128 levels deep, including its top.

Some scripts run before the overlay is copied. Unpacking a package runs its
`preinst`, so none of those see your files. A full bootstrap also installs and
configures six core packages first: `base-passwd`, `base-files`, `dpkg`,
`libc6`, `perl-base` and `mawk`. The `postinst` of every other package runs
after the overlay, including those of essential packages. A layered build also
copies the overlay into its increment, even if the increment installs nothing.
An extract-only bootstrap doesn't run any scripts, and ignores the overlay.

The files belong to you on the host, so they belong to root inside the sandbox.
If you need a file with another owner, use
[`CopyIn`](provisioning.md#copying-a-tree-into-a-rootfs), which copies through
the map. In a layer under a range map, there's one more case for it. If the base
gives a directory another owner, and the layer's own packages ship that
directory too, you can't write there as an ordinary user.

## Trust

Packages are authenticated by the archive's OpenPGP signature and not by the
transport, so they're fetched over plain HTTP by default. The signature on
`InRelease` is verified against a copy of the Debian archive keyring that's
built into the library. Every index and every package is then checked against
every SHA-256 and SHA-512 digest recorded for it, and those chain back to the
signature.

Nothing signed says how large `InRelease` is, so it's limited to one mebibyte,
four times the largest that an archive serves. A document with more than 16
signatures to check is refused too. These limits keep a mirror from choosing how
much work you do to check its files. A release over a limit is refused and never
cut short.

### Keyrings

To use a different keyring, pass it to [`keyring`]. The builder reads it, so a
file without a usable key is refused before anything is fetched. It has to be a
binary keyring, the form that apt reads from a `.gpg` file. Many vendors publish
an ASCII-armored one as an `.asc` file, and you can convert it with `gpg
--dearmor`. The embedded keyring is also read by the builder, and every release
is verified against the keyring that was read then.

A keyring doesn't stay useful forever. The archive adds new keys to
`debian-archive-keyring` years before it signs with them, and retires old ones
when they expire. The copy in this library is therefore as old as the library.
Each repository can tell you how long the certificates in its keyring last, as
in the Gentoo layer:

```rust
use ferroday_cage::provision::debian::Debian;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let debian = Debian::builder("trixie").build()?;
for held in debian.repositories()[0].keyring_horizon().unwrap_or_default() {
    println!(
        "{} {} {:?}",
        held.fingerprint,
        if held.signs { "signs" } else { "cannot sign" },
        held.expires,
    );
}
# Ok(())
# }
```

For an unsigned repository, there's no keyring and you get `None`. The report
can't be reduced to a single date, for the reason that the [Gentoo
chapter](gentoo.md#the-keyring) explains. On the command line, `fcage
--debian-keyring-horizon` prints one line per certificate for the primary, like
`fcage --gentoo-keyring-horizon` for Gentoo. It uses the embedded keyring, or
the one that you give to `--debian-keyring`. It doesn't use the network.

### Unsigned repositories

[`trust_unsigned`] accepts an unsigned `Release`, like `trusted=yes` in apt. Use
it for a local mirror that you control. It removes the only check of who made
the packages, so the transport has to provide one instead. The builder therefore
requires every mirror of an unsigned repository to be `file://` or `https://`.
Any other scheme is refused, including `http://`.

Your own transport can support any scheme, which is why the rule lists the ones
that are allowed. Schemes are compared without regard to case, as [RFC 3986
§3.1] defines. If your transport needs the scheme too, read it from
[`FetchRequest::scheme`], which follows the same rule. The two then can't
disagree about a URL.

### Which suite was delivered

One archive key signs every suite, so the signature doesn't tell you which suite
you got. The release therefore also has to match your request: its `Suite` or
its `Codename` must be the suite you asked for. Otherwise a mirror could answer
with a genuine, signed release of another suite. apt makes the same comparison,
but only warns.

A suite such as `stable` moves from one series to the next. An old release that
was signed while its series was `stable` still matches. If you want one
particular series, ask for it by name, such as `trixie`.

With a [package cache](#the-package-cache), later runs of `stable` stay on the
series that an earlier run got. That applies to all of the repository's mirrors,
including snapshot backstops. The cache records the release's `Codename`, and a
release with another one is refused. The error says which records to delete if
you want to move on.

Two archives need special handling:

- **Debian's security archive** used a path as the suite's name until buster,
  such as `buster/updates`, but the release only gives the series. Such a
  request is matched by the series. The release has to list the last segment of
  the path in front of its components, as in `updates/main`.
- **Ubuntu** uses one `Codename` for a whole series. `noble-updates`,
  `noble-security`, `noble-backports` and `noble-proposed` all have `Codename:
  noble`. On Debian, `trixie-security` has its own. The `Codename` therefore
  doesn't count if the release's `Suite` is your request followed by `-` and the
  name of a pocket. If you ask for `noble`, a release of `noble-proposed` is
  refused.

### Which keys are accepted

The cryptographic check only tells you that a key made the signature. The
library also checks that the key was allowed to. A signature is refused in these
cases:

- **The key is revoked.** The error gives the revocation and the key.
- **The signature was made outside the key's validity**, before the key existed
  or after it expired.
- **The key has expired since**, even if the signature's date is from before
  that. The date is only what the signer claims, so a retired key can't vouch
  for a release.

If the host's clock is before 1970, every release is refused, because no
validity period can be checked against it.

Debian's archive keys sign with a separate signing subkey. A subkey is only
accepted under the conditions that OpenPGP sets:

- The primary key has bound it with the signing capability.
- The subkey has signed that binding in return.
- The binding isn't revoked.

A primary key can only sign a release itself if its certificate gives it the
signing capability. That's read from the certificate's own self-signatures, and
one that doesn't state any capabilities gives none. A primary key that can only
certify still vouches for its subkeys, but is refused as a signer, as in GnuPG
and Sequoia.

If a subkey was bound more than once, only the newest binding from the primary
counts. If there's a problem with that one, the subkey is refused. An older
binding, which might allow more, isn't used instead. A subkey gets its authority
from the primary, so it expires when the primary does. The earliest expiry
counts: the certificate's, the binding's, or that of the subkey's signature over
the binding.

If a keyring has several keys, all of them are tried, and every signature that
one of them made is checked. A release is accepted if any of its signatures is
acceptable.

### Which signatures are accepted

The signature itself has to meet these conditions:

- It's a text signature, the type that a cleartext-signed document has.
- It has a creation time, no more than 30 minutes ahead of the host's clock.
  Every other check depends on that time.
- Its digest is SHA-2 or SHA-3. MD5, SHA-1 and RIPEMD-160 are never accepted,
  because collisions in them are practical.
- The signing key and its certificate are each Ed25519, or RSA with 2048 to 8192
  bits. A signature is only as strong as the weaker of its digest and its key.
- It has no critical subpacket that the library can't interpret, because RFC
  9580 requires a verifier to treat such a signature as invalid. Only the signed
  part is searched, so nobody can add one in transit to make every fetch fail.

A certificate's own signatures need the same digests, with one exception for
those made before 1 February 2023. SHA-1 is also accepted there for a
self-signature over the primary key, a subkey's binding, and the subkey's
signature in return. Archive keys from that time only have SHA-1 for these, and
GnuPG accepts them too. From that date on, they need SHA-2 or SHA-3. Sequoia
uses the same date.

### Freshness

The release must also be fresh. If it has a `Valid-Until`, that must be readable
and in the future, and the archive's signature must not have expired. Otherwise
a mirror or someone on the network could send you an old release that's still
correctly signed, with old packages that might be vulnerable.

A release that's dated more than 10 seconds after your system clock is refused
from every mirror, even if you allow stale releases. The margin is the same as
in apt's `Check-Date`, where it's `Acquire::Max-FutureTime`. If you install a
[plan](#installing-a-plan-without-resolving-again), no release is read, so
there's no date to check.

A release without a `Valid-Until` has no expiry and is accepted, as in apt.
Debian's stable suite is like that, so its release doesn't expire between point
releases.

You can relax the freshness check in two ways, and the signature is still
verified in both:

- [`allow_stale_release`] turns it off for every mirror of a repository. Use it
  to pin a past state of the archive, such as a `snapshot.debian.org` suite. The
  release still can't be newer than the moment in the URL, or already expired at
  that moment.
- [`snapshot_fallback`] turns it off for one backstop, and the live mirror's
  release still has to be fresh.

The key that signed the past state must still be valid. A `trust_unsigned`
mirror is never checked for freshness.

### Transports

The transport is a trait. The built-in one supports plain HTTP and `file://`.
The mirror in the URL can be a DNS name, an IPv4 address, or an IPv6 address in
brackets (`http://[::1]:8080/debian`). If you need HTTPS, a proxy or a private
protocol, supply your own transport through [`fetcher`]. It has to be `Send`,
because the provisioner owns it and is `Send` itself. [Thread
bounds](stability.md#thread-bounds) explains the rule.

A `file://` URL is a path on the machine where it's read. You can write it in
either form from RFC 8089: `file:///srv/pool` or `file://localhost/srv/pool`. A
URL with any other host is refused, and isn't read as a path relative to the
current directory.

Use [`file_url`] to make a URL from a local path. [`Pool::mirror_url`] uses it
too. It makes a relative path absolute, because such a URL can only contain an
absolute one. It also escapes any byte that a URL can't contain, so `/srv/My
Pool` becomes `file:///srv/My%20Pool`. The built-in transport and apt both
decode it again. A mirror URL is a single word in the finished tree's
`sources.list`, so the builder refuses one with whitespace or a control
character.

### Downloading in batches

With an empty cache, a bootstrap spends nearly all of its time on the network.
Before it goes through the packages one by one, it therefore asks the transport
for them in batches, through `Fetch::fetch_all`. By default, that method calls
`fetch` for each job in order. If your transport doesn't override it, it
downloads one package after another.

The built-in `HttpFetch` runs four downloads at once. Each has its own
connection, which stays open for the next batch. A bootstrap downloads a few
hundred packages from one host, so that saves many handshakes. Change the number
with `HttpFetch::concurrency`. The limit is low on purpose, because a mirror is
usually somebody else's bandwidth. Most of the gain comes from not waiting for
each response in turn.

If a batch doesn't deliver a package, nothing is lost. The package just isn't in
the cache yet. The next step downloads it from any of its mirrors, as if there
had been no batch. Every file is still verified before it's renamed into the
cache. If you cancel a bootstrap, it stops at the end of a batch and not in the
middle. That's because the transport writes the files from its own threads.

Your transport is only called from more than one thread if it overrides
`fetch_all` to do that. The default version, and every `fetch`, run on the
thread that called the provisioner.

## Ownership

The [identity map](identity-maps.md) of the bootstrap decides who owns the files
in the finished tree. Which one you need depends on what the tree is for.

### The single-identity map

The default is the single-identity map. The sandbox only maps you, as root, so
every file in the tree belongs to root. Debian expects some files to belong to
other system users and groups, and this map can't represent that. The bootstrap
therefore records the intended owners in dpkg's database as overrides, and
replaces the commands that change ownership with ones that do nothing.
Configuration then completes, and the tree is consistent.

Use it for a tree that you build or run things in, inside single-identity
sandboxes, where you can't see the difference. All of the files belong to you,
so you can copy or delete the tree without any extra support from the host.

The files keep the modes from their packages, including set-id bits. A program
that a package makes setuid or setgid to another id is setuid or setgid to root
in this tree. One example is `at`, whose package makes it setuid to `daemon`. No
sandbox honors the bit, because a root is mounted `nosuid`. If you deploy the
tree somewhere that does honor it, use a range map.

Only the `chown` and `chgrp` **commands** are replaced, so this works for a
maintainer script that runs one of them. A script that changes ownership through
a compiled program calls the kernel directly, and fails with `EINVAL`. So does
any POSIX ACL with an id that the map doesn't have. `setfacl` isn't replaced,
because dpkg's database can't record an ACL and it would be lost.

A package that does either of these can't be configured under the
single-identity map. The most common one is `systemd`. Its `postinst` runs
`systemd-tmpfiles --create`, which calls `fchownat()` and `acl_set_file()`
itself. It reports `Invalid argument`, and the wave fails. A layered build
doesn't help, because it uses the map of its base. Use a range map for such a
tree: the ids are real there, and nothing is replaced.

dpkg allows only one override for each path, and treats a second one as a fatal
error. Two packages can ship the same path, for example if one `Replaces` files
of another without conflicting with it. In that case, the last record is kept.
That matches the extraction, where a later entry replaces an earlier one, so the
record describes the file that's in the tree. A layered build adds its records
over the base's in the same way.

### A range map

If the tree itself is the product, because you deploy it, export it or run it
under a range map, you want the real owners. Select the map with
[`identity_map`](https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.DebianBuilder.html#method.identity_map):

```rust,no_run
# #[cfg(all(feature = "debian", feature = "subid"))]
# fn main() -> Result<(), Box<dyn std::error::Error>> {
use ferroday_cage::IdentityMap;
use ferroday_cage::provision::{self, debian::Debian};

let mut debian = Debian::builder("trixie")
    .identity_map(IdentityMap::Subordinate)
    .build()?;
provision::ensure("/srv/images/trixie", &mut debian)?;
# Ok(())
# }
# #[cfg(not(all(feature = "debian", feature = "subid")))]
# fn main() {}
```

Under the subordinate map, the system ids really exist. Every `chown` from a
maintainer script or a compiled tool takes effect, and nothing is replaced or
overridden. Every file and directory that a package ships for another user or
group belongs to it. The names are looked up in the root's own accounts, as
`dpkg` does it. If the map doesn't have one of the ids, the bootstrap fails with
`DebianError::Ownership`, and the error says which entry it was. The result is a
correct Debian system, as `dpkg` and `base-passwd` define it.

This map needs the `subid` feature and a host that can set it up. If the host
can't, the bootstrap fails before it downloads anything, and never falls back to
files that all belong to root. You can also supply your own delegate through
`id_mapper`, as [Identity maps](identity-maps.md) describes for a sandbox.

The ownership is also real on the host. If the system gives a directory to an id
other than root, you can't delete it as an ordinary user. Use
[`provision::remove`](provisioning.md#removing-a-rootfs), which works for both
kinds of tree and goes back into the map if it has to.

## Extract-only and foreign architectures

By default, you get a tree for the host's architecture. Choose another with
[`architecture`]. A full bootstrap for a foreign architecture runs that
architecture's dpkg and maintainer scripts, so the host needs a registered
`qemu-user` binfmt handler. [Host requirements](host-requirements.md) explains
how to set one up. If there isn't one, the bootstrap fails with an error that
tells you what to do.

If you can't run the foreign programs, use `extract_only`. It lays out the files
of the packages without configuring them. No maintainer script has run in such a
tree, and its dpkg database is empty, so it doesn't list any package as
installed.

### Recording which interpreter ran

A different version of the emulator can change what a compiler produces, without
any warning. If you publish what you build, record the interpreter together with
the other inputs. [`foreign_interpreter`] tells you which one it was, from the
kernel's own `binfmt_misc` registration:

```rust,no_run
use ferroday_cage::provision::debian::foreign_interpreter;

match foreign_interpreter("arm64") {
    Some(interpreter) => println!(
        "{} through {} (enabled: {}, flags: {})",
        interpreter.name,
        interpreter.path.display(),
        interpreter.enabled,
        interpreter.flags,
    ),
    None => println!("nothing emulated: run natively, or no handler registered"),
}
```

Don't look for the interpreter in `PATH`. The kernel uses the registration, so
the two can be different. If your build tool clears `PATH`, you'd find no
interpreter at all, although one is running every target program.

You get `None` in four cases:

- The host runs the architecture natively.
- No `qemu-user` handler covers the architecture.
- No handler is registered.
- Several enabled handlers cover the architecture, with different interpreters
  or flags. The kernel uses the one that was registered last, but `binfmt_misc`
  doesn't show the order.

If a handler is registered but switched off, it's reported as not enabled. You
can then tell whether to turn it on or to install one.

There are two paths. `path` is what the kernel recorded, and `resolved` is where
that leads. On Debian, the registration usually points to a wrapper,
`/usr/libexec/qemu-binfmt/aarch64-binfmt-P`, which is a symlink to the real
program. If somebody changes that symlink, the interpreter changes but the
registration doesn't.

**Hash the file at the path, and don't run it to ask for its version.** Under
the name of its binfmt wrapper, qemu refuses to run:

```console
$ /usr/libexec/qemu-binfmt/aarch64-binfmt-P --version
qemu: /usr/libexec/qemu-binfmt/aarch64-binfmt-P has to be run using kernel
binfmt-misc subsystem
```

Hashing works on `path` as it is, because `open` follows the symlink. It's also
more reliable: a version is only what the program says about itself, and a
digest covers its contents. You only need `resolved` if you want to run the
interpreter.

The library leaves the hashing to you, because the result isn't always right.
The `F` flag means that the kernel opened the interpreter when it was
*registered*, and has kept it open. If the file at that path was replaced since
then, your digest is of a program that never ran.

## The command line

`fcage --provision-debian SUITE` bootstraps the `--rootfs` directory before it
launches the command. If you don't give a command, it provisions and exits. If
the directory has already been provisioned, this step is fast, so you can leave
the flag in your command permanently.

```console
$ fcage --rootfs ./trixie --provision-debian trixie \
        --debian-include git,build-essential --debian-cache ./deb-cache
$ fcage --rootfs ./trixie /usr/bin/dpkg --list
```

These options set the matching values on the builder:

- `--debian-arch`
- `--debian-mirror`
- `--debian-mirror-fallback`, which you can repeat. The URLs are tried in order.
- `--debian-snapshot-fallback`, which you can repeat. These URLs are tried after
  every `--debian-mirror-fallback` one.
- `--debian-components`, `--debian-include` and `--debian-exclude`. Each takes a
  comma-separated list, and you can repeat it.
- `--debian-base-priority`, which takes `required`, `important`, `standard`,
  `optional` or `extra`.
- `--debian-extract-only`
- `--debian-cache`
- `--debian-keyring`
- `--debian-trust-unsigned`
- `--debian-allow-stale-release`
- `--debian-pre-configure-overlay`
- `--debian-identity-map`, which takes a map in the same form as
  `--identity-map`.
- `--debian-source-date-epoch`

An unsigned archive is only accepted over `file://` or `https://`, as
[Trust](#trust) explains, and `fcage` can't fetch over `https://`. With
`--debian-trust-unsigned`, every mirror therefore has to be a `file://` one.

`--print-plan` resolves the packages, prints them as a [plan
document](#keeping-a-plan), and installs nothing. It doesn't need `--rootfs`:

```console
$ fcage --provision-debian trixie --debian-include build-essential \
        --print-plan > trixie.plan
$ fcage --provision-debian trixie --debian-plan trixie.plan \
        --rootfs ./trixie
```

`--debian-plan FILE` installs exactly what's in the plan document `FILE` and
doesn't resolve anything. [Installing a plan without resolving
again](#installing-a-plan-without-resolving-again) has the details.
`--debian-pin FILE` resolves, but keeps to the versions in `FILE`. That's
covered in [Holding a resolution to a plan's
versions](#holding-a-resolution-to-a-plans-versions). You can't combine
`--debian-plan` with `--debian-include`, `--debian-exclude`,
`--debian-base-priority` or `--debian-pin`, because a plan has nothing left to
resolve.

`--debian-repository SPEC` adds a [repository](#repositories) to the same
resolution, and you can repeat it. `SPEC` is a list of fields separated by
spaces. Each one is `key=value` or just a key:

| Field | Meaning |
| --- | --- |
| `suite=S` | The suite that the repository publishes. Required. |
| `mirror=URL` | Its primary mirror. Required, and only given once. |
| `mirror-fallback=URL` | Another mirror for the same repository, tried in order. Repeatable. |
| `snapshot-fallback=URL` | Another mirror with a past state of the repository. Its expired release is accepted, and it's tried after every `mirror-fallback=`. Repeatable. |
| `components=A,B` | Its components. The default is `main`. |
| `keyring=PATH` | The keyring that its release is verified against. |
| `name=NAME` | The first part of the names of the files it writes into the finished tree. |
| `rank=RANK` | Its [rank](#releases-ranked-below-the-rest), `on-request` or `automatic-upgrades`, if that's lower than its release's. |
| `trust-unsigned` | Accept the repository unsigned. Its mirrors must be `file://` ones. |
| `allow-stale-release` | Accept a signed release that has expired. |

Every repository needs either `keyring=` or `trust-unsigned`. The two fields
without a value don't accept one. `trust-unsigned=false` is refused, and isn't
read as turning the setting off.

```console
$ fcage --rootfs ./trixie --provision-debian trixie \
        --debian-include my-package \
        --debian-repository 'suite=trixie mirror=file:///srv/my-debs
                             trust-unsigned name=local'
```

[`keyring`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.DebianBuilder.html#method.keyring
[`trust_unsigned`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.DebianBuilder.html#method.trust_unsigned
[`allow_stale_release`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.DebianBuilder.html#method.allow_stale_release
[`fetcher`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.DebianBuilder.html#method.fetcher
[`architecture`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.DebianBuilder.html#method.architecture
[`resolve`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.Debian.html#method.resolve
[`available`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.Debian.html#method.available
[`plan`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.DebianBuilder.html#method.plan
[`pin`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.DebianBuilder.html#method.pin
[`foreign_interpreter`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/fn.foreign_interpreter.html
[`pre_configure_overlay`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.DebianBuilder.html#method.pre_configure_overlay
[`source_date_epoch`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.DebianBuilder.html#method.source_date_epoch
[`Repository`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.Repository.html
[`repository`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.DebianBuilder.html#method.repository
[`mirror_fallback`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.DebianBuilder.html#method.mirror_fallback
[`snapshot_fallback`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.DebianBuilder.html#method.snapshot_fallback
[`name`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.RepositoryBuilder.html#method.name
[`rank`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.RepositoryBuilder.html#method.rank
[`Pool`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.Pool.html
[`Pool::mirror_url`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.Pool.html#method.mirror_url
[`file_url`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/fn.file_url.html
[`FetchRequest::scheme`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/struct.FetchRequest.html#method.scheme
[`Pool::release_path`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.Pool.html#method.release_path
[`Pool::dists_dir`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.Pool.html#method.dists_dir
[`Pool::date`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.Pool.html#method.date
[`Export::clamp_mtime`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/struct.Export.html#method.clamp_mtime
[`stage_layer`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.Debian.html#method.stage_layer
[`resolve_layer`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.Debian.html#method.resolve_layer
[`BuildLayer`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/struct.BuildLayer.html
[`overlay_rootfs`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.overlay_rootfs
[`host::overlay_blocker`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.overlay_blocker.html
[RFC 3986 §3.1]: https://www.rfc-editor.org/rfc/rfc3986#section-3.1
