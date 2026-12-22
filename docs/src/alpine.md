# An Alpine userland

The `alpine` feature provisions an Alpine Linux root filesystem: it resolves a
package set from an apk repository and installs it, so a sandbox can build or run
software from a userland the library assembles for it. It speaks to the archive
directly — a pure-Rust replacement for `apk add --root` — and runs each package's
install scripts inside a cage of its own.

```rust,no_run
use ferroday_cage::provision::{self, alpine::Alpine};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut alpine = Alpine::builder("v3.23")
    .include(["alpine-base", "build-base"])
    .cache_dir("/var/cache/fcage/apk")
    .build()?;
provision::ensure("/var/lib/machines/alpine", &mut alpine)?;
# Ok(())
# }
```

`Alpine` implements [`Provisioner`](provisioning.md), so `provision::ensure`
publishes the result atomically: the destination directory either does not exist
or holds a complete, configured rootfs.

The surface mirrors [the Debian layer's](debian.md) closely enough that a
consumer of one recognizes the other — the same builder setters, the same
`resolve`/`available`/`plan`/`pin` pair of read and replay modes, the same
layered build, and an `observe()` sink over `AlpineEvent` carrying the same
progress. What differs is listed under [Where the two layers
differ](#where-the-two-layers-differ), and every difference is one the archives
themselves make.

The `musl-build` example works this into a consumer: it provisions a root with
the toolchain and links a C project statically against musl, which is the thing
an Alpine root is most often reached for.

## How it works

A bootstrap runs in stages:

1. **The signed index.** It fetches each repository's `APKINDEX.tar.gz`, verifies
   the RSA signature against the repository's keys, and parses the records. There
   is no release document above the index: the index *is* the signed thing.
2. **The package set.** It resolves what `include` names as `apk add` would —
   dependencies, virtual providers, `install_if` conditions and conflicts —
   against every record of every configured repository, and orders it as
   `apk` installs it.
3. **Download and verify.** It downloads each package and binds it to the index
   that named it before anything is unpacked. See [Trust](#trust).
4. **Extraction and scripts.** It lays every package's files down in one wave and
   runs the install scripts in a second, both in the order `apk` installs the
   packages in, then fires the triggers whose watched directories the install
   changed. The scripts run inside a cage rooted at the staging tree, so they
   need no privilege on the host. When they have run, the bootstrap clears
   [what the run leaves behind](#what-a-bootstrap-does-not-keep) and publishes
   the root filesystem.

The finished root carries `/lib/apk/db/installed`, `/etc/apk/world`,
`/etc/apk/repositories`, `/etc/apk/arch` and the repositories' trusted keys, so
an `apk` inside it reads back the state this bootstrap wrote and can go on
installing. `world` is what `include` named, which is what a later `apk` treats
as wanted; a bootstrap installing a `plan` writes every package the plan names,
since a plan is the whole closure and records no seeds.

## Selecting packages

The install set is exactly what `include` names, closed over its dependencies,
minus what `exclude` removes. There is no base system underneath it.

That is the sharpest practical difference from the Debian layer, and it follows
from the archive: apk records no priority for a package, so there is no band to
seed from and nothing corresponds to `base_priority`. A root that names only a
compiler has only a compiler and its dependencies — no shell, no `apk` binary, no
`/etc/passwd` — because nothing in that closure happens to require one.

```rust,no_run
use ferroday_cage::provision::alpine::Alpine;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
// A conventional minimal system, which is a package like any other.
let _system = Alpine::builder("v3.23").include(["alpine-base"]).build()?;

// A build root that is only what a build needs. `busybox-binsh` is named
// because it ships /bin/sh, which the toolchain's closure does not require.
let _build = Alpine::builder("v3.23")
    .include(["build-base", "busybox-binsh"])
    .build()?;
# Ok(())
# }
```

`alpine-base` is the package Alpine's own minimal images are built from, and
naming it gives the familiar system: `busybox`, `apk-tools`, the layout packages,
and the signing keys. Naming nothing at all is refused rather than resolving an
empty root.

`exclude` removes a package from the closure. An excluded package that something
in the closure genuinely requires fails the resolve rather than producing a
broken root.

`include` names a set. The order it names packages in changes neither the
closure nor `/etc/apk/world`, which lists them sorted, as `apk` writes it.

### How a package set is resolved

The resolution is the `ferrata` crate's, a resolver that answers as `apk`
answers: its rules are apk-tools 3.0's, measured against `apk.static` rule by
rule and over every package of Alpine's `main` and `community`. It decides
which package answers each name and which order they are installed in, and
this layer holds its answer to what a provisioner promises. The rules worth
knowing when reading a plan:

- Every version a repository offers is a candidate, not only the latest. A
  dependency on `lib<2` installs `lib` 1.5 where 1.5 and 2.1 are both offered.
- Of the candidates every requirement admits, `apk` installs the one providing
  the name at a version over one providing it at none, then the later version,
  then the higher provider priority (`k:`), then the record listed first, with
  the repositories in the order they are configured.
- A root holds one package for a name that is a package's own, or that a
  package provides at a version. `icu-data-en` and `icu-data-full` both provide
  `icu-data=78.1-r0`, so a request that needs `icu-data` and `icu-data-full`
  by name installs `icu-data-full` alone.
- A package whose `install_if` condition holds joins the root, unless a `!`
  entry forbids it.
- A name provided only at no version, by packages none of which states a
  priority, is refused as `apk` refuses it: name the provider to install.

A request `apk` refuses fails with `AlpineError::Resolve`, quoting the
requirement it could not meet and how that requirement came about.

Every release is resolved by apk-tools 3.0's rules, which Alpine ships from
v3.23. A release before v3.23 ships apk-tools 2.14, and 3.0 changed both the
version syntax (`~` matches a prefix, a version may carry a commit hash, and
fewer strings are versions) and a few of the solver's choices: it decides the
names packages carry before the names they only provide, settles conflicting
names before an `install_if` condition counts as met, weighs a conflict
against an `install_if` package, and lets a package conflict with a name it
provides. A root of such a release is resolved by 3.0's rules all the same,
and the release's own `apk` may resolve the same request differently.

Each resolution reports the `apk-tools` its repositories offer, beside the
release the rules were measured against, as `AlpineEvent::Rules`, once the
indexes are verified. `fcage` prints it where the two differ:

```text
fcage: the repositories offer apk-tools 2.14.13-r0, and the package set follows apk-tools 3.0.13's rules
```

## Repositories

A bootstrap resolves against one or more repositories. The builder's `mirror`,
`components` and `keys` setters configure the primary — a single-mirror bootstrap
needs no repository at all — and [`repository`] merges in additional sources,
each with its own [`KeySet`], so multiplying repositories repeats the
authenticity check per source rather than weakening it.

A mirror URL is one line of the finished root's `/etc/apk/repositories`, so one
carrying whitespace or a control character is refused at `build`, whether it is
the primary, a fallback, or an additional repository's. A local path that holds
either takes a percent escape, which [`file_url`] writes.

The order the repositories are configured in is the order `/etc/apk/repositories`
lists them in, the primary first, and it decides a tie as `apk` decides one: of
two candidates that rank equal, such as two builds of one version, the root takes
the one the repository configured first offers. A later version wins wherever it
is offered.

A repository here carries no tag, so apk's `name@tag` pinning has no equivalent.
`include` and `exclude` refuse a name carrying one at `build`, rather than
resolving it as a package nothing offers.

### Two layouts, one type

Alpine publishes `<release>/<component>/<architecture>`; postmarketOS publishes
`<release>/<architecture>`, with no component level at all. A repository that
names no components takes the second layout, and that is the whole of the
difference between them:

```rust,no_run
use ferroday_cage::provision::{self, alpine::{Alpine, KeySet, Repository}};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let postmarketos = Repository::builder("v26.06")
    .mirror("http://mirror.nura.eco/postmarketos")
    .keys(KeySet::postmarketos())
    .build()?;

let mut alpine = Alpine::builder("v3.24")
    .repository(postmarketos)
    .include(["alpine-base", "postmarketos-baselayout"])
    .build()?;
provision::ensure("/var/lib/machines/pmos", &mut alpine)?;
# Ok(())
# }
```

postmarketOS is an overlay rather than a distribution — a postmarketOS root is
Alpine's repositories plus its own. Its release cycle is its own: `v26.06`
against Alpine's `v3.24`.

The examples name `mirror.nura.eco`, the host that postmarketOS's own
`mirror.postmarketos.org` redirects every request to. The bundled HTTP client
follows a redirect to another host only where
[`HttpFetch::cross_host_redirects`] allows it, and `fcage` has no flag for that.
So a repository names the host that serves it.

Its ways of overriding an Alpine package fall out of the resolution rather than
needing anything of their own. It republishes `akms` at `99990.3.0-r1`, a
version no Alpine release will reach, so the later version wins wherever the
repository sits in the order; and `postmarketos-base` *provides*
`alpine-base=1000-r0`, so asking for `alpine-base` with the overlay configured
resolves postmarketOS's base system instead of Alpine's. Both are what `apk`
does with the same two repositories configured.

A package it republishes at the version Alpine publishes is a tie, and goes to
the repository configured first. postmarketOS `v26.06` republishes eight of
Alpine `v3.24`'s packages that way, each another build of the same version
(`shelli` and two of its subpackages, `fbkeyboard`, `fbdebug`, `update-sysfs`,
`beebzzr` and its documentation). Configured after Alpine's repository, as
above, a root takes Alpine's builds of these; configured as the primary, with
Alpine's repository added after it, it takes postmarketOS's own, as a device
whose `/etc/apk/repositories` lists postmarketOS first does:

```rust,no_run
use ferroday_cage::provision::alpine::{Alpine, KeySet, Repository};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let alpine = Repository::builder("v3.24")
    .mirror("http://dl-cdn.alpinelinux.org/alpine")
    .components(["main", "community"])
    .keys(KeySet::alpine("x86_64")?)
    .build()?;

let _pmos = Alpine::builder("v26.06")
    .architecture("x86_64")
    .mirror("http://mirror.nura.eco/postmarketos")
    .components::<[&str; 0], &str>([])
    .keys(KeySet::postmarketos())
    .repository(alpine)
    .include(["postmarketos-base"])
    .build()?;
# Ok(())
# }
```

### Where a package's bytes come from

An apk repository publishes one index per component, and a package is addressed
relative to the directory its own index sits in. So the unit a resolution
attributes a package to is the *index*, not the repository: a repository
configured with `main` and `community` contributes two, and `plan.indexes`
records each one's mirror, component, digest, and the key whose signature over it
verified.

```rust,no_run
use ferroday_cage::provision::alpine::Alpine;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut alpine = Alpine::builder("v3.23").include(["alpine-base"]).build()?;
let plan = alpine.resolve()?;
for package in &plan.packages {
    let index = &plan.indexes[package.index];
    println!(
        "{} {} <- {} ({})",
        package.name,
        package.version,
        index.mirror,
        index.component.as_deref().unwrap_or("no component"),
    );
}
# Ok(())
# }
```

## The package cache

`cache_dir` keeps downloaded packages for reuse across bootstraps. Every entry is
re-verified in full on every read: the control segment's identity against the
plan, and `datahash` over the file tree. Its own signature is read and not
verified, exactly as for a fresh download (see [Trust](#trust)). An entry that
does not read back as the package the plan names is downloaded again rather
than refused.

An entry that another user could write, by owning it or through its mode, is
downloaded again rather than read. The layer reads an entry twice, to check it
and then to lay it down, and a write between the two would go unchecked. A
download is published writable by its owner alone.

It has to work that way, and the reason is a real difference from the Debian
pool: an apk index publishes no digest of the whole `.apk` file, so there is no
content address to name a cache entry by. An entry is named for the package's
published file name and the control identity the index records for it, as
`musl-1.2.5-r23.1b6c50426d3c0656e9c5a567a5a59601c7f4307a.apk`, and the full
re-verification is what makes a name that is not a digest of the whole file
safe. The identity covers `.PKGINFO`, which states the architecture and the
digest of the file tree, so packages that share a file name and differ in
either keep an entry each: an x86_64 and an aarch64 build of one version, or
an Alpine package and the postmarketOS republish of it.

A package is never held in memory: the bytes are written to a staging file as
they arrive. That file is read back and checked as a cache entry is. It is
renamed into the cache only once it reads as the package the plan names. Nothing
unverified is ever visible at a cache path.

Installing opens each entry again and checks it again, in full, before it
extracts anything, and extracts through the descriptor that check read. What is
laid down is therefore what was verified, whatever another run sharing the
cache did in between. The files a bootstrap holds open do not grow with its
closure, so a closure of any size fits within the open-file limit a process
commonly starts with.

## Resolving, replaying, and pinning

[`resolve`] reports what a bootstrap would install without installing it, and a
full bootstrap emits the same plan through `AlpineEvent::Resolved` before the
first download. [`plan`] hands a resolved `Plan` back to the bootstrap, which
then fetches exactly what it records and never reads an index; [`pin`] instead
*constrains* a fresh resolution to the versions a plan recorded. The three behave
exactly as [their Debian counterparts](debian.md#the-resolved-plan) do, including
what a plan refuses to compose with and the trust model a plan carries, so that
chapter is the reference for all of it.

The layers differ in how a pin holds a version. A Debian pin holds a name on
each of several routes. An Alpine pin withholds records instead.

A pinned name is offered to the resolution at its pinned version and with its
pinned bytes alone. A package of another name that provides it is withheld
unless the pin holds that package too. So a dependency, a provided name and an
`install_if` condition all reach the pinned package or nothing. A package
published since the pin was taken cannot answer for a pinned one.

A pin does not install what it names, so a package the resolution no longer
selects stays out. A name a base layer carries
keeps the base's version, since a layered build never changes its base. A
dependency the pinned version does not meet, where a record the pin withholds
would, fails the resolution with `AlpineError::Pin`, naming the requirement.

A bootstrap installs a plan's packages in the order `apk add` installs them for
the plan's names, which are the world the finished root records. A bootstrap
that resolves installs them in its resolution's order, which follows the names
`include` gave, so the two can install one package set in different orders.

One refusal is this layer's own, and it follows from where an apk package lives.
A package is fetched from the directory of the index that named it, so the
correspondence between a plan's indexes and the configured repositories is
positional: index *i* of the plan is served by whichever repository publishes the
*i*th index. `build` therefore refuses a plan that records more indexes than the
configuration publishes, and one whose index *i* is not the release and component
the configured repository publishes there — both of which would otherwise compose
URLs no mirror serves and fail as an exhausted mirror walk. The mirror a plan
records is deliberately *not* compared: a plan carried to another configuration
fetches over that configuration's mirrors, which is what makes it portable.

A plan is written and read as a document with `to_document` and
`parse_document`. The syntax is the same field-and-stanza form the Debian plan
uses — it reads in a terminal and diffs in a review — but the vocabulary and the
format version are this layer's, and the two are separate formats:

```text
Format: ferroday-cage-alpine-plan 2
Kind: whole-root
Release: v3.23
Architecture: x86_64

Index: 0
Mirror: http://dl-cdn.alpinelinux.org/alpine
Release: v3.23
Component: main
SHA256: 4c1d...
Signed-By: alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub
Description: v3.23.5-112-gd78b27bd62b

Package: musl
Version: 1.2.5-r23
Architecture: x86_64
Control-Identity: Q1G2xQQm08BlbpxaVnpaWWAcf0MHo=
Index: 0
Size: 405504
Installed-Size: 622592
```

An index's stanza records what an apk repository can be pinned to and no more.
There is no `Date` and no `Valid-Until`, because the format carries neither.
`Description` is the archive's own build string. For an index Alpine signed, it
is what binds the index to its release, as [What binds an index to its
release](#what-binds-an-index-to-its-release) describes. Another publisher's is
recorded and not read. `Component` is absent rather than empty for the componentless
layout, a repository that publishes no component and one that publishes an
unnamed one not being the same repository.

`Size`, `Installed-Size` and `Origin` are optional. `Origin` names the source
package a package was split from and is absent for the common case of a source
that shares its name, which is how the index itself says it — the same reading
the Debian document's `Source` takes.

The rest behaves as the Debian document does, and for the same reasons: a field a
reader does not know is carried and re-emitted after the ones it does, both lists
are already ordered so two renderings are byte-identical, and no line ends in
whitespace. `Kind` is the Debian document's too: `whole-root` for a plan
`resolve` made, `increment` for one `resolve_layer` made over a base, each
installed only by the calls that install its kind.

## A reproducible root

A plan fixes which packages a bootstrap installs. What the install scripts write
is a second input, because the accounts they create are dated. Alpine's scripts
create them with busybox's `adduser`. It records the day it ran as each new
account's last password change in `/etc/shadow`, and it reads no
`SOURCE_DATE_EPOCH`.

[`source_date_epoch`] states that date instead. Every script receives it as
`SOURCE_DATE_EPOCH`, for the tools that read it. Once the scripts have run,
every day the run wrote into `/etc/shadow` becomes the epoch's day. So does every
such day in `/etc/shadow-`, the previous version busybox keeps beside it. The
days a package shipped are kept. An epoch in the first day of 1970 records an
empty field instead, as `useradd` does, because `/etc/shadow` reads a day of
zero as a demand for a new password.

```rust,no_run
use ferroday_cage::provision::{self, Export, alpine::{Alpine, Plan}};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
// One date for the whole build: the time of the source's last change.
const EPOCH: i64 = 1_700_000_000;

let kept = Plan::parse_document(&std::fs::read_to_string("v3.23.plan")?)?;
let mut alpine = Alpine::builder("v3.23")
    .plan(kept)
    .source_date_epoch(EPOCH)
    .build()?;
provision::ensure("/srv/images/alpine", &mut alpine)?;

Export::new("/srv/images/alpine")
    .clamp_mtime(EPOCH)
    .write_to_path("alpine.tar")?;
# Ok(())
# }
```

The epoch dates what the scripts write, and [`Export::clamp_mtime`] caps the
modification times the archive records. With both, two bootstraps of one plan
export byte-identical archives, even on different days at different paths. A
package that generates a secret of its own is the exception. A layered build
dates the accounts its increment creates in its upper.

### What a bootstrap does not keep

A bootstrap keeps no machine id its scripts generated. `dbus`'s install script
writes a random `/etc/machine-id`, which every machine deployed from the root
would share. The bootstrap removes it once the scripts and triggers have run,
and a layered build removes it from its upper.

The [Debian layer](debian.md#what-a-bootstrap-does-not-keep) empties the same
file instead, and the init system is the reason. `systemd` generates an id from
an empty file. On Alpine the id comes from `dbus`'s service, which runs
`dbus-uuidgen --ensure=/etc/machine-id` before it starts, and from OpenRC's
`machine-id` service. Both generate an id where the file is missing. An empty
file makes `dbus-uuidgen` fail, and the system bus with it.

A sandbox has no boot, so a program that asks for the machine id inside one finds
none until `dbus-uuidgen --ensure=/etc/machine-id` runs in the root.

## Two packages, one path

A path two packages both ship is settled as `apk` settles it. Where both ship a
file:

- The later package takes it where both were built from one source package.
- The earlier package keeps it where its `replaces` names the later one more
  strongly than the later names it back.
- Otherwise the later package takes it where its `replaces` names the earlier
  one.
- Anything else fails the bootstrap with `AlpineError::Collision`. `apk` warns
  and marks the package broken instead, which leaves a root whose contents
  depend on the install order.

A directory and an entry that is not one never share a path. That holds
whichever is laid down first and whatever either package's `replaces` says,
since `apk` cannot lay the second of them down either. The exception is a link
that resolves to a directory, which a later directory entry passes through.
`alpine-baselayout` ships `var/run` as a link to `../run`, so a package that
ships `var/run/` lays its files in `run`.

A directory several packages ship has the owner and the mode one of them states:
the package with the highest `replaces_priority`, and among packages with one
priority, the one whose name sorts first. The order they are installed in has no
say, so `foo-plugin`, which ships `/var/lib/foo` only to hold a file in it, does
not open the directory `foo` keeps to itself. Each package's record states the
owner and the mode the package does.

A package whose path holds a newline is refused with
`ProvisionError::EntryRefused` before the entry is written. The installed
database is read a line at a time, so what follows the newline would read back
as fields of the record, or as a record of a package the root does not hold.

## Layered build roots

`resolve_layer` and `stage_layer` work as [the Debian layer's
do](debian.md#layered-build-roots), each taking the base as an argument:
provision a shared base once, then stage each
increment over it into a disposable overlay upper, and root a cage on
[`overlay_rootfs`] with the base as the lower.

```rust,no_run
use ferroday_cage::Cage;
use ferroday_cage::provision::{self, alpine::Alpine};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let base = "/var/cache/build/base-alpine";
provision::ensure(
    base,
    &mut Alpine::builder("v3.23").include(["alpine-base", "build-base"]).build()?,
)?;

let layer = Alpine::builder("v3.23")
    .include(["openssl-dev"])
    .build()?
    .stage_layer(base, "/var/cache/build/component-upper")?;

let status = Cage::builder()
    .overlay_rootfs(base, layer.path())
    .command("/usr/bin/make")
    .build()?
    .run()?;
# let _ = status;

// Dropping the layer discards the increment; the base stays pristine.
drop(layer);
# Ok(())
# }
```

Two things this layer has to do for itself that `dpkg` does for the Debian one,
because nothing here runs a package manager inside the root:

**The database in the upper describes the merged root.** An overlay unions files,
so the `installed` an increment writes shadows the base's outright rather than
adding to it. The base's records are read and carried through byte for byte —
they may be records `apk` wrote — less the lines of a file the increment takes
over, with the increment's sorted in among them. `/etc/apk/world`,
`/etc/apk/repositories`, `triggers` and the script archive are merged the same
way. `apk audit --system` inside the merged root passes, which is the check that
the file describes the tree.

**Triggers fire across the two.** A trigger belongs to the installed root rather
than to the transaction, so a directory the increment's packages ship runs the
base's watcher for it — `busybox` relinking applets, `ca-certificates` rebuilding
its bundle. A package the increment installs is run for every directory it
watches, the ones only the base holds included, as a package `apk add` installs
is. `mandoc-apropos` so indexes the pages the base already has.

The increment is what `apk add` would do to the base: it resolves over the base's
installed records and its world, at the versions the base records rather than
merely at its names, because apk spells a soname
`so:libc.musl-x86_64.so.1=1.2.5-r23`. Where `apk add` would upgrade, replace or
remove a package the base holds, such as a dependency the base's version cannot
meet, the resolution fails with `AlpineError::Resolve`, naming the package, the
change, and why: an increment installs over a base rather than changing part of
one.

A path the increment ships and a package of the base holds is settled as [Two
packages, one path](#two-packages-one-path) describes, by what the base's
database records of that package. Where the increment's package takes the path,
its file shadows the base's, and the base's record in the upper gives the path
up. Where the base's package keeps it, the merged view shows the base's file. Two
packages that disagree fail the staging with `AlpineError::Collision`.

A directory the base holds keeps the base's owner and mode, whichever package
put it there and whatever the increment's package states, as `apk add` leaves a
directory a root already holds.

A file beneath `/etc` that no package of the base owns stays too, as `apk add`
keeps a setting an administrator wrote. So does one a package of the base gives
up to the increment's, where it has changed since that package laid it down. The
increment's file goes beside it as `<path>.apk-new`, or is left out where the two
hold the same, and the database records the package's. A symbolic link is settled
the same way. Outside `/etc` the increment's file takes the place of either.

A base can name other directories to protect, or exempt some, in the files
`/etc/apk/protected_paths.d/*.list`. They are read as `apk add` reads them:

| A line | What it says |
| --- | --- |
| `+srv/app`, or `srv/app` | What is beneath the directory is protected |
| `@srv/app`, `!srv/app` | The same, to an install. `apk audit` tells the three apart |
| `-etc/generated` | What is beneath the directory is not protected |
| `# text`, or nothing | Nothing |

A pattern names a directory from the root, with `*`, `?` and `[...]` each matching
within one name. A pattern that matches a file says nothing of it. The rule for
the directory nearest the file holds, and of several for one directory the last
in its file does. A rule for `etc` alone leaves `etc/apk` and `etc/init.d`
protected, which have built-in rules of their own. A file the increment itself
ships there is for the next install.

`apk` reads the files in the order the filesystem lists them, so its answer
varies where two of them disagree about one directory. A layered build protects
the directory there. It refuses a list it cannot read, and lists of more than
64 KiB together.

An increment staged over a base so comes to the files and the records `apk add`
comes to in that root. An upper holds one increment: staging into one that holds
an apk database already is refused with `AlpineError::Config`.

Files land where the merged view puts them. Where the base links a directory
elsewhere, as `/var/run` to `../run`, the increment's files land at the link's
target. The link stays the base's. A merged-usr base keeps its `/lib` this way,
and the database is written through it.

## Trust

Authenticity comes from the archive's own signatures, not the transport, so
packages are fetched over plain HTTP by default. Both archives this layer is
written against serve it, and an `https://` mirror needs a transport of the
caller's own supplied through `fetcher`. The signatures do not cover every
substitution a plain-HTTP path allows. [What binds an index to its
release](#what-binds-an-index-to-its-release) says which remain, and where an
`https://` transport is the remedy.

The chain has three links, and it is worth stating plainly because two of them
rest on SHA-1:

1. The index is signed with RSA over **SHA-1** (`.SIGN.RSA.`), verified
   against the repository's key set. Alpine's current keys are 4096-bit. The
   older keys it still ships are 2048-bit, mips64's only key among them.
2. The index's `C:` field identifies each package's control segment by **SHA-1**
   of its compressed bytes.
3. `.PKGINFO`'s `datahash` binds the file tree to that control segment by
   **SHA-256**.

So the payload is bound by a strong digest and the two links above it are not.
There is nothing stronger available in the published v2 format, and verifying
less than `apk` does would be worse rather than safer, so the layer verifies
exactly this and offers no knob: a knob would be a choice between verifying and
not verifying. Forging a package against this chain requires a chosen-prefix
SHA-1 collision whose second preimage is a well-formed gzip of a tar containing a
`.PKGINFO` — expensive, but no longer theoretical. No Alpine release publishes
its indexes in the apk v3 format, so this is the chain every release installs
through.

### What binds a package to what was asked for

A signature says that *some* package was signed. Without more, a mirror could
answer a request for `musl-1.2.5-r23` with a validly signed `musl-1.2.5-r0`. So
the layer recomputes the control identity over the bytes that arrived and
compares it to the `C:` the verified index recorded. It compares as soon as the
control segment has arrived, before anything in the package is parsed. The
signature and control segments are inflated before it, within their bounds, only
to find where each ends. The layer then compares the package's own `pkgname`,
`pkgver` and `arch` to the plan, and the file tree to `.PKGINFO`'s `datahash`,
before unpacking anything.

A package's *own* `.SIGN` member is read but not verified, and this is `apk`'s
rule rather than a relaxation of it. The identity above already fixes exactly the
bytes such a signature would cover, while the signature itself sits in the
segment before them, which no digest in the format accounts for — so whoever
served the file could replace it without anything downstream differing. It is
also the only rule under which postmarketOS can be installed at all: its index is
signed by `build.postmarketos.org`, the key `postmarketos-keys` ships as the
trust anchor, while each of its packages is signed by whichever per-builder key
made it. `apk` installs them from the index and refuses the same file offered as
a bare `apk add ./file.apk`, where no index vouches for it.

### What binds an index to its release

A signature names the key that made it, not the release it was made for. Alpine
signs every release of an architecture with one key for years. On
x86_64, one key signed v3.0 through v3.14, and another has signed every release
since v3.15 and `edge`. So before an index is read, the layer holds it to the
release it was fetched as, through the `DESCRIPTION` member its signature
covers. Alpine's builders write `git describe` of the tree the index was built
from there, such as `v3.23.8-18-g133b733e65d`:

- An index fetched as `vX.Y` must describe a release of `X.Y`.
- One fetched as `edge` must describe a snapshot, a pre-release, or the `.0`
  of v3.24 or a later release. Point releases are tagged on their stable branch
  alone, and v3.24 is the newest release this version of the library knows of.
- One fetched as `latest-stable` must describe some release.
- Any other release name is refused, since Alpine publishes under no other.

A mirror that answers `v3.23` with a genuine index of an older release, or of
`edge`, fails with `AlpineError::Index`. The error names what the index describes
itself as.

The description cannot tell every substitution apart:

- It names no component, so `community` served for `main` verifies. What it
  offers is still exactly what that index names.
- After a release, `edge` describes itself by the release's `.0` tag until the
  development branch is next tagged, which can take months. The release's own
  indexes describe themselves the same way until its first point release. A
  release made after v3.24 cannot be known to this version of the library, so
  the `.0` of every such release binds as `edge`, which widens this window to
  each of them.
- `latest-stable` binds to a stable release, not to which one.
- postmarketOS describes an index by the time it was built, so nothing binds a
  postmarketOS index to its release at all.

An `https://` transport to a trusted mirror, supplied through `fetcher`, keeps
these substitutions off the path. For postmarketOS it is the only protection
there is, and the recommended configuration.

The rule binds the indexes a key of Alpine's verifies and no others. A
repository of the caller's own writes whatever its signer chose there, and is
not held to it.

### The keyring

The bundled key set is the whole trust anchor for the repository it is attached
to, and it differs from an OpenPGP keyring in a way worth knowing: an Alpine
signing key is a bare RSA public key. It carries no expiry, no self-signature and
no revocation, so none of the freshness and validity rules [the Debian
layer](debian.md#trust) enforces on a certificate has an analogue here. What the
set holds is what is trusted, and the only way to withdraw a key is to stop
shipping it — which means a bundled set is refreshed by a release of this crate.
A caller who needs a different answer sooner assembles a set with
[`KeySet::insert`].

The bundle is partitioned by architecture, because Alpine is: `alpine-keys`
installs three keys on x86_64, two entirely different ones on aarch64, two more
on armv7, and so on. That is eighteen keys across ten architectures, and only two
of them serve more than one: x86 and x86_64 share one, armhf and armv7 another.
An x86_64 signature does not verify on an aarch64 root under `apk`, and it does
not here. [`KeySet::alpine`] takes the architecture
for that reason, and the bundle mirrors that package's own key tree rather than
selecting from it.

### A private repository signs its index

There is no equivalent of the Debian layer's `trust_unsigned`. apk has no
unsigned mode in practice, so the layer offers none either.

The route for a caller with a repository of their own is the one `apk` itself
takes: sign the index with their own key, as `abuild-sign` does, and pass that key
through the repository's `keys`. Supplying a transport over `file://` is not on
its own enough — an unsigned index fails verification wherever it comes from.

```rust,no_run
use ferroday_cage::provision::alpine::{Alpine, KeySet, Repository};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut keys = KeySet::new();
keys.insert("build@example.com-64f0c0a1.rsa.pub", &std::fs::read_to_string("build.rsa.pub")?)?;

let local = Repository::builder("v3.23")
    .mirror("file:///srv/my-apks")
    .keys(keys)
    .build()?;

let _alpine = Alpine::builder("v3.23")
    .repository(local)
    .include(["my-package"])
    .build()?;
# Ok(())
# }
```

The key's *name* matters as much as its bytes: a signature names its key by
exactly the file name the repository publishes it under, so a set holding the
right key under the wrong name verifies nothing.

[`KeySet::insert`] reads a key as `abuild-keygen` writes it: an RSA public key
in a PEM `PUBLIC KEY` block. It refuses one whose modulus is narrower than 2048
bits or wider than 8192, the bounds every RSA key the crate verifies with is
held to.

### No freshness policy

There is no equivalent of `allow_stale_release` either, because there is nothing
to be stale against. The apk index carries no validity window and no date — its
`DESCRIPTION` member is a build string, not a signed expiry — so a freshness rule
would be this layer's fiction rather than the archive's policy. The release
binding refuses another release's index, not an older index of the same one: a
mirror can still serve a superseded `v3.23` index, and the packages it names. An
`https://` transport to a trusted mirror closes that too. Nor does a cache record
the newest index a mirror served, as the Debian layer's records the newest
release: an index states no date to order two by.

The same reasoning is why **the index is never cached**. A cache would need a
staleness rule the format does not express. `cache_dir` holds packages, which are
identified by digests the index states, and indexes are re-fetched.

## Ownership

The [identity map](identity-maps.md) decides the ownership the finished root
filesystem carries, and the right map follows from what the root is for.

The default single-identity map maps the calling user to root and nothing else,
so every entry of the finished root is owned by root. The installed database
records root for each one, so it describes the tree. Most of Alpine is
root-owned throughout, and every entry of an `alpine-base` closure is. Two
things are flattened. `alpine-baselayout`'s install script gives `/etc/shadow`
to the `shadow` group, which fails here exactly as it fails under `apk` in the
same situation. Alpine's scripts tolerate it.

The other is a package's own entries that name another owner. The commonest are
service helpers such as `dbus-daemon-launch-helper`, which is `root:messagebus`
and setuid. Under this map it lands as `root:root`, so the bus cannot run it.
That is right for a build or run environment consumed back inside
single-identity sandboxes, which cannot observe the difference.

A root that is itself the product wants real ownership, and `identity_map`
selects it. Under `IdentityMap::Subordinate` the system ids genuinely exist, and
the scripts' `chown` calls succeed. Each entry a package names another owner for
is given that owner as `apk` gives it, between the package's `.pre-install` and
`.post-install`:

- **By name first.** The archive records an owner's user and group names
  beside their ids. Each name is looked up in the root's own `/etc/passwd` and
  `/etc/group`, as the package's `.pre-install` left them.
- **By id otherwise.** A name the root has no account for falls back to the id
  the archive records.
- **Only the entry the package laid down.** An entry a pre-configure overlay or
  an earlier script has replaced keeps the owner the replacement has.
- **Once for a directory several packages ship.** The package whose statement of
  it holds, as [Two packages, one path](#two-packages-one-path) says, gives it
  its owner.

The extraction runs as the calling user, so a child entered into the root's map
gives each entry its owner, and puts back the setuid and setgid bits the change
of owner clears. The installed database records the ids given. An id the map
does not hold fails the bootstrap with `AlpineError::Ownership`, rather than
leaving the entry owned by root.

An extract-only root runs no `.pre-install`, so there are no accounts to name an
owner by. Its entries are owned by root under either map.

A site-specific delegate establishes the map where one is supplied through
`id_mapper`, as [Identity maps](identity-maps.md) describes for a sandbox.
Because the ownership is real, it reaches the host, and
[`provision::remove`](provisioning.md#removing-a-rootfs) deletes such a tree
through the map.

## Extract-only and foreign architectures

The bootstrap targets the host architecture by default; `architecture` selects
another. A full bootstrap runs that architecture's install scripts and so needs a
registered `qemu-user` binfmt handler (see [Host
requirements](host-requirements.md)), which the bootstrap checks for before
downloading anything.

Where the foreign binaries cannot run, `extract_only` lays the files down and
**still registers them**. That is a real difference from the Debian layer, where
an extract-only root's `dpkg` database is empty and records none of its files:
an apk installed record is a file format rather than a program's output, so
writing it needs nothing executed. An extract-only Alpine root for a foreign architecture therefore knows
exactly what it holds, and an `apk` running there later reads it back.

## Where the two layers differ

Everything in this table is a difference the archives make, not a gap:

| | Debian | Alpine |
| --- | --- | --- |
| Base set | A priority band, seeded by `base_priority` | None: apk records no priority. The set is exactly `include` closed over its dependencies |
| Signed thing | `InRelease`, which carries the indexes' digests | The index itself; there is nothing above it |
| Digest chain | SHA-256, SHA-512 or both, as the archive records | SHA-1 to the control segment, SHA-256 to the file tree |
| Trust anchor | An OpenPGP keyring, with expiry and revocation | A set of bare RSA keys, with neither, partitioned by architecture |
| Release binding | `Suite` or `Codename` in the signed release | The signed `DESCRIPTION` of an index Alpine signed, and nothing for postmarketOS |
| Unsigned mode | `trust_unsigned`, for a local pool | None; a private repository signs its index |
| Freshness | `Valid-Until`, and `allow_stale_release` to relax it | None; the format expresses no validity window |
| Package identity | A digest of the whole file, from the index | A SHA-1 of the control segment, plus `datahash` over the tree |
| Extract-only | Files and an empty database | Files *and* the installed database |
| Configuration | `dpkg` runs in a sandbox | Each package's install scripts run in a sandbox, in the order `apk` installs the packages in |

## The command line

`fcage --provision-alpine RELEASE` bootstraps the `--rootfs` directory before
launching. Given without a command, it provisions and exits; the
already-provisioned case is fast, so the flag can stay in an invocation
permanently.

```console
$ fcage --rootfs ./alpine --provision-alpine v3.23 \
        --alpine-include build-base,busybox-binsh --alpine-cache ./apk-cache
$ fcage --rootfs ./alpine /usr/bin/cc --version
```

The `--alpine-arch`, `--alpine-mirror`, `--alpine-mirror-fallback`,
`--alpine-components`, `--alpine-include`, `--alpine-exclude`,
`--alpine-plan`, `--alpine-pin`, `--alpine-extract-only`, `--alpine-cache`,
`--alpine-keys`, `--alpine-pre-configure-overlay`, `--alpine-identity-map`,
`--alpine-source-date-epoch` and `--alpine-repository` options map onto the
builder. `--alpine-include`, `--alpine-exclude` and `--alpine-components` take
comma-separated lists and may be repeated. `--alpine-plan FILE` installs
exactly what the plan document `FILE` names, as [`plan`] does, and
`--alpine-pin FILE` holds a resolution to the versions `FILE` records, as
[`pin`] does. `--alpine-plan` is refused beside `--alpine-include`,
`--alpine-exclude`, or `--alpine-pin`, which shape the resolution a plan
replaces.

`--alpine-keys` takes `alpine`, `postmarketos`, or a directory read the way
`apk` reads `/etc/apk/keys`: every file in it is a PEM public key held under its
own file name. A repository added with `--alpine-repository` must name its keys
the same way, and naming no components selects the shallower layout:

```console
$ fcage --rootfs ./pmos --provision-alpine v3.24 \
        --alpine-include alpine-base,postmarketos-baselayout \
        --alpine-repository 'release=v26.06 keys=postmarketos
                             mirror=http://mirror.nura.eco/postmarketos'
```

[`repository`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/alpine/struct.AlpineBuilder.html#method.repository
[`resolve`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/alpine/struct.Alpine.html#method.resolve
[`plan`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/alpine/struct.AlpineBuilder.html#method.plan
[`pin`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/alpine/struct.AlpineBuilder.html#method.pin
[`KeySet`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/alpine/struct.KeySet.html
[`file_url`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/fn.file_url.html
[`KeySet::alpine`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/alpine/struct.KeySet.html#method.alpine
[`KeySet::insert`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/alpine/struct.KeySet.html#method.insert
[`overlay_rootfs`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.overlay_rootfs
[`Export::clamp_mtime`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/struct.Export.html#method.clamp_mtime
[`source_date_epoch`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/alpine/struct.AlpineBuilder.html#method.source_date_epoch
[`HttpFetch::cross_host_redirects`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/struct.HttpFetch.html#method.cross_host_redirects
