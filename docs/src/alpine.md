# An Alpine userland

With the `alpine` feature, the library can create an Alpine Linux root
filesystem. You say which packages you want. The library finds them and their
dependencies in an apk repository, and installs them. It does this without
`apk`, using Rust code to read the archive. Each package's install scripts run
in a sandbox.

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

`Alpine` is a [`Provisioner`](provisioning.md). `provision::ensure` publishes
the result in one step, so the directory either doesn't exist, or has a
complete, configured root.

It works very much like [the Debian provisioner](debian.md). The builder has
most of the same setters. You can use `resolve`, `available`, `plan` and `pin`,
and build layers, in the same way. `observe()` reports the same kind of
progress, as `AlpineEvent`. [Where the two layers
differ](#where-the-two-layers-differ) lists the differences, which mostly come
from how the two archives work.

People often use an Alpine root to build static programs. The `musl-build`
example creates a root with a toolchain and links a C project statically against
musl.

## How it works

A bootstrap has four stages:

1. **Read the signed index.** It downloads `APKINDEX.tar.gz` from each
   repository, checks its RSA signature against the repository's keys, and reads
   the records. There is no release file above the index. The index itself is
   what's signed.
2. **Choose the packages.** It works out what `apk add` would install for the
   names in `include`. That covers dependencies, virtual providers, `install_if`
   conditions and conflicts, from every record of every repository. It also puts
   the packages in the order that `apk` installs them.
3. **Download and check.** Before it unpacks a package, it checks that the
   package is the one that the index lists. See [Trust](#trust).
4. **Unpack and run the scripts.** It first unpacks the files of all the
   packages, and then runs the install scripts, both in `apk`'s order. After
   that, it fires the triggers for the directories that the install changed. The
   scripts run in a sandbox with the new root as its root, so they need no
   privileges on the host. At the end, the bootstrap removes [what it doesn't
   keep](#what-a-bootstrap-does-not-keep) and publishes the root.

The finished root has the files that `apk` expects: `/lib/apk/db/installed`,
`/etc/apk/world`, `/etc/apk/repositories`, `/etc/apk/arch` and the trusted keys.
You can therefore use `apk` in it to install more. `world` lists the packages
that you want, and it has the names from `include`. If you install from a
`plan`, it has every package in the plan, because a plan doesn't record which
ones you asked for.

## Selecting packages

You get exactly what you name in `include`, plus everything it depends on, minus
what you `exclude`. There is no base system underneath.

This is the biggest practical difference from Debian. Alpine's packages have no
priority, so there's nothing like Debian's `base_priority` to start from. If you
only name a compiler, you only get the compiler and its dependencies. You get no
`apk`, no shell and no `/etc/passwd`, because the compiler doesn't need them.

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

`alpine-base` is what Alpine's own minimal images are built from. It gives you
the usual system: `busybox`, `apk-tools`, the basic directory layout and the
signing keys. If you name no packages at all, the library refuses instead of
creating an empty root.

`exclude` removes a package from the set. If something else really needs that
package, the bootstrap fails, so you don't get a broken root.

The order of the names in `include` doesn't affect which packages you get, or
`/etc/apk/world`, which is sorted just as `apk` sorts it.

### How a package set is resolved

The library uses the `ferrata` crate to choose the packages. It follows the
rules of apk-tools 3.0. These were measured against the real `apk.static`, rule
by rule, and over every package in Alpine's `main` and `community`. In a few
unusual cases, its answer is still different, and `ferrata`'s documentation
lists them. These rules help when you read a plan:

- **Every version in a repository can be chosen, not only the newest.** If
  versions 1.5 and 2.1 of `lib` are both there, a dependency on `lib<2` installs
  1.5.
- **If several packages fit, `apk` compares them in this order.** A package that
  provides the name with a version goes before one that provides it without.
  Next comes the newer version, and then the higher provider priority (`k:`). If
  they're still equal, the first one listed wins, in the order of your
  repositories.
- **A root has only one package for each name.** This applies to a package's own
  name, and to a name that it provides with a version. For example,
  `icu-data-en` and `icu-data-full` both provide `icu-data=78.1-r0`. If you ask
  for `icu-data` and `icu-data-full`, you only get `icu-data-full`.
- **A package with an `install_if` condition is added when the condition is
  true**, unless a `!` entry forbids it.
- **Some names need a choice from you.** If a name is only provided without a
  version, by packages with no priority, `apk` refuses it. So does the library.
  Name the package that you want.

If `apk` would refuse the request, you get `AlpineError::Resolve`. It says which
requirement couldn't be met, and where that requirement came from.

#### Releases before v3.23

The library uses the rules of apk-tools 3.0 for every release. Alpine has
shipped that version since v3.23. Earlier releases have apk-tools 2.14, and
their own `apk` can choose differently. Version 3.0 changed these things:

- **The syntax of versions.** `~` matches the start of a version, a version can
  have a commit hash, and fewer strings count as versions.
- **The order of decisions.** The packages' own names are decided before the
  names that they only provide. Conflicts are decided before an `install_if`
  condition counts as true.
- **Conflicts.** A conflict is weighed against an `install_if` package. A
  package can also conflict with a name that it provides itself.

Once the indexes are checked, `AlpineEvent::Rules` reports the version of
`apk-tools` in your repositories, and the version that the rules were measured
against. `fcage` prints a line if the two are different, or if no repository has
`apk-tools`:

```text
fcage: the repositories offer apk-tools 2.14.13-r0, and the package set follows apk-tools 3.0.15's rules
```

## Repositories

A bootstrap can use one repository or several. The builder's own `mirror`,
`components` and `keys` are for the main one. If that's all you need, you don't
have to set up anything else. Add others with [`repository`]. Each one has its
own [`KeySet`], and its index is checked against those keys only.

The first mirror of each repository goes into the root's
`/etc/apk/repositories`, with one line for each component. Fallback mirrors
aren't written there. `build` refuses any mirror URL with a space or a control
character in it, including a fallback. If a local path has one of these, use
[`file_url`], which writes it as a percent escape.

The order of your repositories matters when two packages are otherwise equal,
such as two builds of the same version. The root then gets the one from the
repository that comes first, as with `apk`. A newer version always wins,
whichever repository it's in. `/etc/apk/repositories` lists the repositories in
the same order, with the main one first.

The library doesn't support apk's `name@tag` syntax, because its repositories
have no tags. `build` refuses such a name in `include` or `exclude`.

### Two layouts, one type

Alpine's repositories have the path `<release>/<component>/<architecture>`.
postmarketOS uses `<release>/<architecture>`, without components. A repository
that you add with [`repository`] has the second layout unless you name its
components. The main one is different. Its default component is `main`, so give
it an empty list to get the second layout. There's no other difference:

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

postmarketOS builds on Alpine, so its root uses Alpine's repositories and its
own. The two have separate release numbers, such as `v26.06` for postmarketOS
and `v3.24` for Alpine.

These examples use the mirror `mirror.nura.eco`. postmarketOS's own
`mirror.postmarketos.org` redirects every request there. By default, the
library's HTTP client doesn't follow a redirect to another host. You can allow
it with [`HttpFetch::cross_host_redirects`], but `fcage` has no flag for it. So
use the host that really serves the files.

#### When both have a package

postmarketOS replaces some of Alpine's packages. The normal rules cover this:

- **It publishes a higher version.** Its `akms` is `99990.3.0-r1`, which no
  Alpine release will ever reach. This one always wins, whatever the order of
  the repositories.
- **It provides the name.** `postmarketos-base` provides `alpine-base=1000-r0`.
  That version is higher than Alpine's own. If you ask for `alpine-base`, you
  get postmarketOS's base system.
- **It publishes the same version.** This is a tie, so the repository that comes
  first wins. postmarketOS `v26.06` has eight packages like this from Alpine
  `v3.24`: `shelli` and two of its subpackages, `fbkeyboard`, `fbdebug`,
  `update-sysfs`, and `beebzzr` with its documentation.

In the example above, Alpine comes first, so you get Alpine's builds of those
eight. A postmarketOS device usually lists postmarketOS first. To do the same,
make it the main repository and add Alpine's. You can only do this in the
library, because `fcage` can't give the main repository an empty list of
components:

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

An apk repository has one index for each component, and each package is in the
same directory as its index. A plan therefore records an *index* for each
package. A repository with `main` and `community` has two of them.
`plan.indexes` records each one's mirror, component and digest, and the key
whose signature was checked.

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

With `cache_dir`, downloaded packages are kept, and later bootstraps can use
them again. A package in your cache gets the same full check as a new download,
every time it's read. The library compares its control segment with the plan, and its
files with `datahash`. If the package doesn't match, it's downloaded again. As
with a new download, the package's own signature isn't checked. [Trust](#trust)
explains why.

A cached file is also downloaded again if another user could write to it,
because they own it or because of its mode. A file that belongs to root is fine.
The library reads the file twice, first to check it and then to unpack it.
Somebody else could change it in between. New files in the cache can only be
written by their owner.

An apk index has no digest of the whole `.apk` file, so the cache can't use one
as the name. It uses the package's file name together with its control identity
from the index, such as
`musl-1.2.5-r23.1b6c50426d3c0656e9c5a567a5a59601c7f4307a.apk`. This keeps
different packages apart even if they have the same file name. Examples are the
x86_64 and aarch64 builds of a version, or an Alpine package and postmarketOS's
build of it. It isn't a digest of the whole file, and that's why each read has
to check everything.

Packages are never loaded into memory whole. A download goes to a temporary
file, which is then read back and checked. Only a package that passes gets its
name in the cache.

To install a package, the library opens it, checks all of it again, and unpacks
it through the same open file. You therefore get exactly what was checked, even
if another run uses the same cache. The number of open files doesn't grow with
the number of packages.

Without `cache_dir`, packages go to a new directory that only you can use, and
the run removes it when it ends. A package is checked once there, as it arrives.
It's only checked again if the file has changed by the time it's unpacked.

## Resolving, replaying, and pinning

You have three ways to work with a plan:

- [`resolve`] tells you what a bootstrap would install, without installing it. A
  bootstrap also reports its plan before the first download, as
  `AlpineEvent::Resolved`. Every call that returns a plan or installs one
  reports it that way.
- [`plan`] installs exactly what a plan records, and doesn't read an index.
- [`pin`] chooses the packages again, but keeps each package in the plan at its
  recorded version. Other packages are chosen as usual.

The Debian chapter explains all three, and Alpine works the same way apart from
the details below:

- [The resolved plan](debian.md#the-resolved-plan)
- [Installing a plan without resolving
  again](debian.md#installing-a-plan-without-resolving-again), including what
  you can combine with a plan and how far you can trust one
- [Holding a resolution to a plan's
  versions](debian.md#holding-a-resolution-to-a-plans-versions)

### How a pin works

A pinned name can only be installed at its pinned version, with the same bytes.
Another package that provides that name is ignored, unless it's pinned too. A
dependency, a provided name and an `install_if` condition can therefore only
lead to the pinned package. A package published after you made the pin can't
take its place.

These rules also apply:

- The library first checks every pinned package. If your repositories no longer
  have one of them, with the same version and bytes, you get `AlpineError::Pin`.
  It lists them all, even ones that you don't need.

- A pin doesn't install anything by itself. If nothing needs a pinned package
  any more, you don't get it.
- In a layered build, a package in the base keeps its version, because a layer
  never changes its base.
- If the pinned version doesn't meet a dependency, and a package that the pin
  ignores would, you get `AlpineError::Pin`. It names the requirement.

### Install order

A bootstrap from a plan installs the packages in the order that `apk add` would
use for the names in the plan. A bootstrap that resolves the packages itself
uses an order that depends on the names in `include`. The same set of packages
can therefore be installed in two different orders.

### Plans and repositories

A package is downloaded from the directory of its index, so the indexes in a
plan have to match your repositories. The order has to be the same too. `build`
checks this as well as [everything it checks on
Debian](debian.md#what-a-plan-fixes-and-what-it-does-not). It refuses a plan in
two cases:

- The plan has more indexes than your repositories do.
- An index in the plan has a different release or component from the one at the
  same position in your configuration.

Either one would lead to URLs that don't exist. The mirror isn't compared. You
can use a plan with other mirrors, and it downloads from the ones you
configured.

### The plan document

`to_document` writes a plan as text, and `parse_document` reads it. It has the
same kind of fields as a Debian plan, and is just as easy to read and compare.
It's a separate format, with its own fields and its own version:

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

These fields need some explanation:

- **`Kind`** is the same as in a Debian plan. `resolve` makes a `whole-root`
  plan, and `resolve_layer` makes an `increment` on top of a base. You can only
  install each kind with the calls for that kind.
- **`Description`** is the archive's own text about the build. For an index that
  Alpine signed, it shows which release the index belongs to. [What binds an
  index to its release](#what-binds-an-index-to-its-release) explains how. For
  other publishers, it's only recorded.
- **`Component`** is missing if the repository has no components.
- **`Size`, `Installed-Size` and `Origin`** are optional. `Origin` is the source
  package. It's missing if the source has the same name as the package.

An index has no `Date` or `Valid-Until`, because apk's format doesn't have them.

If a plan has a field that the library doesn't know, it's kept and written out
again after the known ones. The lists are always in the same order and no line
ends in a space, so writing the same plan twice gives the same bytes.

## A reproducible root

A plan makes sure that you get the same packages. The install scripts can still
write something different each time, because they create accounts with a date.
Alpine's scripts use busybox's `adduser`, which writes the current day to
`/etc/shadow` as the day of the last password change. It ignores
`SOURCE_DATE_EPOCH`.

With [`source_date_epoch`], you choose that date:

- Every script gets it as `SOURCE_DATE_EPOCH`, for the tools that do use it.
- After the scripts, the library looks for the password dates that this run
  wrote to `/etc/shadow`, and replaces them with your date. It does the same in
  `/etc/shadow-`, busybox's copy of the previous version. Dates that came from a
  package stay as they are.
- If your date is the first day of 1970, the field is left empty, as `useradd`
  does. A zero there would mean that the user has to change the password.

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

You also need [`Export::clamp_mtime`], which limits the modification times in
the archive. With both, two bootstraps of the same plan export exactly the same
bytes, even on different days and at different paths. The exception is a package
that generates a secret of its own. In a layered build, the date applies to the
accounts that the layer creates.

### What a bootstrap does not keep

The install script of `dbus` writes a random `/etc/machine-id`. Every machine
that you make from the root would then have the same id. The bootstrap therefore
removes the file after the scripts and triggers have run. A layered build
removes it from its upper.

[On Debian](debian.md#what-a-bootstrap-does-not-keep), the file is emptied
instead, because `systemd` creates an id when the file is empty. On Alpine, the
services of `dbus` and OpenRC do it, and they need the file to be missing. With
an empty file, `dbus-uuidgen` fails, and the system bus doesn't start.

A sandbox doesn't boot, so nothing creates an id. If a program needs one, run
`dbus-uuidgen --ensure=/etc/machine-id` in the root.

## Two packages, one path

Sometimes two packages have the same path. If it's a file in both, these rules
decide, as in `apk`:

- If both packages come from the same source package, the later one wins.
- If only the earlier package's `replaces` names the other one, the earlier one
  wins. If both name each other, it wins only with a higher `replaces_priority`.
- Otherwise, if the later package's `replaces` names the earlier one, the later
  one wins.
- In any other case, the bootstrap fails with `AlpineError::Collision`. Here
  `apk` only warns and marks the package as broken. The contents of the root
  then depend on the order of the installation.

A directory and something that isn't a directory can't share a path. This always
fails, whatever the order or `replaces` says, because `apk` can't install the
second one either. The exception is an earlier package's link to a directory, if
a later package has a real directory there. `alpine-baselayout` has `var/run` as
a link to `../run`, for example. If another package has files in `var/run/`,
they go to `run`.

If several packages have the same directory, its owner and mode come from the
package with the highest `replaces_priority`. If that's equal, the package whose
name sorts first decides. The order of installation doesn't matter. Suppose
`foo` keeps `/var/lib/foo` private, and `foo-plugin` has the directory only
because it puts a file there. The plugin then can't make the directory public.
The database records what each package says.

A path with a line break in it is refused with `ProvisionError::EntryRefused`
before it's written. The database has one entry per line, so the rest of the
name could look like another entry, or even another package.

## Layered build roots

As on [Debian](debian.md#layered-build-roots), you can create a base once and
add packages on top without changing it. `stage_layer` puts the extra packages
in an overlay upper that you can throw away. You then use the two together with
[`overlay_rootfs`]. `resolve_layer` shows what would be installed.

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

The result has the same files and database records as if you had run `apk add`
in the base. On Debian, `dpkg` takes care of this. Here, the library does it
all:

- **The database describes both layers.** The upper's database hides the one in
  the base, so it has to list everything. The library copies the base's records
  exactly, except for files that the new packages take over, and adds the new
  ones in order. `/etc/apk/world`, `/etc/apk/repositories`, `triggers` and the
  script archive are combined in the same way. `apk audit --system` passes in
  the combined root.
- **Triggers run for both layers.** If a new package has a directory that a
  package in the base watches, that package's trigger runs. For example,
  `busybox` updates its links, and `ca-certificates` rebuilds its bundle. A
  trigger from a new package runs for every directory it watches, including ones
  that only the base has. `mandoc-apropos` therefore also indexes the manual
  pages of the base.

### What a layer can't do

A layer never changes a package in the base. The library uses the exact versions
in the base, because a dependency can name one, such as
`so:libc.musl-x86_64.so.1=1.2.5-r23`. If `apk add` would upgrade, replace or
remove a package in the base, you get `AlpineError::Resolve`. It names the
package, the change and the reason.

An upper can have only one layer. If it already has an apk database,
`stage_layer` refuses it with `AlpineError::Config`.

### Paths that are in both layers

If a new package has the same path as a package in the base, [the rules
above](#two-packages-one-path) decide:

- If the new package wins, its file hides the one in the base, and the base's
  record loses the path.
- If the base's package wins, you still see the base's file.
- If neither can win, you get `AlpineError::Collision`.

A directory that exists in the base keeps its owner and mode, whatever the new
package says.

If a directory in the base is a link, the new files go to where it points. The
link itself stays. An example is `/var/run`, which points to `../run`. A base
with a merged `/usr` keeps its `/lib` link for the same reason, and the database
is written through it.

### Configuration files under `/etc`

As with `apk add`, a file under `/etc` in the base isn't replaced in these
cases:

- No package in the base owns it. For example, an administrator wrote it.
- A package in the base owned it and the new package takes it over, but the file
  has changed since it was installed.

The new package's file is then written next to it as `<path>.apk-new`. If both
have the same contents, it's left out. The database records the package's own
version. Symbolic links work the same way. Outside `/etc`, the new file replaces
the old one.

A base can protect more directories, or fewer, with files in
`/etc/apk/protected_paths.d/*.list`. Each line is one of these:

| A line | What it means |
| --- | --- |
| `+srv/app`, or `srv/app` | Everything under the directory is protected |
| `@srv/app`, `!srv/app` | The same, for an install. Only `apk audit` treats the three differently |
| `-etc/generated` | Nothing under the directory is protected |
| `# text`, or an empty line | Nothing |

These rules apply:

- A pattern is a directory, starting from the root. `*`, `?` and `[...]` match
  within one name. A pattern that matches a file has no effect on it.
- If several rules match, the one for the closest directory counts. If one file
  has several rules for the same directory, the last one counts.
- `etc/apk` and `etc/init.d` have their own built-in rules, so a rule for `etc`
  doesn't change them.
- If two files disagree about a directory, a layered build protects it. With
  `apk`, the answer depends on the order in which the filesystem lists the
  files.
- A list that comes with the new package only counts from the next install.
- A list that can't be read is refused, and so are lists of more than 64 KiB in
  total.

## Trust

What protects you is the archive's signatures and not the connection. Packages
are therefore downloaded over plain HTTP by default, which both Alpine and
postmarketOS support. For an `https://` mirror, you need to supply your own
client with `fetcher`. The signatures don't cover everything that somebody on
the network could replace. [What binds an index to its
release](#what-binds-an-index-to-its-release) lists what's left, and when you
should use `https://`.

There are three links in the chain, and two of them use SHA-1:

1. The index has an RSA signature over **SHA-1** (`.SIGN.RSA.`), checked against
   the repository's keys. Alpine's current keys have 4096 bits. The older ones
   have 2048, and the only key for mips64 is one of those.
2. For each package, the `C:` field in the index is the **SHA-1** of the
   package's compressed control segment.
3. In the control segment, `datahash` in `.PKGINFO` is the **SHA-256** of the
   package's files.

SHA-1 is weak today, but the format that Alpine publishes has nothing stronger.
`apk` checks the same things. The library always checks all of it, and you can't
turn any of it off. To fake a package, an attacker would need a chosen-prefix
SHA-1 collision that is also a valid gzip of a tar with a `.PKGINFO`. That's
expensive, but no longer only a theory. No Alpine release publishes its indexes
in the newer apk v3 format, so this applies to every release.

### What binds a package to what was asked for

A valid signature on a package isn't enough. A mirror could answer a request for
`musl-1.2.5-r23` with the older `musl-1.2.5-r0`, which is also signed. So the
library makes these checks before it unpacks anything:

1. It computes the identity of the control segment, and compares it with `C:` in
   the index. It does this before it reads anything else in the package. Before
   that, it only decompresses the first two segments, within limits, to find
   where they end.
2. It compares the files with `datahash`.
3. It compares the package's own `pkgname`, `pkgver` and `arch` with the plan.

A package also has a signature of its own, `.SIGN`. The library reads it but
doesn't check it, and `apk` doesn't either. The first check above already covers
the same bytes. The signature itself isn't covered by any digest, so whoever
serves the file could replace it without being noticed.

This also makes postmarketOS possible. Its index is signed by
`build.postmarketos.org`, which is the key in `postmarketos-keys`. Each package
is signed by the key of the machine that built it. `apk` installs these packages
from the index. It refuses the same file if you give it directly, with
`apk add ./file.apk`, because then no index covers it.

### What binds an index to its release

A signature shows which key was used, but not which release it was for. Alpine
uses a key for years, for every release of an architecture. On x86_64, one key
signed v3.0 to v3.14. Another has signed every release since v3.15, and `edge`.

The library therefore also checks the `DESCRIPTION` in the index, which the
signature covers. Alpine writes the output of `git describe` there, such as
`v3.23.8-18-g133b733e65d`:

- **`vX.Y`** must describe a release of `X.Y`.
- **`edge`** must describe a snapshot, a pre-release, or the `.0` of v3.25 or
  later. Later point releases are only tagged on their stable branch. v3.25 is
  the newest release that this version of the library knows.
- **`latest-stable`** must describe a stable release. Any one is accepted.
- **Any other name** is refused, because Alpine doesn't publish one.

If a mirror answers `v3.23` with a real index from an older release or from
`edge`, you get `AlpineError::Index`. It shows how the index describes itself.

The description can't catch everything:

- It doesn't include the component. A mirror could serve `community` instead of
  `main`. You still only get packages that the index really lists.
- After a release, `edge` describes itself with the `.0` tag of that release,
  until the next tag. This can take months. The release's own index has the same
  description until its first point release. The two can be exchanged during
  that time. The library doesn't know about releases after v3.25, so it also
  accepts the `.0` of each later one as `edge`.
- `latest-stable` can be any stable release.
- postmarketOS describes its index only with the time it was built. Nothing
  connects that index to its release.

To prevent these, use an `https://` connection to a mirror you trust, with your
own client in `fetcher`. For postmarketOS, nothing else protects you here, so
it's the recommended way.

This check is only for indexes that are signed with one of Alpine's keys, which
the library knows by their names. In your own repository, the description can be
anything.

### The keyring

A repository trusts only the keys in its set. Alpine's keys are plain RSA public
keys. Unlike the OpenPGP keys [on Debian](debian.md#trust), they have no expiry
date and can't be revoked. The only way to stop trusting a key is to remove it
from the set. For the keys that come with the library, that takes a new release
of the library. If you can't wait for one, build your own set with
[`KeySet::insert`].

Alpine has separate keys for each architecture, and so does the library. The set
has eighteen keys for ten architectures, and follows the `alpine-keys` package.
For example, x86_64 has three keys, aarch64 has two others, and armv7 has two
more. Only two keys are shared, one by x86 and x86_64, and one by armhf and
armv7. As with `apk`, a signature with an x86_64 key isn't accepted for an
aarch64 root. That's why [`KeySet::alpine`] takes the architecture.

### A private repository signs its index

Your own repository needs a signed index. The Debian provisioner has
`trust_unsigned` for a local repository, but there's nothing like it here,
because `apk` doesn't normally work without signatures. An unsigned index is
refused even if it comes from a `file://` path.

Sign the index with a key of your own, as `abuild-sign` does, and add that key
to the repository's `keys`:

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

The name of the key matters too. The signature names its key by file name,
exactly as the repository publishes it. With the right key under the wrong name,
the check fails.

[`KeySet::insert`] reads keys in the format of `abuild-keygen`, which is an RSA
public key in a PEM `PUBLIC KEY` block. The key must have between 2048 and 8192
bits, like every RSA key that the library uses.

### No freshness policy

The library can't tell you if an index is out of date. An apk index has no date
and no expiry, so there's nothing to check, and nothing like Debian's
`allow_stale_release`. A mirror can serve an old index of the right release,
with the packages it lists. An `https://` connection to a mirror you trust
prevents this too. The cache can't help either. The Debian provisioner records
the newest release that it has seen, but without a date, you can't tell which of
two indexes is newer.

For the same reason, **indexes are never cached**. They're downloaded every
time. `cache_dir` only has packages, which the index identifies by their
digests.

## Ownership

The [identity map](identity-maps.md) decides who owns the files in the finished
root. Choose it by what you want to do with the root.

### The default map

By default, you are root in the root filesystem and there are no other users, so
everything belongs to root. The database records this, so it matches the files.
In most Alpine packages, root owns everything anyway, including all of
`alpine-base`. There are two differences:

- The install script of `alpine-baselayout` tries to give `/etc/shadow` to the
  `shadow` group. This fails, as it would with `apk` in the same situation, and
  the script continues.
- Some packages have files with another owner. One example is
  `dbus-daemon-launch-helper`, which is setuid and belongs to `root:messagebus`.
  Here it belongs to `root:root`, so the bus can't run it.

If you only use the root in sandboxes with the same map, this is fine, because
they can't see the difference.

### Real ownership

If the root is your final product, such as an image, you want the real owners.
Use `identity_map(IdentityMap::Subordinate)`. The system users then exist, and
`chown` works in the scripts. The library also sets the owner of each file that
a package gives to somebody else. It does this between the package's
`.pre-install` and `.post-install` scripts, as `apk` does:

- **By name first.** The package has the owner's names as well as the ids. The
  library looks up the names in the root's own `/etc/passwd` and `/etc/group`,
  which `.pre-install` can change.
- **By id otherwise.** If the root has no such name, it uses the id in the
  package.
- **Only for files from the package.** If a pre-configure overlay or an earlier
  script has replaced a file, or has given it an owner, the file keeps the owner
  it has.
- **Once for a shared directory.** If several packages have the directory, [the
  package that decides](#two-packages-one-path) sets its owner.

A change of owner clears the setuid and setgid bits, and the library puts them
back. The database records the ids that were used. If an id isn't in the map,
the bootstrap fails with `AlpineError::Ownership`. It doesn't leave the file to
root.

An extract-only root doesn't run `.pre-install`, so it has no accounts to look
up. Its files belong to root with either map.

If your site has its own tool for identity maps, set it with `id_mapper`, as
[Identity maps](identity-maps.md) describes for a sandbox. The files of such a
root have different owners on the host too, so an ordinary `rm` can't delete
them. Use [`provision::remove`](provisioning.md#removing-a-rootfs). If you set
an `id_mapper`, use `provision::Remove` with the same one.

## Extract-only and foreign architectures

By default, you get a root for the host's own architecture, or for the one in
your plan or pin. Set another one with `architecture`. A full bootstrap runs
that architecture's scripts, so the host needs a `qemu-user` handler in binfmt.
The library checks for it before it downloads anything. See [Host
requirements](host-requirements.md).

If the host can't run those programs, use `extract_only`. It unpacks the files
without running any scripts, and **still records them in the database**. The
library can write apk's database itself. On Debian, only `dpkg` can do that, so
an extract-only root has an empty one. If you later run `apk` in an extract-only
Alpine root, it knows exactly what's installed.

## Where the two layers differ

Most of these differences come from the archives themselves:

| | Debian | Alpine |
| --- | --- | --- |
| Base system | The packages with a certain priority, set by `base_priority` | None, because apk has no priorities. You get exactly `include` and its dependencies |
| What is signed | `InRelease`, which has the digests of the indexes | The index itself |
| Digests | SHA-256, SHA-512 or both, as the archive has them | SHA-1 for the control segment, SHA-256 for the files |
| Trusted keys | An OpenPGP keyring, with expiry and revocation | Plain RSA keys without either, separate for each architecture |
| Which release it is | `Suite` or `Codename` in the signed release | The signed `DESCRIPTION` in an index from Alpine, and nothing for postmarketOS |
| Unsigned repositories | `trust_unsigned`, for a local pool | Not possible. A private repository signs its index |
| Out-of-date indexes | `Valid-Until`, and `allow_stale_release` to ignore it | No check, because the format has no dates |
| Package identity | A digest of the whole file, from the index | A SHA-1 of the control segment, and `datahash` for the files |
| Extract-only | The files and an empty database | The files and a complete database |
| Layers | Can upgrade a package of the base | Never change a package of the base |
| A deleted package version | `snapshot_fallback` can still find it | Nothing like it |
| Configuration | `dpkg` runs in a sandbox | Each package's scripts run in a sandbox, in the order that `apk` uses |

## The command line

`fcage --provision-alpine RELEASE` creates the root in the `--rootfs` directory
before it starts the command. Without a command, it creates the root and exits.
If the root already exists, this step is fast, so you can leave the flag in your
command line.

```console
$ fcage --rootfs ./alpine --provision-alpine v3.23 \
        --alpine-include build-base,busybox-binsh --alpine-cache ./apk-cache
$ fcage --rootfs ./alpine /usr/bin/cc --version
```

These flags set the builder's options:

- `--alpine-arch`
- `--alpine-mirror` and `--alpine-mirror-fallback`
- `--alpine-components`, `--alpine-include` and `--alpine-exclude`, which take
  lists separated by commas. You can also repeat them.
- `--alpine-plan FILE`, which installs exactly what the plan document lists,
  like [`plan`]
- `--alpine-pin FILE`, which keeps the packages in the document at their
  versions, like [`pin`]
- `--alpine-extract-only`
- `--alpine-cache`
- `--alpine-keys`
- `--alpine-pre-configure-overlay`
- `--alpine-identity-map`
- `--alpine-source-date-epoch`
- `--alpine-repository`

To make a plan document, add `--print-plan`. It resolves the packages, prints
the document, and installs nothing, so you can leave out `--rootfs`.

You can't use `--alpine-plan` together with `--alpine-include`,
`--alpine-exclude` or `--alpine-pin`. Those choose packages, and a plan has
already done that.

`--alpine-keys` takes `alpine`, `postmarketos` or a directory. The directory
works like `/etc/apk/keys`: every file in it is a PEM public key, and its file
name is the key's name. For an `--alpine-repository`, you must give the keys in
the same way. If you leave out its components, you get the layout without them:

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
