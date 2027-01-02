# A Gentoo userland

With the `gentoo` feature, the library can create a Gentoo root filesystem from
a stage3, which is a prebuilt base system. You choose a variant. The library
finds the current build of it, checks the signed documents for it, and unpacks
the tarball. It reads the archive itself, and checks the signatures against keys
that come with the library.

```rust,no_run
use ferroday_cage::provision::{self, gentoo::Gentoo};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut gentoo = Gentoo::builder("amd64")
    .variant("amd64-openrc")
    .cache_dir("/var/cache/fcage/stage3")
    .build()?;
provision::ensure("/var/lib/machines/gentoo", &mut gentoo)?;
# Ok(())
# }
```

`Gentoo` is a [`Provisioner`](provisioning.md). `provision::ensure` publishes
the result in one step, so the directory either doesn't exist, or has a complete
root.

It can also install [prebuilt packages](#binary-packages) on top of the stage3.
If you ask for none, you get the stage3 exactly as Gentoo built it.

There are two examples. `ebuild-sandbox` creates a stage3, mounts a portage tree
in it read-only, and runs `emerge` in a sandbox. `gentoo-binhost` creates a
stage3 and installs prebuilt packages into it.

## How it works

A bootstrap has three steps:

1. **Find the current build.** The library downloads
   `releases/<arch>/autobuilds/latest-stage3.txt` and checks its signature. This
   document lists every stage3 of the architecture, with its current build and
   the exact size of its tarball.
2. **Get the digest.** Next to the build, there's a `.DIGESTS` document, signed
   with the same key. The library reads it from the archive or from [the
   cache](#the-cache), and takes the SHA-512 of the tarball from it.
3. **Download and check.** The library downloads the tarball to a file, up to
   the size from step 1. It compares the whole file with the SHA-512, and only
   then unpacks it. If it unpacked while downloading, a wrong tarball could
   write most of a root before anyone noticed. Its blocks are [decoded on
   several threads](provisioning.md#decoding-on-several-threads) where the host
   has the processors and the memory, and the provisioner has no setting for
   that.

The finished root is the stage3 as Gentoo built it, with portage, its
configuration, a toolchain and a base system. You can run `emerge` in it in a
sandbox straight away.

## Naming a variant

Gentoo publishes many stage3s for each architecture. For amd64 alone there are
twenty-one, such as desktop, hardened, musl, LLVM and `nomultilib` builds. There
is no default, so you have to choose one.

Use the whole name that the archive uses, including the architecture. This lists
them:

```rust,no_run
use ferroday_cage::provision::gentoo::Gentoo;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut gentoo = Gentoo::builder("amd64").build()?;
for variant in gentoo.variants()?.names() {
    println!("{variant}");
}
// amd64-desktop-openrc, amd64-hardened-systemd, amd64-openrc,
// amd64-openrc-splitusr, x32-openrc, ...
# Ok(())
# }
```

The name needs the first part because it can differ from the architecture.
`x32-openrc` is in amd64's own list, next to `amd64-openrc`.

The name has to match exactly, because one name can be the start of another,
such as `amd64-openrc` and `amd64-openrc-splitusr`. If the architecture has no
such variant, you get an error before anything else is downloaded. It lists what
Gentoo publishes at the moment.

Variants are built at different times, so their build ids in one list are often
different.

## Pinning a build

Use `build_id` to get a certain build instead of the current one:

```rust,no_run
use ferroday_cage::provision::gentoo::Gentoo;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut gentoo = Gentoo::builder("amd64")
    .variant("amd64-openrc")
    .build_id("20260810T204554Z")
    .cache_dir("/var/cache/fcage/stage3")
    .build()?;
# let _ = gentoo.resolve()?;
# Ok(())
# }
```

The library then doesn't download the list of current builds. The digest
document next to the build is what vouches for the tarball. The variant isn't
checked against a list either. If the build doesn't have it, the error is that
no mirror has the digest document. The exact size isn't known either, so the
download is limited to 4 GiB, or 2 GiB with the library's own HTTP client.

**A pinned build doesn't stay available.** Gentoo keeps builds for about five
weeks, and has nothing like Debian's `snapshot.debian.org`. After that, the
archive returns a 404. If you create a root with `cache_dir`, the library keeps
the digest document next to the tarball. You can then use that build for as long
as both are in the cache.

Calling `resolve` doesn't store anything in the cache. A root that you make from
a `Stage3` doesn't add the digest document either.

A build in the cache also stops working when the signing key expires. The
library checks the signature every time, at the current date. Gentoo's current
signing key expires on 2028-07-01.

[Debian](debian.md) and [Alpine](alpine.md) are different here. Their plans can
be used for longer, because a snapshot service or the repository keeps old
versions.

In one program, you can use the same result for several roots:

```rust,no_run
use ferroday_cage::provision::{self, gentoo::Gentoo};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut gentoo = Gentoo::builder("amd64").variant("amd64-openrc").build()?;
let stage3 = gentoo.resolve()?;
println!("{} at {}", stage3.build_id(), stage3.sha512().hex());

// A second root from the same answer, with nothing re-fetched.
let mut again = Gentoo::builder("amd64").stage3(stage3).build()?;
provision::ensure("/var/lib/machines/gentoo-2", &mut again)?;
# Ok(())
# }
```

The builder has to agree with the `Stage3` that you give it. `build()` refuses
one for another architecture. It also refuses one with a different variant or
build id, if you set those.

You can't save a stage3 as a plan document. The archive deletes the build after
about five weeks, so the document wouldn't be useful for long. To create the
same root again, keep the variant and the build id in your own configuration.

## Binary packages

Gentoo also publishes prebuilt packages, under `releases/<arch>/binpackages/`.
This place is called a *binhost*. To install packages from it, name the binhost
and the packages:

```rust,no_run
use ferroday_cage::provision::{self, gentoo::Gentoo};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut gentoo = Gentoo::builder("amd64")
    .variant("amd64-openrc")
    .binhost("x86-64")
    .install(["dev-vcs/git", "app-editors/vim"])
    .cache_dir("/var/cache/fcage/gentoo")
    .build()?;
provision::ensure("/var/lib/machines/gentoo", &mut gentoo)?;
# Ok(())
# }
```

The library first creates the stage3. It then works out which packages that root
still needs, and downloads, checks and installs them.

There is no default binhost. amd64 has several, such as `x86-64`, `x86-64-v3`
and `x86-64_hardened`, and the list changes over time. The only list of them is
a directory page that isn't signed, so the library doesn't use it. If you name
one that doesn't exist, you get a 404.

### Resolution starts from the root

The [Debian](debian.md) and [Alpine](alpine.md) provisioners start with an empty
root, and work out everything it needs. A stage3 already has about three hundred
packages, and a database that lists them. Here, the library starts with those,
and works out what's missing.

This isn't only to save time. Some packages that you need are in the stage3 but
not on the binhost at all. `dev-lang/python-exec` is one, and `dev-vcs/git`
needs it. With an empty root, you couldn't install git.

It also keeps installs small. In a sample of four hundred packages, half needed
three packages or fewer.

`resolve_packages` therefore takes the root that you want to install into:

```rust,no_run
use ferroday_cage::provision::gentoo::Gentoo;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut gentoo = Gentoo::builder("amd64")
    .binhost("x86-64")
    .install(["dev-vcs/git"])
    .build()?;
let plan = gentoo.resolve_packages("/var/lib/machines/gentoo")?;
for package in &plan.packages {
    println!("{}-{} build {}", package.name, package.version, package.build_id);
}
# Ok(())
# }
```

To see only what's installed in a root, use `gentoo::installed`. It works for
any Gentoo root, even one that this library didn't create:

```rust,no_run
use ferroday_cage::provision::gentoo;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let installed = gentoo::installed("/var/lib/machines/gentoo")?;
println!("{} packages", installed.len());
# Ok(())
# }
```

Sometimes a directory in the database has a name that isn't a valid package,
such as one without a version. The library skips it, as portage does.
`Installed::skipped` says how many there were, and so does
`GentooEvent::Database`. If the name is valid but the entry isn't complete, such
as one with no `SLOT`, you get `GentooError::Database`.

### Which build

The archive often has several builds of the same version. In its index, 3,388
versions have between two and thirty-six builds. They differ in their USE flags,
and so in what they depend on. For example, `dev-vcs/git` without the `keyring`
flag needs twelve packages. With it, git needs ninety, because it brings in GTK.

The library chooses in this order:

1. The highest version that fits
2. The build that meets the most of your `prefer_use` flags, if you set any
3. The build with the fewest USE flags, because it needs the least
4. The build whose flags more of the root's packages have
5. The newest build

Step 4 matters for Python. The archive builds a package once for each Python
version, and this picks the one for the Python in your root.

This is only the first choice. The library can change it when it knows more:

- If another package needs a flag, a slot or a version that this build doesn't
  have, it chooses a build that works for both. That can be a lower version.
- If the build needs something that neither the root nor the archive has, it
  tries another build of the same version.

Portage uses the USE settings of a profile for this. The library has no profile,
so it compares the flags of the builds instead.

### A constraint fails loudly; a preference cannot

You can ask for a different build in two ways:

- **In the package name, as a requirement.** With `dev-vcs/git[keyring]`, only
  builds with that flag are used. If there are none, the install fails and says
  so.
- **With `prefer_use`, as a preference.** This only changes the order. It never
  excludes a build, and never picks a lower version.

A preference can still make an install fail in another way. The preferred build
can need a package that the binhost doesn't have, or one that conflicts with
something else. These are the results for the same four hundred packages:

| Preference | Can be installed | Conflicts found | Packages needed (90th percentile) |
| --- | --- | --- | --- |
| none | 322/400 | 78 | 75 |
| `keyring` | 322/400 | 78 | 118 |
| `-X` | 322/400 | 78 | 75 |
| `X` | 320/400 | 91 | 129 |
| `X`, `gtk`, `qt6`, `systemd` | 266/400 | 252 | 172 |

A narrow preference doesn't stop any more installs. A broad one brings in many
more packages, and more of those conflict with each other.

```rust,no_run
use ferroday_cage::provision::gentoo::Gentoo;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut gentoo = Gentoo::builder("amd64")
    .binhost("x86-64")
    // A constraint: this build must have the flag, or the run fails.
    .install(["dev-vcs/git[keyring]"])
    // A taste: prefer builds without X, and never fail because of it.
    .prefer_use(["-X"])
    .build()?;
# let _ = gentoo.resolve_packages("/var/lib/machines/gentoo")?;
# Ok(())
# }
```

If you must have a flag, put it in the package name. If you would only like to
have it, use a preference.

### Conflicts are reported

Gentoo packages can block each other. If a package that you install blocks one
that's in the root or in the same install, the install fails and names both. The
same is true if a package in the root blocks a new one. A weak blocker, `!`,
doesn't apply to the version of the package that has it. A strong one, `!!`,
does.

A blocker can also be one of several alternatives. `|| ( !a b )` means that `a`
isn't installed, or that `b` is. If `a` is there, the library installs `b`. If
it isn't, nothing is needed.

The library decides these groups last, when it knows all the other packages. If
a later choice breaks such a group again, that's a conflict, and the error names
the group and the build. This also applies to groups of packages that are in the
root.

The library doesn't try other builds to avoid a blocker. Almost all of these
conflicts have the same cause: you ask for desktop packages in a root with the
other init system. The most common one is `!sys-apps/sysvinit`, with the
`sys-apps/sysvinit` of an openrc stage3.

The error lists every problem that the library found, not only the first. For
each package, it says what the binhost doesn't have: the package, the version,
the slot or the USE flag. If the binhost doesn't have the package at all but
your root does, it shows the version in your root.

### One instance per slot

Portage allows one version of a package in each slot. If your install would need
two, the library refuses it and names both builds. Otherwise the second one
would overwrite the files of the first, and the install would still seem to
work.

Two requirements that can't both be met lead to this:

```text
--gentoo-install '<dev-libs/foo-2' --gentoo-install '>=dev-libs/foo-2'
```

You wouldn't write that yourself, but the dependencies of two packages can do
it. One can need a newer version than another allows, or a flag that another
forbids.

If one build fits both requirements, there's no problem. Suppose you ask for
`dev-vcs/git`, and another package needs `dev-vcs/git[keyring]`. The library
then uses the build with the flag for both, in whatever order you name them.

When no build fits, the error names the requirement that didn't fit with the
others. You always get the same error for the same list.

If a dependency has alternatives, the library tries the next one before it
refuses. In `|| ( a ( b c ) )`, the alternatives are `a` alone, or `b` and `c`
together.

A package in the root counts in the same way, because the library never removes
or upgrades one. Something can need a newer version than the root has in that
slot, or a USE flag that the installed build doesn't have. It's then refused,
and the error names the installed version. You have two options: start from a
root with a build that fits, or ask for something that works with the installed
one.

Different *slots* of a package don't conflict. Gentoo installs them side by
side, such as `dev-lang/python` 3.11 and 3.12. Others with several slots are
`llvm`, `gcc`, `ruby`, `postgresql` and `qt`. A package that needs two slots at
run time is installed after both.

### The plan is the reproducibility story

You can save the choice of packages as a plan document, and install exactly the
same ones later:

```rust,no_run
use ferroday_cage::provision::gentoo::{Gentoo, Plan};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let mut gentoo = Gentoo::builder("amd64").binhost("x86-64").build()?;
// Resolve now, and keep what was resolved.
let plan = gentoo.resolve_packages("/var/lib/machines/gentoo")?;
std::fs::write("binhost.plan", plan.to_document()?)?;

// Replay later: nothing is fetched but the packages themselves.
let kept = Plan::parse_document(&std::fs::read_to_string("binhost.plan")?)?;
let mut replay = Gentoo::builder("amd64").binhost("x86-64").plan(kept).build()?;
# let _ = replay;
# Ok(())
# }
```

For each package, the plan records:

- The build id, path, size and MD5
- What the index said about the build: slot, USE flags, dependencies and build
  time
- Its place in the install order

The index isn't signed. When you install a plan, the library therefore compares
these details with the signed metadata in each package. You get the packages in
the plan, or an error.

A plan works for much longer than a build id for a stage3, because the binhost
keeps its packages longer. It stops working when the archive removes a package,
or when the signing key expires. The library checks each package's signature
when you install it.

`build()` refuses a plan in these cases:

- It's for another architecture, or for another binhost than the one you set. If
  you set none, the plan's binhost is used.
- You also use `install` or `prefer_use`. Those choose packages, and a plan has
  already done that.
- It isn't valid, such as after a change to one of its fields.

#### Using a plan with a newer root

The stage3 that you made the plan with is gone after about five weeks, so you
often use a plan with a newer one. The library therefore checks the plan against
the root:

- **It skips a package that's already installed.** It must be the same build:
  the same version, slot, sub-slot and USE flags. If the root's database records
  the container, that must be the same too. Another build of the same version
  isn't skipped. It takes the same slot, so the plan is refused.
- **It downloads and checks the others before it installs any of them.**
- **It refuses the whole plan if something doesn't fit.** This happens if a slot
  is already taken, if a package blocks another, or if a dependency is in
  neither the root nor the plan. Nothing is installed then.

For example, suppose the plan has `foo-1.0`, and the new stage3 comes with
`foo-1.1`. The plan is refused. It's also refused if the old stage3 had a
dependency that the new one doesn't. In both cases, make a new plan with the new
root.

The packages in the document are in install order, unlike in the plans of the
other two provisioners. Each one comes after the packages that it needs at run
time, except when packages depend on each other in a circle. Don't sort them.

### What a merge writes, and what it does not run

To install a package, the library unpacks its files into the root, and adds it
to portage's database in `/var/db/pkg`. Without that entry, portage would build
the package again, or `--depclean` would remove its files.

The entry has the package's own metadata, and three files that portage also
writes: `CONTENTS`, `COUNTER` and `BINPKGMD5`. The counter continues from the
highest number in the root's counter file or its database, as in portage. Even
if the counter file is missing, no number is used twice.

`CONTENTS` uses portage's own line types:

| Line type | What it records |
| --- | --- |
| `dir` | A directory |
| `obj` | A file, with its digest and modification time |
| `sym` | A symbolic link, with its target |
| `fif` | A named pipe, without a digest |

Device files are never installed. They need privileges that the library doesn't
have, and a sandbox has its own `/dev`.

If a path or a link target has a line break in it, the package is refused, as in
portage. The rest of the name could otherwise look like another line in
`CONTENTS`.

There are four things that portage does and the library doesn't:

#### Phase functions

**The library doesn't run a package's own install functions.** About 30% of
packages have a `pkg_postinst` or `pkg_preinst`. These are bash functions that
only work with portage's own `ebuild.sh`. On [Debian](debian.md), the install
scripts are ordinary programs, so the library can run them there.

`GentooEvent::PhasesNotRun` reports each package that has a `pkg_setup`,
`pkg_preinst` or `pkg_postinst`, and which of them it has. `fcage` prints a line
for each. If you need them, run the phases with `emerge` in a sandbox. For the
most common ones, a single command in the finished root is enough:

| What's missing | What to run instead |
| --- | --- |
| The account of an `acct-user` or `acct-group` package | `systemd-sysusers`, if the root has it. It uses the package's file in `/usr/lib/sysusers.d` |
| A new CA bundle, for `ca-certificates` | `update-ca-certificates` |
| The font cache | `fc-cache` |

#### Environment files

**The library doesn't run `env-update`.** Portage runs it when a package changes
`/etc/env.d`. It updates `/etc/ld.so.conf` and `/etc/profile.env`, and runs
`ldconfig`. Some libraries are in a directory that only an `LDPATH` in
`/etc/env.d` names, such as LLVM's and GCC's. Programs can't find those until
you run `env-update` in a sandbox with the finished root.

#### Protected configuration

**The library ignores `CONFIG_PROTECT`.** It overwrites an existing file under
`/etc`. Portage would write a `._cfg0000_` file next to it. The library is for
new roots and not for upgrading a system that's in use.

#### Files that already exist

**The library replaces a file that already exists.** This also applies to links
and pipes. By default, portage refuses if the file belongs to another package.
Here, the file is the new package's, but the old package's entry still lists it
too. `GentooEvent::Replaced` reports the paths, and `fcage` prints a line for
them.

### Coverage is a property of the archive

The binhost has most of Gentoo's packages, but not all: about seven thousand
names in nineteen thousand builds. For example, it has `dev-build/cmake`. It
doesn't have `www-client/google-chrome`, because the license doesn't allow it.
If a package can't be installed, the error says which requirement couldn't be
met, and why.

`packages` lists what's there, before you try to install anything:

```rust,no_run
use ferroday_cage::provision::gentoo::Gentoo;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut gentoo = Gentoo::builder("amd64").binhost("x86-64").build()?;
let catalogue = gentoo.packages()?;
println!("{} packages in {} builds", catalogue.len(), catalogue.builds());
for version in catalogue.versions("dev-vcs/git") {
    println!("{version}");
}
# Ok(())
# }
```

### Adding packages to a root that already exists

`provision::ensure` doesn't change a directory that already exists. It returns
`Existing`. To add packages to a root, use `stage_layer`. It installs them into
an overlay upper, and the base stays as it is. To see what would be installed,
use `resolve_packages`.

```rust,no_run
use ferroday_cage::provision::gentoo::Gentoo;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut increment = Gentoo::builder("amd64")
    .binhost("x86-64")
    .install(["dev-vcs/git"])
    .build()?;
let layer = increment.stage_layer("/var/lib/machines/gentoo", "/var/cache/build/git-upper")?;
// Root a cage on overlay_rootfs(base, layer.path()) to build against the
// merged view; drop the handle to revert the increment.
# let _ = layer;
# Ok(())
# }
```

Dropping the returned handle removes the upper, **even if the directory existed
before the call**. If the call fails, you don't get a handle. The library then
removes the upper only if it created it. An upper that already existed stays,
with anything that was already installed into it.

These rules apply:

- The base must be a root that has packages in it.
- An existing upper must be a directory that you own.
- The upper and the base must be separate directories, and neither can be inside
  the other.

The library looks at the base and the upper together, as a package manager in
the finished sandbox would. If the upper removed a database entry, it's gone. If
the sandbox changed one file of an entry, that file comes from the upper, and
the others from the base.

New files go where the combined view puts them. In a stage3, `lib64` and `sbin`
are links into `usr`. If a package has files in `lib64/`, they go to the upper's
`usr`, and the upper gets a copy of the link. `/lib64` is then still a link in
the sandbox, and programs still find their loader. As in portage, `CONTENTS`
records the paths as the package has them.

## Trust

For a stage3, the chain of trust starts with keys that come with the library:

```text
vendored release certificates
  -> latest-stage3.txt      (cleartext-signed)  the variants, their sizes
  -> <tarball>.DIGESTS      (cleartext-signed)  the tarball's SHA-512
  -> <tarball>              (bytes)             verified, then extracted
```

Both documents are signed OpenPGP messages. The library checks them in the same
way as a [Debian `InRelease`](debian.md#trust):

- The signature must be from one of Gentoo's release keys in [the
  keyring](#the-keyring).
- The key must be valid now. A key that has expired or been revoked isn't
  accepted, even for something that it signed earlier.
- The algorithms must be strong enough.

Because the check uses the current date, every signed document stops working
when its key expires. That includes an old list from an archived mirror and a
digest document in your cache. It also includes the `Manifest` of a package in
the cache or in a plan.

Gentoo signs with a subkey of its Automated Weekly Release Key. The library also
checks that the subkey really belongs to that key.

The digest document has digests for two files, the tarball and its
`.CONTENTS.gz`, each as SHA-512 and BLAKE2B. The library looks for the SHA-512
line with the tarball's name.

**The library never reads the `.sha256` file** next to each tarball. It isn't
signed, and the signed digest document doesn't mention it.

### What a binary package's chain proves, and what it does not

For a binary package, the chain is shorter and starts with the same keys:

```text
vendored release certificates
  -> <package>.gpkg.tar/Manifest   (cleartext-signed)  each member's SHA-512
  -> the members                   (bytes)             verified, then read
```

The `Manifest` is signed with the same subkey as the documents for a stage3, so
you don't have to trust any other key.

**The index of the binhost isn't signed.** Gentoo publishes no signature for it
in any form, and its digests are MD5 and SHA-1. A hostile mirror can't fake a
package, but it can change what the index says. It can therefore affect *which*
package you get. The library protects you in three ways.

#### Limits on the index

The library treats the index as something that an attacker could have written.
It accepts it as gzip or plain text, and refuses any other compression. The size
limit is 64 MiB unpacked, three times the largest real one. If the library can't
read an entry, it leaves it out and counts it.

These limits apply to each entry:

| Field | Limit |
| --- | --- |
| `CPV`, the package's name and version | 512 bytes |
| Slot | 256 bytes |
| List of flags | 16 KiB |
| Path | 1 KiB |
| Each kind of dependency | 64 KiB, and groups nested 16 deep |
| One dependency in it | The same limits for its name, version and slot, and 64 USE flags of up to 128 bytes |

Choosing the packages has limits too. If one is reached, the install is refused.
They're all far above what the whole archive needs:

| What | Limit |
| --- | --- |
| Builds that are chosen | 16,384 |
| Dependencies that are read from them | 262,144 |
| Comparisons with a build | 4,194,304 |
| Text that is read for those comparisons | 128 MiB |
| Errors that are recorded | 16,384, with 4 MiB of text |

#### Limits on the size of a download

The index also says how large each package is. If that's too small, the download
is refused when it goes past that size. If it's too large, a mirror could make
you download a lot of data for nothing. The library therefore never downloads
more than 1 GiB for a package. The largest complete stage3 has 796 MB. If your
HTTP client has a lower limit, that one applies.

#### Checking that it's the right package

A signed `Manifest` proves who made the package, but not which package it is. It
has only the names, sizes and digests of the files in the container. The
container has a directory name, but Gentoo's format (GLEP 78) says that it can
be wrong. So a mirror could give you a different package that is also correctly
signed.

After the signature, the library therefore compares the signed metadata in the
container with what it chose:

| Signed field | What it must match |
| --- | --- |
| `CATEGORY`, `PF`, `BUILD_ID` | The package and the build that were chosen |
| `CHOST` | A target that the root's own packages were built for |
| `SLOT`, `USE`, `IUSE`, `RDEPEND`, `PDEPEND`, `BUILD_TIME` | What the index said |

The MD5 of the container must also match the index, as in portage. If anything
is different, the package is refused. If the root's database has no `CHOST` yet,
the library takes it from the first package.

**One gap is left.** Nothing that Gentoo signs says which binhost a package is
from. Some binhosts of an architecture have the same target and differ only in
compiler flags, such as `x86-64` and `x86-64-v3`. A mirror could give you the
index and packages of one instead of the other, and every check would pass. A
plan that you made with the right binhost protects you, because it has the MD5
of each package.

#### Reading a container

The `Manifest` is the last file in a container, so the library reads the
container twice. It first gets the digests, and then checks each part before it
unpacks it. The container is already on your disk, so there's no second
download. A container with more than 16 entries is refused. GLEP 78 defines six.

A container also has two separate `.sig` files. The library doesn't use them as
signatures, because the `Manifest` covers the same data.

### The keyring

The library comes with Gentoo's own set of keys, a complete copy of
`qa-reports.gentoo.org/output/service-keys.gpg`. It has to come with the library
to be of any use. If it were downloaded together with the stage3, whoever faked
the stage3 could fake the keys too.

The copy has everything in Gentoo's file, so that an automatic check can compare
the two. The library only trusts four of the keys. They are the ones that
Gentoo's own tools trust for stage3s and packages, from
`sec-keys/openpgp-keys-gentoo-release`. The others are for security advisories
and infrastructure. A stage3 or a package signed with one of those is refused.

Keys expire. This shows when:

```rust
use ferroday_cage::provision::gentoo::Gentoo;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let gentoo = Gentoo::builder("amd64").build()?;
for held in gentoo.keyring_horizon() {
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

You get one line per key, because no single date would tell you enough. The
library accepts a signature from any key that can sign, and Gentoo decides which
one it uses.

One of the four can't sign anything. It's a DSA-1024 key from 2004, which is too
weak to be accepted. The library can't read its expiry date or its user id
either. Its `expires` is `Expiry::Unknown`, and `fcage --gentoo-keyring-horizon`
prints `unknown`. A main key can only sign a document if it's marked for
signing, as in GnuPG and Sequoia.

The date that matters to you is the one for the key that signed what you use. At
the moment, one key signs everything: the list of stage3s, the digest documents
and the packages. It's the Release Engineering weekly key, and it's valid until
2028-07-01. Gentoo can change to another of its release keys at any time, and
the library accepts that too.

The library never updates its keys over the network, because an attacker there
could then replace them. You get newer keys with a new version of the library.

### Staleness, and what bounds it

Gentoo's documents and signatures have no expiry date. A mirror could therefore
give you a list that's months old, with an old stage3, and every signature would
still be correct. That way, an attacker could give you a version with known
bugs.

The list of stage3s has a date in its signed part, and the library uses that:

```text
# Latest as of Mon, 10 Aug 2026 23:30:01 +0000
# ts=1786404601
```

Gentoo writes this list again regularly, even if there are no new builds. The
date therefore says how old the list is, and not how old a build is. For
example, amd64's `x32` entries can be two months old in a list from today.

The library refuses a list that's older than thirty days, or that has no date.
Gentoo normally updates it about four times in that period. The limit depends on
your clock. Unlike the Debian provisioner, the library doesn't record the newest
list that it has seen. The index of the binhost has no signed date at all, so
nothing like this protects it.

A list that's dated more than 10 seconds after your system clock is refused too,
whatever the limit is. The Debian provisioner has the same margin for a release.

For an archived mirror, you can turn the limit off:

```rust,no_run
use ferroday_cage::provision::gentoo::Gentoo;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
// A deliberately archived mirror, where a stale pointer is the point.
let gentoo = Gentoo::builder("amd64")
    .variant("amd64-openrc")
    .mirror("http://archive.invalid/gentoo")
    .max_pointer_age(None)
    .build()?;
# let _ = gentoo;
# Ok(())
# }
```

Only do this for an archive. The library then accepts any old list, even without
a date, and nothing else protects you from one. The key that signed the list
must still be valid.

## The cache

With `cache_dir`, downloads are kept for later. That includes the stage3 tarball
with its digest document, and the binary packages. A stage3 is hundreds of
megabytes, so use this if you create more than one root from it. Without it,
downloads go next to the new root, and are removed afterwards.

The tarball keeps its file name, which includes the variant and the build. The
digest document has the same name with `.DIGESTS` at the end. The library reads
that copy instead of downloading the document again. That's why [a pinned
build](#pinning-a-build) still works after the archive has deleted it.

A binary package is stored under its path in the archive:

```text
<cache_dir>/releases/amd64/binpackages/23.0/x86-64/dev-vcs/git/git-2.54.0-5.gpkg.tar
```

The path includes the architecture and the binhost, because two binhosts can
have a package with the same name and build id. Only the MD5 and the build time
tell those two apart. With a shorter path, every switch between the binhosts
would download the package again.

You can use one cache for several architectures and binhosts.

### What is checked

A file from the cache gets the same checks as a new download, every time. If it
doesn't pass, it's downloaded again. A new download is checked before it gets
its name in the cache. If it doesn't pass, the run fails, and the old file
stays.

The library checks a file and then unpacks it through the same open file.
Another run can replace the cached file in the meantime, and that doesn't affect
yours.

Without `cache_dir`, binary packages go to a new directory that only you can
use. A package is checked once there, as it arrives. It's only checked in full
again if the file has changed by the time it's merged.

**Only you should be able to write to the cache.** Somebody who can change a
file in place could do it between the check and the unpacking. The library helps
in two ways. It downloads a file again if another user can write to it, or owns
it. Files that root owns are fine. Its own files can only be written by their
owner.

Don't put the cache in a directory that others can write to.

## Mirrors

`mirror` replaces the default, `http://distfiles.gentoo.org`. `mirror_fallback`
adds more URLs to try after it, as on [Debian](debian.md) and
[Alpine](alpine.md). The main mirror is always first, whatever order you call
them in. If you call `mirror` twice, the second one counts. If you only add
fallbacks, the default is still the first.

If a mirror can't give the library a document, it tries the next one. If a
mirror gives it one that doesn't pass the checks, the run fails. The library
doesn't try another mirror then.

Gentoo's archive uses plain HTTP. That's fine for a stage3, because the library
checks it against its own keys. A binhost's index isn't signed, so somebody on
the network can change it. [What a binary package's chain
proves](#what-a-binary-packages-chain-proves-and-what-it-does-not) explains what
they can do with that. If you want TLS, a proxy or something else, supply your
own `Fetch`.

## Progress

To follow a bootstrap, give `Gentoo::observe` a `GentooObserver`. It returns the
provisioner for the run:

```rust,no_run
use ferroday_cage::provision::Provision;
use ferroday_cage::provision::gentoo::{Gentoo, GentooEvent};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut gentoo = Gentoo::builder("amd64").variant("amd64-openrc").build()?;
let mut sink = |event: GentooEvent<'_>| match event {
    GentooEvent::Fetching { url, .. } => eprintln!("fetching {url}"),
    GentooEvent::Stage3Chosen { stage3, .. } => eprintln!("build {}", stage3.build_id()),
    GentooEvent::Resolved { plan, .. } => eprintln!("{} packages", plan.packages.len()),
    _ => {}
};
Provision::new("/var/lib/machines/gentoo").run(&mut gentoo.observe(&mut sink))?;
# Ok(())
# }
```

An observer from
[`Provision::observe`](provisioning.md#progress-and-cancellation) doesn't get
these events, but it can still stop the run.

You can also observe a call that only reads, such as `resolve_packages`. This is
useful for a preview:

```rust,no_run
use ferroday_cage::provision::gentoo::{Gentoo, GentooEvent};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut gentoo = Gentoo::builder("amd64")
    .binhost("x86-64")
    .install(["dev-vcs/git"])
    .build()?;

let mut sink = |event: GentooEvent<'_>| match event {
    GentooEvent::Conflict { atom, blocks, .. } => eprintln!("{atom} blocks {blocks}"),
    GentooEvent::DependencyCycle { packages, .. } => {
        eprintln!("cycle among: {}", packages.join(", "));
    }
    _ => {}
};
let plan = gentoo
    .observe(&mut sink)
    .resolve_packages("/var/lib/machines/gentoo")?;
drop(sink);

println!("{} packages", plan.packages.len());
# Ok(())
# }
```

If the install is refused, you get an error and no plan. These events come
before the error, and give you the details:

- `Unsatisfiable`: which requirement the binhost can't meet, and why
- `Conflict`: which requirement blocks which package, and if that one is already
  installed
- `Occupied`: which slot was already taken

`DependencyCycle` says which packages depend on each other in a circle. That
isn't an error, so you can get it together with a plan.

A bootstrap reports the same events.

### Stopping a run

Both observers can stop the run: `GentooObserver` for `Gentoo::observe`, and
`ProvisionObserver` for `Provision::observe`. Implement the trait, and return
`true` from its `cancelled` method. A closure can't stop a run. The library
calls the method at these points:

- Before it downloads a document
- After it has chosen the stage3 or the packages
- Before it checks a file from the cache
- While a tarball is downloading
- Before each batch of up to 16 packages, but not while one is downloading
- Before it installs a package, and while it unpacks one

The run fails with `ProvisionError::Cancelled`. It leaves no root and no partial
tarball in the cache. If the process is killed instead, a hidden partial file
stays next to the tarball. The next run that uses the cache removes it.

## The command line

`fcage --provision-gentoo ARCH` creates the root in the `--rootfs` directory:

```console
$ fcage --provision-gentoo amd64 --gentoo-variant amd64-openrc \
        --gentoo-cache ./stage3-cache --rootfs ./gentoo \
        /bin/bash -c 'cat /etc/gentoo-release'
Gentoo Base System release 2.18
```

You give an architecture and not a release, because Gentoo has no releases.
These flags do the same as the builder's methods:

- `--gentoo-build-id`
- `--gentoo-mirror`, and `--gentoo-mirror-fallback`, which you can repeat
- `--gentoo-max-pointer-age`, which takes a number of days, or `none`

Two flags only print a list:

```console
$ fcage --gentoo-variants amd64
amd64-desktop-openrc	20260810T204554Z	829735700
amd64-hardened-openrc	20260809T143052Z	496484932
amd64-openrc	20260810T204554Z	495865168
...

$ fcage --gentoo-keyring-horizon
...
13EBBDBEDE7A12775DFDB1BABB572E0E2D182910	signs	1846022400	Gentoo Linux Release Engineering (Automated Weekly Release Key) <releng@gentoo.org>
4 certificates, 3 can sign	all expiring 1846022400
```

`--gentoo-variants` reads the signed list of stage3s. You can use the two mirror
flags and `--gentoo-max-pointer-age` with it. `--gentoo-keyring-horizon` doesn't
use the network.

To install binary packages, name the binhost and the packages:

```console
$ fcage --provision-gentoo amd64 --gentoo-variant amd64-openrc \
        --gentoo-binhost x86-64 \
        --gentoo-install 'dev-vcs/git[keyring]' \
        --gentoo-prefer-use '-X' \
        --gentoo-cache ./gentoo-cache --rootfs ./gentoo \
        /usr/bin/git --version
fcage: the root's package database describes 292 packages
fcage: the binhost index names 18967 builds, generated at 1797946669
fcage: resolving the package set
fcage: installing 91 packages (272547840 bytes)
...
fcage: merging acct-group/lpadmin-0-r3
...
git version 2.56.1
```

You can repeat `--gentoo-install` and `--gentoo-prefer-use`. To install from a
plan document, use `--gentoo-plan`. To make one, add `--print-plan`. It installs
nothing, and resolves the packages against the root in `--rootfs`, so that root
must already have its stage3:

```console
$ fcage --provision-gentoo amd64 --gentoo-variant amd64-openrc \
        --rootfs ./gentoo
$ fcage --provision-gentoo amd64 --gentoo-binhost x86-64 \
        --gentoo-install 'dev-vcs/git[keyring]' \
        --rootfs ./gentoo --print-plan > git.plan
```

Two more flags only print a list:

```console
$ fcage --gentoo-packages amd64 --gentoo-binhost x86-64
acct-group/3proxy	0
acct-group/adm	0-r3
...

$ fcage --gentoo-installed ./gentoo
acct-group/audio-0-r3	0	abi_x86_64 amd64 elibc_glibc kernel_linux
...
```

`--gentoo-packages` reads the index of the binhost, and also takes the two
mirror flags. `--gentoo-installed` reads the database of a root, and doesn't use
the network.

## Where this layer differs from the other two

These differences all come from the archives themselves:

| | Debian and Alpine | Gentoo |
| --- | --- | --- |
| What is installed | Packages that the library chooses | A prebuilt tarball, and prebuilt packages on top |
| What you name | A suite or release, and an architecture | An architecture and a variant |
| Where the choice of packages starts | An empty root | A root with about three hundred packages |
| Installing the same again | A plan document | The build id and variant for the stage3, and a plan document for the packages |
| How long a pin works | As long as the archive or a snapshot service has the versions | A stage3: about five weeks from the archive, and after that from your cache. A plan: as long as the archive has the packages. Both stop when the signing key expires |
| Out-of-date indexes | `Valid-Until` on Debian. Alpine's index is downloaded every time | The signed date in the list of stage3s |
| What runs during a bootstrap | The packages' scripts, in a sandbox | Nothing |

## What is not here

- **Building from source.** Use `emerge` in a sandbox. [An ebuild development
  sandbox](ebuild-sandbox.md) shows how.
- **Phase functions.** See [Phase functions](#phase-functions) for what that
  means.
- **The ebuild tree.** The library doesn't need it. The dependencies in the
  binhost's index are already worked out for the USE flags of each build, so
  there are no `flag? ( ... )` conditions left.
- **Removing or upgrading packages.** The library only adds packages to a root.
  For anything else, use portage in the root. It can work with the database that
  the library writes.
- **Separate signature files.** Gentoo also publishes an `.asc` for each tarball
  and `.sig` files in each package, for checking by hand. The library reads the
  signed digest document and the `Manifest`, which cover the same data.
- **BLAKE2B.** The documents have it as well as SHA-512. Checking both wouldn't
  make you any safer.
- **A binhost with your own keys.** You can use another mirror, but the packages
  have to be signed with Gentoo's keys.
