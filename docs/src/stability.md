# Stability and versioning

ferroday-cage has two interfaces that you can build on: the Rust API and the
TOML profile format. This chapter explains what stays the same between releases
for each of them, and what doesn't.

## Versioning

The library follows Cargo's semantic versioning. Before version 1.0, a new minor
version, such as 0.7 to 0.8, can contain breaking changes. Releases with the
same minor version are compatible with each other. The
[changelog](https://github.com/gregordinary/ferroday-cage/blob/main/CHANGELOG.md)
marks each breaking change.

The `fcage` tool has its own version number. That number covers its flags, exit
codes and output format. A breaking change to one of those needs a new minor
version of the tool. A breaking change in the library doesn't.

### The distribution modules share the library's version

The Debian, Alpine and Gentoo modules, `provision::debian`, `provision::alpine`
and `provision::gentoo`, have the same version as the library. Together, they're
about a quarter of its public functions. Their design depends on the formats of
three archives that this project doesn't control. If one of them needs a
breaking change to follow its archive, the whole library gets a new minor
version.

If you work on the library itself, a tool keeps those modules separate from the
rest. They share some machinery that nothing else uses: the transport, digests,
the plan document syntax, OpenPGP, the package cache, mirror coordination and
layered builds. `tools/seam.toml` lists every item that this side uses and that
isn't public API. Each entry says what the item would cost if the modules were a
crate of their own. Most are operations that both sides use, and
`crates/ferroday-cage/shared-api.txt` has their signatures.

The file also lists the code elsewhere that refers to those modules, and every
`cfg` elsewhere that refers to one of their features. `tools/check-seam.py`
fails if the code and the list differ. It also refuses a distribution module
that refers to another one, and shared machinery that refers to a distribution
module. The machinery can then be used for another kind of provisioner without
changes.

## What the Rust API promises

Within a compatible series of releases:

- No public item is removed or renamed, and no signature changes.
- No trait gets a new method without a default implementation.
- No public type stops being `Send` or `Sync`. The test suite checks this,
  because the compiler wouldn't report it.
- Cargo features only add. Turning one on adds items, and never changes or
  removes any. No feature is renamed or removed.

### The two opt-outs

Two settings promise what the library will *not* do:

- **`base_env(false)`**: the command's environment has exactly the variables
  that you set. The library adds none, in this release or any later one.
- **`managed_mounts(false)`**: the library adds no mounts of its own. That
  includes any that a later release adds to the defaults.

You need these if the defaults matter to you, because the defaults can change.
You can't override a variable or turn off a mount that doesn't exist yet. With
an opt-out, you don't have to know what a later release will add.

### Matching on a `#[non_exhaustive]` type

Every public enum is `#[non_exhaustive]`, and so is every variant with named
fields. A `match` therefore needs two things:

```rust,ignore
match event {
    // `..` absorbs a field added to a variant already matched here.
    DebianEvent::Downloading { package, index, total, .. } => { /* ... */ }
    DebianEvent::Extracting { package, .. } => { /* ... */ }
    // The wildcard absorbs a variant added later.
    _ => {}
}
```

The wildcard arm covers new variants, and `..` covers new fields in a variant
you already match. The compiler makes you write both. With them, new variants
and fields can arrive in a patch release.

Variants without named fields, such as `DebianEvent::Resolving`, `Network::Host`
and `IdentityMap::Subordinate`, are never marked `#[non_exhaustive]` themselves.
The attribute would stop you from using their names at all. Match and construct
them as usual.

### Constructing errors

If you implement one of the library's traits, you sometimes need to return one
of its errors. Use the constructors, such as `FetchError::not_found`,
`IdMapError::unsatisfiable` and `ProvisionError::other`. You can't write the
variants out yourself, because they're `#[non_exhaustive]` so that they can gain
fields.

### Reading errors

An error's message says what failed and what it was working on. It doesn't
include the cause, which you get from `source()`. The cause can be an operating
system error, or another of the library's errors, such as the `ConfigError`
inside `Error::Config`.

Printing an error with `{}` therefore shows only the outermost layer. To print
all of them on one line, use `ErrorChain`, anyhow's `{:#}` or an eyre report.
Each layer appears once.

### Extension traits

The main traits that you can implement are `Provisioner`, `Fetch`, `IdMapper`
and `Observer`. The same rules apply to the provisioners' own observers, such as
`DebianObserver`, and to `relay::Remote`. Any method that a later release adds
to them has a default implementation, so your code keeps compiling.

A new parameter for an existing method would still be a breaking change. To
avoid that, `Provisioner::provision` and `Fetch::fetch` take a request value,
`ProvisionRequest` or `FetchRequest`. New inputs are added as methods on the
request.

#### Thread bounds

Some of these traits require `Send` or `Sync`, and one rule decides which: **if
the library stores your implementation, it has bounds. If the library only
borrows it for one call, it doesn't.**

| Trait | How the library holds it | Bounds |
| --- | --- | --- |
| `IdMapper` | Stored in every builder that takes one, and in the `Cage` that a `CageBuilder` builds | `Send + Sync` |
| `Fetch` | Stored in `Debian`, `Alpine` and `Gentoo` | `Send` |
| `Provisioner` | `&mut dyn`, for one `ensure` call | None |
| `Observer` | `&mut dyn`, for one run | None |

A type can only be sent to another thread if everything stored in it can.
Without the bound on `Fetch`, `Debian` couldn't move between threads. A borrowed
implementation doesn't have that effect. The library calls it on your own
thread, during a blocking call, so a bound would only get in your way.

`Fetch` doesn't need `Sync`, because every operation of a `Debian` that uses the
transport takes `&mut self`. The library moves a transport between threads but
never calls it from two at once. You can use a `Cell` for a cache in your
transport, for example.

In practice, `Debian` and `DebianBuilder` are `Send`, so you can build a
provisioner on one thread and run it on another. `Running`, `Pending`, and the
`Observed` value from `Debian::observe` aren't `Send` or `Sync`, because each
borrows an observer without bounds. They stay on the thread that created them.
To stop a sandbox from another thread, use a `KillHandle`. To stop a bootstrap,
return `true` from your observer's `cancelled`.

#### Fetching several resources at once

The provisioner has the only handle to your transport, so you can't run several
fetches at once from outside. If your transport can overlap requests, override
`Fetch::fetch_all`. The default runs `fetch` for each job, in order.

An override can use everything that the library's own client uses.
`FetchJob::parts` gives you a job's request and its sink, and `FetchJob::new`
puts them together again. If your transport only handles part of a batch, it can
pass the rest on as a smaller batch.

### Parameter conventions

The library uses the most general type for each kind of parameter from the
start, so that it never has to widen one later:

| Input | Type |
| --- | --- |
| A filesystem path | `impl AsRef<Path>` |
| An owned string that the library keeps | `impl Into<String>` |
| Text that the library only reads | `&str` |
| A collection | `impl IntoIterator<Item = ...>` |
| A delegate that the library keeps: a transport or an identity mapper | `impl Fetch + 'static`, `impl IdMapper + 'static` |

A delegate is passed by value and kept. A provisioner keeps its transport for as
long as it exists. A builder gives its identity mapper to every sandbox or child
process it starts. The delegate moves between threads with whatever holds it.

You can also pass a `Box` of either, if you choose one at run time. You can pass
an `Arc` of an identity mapper, to use one with several builders. If a transport
shares state with your program, put the state in an `Arc` inside it.

## What the profile format promises

**A profile works with the library version that wrote it, and with every later
one, but not with an earlier one.**

A profile is a serialized `CageBuilder`. Each key is the field's name in kebab
case. In two cases, a plural field has a singular table: `rlimits` becomes
`rlimit`, and `mounts` becomes `mount`. A test checks the exact set of keys, so
that a key can't change by accident.

The library refuses a key it doesn't know instead of ignoring it. A key can be a
security setting, and ignoring one would run a weaker sandbox than the profile
asks for. For the same reason, a build with `serde` but without `hardening`
refuses a profile that configures hardening. If an older library refuses a newer
profile, upgrade the library instead of removing keys from the profile.

## What is not covered

None of the following is part of either interface, and any of it can change in
any release, including a patch:

- **The text of messages**, from `Display` on any type. Error messages are for
  people, and they change as they improve. Match on the variant and not on the
  text.
- **The numbers of `SetupStep`.** The `#[repr(u32)]` values are only used
  between two parts of the same build, and a new step renumbers the ones after
  it. Don't save, send or compare them.
- **How many events you get, and in what order.** That applies to `Progress` and
  to the events of the provisioners, such as `DebianEvent`. Use them to show
  what's happening, and don't base decisions on them.
- **The exact contents of the curated seccomp filter.** Calls are added over
  time, and your command might need one of them. Additions come in minor
  releases and never in patches. `SeccompRules::curated()` always follows the
  current list, even if you extend it. If you need an exact set, list every call
  to refuse yourself, with `SeccompPolicy::Rules(SeccompRules::denying([...]))`.
- **The default mounts.** At present, `/dev` is a tmpfs with six device nodes,
  five symbolic links, `/dev/pts` and `/dev/shm`. There is also a tmpfs `/tmp`
  and a new `/proc`. With the host's network, there is the host's `resolv.conf`
  as well. If you need an exact set, use `managed_mounts(false)` and add your
  own.

  Mounts are applied in the order you declare them. To rebuild a default one,
  use a `raw_mount` tmpfs followed by the binds that go in it. Include a procfs,
  which every sandbox needs, as [Recording what a build ran
  under](embedding.md#recording-what-a-build-ran-under) shows.
- **The base environment.** At present, that's `PATH`, and `HOME=/root` for a
  command that runs as root in the sandbox. If your build's output depends on
  the environment, set every variable that matters with `env`. Also use
  `base_env(false)`, so that a variable added later can't reach the command.
- **The Debian archive keyring that comes with the library.** Expect this to
  change in patch releases, because a new keyring is a security fix and changes
  no types. If you need a particular keyring, supply it with
  `DebianBuilder::keyring`.

### If your output has to be reproducible

The default mounts and the base environment affect what a build in the sandbox
produces. The library's version number alone doesn't tell you which ones were
used. There are two ways to deal with that, and it's best to use both:

- **Declare everything yourself**, with `managed_mounts(false)` and
  `base_env(false)`. The sandbox then has only what you asked for, including the
  procfs, and upgrading the library can't change it.
- **Record what was used**, with `Cage::resolved_inputs`. It returns the
  environment, the mounts and the restrictions that the sandbox will apply, as
  data. Save it with your output, beside the library version. This is useful
  even with both opt-outs, because it shows if the sandbox differs from what you
  declared.

The promises for the Rust API cover the serialized keys of that record. A record
that you save now therefore has the same keys as one from a later compatible
release, and your own tools can read both.

## Minimum supported Rust version

The oldest supported Rust version is the `rust-version` in `Cargo.toml`. It can
go up in a minor release, but never in a patch. CI builds with that version on
every change.

`rust-toolchain.toml` sets the version that contributors use, so that `rustfmt`
and `clippy` give everyone the same results. It can be newer than the oldest
supported one.

## How the promises are kept

Each of these is checked automatically or in review:

| Promise | How it's checked |
| --- | --- |
| No breaking API change without a new minor version | `cargo-semver-checks` against the last release tag, with each side built from its own lockfile |
| No unintended public item, path or re-export | A `cargo-public-api` snapshot in the repository, compared in review |
| No public type stops being `Send` or `Sync` | `const` assertions in `tests/auto_traits.rs` |
| A boxed or shared delegate runs the delegate's own methods | `tests/stability.rs`, which compares each forwarding implementation's methods with its trait's in the API snapshot |
| Every pair of features compiles | `cargo hack --feature-powerset --depth 2`, and a check without features |
| The minimum Rust version works | A CI build with the declared `rust-version` |
| The keys of profiles and records only change on purpose | `rename_all` on every container, a list of the renamed fields in `tools/idioms.toml`, and tests that check the exact keys of the profile format, the resolved inputs record and `NetStackBuilder` |
| Every public enum and every variant with named fields is `#[non_exhaustive]` | `tests/stability.rs`, which reads the API snapshot |
| What an untrusted profile can do doesn't grow unnoticed | `check_restricted` lists every field of `CageBuilder` and its hardening request, and every `Mount` and `Network` variant, so a new one doesn't compile until someone classifies it. Tests cover each refusal that `RestrictedProfile` lists, and check every key of the profile format against a profile that is refused or accepted |
| A distribution module that uses something outside the public API, or other code that refers to a distribution module, is a deliberate choice | `tools/check-seam.py`, against the list in `tools/seam.toml` |
| What the distribution modules share with the library only grows | A snapshot of its signatures in the repository, compared in review, and `tools/shared-api.py`, which refuses signatures that would be hard to extend, such as one with an exhaustive enum |
