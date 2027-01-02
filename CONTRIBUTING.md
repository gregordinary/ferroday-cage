# Contributing

Thank you for your interest. ferroday-cage is a personal project maintained in
spare time. This document sets out what is welcome and how it is handled,
alongside what you need to build and test the code.

## Reporting a security issue

Report a containment bypass or another security issue privately, through the
channel [SECURITY.md](SECURITY.md) describes. These are the reports the
project most wants to receive, and they are acted on ahead of everything else.
Please do not open a public issue for one.

## Reporting a bug

Open an issue. The bug template asks for the configuration, the kernel, and
the host probes' output. That is usually enough to tell a defect from a host
that lacks a facility. The build and test instructions below are also what you
need to reproduce a problem locally.

## Proposing a capability

Open an issue describing what you are trying to do and where the library stops
you. The shape is discussable, and a sketch is enough to start from.

## Proposing a change

Open an issue before writing code, so the design can be agreed before anyone
spends time on it. The library's public surface is a compatibility commitment,
guarded by a committed API snapshot and `cargo-semver-checks`. A change to it
decides what the project promises for the rest of the 0.x series. That is
better settled in discussion than in review.

An unsolicited pull request therefore sits for some time, or is declined on
scope or design grounds after the work is done. Agreeing the shape first
spares you that. Once a change is agreed, the sections below are what it needs
to pass.

## Building

The toolchain is pinned in `rust-toolchain.toml`, so `rustup` provisions the
right version and components automatically.

```sh
cargo build --workspace --all-features
cargo test  --workspace --all-features
```

The crate targets Linux only, and the launch mechanism requires rustix's
`linux_raw` backend. A configuration that would select the libc backend fails
the build with an explanatory `compile_error!`, rather than silently
compromising the post-fork discipline.

## Running the tests

The integration tests build real sandboxes. Where a host facility is missing
they **skip explicitly**, printing the reason on stderr rather than passing
quietly. Several environment variables turn a skip into a failure, which is how
CI asserts the security-property suites actually ran:

| Variable | Turns into a failure |
| --- | --- |
| `FERRODAY_CAGE_REQUIRE_USERNS` | Unprivileged user namespaces unavailable |
| `FERRODAY_CAGE_REQUIRE_SUBID` | No delegate can establish a range map, or the subordinate allocation cannot carry a test's map |
| `FERRODAY_CAGE_REQUIRE_TUN` | `/dev/net/tun` or the IPv6 loopback unavailable, or no IPv4 route outward from an address of the host's own |
| `FERRODAY_CAGE_REQUIRE_KVM` | `/dev/kvm` unavailable, or not the test-running user's to open |
| `FERRODAY_CAGE_REQUIRE_OVERLAY` | Overlay-rooted sandboxes unavailable, or the whiteouts and `user.` attributes an overlay upper holds |
| `FERRODAY_CAGE_REQUIRE_LANDLOCK` | The kernel offers no Landlock LSM, or one that predates network rules (ABI 4, Linux 6.7) |
| `FERRODAY_CAGE_REQUIRE_LANDLOCK_SCOPE` | The kernel's Landlock ABI predates scopes (ABI 6, Linux 6.12) |
| `FERRODAY_CAGE_REQUIRE_LANDLOCK_RESOLVE_UNIX` | The kernel's Landlock ABI predates the unix-socket right (ABI 9), which the kernels CI runs on do not have |
| `FERRODAY_CAGE_REQUIRE_SECCOMP` | The kernel offers no seccomp |
| `FERRODAY_CAGE_REQUIRE_CGROUP` | The cgroup suite runs outside a delegated cgroup v2 directory of its own that can hold its sandboxes' cgroups, or the kernel lacks a limit file the suite sets, as `memory.swap.max` is absent with swap accounting off |
| `FERRODAY_CAGE_REQUIRE_FILESYSTEM` | The scratch directory's filesystem holds no named pipe, POSIX access control list, `user.` attribute or hole in a sparse file, or no second filesystem is mounted at `/dev/shm` |
| `FERRODAY_CAGE_REQUIRE_APPARMOR` | `FERRODAY_CAGE_APPARMOR_PROFILE` names no loaded AppArmor profile for `tests/apparmor.rs` to run a launch under, as below |
| `FERRODAY_CAGE_REQUIRE_USERNS_RESTRICTION` | AppArmor's restriction of unprivileged user namespaces does not apply to the test binary of a test that needs it in force, or `FERRODAY_CAGE_USERNS_PROFILE` names no loaded profile that grants user namespaces for `tests/apparmor.rs`, as below |
| `FERRODAY_CAGE_REQUIRE_PROFILED_TEST_BINARY` | `FERRODAY_CAGE_PROFILED_TEST_BINARY` names no copy of the `tests/apparmor.rs` test binary under an instance of the profile template for a program that links the library, as below |
| `FERRODAY_CAGE_REQUIRE_INSTALLED_FCAGE` | `FERRODAY_CAGE_FCAGE` names no `fcage` that runs under the AppArmor profile it ships, for `fcage`'s suite to test the profile against, as below |
| `FERRODAY_CAGE_REQUIRE_NETWORK_TEST` | A network suite was not opted into |

A variable governs every test that needs its facility, including the host tools
such a test drives. A Landlock test that finds no `nc` fails under
`FERRODAY_CAGE_REQUIRE_LANDLOCK` too. A few skips have no variable, because
their premise is not a facility a host is asked to provide:

- A test of what happens without a delegate, or without Landlock, cannot run
  where one exists.
- One that needs a caller other than root, a controlling terminal, a limit not
  already raised, or a scratch directory off `/dev/shm`'s filesystem depends on
  how the run was started, and so does one that needs a host with a
  `resolv.conf`, or one that is not a container masking its procfs.
- One whose subject a kernel can be built without has nothing to test there.
  A kernel without IA32 emulation has no 32-bit x86 entry point for the network
  filter to close, and runs no i386 root. One without vsock or io_uring refuses
  them itself, so the filter's refusal cannot be told from the kernel's.
- The Debian layer's tests of what `dpkg` itself does run the host's, which a
  host of another distribution does not have.

Every skip goes through the testkit's `require` module, which is what keeps a
variable honored at every site. A new test that skips calls it rather than
printing a skip of its own. `require::USERNS.skip(reason)` and its siblings
report a facility's skip, and `require::premise_unmet(reason)` reports a skip no
variable governs.

A skipped test still counts as passed, and its skip line is captured with the
rest of a passing test's output, so a green summary does not say how much of it
ran. `FERRODAY_CAGE_SKIP_LOG` names a file every skip is also appended to, one
line each: the location that called for it, the test, the variable that governs
it (`premise` where none does), and the reason. Every test binary of a run
appends to the same file, so remove it first:

```sh
rm -f target/skips.log
FERRODAY_CAGE_SKIP_LOG=$PWD/target/skips.log cargo test --workspace --all-features
cut -f3 target/skips.log | sort | uniq -c
```

To exercise the full suite locally you need three things:

- Unprivileged user namespaces enabled. On Ubuntu 23.10 and later, that is
  `sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`.
- The `tun` module loaded.
- A subordinate id allocation for your user, from `usermod --add-subuids
  --add-subgids`.

The cgroup suite, `tests/cgroup.rs`, needs a delegated cgroup with nothing else
in it, which a terminal's own cgroup is not. Cargo's runner setting gives each
test binary a scope of its own, while cargo itself stays outside it:

```sh
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER='systemd-run --user --scope --quiet -p Delegate=yes --' \
    cargo test --workspace --all-features --test cgroup
```

In `fcage`'s suite, the tests of a session's pause start `fcage` in such a scope
themselves. They skip where no user service manager gives them one.

`tests/apparmor.rs` runs a launch under an AppArmor profile that refuses a mount
the launch makes, which `FERRODAY_CAGE_APPARMOR_PROFILE` names. The repository's
own profile allows everything but mounting, and loading it needs root. Any other
loaded profile in enforce mode that allows a user namespace and refuses a mount
serves as well.

```sh
sudo apparmor_parser --replace crates/ferroday-cage/tests/fixtures/apparmor/refuses-mounts
FERRODAY_CAGE_APPARMOR_PROFILE=ferroday-cage-refuses-mounts \
    cargo test --workspace --all-features --test apparmor
```

The same suite tests AppArmor's restriction of unprivileged user namespaces. A
launch the restriction stops must name it, and a profile that grants user
namespaces must exempt a program from it. A launch under the profile that
refuses mounts must still name that profile, which the restriction does not
govern. These tests run only where the restriction applies to the test binary.
That is the Ubuntu default the full suite needs lifted, so they run on their
own. `FERRODAY_CAGE_USERNS_PROFILE` names the profile that grants user
namespaces, and the repository's own grants them and nothing else:

```sh
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=1
sudo apparmor_parser --replace crates/ferroday-cage/tests/fixtures/apparmor/grants-userns
FERRODAY_CAGE_USERNS_PROFILE=ferroday-cage-grants-userns \
FERRODAY_CAGE_APPARMOR_PROFILE=ferroday-cage-refuses-mounts \
    cargo test --workspace --all-features --test apparmor -- \
    user_namespace_restriction a_mount_the_confining_profile
```

The same suite tests the profile template for a program that links the
library, `crates/ferroday-cage/apparmor/template`. A profile attaches to a
program by its path. The tests therefore run a copy of the test binary that
only root can write, under an instance of the template loaded for it.
`FERRODAY_CAGE_PROFILED_TEST_BINARY` names the copy. They run with the
restriction in force or lifted. The copy is of one build, so install it again
after a change to the suite:

```sh
bin=$(cargo test -p ferroday-cage --all-features --test apparmor --no-run --message-format=json \
    | jq -r 'select(.executable != null and .target.name == "apparmor").executable')
sudo install -D -o root -g root -m 0755 "$bin" /usr/local/libexec/ferroday-cage/apparmor
sed -e 's|/usr/bin/myprogram|/usr/local/libexec/ferroday-cage/apparmor|' \
    -e 's/myprogram/ferroday-cage-linked/g' crates/ferroday-cage/apparmor/template \
    | sudo tee /etc/apparmor.d/ferroday-cage-linked > /dev/null
sudo apparmor_parser --replace /etc/apparmor.d/ferroday-cage-linked
FERRODAY_CAGE_PROFILED_TEST_BINARY=/usr/local/libexec/ferroday-cage/apparmor \
    cargo test -p ferroday-cage --all-features --test apparmor -- template_profile
```

`fcage`'s suite runs the binary built with it. `FERRODAY_CAGE_FCAGE` names
another for it to run in its place, which is how the suite tests `fcage` under
[the AppArmor profile it
ships](https://gregordinary.github.io/ferroday-cage/apparmor-profile.html). A
profile attaches to a program by its path, so the built binary runs under none.
Install one built from the same tree, as that chapter's steps do. Run the suite
against it with the restriction lifted, then the profile's own tests with the
restriction in force:

```sh
cargo build --release --locked -p ferroday-cage-cli --target x86_64-unknown-linux-musl
sudo install -o root -g root -m 0755 \
    target/x86_64-unknown-linux-musl/release/fcage /usr/local/bin/fcage
/usr/local/bin/fcage --apparmor-profile | sudo tee /etc/apparmor.d/fcage > /dev/null
sudo apparmor_parser --replace /etc/apparmor.d/fcage
sudo sysctl -w kernel.apparmor_restrict_unprivileged_unconfined=1

sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
FERRODAY_CAGE_FCAGE=/usr/local/bin/fcage \
    cargo test -p ferroday-cage-cli --all-features --test fcage
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=1
FERRODAY_CAGE_FCAGE=/usr/local/bin/fcage \
    cargo test -p ferroday-cage-cli --all-features --test fcage -- apparmor::
```

The first run holds every launch the suite makes to the profile. It also tests
what the profile refuses a command, what it keeps one, and that the installed
binary names no interpreter. The second tests what shows only where the
restriction stops the test binary. The profile exempts `fcage` from it, and
`aa-exec` into the profile exempts no other program. Against the built binary,
or an installed one no profile attaches to, the profile's tests skip.

### The network suites

Three integration suites bootstrap from a live archive, and `fcage`'s install
tests have a module that installs from the live package registries. All are
**off by default**. `cargo test --workspace --all-features` therefore resolves
against no archive or registry unless it is asked to, CI included. Each is opted
into with its own variable:

| Variable | Runs |
| --- | --- |
| `FERRODAY_CAGE_DEBIAN_NETWORK_TEST` | the bootstraps of `tests/debian/live.rs`, against a Debian mirror |
| `FERRODAY_CAGE_ALPINE_NETWORK_TEST` | `tests/alpine.rs`'s live bootstraps, against Alpine and postmarketOS mirrors |
| `FERRODAY_CAGE_GENTOO_NETWORK_TEST` | `tests/gentoo.rs`'s live resolution and stage3 bootstrap, against the Gentoo archive |
| `FERRODAY_CAGE_INSTALL_NETWORK_TEST` | `fcage`'s `install::live` tests, against npm's registry, PyPI and crates.io |

The first three are the proofs that a produced root is one the distribution's own
files and tools agree with:

- Debian: `apt` and `dpkg`.
- Alpine: `apk audit` and `busybox`.
- Gentoo: the release files, and portage's own tooling in the extracted stage3.

The install tests run each profile's two launches with the host's own package
managers, and skip one the host lacks. They look for npm, pnpm, Yarn, Bun, pip,
uv and cargo. pnpm has to be version 12 or later. The tests use pnpm and Yarn as
`npm install -g` installs them, from the packages `pnpm`, `@yarnpkg/cli-dist`
and, for Yarn 1, `yarn`. The tests hold a fetch to asking for
exactly the servers its profile admits, so a registry that moves to another name
fails them.

Run them all before a release, the first three after any change to a provisioner,
and the install tests after a change to an install profile. The live
bootstraps are happy paths by design. The failure paths run always, without the
network: in the unit tests beside the code, and in each suite's tests over an
archive the test writes itself, such as the Debian suite's `refusal` module.

`FERRODAY_CAGE_REQUIRE_NETWORK_TEST` turns *not* opting in into a failure. That
keeps a release check that meant to exercise them from coming back green having
run nothing. Every suite also skips when the host cannot build a sandbox at all,
because a missing user namespace is not a repository failure. That skip is
`FERRODAY_CAGE_REQUIRE_USERNS`'s to assert on, as it is everywhere else.

That is narrower than "reaches no network", and deliberately so. Every suite that
builds a sandbox needs a root filesystem to build it in. That is a pinned Alpine
minirootfs, which the first run fetches from a mirror and caches under `target/`.
A cold cache therefore reaches the network whatever is opted into, and a warm one
reaches nothing. `FERRODAY_CAGE_FIXTURE_DIR` points the cache somewhere already
populated, for a build with no network at all.

### Scratch directories

A test that needs a real filesystem tree does not compose a path under the
system temporary directory by hand. It takes one from a shape that removes its
tree when it drops, or reuses one fixed name. Either way a run adds no tree to
what earlier runs left. Four shapes cover every test:

- **A unit test** inside `crates/ferroday-cage/src` uses
  `ferroday_cage_testkit::scratch::Scratch`. It creates a directory with an
  unpredictable name in the system temporary directory, dereferences to its
  `Path`, and removes the tree when it drops.
- **An integration test** uses `common::scratch_dir(name)`. It returns the path
  of an empty directory named for the test, in the fixture cache, and holds no
  guard. The tree outlives the test, and the next run of that test empties it
  before use.
- **A tree of subordinate-owned entries** comes from `common::ranged_scratch`
  instead, as `tests/export/main.rs` and the removal test in `tests/identity.rs`
  do. Such a tree resists removal by the calling user, `scratch_dir`'s emptying
  included. So it lives in the system temporary directory, under an
  unpredictable name. Its guard removes it through `provision::Remove` under the
  subordinate map when it drops.
- **A network suite's downloads** are not a scratch tree at all. They are kept
  on purpose, so that a second run does not fetch half a gigabyte again.
  `common::download_cache` names one fixed directory per suite. A `cargo clean`
  costing that much to undo is a reason not to run the network suites.

The fixture cache is `test-fixtures` under `target`, which `cargo clean`
clears. It holds the root filesystem fixture and every `scratch_dir` tree.
`FERRODAY_CAGE_FIXTURE_DIR` moves the fixture cache and the download caches
together. Without it, the download caches sit in the system temporary
directory. `ranged_scratch` uses the system temporary directory either way.

A test binary run again under a `Restriction`, or as a sandbox's command, does
not inherit the variable. Both build the command's environment from scratch. A
probe there that uses the fixture cache is given it, as
`.env(common::FIXTURE_DIR, common::cache_dir())`, so it finds the fixture its
parent provisioned. Without it the probe provisions a second fixture under
`target`. A CI cache that saves `target` keeps that one without its files.

The library's `tests/common/mod.rs` and `fcage`'s `tests/fcage/common.rs` are
mostly re-exports of `ferroday-cage-testkit`, a workspace member that is never
published. It holds the root filesystem fixture, the scratch directories, and
the skip rule. It also holds the tar, `ar` and `.deb` builders, the
pseudoterminal harness, and the process helpers. The suites and the library's
unit tests share them rather than keeping a copy each.

The testkit enables none of the library's features. Cargo resolves a
dev-dependency's features once for all of a package's tests and examples. A
testkit feature that reached the library would turn it on in every test build.
Where a fixture needs a library feature, the suite's `common` module supplies
that part under its own `#[cfg(feature)]`. Provisioning the fixture root takes
`tarball`, and naming a fixture repository's `file://` URL takes a provisioner
feature. That is what keeps the `features` job's featureless and powerset checks
building exactly the combination they name.

The library's unit tests use the testkit too, with one limit. A test double that
implements one of the library's traits, or a helper that takes or returns one
of its types, cannot come from the testkit for them. `cargo test --lib` builds
the library again, as a test, while the testkit links its ordinary build, so
the testkit's `ferroday_cage::provision::Fetch` is not the
`crate::provision::Fetch` a unit test hands a provisioner. Such a helper lives
in the library under `#[cfg(test)]`, beside the trait or type it serves, as the
stand-in transports in `provision::fetch` do. A double the integration suites
need as well is defined once, as a macro in the testkit that the testkit expands
over `ferroday_cage` and the library over `crate`, as `scripted_delegate!` is,
so the two cannot drift apart. A helper that deals only in paths,
bytes, processes or text is the same on both sides, and belongs in the testkit.
The integration suites link the same build of the library the testkit does, so
the limit does not reach them.

### The launch benchmark

`crates/ferroday-cage/benches/launch.rs` measures what a launch of `/bin/true`
costs: by default, with parts of the configuration left out, and with a hundred
files hidden beneath a bind:

```sh
cargo bench -p ferroday-cage --features tarball --bench launch
```

It takes a few seconds and prints each case's median in microseconds. The
figures depend on the host, so compare two versions on the same one, in the same
sitting. Run it before a release, and on a change to the launch, against the
version before.

It fails only where a default launch's median is past 20 ms, about ten times
what one takes on an ordinary developer machine. CI runs it for that alone,
since a hosted runner is too noisy to hold to anything closer.

### Feature-gating a test

Every command above selects all features. None of them catches a test that uses
an API the feature selection it runs under does not provide. A new integration
test declares what it needs, one of two ways:

- **A whole binary needing a feature** gets a `[[test]]` entry in
  `crates/ferroday-cage/Cargo.toml` with `required-features`. Cargo then skips
  the target where the features are absent.
- **A binary that is only partly feature-dependent** stays out of that list and
  carries `#[cfg(feature = "...")]` on the imports, helpers, and tests that
  need one. `tests/debug_rendering.rs` is the worked example. What it asserts
  about a publication and a removal is part of a featureless build's public
  API. Gating the whole binary would stop covering it.

The `features` job checks both, so a leak surfaces there rather than in a
consumer's build.

## Before opening a pull request

CI runs all of these, and running them locally first is faster than a round trip.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
# with RUSTDOCFLAGS='-D warnings'
cargo doc --workspace --all-features --no-deps --document-private-items
```

CI also holds a change to the records and guards below, each of which matters
only where the change touches what it covers:

- **The API snapshot.** `crates/ferroday-cage/public-api.txt` is committed, so
  any change to the public surface arrives as a reviewable diff. Regenerate it
  with the command in the `api` job of `.github/workflows/ci.yml`, including
  the nightly that job pins, and commit the result. The pin matters. The
  snapshot is rustdoc's JSON rendering, which differs between nightlies, so an
  unpinned regeneration produces a diff that is not an API change. The job
  pins the `cargo-public-api` version too, for the same reason.

  That command needs `cargo-public-api`, whose own build links libcurl and so
  wants `libssl-dev` and `pkg-config` on the machine installing it. The library
  itself needs neither, and nothing in its dependency graph links a C library.
- **Auto traits.** `crates/ferroday-cage/tests/auto_traits.rs` pins `Send` and
  `Sync` for every public type, including the ones that deliberately have
  neither. Losing an auto trait is a breaking change. Where a change withdraws
  one, the assertion and its recorded reason both need updating. A new public
  type needs one or the other: `tests/stability.rs` reads the API snapshot
  above and fails on a type the file neither asserts nor records.

- **Command-line parity.** `tools/check-parity.py` records every public builder
  setting against the flag that reaches it, or the reason it has none, and
  fails on any difference. `fcage`'s own tests read its `FLAGS` table, so a
  library setting the table never learned is absent from both sides of any
  comparison they make. `tools/parity.toml` is the other side. It reads the
  API snapshot above, so regenerate that first when the public surface moves.
  It also reads which option each flag's entry fills, where one of the table's
  macros says so, and fails on one that fills another flag's.

- **What `fcage` answers.** `crates/ferroday-cage-cli/src/args/flags-by-mode.txt`
  records what the parser answers for each flag under each mode: accepted, or
  refused and in what words, with the flag after what selects the mode, before
  it, and misspelled. A new flag, a change to what a mode takes, or a reworded
  refusal arrives as a diff of it.
  `FERRODAY_CAGE_BLESS=1 cargo test -p ferroday-cage-cli every_flag_is_answered`
  rewrites it; read the diff before committing it.

- **What the shipped profiles compose to.**
  `crates/ferroday-cage/tests/fixtures/composed-profiles/` holds, for each example
  profile that extends another, what `fcage --print-profile` prints of it. A change
  to a preset arrives as a diff of each profile it changes.
  `FERRODAY_CAGE_BLESS=1 cargo test -p ferroday-cage-cli --test fcage
  each_shipped_profile` rewrites them. Read the diff before committing it.

- **What a Debian bootstrap does.** `crates/ferroday-cage/tests/fixtures/debian-runs/`
  records a whole-root bootstrap and the layers staged over it, run against a
  hermetic archive whose `dpkg` is a stand-in: what the observer is told, each
  dpkg wave's arguments and what it finds set up around it, and the tree each
  call leaves, under the single-identity map (`single.txt`) and a range map
  (`ranged.txt`). A change to a step around the waves arrives as a diff of
  them. `FERRODAY_CAGE_BLESS=1 cargo test -p ferroday-cage --all-features --test
  debian_runs` rewrites them; read the diff before committing it.

- **The provisioning seam.** The three layers and the archive machinery only
  they use are the userland side of `provision`. It could one day be a crate of
  its own, and `tools/check-seam.py` keeps that decision cheap. It records each
  item that side reaches that is not public API, and the code elsewhere that
  names it. It records each `cfg` predicate elsewhere that names a userland
  feature too. Any difference fails, in code or in tests.

  A new entry goes in `tools/seam.toml` with what it would cost, and one that
  goes away leaves in the same change. There are three costs. A `share` entry is
  part of an operation both sides use, which the entry names. A `copy` is a
  small unit each side would hold, and a `test` is a test's helper. A reach that
  is none of them goes through the public API instead.

  Code that moves keeps its entries: `--rekey OLD=NEW`, naming a file or a
  module path, rewrites the record to follow the move, and
  `tools/check-idioms.py` takes the same option for its own record.

  The check refuses a layer naming another in code, by a path or by a glob
  import, since the three formats are deliberately not shared. It refuses a glob
  import across the seam in either direction too, since a reach through one
  would go unseen.

  The archive machinery knows no layer, and the check refuses one it names by a
  path, by a type or in prose, and any gate on a userland feature there. So a
  provisioner of another kind could be written against it as it stands. State
  the need of a format or a tool, which may be named, rather than a layer's.
  What a build with only some of the layers leaves unused is allowed once, on
  `provision`. The [stability
  chapter](https://gregordinary.github.io/ferroday-cage/stability.html) records
  how the userlands version with the library.

- **The shared interface.** `crates/ferroday-cage/shared-api.txt` holds the
  signatures of the `share` entries, one line for each item and member. A change
  to one arrives as a diff, as a public one does. Regenerate it with the
  commands in the `api` job of `.github/workflows/ci.yml` and commit the result.
  An added line is growth. A line that changes or goes away would break a crate
  built on the interface.

  `tools/shared-api.py` renders it, and holds it to a shape the next need can be
  added to. An option is a builder method, with today's behavior as its default,
  rather than a parameter. An enum, and a struct whose fields a userland reads,
  is `#[non_exhaustive]`. A signature names the standard library's types, the
  public API's and the interface's own, never another crate's: the exceptions are
  recorded in `tools/seam.toml` as `foreign`. A member only the rest of the crate
  uses is private where it can be, and recorded there as `kept` where it cannot.

- **The shared vocabulary.** `tools/check-vocabulary.py` holds every name an
  answer of [the shared vocabulary](#the-shared-vocabulary) writes as code to
  the crates' source, so a move or a rename that leaves a row behind fails.
  Name the item where it is now. A name that is not the workspace's, the
  kernel's or a dependency's written without its crate, is recorded in
  `tools/vocabulary.toml` with whose it is.

A reader of input the library does not trust lands with a fuzz target in
`fuzz/`. What a sandbox sends the network stack is such input, and so is an
archive or an index a provisioner reads before anything verifies it. A target
reaches its reader through the `fuzzing` module, which exists only where
cargo-fuzz builds with `--cfg fuzzing`, and in the library's own test build. A
unit test there runs every target over the files under `tests/fixtures`, so an
oracle's assertions are compiled and checked with the rest of the suite, and it
fails where `fuzz/Cargo.toml` declares a target it does not run.

CI builds every target on each push and fuzzes none. The `Fuzzing` workflow runs
each target the manifest declares for fifteen minutes, weekly and by hand, and
prints a failing input in its log. A target starts from the fixtures the
manifest's `[package.metadata.seeds]` names for it. The harness is a workspace
with a lockfile of its own. A unit test holds the versions it builds the library
over to the workspace's, so a dependency moves in both lockfiles.

Run a target for a while after changing the reader it drives, on the nightly
`.github/actions/rust` pins:

```sh
cd fuzz
cargo +nightly-2026-07-09 fuzz run dns_query -- -max_total_time=300
```

One gate deliberately does not run here. `tools/check-keyrings.py` compares each
vendored trust anchor against what its distribution publishes today, and it
reaches the network to do it. The anchors are Debian's archive keyring, Alpine's
and postmarketOS's signing keys, and Gentoo's service keys.

It runs weekly on a schedule of its own and by hand, never on a pull request.
Keyring drift moves on a scale of months, and four archive fetches on every push
would make the always-run checks non-hermetic for nothing. Run it before a
release, and after refreshing a vendored keyring, to confirm the new bytes are
the published ones.

A doc comment on shared code can link a feature-gated item, and the `cargo doc`
above does not catch that. The link resolves under `--all-features` and under
nothing else. The `features` job documents the whole powerset for that reason,
and `cargo hack doc -p ferroday-cage --feature-powerset --depth 2 --no-deps
--no-dev-deps` reproduces it. Where a sentence genuinely names items from two
features, write it once per combination with `cfg_attr(..., doc = "...")`.
`provision::BuildLayer` is the worked example.

If you touch the guide, build it with `mdbook build docs`. That renders it and
does not compile it. The guide's Rust blocks are doctests of the library,
included by `crates/ferroday-cage/src/guide.rs` and compiled by the `cargo test`
above. A block that no longer builds fails there. A new chapter is added to that
module as well as to `docs/src/SUMMARY.md`. A test beside it holds the list to
what the guide publishes.

The guide's two Python listings are in `docs/src/driving-fcage-from-a-program.md`:
a program that answers a run's requests, and the session client. `fcage`'s ask
and session tests run each as the chapter prints it, so a change to a listing or
to the protocol fails there. They need a `python3` of 3.9 or later on the host.

## Releasing

1. Settle `CHANGELOG.md`. The release's section carries its entries, and its
   heading carries the date. A fresh `Unreleased` section sits above it, with
   the comparison links updated at the foot of the file.

   An entry says what changed, in a paragraph. Why it changed that way belongs
   in the doc comment of the thing it explains, or in the guide chapter that
   covers it. That is where it stays true, and where a reader looking for it
   will be. A changelog entry carrying the reasoning as well makes it three
   places to keep right. It also turns the file a consumer reads to decide
   whether to upgrade into a design record. A **Security** entry and a
   **Breaking.** one get the room to say what a consumer must act on, and
   nothing else needs more.
2. Check Alpine's newest stable release, which `NEWEST_RELEASE` in
   `provision/alpine/release.rs` names. If Alpine has published a newer one,
   raise it, and update the tests beside it and the release that
   `docs/src/alpine.md` gives.
3. Bump the version. The library and `fcage` version independently, so bump
   only what changed.
4. Tag the release and publish, **library first**:

   ```sh
   cargo publish -p ferroday-cage
   cargo publish -p ferroday-cage-cli
   ```

   `ferroday-cage-cli` depends on the library by version as well as by path, so
   it cannot even be packaged until that version is on crates.io. A
   workspace-wide publish fails with `no matching package named
   ferroday-cage`. Allow a moment between the two for the index to catch up.
5. Confirm the guide published. The `pages` job runs on a push to `main`. The
   site it serves is what `homepage` in `Cargo.toml` names, and what every
   documentation link in `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, and
   `CHANGELOG.md` points at. Publishing requires the repository's Pages source
   to be set to "GitHub Actions".

A published version is immutable. The keywords, description, and README shown on
the registry are recorded at publish time. Correcting any of them takes a new
version, even when no code changes. That metadata is applied by every publish
rather than by the newest version alone. Releasing a patch on an older line
therefore replaces the crate page with that line's metadata.

## Code conventions

- **Documentation is part of the change.** Public items carry rustdoc, and
  internal items carry it wherever the behavior is not obvious. Comments
  explain *why*, not *what*.
- **`unsafe` is confined** to three modules of shipped code, all in the
  library. They are the launch mechanism, the network stack's tap layer, and
  the terminal relay's signals. The relay's signals block the relayed set and
  open the descriptor those signals arrive on, and a provisioning run's
  `Interrupt` blocks `SIGINT` there the same way. `fcage` has none.

  The only other `unsafe` is in test code that drives the kernel directly. Nine
  suites hold it: `tests/keyring.rs`, `tests/relay.rs`,
  `tests/network_filter.rs`, `tests/mount_filter.rs`,
  `tests/noexec_writable.rs`, `tests/process.rs`, `tests/cgroup.rs`,
  `tests/kvm.rs` and `tests/explain.rs`. So do the two tests in `tests/hardening.rs` that run under a
  seccomp filter of their own. The testkit holds it in its pseudoterminal
  harness and in its closing of a probe's standard descriptors.
- **Every `unsafe` block states its invariant.** Every crate in the workspace
  denies `unsafe` by default. Each block that needs it carries a `SAFETY:`
  comment stating the invariant it relies on, which
  `clippy::undocumented_unsafe_blocks` enforces.
  Every consumer of the *library* is safe Rust, and nothing in its public API
  requires a caller to write `unsafe`.
- **Code that runs after a fork must not allocate, lock, panic, or call
  libc.** It runs in a process copied from a possibly multithreaded caller,
  between the fork and the `execve` or exit that ends it. Everything it needs
  is marshaled by the caller beforehand. The `mechanism::postfork`
  documentation states the full rule. That subtree, and the network namespace
  helper's configuration beside it, deny the lints that catch its common
  breaches, so code that runs after a fork goes under one of the two.
- **Errors are typed and name their subject.** A failure reports what failed and
  what it was operating on, rather than an opaque errno: the mount, the resource
  limit, the command path. An OS failure is carried as an `io::Error` and
  returned from `source()`, never as a raw `errno: i32`. Where a failure
  genuinely carried no OS error, that is an `Option<io::Error>` rather than a
  zero. Constructors take their arguments in one order, operation then locator
  then cause. Each error type has one of them, plus an `at(op, locator)` form
  for the `map_err` sites.

  A message does not repeat its cause. An error whose `source()` returns one
  says what failed and on what, and leaves the cause to `source()`. A variant
  wrapping another error is a layer like any other, with a message of its own.
  A renderer that walks the chain then prints each layer once. The workspace
  prints an error through `ErrorChain`, and the tests in `failure` hold every
  error type to the rule.
- **A new capability arrives additively** where it can: a new builder method,
  a new enum variant behind `#[non_exhaustive]`, a new accessor on an existing
  request type. See the [stability
  chapter](https://gregordinary.github.io/ferroday-cage/stability.html) for the
  promises this keeps and how they are enforced.
- **A module with children is a file beside their directory.** `foo.rs` is the
  module and `foo/` holds its children, Rust's default form since the 2018
  edition, so a file that gains a child, such as a `tests.rs`, keeps its name.
  `tests/common/mod.rs` and `examples/common/mod.rs` keep the older form,
  because Cargo would take `tests/common.rs` and `examples/common.rs` as a test
  and an example of their own.
- **Unit tests go at the end of the file they test**, in a `#[cfg(test)]`
  module, usually `mod tests`. A test module of about a thousand lines or more
  is a file of its own named for it, such as `foo/tests.rs`, declared where the
  inline module would stand, so the file it tests reads as its code. The module
  keeps its path, and its tests their names.
- **`fcage`'s integration tests are one test binary**,
  `crates/ferroday-cage-cli/tests/fcage/main.rs`, with a module for each
  concern. A new suite of them is a module there rather than a file of `tests/`,
  which Cargo would build and link as a binary of its own. The library's suites
  are a binary each, since several need a feature, a host facility or a runner
  of their own.
- **Visibility names the narrowest audience that compiles.** A private item
  belongs to its module and that module's children, `pub(super)` reaches the
  parent's subtree where that is narrower than the crate, `pub(in crate::path)`
  reaches the subtree of an ancestor further out than the parent, `pub(crate)`
  reaches the crate, and `pub` other crates. An item of
  `mechanism::postfork::child`'s children that the rest of `mechanism` uses is
  `pub(in crate::mechanism)`, for example. In a child of the crate root the parent's subtree is the crate,
  so an item its siblings use is `pub(crate)`. A visibility states who may
  depend on an item, wherever its file sits, so one wider than its uses claims
  a dependency nothing has.
- **A module's re-exports are its interface.** Its children are private, and
  an item the rest of the crate uses is `pub(crate)` in its child and named
  again in the parent, as `pub(crate) use child::Item;`. Callers outside reach
  it as `parent::Item`, so an item moving between the module's files changes
  none of them. A re-export nothing uses draws `unused_imports`, and its item
  then narrows. Within the module, a child names its siblings through
  `super::`. A child is visible itself only where callers qualify with its
  name, as `mechanism::frame` is. A module's private imports are its own: a
  private `use` is visible to every module below it, so a path through one,
  `super::Name`, or `crate::Name` through the crate root's, would compile and
  bypass the module that owns the item. Only a test module's `use super::*`
  reaches them, on purpose.
- **One name for one thing.** A concept the workspace already has an answer for
  is reached through that answer rather than answered again. The table under
  [The shared vocabulary](#the-shared-vocabulary) is the list of them. Where a
  second answer is warranted, it says so and says why, in the doc comment of
  the thing that is the second answer. The post-fork path checks in
  `mechanism`, which cannot allocate, are the worked example. A second answer
  that says nothing is how the vocabulary comes apart, so an unexplained one is
  a review comment.
- **A shared helper is swept for on arrival.** When a change produces one, the
  change also moves the callers that could have used it, not only the ones it
  was about. The alternative is an abstraction two callers out of five use,
  which is worse than none. A reader learns the mechanism and then finds it
  does not transfer.
- **Profile keys come from `rename_all`.** A serde container carries
  `rename_all = "kebab-case"` and its fields carry no `rename`. The two
  exceptions state themselves, and both are a plural Rust field naming a
  singular TOML table. A test pins every key the format can carry, which is what
  catches a rename, whichever end of it moved.
- **No emoji** in code, comments, documentation, or commit messages.

### The shared vocabulary

Each row is a question the workspace answers once. Before writing something that
answers one of them, reach for the answer. Before adding a row, check that the
question is not already here under different words.

The rows are in sections by subject, with `fcage`'s own and the tests' last. The
sections are an aid to reading and no boundary: a question can belong to two
subjects, so search all of them before concluding that a question is not asked.

#### Paths and held directories

| The question | The answer |
| --- | --- |
| What can a configured absolute path contain? | `path::absolute_components` |
| What can a path naming something inside a tree contain? | `path::tree_components` |
| What can one path component contain? | `path::is_ordinary_component` |
| What directory is a path's final component named in, as a path an `open` takes? | `path::parent_of` |
| Read bytes as the path they spell | `path::from_bytes`, and `mechanism::frozen_path` for a path the plan froze |
| Resolve a path the kernel keeps inside a tree, retrying a raced walk | `mechanism::resolve::openat2` |
| Open the top of a tree by the path the caller named | `provision::containment::open_top`, which follows its links, as the caller's own; `containment::hold_top` where nothing of it is read |
| Open a directory inside a tree being provisioned | `provision::containment::open_dir`, or `containment::open_dir_path` after a fork |
| Open the directory one name of a held directory holds, never through a link | `provision::containment::open_child_dir`, after a fork as well, and `containment::open_child_dir_on_mount` for a walk that removes what it reaches, which refuses a mount point |
| List the entries of a held directory, `.` and `..` left out | `provision::containment::dir_entries`, which reads through a descriptor of its own; `provision::walk::read_names` for a walk's names, its failure a `ProvisionError`. After a fork, `rustix::fs::RawDir` with a buffer of the caller's |
| Read a symbolic link's target into a buffer, telling whether all of it fit | `provision::containment::read_link`, after a fork as well, into a buffer of `mechanism::bounds::LINK_BUF`; each caller refuses a target that fills it |
| Rename an entry where nothing holds the new name | `provision::containment::rename_noreplace`, after a fork as well, which looks the name up first where a filesystem refuses `RENAME_NOREPLACE` |
| Name an entry as a path, for a call that takes only a path | `provision::containment::held_path` for the entry a descriptor holds, its `/proc/self/fd` entry; `provision::walk::by_path` for an entry of a held directory, that directory's entry followed by the name |
| Which mount is an entry of a held directory reached through? | `provision::changes::apply::Seen`, by which an apply holds every entry it changes to the target's own. After a fork, `mechanism::postfork::child::profile` asks of the descriptors it holds, `Identity` and `directory_above` |
| Go through a path a name at a time in a walk that resolves its links itself | `provision::containment::Follow`, for the empty names, `.`, `..`, a link's target spliced in and the bound on how many are followed. After a fork, where nothing can be allocated, `mechanism::postfork::child::reach` keeps its own |
| By what names does a tree hold a directory, with no link among them? | `provision::containment::real_path`, for a directory that is opened again once its links may have moved, by `containment::open_unlinked`, and `containment::walk_real` for a walk that must change a directory before it can go through it |
| Is one directory another, or beneath it, however either is named? | `provision::containment::lies_within`, by device and inode up through `..`, which holds a copy, an export and a layered build's upper apart from the tree each reads. `spec::overlay::check_layers_disjoint` holds an overlay's layers apart by path, since its upper and work directory do not exist yet when it asks, and `fcage`'s `launch::lies_beneath` asks by name of a bind source and the paths a provisioning run has yet to make |
| Open the directory a change set's path names, however deep | `provision::changes::entry::resolve`, in as few walks of `containment::open_dir_path` as `PATH_MAX` allows, since such a path can be longer than `PATH_MAX`, which one walk refuses. `entry::open_dir` opens the last directory for an access of the caller's. `entry::Cursor` resolves a run of paths in order, each from where the one before left off, where no mount made meanwhile matters: an apply's check and what it reads of the upper |
| Walk a tree deeper than the descriptor limit, holding one level at a time | `provision::changes::entry::climb`, back up by `..` to the directory the walk left, held to it by device and inode, as the change sets' reader, fork and apply walk. A removal never climbs. `mechanism::delete_tree` renames a deeper directory up into its start instead, since a removal must finish where a writer moves a directory it is in, and a reader can fail there |
| Create the missing directories of a chain inside a tree | `provision::containment::create_dirs` |
| Create a file in a tree where nothing holds the name, its owner's alone until it is given its mode | `provision::containment::create_file`, under `containment::replacing` where what holds the name goes first |
| Move an entry's modification time and leave its access time | `provision::containment::modified_at` |
| Create the missing directories on the host above a tree a sandbox writes, owner-only | `provision::staging::create_private_dirs`, at `provision::PRIVATE_DIR_MODE`, which a launch's overlay layers take a level at a time |
| Replace whatever holds a name in a tree with a new entry, an empty directory included | `provision::containment::replacing`, over `containment::remove_at`, and `containment::link_replacing` for a hard link, to which a name already holding its target is done |
| Open the regular file a walk just inspected, refusing whatever took its name | `provision::containment::open_typed_file` |
| Do something to an entry as its owner, where its mode denies its owner that | `provision::containment::as_owner`, where `containment::is_restorable` says the kernel gives the mode back whole |
| Set the mode of an entry that opens for nothing a mode is set through, a directory that denies its owner read or a socket | `provision::containment::chmod_held`, through a descriptor that holds the entry without opening it |
| What does the caller's umask withhold from a mode, asked without setting it? | `provision::changes::apply::withheld`, from the mode the kernel gives a file made in a directory of the call's own |
| Open a named pipe just created, to set its metadata through a descriptor, or set the mode of a socket just created | `provision::containment::open_created_fifo`, `containment::chmod_created_socket` |

#### Files, staging and locking

| The question | The answer |
| --- | --- |
| Copy a file's bytes into another, its holes kept | `provision::data::copy_data`, where the two are files; `mechanism::frame::stream_exact` where a stream lies between them |
| Read or write a host-side file in a tree that is not fully trusted | `provision::rooted::Rooted` |
| What occupies a name in such a tree, without following it? | `Rooted::stat`, as a `Status` |
| Is this still the entry that was laid down, whatever has happened to its name? | `EntryId`, from `Status::id` |
| Does a file still hold what was read of it, asked without reading it again? | `provision::status::FileVersion`, its device, inode, size and change time, as `accounts::version` asks of a root's accounts and `cache::Checked` of an entry the run checked in a cache of its own |
| Read a file in such a tree, bounded, with absence as an answer | `Rooted::read`, `Rooted::read_if_present`, and `Rooted::read_text`, `Rooted::read_text_if_present` for a file read as text |
| Remove or empty a file in such a tree only where what holds the name is approved | `Rooted::remove_if`, `Rooted::truncate_if`, judged by `Status::is_file_with_content` or `Status::is_whiteout` |
| Rewrite a file in place, keeping the owner and mode a script gave it | `Rooted::overwrite` |
| Lay a host tree into a root | `provision::CopyIn`, or `extract::overlay::TreeOverlay` between configure waves. An overlay's upper into a new upper, its records kept, is `provision::ChangeSet::fork` |
| Walk a host tree to lay it into a root, one directory at a time | `provision::walk::descend`, with what each entry is laid by as its `Lay`, for a `CopyIn` and the pre-configure overlay both |
| Stage a layer into an overlay upper, removing the upper on failure only where this call created it | `provision::layer::Increment::stage`, over `layer::Staging` |
| Open a tree to lay a run's packages down in, over a layered build's base or on its own | `provision::layer::Laying` |
| Stop a run at a boundary where its observer has asked for that | the `stop_if_cancelled` that `layer_observer!` declares in each layer |
| Create the top directory of a tree the library builds on the host, holding no list a default above it would give, or say what holds its name | `provision::staging::create_tree_top`, which a publication's staging tree, a layered build's upper and a launch's overlay layers are all made by, and whose `Occupant` says whether a directory already there is one to adopt |
| Remove a tree a sandbox wrote, however deep | `provision::remove_tree`, which `provision::Remove` reaches from outside the crate, over the walk in `mechanism::delete_tree` |
| Take a lock file | `provision::staging::lock_exclusive`, or `provision::staging::lock_exclusive_unless` where the wait for it can be called off. The CLI's `session::Place` locks the directory it binds a socket in instead, which leaves no file there, and the `agent-tools` example's `Placeholder` takes a shared lock on the directory it holds a name by |
| What hidden name does a directory kept beside a path take? | `path::hidden_sibling_name`, `.<name>.<role>`: a publication's `provision::staging::staging_path`, a removal's `staging::removing_path`, and an overlay's `mechanism::overlay_work_name` |
| Write a file beside its destination and publish it by rename | `provision::Staged`, or `provision::durable::write_atomically` for bytes in hand |
| Hold what an untrusted producer writes to a ceiling | `provision::LimitedWriter` |
| Keep what a command writes within a bound, without failing it for writing more | `observer::Capped`, which keeps each stream's beginning and end as an `Excerpt`, where `LimitedWriter` refuses a producer past its ceiling |
| Read a small file of the host's: whole, or held to a bound? | Whole, where the kernel or root writes it: `std::fs::read`, or `host::mount_table` for the mount table. Held to a bound and refused past it, never cut, where a caller, a mirror or a sandbox can shape it: `Rooted::read` in a tree, and `provision::read_within` for any other reader |
| Read a reader to its end, held to a bound and refused past it rather than cut | `provision::read_within`, which leaves the refusal's words to its caller |
| Fill a buffer from a reader, short only at the end of its input | `provision::compress::read_fully` |

#### Overlays, change sets and extended attributes

| The question | The answer |
| --- | --- |
| Write into an overlay upper where the mounted overlay would place it | `provision::overlay::copy_up`, which the extractor and `Rooted::over` take over a base |
| Is this entry an overlay whiteout, or this directory opaque? | `provision::overlay::is_whiteout`, `overlay::is_opaque`, and `overlay::child_is_opaque` where the caller may not be able to read the directory |
| What does an overlay's merged view show at a path, and which layer holds it? | `provision::overlay::merged_lookup`, with `AncestorLink` saying what a symbolic link at an ancestor does, and `Rooted::read_merged` for the file it shows, and `overlay::merged_resolve` for where a path leads through links that several layers hold. The change-set reader answers it for one name in the directories its walk holds, `changes::read::lookup` and `read::descend`, since it follows no link at any component |
| What did a run write through an overlay, against what its lowers held? | `provision::ChangeSet::read` |
| Write a change set into a tree, refusing what the tree changed meanwhile and what a tool would act on | `provision::Apply`, from `ChangeSet::apply`, with `provision::Protected::defaults` the paths it refuses |
| Is this directory one git takes for a git directory, would changes make it one, and what else of a tree does git read as a repository's own: where a `.git` leads, what its configuration includes, its hooks directory, and what a link at any of them leads to? | `provision::changes::git::is_git_directory`, `git::completed`, and `Git::directory`, which reads a repository's configuration as git does for the settings that name a path. `Git::user` reads the caller's own the same way, where the target holds it |
| Where does a path of an apply's target lead through the target's own symbolic links, and what do the links inside a directory lead to? | `provision::changes::places::Places::place`, which records each link on the way, and `Places::links_within`. `protect::through_target` asks it of every protected path, and `git` of each path a repository or the caller's own configuration names |
| Is this extended attribute the host's rather than the tree's? | `provision::containment::host_assigned_xattr` |
| Give an entry extended attributes, or ask it for one | `provision::xattr::set_all`, which stops at the first that is refused, `xattr::set` where a refusal is one attribute's, and `xattr::read` |
| Read an entry's extended attributes, or restate an access control list or a file capability for the other side of an identity map | `provision::xattr::read_all`, told which names the caller keeps so that no other's value is read, and `xattr::read_followed` for a list of a directory the caller can search but not read, through its `/proc` path. `file_acl::Acl::map_ids_partial` leaves out an entry the map cannot name (`xattr::narrowed`, a mode, where no list can be given at all), and `xattr::capability_mapped` restates a file capability |
| Is this `security.capability` value one the kernel stores, and what are its effective flag, permitted set and root? | `file_capability::FileCapability::decode`, and `file_capability::NAME` for the attribute's name |
| Does this extended attribute hold an access control list, and take one off an entry that inherited it | `provision::xattr::is_list`, `xattr::remove_list` |
| Is this attribute value an access control list the kernel stores and libacl passes, and what is wrong with it if not? Read or write one as the text a `SCHILY.acl.*` record holds | `file_acl::xattr::decode`, its `DecodeError`, and `xattr::encode`; `file_acl::text::parse`, `Parsed::resolve_partial` for a name the root has no account for, and `text::write` |
| Which list does an archive entry's records give it, in the root's own ids and names? | `provision::extract::lists::ListRecords::of`, which reads ferrotape's `AclRecords` as the entry is read, and `lists::ListIds::stated` for the accounts a text names, as the list is applied |

#### Bytes, text and numbers

| The question | The answer |
| --- | --- |
| Spell bytes in base64, or read base64 back | `provision::alpine::base64::encode`, `base64::decode`. `fcage`'s event stream and its JSON listings, a crate apart, spell bytes with `events::base64`, and a session's requests are read back with `events::unbase64`, an encoder and a decoder of its own |
| Is this text a run of digits, and what number does it spell, without the leading `+` Rust's parsers take? How do two runs of digits compare? | `number::is_digits`, `number::digits`, `number::digits_in` for a hexadecimal one, as HTTP's framing and the kernel's network tables hold. Portage's versions, the one format here that orders runs of any length, compare them in `provision::gentoo::version`. `fcage` reads a number on its command line by the same rule through `args::values::number`, and `args::values::number_in` for one in another base, a second answer it keeps because the library's module is not part of its interface. Portage's merge counters, in a Gentoo root's `COUNTER` files and its counter file, are read as portage's `int()` reads them, sign included, where they are read |
| Spell bytes as lowercase hex, or read lowercase hex back | `provision::digest::hex`, `digest::unhex`; a percent escape, which either case spells, is `fetch::percent_decode`'s to read |
| Read a field-and-stanza document one stanza at a time, in place, or carry a stanza on whole, or write a plan document and read its header, its required, number, digest and list fields, and the stanzas its packages name by number | `provision::document::parse`, `Stanza::get`, `Stanza::get_each`, `Stanza::text`, `document::header`, `Stanza::required`, `Stanza::number`, `Stanza::required_number`, `Stanza::required_digest`, `document::list`, `document::Numbered`; a refusal is a `document::Refused` |
| Can a value read now be written into a plan document later, on one line, and read back as itself? | `provision::document::unwritable`, the rule the plan writer holds a field it composes to, and `document::on_one_line` for a value whose words are its meaning, a date or a description, which writes any spacing between them as one space |
| Which compression does a stream begin with, and what does it decode to? | `provision::compress::decoder`, or `compress::Codec::of` for a document already in memory, and `compress::lzma` for a stream its container names as LZMA, which carries no magic |
| Decompress a document held in memory, bounded, telling a stream the decoder refuses from one that decodes past the bound | `provision::compress::inflate`, or `inflate_text` for a package index, read past a byte that is not UTF-8. `Inflate::refusal` words either refusal |
| Read an xz file a block at a time, each block's end found without decoding it | `provision::compress::xz::XzReader`, which `compress::decoder` reads every xz stream through. It holds what lies between blocks to the rules `lzma-rust2`'s reader holds a whole file to, and how much of the file decodes to nothing by what its chunk headers say. `xz::exercise` holds it, `lzma-rust2`'s reader and the decoding on other threads to one answer |
| Decode an xz file's blocks on other threads, within a memory budget, to the stream one thread gives | `provision::compress::opening`, which reads how a stream opens and answers a `compress::Plan` where it is an xz file of several blocks and `Plan::on_this_host` finds the processors and the memory for one, and `compress::decode_apart`, which decodes by it. `compress::Reads` is what the calling thread is asked and told of the source's reads, whichever thread makes them. `compress::Reread` puts what the look at the opening read back in front of the rest |
| Compute the CRC-32 that gzip and xz both carry | `provision::compress::gzip::Crc32` |
| Decode one gzip member, leaving its source on the byte after it, or write a document as one gzip member | `provision::compress::gzip::Member`, which `compress::decoder` walks a stream's members with and an apk's segments are read through, and `gzip::encode`. `compress::gzip_member` where a refusal is to be told from a failure of the source |
| What time is it, as a Unix timestamp? | `provision::now_epoch` |
| Is a signed document dated too far ahead of the clock to act on? | `provision::clock::not_valid_yet`, by apt's margin, `MAX_FUTURE_SECONDS` |
| Name a filesystem entry no concurrent caller can collide with | `host::unique_hex` |
| Fill a buffer from the kernel's randomness | `host::fill_random` |
| Declare an enum together with the roster of its own variants | `roster::roster_enum!` |
| Write such an enum as its name, read it back, and refuse a name none of its variants has | `roster::roster_text!`, over `roster::kebab` where a name is read in either case |
| Declare the error from parsing a type's text | `roster::parse_error!`, which `roster_text!` declares its own with. One that also holds why it refused the text is written out where it is |
| List the names a parse error accepts | `roster::write_names` |
| Write a series in a sentence: `a`, `a and b`, `a, b and c` | `roster::write_series`, with what stands between the last two |
| Write a value a profile holds as its text, and read it back, refusing a value of another type by naming its grammar | `serde_text::serde_text!`, over the type's `Display` and `FromStr`: `DestinationRule`, `GuestSubnetV4` and `GuestSubnetV6`, `PresentedIdentity`, and the access sets through `letter_set_text!`. A type the crate does not own takes a `#[serde(with = ..)]` module instead |

#### Processes, descriptors and frames

| The question | The answer |
| --- | --- |
| Fork, exec, exit, change signal state, or read signals from a descriptor, without libc | `mechanism::sys` |
| Has a process exited, or wait until it has, through its pidfd | `mechanism::has_exited`, `mechanism::is_running` where only a process known to run counts, `mechanism::exits_within` for a bounded wait, `mechanism::await_exit`, `reap_via_pidfd` to collect a child of the caller's own, and `mechanism::collect_exited` to collect one only if that needs no wait |
| Fork a helper child and signal or reap it whatever else in the caller reaps | `mechanism::sys::fork_with_pidfd`, which hands back a `mechanism::Forked`. Where the child's exit code is its answer, `mechanism::sys::fork_unseen`, whose child no other wait in the caller collects, or `mechanism::sys::probe` over it |
| Run a host program for its answer, whatever the caller does with `SIGCHLD` | `mechanism::run_tool`, rather than `std::process::Command`, whose wait a caller that ignores the signal or reaps its children takes the outcome from |
| Run a forked child's path, ending the child should it unwind | `mechanism::sys::in_child`, around every child branch of a fork |
| Keep a descriptor the launch creates off the standard streams' numbers | `mechanism::above_stdio` in the caller, and in the sandbox's processes the launch stage's `child::descriptors::hold_closed_streams`, which holds each number the caller left closed before any stage creates a descriptor |
| Make a channel between the caller and a child it forks | `mechanism::channel::seqpacket_pair` where one message is one read, `channel::stream_pair` for a stream the caller writes, or `channel::pipe` for one the child writes, each off the standard streams' numbers |
| Report a `syscalls` errno as the rustix one the crate speaks | `mechanism::sys::errno` |
| Move framed bytes between a helper child and its caller | `mechanism::frame` |
| Wait for what a helper child sends or reads, where the child can die without a word and a process another thread forks holds a copy of its end | `mechanism::channel::receive`, or `channel::wait` with a deadline, which watch the child's pidfd beside the channel, and for a stream `channel::Incoming` and `channel::Outgoing`. A tool's two pipes are read at once by `mechanism::tool::read_both`, on the same rule |
| Write all of these bytes to a descriptor, retrying `EINTR` | `mechanism::frame::write_full`, which sends on a socket with `MSG_NOSIGNAL`; `frame::Output` for one written again and again; `frame::write_plain` for a file, or a child's pipe; or `frame::Sink::write_full` where a frame goes to either a descriptor or a `channel::Outgoing` |
| Write a stream of short fields, or read one, without a call for each | `mechanism::frame::Gathered` over any `Sink`, flushed at the end and before a wait for an answer, and `frame::Frames` over a descriptor |
| Stream exactly as many bytes of a file as a frame declared, padding or cutting one that changed while it was read, its holes as zeros or as runs | `mechanism::frame::stream_exact`, and `frame::receive_runs` at the far end of runs |
| Write a file that takes its content in one write, such as an identity map | `mechanism::frame::write_whole` |
| Fill this buffer from a descriptor, retrying `EINTR` | `mechanism::frame::read_full`, or `read_full_or_eof` where end of input is an ending, and `read_full_or_short` where how much arrived matters |
| Retry one call a signal interrupted | `mechanism::frame::retry_on_intr!` |
| Encode, decode, or read a helper child's outcome record | `mechanism::frame::encode_record`, `decode_record`, `read_record` |
| Why did a child forked into an identity map not finish its work, and what is it reported as? | `mechanism::outcome::ChildFailure` over the child's own step, a child gone without a word included, and its `into_io` for the caller's error |
| Encode or decode the supervisor's status record, the command's outcome and what it used | `mechanism::encode_status`, `mechanism::decode_status`, with the usage read by `mechanism::sys::children_usage` |
| Hand a descriptor across a socket, on a message of its own protocol | `mechanism::frame::send_with_fd`, `recv_with_fd`. A session's connection in `fcage`, a crate apart, carries descriptors on the first byte of a line of JSON: the CLI's `session::wire::send_message` attaches them, and `session::wire::Reader` reads them, for `fcage --serve` and `fcage --exec` alike. A connection's writer, which does not wait on its client, sends what the socket takes at once through the session's `send_now`, which attaches them the same way |
| What limits do both ends of that protocol agree on? | `mechanism::bounds` |
| State a `poll` deadline | `poll::timeout` for a duration, `poll::until` for an instant, which is zero once the instant has passed. `fcage`, a crate apart, waits through its own `poll::wait`, which also reads a signal as nothing ready |
| Wait in `fcage` for the first of several descriptors, where which ones changes from one wait to the next | the CLI's `poll::PollSet`, which keeps each descriptor's slot beside it and answers the slots that are ready. `fcage --serve`, `--netstack-ask` and the forwards wait through it |
| Sit a listener of `fcage`'s out of its poll after an accept failed, and report only the first failure of a run | the CLI's `poll::Backoff`, whose `judge` reads what an accept came to. The network stack's published ports are the library's, and keep their own |
| Stop watching a channel a `poll` loop has finished with | leave it out of the polled slice, as the `poll` module states |
| Tell a thread that polls in a loop to stop | `poll::Stop`, an eventfd written rather than a descriptor closed, since a fork's copy of a closed descriptor holds the close back; a stop that drops sends as well. The CLI's forwards and stream relays close a pipe, which is as prompt there because every fork `fcage` makes is the library's, as `Forward::stop` states |
| Wake a thread that polls to take what another queued for it | `poll::Wake`, whose other end, a `poll::Woken`, the thread clears before it takes anything. A `Stop` is one that is never cleared. `fcage`, a crate apart, has the CLI's `poll::Wake` for what happens once, which nothing clears: a connection's end and an exec's response handed over, to the thread handing the exec's reports on |
| Take a lock whatever a panic left | `lock::take`, for a value that is whole whatever the thread that held it did, and `lock::wait` to wait on a condition with it. `relay::restore_terminal`, which may not wait, reads a poisoned `try_lock` of its own; `fcage` and the testkit, crates apart, spell it `unwrap_or_else(PoisonError::into_inner)` |
| Stop watching a channel the running handle's readiness set holds | `running::Readiness::close`, which takes it out of the epoll set before closing it, since a fork's copy of the descriptor would keep the registration |

#### Identity maps and ownership

| The question | The answer |
| --- | --- |
| Give entries a tree already holds the owner only its identity map can express | `provision::reown::Reown`, an `Owed` per entry, `Owner::Host` or `Owner::Tree` |
| Which identity map, and which delegate, is a tree owned through? | `provision::identity::Ownership`, which a builder fills with `set_map` and `set_mapper`, a sandbox is given with `entered_by`, a removal takes, and a `Debug` renders with `render` |
| Which id does a root's `/etc/passwd` or `/etc/group` give a name? | `provision::accounts::ids` |
| What owner other than root does a package's archive state for an entry, and which ids is it in the root? | `provision::stated::StatedOwner`, by the names first, as dpkg and apk both read it |
| Which entries of an extraction state an owner, what was each laid down as, and is it still that when it is given its owner? | `provision::stated::StatedOwners` as the entries go past, `StatedOwners::laid` once they are written, and `provision::stated::give` once the root has its accounts |
| Write a forked child's own identity map, or take the child into a mapped user namespace of its own | `mechanism::postfork::child::userns::establish_map`, and `child::enter_mapped_namespace` for the whole entry, other namespaces beside it included |
| Keep what a forked child mounts from propagating out of its mount namespace | `mechanism::postfork::child::privatize_mounts`, once the namespace is entered |
| Resolve a range identity map into the extents a delegate writes, validated | `idmap::resolve_delegate`, through the configured delegate or the bundled chain |
| Can a provisioner establish its range map, asked before it downloads anything, and which map does every sandbox of the run get? | `provision::identity::Ownership::settle`, whose answer carries the map the bundled chain resolved |
| Which ids does the kernel report an owner as to a namespace whose map does not hold it? | `host::overflow_ids` |
| Can the shadow helpers establish a range map on this host at all, and where are they? | `host::shadow_helpers`, which `SubidMapper` and `host::range_map_blocker` both ask, and whose paths `SubidMapper` runs |
| Can this caller write a range map directly, without a delegate? | `idmap::direct_write_refusal`, over `idmap::effective_capabilities`, which `DirectMapper` asks of a request and `host::range_map_blocker` of no extent at all |
| Is a gid map the caller's own gid alone, under which no group list can be set? | `idmap::is_own_gid_alone` |
| Can a child of this process write an identity map, or does the caller's dumpability refuse it? | `idmap::caller_undumpable`, which a launch asks before it forks, and a provisioning child through `provision::identity::ChildMapSource::ensure_writable` |
| What does the single-identity map hold, and what does it write? | `idmap::single_identity_extents`, and `idmap::single_identity_lines` for its map files' text |
| Which id is an id on the other side of an identity map's extents? | `idmap::outside_id` from inside to the host and `idmap::inside_id` back, over `IdRange::outside_of` and `IdRange::inside_of`; `idmap::maps_inside_id`. A provisioning child asks them through `provision::identity::Translation`, which refuses an unmapped id with the path that carries it |

#### The host and cgroups

| The question | The answer |
| --- | --- |
| Why can a bootstrap for a foreign architecture not run on this host? | `provision::binfmt::Architectures::preflight` |
| What does an archive call the host's architecture, what does qemu call one of the archive's, and does the host run it without emulation? | `provision::binfmt::Architectures`, which each layer fills in with its archive's names |
| What Debian architecture is the host? | `provision::debian::host_architecture` |
| What Alpine architecture is the host? | `provision::alpine::host_architecture` |
| Read this process's mount table, and the mounts it lists | `host::mount_table`, read as bytes, each line read by `host::MountEntry` |
| Can the sandboxes a provisioner runs the target's binaries in launch here, asked before it downloads anything? | `provision::preflight::sandbox_preflight`, over `preflight::network_filter_preflight`, which asks `host::seccomp_available`, and `provision::identity::Ownership::settle`; `preflight::overlay_preflight` for a layered build's overlay |
| Can this process install a seccomp filter? | `host::seccomp_available`, which installs one in a forked child through `mechanism::seccomp::installable` |
| Can this process install a seccomp filter with a listener, and why not? | `host::seccomp_listener_blocker`, which installs one in a forked child through `mechanism::seccomp::listener_blocker` |
| What did a child that tried what only an attempt answers find? | `mechanism::Probe`, from the exit codes in `mechanism::probe`. The cgroup join and the seccomp installs answer with what they learned beside it, in types of their own |
| Can a sandbox with a PID namespace of its own mount its procfs here, and why not? | `host::procfs_blocker`, which mounts one in a forked child through `mechanism::probe_procfs_mount`, and `host::procfs_refusal` for the explanation alone |
| Can this process open `/dev/net/tun`, and why not? | `host::tun_blocker`, over `host::open_tun`, through which a network stack's helper opens the device too |
| How much of the calling user's kernel key quota is left? | `host::key_quota`, a `host::KeyQuota`, whose `sandboxes_left` weighs it by what one sandbox's session keyring is charged |
| Does AppArmor's restriction of unprivileged user namespaces apply to this process? | `host::apparmor_restricts_userns`, which creates one in a forked child through `mechanism::probe_userns`, and which `host::userns_blocker` and a launch's refused step both ask |
| Which security module's policy confines this process, in a mode that refuses? | `host::confinement`, over `Confinement::of_apparmor_label`, which a launch asks where only a security module answers a step's `EACCES` |
| What does a sysctl read as, a setting the kernel lacks told apart from one this process cannot read? | `host::sysctl`, a `host::SysctlReading`, whose `value` a caller asking only for a value takes, and through which `host::apparmor_unconfined_restriction` and `host::ptrace_scope` read two |
| Give a launch a cgroup of its own beneath a delegated parent, read what its tree used, pause its tree, end it, and remove it | `cgroup::Cgroup`, which a launch creates before the fork with the limits on it and a leaf beneath it, which the launch stage joins through the leaf's `cgroup.procs`, and which the running handle and its kill handles share until the last of them drops |
| Would a launch beneath this parent be refused its cgroup, and why? | `host::cgroup_blocker`, which carries out `cgroup::Cgroup::create` and a join through `mechanism::probe_cgroup_join`, with every errno read by `cgroup::refusal` as the launch's own are |
| Which cgroup does this process run in? | `host::own_cgroup`, over `host::MountEntry::parse` |
| How much more memory can this process take before a cgroup stops it, and how much has the host to give? | `host::cgroup_memory_room`, over the limits of its own cgroup and every one above it, less what each holds that is not page cache, and `host::available_memory`, the kernel's own estimate |
| Does the process at the other end of a unix socket run in this process's own user namespace, as no sandbox's process does? | `host::peer_in_own_user_namespace`, over `mechanism::peer::of_peer`, which reads the peer the newest way the kernel offers |
| Which user runs the process at the other end of a unix socket? | `host::peer_uid`, over `mechanism::sys::socket_peer_uid`, which places the peer only beside `host::peer_in_own_user_namespace` |
| Which process group is this process in, or none where the group was made outside its PID namespace? | `mechanism::sys::process_group`, or `ferroday_cage_testkit::process::own_group` in a test |
| Which process is at the other end of a unix socket, for a record of who asked? | `host::peer_pid`, over `mechanism::sys::socket_peer_pid`. It places no peer |
| Which cgroup does a build place its launches in, or which limits do they run without? | `ResolvedCgroup::project`, which the record a build resolves to holds and `Cage::resolved_cgroup` and `Restriction::resolved_cgroup` answer alone |
| Are these the same namespace? | `mechanism::NamespaceId`, of this process's own, another's `/proc` entry, or a descriptor |
| Which cgroup limit does `NAME=VALUE` spell? | `CgroupLimit`'s `FromStr`, whose names are the keys of a profile's `[cgroup]` table |
| Where does a mount table mount the cgroup v2 hierarchy? | `host::cgroup2_mounts`, over `host::MountEntry::parse` |
| Can a restriction's command write its cgroup's files or start a process in another cgroup? | `restrict::ensure_cgroup_held`, which names the `CgroupReach` left open |
| Does a host path reach the cgroup v2 hierarchy, at, above or beneath a mount of it? | `cgroup::hierarchy_reached`, by path, for a sandbox's view of the host, which shows mounts. `cgroup::hierarchy_granted` answers for a restriction's Landlock grant, by device and inode, since Landlock binds a rule to an inode |
| Can a sandbox's command start a process in a cgroup outside its own? | `spec::build::ensure_cgroup_kept`, over the views `spec::build::host_views` lists, whether the hierarchy is mounted with the nsdelegate option, by `host::MountEntry::has_option`, and `cgroup::clone3_never_runs`, which a restriction's check asks too |

#### Launches, commands and mounts

| The question | The answer |
| --- | --- |
| Write a builder's method that a sandbox, a restriction or an `Exec` answers alike | `command::setting!`, which takes the method's documentation and its name, and holds its signature and body. One whose type or body differs is written out in each |
| Lower the command a sandbox, a restriction or an `Exec` runs: check it, compose its environment over a base, find the paths a bare name is executed through, and marshal its arguments | `command::CommandRequest::lower`, and `lower_optional` for a sandbox built without a command |
| Read a composed environment back as variables | `command::env_pairs`, which an `Exec` composes over its launch's environment with |
| Enter a running sandbox, for a further command run in it | `mechanism::postfork::child::join::join_sandbox`, in the launch stage of a launch whose context names the process holding the sandbox's namespaces, which `Running::exec` makes |
| Do a profile's mounts rest on a name in a tree the command can write? | `spec::lowering::rests_on_a_name`, over the lowered ops |
| Mount an overlay of layers, each opened without following a link | `mechanism::overlay::mount_overlay`, which the launch and `mechanism::probe_overlay_mount` share |
| What does a mount op bring to rest on its target, if anything? | `mechanism::MountAction::arrival`, or `Arrival::of_raw` for a raw mount's flags |
| Read a raw mount's flags as `mount(2)` acts on them | `mechanism::raw_mount_flags` |
| Is this path at or under a mount target the launch froze, and where beneath it? | `spec::covers`, and `spec::beneath` for the part of the path beneath the target |
| Which earlier mount op does a path lie in, as the launch resolves it? | `mechanism::latest_cover`, the latest op whose mount covers the path of those a caller admits, before the fork and after |
| What does the command reach at a path of the mount profile, with every link on it followed, and which mount is that in? | `spec::landing::Landings` at the build, over the root's tree, each bind's source, each overlay's merged view and what the profile itself makes, and `mechanism::postfork::child::reach`, `Profile::reach`, in the launch, which starts from the mount the path lies in and follows a link that leaves it. `provision::containment::real_path` names a directory that exists in one tree, and places nothing |
| What does the command reach at a path once the whole profile is in place, where is that on the host, and what makes its mount read-only or keeps it from running a program? | `spec::landing::Landings::reached` and `Landings::flagged`, by the plan alone, which the explanation of a path asks. A bind keeps the flags its source has on the host, which `explain::path` reads from the host path |
| Which builder setting did a mount op come from? | `LaunchPlan::op_origins`, which the lowering's `push` records beside each op's label: a hide by its path, one a pattern matched and one of a host root's own are told apart there |
| What would a launch decide about a path its command opens, and which setting decides it? | `explain::path`, behind `Cage::explain_path` and `Restriction::explain_path`: where the path leads, what its mount allows, what Landlock's grants allow there, and the entry's own mode and owner as facts |
| Which entries beneath a directory of the sandbox does a hide by pattern hide? | `spec::landing::Landings::matching`, over the ops before it, which `spec::lowering::Lowering::settle_matching` makes a hide of each for |
| Could the command write a host directory through one mount and run a program from it through another? | `spec::landing::Landings::executable_alias` |
| Freeze a sandbox path as a mount target, or name a frozen target as the sandbox path it is | `spec::target::sandbox_target`, and `spec::sandbox_path` back |
| Name a path the plan froze, a host path or a root-relative target, as a `Path` | `mechanism::frozen_path` |
| Is the managed `resolv.conf` wanted, or has a mount of the caller's claimed it, or the file its link leads to? | `CageBuilder::get_resolv_conf`, over `spec::lowering::claims_resolv_conf` and `lowering::claims_target` |
| Give a sandbox a `resolv.conf` naming chosen nameservers, where it reads one | `CageBuilder::nameservers`, lowered by `Lowering::push_nameservers` |
| Have a sandbox's resolver wait longer than its own default for an answer | `CageBuilder::resolver_wait`, a line of the same file. `NetStack::resolver_wait` gives the wait a stack that asks its caller needs |
| Make a file of the launch's own, empty or holding given bytes, to mount over a target | `mechanism::postfork::child::targets::own_file`, which a hidden file and a placed one share |
| What process exit code does a launcher report? | `ExitStatus::shell_code`, `Error::shell_code`, and `ExitStatus::signaled` for an outcome of the caller's own, such as a reader gone |
| What happens when a run's timeout runs out? | `relay::Escalation` |
| Drive an interactive terminal session from the caller's terminal | `relay::Relay`: `run` for a command the caller holds, and `run_remote` over a `relay::Remote` for one another process holds, whose terminal reached the caller as a descriptor a `Pty` is made of |
| Read the signals that end a program as data, in a poll loop of its own | `relay::Signals`, which a relay and `fcage --serve` both read |

#### Seccomp and Landlock

| The question | The answer |
| --- | --- |
| Which syscall number, or which errno, does a name spell for a seccomp policy? | `SeccompRules::syscall`, `SeccompRules::errno`. `SyscallQuery::named` reads a call to explain by the same table, `mechanism::seccomp::syscall_number` |
| What name does an errno, or a syscall of this architecture, have, from its number? | `mechanism::seccomp::errno_name`, `mechanism::seccomp::syscall_name`, whose caller says what stands in for a name there is none of. The CLI's `events::errno_name` asks the same table of its own, since the library's is private to it |
| Does a seccomp policy let no call of a syscall run, whatever its arguments? | `SeccompPolicy::never_runs` |
| Write a classic-BPF seccomp program by hand, or install one | `mechanism::seccomp`, where every program the crate writes by hand is, the prologues a compiled policy carries among them: its `stmt`, its `branch`, `call` and `onward`, which take positions rather than the distances `jump` does, its `on_one_table` for two architectures that share a syscall table, its `bpf` opcodes and offsets, its audit architectures, and `seccomp::install` |
| Run a seccomp program over a syscall, as the kernel does | `mechanism::seccomp::eval`: `eval::answer` for a call stated whole, as a reporting filter's listener answers and a unit test asks, `eval::answer_whatever` where some of its registers are not known and must not matter, and `eval::execute_choosing` where the caller follows each branch a test of an unknown register can take |
| What would a launch's seccomp filters answer a system call, and which of them decides? | `explain::syscall`, behind `Cage::explain_syscall` and `Restriction::explain_syscall`, which runs the plan's own programs in the order the launch installs them and takes the kernel's pick among their answers |
| Which audit architecture does the build's own code make its calls under? | `mechanism::seccomp::NATIVE_AUDIT_ARCH`. A compiled policy states the architecture seccompiler compiles it for, and a unit test of `explain` holds the two to each other |
| Would the kernel's verifier take this seccomp program? | `mechanism::seccomp::eval::accepted`, which `eval::answer` asks before it runs one |
| Does a launch install the network filter, in which form, and what does the filter refuse? | `mechanism::seccomp::NetworkFilter::of`, and the form's `refusals`, which the launch and the provenance record both read |
| Does a launch install the process filter, and what does it refuse? | `mechanism::seccomp::installs_process_filter` and `seccomp::PROCESS_FILTER_REFUSALS`, which the launch and the provenance record both read |
| Does a launch install the mount filter, and what does it refuse? | `mechanism::seccomp::installs_mount_filter` and `seccomp::MOUNT_FILTER_REFUSALS`, which the launch and the provenance record both read |
| Does a launch install the memfd filter, and what does it refuse? | `mechanism::seccomp::installs_memfd_filter` and `seccomp::MEMFD_FILTER_REFUSALS`, which the launch and the provenance record both read |
| Which flags of `unshare` create no namespace? | `mechanism::seccomp::UNSHARE_NO_NAMESPACE`, which the mount filter and the curated seccomp roster both let the call run with |
| What does a launch refuse its sandbox where the sandbox keeps the caller's session keyring? | `mechanism::seccomp::KEYRING_FILTER`, which the launch stage installs where the kernel refuses its keyring join |
| Does a kernel at a Landlock ABI enforce this right or this scope? | `hardening::fs_enforced`, `hardening::net_enforced`, `hardening::scope_enforced`, which `host::landlock_enforces_fs`, `host::landlock_enforces_net` and `host::landlock_enforces_scope` ask of the running kernel |
| Can this kernel enforce a Landlock request that is a reach's only bound? | `hardening::enforce`: `HardeningPlan::ensure_sandbox_enforceable` for a sandbox, `HardeningPlan::net_grant_unenforced` for a network grant a stack attaching to one would carry connections past, and `HardeningPlan::ensure_landlock_enforceable` with `ensure_scopes_enforceable` for a restriction, and `settle_resolve_unix` for the unix-socket restriction in either |
| Read a seccomp condition's width and comparison by name | `SeccompArgLen`'s `FromStr` and `SeccompCompare::named`; a profile's own serde forms, which also write the names, are held to them by a test |

#### The network stack

| The question | The answer |
| --- | --- |
| Do work in a sandbox's network namespace and get one descriptor back | `mechanism::netns::in_network_namespace`, after `netns::Namespaces::of` |
| Open a socket in the family of the address it connects to or binds | `mechanism::netns::socket_for` |
| Start the network stack's own connection to a host destination, for a flow or for the nameserver | `netstack::tcp::start_connect` and `netstack::udp::connect_host` |
| Is a guest-facing TCP socket still bound to the guest endpoint it was opened for? | `netstack::tcp::lost_its_guest`, asked of a flow and of a session of the nameserver's |
| Does the network stack carry the guest's traffic over this transport to this destination, and if not, why not? | `NetStack::forwards`, over `netstack::policy::host_target`, which settles the refusals no rule lifts, naming which as a `FlowRefusal`, and then asks `netstack::policy::Policy::decide` of the address, the names pinned at it and the aliases they were reached through, which names the rule that decided. `NetStack::with_own_networks` first, where an `@local` rule is to match the host's own networks before an attachment |
| Do the destination rules admit a question the stack's nameserver would relay? | `netstack::policy::Policy::decide_question`, and `netstack::nameserver::Fate::of` over it for what the nameserver then does with the question: refuse it, answer it with no records, or relay it |
| What would a launch decide about a network destination, and which setting decides it? | `explain::destination`, behind `Cage::explain_destination` and `Restriction::explain_destination`: the network the launch gives its command, Landlock's network rights, and the stack's own answer, `netstack::explain::findings`, which asks `Fate::of` of a question and `policy::host_target` of a flow, as an attachment does |
| Would a rule the caller could add admit what the network stack refuses, and which is the narrowest? | `netstack::policy::Policy::suggest_question` and `Policy::suggest_flow`, over `DestinationRule::for_name` and `for_address`. The CLI's `netstack::learn` writes the rules a finished run needed, which it takes from the servers read as well |
| What waits for the caller's answer about a destination, and what ends the wait? | `netstack::requests::Requests`: `ask` opens a request or joins the one its rule has open, and `settle` takes the answers and ends the requests past their time. The pump holds a flow's first frame by it (`pump::asking`), and the nameserver a question. `NetStackRequests` is no `Reports`, since a request the queue has no room for is refused rather than dropped |
| What has the caller answered about a destination no rule admits, and what does the answer decide? | `netstack::policy::Answers`, which `Policy` reads after the configuration's own rules |
| Is what the guest sends on a flow held to the destination rules, and do the rules admit a server it asks for? | `netstack::policy::Policy::hold`, `Policy::decide_servers` |
| Which server do a TCP flow's first bytes ask for, or a later request's head on it, and what does the stack answer first bytes it refuses with? | `netstack::server_name::HeadReader`, which reads on as the bytes arrive, and `server_name::answer` |
| Which server does a ClientHello ask for, from the handshake messages that open a connection? | `netstack::server_name::client_hello`, which the records of TLS over TCP and the CRYPTO frames of QUIC both carry them to |
| Which server does each QUIC connection on a UDP flow ask for, and which of the flow's datagrams wait until it is decided? | `netstack::quic::QuicReader`, which opens a client's Initial packets as a server does |
| Read bytes in order: a TLS vector, or a QUIC variable-length integer | `netstack::server_name::Cursor` |
| Read an HTTP message's head by its lines as it arrives in pieces, from where the last read left off | `netstack::server_name::HeadLines`, which the readers of a request's head and of an answer's share |
| Which of a held TCP flow's bytes may be forwarded, where does each HTTP request on it end, and has the host granted one that asks to leave HTTP? | `netstack::held_stream::HeldStream` |
| Which servers does a TCP flow that nothing holds ask for? | `netstack::held_stream::WatchedStream`, which reads the bytes as they are forwarded, over the same `HeldStream` |
| Which of the servers a flow asks for has it not asked for before? | `netstack::asked::Asked` |
| Do the deny rules refuse an answer for the aliases it passes through, and which of them are its addresses' flows held to? | `netstack::policy::Policy::decide_aliases` |
| Which names did the stack's nameserver resolve to an address, and through which aliases a deny rule matches? | `netstack::pins::Pins`, which the nameserver fills from `netstack::dns::read_answer` |
| Read a destination rule, or write one back | `DestinationRule`'s `FromStr` and `Display`, which the builder, the stack's profile format and `fcage` share. `DestinationQuery`, one destination to explain, is read by the readers a rule's parts are read with |
| Is this network one the guest's link can be on, and what is its `address/length` text? | `GuestSubnetV4` and `GuestSubnetV6`: `new`, `FromStr` and `Display`, which hold the address plan's bounds, and which the builder, the stack's profile format and `fcage` share |
| What are the guest's, the gateway's and the nameserver's addresses in the family of this one, or in each family that is on? | `netstack::plan::Plan::side` and `Plan::sides`, as a `Side` |
| A prefix length's mask, whether a network holds an address, and the IPv4 address NAT64's well-known prefix embeds | `netstack::prefix` |
| Read a DNS message a guest sent, or write the reply the stack's nameserver gives in place of an answer | `netstack::dns`: `read_query`, `refusal`, `failure`, `blocked`, `no_records`, `truncated` |
| Read a field of a DNS message's header | `netstack::dns::Header` |
| Which addresses does an answer give the name its question asked about, and which aliases does it pass through? | `netstack::dns::read_answer` |
| What spelling is a DNS name compared and reported in? | `netstack::dns::Query::name`, over the module's one name walk, and `dns::host_name_text` for a name a TLS server name or an HTTP host writes |
| What can a host name contain, as a destination rule, a TLS server name or an HTTP host writes one? | `netstack::dns::host_name_flaw` |
| Which resolver does the host ask, as its `resolv.conf` names it? | `netstack::nameserver::host_upstream`, over `nameserver::first_nameserver` |

#### Fetching, caches and archives

| The question | The answer |
| --- | --- |
| Make the directory an archive entry or an overlay names, keeping a directory or a merged-usr alias at its name and replacing anything else | `provision::extract::place::place_dir`, which says which it did as a `Placed` |
| Give an extracted entry its mode, its access control lists and its modification time | `provision::extract::deferred::settle`, as a file or a named pipe is written; a directory's wait for `deferred::apply_dir_meta`, the pass after every entry |
| Work beneath a directory the tree already held whose mode denies its owner that, as root is never denied, and give the directory back what it had | `provision::reach::reaching`, which every placement of an extraction and of a pre-configure overlay runs under, and every step of a `Rooted` that is `Rooted::building` its tree; `reach::Restores` records the directory with what gives it back |
| What can a digest of a given algorithm contain? | `provision::digest::Algorithm::is_hex` |
| What must a planned package or a stage3 hash to, what did the release or the index a plan records, and which digests does a refusal name? | `provision::digest::Digest`, an `Algorithm` and lowercase hex `Digest::new` held to its width, which `digest::stream` and `Digest::of` give for bytes the crate digests. An Alpine package's `control_identity` and a Gentoo package's `md5` are not one, nor is what names a control identity, as its documentation says |
| Hold a Debian index or package to every digest its archive records | `provision::debian::digests::Digests`, whose `check_bytes` and `check_stream` compare each, as apt does, and whose `planned` is the one a plan keeps |
| Is this cleartext-signed document authentic against this keyring? | `provision::openpgp::Keyring::verify` |
| What bounds a signed document whose length nothing signed states? | `provision::openpgp::MAX_SIGNED_DOCUMENT_BYTES` |
| Read a tar archive, naming the archive a failure belongs to | `provision::tar::TarReader`, over ferrotape's `Reader`, and `tar::read_failure` and `tar::into_io` for a failure beneath it |
| Refuse an archive for what it declares, or an entry for what it is | `ProvisionError::archive` and `ProvisionError::entry_refused`. A read of an archive that failed is `provision::tar::read_failure` |
| Read a tar archive whatever its compression, as its first bytes name it | `provision::tar::decoded`, then a `TarReader` over the stream it gives; an apk's data segment, one gzip member, through `alpine::apk::data_reader` |
| Hold a tar entry whole, bounded | `provision::tar::TarReader::read_entry` |
| Write a tar member's header | ferrotape's `Header`, through its `Writer` |
| Take the first mirror that serves a resource, past those that do not | `provision::walk_mirrors` |
| Fetch a document into memory, held to the most it may hold, from one URL or from the first mirror that serves it | `provision::fetch::fetch_bounded`, `provision::fetch_first`, which state the bound through `FetchRequest::sized` as its rule says |
| Fetch several resources at once, where the transport can | `provision::Fetch::fetch_all` |
| Deliver one job of a batch: what it asked for, and where its body goes | `provision::FetchJob::parts` |
| Join a mirror-relative path onto a mirror | `provision::mirror_url` |
| Is this failure one to ask the next mirror about? | `provision::Failover` |
| Name a local path as a `file://` URL | `provision::file_url` |
| Decode a URL's percent escapes | `provision::fetch::percent_decode` |
| Where does a run keep its downloads, and is that directory its own? | `provision::cache::PackageCache`, which `PackageCache::beside` creates, the run's own afresh, and `PackageCache::is_derived` for whether a directory a caller named is the run's own |
| Download into a package cache, checked before it is published there | `provision::cache::download`, or `cache::prefetch` for a batch, and `cache::acquire` for a run's packages: the cache pass, the announcement, the batch and the walk |
| Create a package cache, or open the regular file at a path in a directory others write, a cache entry or a build's output | `provision::cache::PackageCache::beside`, and `cache::create_dir` for a layer that writes into the cache before a download makes it, `cache::open_entry` |

#### Package formats and layers

Six rows here name one answer per package format rather than one answer
outright. Three of them are deliberate for one reason. Each format defines its
own version ordering, so a shared comparator would have to be told which set of
rules to apply. That is the format's identity rather than a parameter. The rows
are here so the next constraint question is answered by extending its format's
`version` module, rather than by a fourth mechanism somewhere else.

The three comparators do not share a signature, and that is the formats speaking
rather than three opinions. dpkg's algorithm is defined over every string, so
`debian::version::compare` answers an `Ordering` and has nothing to refuse. An
apk or a portage version is a token grammar instead. A string outside that
grammar is one the mirror had no business publishing, which portage's answer
reports as `None` and apk's refuses to read as a version. apk's answer is
ferrata's, the resolver the Alpine layer adopts, read under `alpine::DIALECT`,
the apk series every question in apk's terms is asked of. Each module's own
documentation states which it is.

The fourth, `Refusals`, is split for a different reason. Both layers collect
every refusal and fail once, which is the discipline, and what they collect is
not the same set. A portage resolution refuses in three shapes: an atom nothing
answers, a blocker, and two builds contending for one slot. The last has no
Debian meaning, so a shared type would carry a collection that is always empty
on one side. Alpine reports one refusal at a time and has no such type yet. When
it grows one, it is this row it extends.

The fifth, what a bootstrap clears of its own run, is split because each
format's root boots differently. `systemd` generates a machine id from an empty
file, while the D-Bus service that generates one on Alpine refuses an empty
file. The Gentoo layer runs no package script, so it has nothing to clear.

The sixth, what a package's name and version can contain, is split because each
format's own rules define them: Debian policy's, apk's, and the package manager
specification's, whose names differ in case, in `_`, and in where a `.` may fall.
None admits a control character, which is what lets an error or a progress
report name a package and its version bare.

| The question | The answer |
| --- | --- |
| How do two versions of a package format compare? | `provision::gentoo::version::compare`, `ferrata::version::Version`'s order (read with `alpine::DIALECT.version`), `debian::version::compare` |
| Does this candidate satisfy this dependency's version constraint? | `provision::gentoo::atom::Atom::matches`, `ferrata::dependency::Dependency::admits` (read with `alpine::DIALECT.dependency`) and, for an Alpine package by its own name or a name it provides, `ferrata::record::Record::answers`, `debian::version::Constraint::satisfied_by` |
| What version does a `Provides`-style entry supply a name at? | `ferrata::record::Provide::version`, `provision::debian::version::Constraint::exact_version` |
| Which packages does an Alpine request install, and in what order does apk install them? | `provision::alpine::resolve::resolve`, over ferrata's `Resolver`, and `ferrata::resolve::order` for a set no resolution ordered |
| Does one name match a pattern of `fnmatch`'s? | `glob::NamePattern`, which a hide by pattern gives and each component of apk's path patterns is |
| Does a path match a pattern apk reads: a trigger's, or a protected path's? | `provision::alpine::glob::Glob`, by `Glob::parse` for a trigger's, which is matched whole, and `Glob::by_component` for a protected path's, which is matched a directory at a time |
| Does apk keep what a root holds at a path, and write a package's file beside it? | `provision::alpine::protected::ProtectedPaths`, over the `RuleFiles` of the root |
| Which package of an Alpine root holds a path, and what may another do with it? | `provision::alpine::installed::Database::claim`, over the install's own records and a layered build's base's, whose file lines `alpine::installed::CarriedRecord` reads |
| Which `apk-tools` do an Alpine root's repositories offer, and is it the release the resolution's rules were measured against? | `provision::alpine::apk_tools_of`, over ferrata's `Dialect::for_release` |
| What does a Gentoo root already have installed? | `provision::gentoo::installed` |
| Which targets does a Gentoo root accept a binary package built for? | `provision::gentoo::Installed::targets`, held by `gpkg::check_target` |
| Which slot does a `slot/subslot` value name, and which sub-slot? | `provision::gentoo::installed::slot_of`, and `installed::slot_parts` for both, the sub-slot being the slot where none is stated |
| Where does a Gentoo `name-version` end its name? | `provision::gentoo::version::version_hyphen` |
| What did one resolution refuse, and how does it read? | `provision::gentoo::resolve::Refusals`, `debian::resolve::Refusals` |
| What does a finished root not keep of the bootstrap that built it? | `provision::debian::bootstrap::clear_run_state`, `alpine::bootstrap::clear_run_state` |
| Does a dpkg `Status` field mean the package is present and configured? | `provision::debian::installed::is_configured` |
| Read or rewrite the days a bootstrap's account tools recorded in `/etc/shadow` | `provision::shadow` |
| Where does portage keep its database inside a root? | `provision::gentoo::vdb::DB_DIR` |
| What can a USE flag's name contain, and what does a candidate answer for one? | `provision::gentoo::atom::is_flag`, `atom::use_flag` |
| What can a package's name and version contain, as an index, a plan, or a root's package database states them? | `provision::debian::index::is_package_name` and `debian::version::is_version`, `alpine::index::is_package_name` and ferrata's `Dialect::version` (read with `alpine::DIALECT`), `gentoo::atom::is_package` and `gentoo::version::parse`, which `gentoo::installed` holds a database entry's `category/name` and version to |
| What can a release, a component, or an architecture contain? | `provision::coordinate::check` |
| Which architecture is a build for, and which of a builder's settings does a plan already decide? | `provision::settings::settle_architecture`, `settings::check_source_date_epoch`, and `settings::plan_with_selection` |
| Which plan or pin does a builder refuse, and in what words? | `provision::settings::same_architecture`, `settings::pin_with_plan`, `settings::plan_names_once`, `settings::pin_names_once`, and `PlanKind::refuse_for` for a plan of the other kind |
| Which names does a Debian or Alpine index offer, real or virtual? | `provision::Available` |
| Build the cage a bootstrap runs a package's command in, and hand its output to the layer's events | `provision::layer::Rooting::script_cage`, `layer::Forward` |
| Stop a provisioning run on `SIGINT`, removing what it staged | `provision::Interrupt`, which an observer answers `ProvisionObserver::cancelled` from |
| Declare what surrounds a layer's observer trait: a closure as an observer, a download's view of it, a run's, and the layer with a sink bound | `provision::observe::layer_observer!` |
| Declare what every archive layer's error has: its constructors, the failover question, and the conversions from a fetch failure and a plan document's refusal and into a provisioning one | `provision::layer_error::layer_error!`, over `failure::path_io_error!` |

#### Errors and reports

| The question | The answer |
| --- | --- |
| Which standard stream did a provisioner's in-sandbox output come from? | `provision::Stream` |
| Queue something for the caller that its source never waits on and its reader can poll for | `queue::bounded`, whose `queue::Sending` hands back what did not go, and whose `queue::Receiving` is the descriptor the caller polls. The report queues and the network stack's requests are each one |
| Hand the caller a report, without its source waiting on a reader | `reports::Reporter`, whose `offer` never waits, and which the caller reads as `Reports`. The network stack reports a refused UDP flow once, through `netstack::udp::UdpTables::refuse`. `fcage`'s own lines have the CLI's `Reports`, a crate apart, and a session's connection the CLI's `session::outbox::Outbox`, which also carries the responses it must not drop |
| Render, for `Debug`, a type that holds a caller's delegate | A hand-written impl that opens with an exhaustive destructure, so a field added later does not compile until someone decides how it renders; each delegate through `provision::Delegate`, by its presence; `.finish()`, or `.finish_non_exhaustive()` only where a field is withheld. `CageBuilder` derives its `Debug` instead, and its `id_mapper` field says why |
| Report a step over a wire, by number | `wire::wire_enum!` |
| Report an OS failure, an `io::Error` or a rustix `Errno`, with its operation and its subject | `failure::path_io_error!`, which declares each error type's `io` and `at` constructors, `at` being the `map_err` argument for either cause. `FetchError`'s, whose subject is a URL, and `RelayError`'s, which has none, are written out in the same shape, and so is `Error::Cgroup`'s, `cgroup::host_failure`, since the launch's error has a variant per subject rather than an `Io` |
| Name, in an error or a progress report, a string a mirror, an index, a package, or a sandbox supplied | `{:?}`, which escapes a control character, as the `failure` module states, unless an alphabet without control characters already admitted the value |
| Render an error with every cause beneath it | `ErrorChain` |

#### `fcage`

| The question | The answer |
| --- | --- |
| Reach a unix socket by its path, however long | the CLI's `session::place`, the directory a path names the socket in, and `session::open_directory`. `fcage --serve` binds at `session::socket::address_in`, the name through that directory's descriptor. A connect goes through `session::socket_in`. It opens the entry at the name without following a link, refuses anything but a socket, and answers the address of that entry's own descriptor. `--forward-loopback` reaches a unix target through it, in the directory the forward held from the run's start, and a client of a socket `fcage` serves by the row below |
| Place a socket `fcage` serves on, where a flag names it | the CLI's `session::Place`, whose `check` refuses a path before anything starts and whose `bind` replaces only a socket nothing listens on |
| Connect to a socket another `fcage` serves, and send to it, whatever serves there being its user's own `fcage` or refused | the CLI's `session::connect`, for a `session::Caller` that says which flag names the socket and what serves there, which answers a `session::Peer` to ask, to answer and to read. `fcage --exec` and `fcage --approve` both connect through it |
| Read what one of those sockets' servers sends its client, passing over what the client does not know | the CLI's `session::Sent`, which each message is one kind of |
| Read what a client of one of those sockets sends | the CLI's `session::Request`, and `session::Message` where the server asks its clients something too and so reads a `session::Response`. Each refuses a member it does not know |
| Who answers the network stack's requests in `fcage`, and what is an answer? | the CLI's `netstack::Asking`, which puts each request to the clients of `--netstack-ask`'s socket and takes the first yes or no. No answer states a rule. `netstack::approve` is the client a person answers through |
| Is a person there to be asked something, and is a line typed the answer to what they were asked? | the CLI's `terminal::has_a_person`, and the `Approval` of `netstack::approve`, which has the terminal forget what was typed before each prompt and drops the line typed as a request was settled elsewhere |
| Take the clients of a socket `fcage` serves, each only from `fcage`'s own user namespace and only so many at once, and read and write one within bounds | the CLI's `session::Clients`, with what the server keeps of each connection, a `session::Kept`, beside its client. `fcage --serve` and `--netstack-ask` hold their clients in one. The caller polls it beside whatever else it waits on, from one thread |
| Hand the run's writer a failure `fcage` goes on past, from a thread that must not wait on standard error | the CLI's `output::Reporter::report_failure` |
| Read a flag's value, or a part of it, by the library type's own `FromStr`, naming the flag in the refusal | the CLI's `args::values::parsed` |
| Which items does a comma-separated value on `fcage`'s command line hold? | the CLI's `args::values::comma_items`, each trimmed and the empty ones left out |
| Give a builder what the command line states, and leave the rest as the builder has it | the CLI's `args::set_each!`, which takes each option by its name, and the builder's method where that is another |
| Refuse a flag beside another, or beside what a profile sets, and say why | the CLI's `args::refused_beside` |
| Does a run of `fcage` provision its root, and does it launch anything once the root is there? | the CLI's `Options::provisions`, over `args::PROVISIONERS`, and `Options::launches_nothing` |
| Is one of `fcage`'s streams a terminal? | the CLI's `terminal::is_terminal` |
| Which file is the `fcage` that is running, whatever stands at its path now? | the CLI's `apparmor::running_identity` |
| Read a document `fcage`'s command line names, whole and bounded: a profile, a plan, a key | the CLI's `input::read_document` |
| Which flag, or which profile key and which profile, is behind a setting an explanation names? | the CLI's `launch::explain::Named`, over the flags the parse recorded as given, `profile::Origins::of` for the profile that states a key or a list's item, and a table of how each kind of setting is spelled, which a test holds to `tools/parity.toml` |
| What does a profile laid over another do to each key? | the CLI's `profile::compose::Composition`, whose `KEYS` classifies every key of the format, and which a test holds to the keys the library and the network stack declare |
| Which profiles does a run compose, with what each extends, and in what order? | the CLI's `profile::chain::layers` |
| What does a shipped profile that extends a preset come to? | its record in the library's `tests/fixtures/composed-profiles`, which `each_shipped_profile_composes_to_its_record` holds to `--print-profile` |
| Write a line of `fcage`'s own, deciding what a reader gone means | the CLI's `output` module: `print_stdout`, and `print_json` for a listing `--json` prints, `say`, `report`, `say_event` and `report_event`, which write to the run's event stream where it has one, `say_received` for an event `fcage --exec` received from a session, and `Reports` for a thread that must not wait on its reader, one per run, which the forwards and the network stack's reports share |
| Write a value for a program to read, as JSON on a line of its own | the CLI's `line::json_line`, which an event, a session's message and a `--json` listing are all made by |
| Name what `fcage` says for a program to read: a report, an outcome, a failure, a setup step, an errno, a change and an apply's verdict | the CLI's `events` module: `Event`, `Fault`, `events::error_kind`, `events::step_name`, `events::errno_name`, `events::Bytes` for a byte string, and its `listing` module for what `--changes` and `--apply-changes` print, as text and as JSON: `ChangeListing`, `ApplyListing`, `listing::entry_kind`, `listing::differences` |
| Say how many reports were dropped: those a producer's full queue had no room for, or those `fcage`'s own writer dropped while its reader was not taking them | the CLI's `Event::queue_full` and `Event::not_taken`, one wording each |
| Is a descriptor `fcage` would hand a command one it hands over as it is, relays through a pipe, or refuses? | the CLI's `streams::handling`, which a launch's standard streams, `fcage --exec`'s, and a session's passed descriptors are all judged by |
| Give a launch's builder what the flags say of the process it runs, a sandbox's or a restriction's | the CLI's `launch::process::apply_process`, over `ProcessSettings`, which both builders implement; the caller's `TERM` is its to pass, by `launch::passed_term` |
| Start a launch `fcage` builds, a sandbox's or a restriction's, plainly or on a terminal, wait it out, or print what it resolves to | the CLI's `launch::start::Launcher`, which both builders implement with their stream settings and both ways of starting, under `start`, `run_plainly` and `run_on_a_terminal`; `Launch::run_unheld` and `Launch::print_resolved` take either builder |
| Start what runs beside a sandbox held at the pending seam, say the ports it publishes, and release it | the CLI's `launch::pending::Beside::release`, from a `Wanted`, which a launch held for the network stack or a forward and `fcage --serve` both go through; `Beside::stop`, whose `Stopped::settle` says and writes what is left, once the run is done, and `Beside::abandon` where it fails first |
| Which allow rules admit what a run reached? | the CLI's `netstack::learn::Learner`, which takes the stack's reports and lists a rule for each flow, over the run's own stack as `learn::unbounded` holds it to none |
| Write a file the command line names once the command is done, in a directory the command can write | the CLI's `netstack::learn::LearnFile`, which holds the directory from before the launch and makes the file where nothing holds the name. `session::place` splits the path, as for a socket |

#### Tests: fixtures and stand-ins

| The question | The answer |
| --- | --- |
| Write a DNS query or a name in wire form in a test, or stand in for the host's resolver | `ferroday_cage_testkit::dns`: `query`, `wire`, and `Resolver`, which answers on a loopback port |
| Build a frame the guest writes, in the network stack's unit tests | `netstack::frames`: IPv4 and IPv6 packets, TCP segments, UDP datagrams, ICMPv6 messages, neighbor solicitations and ARP packets, from the guest to the gateway |
| Play the guest's end of a TCP connection through the pump, in the network stack's unit tests | `netstack::pump::tests::GuestPeer`, which keeps the sequence numbers of both sides |
| Make a scratch tree for a test that leaves nothing to accumulate | the testkit's `scratch::Scratch`, removed when it drops, or from a test suite `common::scratch_dir`, emptied when the next run reuses it, and `common::ranged_scratch` for a tree of subordinate-owned entries |
| Parse an argument in an example, refuse one it does not know, answer `--help` and `--version`, or test an example's `parse` | `examples/common`: `option` and its kin, `unrecognized`, `dispatch`, and `common::testing` |
| Build a fixture a test suite needs | the `ferroday-cage-testkit` crate |
| Where is the fixture cache, and how does a test binary run again with an environment of its own find its parent's? | `ferroday_cage_testkit::scratch::cache_dir`, and `scratch::FIXTURE_DIR`, the variable that moves it, which a probe a `Restriction` or a sandbox starts is given, set to `cache_dir()` |
| Hand a provisioner a transport standing in for a mirror, in a unit test | `provision::fetch::fixture`: `Canned`, `Uniform`, `Unreachable` |
| Stand in for a caller's identity-map delegate in a test: resolve to the caller alone, to a given map or to the ranges asked for, or refuse; refuse to apply; record what was asked | `Scripted`, with `Asked`: `ferroday_cage_testkit::delegate` in an integration suite, `idmap::testing` in a unit test, both from `scripted_delegate!` |
| Encode a POSIX access control list, set or read an extended attribute, or ask whether a filesystem holds one, in a test | `ferroday_cage_testkit::xattr` |
| Hold an error to leaving its cause to `source()` in a test, its message and the rendered chain alike | `ferroday_cage_testkit::causes::assert_layered`, over an error whose chain ends in `causes::os_error`, in the tests of the module that defines the error |
| Lay an overlay whiteout into an upper by hand in a test, or read one a run left, or mark a directory opaque, or wait out the margin an apply holds a lower's changes to before making the upper | `ferroday_cage_testkit::overlay::whiteout`, `overlay::is_whiteout`, `overlay::opaque`, `overlay::settle` |
| What did a run leave in a directory, and with which permission bits, in a test? | `ferroday_cage_testkit::scratch::entries`, the names it holds, sorted, and `scratch::mode_of`, an entry's permission bits without following a link at it |
| Give an entry a mode in a test, whatever the umask | `ferroday_cage_testkit::scratch::set_mode` |
| Write a tar archive for a test to read, a pax extended header among its members | `ferroday_cage_testkit::tar::Tar`, with `Tar::pax` for the header and `tar::pax_record` for each record it holds |
| Compress a document whole with gzip, xz, LZMA or zstd in a test, or state the CRC-32 a fixture carries | `ferroday_cage_testkit::compress`, or `compress::gzip_at` where a test asserts the size, `compress::xz_blocks` for an xz file of several blocks, and `compress::crc32` for the checksum |
| Hold a text a test renders of what the code does to the file that records it, or rewrite the file | `ferroday_cage_testkit::record::as_recorded`, which rewrites it under `FERRODAY_CAGE_BLESS` |

#### Tests: running and waiting

| The question | The answer |
| --- | --- |
| Which IPv4 address of the host's own does a test reach a server on through the network stack? | the testkit's `require::routable_v4` |
| Skip a test the host cannot run, or fail it where a `REQUIRE` variable says it must run | `ferroday_cage_testkit::require` |
| Does the filesystem a test's scratch tree is on hold access control lists, or `user.` attributes? | `ferroday_cage_testkit::require::acls` and `require::user_attributes`, which report the skip where it does not, or `xattr::holds_acls` and `xattr::holds_user_attributes` for a test that goes on either way |
| A sandbox running a shell script in a test, with nothing else set, or one that keeps running, an observer that keeps what it writes or the milestones of its launch, and its outcome within a patience, killed past it | `ferroday_cage_testkit::sandbox::shell`, `sandbox::sleeper`, `sandbox::Collect`, `sandbox::Milestones`, `sandbox::outcome_within` |
| Play the user at a pseudoterminal in a test | `ferroday_cage_testkit::pty` |
| Wait in a test until a descriptor is readable or a deadline passes | `ferroday_cage_testkit::fd::readable_by`, which answers whether it became readable, for the caller to assert |
| Wait in a test until a reset its peer sent has reached a socket | `ferroday_cage_testkit::fd::failed_by`, since the loopback delivers late on a busy host |
| Wait in a test until a connect started without waiting has concluded | `ferroday_cage_testkit::fd::writable_by` |
| Wait in a test until all a peer sent, and its end of stream, has reached a socket | `ferroday_cage_testkit::fd::finished_by` |
| Wait in a test until so many connections wait at a listener to be accepted | `ferroday_cage_testkit::net::waiting_connections`, asked through `wait::until`, since a listener's readability says only that one waits |
| Wait in a test until a pipe whose read end it dropped has no reader left | `ferroday_cage_testkit::fd::readerless_by`, since a process another test forks holds a copy of the read end until it execs |
| Wait in a test until something another thread or process brings about holds: a thread ended, a process's state, a file there | `ferroday_cage_testkit::wait::until`, which fails the test past a patience, saying what went wrong; `wait::within`, which answers whether it held, for a caller with something to do before it fails |
| Run a probe with its standard descriptors closed, and put them back | `ferroday_cage_testkit::fd::with_standard_streams_closed`, and `fd::is_open` to ask of one without opening another |
| Run a host process in a test, failing the test past a deadline | `ferroday_cage_testkit::process::run_bounded`, or `spawn_grouped` then `finish_bounded` |
| Run one test of the test binary again, as a process of its own | `ferroday_cage_testkit::process::rerun`, `process::rerun_ignoring` where it starts with a signal ignored, or `process::rerun_args` for one a sandbox starts, each given the test's name by `test_name!` |
| Run a test as a probe, inside a sandbox, under a profile or with its descriptors closed, and read what it reported | `ferroday_cage_testkit::probe`: `asked`, `report`, `report_errno` and `done` in the probe, and `outcomes` or `outcomes_of` in the test that started it, which hold it to exiting successfully. The library's suites start one with `common::probing`, `probing_host_root`, `probing_restriction` or `probe_exec` and read it with `probe_outcomes`; `fcage`'s start one with `common::probing` |
| Run the `fcage` under test in its integration tests, or read the events a run wrote | `common::fcage`, which runs it within `common::PATIENCE` with standard input null and the other two captured, or `common::fcage_path` and `PATIENCE` for a run a test shapes itself; `common::BUILT` for the built one where the suite tests an installed one and a test needs `fcage` as a tool no profile attaches to; `common::events_in` and `events_of`, which hold each event to naming its kind, and `kinds` |
| Interrupt a call a thread is blocked in, in a unit test | `mechanism::sys::interruption::interrupt` |
| What does a process's `stat` record say of it in a test: its processor time, its state, its parent, its process group, its program's name, its controlling terminal? | `ferroday_cage_testkit::process::cpu_ticks`, `thread_ticks`, `process_state`, `process_parent`, `process_group_of`, `process_name`, `controlling_terminal` |
| Name a child process of a test's to a system call | `ferroday_cage_testkit::process::pid_of` |
| Bind or connect to a unix socket in a scratch directory, however deep it is | `ferroday_cage_testkit::scratch::through_descriptor`, the directory's path through a descriptor for it |
| Hold a process to sleeping rather than spinning in a test | `ferroday_cage_testkit::process::idle_over`, which watches its processor time over a window |
| Hold a thread of a process to waiting for what it serves, rather than waking at intervals to look, in a test | `ferroday_cage_testkit::process::thread_sleeps`, how often the thread of that name has slept, read before and after a window |
| Wait in a sandbox's script until a listener it started is up | `common::await_listener` in the library's suites, shell commands that read the kernel's list of listeners and spend no connection |
| Read a field of the `status` record a command in a sandbox printed | `ferroday_cage_testkit::process::status_field` |

#### What holds the table to the code

Two guards hold the table to the code, and each covers what the other cannot:

- `clippy.toml` names the primitives whose second *call* is the drift, with the
  answer in the diagnostic. A site the answer genuinely does not cover carries
  `#[expect(clippy::disallowed_methods)]` and a comment saying which part does
  not fit.
- `tools/idioms.toml` records where the shapes clippy cannot see occur today,
  and `tools/check-idioms.py` fails on any difference. Those shapes are an
  operator, a hand-written split, a formatted URL. It is not a ban. A new site is
  sometimes right, and is then recorded there with its reason. That is the same
  convention in a file rather than a doc comment. A reason that says only what a
  site is not leaves its own question open: once a second site answers that
  question, it is one the workspace answers once, with a row here.

Neither guard decides anything. What they buy is that a second answer is
*chosen*, in a diff a reviewer can see.

A third holds the table itself. `tools/check-vocabulary.py` reads every name an
answer writes as code and fails on one the crates' source does not hold, unless
`tools/vocabulary.toml` records it as another's: the kernel's, the standard
library's, a dependency's written without its crate. It fails on a question
asked twice. It cannot tell whether a path that exists is the right answer to
its question, which stays a reviewer's to read.

## Commit messages

Write in the imperative mood, describing the change in the repository's own
terms. Say what the code now does, not what a task list called it. A body
explaining the reasoning is welcome where the reasoning is not obvious.

## License

<!-- prose-lint: off -- license text, quoted verbatim. -->

The project is dual-licensed under Apache-2.0 and MIT. Unless you state
otherwise, any contribution you intentionally submit for inclusion, as defined
in the Apache-2.0 license, is dual-licensed the same way, with no additional
terms or conditions.

<!-- prose-lint: on -->
