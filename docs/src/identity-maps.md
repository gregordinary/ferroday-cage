# Identity maps

Every sandbox runs inside a user namespace, and the namespace's identity map
decides which uids and gids exist there and which host ids they are. The map
is part of who the sandbox *is*: it governs what `chown` can name, which
users a build can drop to, and what ownership the sandbox's writes leave on
the host.

The default map is the **single-identity map**: root inside is the calling
user outside, and no other id exists. It costs nothing and works everywhere
the sandbox itself works. Its limits follow directly from having one id:
reads of host files owned by anyone else present the overflow id (`nobody`),
and changing a file's ownership to any other id fails with `EINVAL`, because
the namespace cannot represent the id at all. Most commands never notice.
Packaging tools do — a Debian maintainer script's `chown root:mail`, or
portage chowning its state to the `portage` user, fails outright.

A **range map** removes the limit by giving the sandbox more ids:

```rust,no_run
use ferroday_cage::{Cage, IdentityMap};

# fn main() -> ferroday_cage::Result<()> {
let cage = Cage::builder()
    .rootfs("/srv/rootfs/gentoo")
    .command("/usr/bin/emerge")
    .identity_map(IdentityMap::Subordinate)
    .build()?;
# Ok(())
# }
```

Inside a subordinate-mapped sandbox, root is still the calling user, and
inside ids from 1 onward are the user's subordinate allocation — 65536 ids
on a typically configured host. `chown` succeeds, `setgroups` works, and
users other than root genuinely exist.

## What the kernel permits

The map shapes the design because the kernel constrains who may write it:

- An unprivileged process writing its own map may write **exactly one line,
  of exactly one id, naming its own effective id** — the single-identity
  map, and nothing else.
- Any richer map must be written **from outside** the new namespace, by a
  process holding `CAP_SETUID` and `CAP_SETGID` over its parent. This is
  true even of a process that was privileged before it unshared:
  capabilities extend to a namespace's descendants, never to its ancestors.
- The map files are **write-once**. There is no establish-then-extend path,
  so whichever party applies the map applies all of it, once.

The launch accounts for this internally. The single-identity map is written
by the launch stage itself, in process. For a range map, the launch stage
unshares and then blocks at an internal gate while the caller's side writes
the map against its pid, and only then proceeds — so by the time a launch is
observable, its namespace is always fully mapped.

## The nested map

The command runs one user namespace deeper than the sandbox: it enters a
nested one before it hardens, which is what locks the flags of the mounts the
sandbox established (see [The nested user
namespace](how-the-sandbox-is-built.md#the-nested-user-namespace)). That
namespace needs a map of its own, and the library composes it rather than
asking for one.

A nested namespace maps against its parent's id space, not the host's, so the
map that leaves the command's view unchanged is the parent map reflected onto
its own inside ids: for each extent `inside outside count`, a line
`inside inside count`. Every id the sandbox could represent is still
representable, under the same name, and `id` inside reports what it reported
before.

The same kernel rules decide who writes it. Under the single-identity map the
nested map is `0 0 1` — one line, of one id, naming the writer's own effective
id — so the command writes it itself. A [presented
identity](#presenting-the-caller-as-another-identity) changes only its inside
id. Under a range map it cannot, and neither
can the host caller, which owns the sandbox's user namespace but is not inside
it: the writer has to be root of the namespace the nested one is a child of,
which is the sandbox init (or, without a PID namespace, the launch stage). That
process creates a gate immediately before it forks the command, writes the map
when the command signals that it has unshared, and releases it. No delegate of
the caller's is involved, and the `IdMapper` seam below is not consulted.

The map files are reached through a procfs, so establishing the nested map
generally requires one, and a profile that mounts none is refused at `build` with
`ConfigError::NestedUsernsNeedsProcfs`. The managed profile mounts one by
default, so this arises only for a profile that opts out of the managed mounts
and supplies no procfs of its own. The map files are written, and named from
the procfs's root. A procfs that ends up read-only, or a bind of a tree inside
one such as `/proc/sys`, is refused the same way.

The requirement follows the route the map takes, not the fact of nesting. A
self-written map — the single-identity tier — needs one, and any procfs serves,
since a process reaches its own map files through `self`. A delegated map inside
a PID namespace needs one too, and that one must be a *fresh* instance rather
than a bind of the host's: the delegate names the command by a pid of the
sandbox's own PID namespace, which a bound procfs from outside does not index.
A delegated map with `pid_namespace(false)` needs none — the delegate is then
the launch stage, outside the sandbox, which opens the host's `/proc` before the
pivot — so a range map composes with `managed_mounts(false)`.

## Delegates

Who writes a range map is a public seam: the `IdMapper` trait. An
implementation answers two questions — `resolve`, called at `build`, reports
the ranges it can provide, so an unsatisfiable map is a configuration error
rather than a launch failure; `apply`, called during each launch, writes the
map against the gated launch stage. The library bundles two delegates and
consults them in order when none is configured:

- **`DirectMapper`** writes the map itself — pure Rust, in process.
  It works when the caller already holds `CAP_SETUID` and `CAP_SETGID` over
  its own user namespace: running as root, or running inside another
  range-mapped namespace. The second case matters more than it may appear —
  a cage nested inside a range-mapped cage, or inside a rootless container,
  establishes its range map this way, entirely on its own. A map whose outside
  ids include uid 0 also needs `CAP_SETFCAP`, which Linux 5.12 added to the
  kernel's rule, and `resolve` refuses one the caller cannot write.
- **`SubidMapper`**, behind the `subid` feature, executes the shadow suite's
  privileged `newuidmap` and `newgidmap` helpers — the standard
  subordinate-id mechanism every rootless container runtime uses, and the
  only route to a range map for an ordinary unprivileged caller on an
  ordinary host. This is the one place the crate executes an external
  binary, which is why it is a non-default feature: it keeps the default
  build self-contained. `resolve` finds the helpers among the absolute entries
  of `PATH` and judges whether they can work, and `apply` runs the ones it
  judged. They, and the tools the allocation is read with, see nothing of the
  caller's environment but `PATH`.

A caller with site-specific machinery — a privileged broker of its own, a
different helper — supplies its own implementation through
[`CageBuilder::id_mapper`], and the bundled delegates step aside.

A delegate decides which host ids a sandbox holds, so it holds each request to
the caller's own authority. The request can come from an untrusted profile: a
range `identity-map` and a `run-as` identity pass the restricted policy. The
bundled delegates check the outside ids in `resolve` and refuse the rest:
`DirectMapper` against the caller's capabilities and its namespace's map, and
`SubidMapper` against the subordinate allocation. A delegate with privilege of
its own must check them too. One that maps whatever it is asked lets a profile
map host root into the sandbox.

Every builder that establishes a range map takes the same delegate, through an
`id_mapper` of its own. The Debian and Alpine provisioners launch their package
scripts' sandboxes through it. A tree built under it is exported, copied into,
and removed through it too, so its ownership round-trips. Each builder takes the
delegate by value and keeps it. An `Arc` of a delegate is a delegate too, so one
instance is shared by passing each builder a clone of the `Arc`.

The fallback is **between delegates, never between tiers**. A range request
no delegate can satisfy fails at `build`, naming each delegate's refusal and
the host condition responsible; it is never quietly downgraded to the
single-identity map. An identity posture that silently becomes something
weaker is worse than one that fails — a caller who wants the single-identity
map asks for it by name.

## The subordinate allocation

`IdentityMap::Subordinate` requests root plus the caller's whole subordinate
allocation, as the delegate reports it. The composed map is the caller's own
id at inside-id 0, then inside ids from 1 onward covering each allocated
range in order.

The allocation is the administrator's delegation, granted per user in
`/etc/subuid` and `/etc/subgid` (`usermod --add-subuids` manages it) — or by
a site's directory service, since subordinate ids are an NSS database like
`passwd`. The library therefore does not simply parse the files: it queries
`getsubids`, which consults the same sources the helpers do, and reads the
files directly only on hosts whose `nsswitch.conf` names no other `subid`
source — the same rule the shadow suite itself follows, so the fallback can
never miss a directory-provided allocation.

Explicit ranges are the alternative when the exact shape matters:

```rust,no_run
use ferroday_cage::{Cage, IdRange, IdentityMap};

# fn main() -> ferroday_cage::Result<()> {
let cage = Cage::builder()
    .rootfs("/srv/rootfs")
    .command("/bin/sh")
    .identity_map(IdentityMap::ranges(
        vec![
            IdRange { inside: 0, outside: 1000, count: 1 },
            IdRange { inside: 1, outside: 100000, count: 999 },
        ],
        vec![
            IdRange { inside: 0, outside: 1000, count: 1 },
            IdRange { inside: 1, outside: 100000, count: 999 },
        ],
    ))
    .build()?;
# Ok(())
# }
```

Both lists must map inside-id 0 — the sandbox is built as root inside — and
stay within the kernel's limits, which `build` checks: no overlaps, no zero
or wrapping extents, at most 340 extents per map. The map's text, a line for each
extent, must also be shorter than a page. A host with 4 KiB pages can reach that
limit first, at about 270 extents of six-digit ids.

## Host requirements

The single-identity map has no requirements beyond the sandbox's own. The
delegated tier needs the shadow suite's subordinate-id helpers, whose
package differs by distribution:

| Host | Package |
| --- | --- |
| Debian, Devuan, Ubuntu | `uidmap` |
| Alpine | `shadow-subids` |
| Gentoo | `sys-apps/shadow` |
| Void | `shadow` |

The helpers are not always setuid: several distributions grant them file
capabilities instead, which works equally well, and
[`host::range_map_blocker`] probes for a *working* helper rather than a mode
bit. The probe names whichever condition blocks a range map, with the remedy
in the message. `SubidMapper` refuses a range map at `build` on the same
conditions, in the same words, so a provisioner refuses one before it downloads
anything:

- A caller running under `no_new_privs`, under which no helper gains its
  privilege.
- A missing helper, commonly a container runtime installed without its
  recommended packages.
- A helper stripped of its privilege, or one on a filesystem mounted `nosuid`,
  which honours neither a setuid bit nor a file capability.
- A symlinked subordinate file, or an absent allocation.

A file-capability helper needs only the capability its map file asks for,
`CAP_SETUID` or `CAP_SETGID`, which is how shadow installs them. Linux also
wants `CAP_SETFCAP` for a uid map that names the parent namespace's uid 0 among
its outside ids. Only a root caller's own uid is that, and a root caller's
helper gains its capabilities from the caller rather than from the file.

Without the `subid` feature, `Subordinate` needs a configured delegate that
reports an allocation, and `build` refuses it without one.

## Ownership on the host

Range-mapped ids are real, and that reaches the host: a file the sandbox
chowns to inside-id 250 is owned by the 250th subordinate id outside —
`100249`, say. That is the point, and it has one operational consequence.
Deleting a file needs write permission on its containing directory, so a
*directory* the sandbox chowned to a non-root id — portage's state
directories, a service's `/var/lib` tree, a user's home — refuses the plain
caller's `rm -rf`, which is how rootless container storage has always
behaved. [`provision::remove`] handles it: plain removal first, and where
ownership refuses it, the same map is re-entered and the tree deleted from
inside, where the ids are the caller's own. At a shell prompt, `fcage` removes
the same tree:

```sh
fcage --remove-rootfs ./rootfs
```

The flag takes the map the tree was provisioned under and defaults to the
subordinate one, so `--identity-map` is needed only for a tree written under
another. Without either, the manual form every rootless runtime documents is
`unshare --map-auto rm -rf ./rootfs`.

## Running as a non-root identity

A range map makes non-root identities exist; `run_as` makes the command one
of them:

```rust,no_run
use ferroday_cage::{Cage, Identity, IdentityMap};

# fn main() -> ferroday_cage::Result<()> {
let cage = Cage::builder()
    .rootfs("/srv/rootfs")
    .command("/usr/bin/id")
    .identity_map(IdentityMap::Subordinate)
    .run_as(Identity::new(250, 250).groups([250, 100]))
    .build()?;
# Ok(())
# }
```

The switch sits within the hardening layer, after securebits, no-new-privileges,
and Landlock and before the capability drop and the seccomp filter, so the
command holds the identity from its first instruction and its descendants
inherit it. Every id must be contained in the identity map —
`build` rejects one that is not. Supplementary groups additionally require a
gid map wider than the caller's own gid. A gid map of that gid alone is the
single-identity map's, which is established by denying `setgroups` permanently.
`newgidmap` denies it too when it writes a range map whose gid list is that one
extent. Under such a map the command keeps the group list it inherited, and
`build` refuses a run-as identity that names groups.

A run-as identity also sets no-new-privileges, in every build of the library
and whatever else the sandbox requests. The cleared capability set is only half
of the boundary. The provisioners apply a tree's permission bits verbatim, so a
tree ships set-user-ID binaries and file capabilities owned by in-namespace
uid 0. The root is mounted
[`nosuid`](how-the-sandbox-is-built.md#the-root-is-nosuid), which disarms them
in the root filesystem itself.

A caller's own bind or raw mount keeps its source's flags, though. Below Linux
5.12, so does every mount the root filesystem's bind carried along. Without the
flag, the non-root command executes such a binary on one of them and is root
inside again. The flag is inherited across `execve` and by every process the
command starts.

Capabilities interact with the switch in three ways:

- **No keep request.** The kernel clears the command's capabilities across
  the transition to a non-zero uid. This is the boundary a non-root
  identity exists to draw, and the default.
- **A kept capability set.** The launch locks `SECBIT_NO_SETUID_FIXUP`
  before the switch, so the kept set survives it: the command runs as the
  non-root identity holding exactly the kept capabilities, in its permitted,
  effective, and ambient sets. The securebit is locked, so the command
  cannot restore the default fixup behavior.
- **A kept set-id capability.** Retaining `CAP_SETUID`, `CAP_SETGID`, or
  `CAP_SETPCAP` alongside a non-root identity would let the command return
  to the mapped uid 0 — an identity that is not a boundary at all — and is
  rejected at `build` by name.

## Presenting the caller as another identity

Some programs behave differently as root, and some refuse to run as root at
all. Under the single-identity map the command sees its one id, the caller, as
root. `present_as` shows the caller to the command as another uid and gid
instead:

```rust,no_run
use ferroday_cage::{Cage, PresentedIdentity};

# fn main() -> ferroday_cage::Result<()> {
let cage = Cage::builder()
    .rootfs("/srv/rootfs")
    .command("/usr/bin/id")
    .present_as(PresentedIdentity::ids(1000, 1000))
    .build()?;
# Ok(())
# }
```

`PresentedIdentity::Own` presents the caller as the ids the host knows it by. A
sandbox that binds the host's `/etc` then finds the caller's account there. On
the command line the flag is `--present-as 1000:1000` or `--present-as own`.

The sandbox is still built as root inside. Only the nested map changes: its one
extent reads `1000 0 1` rather than `0 0 1`. The kernel admits the command's own
write of it, because the one-id exception constrains only the outside id.

The command runs as that identity from its first instruction, with no switch. `id`
reports it, and files the caller owns read as its own. Nothing maps uid 0, so
the command cannot become root inside. `build` refuses a presented uid of 0 with
`ConfigError::PresentAsRoot`, and that includes `own` for a caller that is the
host's root. The command holds no capability across its `execve` beyond a kept
set, which the ambient set carries. A presented identity sets
no-new-privileges, as a run-as identity does.

This is a presentation, not a boundary. On the host the command is still the
caller. It owns every file the caller owns, a root filesystem the caller
provisioned among them, and what it writes belongs to the caller. A mount target
of `/` is refused, so a plain root filesystem cannot be mounted read-only whole.
A command that must not write it is kept from it one of these ways:

- An [empty root](how-the-sandbox-is-built.md#an-empty-root) composed from
  read-only binds.
- A read-only bind over each part of the root filesystem it must not write.
- A read-only [Landlock grant](hardening.md#landlock-filesystem-rules) over the
  root filesystem.
- A second id, which only a range map provides, and `run_as` to switch to it.

Under a presented identity, the one identity `run_as` accepts is that one,
which the command already holds. A range map refuses a presented identity at
`build`, since it has ids of its own to run as.

## Profiles

With the `serde` feature the identity map and run-as identity are part of
the profile format:

```toml
rootfs = "/srv/rootfs/gentoo"
command = "/usr/bin/emerge"
identity-map = "subordinate"

[run-as]
uid = 250
gid = 250
groups = [250]
```

Explicit ranges spell out their extents:

```toml
[identity-map.ranges]
uid = [
    { inside = 0, outside = 1000, count = 1 },
    { inside = 1, outside = 100000, count = 65536 },
]
gid = [
    { inside = 0, outside = 1000, count = 1 },
    { inside = 1, outside = 100000, count = 65536 },
]
```

A presented identity is a string, `own` or `UID:GID`, beside the
single-identity map:

```toml
present-as = "own"
```

Every form loads in every build of the library, and `build` decides whether a
delegate can establish it. A profile requesting `subordinate` builds with a
configured delegate that reports an allocation, and is refused at `build`
without one on a build lacking the `subid` feature. A profile's identity
posture is never silently downgraded. The delegate itself is code, not
configuration, and is never part of a profile.

[`CageBuilder::id_mapper`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.id_mapper
[`host::range_map_blocker`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.range_map_blocker.html
[`provision::remove`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/fn.remove.html
