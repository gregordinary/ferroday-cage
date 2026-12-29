# Identity maps

Every sandbox runs in a user namespace. The namespace's identity map decides
which user and group ids exist there, and which host ids they stand for. That
controls which owners `chown` can set and which users a build can switch to. It
also decides who owns the files that the sandbox writes on the host.

The default is the **single-identity map**. Root inside the sandbox is your own
user outside, and no other id exists. It works everywhere the sandbox itself
works, and costs nothing.

Having only one id has two effects. Host files that belong to anyone else show
up as owned by the overflow id (`nobody`). Changing a file's owner to any other
id fails with `EINVAL`, because the namespace has no way to represent that id.
Most commands never notice, but packaging tools do. A Debian maintainer script
that runs `chown root:mail` fails, and so does portage when it gives its state
to the `portage` user.

If you need more ids, use a **range map**:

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

With this map, root inside the sandbox is still your user. The ids from 1 upward
are your subordinate allocation, which is 65536 ids on a typical host. `chown`
and `setgroups` work, and other users really exist.

## What the kernel permits

The kernel limits who can write an identity map, and that explains much of the
rest of this chapter:

- An unprivileged process can write its own map only as **one line, for one id,
  which must be its own effective id**. That's the single-identity map.
- Any other map has to be written **from outside** the new namespace, by a
  process with `CAP_SETUID` and `CAP_SETGID` over the parent namespace. Even a
  process that was privileged before it created the namespace can't do it from
  inside. Capabilities apply to a namespace's descendants and never to its
  ancestors.
- A map can be written **only once**. You can't start with a small map and
  extend it later.

The library handles this for you. For the single-identity map, the launch stage
writes the map itself. For a range map, the launch stage creates the namespace
and then waits, while the map is written for it from outside. By the time you
can see a launch, its map is always complete.

## The nested map

The command runs in a second user namespace, nested inside the sandbox's own.
That's what locks the flags of the sandbox's mounts, as [The nested user
namespace](how-the-sandbox-is-built.md#the-nested-user-namespace) explains. The
nested namespace needs a map too, and the library works it out for you.

The nested map refers to the ids of the namespace above it, not to the host's.
It maps every id to itself: each `inside outside count` line of the sandbox's
map becomes `inside inside count`. The command therefore sees the same ids that
the sandbox has, and `id` reports the same thing.

The same kernel rules decide who writes it:

- **Under the single-identity map**, the nested map is the single line `0 0 1`,
  so the command writes it itself. A [presented
  identity](#presenting-the-caller-as-another-identity) changes only the inside
  id.
- **Under a range map**, the writer has to be root in the sandbox's own
  namespace. That's the sandbox's init, or the launch stage if there is no PID
  namespace. It waits until the command has created the nested namespace, writes
  the map, and lets the command continue. Your program can't write it, because
  it isn't in that namespace, and no `IdMapper` is involved.

### When the nested map needs a procfs

The map files are part of a procfs, so writing the nested map usually needs one
in the sandbox. The default mounts include one. This matters if you turn off the
managed mounts or `mount_proc`, or change what is at `/proc`. If the sandbox
then lacks the procfs it needs, `build` fails with
`ConfigError::NestedUsernsNeedsProcfs`.

What's needed depends on who writes the map:

| Identity map | What the sandbox needs |
| --- | --- |
| Single-identity | Any procfs, including a bind of the host's |
| Range map, with a PID namespace | A fresh procfs. A bind of the host's doesn't work, because the writer looks up the command by its PID in the sandbox's own namespace |
| Range map, with `pid_namespace(false)` | Nothing. The launch stage writes the map from outside, and opens the host's `/proc` before the root changes. You can use this with `managed_mounts(false)` |

The procfs also has to be a whole one. `build` refuses a bind of only part of
one, such as `/proc/sys`, with the same error. It has to be writable too. For a
procfs that ends up read-only, the error is
`ConfigError::NestedUsernsProcfsReadOnly`, which says where it is.

## Delegates

A range map is written by a *delegate*, which is any type that implements the
`IdMapper` trait. It has two methods:

- `resolve` runs during `build` and returns the ranges that the delegate can
  provide. If a map isn't possible, you get a configuration error instead of a
  failed launch.
- `apply` runs during each launch, and writes the map for the waiting launch
  stage.

The library includes two delegates. If you don't configure one, it tries them in
this order:

1. **`DirectMapper`** writes the map from your own process, without any other
   program. It works if your program already has `CAP_SETUID` and `CAP_SETGID`
   in its user namespace. That's the case if it runs as root, inside a rootless
   container, or inside another sandbox with a range map. It only handles
   explicit ranges, because it can't look up a subordinate allocation. A map
   whose outside ids include uid 0 also needs `CAP_SETFCAP`, since Linux 5.12.
   `resolve` refuses a map that your program isn't allowed to write.
2. **`SubidMapper`** runs `newuidmap` and `newgidmap`, the privileged helpers
   from the shadow suite. Rootless container runtimes use them too, and they're
   the only way for an ordinary user on an ordinary host to get a range map. It
   needs the `subid` feature. The feature is off by default because it's the
   only part of the library that runs other programs on the host.

`SubidMapper` looks for the helpers in the absolute entries of `PATH` and checks
that they can work. A launch runs the same ones it checked. The helpers, and the
tools that read the allocation, don't see any of your environment except `PATH`.

The library never replaces a range map with a weaker one. If neither delegate
can provide what you asked for, `build` fails, and the error gives each
delegate's reason, including what the host is missing. If you want the
single-identity map, ask for that.

### Writing your own delegate

If your site has its own way to set up maps, such as a privileged broker,
implement `IdMapper` and pass it to [`CageBuilder::id_mapper`]. The library's
own delegates aren't used then.

A delegate must check the ids it's asked for. It decides which host ids a
sandbox gets, and the request can come from an untrusted profile. The restricted
policy allows a range `identity-map` and a `run-as` identity. If a privileged
delegate maps whatever it's asked to, a profile can map host root into the
sandbox.

The library's own delegates make this check in `resolve`. `DirectMapper` checks
the outside ids against your program's capabilities and its namespace's map.
`SubidMapper` allows only your own id and the ones in your subordinate
allocation.

Every builder that sets up a range map has an `id_mapper` method, and they all
accept the same delegate. The Debian and Alpine provisioners use it for the
sandboxes that run package scripts. To keep a tree's ownership correct, use the
same delegate again when you export the tree, copy into it, or remove it. Each
builder takes the delegate by value. To share one between several builders, put
it in an `Arc` and give each builder a clone.

## The subordinate allocation

`IdentityMap::Subordinate` asks for root plus all the subordinate ids that you
have been given, as the delegate reports them. Your own id becomes 0 inside, and
your allocated ranges follow in order from 1.

An administrator gives each user an allocation in `/etc/subuid` and
`/etc/subgid`, with `usermod --add-subuids` and `--add-subgids`. A site's
directory service can provide it too, because subordinate ids are an NSS
database, like `passwd`.

For that reason, the library asks `getsubids`, which uses the same sources as
the helpers. If `getsubids` isn't installed, it reads the files directly, but
only if the host's `nsswitch.conf` lists no other `subid` source. Otherwise
`build` fails, so an allocation from a directory service is never missed. The
shadow suite follows the same rule about `nsswitch.conf`.

Each `build` reads the allocation again. The Debian and Alpine provisioners
start many sandboxes in one run, so they read it once, before they download
anything, and use the same map for the whole run. If you take away ids during a
run that the map uses, `newuidmap` or `newgidmap` refuses the map at the next
sandbox, and the run fails. A delegate that you wrote yourself is asked for
every sandbox.

### Explicit ranges

To choose the exact map yourself, list its ranges:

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

Both lists must map id 0 inside, because the sandbox is built as root. `build`
also checks the kernel's limits:

- Ranges can't overlap, be empty, or wrap around.
- Each map can have at most 340 ranges.
- The map's text, with one line for each range, must be shorter than a memory
  page. With 4 KiB pages, that limit can come first, at about 270 ranges of
  six-digit ids.

## Host requirements

The single-identity map needs nothing beyond what the sandbox itself needs. The
`subid` feature needs the shadow suite's helpers. The package has a different
name on each distribution:

| Host | Package |
| --- | --- |
| Debian, Devuan, Ubuntu | `uidmap` |
| Alpine | `shadow-subids` |
| Gentoo | `sys-apps/shadow` |
| Void | `shadow` |

To find out whether a host is ready, call [`host::range_map_blocker`]. If
something prevents a range map, it says what, and how to fix it. `SubidMapper`
checks the same conditions during `build` and reports them in the same words, so
a provisioner fails before it downloads anything.

The helpers can't provide a range map if:

- Your program runs under `no_new_privs`, which stops the helpers from gaining
  their privilege.
- A helper is missing. This is common if a container runtime was installed
  without its recommended packages.
- A helper has lost its privilege, or is on a filesystem mounted `nosuid`, which
  ignores both setuid bits and file capabilities.
- `/etc/subuid` or `/etc/subgid` is a symbolic link, or you have no allocation.

None of this matters if your program can write the map directly, as
[`DirectMapper`](#delegates) does.

The helpers don't have to be setuid. Several distributions give them file
capabilities instead, and that works just as well. Each helper then needs only
the capability for its own map, `CAP_SETUID` or `CAP_SETGID`, which is how
shadow installs them.

Linux also requires `CAP_SETFCAP` for a uid map whose outside ids include uid 0
of the parent namespace. That only happens if you run as root, and the helper
then gets its capabilities from you and not from the file.

Without the `subid` feature, `build` refuses `Subordinate` unless you configure
a delegate that reports an allocation.

## Ownership on the host

The ids in a range map are real host ids. If the sandbox gives a file to id 250,
the file on the host belongs to your 250th subordinate id, such as `100249`.

This matters when you delete the tree. Deleting a file needs write permission on
the directory that contains it, so `rm -rf` fails on a *directory* that the
sandbox gave to another id. Portage's state directories, a service's `/var/lib`
tree and a user's home are common examples. Rootless container storage behaves
the same way.

[`provision::remove`] can delete such a tree. It tries an ordinary removal
first. If ownership prevents that, it enters the subordinate map, where the ids
are its own, and deletes the tree from there. For a tree written under your own
delegate, use the [`Remove`](provisioning.md#removing-a-rootfs) builder. `fcage`
does the same from a shell:

```sh
fcage --remove-rootfs ./rootfs
```

`--remove-rootfs` assumes the subordinate map. If the tree was written under a
different one, add `--identity-map`. If you have neither the library nor
`fcage`, run `unshare --map-root-user --map-auto rm -rf ./rootfs`.

## Running as a non-root identity

With a range map, other users exist. To run the command as one of them, use
`run_as`:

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

The command has this identity from its first instruction, and the processes it
starts inherit it. The switch happens as part of the hardening steps. It comes
after the securebits, no-new-privileges and Landlock, and before the capability
drop and the seccomp filter.

`build` refuses an id that isn't in the identity map. Supplementary groups also
need a gid map with more than your own gid in it. With only that one gid,
`setgroups` is turned off for good. The single-identity map does that, and so
does `newgidmap` when it writes a gid map with just your gid. The command then
keeps the groups it inherited, and `build` refuses a run-as identity that lists
groups.

### Setuid files and no-new-privileges

A run-as identity also turns on no-new-privileges, in every build of the library
and whatever other settings you use. Without it, the command could become root
inside the sandbox again by running a setuid program.

Provisioned trees contain such programs, because the provisioners keep a tree's
permission bits as they are. Some are setuid and owned by the sandbox's root,
and others have file capabilities. The root filesystem is mounted
[`nosuid`](how-the-sandbox-is-built.md#the-root-is-nosuid), so they have no
effect there. But your own binds and raw mounts keep the flags of their source.
Before Linux 5.12, so do any mounts that came along with the root filesystem's
bind. No-new-privileges covers those cases, and every process that the command
starts inherits it.

### Capabilities

What happens to the command's capabilities depends on what you ask to keep:

- **Nothing kept.** This is the default. The kernel clears the command's
  capabilities when it switches to a non-root uid, and that is what makes the
  non-root identity a boundary.
- **Some kept.** The command runs as the non-root identity with exactly those
  capabilities, in its permitted, effective and ambient sets. To make that
  possible, the launch sets and locks `SECBIT_NO_SETUID_FIXUP` before the
  switch. The command can't change it back.
- **`CAP_SETUID`, `CAP_SETGID` or `CAP_SETPCAP` kept.** `build` refuses this and
  says which one is the problem. The command could use any of them to become uid
  0 again, so the identity wouldn't be a boundary.

## Presenting the caller as another identity

Some programs behave differently as root, and some refuse to run as root at all.
Under the single-identity map, the command has only one id, yours, and sees it
as root. `present_as` shows it as another uid and gid instead:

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

`PresentedIdentity::Own` uses the ids you have on the host. If the sandbox binds
the host's `/etc`, the command then finds your account there. With `fcage`, the
flag is `--present-as 1000:1000` or `--present-as own`.

The sandbox is still built as root inside. Only the nested map is different: its
one line is `1000 0 1` instead of `0 0 1`. The command can still write that
itself, because the kernel's one-id rule only limits the outside id.

The command has the identity from its first instruction, without a switch. `id`
reports it, and your files appear as the command's own. No id maps to uid 0, so
the command can't become root inside. It has no capabilities after its `execve`
except the ones you choose to keep, which are passed on in the ambient set. Like
a run-as identity, a presented identity turns on no-new-privileges.

`build` refuses some combinations:

- A presented uid of 0, with `ConfigError::PresentAsRoot`. That includes `own`
  if you are root on the host.
- A presented identity together with a range map, which has ids of its own to
  run as.
- A `run_as` identity that differs from the presented one. The command already
  has the presented one.

### It isn't a boundary

A presented identity changes nothing on the host, where the command is still
you. It owns every file you own, including a root filesystem that you created,
and the files it writes belong to you.

To stop the command from writing to a plain root filesystem, use one of these:

- [`read_only_rootfs`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.read_only_rootfs),
  which makes the whole root read-only. The mounts over it, such as `/tmp` and
  your binds, keep their own settings.
- An [empty root](how-the-sandbox-is-built.md#an-empty-root), put together from
  read-only binds.
- A read-only bind over each part that the command must not write.
- A read-only [Landlock grant](hardening.md#landlock-filesystem-rules) for the
  root filesystem.
- A range map, with `run_as` to switch to another id.

## Profiles

With the `serde` feature, a profile can set the identity map and the run-as
identity:

```toml
rootfs = "/srv/rootfs/gentoo"
command = "/usr/bin/emerge"
identity-map = "subordinate"

[run-as]
uid = 250
gid = 250
groups = [250]
```

List explicit ranges like this:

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

A presented identity is a string, either `own` or `UID:GID`. It only works with
the single-identity map:

```toml
present-as = "own"
```

Every build of the library can load all of these. `build` then checks whether a
delegate can provide the map. For example, take a profile that asks for
`subordinate` when the `subid` feature is off. `build` refuses it unless you
have configured a delegate that reports an allocation. The library never
replaces a profile's identity map with a weaker one.

A delegate is code, so it can't be part of a profile.

[`CageBuilder::id_mapper`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.id_mapper
[`host::range_map_blocker`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.range_map_blocker.html
[`provision::remove`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/fn.remove.html
