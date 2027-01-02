# Provisioning a rootfs

A sandbox runs in a root filesystem directory that you provide. The `provision`
module helps you create one. A `Provisioner` produces the root filesystem, and
`provision::ensure` puts it at its destination in one atomic step.

```rust,no_run
use ferroday_cage::provision::{self, Tarball};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let rootfs = "/var/cache/myapp/alpine-rootfs";
provision::ensure(rootfs, &mut Tarball::new("alpine-minirootfs-3.24.1-x86_64.tar.gz"))?;

let status = ferroday_cage::Cage::builder()
    .rootfs(rootfs)
    .command("/bin/sh")
    .args(["-c", "cat /etc/alpine-release"])
    .build()?
    .run()?;
# Ok(())
# }
```

## Atomic publication

After `ensure`, the destination directory either doesn't exist or holds a
complete root filesystem. It never holds a partial one:

- If the destination already exists, it's reused and the provisioner doesn't
  run. Only the first launch has to wait for provisioning. Any existing
  directory counts, even an empty one, so don't create the destination yourself.
- Otherwise, the provisioner fills a staging directory beside the destination.
  The staging tree's filesystem is synced, and a single `rename` publishes the
  tree. The rename never replaces anything. If someone creates a directory at
  the destination in the meantime, the run fails and leaves that directory
  alone.
- An interrupted run leaves nothing at the destination, and a crash can't leave
  truncated files behind a completed rename. The next run first deletes whatever
  a crashed run left beside the destination. That can be its staging directory,
  its package cache, or a tree that a removal had set aside but not finished
  deleting.
- Concurrent calls take turns, even from different processes, using a
  `<name>.lock` file beside the destination. One of them provisions, and the
  rest get the published result. Cancelling through an observer also ends the
  wait for the lock. The lock uses `flock`, so keep the destination on a local
  filesystem.

The return value tells you which happened: `Provisioned::Created` or
`Provisioned::Existing`.

The staging directory is created with mode `0755`, whatever your umask is. The
root filesystem keeps that mode unless its provisioner sets another. The staging
directory has no access control list, even if the directory above it has a
default one. Nothing in the tree inherits a list from there. An overlay upper
created by a layered build or a launch is made the same way.

The lock file stays after the call, so that later calls for the same destination
lock the same inode. `provision::remove` deletes it along with the root
filesystem. You can call `remove` even if there's no tree. It still clears the
lock that a failed run left, and the staging directory and package cache of a
run that was killed.

## Who can reach a root

Whatever a sandbox writes into a root is live on the host, and other local users
could take advantage of it in two ways:

- **Setuid files.** If the sandbox makes a file setuid, the file is setuid to
  the host id that owns it. A distribution's own `su` and `passwd` are setuid
  too. Files made by the sandbox's root belong to you. Under a range map, they
  belong to the host id that the map gives the sandbox's owner. Another local
  user who can reach the file can run it as that id, unless the filesystem is
  mounted `nosuid`.
- **World-writable directories.** Every root has at least one, `/tmp`. Any local
  user who can reach it can write into it, and the sandbox reads what they put
  there.

Inside the sandbox, the root is mounted `nosuid`, so a setuid bit has no effect
there. The risk is the same wherever the tree came from. Even a root from a
trusted archive contains the distribution's setuid programs, and a sandbox that
runs in it can make more.

So keep every root, and every overlay upper that a sandbox has written, where no
other user can reach it. Put it below a directory that only you can search, or
on a filesystem mounted `nosuid`. The top of the tree itself can't do that job.
It's the sandbox's `/`, or the merged directory that an upper stands for, and it
needs a mode that the sandbox's other ids can use.

When the library creates a directory above such a tree, it gives it mode `0700`,
so only you can use it. A directory that already exists keeps its mode. The rule
covers three cases:

- The missing parents of the destination in `ensure`.
- The missing parents of the upper in a layered build.
- The missing parents of an overlay's upper and work directory at a launch.

## Progress and cancellation

Provisioning is the slow part of a first run. `Provision` is the configurable
form of `ensure`. You can give it an observer, which is told what the
provisioner is doing and can stop it:

```rust,no_run
use ferroday_cage::provision::{Provision, ProvisionEvent, Tarball};

# fn main() -> Result<(), ferroday_cage::provision::ProvisionError> {
Provision::new("/var/cache/myapp/alpine-rootfs")
    .observe(&mut |event: ProvisionEvent<'_>| match event {
        ProvisionEvent::Read { done, total: Some(total), .. } => {
            eprint!("\r{}%", done * 100 / total.max(1));
        }
        ProvisionEvent::Entry { path, .. } => eprintln!("{}", path.display()),
        _ => {}
    })
    .run(&mut Tarball::new("alpine-minirootfs-3.24.1-x86_64.tar.gz"))?;
# Ok(())
# }
```

A closure can only report progress. To cancel as well, implement
`ProvisionObserver` and its `cancelled` method:

```rust,no_run
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ferroday_cage::provision::{Provision, ProvisionObserver, Tarball};

struct Watch {
    stop: Arc<AtomicBool>,
}

impl ProvisionObserver for Watch {
    fn cancelled(&mut self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }
}

# fn main() -> Result<(), ferroday_cage::provision::ProvisionError> {
# let stop = Arc::new(AtomicBool::new(false));
let outcome = Provision::new("/var/cache/myapp/trixie")
    .observe(&mut Watch { stop: Arc::clone(&stop) })
    .run(&mut Tarball::new("rootfs.tar.zst"));
# let _ = outcome;
# Ok(())
# }
```

The provisioner checks for cancellation at points where it can stop cleanly:
between archive entries, at a read of the archive's source, or between packages.
A run stopped there fails with `ProvisionError::Cancelled`. `ensure` then
removes the staging tree, as it does after any other failure, so nothing is left
at the destination. An `Arc<AtomicBool>` works well as the flag, because you can
set it from another thread, such as a watchdog.

To stop on `^C`, use `Interrupt`. While you hold one, it blocks `SIGINT` on your
thread and reads the signal from a thread of its own. You can ask it if one has
arrived, and you don't need a signal handler. The first `SIGINT` asks the run to
stop, and the next one has its normal effect. If the process ignores `SIGINT`,
nothing is held.

Hold the `Interrupt` before your program starts any other thread. A thread that
started earlier would receive the signal and end the process. `fcage` holds one
for each provisioning run:

```rust,no_run
use ferroday_cage::provision::{Interrupt, Provision, ProvisionObserver, Tarball};

struct StopOnInterrupt(Interrupt);

impl ProvisionObserver for StopOnInterrupt {
    fn cancelled(&mut self) -> bool {
        self.0.requested()
    }
}

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut observer = StopOnInterrupt(Interrupt::hold()?);
let outcome = Provision::new("/var/cache/myapp/trixie")
    .observe(&mut observer)
    .run(&mut Tarball::new("rootfs.tar.zst"));
# let _ = outcome;
# Ok(())
# }
```

Every provisioner supports these events and can be stopped this way. The
`Tarball` provisioner reports each entry and its progress through the archive.

The distribution provisioners have more to report, so each has its own events
and an `observe` method to receive them. The [Debian provisioner](debian.md)
reports fetches, resolution, downloads, and dpkg's output. It checks for
cancellation at each mirror, between packages, while each package downloads, and
between dpkg waves. The [Alpine provisioner](alpine.md) and the [Gentoo
provisioner](gentoo.md) report the same kind of progress. One type can implement
all of the observer traits, so you only need one adapter for your logging
system.

Each provisioner decides where it can stop cleanly, and that's usually between
packages. Downloads need more, because a Gentoo stage3 is a single file of
several hundred megabytes. The distribution provisioners therefore also check
while a download is being written. A download that's stopped partway leaves
nothing behind in the cache. The one exception is a batch of downloads fetched
at once. The transport writes those from its own threads, so the check waits
until the batch ends.

## Removing a rootfs

`provision::remove` deletes a root filesystem directory, including one that a
sandbox wrote under a [range identity map](identity-maps.md). Such a tree can
contain directories owned by subordinate ids, and you can't delete their
contents as an ordinary user. So `remove` first tries as you, and if that's
refused, it goes back into the same map. It forks a process, which unshares a
user namespace, and the bundled delegates set up the subordinate map for it.
Inside that map, the ids are its own, so it can delete the tree.

Rootless container runtimes do the same thing with `unshare rm`. `ensure` cleans
up its own staging directory this way too, so a crashed run under a range map
can't block the destination. If the delegates can't set up the map on your host,
the forked process maps only the calling user. That's enough for any tree such a
host could have made, because it has no other owner.

Removing a path that doesn't exist isn't an error. A path that doesn't name a
tree is refused, such as an empty path, `.`, `/`, or one that ends in `/..`.

A removal has some properties that matter for a tree written by untrusted code:

- It never follows a symbolic link.
- It uses only a few descriptors at any depth, so a tree nested deeper than your
  descriptor limit is removed like any other.
- It never crosses a mount. A mount point in the tree, or at the path itself, is
  refused as busy, and nothing under the mount is removed.
- It needs no free space, so it works on a full filesystem or when you've used
  up a quota.

If the root filesystem is on btrfs, a command can create a subvolume in it.
`remove` can delete a subvolume that contains only files and empty directories.
It fails with `EXDEV` on one with deeper nesting, because a directory can't be
renamed out of a subvolume. Delete that one first with `btrfs subvolume delete`.

`remove` uses the bundled delegates, which cover a tree written under the
subordinate map or under a range map that they set up. If you used your own
delegate, through `CageBuilder::id_mapper`, it can allocate ids that the bundled
ones wouldn't. In that case, use the `Remove` builder and pass the same delegate
to `Remove::id_mapper`:

```rust,no_run
use ferroday_cage::IdentityMap;
use ferroday_cage::provision::Remove;

# let mapper = ferroday_cage::DirectMapper::new();
Remove::new("/var/lib/myapp/rootfs")
    .identity_map(IdentityMap::Subordinate)
    .id_mapper(mapper)
    .run()?;
# Ok::<(), ferroday_cage::provision::ProvisionError>(())
```

`provision::remove(dest)` is the short form for the common case. It uses the
bundled delegates, and there's nothing to configure.

A tree written under the single-identity map can need the namespace too. Select
that map with `Remove::identity_map(IdentityMap::Single)`. The child then writes
the map itself, without a delegate. That can look unnecessary, because you
already own every file. But an archive often contains read-only directories, and
their own mode stops you from deleting what's in them. Root in the mapped
namespace has the capabilities to do it.

From a shell, `fcage --remove-rootfs DIR` removes the tree and its lock
together. If `DIR` only contains published trees and isn't one itself, add
`--keep-lock`. `--identity-map` selects the map that the tree was provisioned
under, and defaults to the subordinate one. `--remove-rootfs` is a mode of its
own and accepts no other options:

```sh
fcage --remove-rootfs /var/lib/myapp/rootfs
fcage --remove-rootfs /var/cache/myapp/work --keep-lock
```

### The lock beside the tree

A removal also deletes the `<dest>.lock` that `ensure` wrote beside the
destination. That's wrong if `dest` *contains* published trees and isn't one
itself, such as a scratch directory or a cache. In that case, pass `false` to
`Remove::remove_lock`:

```rust,no_run
use ferroday_cage::provision::Remove;

Remove::new("/var/cache/myapp/work").remove_lock(false).run()?;
# Ok::<(), ferroday_cage::provision::ProvisionError>(())
```

You have to choose, because the library can't tell the two apart. Both are
directories, and a containing directory without a `.lock` beside it looks just
like a published tree whose lock is already gone.

A removal that takes the lock holds it until it finishes. It first waits for any
publication of the same destination to finish. Then it renames the tree to
`.<name>.removing` beside it, and only after that does it start deleting. The
destination therefore holds either the whole tree or nothing. A publication that
starts in the meantime either finds the whole tree, or waits for the removal and
provisions again.

If a removal fails partway, whatever it didn't delete stays under that name, and
the next removal or publication of the destination deletes it. The lock file is
deleted while it's still held. A publication that was waiting for it notices
that the path no longer names the file it locked, and locks the new file
instead.

A removal without the lock has none of this protection. It deletes the tree in
place, and if it fails partway, the rest stays there. A later publication would
take that directory for a published root filesystem. So only leave the lock out
for a directory where nothing is published. Anything that a killed publication
left beside the path stays too, because only the lock's holder can tell it from
work in progress.

## Exporting a rootfs

With the `tarball` cargo feature, `provision::export_tar` writes a provisioned
root filesystem to a POSIX/pax tar. Use it instead of `tar` for a tree built
under a [range identity map](identity-maps.md). Such a tree has real system
ownership, but the host stores it at an offset. A file that belongs to uid 42 in
the tree is owned by `100000 + 42` on the host.

A plain `tar` on the host would record the offset id. It also couldn't read the
`security.*` extended attributes that a binary with file capabilities has.
`export_tar` goes back into the map that the tree was built under, the way
`remove` does. A forked child then reads every entry as root of the mapped
namespace, where it sees the right ids and attributes.

You name the map yourself, and it must be the one that the tree was built under.
Otherwise the ids in the archive won't be the ones the tree intends.

An owner that the map doesn't hold shows up as the kernel's overflow id, which
is 65534 unless the host sets another. What happens then depends on the map:

- If the map doesn't hold id 65534, an entry with that owner can only come from
  a tree built under a different map. The single-identity map is one that
  doesn't hold it. The export refuses the entry with
  `ProvisionError::EntryRefused`, and the error says which entry it is.
- If the map does hold 65534, as the subordinate map does, the export can't tell
  such an entry from one that really belongs to `nobody`. It records the entry
  as owned by 65534.

Access control lists are different. If a list names an id that the map doesn't
hold, the kernel reports the id that stands for no one. No list that the kernel
stores ever contains that id, so the export refuses such an entry under any map.

Under the single-identity map, which is the default, every entry is recorded as
root. That map has one id, uid 0, and it stands for the calling user who wrote
the tree.

```rust,no_run
use ferroday_cage::IdentityMap;
use ferroday_cage::provision::Export;

Export::new("/var/lib/myapp/rootfs")
    .identity_map(IdentityMap::Subordinate)
    // A fixed SOURCE_DATE_EPOCH makes the archive byte-reproducible; without
    // it, real modification times are recorded.
    .clamp_mtime(1_700_000_000)
    .write_to_path("rootfs.tar")?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

`provision::export_tar(rootfs, writer, map)` is the short form, for an export
that needs no other settings.

### Choosing what the archive holds

A tree often contains things you don't want to ship, such as a build cache or a
package manager's lists. The deployed system can also have a mount point that it
fills in itself. `Export::filter` takes a function and writes only the entries
for which it returns `true`. The tree itself doesn't change, so a later build
can still use it.

**Excluding a directory excludes everything under it.** The filter isn't called
for anything below it, so a rule only has to name the top directory. This
example keeps `/dev` as a mount point and leaves out the package cache:

```rust,no_run
use std::path::Path;
use ferroday_cage::IdentityMap;
use ferroday_cage::provision::Export;

let dev = Path::new("/dev");
let cache = Path::new("/var/cache/apt/archives");

Export::new("/var/lib/myapp/rootfs")
    .identity_map(IdentityMap::Subordinate)
    .filter(move |entry| {
        !entry.path().starts_with(cache)
            && (entry.path() == dev || !entry.path().starts_with(dev))
    })
    .write_to_path("rootfs.tar")?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

Each entry has its path *inside the tree*, such as `/etc/hostname`, or `/` for
the tree itself. That's how you write a mount target or a Landlock grant too. It
isn't the `./`-prefixed name that goes into the archive. The path is a `Path`,
so `starts_with` compares whole components and `/dev` doesn't match `/devices`.

The entry also has its kind, its permission bits, the ownership the tree
intends, the file's size, and its modification time before any clamping. You can
exclude the root of the tree too, which gives you an empty archive.

A hardlink appears as `ExportKind::File`. If you exclude one name of a file, you
don't lose the file. The data goes with the next name you keep, and later ones
link to it. Character and block devices, FIFOs and sockets never reach the
filter, because the export always skips them.

The filter runs in your process. The child that walks the tree is forked, so it
can't call your code. It sends each entry's metadata and waits for the answer.
Nothing below an excluded directory is read, and neither is the data of an
excluded file.

The archive stays byte-reproducible as long as your filter depends only on the
entry it's given.

### Where the archive goes

`write_to_path` writes to a file, which appears complete or not at all. The
bytes go to a staging file beside it, which is synced and then renamed to the
final name. If the export fails partway, an archive that was already there stays
as it was. An export can fail before it has produced anything. The cause might
be an unreadable file, an identity map that can't be set up, or a full disk.

The staging file is always a new one, so the destination gets a new inode. A
hard link to the previous archive still has the old contents, and a symlink at
the destination is replaced, not followed. The new file has mode `0o644`, and
your umask can only narrow that, so only its owner can write to it.

The export enters at most 128 levels of directory, including the root. If the
tree goes deeper, the export fails with `ProvisionError::Io`. The error gives
the first directory past the limit, and its cause is `ELOOP`. A real root is
about a dozen levels deep. The limit keeps the export process's stack at a known
size.

You can't write the archive *inside* the tree that you're exporting. The export
would find its own output there, and the result would depend on how much had
been written by then. It's refused with `ProvisionError::ExportDestInside`.

`write_to` takes any `Write` instead, so you can stream directly into a
compressor or another reader without a temporary file. It has no staging step.
It suits a pipe, a socket or a buffer in memory, but don't use it to replace an
existing archive.

Regular files, directories, symlinks and hardlinks are written with their mode,
ownership and modification time. Extended attributes, including ACLs and file
capabilities, are written for everything except symlinks. A symlink can only
have attributes in the `security` and `trusted` namespaces. An unprivileged
export can't read all of those, and an unprivileged extraction couldn't restore
them.

Character and block devices, FIFOs and sockets are skipped, because the system
that runs the image provides its own. If no delegate can set up a range map, the
export fails with `ProvisionError::ExportUnprivileged`, which says what the host
is missing.

Some attributes come from the host and not from the tree, so they're left out.
These are a security module's labels, such as `security.selinux`, the integrity
subsystem's `security.ima` and `security.evm`, and overlayfs's own `overlay.*`
records. The properties that Btrfs stores a file by are left out too. A new file
takes one of those, such as `btrfs.compression`, from its directory. All of
these can differ between two hosts that hold the same tree.

Each attribute is written as a `SCHILY.xattr.` pax record, with its name as raw
bytes. Some attributes can't be written in a way that every tar reader reads
back the same. The export refuses an entry that has one, with
`ProvisionError::EntryRefused`:

- A name that contains `=`, which ends a record's keyword.
- A name that contains `%3D` or `%25`, which GNU `tar` decodes but `bsdtar` and
  Go don't.
- An empty value, which Go reads as no attribute at all.

A POSIX access control list is written twice. One copy is the attribute's own
record. The other is text, in a `SCHILY.acl.access` record, or
`SCHILY.acl.default` for a directory's default list. Both say the same thing,
because the text names users and groups by id. GNU `tar --acls` and `bsdtar`
only use the text, so without it the list would be lost when either of them
extracts the archive.

The member names match `tar -C rootfs .`. The archive starts with a `./` entry
for the root, and every other name starts with `./`, such as `./etc/` and
`./etc/hostname`. Anything that selects members by path or strips leading
components works as it does with an archive from GNU `tar`.

If you set `clamp_mtime`, the same tree always gives the same bytes. Directory
entries and extended attributes are sorted by name, so the order in which the
filesystem stores them doesn't matter. `clamp_mtime(epoch)` records each
modification time as `min(mtime, epoch)`. That limits the timestamps that a
bootstrap leaves, and keeps any earlier time that a package sets. Without it,
the real times are recorded. If your build pins its inputs and uses a fixed
epoch, you get a byte-identical archive on any host.

The export reads and sorts each directory in memory that it reserves at the
start. There's room for several hundred thousand entries across the directories
it has open at once. A tree that needs more makes the export fail, so an archive
is never written out of order. If a file grows or shrinks while it's being read,
the export fails with `ProvisionError::SourceChanged`, and the error says which
file it was. With `write_to`, part of the archive has already been written by
then, so discard it.

A sparse file is archived at its full length, with zeros for its holes. That can
be a problem if untrusted code wrote the tree. `truncate -s 16T` writes no data
and takes no space, but in the archive, the file takes up sixteen tebibytes. The
export has no limit of its own, so set one yourself. Give `write_to` a `Write`
that returns an error past a certain size, and the export stops there.

That limit covers the reading as well as the writing, because the export never
reads what it leaves out. It doesn't read a subtree that your filter excludes.
It also doesn't read a file again under its later names, which the archive
records as hard links.

If the tree was built with your own `CageBuilder::id_mapper` delegate, pass the
same one to `Export::id_mapper`, as you would for a removal.

From a shell, `fcage --export-rootfs DIR` does the same export. `--identity-map`
selects the map that the tree was provisioned under, and defaults to the
subordinate one. `--clamp-mtime` sets the epoch that makes the archive
byte-reproducible. Like the removal, it's a mode of its own and accepts no other
options.

The archive goes to standard output, so you can pipe it into a compressor:

```sh
fcage --export-rootfs /var/lib/myapp/rootfs --clamp-mtime 1700000000 \
    | zstd -o rootfs.tar.zst
```

To write to a file, use `--export-to FILE`. It uses the same staging and rename,
so a failed run leaves an existing archive as it was. `fcage` refuses to write
an archive to a terminal.

### What a launch leaves in the tree

An export records the tree as it is, including anything that earlier launches
left there. A launch in a plain root filesystem leaves its mount points and the
links that its `symlink` mounts make, and nothing else:

| Path | What is left | Mode |
| --- | --- | --- |
| `/proc` | the mount point, empty | `0755` |
| `/dev` | the mount point, empty | `0755` |
| `/tmp` | the mount point, empty | `1777` |

A mount point is only created if the tree doesn't already have that path. If it
does, the path keeps the mode it came with. The mode of a new mount point
doesn't depend on your umask, so the same tree exports the same way from any
host.

Nothing stays *inside* those directories. The sandbox builds its `/dev` in a
tmpfs that covers the mount point, and the tmpfs disappears with the sandbox.
That takes the six device nodes, the five symlinks, the `devpts` on `/dev/pts`
and the tmpfs on `/dev/shm` with it. An exported tree has `./dev/` and nothing
under it.

If the launch has to create a *file* to mount onto, it removes that file again
afterwards. For example, host networking binds `/etc/resolv.conf`. If the tree
doesn't have that file, the launch creates an empty one and removes it once the
sandbox is gone.

Your own file binds work the same way. The empty target has mode `0644`,
whatever your umask is, and only exists while the mount covers it. If the tree
already has a file or a symbolic link at that path, it isn't touched. The bind
covers it while the sandbox runs, and it reappears afterwards.

*Directories* are different. If your own `bind` or `raw_mount` needs a directory
that doesn't exist, it's created with mode `0755` and stays. A `symlink` mount
stays too, because it's a real link in the tree and not a mount over it.
Remember this if you plan to ship the tree you're building in. A bind that you
only needed during the build leaves its mount point in the result.

To keep a launch from changing the tree at all, run it on an overlay. Every
mount point, and everything the command writes, goes into the upper and not into
the base:

```rust,no_run
# use ferroday_cage::Cage;
# fn main() -> ferroday_cage::Result<()> {
Cage::builder()
    .overlay_rootfs("/var/lib/myapp/rootfs", "/var/lib/myapp/build-42")
    .command("/usr/bin/make")
    .build()?
    .run()?;
# Ok(())
# }
```

Delete the upper to undo the run. If you export the base afterwards, you get a
tree that no sandbox has written to.

## Copying a tree into a rootfs

`CopyIn` copies a directory tree from the host into a root filesystem, and
creates each entry under that filesystem's identity map:

```rust,no_run
use ferroday_cage::IdentityMap;
use ferroday_cage::provision::CopyIn;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let report = CopyIn::new("./overlay", "/srv/images/trixie")
    .identity_map(IdentityMap::Subordinate)
    .run()?;

for entry in &report.skipped {
    eprintln!("not copied: {} ({})", entry.path.display(), entry.kind);
}
for attribute in &report.attributes {
    eprintln!(
        "not given: {} on {} ({})",
        attribute.name.display(),
        attribute.path.display(),
        attribute.reason,
    );
}
# Ok(())
# }
```

It's the reverse of an export. An export forks a child into the map to *read* a
tree with the ownership it intends, and `CopyIn` forks one to *write* it. `cp`
can't do this. It runs as you, and you can't create a file that somebody else
owns, so everything it copies would belong to you.

Ownership is read through the map. A file that the host stores as `100000 + 42`
is uid 42 in the tree. The copy stores it at the host id where the map puts
uid 42. A tree that an earlier mapped sandbox produced therefore keeps its
ownership when you copy it into a root filesystem that uses the same map.

Under `IdentityMap::Single`, everything ends up owned by root, because that map
only has one id. The sandbox would see the same if it had written the files
itself. If the map doesn't cover a source id, the tree has no id for that file.
The copy is refused, and the error says which path it was.

The destination must already exist, and the copy adds to it. If the destination
is the source tree, or lies inside it, the copy would reach its own output. It's
refused with `ProvisionError::CopyDestInside` before anything is copied. The
check compares device and inode, so it also works through a link or a bind
mount.

If the tree already has something at an entry's path, the result depends on
what's there:

- **A directory in both.** The tree's directory keeps its owner, mode and
  modification time. If you prepared the source under a restrictive umask, the
  tree's `/etc` still stays as it was.
- **A directory in the source, and something else in the tree.** The directory
  replaces it.
- **A file, symlink or named pipe in the source.** It replaces whatever is
  there, including an empty directory. If there's a directory with something in
  it, the copy fails.

A symbolic link counts as a directory if it leads to one inside the tree. A copy
into a merged-usr tree therefore goes through `/bin -> usr/bin` and doesn't
replace it. The link is resolved from the tree's root, as it is inside the
sandbox.

The destination path itself is a host path, and a link in any part of it is
followed on the host. Use the root itself as the destination, and only a root
that you control. If sandboxed code has written to a root, a directory below it
can be a link. With that as the destination, the copy could end up outside the
root.

Directories, regular files, symbolic links and named pipes are copied with their
modes and modification times. A symbolic link keeps its own modification time,
not its target's. Its mode isn't copied, because the kernel fixes every symbolic
link's mode at `0777`.

A sparse file stays sparse. The copy finds the data with `SEEK_DATA` and
`SEEK_HOLE`, and leaves each hole a hole. Otherwise a file made with `truncate
-s 16T`, which takes no space, would fill the destination's disk with zeros. If
the source filesystem can't report where the holes are, they're copied as zeros.

If a file has several names, the copy recreates them as hard links to the first
one, and only reads the data once. `Export` keeps hard links too, so an exported
tree comes back through `CopyIn` unchanged. In a merged-usr tree, `bin/x` and
`usr/bin/x` are the same file through `bin -> usr/bin`. When the tree already
has a second name this way, there's nothing left to copy.

Extended attributes are copied if the tree's root is able to set them: `user.`
attributes, POSIX access control lists, and file capabilities. An entry gets its
attributes after its ownership and mode, because `chown` clears a capability. A
directory gets its attributes after its contents, so that nothing the copy
creates inside it inherits its default list.

An access control list names users and groups, and a capability names the user
it's rooted at. Those ids go through the map the way an owner does, so the copy
names the same users as the source. If the source has a capability in its plain
form, the copy roots it at the tree's root. That's the most that root in a user
namespace can grant.

The report lists each attribute that the tree's root can't set. These are left
out of the copy:

- A `trusted.` attribute.
- A `security.` attribute other than a capability.
- A `system.` attribute other than an access control list.
- Anything on a symbolic link.
- A capability that names an id the map doesn't have.

An access control list that names an id the map doesn't have is also in the
report. The list is copied without those entries, and everyone else keeps the
access it gave them. The mask still limits the owning group, although the mode's
group bits show the mask.

As in an export, the attributes that the host assigns are left out, and the
destination's host assigns its own.

Character and block devices and sockets can't be copied. Creating a device node
needs a privilege that the copy doesn't have under any map. A socket only means
something together with the process that bound it. The `CopyReport` lists every
entry that was left out and what it was, and every attribute that wasn't set.
You can check it to see if something is missing.

If a source file changes size while it's being read, the run fails with
`ProvisionError::SourceChanged`. The copy has already committed to a length by
then, so it finishes that file, padded or cut short, and then returns the error.
The run also fails this way if a name no longer refers to the file that the copy
first saw there. If someone puts a named pipe there instead, the copy doesn't
hang.

The copy can't write outside the destination. The parent process sends each
entry's name as a single path component, never as a path. The child creates it
in the directory it currently has open. There's nowhere for a `..` or a leading
`/` to appear.

Two steps do need a path from the tree's root. One is going through a directory
link. The other is finding the first name of a hard link, which can be in
another directory. Both use `RESOLVE_IN_ROOT`, so no part of the path can lead
out of the tree. The child also doesn't follow a link at the end of a hard
link's path. It refuses a path that is absolute, or that contains a `.`, `..` or
empty component.

A symlink in the source is recreated as a symlink and never followed. If it
points out of the tree, it still does in the copy, but nothing is written
through it. The only link that's followed in the source is one at the source
path itself, because you chose that path.

## The tarball provisioner

With the `tarball` cargo feature, `Tarball` provisions from a tar archive. The
archive can be uncompressed, or compressed with gzip, xz or zstd. The format is
detected from the content and never from the file name. The ustar, GNU and pax
formats all work, and so does the older v7 format. All of the decoding is pure
Rust, and ferrotape reads the archive at its compatible level.

v7 is from before POSIX, and current tools don't write it, but you'll still find
it in old release tarballs. In a sample of Debian trixie's `.orig.tar.*` files,
about one in twelve was v7. The format has no magic number, no `uname`/`gname`,
and no device numbers. It has no `prefix` field either, so a path can't be
longer than the 100-byte name field. A directory is marked by a `5` typeflag, a
trailing `/` on the name, or both.

With zstd and xz, a small header can make the decoder use a lot of memory. A
zstd frame declares how large a window the decoder keeps. An xz block declares a
dictionary, which grows as output arrives. Both are limited to 128 MiB, which is
twice the largest that either needs in the archives this library reads. An xz
archive that's [decoded on several threads](#decoding-on-several-threads) can
hold more than one dictionary at a time.

Each decoder checks the header against the limit before it allocates anything,
so the run fails before that memory is used. Every block and every frame is
checked, because a hostile header in the last block costs as much as one in the
first. Nothing that Debian, Alpine, postmarketOS or Gentoo publishes comes close
to the limit.

A compressed stream can also contain parts that decode to nothing, such as zero
padding, skippable frames, empty members or an index. A stream made only of
those could keep a run busy for as long as it lasted. The run fails if there are
more than 256 MiB of them beyond what the stream's output accounts for. Normal
archives stay far below that.

An archive states a directory's access control list before the directory's
contents, but the list is only applied once the contents are written. Until
then, each different list is kept in memory once. The run fails if an archive's
directories have more than 32 MiB of different lists.

The archive can come from a path or from any reader:

```rust,no_run
use ferroday_cage::provision::{self, Tarball};

# fn fetch(url: &str) -> std::io::Result<std::fs::File> { unimplemented!() }
# fn main() -> Result<(), Box<dyn std::error::Error>> {
// From a file on disk, opened afresh on each run.
provision::ensure("/var/cache/alpine", &mut Tarball::new("alpine.tar.gz"))?;

// From a stream, extracted as it arrives.
let body = fetch("https://example.invalid/alpine-minirootfs.tar.gz")?;
provision::ensure("/var/cache/alpine-net", &mut Tarball::from_reader(body))?;
# Ok(())
# }
```

`from_reader` is the counterpart of `export_tar`, which writes to any `Write`.
You can provision a root filesystem as it downloads, without a temporary file. A
stream can only be read once, so the first run uses up the reader. A second run
with the same `Tarball` returns an error and doesn't publish an empty tree. If
you need to provision repeatedly, use `new`.

If a stream ends before its first header block, it doesn't contain an archive,
and it's refused with `ProvisionError::FormatUnrecognized`. That's what you get
from an empty file, a download that produced nothing, or a compressed stream
with no contents.

Two blocks normally mark the end of an archive. Like GNU `tar`, the reader
accepts an archive without them, but only after it has read at least one entry.
Otherwise an empty stream would be published as an empty tree. Every later
`ensure` would then return that tree as `Provisioned::Existing` without looking
at the source again.

If reading the source fails, the run fails with `ProvisionError::Io`, and the
error says which archive it was. That covers a file that can't be read and a
connection that resets, anywhere in the stream. If the decoder refuses the
compressed data, the run fails with `ProvisionError::Archive`. That error also
says which archive it was, and its cause is the decoder's own error. When you
decide whether to retry a download, look at the variant: retrying a malformed
archive only fetches the same bytes again.

A compressed stream is read to its end, past the archive's end marker, because
its last checksum comes after that marker. A gzip member always ends with a CRC.
An xz block and a zstd frame have a check if the encoder wrote one, and the `xz`
and `zstd` tools do by default. If a check covers the final block and that block
is damaged, the run fails.

In a compressed stream, only zeros are accepted after the marker, and at most
sixteen mebibytes of them once decompressed. Anything else there is refused,
because GNU `tar --ignore-zeros` would read on into it. The limit leaves room
for the padding that `tar` writes, up to a GNU `tar` blocking factor of 32768
and every one that `bsdtar` accepts. An uncompressed archive has no checksum
after the marker, so it's only read up to there.

Extraction needs no privileges and is designed for archives of a root
filesystem:

- **The kernel keeps it inside the destination.** Entry paths and hardlink
  targets are resolved with `openat2` inside the destination. A symbolic link
  resolves the way it does in the root filesystem, so a merged-usr `bin ->
  usr/bin` and an absolute `var/run -> /run` both stay inside.
- **An attempt to escape fails the run.** If an entry's own path is absolute or
  contains a `..`, the run fails with `ProvisionError::EntryUnsafe` before the
  entry is written. That error only ever means an escape attempt. Any other
  refusal is a `ProvisionError::EntryRefused`, such as a path through a file, or
  a link with an empty target.
- **Everything belongs to you.** The ownership in the archive is ignored, and
  every extracted entry belongs to the calling user. The sandbox's identity map
  gives that user uid 0, so the files belong to root inside the sandbox. If you
  give the command another identity, it sees them as that identity's files.
- **Permission bits are applied exactly as recorded**, including setuid, setgid
  and sticky bits. Modification times come from the archive too. Those of
  directories are set after their contents, so they aren't changed again.
- **Device nodes and sockets are skipped.** Creating them needs privilege, and
  the sandbox sets up its own minimal `/dev` at launch. FIFOs are extracted. Of
  the extended attributes in an archive, only the POSIX access control lists are
  applied, as described below.
- **A later entry replaces an earlier one for the same path**, as in tar. For a
  directory, that's true whichever path leads to it. If `lib` links to
  `usr/lib`, then entries for `usr/lib/private/` and `lib/private/` are the same
  directory, and it gets the metadata of the later one. A directory without an
  entry has mode `0755`.
- **A sparse file is extracted with its holes.** That works for all of the GNU
  formats: the old `S` type, and the pax formats 0.0, 0.1 and 1.0. The pax
  headers claim a regular file. The file only takes as much space as its data,
  whatever length the archive states.

### Decoding on several threads

An xz file is a series of blocks, and each block decodes on its own. Decoding is
also most of the work of extracting one. A Gentoo stage3 takes about 11 seconds
on one thread, and 10 of them go to decoding. So when an xz archive has more
than one block, `Tarball` decodes the blocks on other threads while your thread
extracts. On a machine with 16 processors, the same stage3 takes about 2.5
seconds.

Whether an archive has several blocks depends on how it was written. A stage3
has about seventy, of 16 MiB each. `xz` 5.6 and later compresses on several
threads by default, and starts a new block for about every 24 MiB of input at
its default level. A file that `xz` wrote on one thread has one block, however
large it is. That file is decoded on your thread. So is every gzip and zstd
archive, and a file of one-block xz streams joined end to end.

By default there's one decoding thread for each processor your process can use,
up to eight, and one more thread that reads the archive. With one processor, no
thread is started. `concurrency` sets the number of decoding threads. Eight is
still the most, and with `1` no thread is started and nothing is read ahead:

```rust,no_run
use ferroday_cage::provision::{self, Tarball};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut stage3 = Tarball::new("stage3-amd64-openrc.tar.xz").concurrency(1);
provision::ensure("/var/cache/gentoo", &mut stage3)?;
# Ok(())
# }
```

The extracted tree is the same however many threads decode. A damaged archive
is refused with the same error, at the same place in the archive.

The threads cost memory. A block takes memory while it's decoded and until your
thread has extracted it, about 28 MiB for a block of a stage3. The blocks in
flight are kept within a budget of 256 MiB. The budget is smaller when memory
is short. It's never more than a quarter of the memory the host has available.
It's also never more than a quarter of what your process can still take before
a cgroup's memory limit stops it.

The cgroup limits that count are those of your process's cgroup and of every
cgroup above it, in the cgroup v2 hierarchy. A limit of the v1 hierarchy isn't
read. The budget is worked out once, when the run opens the archive.

A block that needs more than a quarter of the budget isn't held in memory. The
reading thread decodes it a piece at a time. If the first block needs that much,
or the budget is under 1 MiB, the whole archive is decoded on your thread. For a
stage3, that means about 450 MiB of room before any thread is used, and about
1 GiB for the whole budget.

At its peak the process uses more than the budget, because an allocator keeps
some of the memory that the threads free. A stage3 on eight decoding threads
was measured at up to 345 MB with glibc, where one thread uses 20 MB. A hostile
archive can make the decoders hold the budget and one 128 MiB dictionary beside
it, so 384 MiB. On one thread the most is the 128 MiB dictionary.

While the threads run, a few things are different for your program:

- A reader that you gave to `from_reader` is read on another thread.
- The first block is read whole before anything is extracted, to see if another
  block follows it. From a slow stream, the first entry appears later than it
  does with `concurrency(1)`.
- `Read` events run ahead of `Entry` events, by as much as is read and not yet
  extracted. They arrive about a block at a time.
- When a run fails or is canceled, the source has often been read further than
  was extracted. The run returns once the read in progress has returned and the
  blocks that are being decoded are finished.
- Your observer is still only called on your own thread. While your thread
  waits for a block, it's asked about cancellation whenever more of the source
  has been read. While your thread extracts, it's asked at the usual points.
- The process has more threads until the run returns. A thread listing shows
  them as `fcage-xz-read` and `fcage-xz-decode`. You can launch a sandbox from
  an observer callback, because a launch forks first. A callback that calls
  `unshare(CLONE_NEWUSER)` itself fails, because the kernel refuses that to a
  process with several threads.
- If you hold an `Interrupt` before the run, `SIGINT` is blocked on these
  threads too, because they start after it.

If the host won't start a thread, for example because a task limit is reached,
nothing fails. With fewer decoding threads the run is slower, and without the
reading thread the archive is decoded on your thread.

The Gentoo provisioner and `fcage` use the default, and neither has a setting
for it. Both follow the processors and the memory that the process has.

### Archives that readers disagree about

An archive fails with `ProvisionError::Archive` if different tar readers would
read it differently. The error says which rule it breaks. The readers are GNU
`tar`, `bsdtar`, Go's `archive/tar` and Python's `tarfile`. At its compatible
level, ferrotape refuses every archive that they would read as different members
or with different metadata. Its documentation lists each rule and the readers it
protects. These are some of them:

- An entry described by two pax headers, two long names, or two long links.
- A NUL inside a pax `path` or `linkpath`.
- A pax global header that sets a record other than `comment`.
- A pax `size` record that declares data for a link, a device, a directory or a
  named pipe.
- A Solaris `X` extended header or `A` access control list.
- A GNU volume label, or a continuation from another volume.

There's one exception. A member can have a setuid, setgid or sticky bit and also
a `SCHILY.acl.access` list. `bsdtar` extracts it without the bit, and GNU `tar`
with it. `Tarball` accepts it and does what GNU `tar` does, so that you can
export a shared setgid directory and provision it again. The Debian, Alpine and
Gentoo layers read their verified packages and stage3s at the strict level. That
level also covers the Rust tar crates, and it refuses such a member.

### Access control lists in an archive

An archive can record an access control list in two forms:

- **The attribute's own value**, in `SCHILY.xattr.system.posix_acl_access`, or
  `SCHILY.xattr.system.posix_acl_default` for a directory's default list.
- **Text**, in `SCHILY.acl.access` and `SCHILY.acl.default`. GNU `tar --acls`
  writes this form, and GNU `tar` and `bsdtar` both apply it.

If an entry has both, they must state the same list. Otherwise one reader would
apply one list, and another a different one or none. The entry is refused with
`ProvisionError::EntryRefused` in any of these cases:

- The two lists differ.
- The text can't be read.
- The text names a user or group that the root has no account for.

If there's only the attribute value, it's applied as it is, although neither
`tar` would apply it. An archive written with only the attributes therefore
keeps its lists. Empty text means no list. GNU `tar` writes an empty
`SCHILY.acl.default` for a directory without a default list.

A list is applied after the entry's mode, and a directory's list after its
contents. The users and groups in it are the ids that the tree means, as in an
export. The map turns each one into a host id. The single-identity map only has
root, which is the calling user.

The text can use names instead of ids, and GNU `tar` does that for every id the
writing host had a name for. A name is looked up in the root's own `/etc/passwd`
and `/etc/group`, as they are when the list is applied, and never in the host's.

The text is read the way libacl reads it, but more strictly. A three-digit
escape such as `\040` stands for one byte, and a `#` inside a name is part of
the name. Two things that libacl accepts are refused. One is a number that isn't
in plain decimal digits, such as `010`, which libacl reads as 8. The other is a
text with blanks or a comment but no entry. If the kernel wouldn't store the
list, in either form, the entry is refused with `ProvisionError::EntryRefused`.

Entries in a list can also be left out:

- If the map has no host id for a user or group, its entry is dropped from the
  list.
- If only the text is recorded, and it names a user or group that the root has
  no account for, that entry is dropped too. GNU `tar` applies no list at all in
  this case.

The rest of the list is applied as recorded, so anyone it denies stays denied.

If the destination's filesystem can't store the list, the entry gets a narrower
mode instead. The owning group keeps what the list gave it, and not the mask
that the mode's group bits show. No other extended attribute is applied. A
capability, for one, needs a privilege that the extraction doesn't have.

A member can also have a mode and a list that disagree. The owner's bits should
match the owner's entry, and the bits for everyone else should match theirs. The
group bits should match the mask, or the owning group's entry if there's no
mask.

Linux keeps the two in step on every file. An archive made from a Linux tree
therefore never has such a member, whether you used an export or GNU `tar
--acls`. Readers handle it differently. GNU `tar` applies the list and the mode
it stands for. A `bsdtar` built without list support keeps the list's owner,
group and other entries, and drops the rest.

By default, such a member is refused with `ProvisionError::EntryRefused`.
`Tarball::list_disagreement` changes that:

- `ListDisagreement::LeaveListOut` extracts the member without a list. It gets
  no more access than both the mode and the narrowed list allow.
- `ListDisagreement::ListWins` applies the list, as GNU `tar` does.

On the command line, `fcage --tar-list-disagreement` takes `leave-list-out` or
`list-wins` for `--provision-tar`. The Debian, Alpine and Gentoo layers always
refuse such a member.

### Extracting an untrusted archive

Extraction has no limit on size or on the number of entries. If the archive
comes from an untrusted source, limit the disk space it can use from outside.

A setuid bit is applied because a root filesystem needs it: `/usr/bin/sudo`
doesn't work without one. Inside the sandbox it grants nothing, because the
extracting user is already root there. On the host, though, the file is setuid
**to the calling user**. If another local user can reach the destination, and
the filesystem isn't mounted `nosuid`, they can run that file as you. Whatever
the archive, keep the root where only you can reach it, or on a `nosuid`
filesystem. [Who can reach a root](#who-can-reach-a-root) has the details.

[An ebuild development sandbox](ebuild-sandbox.md) shows a complete example. It
provisions a root from a stage3 tarball on the host with `Tarball`, then builds
a package in it.

## Keeping a provisioned root pristine

You provision a root filesystem once, and every later run reuses it. But a
sandbox writes into the root it's given. If you use `bind("/host/data",
"/work")` and the tree has no `/work`, the launch creates it, and the directory
stays on the host after the sandbox exits. Over many runs with different binds,
a shared root collects empty mount-point directories.

They do no harm, and the next run reuses them. But the root is no longer exactly
what provisioning produced.

`overlay_rootfs` avoids this. It puts the sandbox on an overlay, with the
provisioned tree as the lower layer and an upper layer that takes every write:

```rust,no_run
use ferroday_cage::Cage;

# fn main() -> ferroday_cage::Result<()> {
let status = Cage::builder()
    .overlay_rootfs("/var/cache/myapp/alpine-rootfs", "/var/cache/myapp/run-42")
    .bind("/home/user/project", "/work")
    .command("/usr/bin/make")
    .build()?
    .run()?;
# let _ = status;
# Ok(())
# }
```

The mount points, the command's writes and anything a build leaves behind all go
to `/var/cache/myapp/run-42`. The provisioned root stays byte-identical to what
`ensure` published. To undo the run, delete the upper. That gives you a clean
root for every build, as [the ebuild
sandbox](ebuild-sandbox.md#a-note-on-clean-builds) explains. If you keep the
upper instead, you get an incremental root on top of a shared base.

An unprivileged overlay needs Linux 5.11 or later. The upper has to be on a
filesystem that supports `user.*` extended attributes. ext4, xfs and btrfs do,
and a tmpfs does from Linux 6.6. If the host can't set up the overlay, the build
of the sandbox is refused with an error that says what's missing. It never falls
back to writing into the base.

The overlay also needs a work directory, which the library creates as a hidden
directory beside the upper. The kernel makes a directory with mode `0` inside
it, which a plain `rm -rf` can't read. To delete the upper and its work
directory together, use `Remove::overlay_upper`:

```rust,no_run
use ferroday_cage::IdentityMap;
use ferroday_cage::provision::Remove;

# fn main() -> Result<(), ferroday_cage::provision::ProvisionError> {
Remove::overlay_upper("/var/cache/myapp/run-42")
    .identity_map(IdentityMap::Single)
    .run()?;
# Ok(())
# }
```

Name the identity map that the sandbox ran under. The default for a sandbox is
the single map, but the default for a removal is the subordinate one. The
removal starts as you, and only uses the map if it's refused.

An upper isn't a published root filesystem, so the removal doesn't touch any
`.lock` beside it. It does remove a package cache that a killed layered build
left there. If you chose the overlay's work directory yourself, remove it
separately with `Remove::new` and `remove_lock(false)`.

Put the upper in a directory that you control, not in a world-writable one such
as `/var/tmp`. The same is true of `rootfs`, but it matters more here. The
sandbox writes to the upper, and the result is read back from it. Other users
mustn't be able to reach it either, as [Who can reach a
root](#who-can-reach-a-root) explains. Any directory that the library creates
above it is accessible only to you.

The library creates the upper and its work directory with `mkdirat` in their
parent directory. If something already exists there, it's only used if it's a
directory that you own. If another local user puts a symbolic link at that path,
it's refused and not followed. Each launch then opens every layer without
following links, so a link that someone puts there later, or above it, makes the
launch fail. This doesn't make a shared parent directory safe. If another user
puts a directory at a layer's path, the launch mounts that directory.

On the command line, use `--overlay-lower` and `--overlay-upper` instead of
`--rootfs`. `--remove-overlay-upper` deletes the upper and its work directory:

```sh
fcage --remove-overlay-upper /var/cache/myapp/run-42 --identity-map single
```

## Reviewing what a run wrote

An overlay keeps everything that a run wrote in its upper, so you can review it
before you accept it. `ChangeSet::read` compares the upper with the lowers and
lists the changes. `apply` writes the changes you choose into a tree, `fork`
copies the upper to a new one, and `Remove::overlay_upper` deletes it. The
overlay can be a root, or one mounted at a path with
[`overlay_at`](how-the-sandbox-is-built.md#the-mount-profile), such as a working
tree on the host's own root:

```rust,no_run
use ferroday_cage::{IdentityMap, Overlay};
use ferroday_cage::provision::{ChangeSet, Remove};

# fn main() -> Result<(), ferroday_cage::provision::ProvisionError> {
let tree = "/home/user/project";
let upper = "/home/user/.cache/runs/1/upper";
let overlay = Overlay::new().lower(tree).upper(upper);
let changes = ChangeSet::read(&overlay)?;
for change in changes.changes() {
    println!("{:?} {}", change.kind(), change.path().display());
}
changes
    .apply(tree)
    .filter(|change| !change.path().starts_with("target"))
    .run()?;
Remove::overlay_upper(upper)
    .identity_map(IdentityMap::Single)
    .run()?;
# Ok(())
# }
```

This works for an upper and a target that you own, and that's how a sandbox
writes under the single-identity map.

### What a change set lists

Each change has a path, relative to the top of the overlay, and one of four
kinds:

- **Added:** no lower has the path.
- **Modified:** the entry has the same type as before. The change says whether
  its content, mode, owner or extended attributes differ.
- **Removed:** the run deleted the path. A removed directory is one change.
- **Replaced:** the type changed, such as a file that became a directory, or a
  named pipe that became a socket.

The list only has what looks different in the merged view. If the overlay copied
a directory up because of a change below it, the directory itself isn't listed.
A file that was rewritten with the same bytes isn't listed, and neither is one
where only the times changed.

The command that wrote the upper is untrusted, so the reader uses descriptors
and never follows a symbolic link. It only keeps the directories of one level
open at a time. An upper nested deeper than your descriptor limit can therefore
still be read, forked and applied in full.

The change set does keep the path of every change, and in a deep nest, the paths
together grow with the square of the depth. There's a limit for that reason. The
limit is 8 KiB, which is twice `PATH_MAX`. If a path below a directory could be
longer than that, the directory is listed as incomplete, and what lies below it
isn't listed.

An overlay mounted by this library records a deletion as a whiteout and nothing
else. If a layer has any other record, such as the redirect of a renamed
directory, it came from somewhere else. The reader refuses it, and the error
says which entry it was. If the run left an entry that you can't read, it's
still listed, and the change says that it's incomplete.

### Applying a change set

An apply checks every chosen change before it writes anything. If one is
refused, the whole apply is refused and nothing is written. `check` lists the
refusals without writing. To apply the rest, use a `filter` that leaves the
refused paths out. A change is refused for one of these reasons:

- **It touches a protected path.** The next section lists them.
- **The target changed the path after the run began.** This compares the entry's
  change time with the upper's birth time, or with a time that you give to
  `since`. For a forked upper, it's the time when the original run began, which
  the fork records.
- **The target doesn't have the directory that the change is in**, or only has
  it through a symbolic link.
- **It leaves the target's filesystem or crosses a mount**, including a bind
  mount of the same filesystem. This covers the entry itself and everything
  below a directory that the change removes.
- **It removes or replaces a directory that you can't fully check and remove.**
  You might not be able to write to the directory above it, or to read one below
  it. A directory below it that belongs to another user can also refuse your
  writes.
- **It writes a symbolic link that leads out of the target.** The run chose
  where the link leads, such as `/home/user/.bashrc` or
  `../../.ssh/authorized_keys`, and the next tool to write through it would
  write there. The apply refuses a link with an absolute target, or one that
  climbs above the target's top with `..` from its own directory. It also
  refuses a `..` after a name, because the name could itself be a link.

If your tree has links that lead out on purpose, allow them with
`links_leading_out`, or with `--links-leading-out` on the command line.

### Protected paths

Tools act on some files before you've run anything from the project yourself, so
an apply doesn't let a run change them. These are protected at any depth by
default:

- `.git`
- `.envrc`
- `.husky`, from husky
- `mise.toml` and `mise.local.toml`, from mise, with or without a leading dot

These are protected at the top of the target:

- `.vscode`, `.idea`, `.github/workflows` and `.gitlab-ci.yml`
- `.exrc`, `.nvimrc` and `.nvim.lua`, which Vim and Neovim can run from the
  directory that they start in
- Cargo's `.cargo/config.toml` and `.cargo/config`
- Shell startup files and `.ssh`
- The user's systemd units, message bus services, graphical login scripts,
  desktop autostart entries and session environment
- Git's `.gitconfig` and `.config/git`
- The configuration and script directories of lefthook
- `.pre-commit-config.yaml`, from pre-commit
- The other configuration of mise
- The project settings of agent runtimes: `.claude`, `.mcp.json`, `.gemini`,
  `.cursor`, `.codex` and `.agents`

`protect` adds a path, and `protected` replaces the whole set. Names match
without regard to ASCII case, as they do in a case-insensitive directory, so
`.GIT/config` counts as `.git`. A path starts at the target's top, and its `.`
and `..` are resolved, so `/.github/workflows` and `./.github/workflows` are the
same path. Be careful with a path that names the top or climbs above it, or a
name that isn't a single name. It protects everything, so the apply refuses
every change and says which path or name caused it.

A run writes through a link, so the change is listed at the place the link leads
to. For example, a dotfile manager can make the target's `.bashrc` a link to
`dotfiles/bashrc`. If the run appends to `.bashrc`, the change is at
`dotfiles/bashrc`. The apply therefore follows each protected path through the
target's own links.

It protects the place that a path leads to and every link on the way. It also
follows each link inside a protected directory, such as a hook in `.husky` that
links to a script somewhere else. A protected name is looked up at the target's
top and in each directory on a change's path. A link with that name anywhere
else isn't followed.

Git needs more than that. If `.git` is a link to `gitdata`, a hook written
through it is listed as `gitdata/hooks/pre-commit`. As long as `.git` is
protected, the apply also protects what git reads under other names, in the
target and along each change's path:

- Any directory that git would accept as a git directory, whatever its name. It
  has a `HEAD`, and either `objects` and `refs` or a `commondir`.
- Any directory that the changes would turn into one, whether the run made all
  of it or only added what was missing. If you ran git in it, git would obey the
  configuration there. The refusal names the directory, and each change in it is
  refused.
- The git directory that a `.git` link or gitfile leads to.
- Each file that the repository's configuration includes, with `include.path` or
  `includeIf`.
- Each hooks directory that a `core.hooksPath` in its configuration names.
- Each file in the work tree that the configuration names as a program for git
  to run. Examples are `core.fsmonitor = tools/fsmonitor`, which `git status`
  runs, a `hook.<name>.command`, a filter's `clean`, and a diff driver's
  `textconv`. Each word of the command is treated as a path from the top of the
  work tree, so `bash scripts/clean.sh` protects `scripts/clean.sh`. [The next
  section](#settings-that-name-a-program) lists the settings.
- Whatever a link at the configuration, at the hooks directory or at a hook
  leads to, such as a script that a `.git/hooks/pre-commit` link names.

A path is resolved the way git does it: relative to where it's named, and
through the target's own links. Each link on the way is protected too. An
absolute path, one under `~/`, or one that climbs out of the target, counts if
it leads back inside the target. If a git directory is outside the target, the
apply doesn't read it, so whatever its configuration names isn't protected.

If the target holds your own home directory, the apply also reads your
`.gitconfig` and `.config/git/config`, as long as they're protected. It protects
what they include, their hooks directory and the programs they name, if the path
is absolute or starts with `~/`. A relative program or hooks path isn't
protected, because it means a different file in each of your repositories. A
program that git finds on your `PATH` isn't protected either.

#### Settings that name a program

An apply reads these settings as programs, in the configuration of a repository
and in what it includes. They come from the documentation of git 2.98. Each
release of git can add more, and a setting that isn't listed here isn't
protected. If your project uses one, `protect` the file it names.

| Section | Settings |
| --- | --- |
| `core` | `fsmonitor`, `pager`, `editor`, `sshCommand`, `askPass`, `alternateRefsCommand`, `gitProxy` |
| `hook.<name>` | `command` |
| `alias` | Each alias that begins with `!`, in either form |
| `filter.<driver>` | `clean`, `smudge`, `process` |
| `diff`, `diff.<driver>` | `diff.external`, and a driver's `textconv` and `command` |
| `merge.<driver>` | `driver` |
| `interactive`, `sequence`, `pager` | `interactive.diffFilter`, `sequence.editor`, each `pager.<cmd>` |
| `gpg`, `gpg.<format>` | `program`, and `gpg.ssh.defaultKeyCommand` |
| `credential`, `credential.<url>` | A `helper` that is an absolute path or begins with `!` |
| `remote.<name>` | `uploadpack`, `receivepack` |
| `submodule.<name>` | An `update` that begins with `!` |
| `trailer.<key>` | `command`, `cmd` |
| `difftool.<tool>`, `mergetool.<tool>`, `browser.<tool>`, `man.<tool>` | `cmd`, `path` |
| `guitool.<name>` | `cmd` |
| `tar.<format>` | `command` |
| `sendemail`, `sendemail.<identity>` | `toCmd`, `ccCmd`, `headerCmd`, `sendmailCmd`, `smtpServer` |
| `uploadpack`, `gc`, `imap`, `instaweb`, `svn` | `uploadpack.packObjectsHook`, `gc.recentObjectsHook`, `imap.tunnel`, `instaweb.httpd`, `svn.authorsProg` |

A value that git reads as a boolean isn't a program, such as
`core.fsmonitor = true`. Words that the shell expands, such as `$HOME/x`, aren't
read as paths.

### How an apply writes

The check of the change time is there because an overlay doesn't show the run
any later edits to a lower. Suppose you edit a file that the run has already
copied up. The run never sees your edit, and a plain copy would overwrite it.

An apply first stages every file and link in a directory at the target's top,
then moves each one into place. It checks each name again just before that.
Before it removes a directory, it checks everything below it again. If you save
an edit there while the apply is staging, the directory stays.

If staging fails, the target stays as it was. If a move fails, the apply stops
there, and `ProvisionError::ApplyIncomplete` lists what was applied. Don't apply
to a tree that a sandbox currently has mounted as a lower.

If an apply is killed, it leaves its staging directory at the target's top, named
`.apply.<digits>.partial`. A later apply doesn't remove it, because it can't tell
if another apply is still using it. When no apply is running on the target,
delete it yourself.

Wait until every command that writes to the upper has ended before you read,
review and apply the changes. If an entry is written after the read, its change
time shows it, and it's refused with `ProvisionError::SourceChanged`. But a
write through a shared memory mapping doesn't change the time. A process that
mapped a file before the read could still change its bytes after your review,
and nothing would notice.

Removing one name of a file changes the change time of its other names. If the
apply itself removed one, it checks that the other name is still the same file,
and doesn't compare the time.

A directory that the changes modify can deny access to its owner, such as one
with mode `555` that the run widened to write in. The apply opens it to its
owner only, and gives it the mode that the run left once it's done. If the
changes remove a directory, the apply does the same for the directories below
it, so that it can empty them.

An applied file keeps its holes, and names that share an inode still share one.
The permission bits are kept, but not the set-id bits. Your umask limits what
the group and others get, unless the target's entry already gave it to them.

`user.` attributes and access control lists are kept in full, except for a
directory's default list. That list takes the place of the umask for everything
made in the directory. The umask is therefore applied to the list, as it is to a
mode. It limits the entry for others, and also the owning group's entry if the
list names no one. A new entry doesn't take a list from a default list in the
target.

Owners, times and file capabilities aren't kept. Whatever the apply writes gets
the group that the kernel gives to a new entry in that directory. If the
directory has the set-group-ID bit, that's the directory's own group, and a
directory that had the bit in the target keeps it. A named pipe, socket or
device isn't written. The report lists it as skipped, and whatever the target
has there stays.

### Forking an upper

`ChangeSet::fork` copies an upper to a new directory and returns an overlay with
the same lowers and the copy on top. Two sessions can then continue from the
same point. The copy keeps whiteouts, opaque markers, holes, shared inodes,
modes, access control lists and times. It doesn't keep file capabilities,
because you can't set them. Make sure that no sandbox is writing to the upper,
and copy it to a directory outside it.

The copy is new, but its changes date from when the run began. The fork records
that time on the top of the copy, as an attribute in the overlay's own
`user.overlay.` namespace. A sandbox that uses the copy can't write that
attribute. When you apply the copy, the target is checked against that time. An
edit that you made to the target during the first session is therefore still
refused.

On the command line, `--changes` prints a change set, one change per line, and
`--apply-changes` writes one into a tree. With `--json`, each prints a single
JSON document instead. The listing gives the parts of each change as members.
The apply gives the paths it wrote or skipped, or each change that it refused
and why. A path that isn't UTF-8 is written as `{"base64": "..."}`.

```sh
fcage --changes ./run-42 --overlay-lower ~/project
fcage --apply-changes ./run-42 --overlay-lower ~/project --to ~/project --only src
```

## Custom provisioners

`Provisioner` has one method:

```rust,ignore
pub trait Provisioner {
    fn provision(&mut self, request: &ProvisionRequest<'_>) -> Result<(), ProvisionError>;
}
```

Fill `request.staging()` with the root filesystem. Don't assume that this
directory is its final location, because `ensure` moves it into place
afterwards. If your provisioner has errors of its own, wrap them with
`ProvisionError::other`.

The inputs arrive in a `ProvisionRequest`, so new ones can be added as accessors
without changing the method's signature. [Stability and
versioning](stability.md#extension-traits) has the details.

The distribution layers are provisioners of this kind:

- [Debian](debian.md), with the `debian` feature, bootstraps a Debian suite from
  the archive. [Building a Debian package](building-a-debian-package.md) uses it
  in a complete example that builds a `.deb` from source in a sandbox.
- [Alpine](alpine.md) provisions an Alpine or postmarketOS root the same way.
- [Gentoo](gentoo.md) verifies and extracts a signed stage3, then installs
  prebuilt packages from the archive's binary-package host. It's the only one of
  the three that resolves against a root that already has packages in it, about
  three hundred of them.

## The command line

`fcage --provision-tar FILE` provisions the `--rootfs` directory from a tar
archive before it launches the command. If the directory has already been
provisioned, this step is silent and fast, so you can leave the flag in your
command permanently. An xz archive of several blocks is [decoded on several
threads](#decoding-on-several-threads), with the library's default number of
them, and there's no flag to change it:

```console
$ fcage --provision-tar alpine-minirootfs-3.24.1-x86_64.tar.gz \
        --rootfs ./alpine /bin/sh -c 'cat /etc/alpine-release'
3.24.1
```
