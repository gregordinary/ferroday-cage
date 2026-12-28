# Confining an agent's tool commands

A coding agent works by running commands its model chooses: a test suite, a
search, a build. An agent runtime runs each one in a sandbox. The command sees
the host's programs and the project it works on, and writes only to the project.
It reaches none of the user's credentials. Its network reaches one service the
runtime chooses, and, where a build needs them, the package registries alone.
The library ships such a sandbox as a worked example, `agent-tools`, and `fcage`
loads the same sandbox from a profile.

```sh
agent-tools --worktree ~/project -- git status
```

Each part of the sandbox is an ordinary builder call. This chapter takes them in
turn, then the service, the registries, the limits, and the report the example
prints at the end.

## The sandbox

The example's builder calls, for a working tree at `/home/user/project`:

```rust,no_run
use ferroday_cage::{
    Cage, Network, PresentedIdentity, Resource, SeccompPolicy, SeccompRules, Stdio,
};

# fn main() -> ferroday_cage::Result<()> {
let tree = "/home/user/project";
let cage = Cage::builder()
    .host_rootfs()
    .bind(tree, tree)
    .current_dir(tree)
    // The repository's gitdir, and the private one standing in for it.
    .bind("/tmp/agent-tools-session/git/0", "/home/user/project/.git")
    .bind_ro(
        "/home/user/project/.git/objects",
        "/home/user/project/.git/host-objects",
    )
    .hide("/home/user/project/.env")
    .present_as(PresentedIdentity::Own)
    .env("HOME", "/tmp")
    .network(Network::Isolated)
    .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
    .seccomp_reports(true)
    .landlock_resolve_unix(true)
    .rlimit(Resource::CoreDump, 0, 0)
    .stdin(Stdio::Null)
    .stop_with_caller(true)
    .path_lookup(true)
    .command("git")
    .arg("status")
    .build()?;
# let _ = cage;
# Ok(())
# }
```

The limits come later in the chapter, since the example chooses where they
apply at run time. A core-dump limit of 0 holds in every case, because a core
dump lands in the working tree. The command's standard input is empty. If the example exits,
the sandbox stops with it.

### The root

[`host_rootfs`] roots the sandbox on the host's own tree, read-only, so the
command finds every program and library the host has. The root hides `/home`,
`/root`, `/run`, `/var/run` and `/var/tmp`, which hold the user's credentials and
the host's live sockets. A home directory elsewhere stays in view, and
`--empty-root` leaves it out. [The host's own
root](how-the-sandbox-is-built.md#the-hosts-own-root) sets out what stays in
view.

`--empty-root` composes an [empty
root](how-the-sandbox-is-built.md#an-empty-root) instead. It binds the host's
`/usr` and `/etc` read-only. The top-level directories follow the host's: a
directory is bound, and a link a merged `/usr` made is made again. The command
then sees what the example names, and nothing else of the host. A program
installed elsewhere, such as under `/opt`, is then missing, and `--expose` binds
it back read-only.

### The working tree

The working tree is bound read-write at its own path, so a path in the command's
output names the same file on the host. It is the one place the command writes,
besides the sandbox's own `/tmp`. Its `.env` is hidden, since it conventionally
holds the project's secrets. A hidden file reads empty and refuses a write, and
a tree without one hides nothing. A tree with secrets in more files than that can
have them [hidden by name](how-the-sandbox-is-built.md#hiding-files-by-name),
wherever in it they are. Its git repository is the next section's.

A path that [`read_only`] protects must exist, since a path left missing is one
the command can create. `--hide` and `--read-only` add paths of the caller's,
and a relative one is taken inside the working tree. `--expose` binds a host
path read-only at its own path, such as a toolchain installed under the hidden
home directory.

### Git

A working tree the command writes is input a host tool acts on later, and git
acts on it unasked. Every git command reads the configuration of the
repository it finds, and `git status` runs that configuration's
`core.fsmonitor`. A command that wrote a gitdir the user's git reads could run
code as the user the next time the user runs git.

Making the configuration and the hooks read-only does not close that. Git also
reads a `commondir` file beside them, a submodule's `.git` file, and a rebase's
list of commands to run. So in every mode the command writes no gitdir the
user's git reads. `--git` chooses how git in the sandbox reaches the
repository:

| Mode | What the command's git does | What reaches the repository |
| --- | --- | --- |
| `private`, the default | Stages, commits, branches, stashes, rebases | Its commits, checked, and the checked-out branch where they fast-forward it |
| `read-only` | Reads history and reports status, and fails to write | Nothing |
| `isolated` | As `private`, in a checkout of `HEAD` in the session | Its commits, checked, and no branch moves |

**Private gitdirs.** Each gitdir the tree uses gets a private one in the
session, bound at the gitdir's own path. That is the top level's, each
submodule's, and a linked working tree's. A private gitdir starts from the
repository's refs, `HEAD` and index. It borrows the repository's objects
read-only through `objects/info/alternates`. The repository's own hooks are
bound read-only in it, so the project's hooks run on the command's commits,
inside the sandbox.

**Taking commits in.** After the command, an ordinary `git fetch` takes its
branches, tags and `HEAD` into the repository, under `refs/agent/<session>/`.
The side git fetches from, `git upload-pack`, runs in a sandbox of its own over
the private gitdir. The fetch checks every object as it would from an untrusted
server, so a commit whose tree holds a `.git` entry is refused.

That sandbox reads what the command wrote, and git quotes what it reads. So it
has the command's own root, hidden paths and limits, and no network. Taking the
commits in ends after 60 seconds whatever `--timeout` says, since a gitdir can
hold a named pipe that git never finishes reading.

**The host's git.** The example runs git on the host as well, to read the
repository and to move its branch. A repository's configuration names programs
in more places than a list can keep up with, so that git reads none of it. It is
given a configuration the example writes, holding how the repository keeps its
objects and refs and who its reflog names. It runs no hook, no filter, no
`core.fsmonitor` and no `core.alternateRefsCommand`, whoever set them.

In private mode the branch the user has checked out then moves to the
command's. It moves only as a fast-forward that adds no submodule and leaves
`.gitmodules` as it was. Its index follows, and the working tree stays as the
command left it. A branch the user moved on meanwhile is not a fast-forward, so
the command's stays under `refs/agent/` for the user to merge. A ref the
repository already has at the same commit leaves the namespace.

**Sessions.** A session holds the private gitdirs and an isolated checkout.
Without `--session`, each run has a temporary one, removed once its commits are
in. What the command staged and did not commit goes with it. `--session DIR`
keeps one across commands, as a runtime does for one task's many commands. A
session holds what commands wrote, so nobody runs git inside one. A temporary
session whose commits could not be taken in is kept, and the example names it.

**Held paths.** The paths in the tree that git obeys are bound read-only:

- Each submodule's `.git` file, and the directory of each submodule not
  checked out.
- A linked working tree's `.git` file, and every other repository already in
  the tree, a bare one under any name among them.
- The files and the hooks directory the configuration names inside the tree.
- Each file in the tree that the configuration names as a program for git to
  run. Examples are `core.fsmonitor = tools/fsmonitor`, which `git status`
  runs, and the script in a filter's `sh scripts/clean.sh`. One the tree lacks
  is not held, and the command can make it there. Under `--overlay`, `--apply`
  refuses it.
- What a link among the hooks leads to there, such as a script a
  `.git/hooks/pre-commit` link names.
- The name `.git` at the top of a tree that is no repository's.

A held path keeps its name: the directories above it in the tree are held in
place, so the command can rename none of them, while it writes inside them as
before. After the command, the example checks that each held path, and each
directory above one, is still the entry it was. Where one is not, it takes
nothing in and names the path.

A tree that is no repository's gets none from the command. A `.git` the command
made there would be one the user's git obeys, and one a later run would take for
the user's own. The example holds the name with an empty directory, which it
removes again, so `git init` at the top fails in the sandbox. Run it on the host
first to give the command a repository. `--git isolated` refuses such a tree,
which has no `HEAD` to check out, and every mode refuses a working tree that is
a git directory itself.

`--protected` prints them, with the gitdir mounts, and exits. A runtime's own
editing tool runs outside the sandbox, so it refuses the same paths. A
submodule that keeps its gitdir inside the tree, where a command could have
written it, is refused until `git submodule absorbgitdirs` moves it out. So is
a repository using an extension a private gitdir cannot stand in for, such as a
partial clone's, which runs with `--git read-only` instead.

**Reported.** A repository the command creates beneath the top of the tree is
past what a mount can hold, and git honors one. Added with `git add -A`, it
becomes a submodule, and `git status` then runs its `core.fsmonitor`. It needs no
`.git` either. Git takes any directory holding `HEAD`, `objects` and `refs` for a
repository, and obeys the `config` beside them when run there.

The example reports each one after the command, whatever its name, unless
`--no-repository-report` is given.

### The identity

[`present_as`] with `PresentedIdentity::Own` runs the command as the caller's own
uid and gid. Files the caller owns read as the command's, and `id` finds the
caller's account in the host's `/etc/passwd`. A program that refuses to run as
root, or behaves differently as root, sees an ordinary user. The command holds no
capability, runs with no-new-privileges, and cannot become root inside.
[Presenting the caller as another
identity](identity-maps.md#presenting-the-caller-as-another-identity) gives the
detail.

A command that is not root inside gets no `HOME` from the base environment, and
the caller's own home directory is hidden. The example sets `HOME` to `/tmp`,
which is empty at each launch and is discarded with the sandbox. A tool that
keeps a cache in the home directory then has a writable one. A tool that reads
its configuration there finds none, and the caller passes what it needs with
`--env`.

### The restrictions

[`SeccompRules::curated`] denies the syscalls a tool command has no use for:
mounting, creating or entering a namespace, loading a kernel module, and tracing
among them. A tool that builds a sandbox of its own, such as a browser under
test, needs some of them. The [seccomp
section](hardening.md#seccomp-syscall-filters) lists the roster.

The paths hidden and made read-only in the working tree also put the command under
[the mount filter](how-the-sandbox-is-built.md#the-mount-filter), whatever is
relaxed. It can be given namespaces of its own, but no mount namespace, so a
browser's sandbox works and a `bwrap` one does not. Its refusals are not among
those [reported](#a-refusal-and-a-rerun-past-it).

A read-only mount refuses a write, and does not refuse a connection to a socket.
A hidden path covers only the places it names. So a pathname socket anywhere else
in view, such as one in the working tree, accepts the command's connection.
[`landlock_resolve_unix`] refuses those connections, except to a socket the
command or a process it started created. It needs Landlock ABI 9, and a kernel
below it refuses the build that asks for it. The example therefore asks for it
where [`host::landlock_enforces_fs`] reports that the kernel enforces
`FsAccess::RESOLVE_UNIX`, and says on standard error where it cannot.

The sandbox's own PID and network namespaces keep its signals and its abstract
sockets from the host's processes. No [Landlock
scope](hardening.md#landlock-scopes) is needed for either.

### A refusal, and a rerun past it

A command the roster stops sees an errno, and its output may not say why. With
[`seccomp_reports`], the filter's refusals reach the runtime instead: each names
the syscall, the program that made it, and the errno it got. The example prints
each one with the relaxation that would admit it:

```text
unshare: unshare failed: Operation not permitted
agent-tools: the seccomp filter denied unshare to thread 3159327 (unshare): EPERM (--relax unshare allows it)
```

That is what a runtime offers its user when a command fails: rerun it in a
wider sandbox, past exactly what stopped it. `--relax SYSCALL` takes that
syscall's entries out of the roster with [`SeccompRules::relax`], and leaves the
rest in force:

```sh
agent-tools --worktree ~/project --relax unshare -- sh -c 'unshare --user true'
```

A call the roster answers `ENOSYS`, as it answers `clone3` so that the C library
falls back to `clone`, is not a refusal and is not reported. Landlock's
refusals are not reported either: the kernel records them only where an
unprivileged process cannot read them, and the command sees `EACCES`. [Reporting
the filter's refusals](hardening.md#reporting-the-filters-refusals) sets out
what reports cost and what they require.

## Reviewing what the command wrote

By default the command writes straight into the working tree. With `--overlay
DIR`, the tree is overlaid instead, through [`overlay_at`]. The command's
writes land in `DIR` and the tree is left as it was. After the command, the
example prints what changed, and what an apply would refuse:

```text
agent-tools: the command's changes to the working tree, in /home/user/.cache/agent/1:
  modified ".envrc" (content)
  added "added"
  modified "file" (content)
agent-tools: --apply would refuse ".envrc": it touches the name ".envrc" at any depth
```

`DIR` persists, so further commands with the same `--overlay` add to the same
changes. `--apply` writes them into the tree and discards them. `--skip PATH`
leaves a path out of the apply, from the tree's top or as an absolute path
inside it. One that leaves out no change refuses the apply, since what it was
meant to leave out would otherwise be written. `--discard` throws the changes
away. Both work with no command:

```sh
agent-tools --worktree ~/project --overlay ~/.cache/agent/1 -- make fmt
agent-tools --worktree ~/project --overlay ~/.cache/agent/1 --apply --skip .envrc
```

An apply protects the library's [default paths](provisioning.md#applying-a-change-set),
and the held paths git obeys as well. A directory the command composed into a
repository, under any name, is refused with them. It refuses a path the tree
changed after the first command's overlay was made, and a symbolic link the
command made that leads out of the tree. A refused apply writes nothing and
exits 1. The command's commits still come back under `refs/agent/`, and the
branch does not move. Until an apply, the tree on the host is the one before the
command. A branch moved to the command's commits would show it as undoing them.

## One sandbox for a session

The example runs each command in a sandbox of its own. That keeps what a command
writes in the project, and nothing it starts. Some runtimes need a process to
outlive the command that started it, such as a server the next command tests
against. Such a runtime keeps one sandbox for the session.

It starts the sandbox with no command of its own. Each command then runs in it as a further command,
confined as a first command is. [Further
commands](process-model.md#further-commands) sets out what such commands share
and what each keeps to itself. The `session-sandbox` example runs one. A
runtime that drives `fcage` keeps one through [a session over a
socket](#a-session-over-a-socket).

## The service

The sandbox's network namespace has a loopback of its own, which reaches nothing
outside. The runtime gives the command one way out: a TCP port on that loopback,
which the runtime serves itself. [`Pending::listen`] makes the listener in the
sandbox's namespace before the command starts, and hands it to the caller:

```rust,no_run
use std::net::{Ipv4Addr, SocketAddr};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let cage = ferroday_cage::Cage::builder().host_rootfs().command("/usr/bin/git").build()?;
let pending = cage.spawn_pending()?;
let listener = pending.listen(SocketAddr::from((Ipv4Addr::LOCALHOST, 8080)))?;
listener.set_nonblocking(true)?;
let mut running = pending.proceed()?;
# let _ = (listener, running.wait()?);
# Ok(())
# }
```

The example answers each connection with a stand-in service, which replies to an
HTTP request with a line naming it. A runtime puts its own service there, such
as a proxy that admits the registries a build needs. What that service carries,
and where, is the runtime's policy, and the command's network reaches nothing
else. `--port` moves the port.

The service runs in the caller's process. What it holds for the command, a
thread, a buffer, and the time each connection takes, is bounded by none of the
command's limits. The example answers at most 16 connections at once, and gives
each 10 seconds in all for its request. A connection past that waits in the
listener's backlog. A runtime's own service needs bounds of the same kind.

Nothing of the caller's runs inside the sandbox, so the command is the sandbox's
only program, and a request to stop reaches it directly.

### Waiting

The example waits on two descriptors in one `poll`. The handle's [readiness
descriptor](embedding.md#waiting-without-a-thread) is readable while
[`Running::try_wait`] has work, and the listener is readable once the command
connects. The timeout is the next deadline of an [`Escalation`]. Once
`--timeout` runs out, the escalation asks the command to stop, and kills it 5
seconds later:

```rust,no_run
# use std::net::TcpListener;
# use std::time::Instant;
# use ferroday_cage::relay::Escalation;
# use ferroday_cage::{ExitStatus, Running};
use rustix::event::{PollFd, PollFlags, Timespec};

# fn serve(
#     running: &mut Running<'_>,
#     listener: &TcpListener,
#     escalation: &mut Escalation,
# ) -> Result<ExitStatus, Box<dyn std::error::Error>> {
let status = loop {
    if let Some(status) = running.try_wait()? {
        break status;
    }
    if escalation.passed() {
        escalation.expire(running)?;
        continue;
    }
    let timeout = escalation
        .deadline()
        .map(|deadline| deadline.saturating_duration_since(Instant::now()))
        .and_then(|left| Timespec::try_from(left).ok());
    let mut ready = [
        PollFd::new(&*running, PollFlags::IN),
        PollFd::new(listener, PollFlags::IN),
    ];
    rustix::event::poll(&mut ready, timeout.as_ref())?;
    if !ready[1].revents().is_empty() {
        if let Ok((connection, _)) = listener.accept() {
            // Answer on a thread of its own, so the wait goes on.
            std::thread::spawn(move || drop(connection));
        }
    }
};
# Ok(status)
# }
```

An event loop registers the same two descriptors. A listener keeps the
sandbox's network namespace in being, so the example drops it once the wait
returns.

## The registries

A build fetches its dependencies, which the service alone does not reach.
`--registries` gives the command a second way out: the library's [network
stack](userspace-networking.md#the-native-stack), bounded to the package
registries a build fetches from. The listener stays, so the command reaches the
service as well. A build then runs its dependencies' code with the registries in
reach. [Installing dependencies](installing-dependencies.md) fetches them in one
sandbox and builds them in another, which has no network.

The stack takes one allow rule for each name a registry serves from, on port 443
alone. They are the names `cargo`, `pip`, `npm` and `go` reach to fetch a
package, as the stack's reports name them:

| Ecosystem | Names |
|---|---|
| crates.io | `index.crates.io`, `static.crates.io` |
| PyPI | `pypi.org`, `files.pythonhosted.org` |
| npm | `registry.npmjs.org` |
| Go | `proxy.golang.org`, `sum.golang.org` |

The stack is built before the sandbox, whose `resolv.conf` names the stack's
nameserver. It is attached before the command starts, as the listener is made,
and stopped once the command has exited:

```rust,no_run
use ferroday_cage::{Cage, NetStack};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut builder = NetStack::builder();
for registry in [
    "index.crates.io:443",
    "static.crates.io:443",
    "pypi.org:443",
    "files.pythonhosted.org:443",
    "registry.npmjs.org:443",
    "proxy.golang.org:443",
    "sum.golang.org:443",
] {
    builder = builder.allow(registry.parse()?);
}
let stack = builder.build()?;

let tree = "/home/user/project";
let cage = Cage::builder()
    .host_rootfs()
    .bind(tree, tree)
    .current_dir(tree)
    .nameservers(stack.nameservers())
    .path_lookup(true)
    .command("cargo")
    .arg("fetch")
    .build()?;
let pending = cage.spawn_pending()?;
let mut handle = stack.attach(&pending)?;
let reports = handle.take_reports().expect("the reports are not yet taken");
let printer = std::thread::spawn(move || {
    while let Ok(report) = reports.recv() {
        if report.is_refusal() {
            eprintln!("agent-tools: the network stack {report}");
        }
    }
});
let mut running = pending.proceed()?;
let status = running.wait()?;
handle.stop()?;
printer.join().expect("the printer finishes once the stack stops");
# let _ = status;
# Ok(())
# }
```

### What the rules admit

The stack's [nameserver](userspace-networking.md#dns) answers these names and
no other, and pins each address it resolves for one to that name. A TCP flow to
port 443 reaches a pinned address alone. A server name the flow sends must be
one of the names too, since a content network serves many sites at one address.
A flow that sends none, in a ClientHello without one or in bytes that are
neither TLS nor HTTP, is held to its address alone. A UDP flow is refused, so a
QUIC client falls back to TCP. [Names](userspace-networking.md#names) and
[Server names](userspace-networking.md#server-names) set out each rule.

Everything else is refused. The stack reports each refusal, and the example
prints it on standard error:

```text
agent-tools: the network stack refused the A question for example.com from 10.0.2.15:59100: no allow rule admits it
agent-tools: the network stack refused tcp from 10.0.2.15:46748 to 198.51.100.7:443: no allow rule admits the address, and the stack resolved no name an allow rule admits to it
```

The stack never waits on a reader, so a thread of the example's reads the
reports beside the wait. A report the queue has no room for is dropped and
counted, and the example says how many once the stack has stopped.

`--allow RULE` admits more, in the [rule
grammar](userspace-networking.md#destination-rules). `github.com:443` admits a
dependency fetched from Git. A mirror on the local network needs an address
rule, since a name rule never admits a private address. `fcage --netstack
--netstack-learn FILE` [writes the rules](userspace-networking.md#learning-an-allowlist)
that admit what one run of a build reached, for review.

`--registries` needs the host's own root. The empty root binds the host's
`/etc`, and a host directory bound there claims its `resolv.conf`. The library
then places no file naming the stack's nameserver, and the command resolves no
name.

### Asking for more

A build that needs one host more is refused, and runs again with a wider rule.
`--ask PROGRAM` has the stack [ask before it
refuses](asking-before-a-refusal.md) instead. The example runs `PROGRAM` on the
host for each request, one at a time. Its arguments are the rule that would admit
the attempt, and what the command attempted. Exit status 0 allows the rule until
the command exits, and any other status refuses it.

A desktop's dialog makes a short one:

```sh
#!/bin/sh
exec zenity --question --no-markup --default-cancel \
    --title "agent-tools" --text "The command asks for $2. Allow $1?"
```

```sh
agent-tools --worktree ~/project --registries --ask ~/bin/ask-me -- npm ci
```

The command waits up to 120 seconds for an answer, and a later one counts for its
next attempt. Once the command has exited, the example prints the flag that states
each rule allowed:

```text
agent-tools: allowed while the command ran (--allow example.com states it)
```

The answer is [the user's to give](asking-before-a-refusal.md#who-can-answer),
and the command must have no part in it. Its output shares the example's
terminal, where it could imitate a prompt, so the question goes to a dialog. The
example refuses a program inside the working tree, which the command could
rewrite. A runtime that links the library answers from its own interface, as [In
the library](asking-before-a-refusal.md#in-the-library) shows.

## The limits

A command can fork without end and allocate without end, so the example bounds
both. It bounds each process alone everywhere, and where it runs in a delegated
cgroup, it bounds the whole process tree in a [cgroup of the command's
own](hardening.md#limits-on-the-whole-tree) as well. The cgroup limits are not
required, so a sandbox without a parent runs on the per-process limits, and its
resolved inputs report the cgroup limits as not applied:

```rust,no_run
use ferroday_cage::{Cage, CgroupLimit, Resource};

# fn main() -> ferroday_cage::Result<()> {
# let delegated: Option<std::path::PathBuf> = None;
let builder = Cage::builder()
    .host_rootfs()
    .command("/usr/bin/make")
    .rlimit(Resource::Data, 4 << 30, 4 << 30)
    .rlimit(Resource::Processes, 1024, 1024)
    .cgroup_required(false)
    .cgroup_limit(CgroupLimit::MemoryMax(4 << 30))
    .cgroup_limit(CgroupLimit::MemorySwapMax(0))
    .cgroup_limit(CgroupLimit::PidsMax(1024));
let builder = match delegated {
    Some(parent) => builder.cgroup_parent(parent),
    None => builder,
};
# let _ = builder.build()?;
# Ok(())
# }
```

A memory limit alone lets a tree that reaches it go on in swap, and a swap limit
of 0 keeps the tree in memory. A host that does not account swap has no
`memory.swap.max`, and the library refuses the launch with
`Error::CgroupRefused`, which the example learns from `host::cgroup_blocker`
before it names the parent. The per-process limits bound less: each process can
hold 4 GiB of writable memory, and [Resource limits](hardening.md#resource-limits)
says how the kernel counts processes.

### Finding a delegated cgroup

A delegated cgroup is one the caller can create cgroups in. The example looks for
one in the cgroup it runs in:

1. [`host::own_cgroup`] names the cgroup it runs in.
2. It takes that cgroup only where it runs there alone, since a cgroup that holds
   processes cannot enable a controller for its children.
3. It creates a leaf named `agent-tools`, and moves itself into it. The
   commands' cgroups are then created beside the leaf. The move is the
   example's own: the library moves no process of the caller's.
4. [`host::cgroup_blocker`] answers whether the cgroup can hold a command's
   cgroup with the limits, by the steps a launch takes. Its answer is the
   refusal a launch would fail with: a cgroup not delegated to the example, a
   controller the cgroup does not offer, or a kernel without
   `memory.swap.max`, among others.

Where a step fails, the example names no parent and runs on the per-process
limits, and says why on standard error. A scope from `systemd-run --user --scope -p Delegate=yes` is a
delegated cgroup with nothing else in it, and so is a service with
`Delegate=yes`.

## The report

Once the command has exited, the example reports its status and what it used, on
standard error. Under a cgroup the figures are the whole tree's: processor time,
peak memory, the most processes at once, and the processes the memory limit
ended. Otherwise they are the processor time of the command and its collected
descendants, and the peak memory of the largest one process. A command that
allocates past the memory limit reports:

```text
agent-tools: limits on the whole tree, in a cgroup beneath /sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/run-r2d51.scope
agent-tools: the command's status: terminated by signal 9
agent-tools: the whole tree used 0.16 s of user time and 1.98 s of system time, and held at most 4096.0 MiB of memory and 3 processes
agent-tools: the memory limit ended a process of the tree
```

A command that ignores the request to stop is killed. The kill ends the
sandbox's init before it reports, as [The process
model](process-model.md#resource-usage) sets out, so a killed command reports
the whole tree's figures under a cgroup and none otherwise.

The example exits with the command's own exit code, or 128 plus the number of
the signal that ended it. A command that outlives `--timeout` gives 124, as
`fcage --timeout` does.

## From the command line

`crates/ferroday-cage/examples/agent-tools.toml` gives `fcage` the same sandbox.
The profile extends the [preset](profiles.md#presets) `:registries`, which holds
what every command shares, the registries included. `--profile :registries`
names it where the file is not at hand. The command line adds the working tree,
its repository read-only, and a forward of the loopback port to the runtime's
service on the host:

```sh
fcage --profile crates/ferroday-cage/examples/agent-tools.toml \
    --bind "$PWD" "$PWD" --chdir "$PWD" --read-only "$PWD/.git" \
    --hide "$PWD/.env" --forward-loopback 8080 127.0.0.1:8080 \
    --timeout 600 -- git status
```

`fcage` offers the read-only mode alone, since a private gitdir needs the
example's steps before and after the command. A submodule's `.git` file takes a
`--read-only` of its own, as `agent-tools --git read-only --protected` lists. A
path made read-only must exist, so run `git init` first in a tree that is no
repository's. Without the flag, the command could make a repository there for
the user's git to obey.

`--forward-loopback` carries each connection to the target the service listens
at on the host, a TCP address or a unix socket. Keep a unix target, and every
directory above it, outside the working tree and every other writable bind. A
command that can write there can put another socket at the target's name for
`fcage` to connect to. It holds at most 128
connections at once, gives the service 30 seconds to take each one, and resets
every one it holds when the command ends, so a connection the service keeps
open does not outlast the run. [A listener on the sandbox's
loopback](userspace-networking.md#a-listener-on-the-sandboxs-loopback) sets out
its bounds.

The profile's `[netstack]` table holds the registries' rules. `--netstack`
attaches the stack it configures, as `--registries` does, and `fcage` writes
each refusal the stack reports on standard error. Without `--netstack` the
table is unused, and `fcage` says so. With `--share-net` as well, `fcage`
refuses the run, since no rule holds on the host's network:

```sh
fcage --profile crates/ferroday-cage/examples/agent-tools.toml --netstack \
    --bind "$PWD" "$PWD" --chdir "$PWD" --read-only "$PWD/.git" \
    --hide "$PWD/.env" --forward-loopback 8080 127.0.0.1:8080 \
    --timeout 600 -- cargo fetch
```

`--netstack-allow RULE` admits more, as `--allow` does. A project that needs more
at every run states it in a profile of its own, which
[extends](profiles.md#profiles-over-profiles) this one. `--netstack-ask SOCKET`
asks before a refusal, as `--ask` does. `fcage --approve SOCKET` answers from
another terminal, and so does [a program of the
runtime's](driving-fcage-from-a-program.md#answering-a-runs-requests). Keep the
socket outside the working tree and every other writable bind.

The profile turns the seccomp filter's reports on, so `fcage` writes each call
the roster refuses on standard error, and `--seccomp-relax SYSCALL` relaxes the
roster as `--relax` does.

The profile carries both sets of limits, the cgroup's with `required = false`.
With a delegated parent, `--cgroup-parent DIR` applies the limits on the whole
tree; [Limits on the whole tree](hardening.md#limits-on-the-whole-tree) shows a
shell moving itself into a leaf first. Without one, `fcage` runs the command on
the per-process limits and says so on standard error.

The profile leaves the unix-socket restriction to the host root's default,
which applies where the kernel enforces it. `--landlock-resolve-unix` asks for
it outright, and a kernel below Landlock ABI 9 then refuses the launch. The
example's tests hold the profile, composed with the flags above, to the sandbox
the example builds. They hold its `[netstack]` table to the stack
`--registries` attaches.

### A session over a socket

A runtime in any language keeps [one sandbox for a
session](#one-sandbox-for-a-session) through `fcage`. `fcage --serve` holds the
sandbox, and the runtime asks for each tool command over the session's socket:

```sh
fcage --serve "$XDG_RUNTIME_DIR/agent.sock" \
    --events /dev/fd/3 --serve-until-closed /dev/fd/4 \
    --profile crates/ferroday-cage/examples/agent-tools.toml --netstack \
    --bind "$PWD" "$PWD" --chdir "$PWD" --read-only "$PWD/.git" \
    --hide "$PWD/.env"
```

The runtime starts `fcage` with two pipes. It reads the session's events from
the first, and holds the write end of the second, so the session ends with the
runtime. [Driving fcage from a program](driving-fcage-from-a-program.md#a-session)
sets out the protocol, and each step of a task has a place in it:

| The runtime's step | In the session |
| --- | --- |
| Start a task's sandbox | Start `fcage --serve`, and wait for `serving` on its event stream |
| Run a tool command | Send an `exec` request that passes a pipe for the command's output |
| Bound a command | State the request's `timeout` |
| Cancel a command | Send a `signal` request, or close the connection |
| Learn why a command failed | Read the exec's `seccomp` events and the session's `network` events |
| Ask the user about a new destination | Start the session with `--netstack-ask`, and [answer each request](driving-fcage-from-a-program.md#answering-a-runs-requests) on that socket |
| End the task | Send a `stop` request |

The command writes straight into the pipe the request passed. The runtime
reads the pipe while it waits for the response, since a command blocks once its
pipe is full. The response says that the command has ended. The pipe's end does
not, because a process the command left running holds the pipe open.

Such a process is what a session is for: a server one command starts is there
for the next. Where the filter reports its refusals, the session waits 2
seconds for the last of them after a command that left a process behind. It
then sends a `warning` event before the response, and writes no more of that
process's refusals.

A refusal of the seccomp filter's belongs to one command, and arrives on that
command's connection. A refusal of the network stack's belongs to the sandbox,
and arrives on the session's own event stream, whichever command caused it.

A tool command cannot use the session it runs in. The session refuses every
connection from a sandbox, and the host's root hides `$XDG_RUNTIME_DIR`, which
holds its socket.
[Who can use a session](driving-fcage-from-a-program.md#who-can-use-a-session)
sets out both defenses.

## Running the example

The example lives in `crates/ferroday-cage/examples/agent-tools/` and needs
the `hardening` and `netstack` features. `--worktree` names the working tree,
and the current directory is the working tree without it. A command without a
slash is found on the sandbox's `PATH`:

```sh
cargo run --example agent-tools --features hardening,netstack -- \
    --worktree ~/project -- git status
cargo run --example agent-tools --features hardening,netstack -- \
    --worktree ~/project -- curl -s http://127.0.0.1:8080/status
cargo run --example agent-tools --features hardening,netstack -- \
    --registries --worktree ~/project -- npm ci
```

A toolchain installed under the home directory is hidden with it. `--expose`
binds it back, and `--env` names it, as for a rustup installation:

```sh
cargo run --example agent-tools --features hardening,netstack -- \
    --registries --worktree ~/project \
    --expose ~/.rustup --expose ~/.cargo/bin \
    --env RUSTUP_HOME ~/.rustup --env PATH ~/.cargo/bin:/usr/bin:/bin \
    -- cargo fetch
```

To bound the whole tree, run the example in a scope of its own. `cargo run`
replaces itself with the example, which then runs in the scope alone:

```sh
systemd-run --user --scope -p Delegate=yes \
    cargo run --example agent-tools --features hardening,netstack -- \
    --worktree ~/project -- git status
```

## What stays in view

The sandbox confines what the command writes and whom it talks to. Six things
remain the caller's to decide:

- The rest of the host's tree stays readable, `/etc`, `/opt` and `/sys` among
  it. A path there that holds a secret is hidden with `--hide`, or left out by
  `--empty-root`.
- The project's files are the command's to write, those a tool runs included.
  That covers a Makefile and an `.envrc`. It covers the scripts a hook manager
  such as husky, pre-commit or lefthook keeps in the tree, which the user's own
  commit runs.
- The service is as narrow as its policy. A proxy that admits every
  destination gives the command the network.
- What `--ask` allows is as wide as the rule it shows, until the command exits.
- The registries are as narrow as a name rule. Each sits behind a content
  network, where a client can name an admitted server and ask it for another
  site. A registry that takes uploads where it serves downloads, as npm's does,
  carries what a command publishes there with a token of its own. [Server
  names](userspace-networking.md#server-names) sets out the rest.
- The curated seccomp roster is a convenience posture rather than a boundary
  claim, and neither limit covers I/O or disk use. [What this boundary does not
  cover](hardening.md#what-this-boundary-does-not-cover) sets out the rest.

[`host_rootfs`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.host_rootfs
[`read_only`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.read_only
[`overlay_at`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.overlay_at
[`present_as`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.present_as
[`SeccompRules::curated`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.SeccompRules.html#method.curated
[`seccomp_reports`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.seccomp_reports
[`SeccompRules::relax`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.SeccompRules.html#method.relax
[`landlock_resolve_unix`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.landlock_resolve_unix
[`host::landlock_enforces_fs`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.landlock_enforces_fs.html
[`host::own_cgroup`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.own_cgroup.html
[`host::cgroup_blocker`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/host/fn.cgroup_blocker.html
[`Pending::listen`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Pending.html#method.listen
[`Running::try_wait`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Running.html#method.try_wait
[`Escalation`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/relay/struct.Escalation.html
