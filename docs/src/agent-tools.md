# Confining an agent's tool commands

A coding agent works by running commands that its model chooses, such as a test
suite, a search or a build. This chapter shows how an agent runtime can run each
one in a sandbox, where:

- The command sees the host's programs and the project it works on.
- It can write only to the project.
- It can't read the user's credentials.
- Its network has only one service, which the runtime chooses. For builds, you
  can add the package registries.

The library comes with an example that does all this, `agent-tools`. `fcage` can
run the same sandbox from a profile.

```sh
agent-tools --worktree ~/project -- git status
```

The example uses ordinary builder calls. This chapter goes through them, and
then through the service, the registries, the limits, and the report that the
example prints at the end.

## The sandbox

These are the example's builder calls, for a working tree at
`/home/user/project`:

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

The core-dump limit of 0 is there because a core dump would be written to the
working tree. The other limits come [later](#the-limits). The command's standard
input is empty. If the example exits, the sandbox stops too.

### The root

[`host_rootfs`] uses the host's own files as the sandbox's root, read-only. The
command can then find every program and library that the host has. `/home`,
`/root`, `/run`, `/var/run` and `/var/tmp` are hidden, because they contain the
user's credentials and the host's live sockets. A home directory anywhere else
stays visible. [The host's own
root](how-the-sandbox-is-built.md#the-hosts-own-root) lists what else does.

With `--empty-root`, the example starts from an [empty
root](how-the-sandbox-is-built.md#an-empty-root) instead, and binds the host's
`/usr` and `/etc` read-only. It also copies the host's top-level layout. If
`/bin` or `/lib` is a link into `/usr` on the host, it's a link here too. If
it's a real directory, it's bound read-only.

The command sees nothing else of the host, so a home directory is left out
wherever it is. Programs in other places, such as `/opt`, are missing too. Use
`--expose` to add one back, read-only.

### The working tree

The working tree is bound read-write at its own path. A path in the command's
output is therefore the same file on the host. Apart from the sandbox's own
`/tmp` and `/dev/shm`, this is the only place the command can write.

The tree's `.env` is hidden, because projects usually keep their secrets there.
A hidden file looks empty and can't be written. If there isn't one, nothing
happens. If your tree has secrets in other files, use `--hide` for each one. The
library and `fcage` can also [hide files by
name](how-the-sandbox-is-built.md#hiding-files-by-name), wherever they are in
the tree. Don't save changes to a hidden file while a command runs, because
[that can uncover
it](how-the-sandbox-is-built.md#when-the-host-replaces-a-protected-file).

Three flags change what the command sees:

- `--hide` hides another path. A relative path is taken from the working tree.
- `--read-only` protects another path from writes. A relative path is taken from
  the working tree. The path must exist, because otherwise the command could
  create it. This is also a rule of [`read_only`] itself.
- `--expose` adds a host path read-only, at its own path. Use it for a toolchain
  in the hidden home directory, for example.

### Git

The files a command writes in your tree are later read by your own tools, and
git is the riskiest one. Every git command reads the configuration of the
repository it finds, and that configuration can run programs. For example,
`git status` runs the program in `core.fsmonitor`. If a command could write to
your `.git` directory, it could run code as you the next time you use git.

Making the configuration and the hooks read-only isn't enough. Git also reads a
`commondir` file next to them, the `.git` file of a submodule, and the list of
commands in a rebase. So in every mode, the command can't write to any git
directory that your own git reads. `--git` chooses how git in the sandbox gets
to the repository:

| Mode | What git can do in the sandbox | What comes back to your repository |
| --- | --- | --- |
| `private`, the default | Stage, commit, branch, stash and rebase | Its commits, after a check. Your checked-out branch also moves, if they fast-forward it. |
| `read-only` | Read the history and show the status. Writes fail. | Nothing |
| `isolated` | The same as `private`, in a separate checkout of `HEAD` | Its commits, after a check. No branch moves. |

#### Private git directories

The example makes a private copy of each git directory that the tree uses, and
mounts it at the original's path. The tree can have several: its own, and one
for each submodule. If the tree is a linked working tree, its own is somewhere
else on the host.

A private one starts with your repository's refs, `HEAD` and index. It reads
your repository's objects through `objects/info/alternates`, and can't write
them. Your own hooks are mounted read-only in it, so they run when the command
commits, inside the sandbox. Most of the configuration isn't copied. For
example, the private one has no remotes, aliases or filters, so `git push` has
nowhere to go.

#### Taking commits in

After the command, the example runs an ordinary `git fetch`. It brings the
command's branches, tags and `HEAD` into your repository, under
`refs/agent/<session>/`. The fetch checks every object as if it came from a
server you don't trust. It refuses a commit with a `.git` entry in its tree, for
example.

`git upload-pack`, the part that git fetches from, has to read what the command
wrote, and can repeat it in its messages. It therefore runs in a sandbox of its
own, with the same root, hidden paths and limits as the command, and no network.
Taking in all the commits is stopped after 60 seconds in total, whatever
`--timeout` you set. A command could leave a named pipe in there, and git would
wait on it forever.

#### Git on the host

The example also runs git on the host, to read your repository and to move your
branch. That git ignores your repository's configuration, because there are too
many places where it can set a program to run. The example writes a
configuration of its own instead. That has only a few settings, such as how the
repository stores its objects and refs, and whose name goes in the reflog. This
git runs no hooks, no filters, no `core.fsmonitor` and no
`core.alternateRefsCommand`, even ones you set yourself.

#### Moving your branch

In private mode, the branch you have checked out moves to the command's branch
of the same name, under these conditions:

- It's a fast-forward. If you moved the branch yourself in the meantime, it no
  longer is.
- It adds no submodule.
- It doesn't change `.gitmodules`.
- The index can follow. If you have staged a change that conflicts, it can't.
- You didn't use `--overlay`.

The working tree stays as the command left it. If a condition isn't met, your
branch doesn't move. The command's branch stays under `refs/agent/`, for you to
merge. The branches of submodules follow the same rules. A ref that your
repository already has at the same commit is removed from there.

#### Sessions

A session is the directory for the private git directories and the isolated
checkout. By default, each run gets a temporary one. It's removed once the
commits are in your repository. **Everything that isn't on a branch, a tag or
`HEAD` is lost with it.** That includes staged changes, stashes and, with
`--git isolated`, every edited file. If the commits can't be taken in, the
example keeps the session and tells you where it is.

Use `--session DIR` to keep one session for several commands. A runtime does
this for the commands of one task. The directory must be outside the working
tree. A session belongs to one tree and one `--git` mode. Don't run git inside a
session, because commands wrote its contents.

#### Protected git paths

Git also obeys some files in the tree itself. The example mounts these
read-only:

- The `.git` file of each submodule, and the directory of each submodule that
  isn't checked out
- The `.git` file of a linked working tree
- Any other repository that is already in the tree, including a bare one under
  any name
- The files that the configuration includes and the hooks directory that it
  sets, if they're in the tree. The example creates them if they're missing.
- Each file in the tree that the configuration tells git to run, such as
  `core.fsmonitor = tools/fsmonitor`, or the script in a filter's
  `sh scripts/clean.sh`. These are [the settings that an apply
  reads](provisioning.md#settings-that-name-a-program).
- The file in the tree that a hook links to, such as a script behind a
  `.git/hooks/pre-commit` link
- The name `.git` at the top of a tree that isn't a repository

If the configuration tells git to run a file that doesn't exist, the example
can't protect it, and the command can create it. With `--overlay`, `--apply`
refuses that file.

The command also can't rename any directory above a protected path, but it can
still write in those directories. After the command, the example checks that
each of these paths, and each directory above them, is still the same one. If
one isn't, it takes nothing in and names the path.

`--protected` prints this list and the mounts of the git directories, and exits.
If your runtime has an editing tool, it runs outside the sandbox. Make it refuse
the same paths.

#### Trees that need something else

- **The tree isn't a repository.** The command can't make it one. Your own git
  would obey a `.git` made there, and a later run would treat it as yours. The
  example puts an empty directory in its place, so `git init` at the top fails
  in the sandbox. Runs that overlap share the directory, and the last one
  removes it. If it isn't empty after a run, the example tells you to check it.

  If the command needs a repository, run `git init` on the host first and make a
  first commit. `--git isolated` refuses such a tree, because it has no `HEAD` to
  check out.
- **The tree is a git directory itself.** Every mode refuses it.
- **The tree is a directory inside a repository.** Every mode refuses it. Use
  the top of the repository. This can happen if you leave out `--worktree`,
  because the default is the current directory.
- **A submodule keeps its git directory in the tree.** A command could have
  written that directory, so the example refuses the tree. Run
  `git submodule absorbgitdirs` to move it out.
- **The repository uses an extension that a private copy can't support**, such
  as a partial clone. Use `--git read-only`.

#### New repositories in the tree

The command can still create a repository deeper in the tree, and no mount can
prevent that. If you add one with `git add -A`, it becomes a submodule, and
`git status` then runs its `core.fsmonitor`. It doesn't even need the name
`.git`. Git treats any directory with `HEAD`, `objects` and `refs` as a
repository, and obeys the `config` next to them if you run git there.

After the command, the example reports each new repository, whatever its name
is. `--no-repository-report` turns this off. With `--overlay`, there's no
report, but `--apply` refuses a new repository.

### The identity

[`present_as`] with `PresentedIdentity::Own` runs the command with your own uid
and gid. Your files belong to it, and `id` finds your account in the host's
`/etc/passwd`. Some programs refuse to run as root, or behave differently, and
these see an ordinary user. The command has no capabilities, runs with
no-new-privileges, and can't become root in the sandbox. [Presenting the caller
as another identity](identity-maps.md#presenting-the-caller-as-another-identity)
has the details.

A command that isn't root in the sandbox gets no default `HOME`, and your own
home directory is hidden. The example therefore sets `HOME` to `/tmp`, which is
empty at each launch and is thrown away afterwards. Tools that keep a cache in
the home directory can write one there. Tools that look for their configuration
there find none, so pass what they need with `--env`.

### The restrictions

[`SeccompRules::curated`] refuses system calls that a tool command doesn't need.
These include mounting, creating or entering a namespace, loading a kernel
module and tracing. A tool that builds its own sandbox needs some of them, such
as a browser that you test with. [Seccomp syscall
filters](hardening.md#seccomp-syscall-filters) has the full list.

The hidden and read-only paths in the working tree also turn on [the mount
filter](how-the-sandbox-is-built.md#the-mount-filter), and `--relax` doesn't
affect that one. You can let the command create other namespaces, but never a
mount namespace. A browser's sandbox then works, and one from `bwrap` doesn't.
The mount filter's refusals aren't [reported](#a-refusal-and-a-rerun-past-it).

A read-only mount doesn't stop the command from connecting to a unix socket. A
socket anywhere the command can see, such as one in the working tree, would
accept its connection. [`landlock_resolve_unix`] refuses these connections. It
still allows a socket that the command or its own processes created.

This needs Landlock ABI 9, and the build fails on an older kernel. The example
therefore asks [`host::landlock_enforces_fs`] if the kernel enforces
`FsAccess::RESOLVE_UNIX`. If it doesn't, the example turns the restriction off
and says so on standard error.

You don't need a [Landlock scope](hardening.md#landlock-scopes) for signals or
abstract sockets. The sandbox has PID and network namespaces of its own, so the
command can't use either on the host's processes.

### A refusal, and a rerun past it

When the filter refuses a system call, the command only gets an error number,
and its output often doesn't say why. With [`seccomp_reports`], your runtime
gets the refusals too. Each one has the system call, the program that made it,
and the error it got. The example prints them, with the flag that would allow
each one:

```text
unshare: unshare failed: Operation not permitted
agent-tools: the seccomp filter denied unshare to thread 3159327 (unshare): EPERM (--relax unshare allows it)
```

A runtime can then offer its user a choice: run the command again, with only
that call allowed. `--relax SYSCALL` does this with [`SeccompRules::relax`]. It
removes the entries for that call and keeps all the others:

```sh
agent-tools --worktree ~/project --relax unshare -- sh -c 'unshare --user true'
```

Two other kinds of refusal aren't reported:

- **Calls that the filter answers with `ENOSYS`.** For example, `clone3` gets
  this so that the C library uses `clone` instead.
- **Landlock's refusals.** The command sees `EACCES`, and nothing else tells you
  about it.

[Reporting the filter's refusals](hardening.md#reporting-the-filters-refusals)
covers what reports cost and what they need.

## Reviewing what the command wrote

By default, the command writes directly to the working tree. With
`--overlay DIR`, it writes to `DIR` instead, through [`overlay_at`], and your
tree doesn't change. After the command, the example prints what changed, and
what it would refuse to apply:

```text
agent-tools: the command's changes to the working tree, in /home/user/.cache/agent/1:
  modified ".envrc" (content)
  added "added"
  modified "file" (content)
agent-tools: --apply would refuse ".envrc": it touches the name ".envrc" at any depth
```

`DIR` stays there afterwards. More commands with the same `--overlay` add to the
same changes. When you're ready, use one of these, with or without a command:

- `--apply` writes the changes to your tree and deletes `DIR`. Add `--skip PATH`
  to leave out a path. **Its changes are deleted too**, so copy them first if
  you need them. The path starts at the top of the tree, or is an absolute path
  inside it. If it has no changes, nothing is applied, because you probably
  meant another one.
- `--discard` throws the changes away.

```sh
agent-tools --worktree ~/project --overlay ~/.cache/agent/1 -- make fmt
agent-tools --worktree ~/project --overlay ~/.cache/agent/1 --apply --skip .envrc
```

With a command, `--apply` writes the changes as soon as the command has ended,
so you can't review them first. You can't use `--overlay` with `--git isolated`.

`--apply` refuses these, and [a few
others](provisioning.md#applying-a-change-set):

- The library's [default protected paths](provisioning.md#protected-paths)
- The [paths that git obeys](#protected-git-paths)
- A directory that the command made into a repository, under any name
- A path that has changed in your tree since the first command with this overlay
- A symbolic link that the command made and that leads out of the tree

If it refuses anything, it writes nothing and exits with 1.

With `--overlay`, the command's commits still come back under `refs/agent/`, but
your branch never moves. Your tree doesn't have the changes until you apply
them. If the branch had moved, git would show them as undone.

## One sandbox for a session

The example runs each command in a sandbox of its own. Files that a command
writes in the project stay, and the processes it starts don't. Some runtimes
need a process to continue after its command ends, such as a server that the
next command tests. They can keep one sandbox for the whole session.

To do this, start the sandbox without a command, and run each command in it as a
further command. These are confined just like a first command. [Further
commands](process-model.md#further-commands) describes what they share and what
each has to itself, and the `session-sandbox` example runs one. If your runtime
uses `fcage`, see [a session over a socket](#a-session-over-a-socket).

## The service

The sandbox's network has only its own loopback, with no connection to anything
outside. The runtime gives the command one way out: a TCP port on that loopback,
which the runtime itself serves. [`Pending::listen`] opens the port in the
sandbox before the command starts, and returns the listener to you:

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

The example puts a placeholder service here. It answers each HTTP request with a
line that says what it is. In your runtime, use your own service, such as a
proxy that allows the registries that a build needs. The command's network has
nothing else, so your service decides everything it can connect to. `--port`
changes the port.

The service runs in your own process, so the command's limits don't apply to it.
Each connection can cost you a thread, a buffer and time. The example answers at
most 16 connections at once, and allows each one 10 seconds for its request.
More connections wait in the listener's backlog. Give your own service limits
like these.

None of your code runs in the sandbox. The command is the only program there, so
a request to stop goes straight to it.

### Waiting

The example waits for two descriptors in one `poll`:

- The handle's [readiness descriptor](embedding.md#waiting-without-a-thread),
  which is readable when [`Running::try_wait`] has something to do.
- The listener, which is readable when the command connects.

An [`Escalation`] sets the time limit for the poll. When `--timeout` runs out,
it asks the command to stop, and kills it 5 seconds later:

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

If you have an event loop, register the same two descriptors with it. The
listener keeps the sandbox's network namespace alive, so drop it when the wait
returns.

## The registries

A build also has to download its dependencies. `--registries` gives the command
a second way out: the library's [network
stack](userspace-networking.md#the-native-stack), which allows only the package
registries. The service is still there too.

The build then runs its dependencies' code while it can still connect to the
registries. [Installing dependencies](installing-dependencies.md) shows a safer
way. It downloads in one sandbox, and builds in another with no network.

The stack has one allow rule for each name that a registry uses, and only for
its port 443. `cargo`, `pip`, `npm`, `yarn` and `go` connect to these when they download
a package:

| Ecosystem | Names |
|---|---|
| crates.io | `index.crates.io`, `static.crates.io` |
| PyPI | `pypi.org`, `files.pythonhosted.org` |
| npm | `registry.npmjs.org`, and `registry.yarnpkg.com`, which is Yarn's name for it |
| Go | `proxy.golang.org`, `sum.golang.org` |

Build the stack before the sandbox, because the sandbox's `resolv.conf` needs
the stack's nameserver. Attach it before the command starts, at the same point
as the listener. Stop it when the command has exited:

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
    "registry.yarnpkg.com:443",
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

The stack has its own [nameserver](userspace-networking.md#dns), which only
answers for these names. It remembers which addresses it gave for each name. The
command can then make a TCP connection to port 443 only at those addresses.

One address often serves many sites, so the stack also checks the server name
that a connection sends. It must be one of the allowed names. If the connection
sends no server name, or isn't TLS or HTTP, only the address is checked. UDP is
refused, so a QUIC client uses TCP instead.
[Names](userspace-networking.md#names) and [Server
names](userspace-networking.md#server-names) have the exact rules.

Everything else is refused. The stack reports each refusal, and the example
prints it on standard error:

```text
agent-tools: the network stack refused the A question for example.com from 10.0.2.15:59100: no allow rule admits it
agent-tools: the network stack refused tcp from 10.0.2.15:46748 to 198.51.100.7:443: no allow rule admits the address, and the stack resolved no name an allow rule admits to it
```

The stack never waits for you to read a report, so the example reads them on a
thread of its own. If the queue is full, new reports are dropped and counted.
The example prints how many once the stack has stopped.

Together with `--registries`, use `--allow RULE` to allow more, with the [rule
syntax](userspace-networking.md#destination-rules):

- `github.com:443` allows a dependency that comes from Git.
- A mirror on your local network needs a rule for its address. A rule for a name
  never allows a private address.

`fcage --netstack --netstack-learn FILE` runs a build once and [writes the
rules](userspace-networking.md#learning-an-allowlist) for everything it
connected to. That run can connect anywhere, so review the rules before you use
them.

`--registries` doesn't work with `--empty-root`. That root binds the host's
`/etc`, so the library can't put its own `resolv.conf` there. The command then
couldn't look up any name.

### Asking for more

If a build needs one more host, it's refused, and you have to run it again with
another rule. With `--registries --ask PROGRAM`, the stack [asks before it
refuses](asking-before-a-refusal.md) instead. The example runs `PROGRAM` on the
host for each request, one at a time. The program gets two arguments: the rule
that would allow the attempt, and what the command tried. If the program exits
with 0, the rule is allowed until the command exits. Any other status refuses
it.

With a desktop dialog, the program is short:

```sh
#!/bin/sh
exec zenity --question --no-markup --default-cancel \
    --title "agent-tools" --text "The command asks for $2. Allow $1?"
```

```sh
agent-tools --worktree ~/project --registries --ask ~/bin/ask-me -- npm ci
```

The command waits up to 120 seconds for an answer. A later answer counts for its
next attempt. When the command has exited, the example prints the flag for each
rule that you allowed:

```text
agent-tools: allowed while the command ran (--allow example.com states it)
```

[The answer must come from the user](asking-before-a-refusal.md#who-can-answer),
and the command must not be able to affect it. The command's output goes to the
same terminal as the example's, where it could print a fake question. That's why
this program uses a dialog. The example also refuses a program inside the
working tree, because the command could change it. If your runtime uses the
library, ask in your own interface, as in [In the
library](asking-before-a-refusal.md#in-the-library).

## The limits

A command can start any number of processes and use any amount of memory, so the
example limits both. It always limits each process. If it can, it also puts the
command in [a cgroup of its own](hardening.md#limits-on-the-whole-tree), and
limits the command and all its processes together. The cgroup limits aren't
required. If there's no cgroup to use, only the limits for each process apply,
and the resolved inputs record that the others weren't applied:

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

With only a memory limit, the command's processes can continue in swap once they
reach it. The swap limit of 0 stops that. Some hosts don't count swap, and have
no `memory.swap.max`. A launch with this limit fails there, with
`Error::CgroupRefused`. The example finds that out first, with
`host::cgroup_blocker`.

The limits for each process are weaker. Every process can have 4 GiB of writable
memory. [Resource limits](hardening.md#resource-limits) explains how the kernel
counts processes.

### Finding a delegated cgroup

A delegated cgroup is one that you can create cgroups in. The example tries the
one that it's running in:

1. [`host::own_cgroup`] says which cgroup that is.
2. The example uses it only if no other process is in it. A cgroup with
   processes in it can't turn on limits for its children.
3. It creates a child called `agent-tools` and moves itself there. The commands'
   cgroups go next to that one. The example does this itself, because the
   library never moves your processes.
4. [`host::cgroup_blocker`] tries the same steps as a launch, and reports what
   would stop it. The cgroup might not be delegated, or might lack a controller,
   or the kernel might have no `memory.swap.max`.

If a step fails, the example uses only the limits for each process, and says why
on standard error. To get a delegated cgroup with nothing else in it, use
`systemd-run --user --scope -p Delegate=yes`, or a service with `Delegate=yes`.

## The report

When the command has exited, the example prints its status and what it used, on
standard error. With a cgroup, this covers all of the command's processes. It
shows their CPU time, peak memory, the most processes at once, and what the
memory and process limits stopped. Without one, you get two things:

- The CPU time of the sandbox's processes that had exited
- The peak memory of the largest single process

This is the report of a command that went past the memory limit:

```text
agent-tools: limits on the whole tree, in a cgroup beneath /sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/run-r2d51.scope
agent-tools: the command's status: terminated by signal 9
agent-tools: the whole tree used 0.16 s of user time and 1.98 s of system time, and held at most 4096.0 MiB of memory and 3 processes
agent-tools: the memory limit ended a process of the tree
```

If a command ignores the request to stop, it's killed. That also ends the
sandbox's init before it can report. A killed command therefore has figures only
if it had a cgroup. See [The process model](process-model.md#resource-usage).

These are the exit codes:

| Exit code | Meaning |
| --- | --- |
| The command's own, or 128 plus a signal's number | The command ran and ended |
| 1 | An `--apply` was refused |
| 2 | The command line is wrong |
| 124 | `--timeout` ran out |
| 125 | The sandbox couldn't be started, the commits couldn't be taken in, or a `--skip` had no changes |
| 126, 127 | The command can't be run, or doesn't exist |

If the commits can't be taken in, an `--overlay` stays as it is, even with
`--apply` or `--discard`.

## From the command line

The profile `crates/ferroday-cage/examples/agent-tools.toml` gives `fcage` the
same sandbox. It extends the [preset](profiles.md#presets) `:registries`, which
has everything that's the same for every command, including the registries. If
you don't have the file, use `--profile :registries`. On the command line, you
add the working tree, its repository as read-only, and the port for the
runtime's service on the host:

```sh
fcage --profile crates/ferroday-cage/examples/agent-tools.toml \
    --bind "$PWD" "$PWD" --chdir "$PWD" --read-only "$PWD/.git" \
    --hide "$PWD/.env" --forward-loopback 8080 127.0.0.1:8080 \
    --timeout 600 -- git status
```

`fcage` can only do the read-only git mode, because a private git directory
needs the example's work before and after the command. The command line above
protects only `.git`. Your git also obeys other paths in the tree, such as the
`.git` file of a submodule. `agent-tools --git read-only --protected` lists them
all. Give each one a `--read-only` of its own.

If the tree isn't a repository, run `git init` first, because a path must exist
before you can make it read-only. Without the flag, the command could create a
repository there, and your git would obey it.

`--forward-loopback` passes each connection to the service on the host, at a TCP
address or a unix socket. If it's a unix socket, keep it outside the working
tree and every other place the command can write. The same goes for all the
directories above it. Otherwise the command could put another socket there for
`fcage` to connect to. These limits apply:

- At most 128 connections at once
- 30 seconds for the service to accept each one
- When the command ends, every connection that's still open is reset

[A listener on the sandbox's
loopback](userspace-networking.md#a-listener-on-the-sandboxs-loopback) has the
details.

The profile's `[netstack]` table has the rules for the registries. Add
`--netstack` to use them, as `--registries` does in the example. `fcage` then
prints each refusal on standard error. Without `--netstack`, the table isn't
used, and `fcage` tells you so. You can't use this profile with `--share-net` at
all, because the rules don't apply to the host's network:

```sh
fcage --profile crates/ferroday-cage/examples/agent-tools.toml --netstack \
    --bind "$PWD" "$PWD" --chdir "$PWD" --read-only "$PWD/.git" \
    --hide "$PWD/.env" --forward-loopback 8080 127.0.0.1:8080 \
    --timeout 600 -- cargo fetch
```

These flags match the example's:

| `fcage` | `agent-tools` |
| --- | --- |
| `--netstack-allow RULE` | `--allow` |
| `--netstack-ask SOCKET` | `--ask` |
| `--seccomp-relax SYSCALL` | `--relax` |

If a project needs another rule every time, put it in a profile of its own that
[extends](profiles.md#profiles-over-profiles) this one. For `--netstack-ask`,
you answer from another terminal with `fcage --approve SOCKET`, or from [your
own program](driving-fcage-from-a-program.md#answering-a-runs-requests). Keep
that socket outside the working tree and every other place the command can
write.

The profile turns on the seccomp reports, so `fcage` prints each refused call on
standard error.

The profile has both sets of limits. The cgroup limits have `required = false`.
To apply them, give `fcage` a delegated cgroup with `--cgroup-parent DIR`.
[Limits on the whole tree](hardening.md#limits-on-the-whole-tree) shows how a
shell moves itself out of the way first. Without a cgroup, `fcage` uses only the
limits for each process, and says so on standard error.

The profile doesn't set the unix-socket restriction. With the host's root, it's
on by default if the kernel can enforce it. To insist on it, use
`--landlock-resolve-unix`. The launch then fails on a kernel below Landlock ABI
9.

The example's tests check that this profile, with the flags above, builds the
same sandbox as the example with `--git read-only`. They also check that its
`[netstack]` table is the same as the stack that `--registries` attaches.

### A session over a socket

A runtime in any language can use `fcage` to keep [one sandbox for a
session](#one-sandbox-for-a-session). `fcage --serve` keeps the sandbox, and the
runtime sends each tool command to it over a socket. A session refuses a profile
that closes standard input, and this profile does. Undo that with a second
profile, `session.toml`, that has only the line `stdin = "inherit"`:

```sh
fcage --serve "$XDG_RUNTIME_DIR/agent.sock" \
    --events /dev/fd/3 --serve-until-closed /dev/fd/4 \
    --profile crates/ferroday-cage/examples/agent-tools.toml \
    --profile session.toml --netstack \
    --bind "$PWD" "$PWD" --chdir "$PWD" --read-only "$PWD/.git" \
    --hide "$PWD/.env"
```

The runtime starts `fcage` with two pipes. It reads the session's events from
the first. It keeps the write end of the second open, so the session ends when
the runtime does. [Driving fcage from a
program](driving-fcage-from-a-program.md#a-session) describes the protocol. This
is how it fits the steps of a task:

| What the runtime does | How it does it in the session |
| --- | --- |
| Starts the sandbox for a task | Start `fcage --serve`, and wait for `serving` in its events |
| Runs a tool command | Send an `exec` request with a pipe for the command's output |
| Limits a command's time | Set `timeout` in the request |
| Cancels a command | Send a `signal` request, or close the connection |
| Finds out why a command failed | Read the command's `seccomp` events and the session's `network` events |
| Asks the user about a new destination | Start the session with `--netstack-ask`, and [answer each request](driving-fcage-from-a-program.md#answering-a-runs-requests) on that socket |
| Ends the task | Send a `stop` request |

The command writes directly to the pipe that you sent. Read it while you wait
for the response, because the command blocks when the pipe is full. Wait for the
response to know that the command has ended. The end of the pipe doesn't tell
you that, because a process that the command left running can keep it open.

Those processes are the reason to use a session: one command starts a server,
and the next one uses it. This only works without `--cgroup-parent`. With it,
[everything that a command started ends with the
command](driving-fcage-from-a-program.md#exec). With seccomp reports on, some
refusals can still be on their way when a command leaves a process running. The
session waits up to 2 seconds for them. It then sends a `warning` event before
the response, and doesn't report any more of that process's refusals.

You get the two kinds of refusal in different places:

- **From the seccomp filter:** on the connection of the command that caused it.
- **From the network stack:** in the session's own events, because it belongs to
  the sandbox. It doesn't say which command caused it.

A tool command can't use the session that it runs in. The session refuses every
connection from a sandbox, and the host's root hides `$XDG_RUNTIME_DIR`, where
the socket is. [Who can use a
session](driving-fcage-from-a-program.md#who-can-use-a-session) describes both.

## Running the example

The example is in `crates/ferroday-cage/examples/agent-tools/`, and needs the
`hardening` and `netstack` features. `--worktree` sets the working tree, and the
default is the current directory. A command without a slash is looked up on the
sandbox's `PATH`:

```sh
cargo run --example agent-tools --features hardening,netstack -- \
    --worktree ~/project -- git status
cargo run --example agent-tools --features hardening,netstack -- \
    --worktree ~/project -- curl -s http://127.0.0.1:8080/status
cargo run --example agent-tools --features hardening,netstack -- \
    --registries --worktree ~/project -- npm ci
```

A toolchain in your home directory is hidden along with it. Add it back with
`--expose`, and use `--env` to tell your tools where it is. For rustup:

```sh
cargo run --example agent-tools --features hardening,netstack -- \
    --registries --worktree ~/project \
    --expose ~/.rustup --expose ~/.cargo/bin \
    --env RUSTUP_HOME ~/.rustup --env PATH ~/.cargo/bin:/usr/bin:/bin \
    -- cargo fetch
```

To limit all of the command's processes together, run the example in a scope of
its own. `cargo run` replaces itself with the example, so the example is then
the only process in the scope:

```sh
systemd-run --user --scope -p Delegate=yes \
    cargo run --example agent-tools --features hardening,netstack -- \
    --worktree ~/project -- git status
```

## What stays in view

The sandbox limits what the command can write and what it can connect to. You
still have to think about six things:

- **The rest of the host's files can be read**, including `/etc`, `/opt` and
  `/sys`. If a path there has a secret, hide it with `--hide`. `--empty-root`
  leaves out most of it, but still shows `/etc` and `/usr`.
- **The command can change any file of the project, including ones that your
  tools run.** Examples are a Makefile, an `.envrc`, and the scripts that husky,
  pre-commit or lefthook keep in the tree. Your own next commit runs those.
- **The service allows whatever you make it allow.** A proxy that connects to
  every destination gives the command the whole network.
- **`--ask` allows the whole rule that it shows**, until the command exits.
- **The registries' rules only check names.** Each registry is behind a content
  network. A client can send an allowed server name there, and then ask for
  another site. Some registries also accept uploads at the address they serve
  downloads from, and npm's is one. A command with a token of its own can
  publish there. See [Server names](userspace-networking.md#server-names).
- **The curated seccomp rules are a convenience, not a security boundary.** The
  limits also don't cover I/O or disk space. See [What this boundary does not
  cover](hardening.md#what-this-boundary-does-not-cover).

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
