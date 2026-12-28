# Quick start

A sandbox needs a root filesystem, and any directory laid out like a Linux root
works. The Alpine minirootfs is a small one that's easy to download:

```sh
mkdir alpine-root
curl -fsSL https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/x86_64/alpine-minirootfs-3.24.1-x86_64.tar.gz \
    | tar -xz -C alpine-root
```

## Using the library

Add the library to a project. It has no default features, and this chapter needs
only the basic sandbox:

```sh
cargo add ferroday-cage
```

Later chapters use optional features, for creating a root filesystem, hardening,
profiles or the network stack. Each chapter says which feature it needs, and
[Cargo features](features.md) lists them all. A typical program turns on a few:

```sh
cargo add ferroday-cage --features serde,tarball,hardening
```

Describe the sandbox with the builder, check it with `build`, and start it with
`run`:

```rust,no_run
use ferroday_cage::Cage;

fn main() -> ferroday_cage::Result<()> {
    let status = Cage::builder()
        .rootfs("alpine-root")
        .command("/bin/sh")
        .args(["-c", "echo hello from the cage"])
        .build()?
        .run()?;
    assert!(status.success());
    Ok(())
}
```

`build` does all the validation. If the root filesystem is missing or the
command is malformed, it returns a typed configuration error before anything
starts. `run` waits until the command ends and returns its `ExitStatus`, even if
the exit code isn't zero. You only get an `Err` if the library itself fails. If
that happens while the sandbox is being set up, the error says which step failed
and includes the operating system's error.

The command uses your program's standard streams and starts in `/`. Its
environment has only `PATH`, `HOME=/root` and the variables you add with `env`.
If the command runs as an identity other than root, the library doesn't set
`HOME`.

The command's path is a path inside the sandbox, and it must be absolute. To use
a bare name such as `make`, turn on `path_lookup`. The name is then looked up on
the sandbox's `PATH`, as a shell does.

### Adding mounts and other settings

By default, the sandbox mounts a fresh `/proc`, a minimal `/dev` and a tmpfs
`/tmp` over the root filesystem. The command runs as PID 2 in its own PID
namespace, under a minimal init, and its network has only a loopback interface.
The builder has methods to change all of this, and [How the sandbox is
built](how-the-sandbox-is-built.md) describes them. For example:

```rust,no_run
use ferroday_cage::{Cage, Network};

fn main() -> ferroday_cage::Result<()> {
    let status = Cage::builder()
        .rootfs("alpine-root")
        .bind("/home/user/project", "/build")
        .bind_ro("/home/user/cache", "/cache")
        .network(Network::Host)
        .hostname("builder")
        .current_dir("/build")
        .env("CACHE_DIR", "/cache")
        .command("/bin/sh")
        .args(["-c", "echo building in $PWD on $(hostname)"])
        .build()?
        .run()?;
    assert!(status.success());
    Ok(())
}
```

A `bind_ro` is a real boundary, without any other setting. The command can't
remount it read-write or unmount it, and a write to it fails with `EROFS`. [A
read-only bind is a
boundary](how-the-sandbox-is-built.md#a-read-only-bind-is-a-boundary) explains
how it works.

### Protecting a repository

A read-write bind gives the command everything beneath it, and a project can
contain files that the host runs later. The most serious case is a repository's
`.git` directory. Git on the host runs the hooks in it, and most `git` commands
start the program that its `core.fsmonitor` setting gives. A command that can
write to `.git` can therefore run code on the host the next time anyone uses the
repository.

To prevent that, bind `.git` read-only over the project:

```rust,no_run
use ferroday_cage::Cage;

# fn main() -> ferroday_cage::Result<()> {
let cage = Cage::builder()
    .rootfs("alpine-root")
    .bind("/home/user/project", "/build")
    .bind_ro("/home/user/project/.git", "/build/.git")
    .current_dir("/build")
    .command("/usr/bin/make")
    .build()?;
# let _ = cage;
# Ok(())
# }
```

Mounts are applied in the order you configure them, so the read-only bind covers
that one path of the writable one. With `fcage`, use `--bind` followed by
`--ro-bind`.

With a mount like this one, the sandbox also stops the command from creating
another mount namespace. In a new one, the kernel would let the command put
another `.git` in place of this one. The side effect is that the command can't
run a tool that needs its own mount namespace, such as `bwrap`. [The mount
filter](how-the-sandbox-is-built.md#the-mount-filter) explains this, and how to
turn it off.

The rest of the tree still isn't safe to run. A build can edit a `Makefile` or a
script, or create a subdirectory that is a repository with hooks of its own.
Review what a run changed before you run anything from the tree on the host.

### Using the host's own programs

A sandbox can also run the host's own programs on the host's own files. The
whole host is read-only, except for the project you bind. The host's `/home`,
`/root`, `/run`, `/var/run` and `/var/tmp` are hidden, which is why the project
has to be bound back in. To protect a path inside the project, use
[`read_only`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.read_only):

```rust,no_run
use ferroday_cage::Cage;

# fn main() -> ferroday_cage::Result<()> {
let cage = Cage::builder()
    .host_rootfs()
    .bind("/home/user/project", "/home/user/project")
    .read_only("/home/user/project/.git")
    .hide("/home/user/project/.env")
    .current_dir("/home/user/project")
    .command("/usr/bin/make")
    .build()?;
# let _ = cage;
# Ok(())
# }
```

[The host's own root](how-the-sandbox-is-built.md#the-hosts-own-root) lists what
the command can still see. With `fcage`, the flags are `--host-rootfs`, `--hide`
and `--read-only`.

## Using the command line

The `fcage` tool provides the same sandbox from a shell:

```sh
cargo install ferroday-cage-cli
```

Ubuntu 23.10 and later restrict user namespaces to programs that an AppArmor
profile exempts, and an `fcage` installed this way isn't one of them. [An
AppArmor profile for fcage](apparmor-profile.md) shows how to install it where
its profile applies.

```sh
$ fcage --rootfs alpine-root -- /bin/sh -c 'echo hello && /bin/busybox uname -m'
hello
x86_64

$ fcage --rootfs alpine-root /bin/busybox id
uid=0(root) gid=0(root) groups=65534(nobody),65534(nobody),0(root)

$ fcage --rootfs alpine-root --ro-bind ~/project /project --chdir /project \
    --share-net -- /bin/sh -c 'ls && cat /etc/resolv.conf'
```

The command is root inside the sandbox. Under the default [single-identity
map](identity-maps.md), only one id exists there: root inside, which is your own
user outside. Every other id shows up as the overflow id, `65534(nobody)`.

The output of `id` has one `65534(nobody)` for each supplementary group you
belong to, so your count can differ from the one above. The kernel doesn't allow
`setgroups` under this map, so the command keeps those groups. The sandbox
limits what they give access to instead of dropping them.

### Exit codes

`fcage` normally exits with the command's own exit code. It uses these codes for
everything else:

| Exit code | Meaning |
| --- | --- |
| 128 plus the signal number | A signal ended the command |
| 124 | The time set with `--timeout` ran out |
| 127 | The command doesn't exist |
| 126 | The command can't be executed |
| 125 | `fcage` failed for another reason: it couldn't start the sandbox, or couldn't pass on the command's input or output |
| 141 | The program reading `fcage`'s output went away |
| 2 | `fcage` didn't understand its command line |

Your own program can use the same codes. `ExitStatus::shell_code` returns the
code for a command that ran, and `Error::shell_code` returns 125, 126 or 127 for
a launch that failed.

You can also describe a sandbox in a TOML file and load it with `--profile`, as
[Profiles](profiles.md) explains. Run `fcage --help` to see every flag.

## Going further

Choosing what the command can see:

- [An empty root](how-the-sandbox-is-built.md#an-empty-root): build the root
  from the host's own files, without a root directory.
- [The host's own root](how-the-sandbox-is-built.md#the-hosts-own-root): run on
  the host's own tree, read-only, with credentials and sockets hidden.

Confining a particular kind of program:

- [Confining an agent's tool commands](agent-tools.md): run the commands of a
  coding agent, with access to only one service and the package registries.
- [Confining an MCP server](mcp-servers.md): run a local MCP server that can see
  the files it works on and none of your others.
- [Installing dependencies](installing-dependencies.md): install a project's
  dependencies without giving their code the network or your credentials.
- [Asking before a refusal](asking-before-a-refusal.md): decide about each new
  destination while a command runs.
- [Running only the root's
  programs](hardening.md#running-only-the-roots-programs): run a fixed set of
  programs on input you don't trust.
- [Confining a virtual machine monitor](virtual-machine-monitor.md): run one
  with `/dev/kvm` and little else from the host.

Using the library in your program:

- [Streaming output](streaming.md): receive the command's output in your own
  code.
- [The process model](process-model.md): wait with a deadline, stop the command
  gracefully or kill it, and end the sandbox when your process ends.
- [Embedding in a runtime](embedding.md): start and cancel sandboxes from a
  thread pool or an async runtime.
- [Cargo features](features.md): choose the features your program needs.
