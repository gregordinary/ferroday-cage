# Building an orchestrator

This chapter shows how to build a small tool that keeps a directory of named
sandboxes and runs commands in them. A profile is plain data, and it loads as a
`CageBuilder`, so you can change it with ordinary builder calls before you
launch it. The library includes the finished tool as an example.

`fcage` loads one profile file with `--profile`. The orchestrator has a
directory of profiles instead, and you choose one by name. Each profile is a
*group*. It describes a kind of sandbox, with its root filesystem, network,
environment and mounts, and not one particular program. Many commands can share
a group:

```sh
orchestrator run offline -- cargo test
orchestrator run offline -- cargo build
orchestrator run net-dev -- curl https://example.com
```

## Composition

The orchestrator loads the group's profile and then applies the settings from
the command line on top:

- **Lists are extended.** The builder's `bind`, `bind_ro`, `mount` and `env` add
  to what the profile already has.
- **Single values are replaced.** A network setting, working directory or root
  filesystem from the command line replaces the profile's.
- **The command is replaced as a whole.** A group can have a default command. A
  command from the command line replaces it. The orchestrator calls `clear_args`
  first, so that the new command doesn't get the group's arguments, and then
  `command` and `args`.

```rust,no_run
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let text = std::fs::read_to_string("offline.toml")?;
let mut builder: ferroday_cage::CageBuilder = toml::from_str(&text)?;
// A command from the prompt replaces the group's default as a unit.
builder = builder.clear_args().command("/bin/echo").args(["hello"]);
// An override bind extends the group's mounts.
builder = builder.bind_ro("/etc/hostname", "/host-hostname");
let status = builder.build()?.run()?;
assert!(status.success());
# Ok(())
# }
```

`clear_args` is needed because `command` only sets the program and keeps the
arguments, while `arg` and `args` add to them. `fcage` follows the same rules,
which [Profiles](profiles.md) describes.

## Running the example

The example is `crates/ferroday-cage/examples/orchestrator.rs`, with some sample
profiles in a directory beside it. It needs the `serde` feature:

```sh
cargo run --example orchestrator --features serde -- --help
```

Set the profile directory with `--profiles DIR` or the `FERRODAY_CAGE_PROFILES`
environment variable. `list` shows the groups in it, and `run` runs a command in
one of them:

```sh
PROFILES=crates/ferroday-cage/examples/orchestrator-profiles

# The groups the directory offers:
cargo run --example orchestrator --features serde -- --profiles "$PROFILES" list

# A command in the "offline" group, against a root filesystem of your own:
cargo run --example orchestrator --features serde -- \
    --profiles "$PROFILES" run offline --rootfs /srv/rootfs/alpine -- /bin/echo hello
```

The sample profiles expect a root filesystem at `/srv/rootfs/alpine`. If yours
is somewhere else, use `--rootfs` or edit the profile. The orchestrator exits
with the command's exit code, so you can use it in scripts.

## A group profile

A group is a normal profile, in the format that [Profiles](profiles.md)
describes. The sample `offline` group turns the network off, including loopback,
starts in `/tmp`, and looks up a command given by name on the sandbox's `PATH`:

```toml
network = "none"
hostname = "offline"
workdir = "/tmp"
path-lookup = true

[env]
LANG = "C.UTF-8"
```

All the sample groups set `path-lookup`, so you can write `cargo` instead of its
full path. Without it, the command must be an absolute path, as it is by default
in the builder.

None of the sample groups uses [hardening](hardening.md), so they aren't a
boundary against hostile code. For untrusted code, add a `[hardening]` table to
the group, and build the orchestrator with the `hardening` feature as well as
`serde`.

Because a group describes a kind of sandbox and not a program, a few of them can
cover all your work. The samples include `offline` for work without a network
and `net-dev` for commands that download things. A third, `builder`, has a
scratch mount and a default command. To add a group, put another `.toml` file in
the directory.
