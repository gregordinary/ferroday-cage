# fcage

Run a command inside an unprivileged Linux sandbox from a shell prompt. The command gets
its own root filesystem view, its own namespaces, and a clean environment, established by
talking to the kernel directly. No daemon, no image, no root.

```sh
cargo install ferroday-cage-cli
fcage --rootfs /srv/rootfs/alpine -- /bin/sh -c 'echo hello from the cage'
```

`fcage` is a thin consumer of the [`ferroday-cage`](https://crates.io/crates/ferroday-cage)
library, built with every feature enabled. Any profile the library accepts loads here, and
every capability of the launch builder and the network stack has a flag. That makes it the
quickest way to try a configuration before committing to a feature set in a consumer's
`Cargo.toml`. The provisioners' bootstrap surface has flags too, plans and pins included.
Layered builds stay in the library, because they produce an increment rather than a
published root filesystem.

## Producing the root filesystem

A root filesystem is a directory you supply, or one `fcage` provisions. Given a
provisioning flag without a command, it provisions and exits.

```sh
# From a tar archive: plain, gzip, xz, or zstd, detected by content.
fcage --rootfs ./root --provision-tar rootfs.tar.xz

# Bootstrap a Debian suite from the archive, verifying the release signature.
fcage --rootfs ./trixie --provision-debian trixie --debian-include build-essential

# Bootstrap an Alpine release from an apk repository. postmarketOS too, through
# --alpine-keys postmarketos and --alpine-repository.
fcage --rootfs ./alpine --provision-alpine v3.23 --alpine-include alpine-base

# Provision a Gentoo root from a signed stage3, held to a digest a signed
# document records.
fcage --rootfs ./gentoo --provision-gentoo amd64 --gentoo-variant amd64-openrc
```

Each provisioner carries its own option set:

- Mirrors, and the fallbacks to try after them.
- An architecture.
- A package cache reused across runs.
- An alternative keyring.
- Extra repositories, merged into one resolution.

`fcage --gentoo-variants amd64` prints what an architecture publishes.
`fcage --gentoo-keyring-horizon` prints what the vendored Gentoo keyring can still vouch
for and until when, reaching no network to do it, and `fcage --debian-keyring-horizon`
prints the same of the Debian archive keyring, the embedded one or `--debian-keyring`'s.

Further modes stand on their own:

```sh
fcage --remove-rootfs ./root                      # including trees not owned by you
fcage --remove-overlay-upper ./run-42             # an overlay upper, with its work directory
fcage --export-rootfs ./root --export-to root.tar # ownership and xattrs preserved
```

A run over `--overlay-tree DIR UPPER` leaves `DIR` as it was. `--changes` prints what
the run wrote, and `--apply-changes` writes it into a tree. An apply refuses a path the
tree changed meanwhile, and paths such as `.git` and `.envrc` where a tool acts on what
it finds:

```sh
fcage --host-rootfs --overlay-tree ~/project ./run-42 -- make test
fcage --changes ./run-42 --overlay-lower ~/project
fcage --apply-changes ./run-42 --overlay-lower ~/project --to ~/project
fcage --remove-overlay-upper ./run-42 --identity-map single
```

`fcage --host-report` prints what the host offers a sandbox, as TOML, and
`--print-resolved` prints the inputs a launch's flags and profile resolve to,
without starting it. `--print-profile` prints the one profile that several
`--profile` files compose, and which of them each setting came from.
`--explain` says what a launch would decide about a path, a system call or a
network destination, and which setting decides it, without starting it. Given `--json`, each
of these listings, and `--changes` and `--apply-changes`, prints one JSON document
instead.

`--print-plan` prints the packages that a `--provision-debian`, `--provision-alpine` or
`--provision-gentoo` run would install, as a plan document, and installs nothing.
`--debian-plan`, `--alpine-plan` and `--gentoo-plan` install from one.

For a program driving `fcage`, `--events PATH` writes what `fcage` says of its own to `PATH`
as events, one JSON object per line. Standard error is left to the command. The command's
start, its outcome and what it used, a failure's step and errno, and each report are events
with their parts as members. A program passes a pipe as `/dev/fd/N`:

```sh
fcage --events /dev/fd/3 --rootfs ./root -- make test 3>events.jsonl
```

`--serve SOCKET` keeps one sandbox for a session. It runs further commands in it, about a
millisecond each, for the programs that connect to a unix socket at `SOCKET`. A request is
a line of JSON, and an `exec` passes the command's standard streams as descriptors, or
asks for a terminal of the command's own and is handed its primary. A process outside
`fcage`'s own user namespace, as every sandbox's is, is refused. So is a connection past
the 69 a session serves at once. A connection whose client does not read what it is sent
is closed, which ends the command it is running:

```sh
fcage --serve "$XDG_RUNTIME_DIR/build.sock" --host-rootfs --bind ~/project ~/project &
```

`--exec SOCKET` runs one command in that sandbox from a shell. The command gets the
client's own standard streams, and the client exits as the command did. A `^C` reaches the
command, and the client's end ends it. The client passes its streams only to a server that
your own user runs, in its own user namespace:

```sh
fcage --exec "$XDG_RUNTIME_DIR/build.sock" --chdir ~/project -- cargo test
```

With `--terminal` the command runs on a terminal of its own in that sandbox, and the client
relays this terminal to it as a launch with `--terminal` does, so a shell in the session is
interactive:

```sh
fcage --exec "$XDG_RUNTIME_DIR/build.sock" --terminal -- /bin/sh
```

The guide's chapter [Driving fcage from a
program](https://gregordinary.github.io/ferroday-cage/driving-fcage-from-a-program.html)
lists every event and its members, and sets out the session's protocol with a
client in Python.

## Confining the command

The default profile is a rootless convenience for code you trust. Untrusted code calls for
the hardening flags, which add Landlock filesystem and network rules, seccomp syscall
filters, and capability drops:

```sh
fcage --rootfs ./root \
    --landlock-ro /usr --landlock-rw /work --landlock-connect 443 \
    --seccomp curated --drop-caps \
    -- /work/build.sh
```

`--restrict` is the fallback for a host that disables user namespaces entirely. It confines
a plain host process with the same Landlock and seccomp primitives, without a sandbox root.

A standard stream that is a file, as in `fcage ... < notes.txt` or `fcage ... >> build.log`,
is never handed to the command. The command gets a pipe instead, and `fcage` copies between
the pipe and the file. Without that, the command could reopen the file through
`/proc/self/fd` with more access than the stream carried, and rewrite it.

A relayed stream behaves as a pipe does: the command cannot seek it or read the file's size.
Input the command leaves unread stays in the file for the next reader, so
`while read -r line; do fcage ...; done < list` reads the whole list. A pipe, a socket, or a
character device such as a terminal is handed over as it is. Any other kind of stream, a
directory among them, is refused before anything starts.

The isolated network is loopback-only by default. `--netstack` attaches a native userspace
TCP/IP stack for IPv4 and IPv6 with no helper binary, outbound and to any port
`--netstack-publish` opens on the host. `--netstack-allow` and `--netstack-deny` bound where
it goes outbound. Under them, each connection or UDP flow the stack refuses is reported on
standard error, saying why, and `--netstack-log` reports every one. With it,
`--netstack-report-servers` reports the server each asks for, by its TLS server name or its
HTTP host. `--netstack-learn FILE` writes the allow rules that admit what a run reached, as a
profile's `[netstack]` table to review.

`--netstack-ask SOCKET` has the stack ask before it refuses a destination that no rule
matches. A program outside the sandbox connects to `SOCKET`, and allows the destination or
refuses it for the rest of the run. At its end the run prints the rules that were allowed.
`fcage --approve SOCKET`, in a terminal of its own, puts each request to a person. The
guide's chapter [Asking before a
refusal](https://gregordinary.github.io/ferroday-cage/asking-before-a-refusal.html) sets out
what is asked about and who can answer.

Instead of a stack, `--forward-loopback PORT TARGET` gives the command one way out. The
command connects to `PORT` on its loopback, and `fcage` carries each connection to a unix
socket or an address on the host. `--share-net` gives the command the host's network.

A sandbox can also run over the host's own tree. `--host-rootfs` roots it on the host's
filesystem, read-only, with `/home`, `/root`, `/run`, `/var/run` and `/var/tmp` hidden. A
working tree bound back in is where the command writes, `--hide` empties a path, and
`--read-only` protects one inside the working tree. `--hide-matching DIR PATTERN` empties
every entry beneath `DIR` of a name such as `'.env*'`, as the launch finds them:

```sh
fcage --host-rootfs --bind ~/project ~/project --read-only ~/project/.git \
    --hide ~/project/.env --chdir ~/project -- make
```

A sandbox composed from host binds needs no root directory. `--empty-rootfs` roots it on an
empty filesystem of its own, which the mount flags populate and which becomes read-only once
they are in place:

```sh
fcage --empty-rootfs --ro-bind /usr /usr \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
    --bind ./work /work -- /bin/sh
```

Other flags cover mounts and overlays, uid/gid range maps, resource limits, a pseudoterminal
of the sandbox's own (`--terminal`), timeouts, and the environment. `fcage --help` lists
them all, grouped.

## Profiles

With a profile file, the sandbox specification is configuration rather than a command line:

```sh
fcage --profile ./build.toml -- /usr/bin/make
```

A profile is TOML, or JSON in the same schema where its first character is `{`. A program
passes one through a descriptor, as `--profile /dev/fd/3`.

Given more than once, `--profile` lays each profile over the ones before it, and a
profile's `extends` names one it builds on. `fcage` holds two, `:confined` and
`:registries`, which run a command on the host's own tree without letting it change
any of it:

```sh
fcage --profile :confined --bind "$PWD" "$PWD" --chdir "$PWD" -- make test
```

`--restricted-profile` is the path for a profile from a source you do not control. It
refuses the keys that map host resources in, write to the host, or share a host namespace,
and the hardening keys the flags add to rather than replace. Such a profile names no root
but an empty one, so the command line gives the sandbox's root, with `--rootfs` or one of
its alternatives. The guide's [untrusted
profiles](https://gregordinary.github.io/ferroday-cage/profiles.html#untrusted-profiles)
section links the list. Flags given alongside a profile override it, and each default-on
toggle has a counterpart in both directions.

A profile's `[netstack]` table configures the network stack `--netstack` attaches, in the
library's `NetStackBuilder` format, and the `--netstack-*` flags compose with it. A
restricted profile cannot carry one.

## Exit codes

| Code | Meaning |
| --- | --- |
| the command's own | the command ran and exited |
| 128 + signal | the command was terminated by a signal |
| 124 | `--timeout` expired |
| 125 | the sandbox could not be built or launched, a standard stream was refused, or a relayed stream could not be read or delivered |
| 126 | the command exists but could not be executed |
| 127 | the command does not exist |
| 141 | a reader of `fcage`'s own output or diagnostics went away before `fcage` was done |
| 2 | usage error |

## Requirements

Rust 1.91 or later to build, and Linux 5.6 or later with unprivileged user namespaces
enabled. A host that denies them is reported by name, with the blocking configuration and
its remedy. Every launch also installs a seccomp filter, which a kernel without
`CONFIG_SECCOMP_FILTER` or a container runtime's seccomp profile can refuse. `--restrict`
needs no user namespaces: it needs seccomp, and Landlock for any grant.

Ubuntu 23.10 and later restrict user namespaces to programs an AppArmor profile exempts.
`fcage --apparmor-profile` prints the profile `fcage` ships for such a host, which exempts
it and confines the commands it runs. Root installs it, for an `fcage` only root can
write. The guide's [AppArmor
chapter](https://gregordinary.github.io/ferroday-cage/apparmor-profile.html) gives the
steps and what the profile holds.

## Documentation

The [guide](https://gregordinary.github.io/ferroday-cage/) covers the sandbox, the
provisioners, hardening, profiles, and the identity model in full. `fcage` versions
independently of the library: its compatibility contract is its flags, exit codes, and
output format, so a library release does not move it.

## License

<!-- prose-lint: off -- license text, quoted verbatim. -->

Licensed under either of

- Apache License, Version 2.0
  ([LICENSE-APACHE](https://github.com/gregordinary/ferroday-cage/blob/main/LICENSE-APACHE)
  or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license
  ([LICENSE-MIT](https://github.com/gregordinary/ferroday-cage/blob/main/LICENSE-MIT)
  or <http://opensource.org/licenses/MIT>)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.

<!-- prose-lint: on -->
