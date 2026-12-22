# An AppArmor profile for fcage

Ubuntu 23.10 and later restrict unprivileged user namespaces to programs an
AppArmor profile exempts. `fcage` ships a profile that exempts it and confines
every command it runs. Installing the profile takes root. This chapter gives
the steps, what the profile grants, and what it holds.

The profile is `fcage`'s own. A program that links the library creates its
namespaces from its own binary, which this profile does not attach to. [A
program that links the library](#a-program-that-links-the-library) gives a
template for that program's profile.

## The restriction and its remedies

Under `kernel.apparmor_restrict_unprivileged_userns = 1`, a program no profile
exempts still creates a user namespace, and holds no capability in it. A
launch fails at its first step that uses one, with `Error::UsernsUnavailable`.
[How a blocked host surfaces](host-requirements.md#how-a-blocked-host-surfaces)
describes the report. `fcage` adds what to do. Where an `fcage` is installed
at a path the profile attaches to, it says to run that one. Where it is that
one, it says to load the profile, and elsewhere to install it.

There are three remedies, and each keeps less of the restriction than the one
before it:

1. **The shipped profile.** It exempts `fcage`, and refuses its commands the
   capabilities the restriction exists to withhold.
2. **A profile of your own in the shape Ubuntu ships for its container
   tools**, `flags=(unconfined)` with a `userns` rule. It exempts the program
   and confines nothing the program runs. `fcage -- sh` is then a shell with
   every capability in fresh namespaces, for any local user. Ubuntu's
   documentation calls that shape a bypass of the restriction for a program
   that runs arbitrary commands.
3. **The sysctl at `0`.** It lifts the restriction for every program on the
   host.

Where none of them is available, [the restriction
fallback](restriction-fallback.md) confines a command without a user namespace.

## Installing the profile

The steps install an `fcage` linked statically against musl, which only root can
write, load the profile for it, and set one sysctl. [What the profile
holds](#what-the-profile-holds) gives the reason for each choice.

Build `fcage` as an ordinary user, linked statically against musl. On x86-64:

```sh
rustup target add x86_64-unknown-linux-musl
cargo install --locked --target x86_64-unknown-linux-musl \
    --root "$HOME/fcage-build" ferroday-cage-cli
```

On arm64 the target is `aarch64-unknown-linux-musl`. Install the binary as
root, at a path the profile attaches to:

```sh
sudo install -o root -g root -m 0755 "$HOME/fcage-build/bin/fcage" /usr/local/bin/fcage
rm -r "$HOME/fcage-build"
```

The directory the binary lands in, and each directory above it, must be root's
alone to write as well. Most hosts leave them so. A host that lets another user
write `/usr/local/bin`, as some CI images do, needs it made root's first:

```sh
sudo chown root:root /usr/local/bin
sudo chmod 0755 /usr/local/bin
```

[Checking the install](#checking-the-install) names any such directory.

The profile attaches to `/usr/local/bin/fcage` and `/usr/bin/fcage`, and to no
other path. A copy anywhere else runs outside the profile and meets the
restriction. An earlier `cargo install` leaves such a copy in `~/.cargo/bin`,
which rustup puts first on `PATH`. Remove it:

```sh
cargo uninstall ferroday-cage-cli
```

Print the profile from the installed binary, and load it:

```sh
/usr/local/bin/fcage --apparmor-profile | sudo tee /etc/apparmor.d/fcage > /dev/null
sudo apparmor_parser --replace /etc/apparmor.d/fcage
```

Give the full path. Root loads what the command prints, so the command has to
be the binary only root can write. AppArmor loads every file in
`/etc/apparmor.d` at boot, so the profile stays loaded.

Set `kernel.apparmor_restrict_unprivileged_unconfined`. Ubuntu 26.04 sets it
already, and Ubuntu 24.04 does not:

```sh
echo 'kernel.apparmor_restrict_unprivileged_unconfined = 1' \
    | sudo tee /etc/sysctl.d/60-apparmor-restrict-unconfined.conf
sudo sysctl -p /etc/sysctl.d/60-apparmor-restrict-unconfined.conf
```

The setting is the host's, not `fcage`'s. It changes what `aa-exec` and
`change_profile` give every unprivileged program that no profile confines.
[The user's other programs](#the-users-other-programs) says what.

`fcage --host-report` then names the profile and reports a usable user
namespace:

```toml
[confinement]
confined = true
mode = "enforce"
module = "apparmor"
profile = "fcage"

[user-namespaces]
available = true
```

A command runs under both of the file's profiles:

```sh
$ fcage --host-rootfs -- /bin/cat /proc/self/attr/current
fcage//&fcage//command (enforce)
```

[Checking the install](#checking-the-install) says what the rest of the report
tells of the install.

## What the profile grants

The file holds three profiles.

`fcage` is the program itself, building a sandbox. It is unrestricted, and
holds every capability in the namespaces it creates. Every privileged step of
a launch runs in `fcage`'s own processes, and none in the command.

`fcage//idmap-helper` is the shadow suite's `newuidmap` and `newgidmap`, which
write a [range identity map](identity-maps.md) as root. It holds what that
takes. It keeps the four capabilities the kernel asks for at a map:
`dac_override`, `setgid`, `setuid` and `sys_admin`. It reads the files the
helpers read, and writes the map files. It executes nothing, and is refused a
user namespace, a mount, the network and a trace.

AppArmor names a program by its path in the mount namespace that executes it.
A program at `/usr/bin/newuidmap` or `/usr/bin/newgidmap` in a sandbox's root,
run as the command, therefore runs under `fcage//idmap-helper` as well, and
gains nothing past it.

`fcage//command` is every other program `fcage` executes, and every program
those execute. The kernel holds each to both profiles at once, so a command
can do only what both allow.

A command keeps six capabilities. Each is a permission check over the files
and identities the sandbox's identity map holds. Under the single identity map
that is the calling user alone. A range map adds the subordinate ids the host
delegates to that user.

| Capability | What a command does with it |
| --- | --- |
| `chown` | Gives a file whose owner and group the map holds to another identity the map holds |
| `dac_override` | Reads, writes and searches such a file whatever its mode |
| `dac_read_search` | Reads and searches such a file whatever its mode |
| `fsetid` | Keeps such a file's set-user-ID and set-group-ID bits across a change to it |
| `setgid`, `setuid` | Becomes another identity the map holds, sets its supplementary groups, and states such an identity in a socket's credentials |

These are what a root userland uses to own files and switch identities, as a
package's scripts, `useradd` and `su` do. A [Debian](debian.md) or
[Alpine](alpine.md) bootstrap runs under the profile, under either identity
map.

The profile refuses a command every other capability, and a user namespace of
its own. `sys_admin` is the refusal that matters most. The kernel asks for it
at every mount, at every namespace but a user namespace, and at the identity
map of a new user namespace. A command therefore meets three refusals:

- It cannot mount a filesystem, or change the mounts the sandbox gave it.
- It cannot create a namespace, as `unshare` does.
- It cannot build a sandbox of its own from a user namespace, as `bwrap`, a
  nested `fcage` and Chromium's sandbox do. Such a program runs with its own
  sandbox turned off, which Chromium spells `--no-sandbox`.

A refused capability is the command's own failure, an `EPERM` or an `EACCES`
from the call that needed it. The launch succeeded, so `fcage` reports
nothing. AppArmor records the refusal in the kernel log, naming the profile
and the capability:

```text
apparmor="DENIED" operation="capable" class="cap" profile="fcage//command" pid=3196 comm="bwrap" capability=21  capname="sys_admin"
```

The profile is the floor every launch on the host shares. One launch narrows
its own command further. `--drop-caps` leaves the command no capability, and
`--seccomp curated` refuses `ptrace` and every way to create a namespace.
[Hardening](hardening.md) describes both.

## What the profile holds

The profile makes three statements, and each has a condition.

### Commands

A command is held to `fcage//command` wherever the profile is installed,
whatever else the host sets. It is confined from its exec, and every program
it executes stays under both profiles. The profile gives it no rule to change
profile by. An `fcage` run as a command fails to launch, refused a user
namespace, and names `fcage//command` as what refused it.

A command cannot trace `fcage`'s own processes, which run under the `fcage`
profile, or read their memory or their files through `/proc`:

- A sandbox's command runs in a user namespace below theirs.
- A restricted command, which `--restrict` runs in the host's user namespace
  beside them, is kept from them by its Landlock domain. Under the profile,
  `fcage` refuses a restriction that gives its command no domain. A restriction
  has one by default from Landlock ABI 2. One that turns its Landlock scopes or
  its unix-socket restriction off can lack one, and then needs a grant.

A command at the path of one of the shadow suite's helpers is held to
`fcage//idmap-helper` instead, and executes nothing.

The condition is the launch's to keep. A command that reaches a service that
starts programs on request can have one started outside the profile. The
user's service manager and session bus are such services, as [the restriction
fallback](restriction-fallback.md#configuring-a-restriction) describes. A
default sandbox hides both. `--reveal /run`, a bind of `/run/user`, or
`--share-net` on a host whose session bus listens on an abstract socket puts
them back in reach.

### The user's other programs

A program that runs under the `fcage` profile holds what `fcage` holds, and
the restriction no longer applies to it. Besides the paths the profile
attaches to, three routes lead a user's own program there. A host setting
closes each:

| The route | What closes it | What that costs |
| --- | --- | --- |
| `aa-exec -p fcage`, or `change_profile`, from a program no profile confines | `kernel.apparmor_restrict_unprivileged_unconfined = 1`. The program then runs under `fcage` and the unconfined label together, and the restriction still applies to it. | Every unprivileged program on the host that no profile confines gets the same from `aa-exec` and `change_profile`. Ubuntu 26.04 sets it, and Ubuntu 24.04 does not. |
| A tracer that starts `fcage` under `ptrace` and writes code into it before it runs | `kernel.yama.ptrace_scope = 2` or higher | No unprivileged user traces any process, their own included, so `gdb` and `strace` need root. Ubuntu's default is `1`. |
| `LD_PRELOAD` and the loader's other variables, which a dynamically linked `fcage` honors under the profile | An `fcage` linked statically against musl, which runs no loader and loads no code at run time | The build step above. In one measurement the network stack moved 5 to 7% less data a second under musl's allocator. |

The install steps close the first and the third. The second is left to the
administrator, because of what it costs every user of the host. Where
`ptrace_scope` stays below `2`, a local user can still lift the restriction
for a program of their own, through a tracer.

A static build against glibc does not close the third route. glibc still loads
the modules `nsswitch.conf` names when `fcage` looks a mirror's name up. It
finds them through `LD_LIBRARY_PATH`, which the exec into the profile leaves in
force.

The paths the profile attaches to keep a user's program off it only while
root alone can write them. A user who can write one, or a directory above it,
puts a program of their own there, and it runs under the profile. The install
steps make the binary root's alone to write. The directories above it must be
root's alone too, and the host report names any that are not.

The second and third routes are not this profile's alone. They reach other
profiles that attach to a program by its path, the ones Ubuntu ships among
them.

### The setup's kernel surface

Any user who can run the installed `fcage` can have it do what a launch does,
on inputs they choose. It mounts overlayfs, tmpfs and procfs in a user
namespace, over directories they name. It writes the file capabilities a
provisioned package carries. It creates a network namespace and configures it.

Those are the kernel paths the restriction exists to keep from unprivileged
users. With the profile installed, the restriction no longer keeps a kernel
flaw on them from a user who can run `fcage`. No host setting closes this, and
it is the same under any profile that lets `fcage` work.

The binary's mode narrows who that is. On a host that keeps it from some of
its users, install `fcage` for a group, here `sandbox`:

```sh
sudo install -o root -g sandbox -m 0750 "$HOME/fcage-build/bin/fcage" /usr/local/bin/fcage
```

## Checking the install

`fcage --host-report` gives a table of what `fcage` can tell of the install,
and a verdict on each of the first two statements above. Run unprivileged on
Ubuntu 24.04, after the steps above:

```toml
[apparmor-profile]
apparmor-restrict-unprivileged-unconfined = 1
binary = "/usr/local/bin/fcage"
c-library = "musl"
in-force = true
installed-file = "current"
other-installed = []
ptrace-scope = 1
statically-linked = true
writable-by-others = []

[apparmor-profile.commands-held]
verdict = "holds"

[apparmor-profile.other-code-kept-off]
reasons = ["kernel.yama.ptrace_scope is 1, so a user's tracer brings a program it starts under the profile; at 2 or higher it cannot"]
verdict = "fails"
```

| Key | What it says |
| --- | --- |
| `binary` | The binary that printed the report |
| `in-force` | Whether it runs under the profile `fcage`, in enforce mode |
| `installed-file` | `/etc/apparmor.d/fcage` against the profile this binary prints: `current`, `differs`, `missing` or `unreadable` |
| `statically-linked` | Whether the binary ran without a loader |
| `c-library` | The C library the binary is built against: `musl`, `glibc` or `other`. Only musl loads no code at run time |
| `other-installed` | The `fcage` binaries at the paths the profile attaches to that are not this one |
| `writable-by-others` | The paths the profile attaches to, and the directories above them, that a user other than root can write |
| `apparmor-restrict-unprivileged-unconfined`, `ptrace-scope` | The two settings, each where it could be read |
| `unread` | Each setting that could not be read, and why |
| `commands-held`, `other-code-kept-off` | A `verdict` of `holds`, `fails` or `unknown`, and the `reasons` where it is not `holds` |

A verdict is `unknown` where a setting it needs could not be read and nothing
read fails it. Ubuntu's kernels let any user read both settings. A kernel that
lets only root read `apparmor_restrict_unprivileged_unconfined` needs the
report run as root, `sudo /usr/local/bin/fcage --host-report`, to weigh it.

The report weighs the binary that prints it. A copy the profile does not
attach to reports the profile not in force, and names the installed one under
`other-installed`. It leaves the second statement `unknown`. `fcage` cannot
list the profiles the kernel has loaded, so the installed file stands for the
loaded profile. A file replaced and not loaded again reads `current`, while
the old profile stays in force.

## Changing the profile

An upgrade replaces `/etc/apparmor.d/fcage`, so a site's changes live in files
of its own. The profile includes each where it exists:

| The file, under `/etc/apparmor.d` | What it adds |
| --- | --- |
| `tunables/fcage` | A path the profile attaches to |
| `local/fcage` | A rule for `fcage` |
| `local/fcage-idmap-helper` | A rule for the shadow suite's helpers |
| `local/fcage-command` | A rule for its commands |

Load the profile again after changing one, with the `apparmor_parser` command
above.

A path is a grant. Any program at it runs as `fcage`, with every capability in
its namespaces. Name only a path root alone can write, in directories root
alone can write:

```text
@{fcage_paths} += /opt/tools/bin/fcage
```

A rule in `local/fcage-command` gives every command another capability, such
as the one that changes the mode of a file another identity owns:

```text
capability fowner,
```

A `deny` rule there overrides the profile's own grant. This one leaves every
command no capability at all:

```text
audit deny capability,
```

A command under the single identity map seldom meets that refusal. A command
under a range map does when it changes a file's owner or switches identity, so
a range-mapped Debian bootstrap fails under it.

The helpers read the calling user's name from `/etc/passwd`. On a host whose
users come from a directory service, the lookup asks the service's daemon over a
socket. `fcage//idmap-helper` does not reach it, and a range map fails. A rule
in `local/fcage-idmap-helper` gives the helpers that socket.

## Upgrading fcage

A newer `fcage` can carry a newer profile. After installing one, compare the
installed profile with the binary's own:

```sh
/usr/local/bin/fcage --apparmor-profile | diff - /etc/apparmor.d/fcage
```

Where they differ, print and load the profile again, as [Installing the
profile](#installing-the-profile) does. `fcage --host-report` makes the same
comparison, and reads `installed-file = "differs"` until then.

## Removing the profile

```sh
sudo apparmor_parser --remove /etc/apparmor.d/fcage
sudo rm /etc/apparmor.d/fcage
sudo rm /usr/local/bin/fcage
```

Remove the files of [Changing the profile](#changing-the-profile) where the
site added any. Remove `/etc/sysctl.d/60-apparmor-restrict-unconfined.conf` as
well, unless the host wants the setting for its own sake. The setting stays in
force until the next boot, or until `sysctl` writes the host's default back.

## A program that links the library

A program that links the library builds its sandboxes from its own binary. It
needs a profile of its own, attached to its own path. The library's crate
holds a template for one, at `apparmor/template`. Its rules are those of
`fcage`'s profile, under the name `myprogram`:

```text
{{#include ../../crates/ferroday-cage/apparmor/template}}
```

Replace `myprogram` throughout with the program's name, and
`/usr/bin/myprogram` with the path the program is installed at. For a program
named `harness`:

```sh
sed -e 's|/usr/bin/myprogram|/usr/bin/harness|' -e 's/myprogram/harness/g' \
    template | sudo tee /etc/apparmor.d/harness > /dev/null
sudo apparmor_parser --replace /etc/apparmor.d/harness
```

What this chapter says of `fcage` under its profile holds for the program
under this one. The path is a grant, so install the program where only root
can write. The site's files are `local/harness`, `local/harness-idmap-helper`
and `local/harness-command`. Four things are the program's own to settle:

- **Every program it executes is a command.** The child profile holds each
  one, whether the library launched it in a sandbox or the program started it
  another way. A helper of the program's own that needs a capability, a mount
  or a user namespace is refused them. Give such a helper a profile of its
  own, as the shadow suite's helpers have one, holding no more than the helper
  needs. A program at the helper's path in a sandbox's root runs under that
  profile too.
- **The loader's variables.** An `fcage` linked statically against musl closes
  the third route of [The user's other programs](#the-users-other-programs). A
  program that links other libraries is seldom linked statically. Where it is
  not, `LD_PRELOAD` loads a local user's own code into it under the profile, and
  the restriction is lifted for that code. The other two routes close with the
  same host settings.
- **Restrictions.** A [restriction](restriction-fallback.md)'s command runs
  in the program's own user namespace, beside the program's processes, which
  hold the profile's grant. Without a Landlock domain it can trace them, where
  Yama's `ptrace_scope` allows, and read their files through `/proc`. `fcage`
  runs a restriction under its profile only with a domain. The program makes
  the same check: the hardening `Restriction::resolved_inputs` records names a
  Landlock ABI, which it does only where the restriction makes a domain.
- **The setup's kernel surface.** Whoever can run the program reaches what its
  launches do, on the inputs it takes from them. [The setup's kernel
  surface](#the-setups-kernel-surface) applies as written, and the binary's
  mode narrows it the same way.
