# An AppArmor profile for fcage

Ubuntu 23.10 and later restrict unprivileged user namespaces. Only a program
that an AppArmor profile exempts can use one. `fcage` comes with a profile that
exempts it and confines every command it runs. You need root to install the
profile. This chapter covers the steps, what the profile allows, and what it
protects.

The profile is only for `fcage`. A program that links the library creates its
namespaces from its own binary, and this profile doesn't attach to that. For
such a program, use the template in [A program that links the
library](#a-program-that-links-the-library).

## The restriction and its remedies

The restriction is on when `kernel.apparmor_restrict_unprivileged_userns` is
`1`. A program with no profile can then still create a user namespace, but gets
no capabilities in it. A launch fails at the first step that needs one, with
`Error::UsernsUnavailable`. [How a blocked host
surfaces](host-requirements.md#how-a-blocked-host-surfaces) describes that
error.

`fcage` also tells you what to do:

- If there is an `fcage` at a path the profile attaches to, run that one.
- If this is already that `fcage`, load the profile.
- Otherwise, install the profile.

There are three remedies. Each one gives up more of the restriction than the one
before it:

1. **The profile that comes with `fcage`.** It exempts `fcage`, but its commands
   still don't get the capabilities that the restriction is there to withhold.
2. **A profile of your own, like the ones Ubuntu ships for its container
   tools.** It has `flags=(unconfined)` and a `userns` rule. It exempts the
   program, and confines nothing that the program runs. Any local user can then
   run `fcage -- sh` to get a shell with every capability in new namespaces. For
   a program that runs arbitrary commands, Ubuntu's documentation calls this a
   bypass of the restriction.
3. **Setting the sysctl to `0`.** This lifts the restriction for every program
   on the host.

If you can't use any of these, [the restriction
fallback](restriction-fallback.md) confines a command without a user namespace.

## Installing the profile

These steps install an `fcage` that is linked statically against musl and that
only root can write. They then load its profile and set one sysctl. [What the
profile holds](#what-the-profile-holds) explains the reason for each choice.

Build `fcage` as an ordinary user, linked statically against musl. On x86-64:

```sh
rustup target add x86_64-unknown-linux-musl
cargo install --locked --target x86_64-unknown-linux-musl \
    --root "$HOME/fcage-build" ferroday-cage-cli
```

On arm64, the target is `aarch64-unknown-linux-musl`. Install the binary as
root, at a path the profile attaches to:

```sh
sudo install -o root -g root -m 0755 "$HOME/fcage-build/bin/fcage" /usr/local/bin/fcage
rm -r "$HOME/fcage-build"
```

Only root should be able to write the directory the binary is in, and each
directory above it. That is already so on most hosts. Some CI images let another
user write `/usr/local/bin`. On those, give it to root first:

```sh
sudo chown root:root /usr/local/bin
sudo chmod 0755 /usr/local/bin
```

[Checking the install](#checking-the-install) shows you any directory with this
problem.

The profile attaches only to `/usr/local/bin/fcage` and `/usr/bin/fcage`. A copy
anywhere else runs without the profile, so the restriction applies to it. An
earlier `cargo install` leaves a copy like that in `~/.cargo/bin`, which rustup
puts first on `PATH`. Remove it:

```sh
cargo uninstall ferroday-cage-cli
```

Print the profile from the installed binary, and load it:

```sh
/usr/local/bin/fcage --apparmor-profile | sudo tee /etc/apparmor.d/fcage > /dev/null
sudo apparmor_parser --replace /etc/apparmor.d/fcage
```

Give the full path. Root loads what this command prints, so it has to be the
binary that only root can write. AppArmor loads every file in `/etc/apparmor.d`
at boot, so the profile is still there after a restart.

Set `kernel.apparmor_restrict_unprivileged_unconfined`. Ubuntu 26.04 already
sets it, and Ubuntu 24.04 doesn't:

```sh
echo 'kernel.apparmor_restrict_unprivileged_unconfined = 1' \
    | sudo tee /etc/sysctl.d/60-apparmor-restrict-unconfined.conf
sudo sysctl -p /etc/sysctl.d/60-apparmor-restrict-unconfined.conf
```

This setting affects the whole host. It changes what `aa-exec` and
`change_profile` do for every unprivileged program that has no profile. [The
user's other programs](#the-users-other-programs) has the details.

`fcage --host-report` now shows the profile, and reports that user namespaces
are available:

```toml
[confinement]
confined = true
mode = "enforce"
module = "apparmor"
profile = "fcage"

[user-namespaces]
available = true
```

A command runs under two of the file's profiles at once:

```sh
$ fcage --host-rootfs -- /bin/cat /proc/self/attr/current
fcage//&fcage//command (enforce)
```

[Checking the install](#checking-the-install) explains what else the report
tells you.

## What the profile grants

The file has three profiles.

### The program

`fcage` is the program itself, while it builds a sandbox. This profile doesn't
restrict it, and it has every capability in the namespaces it creates. Every
privileged step of a launch runs in `fcage`'s own processes, never in the
command.

### The helpers for range maps

`fcage//idmap-helper` is for `newuidmap` and `newgidmap`, the programs from the
shadow suite that write a [range identity map](identity-maps.md) as root. It
allows only what they need:

- The four capabilities the kernel checks when they write a map: `dac_override`,
  `setgid`, `setuid` and `sys_admin`
- Reading the files that the helpers read
- Writing the map files

They can't run another program, create a user namespace, mount anything, use the
network or trace a process.

AppArmor identifies a program by its path in the mount namespace it runs in. If
you run `/usr/bin/newuidmap` or `/usr/bin/newgidmap` in a sandbox's root as the
command, it therefore runs under `fcage//idmap-helper` instead. It gets nothing
beyond what that profile allows.

### The commands

`fcage//command` is for every other program that `fcage` runs, and every program
those run in turn. The kernel applies this profile and `fcage`'s together, so a
command can only do what both allow.

A command keeps six capabilities. Each one works only on files and identities
that are in the sandbox's identity map. With the single-identity map, that is
only your own user. A range map adds the subordinate ids that the host gives
you.

| Capability | What a command can do with it |
| --- | --- |
| `chown` | Give a file to another identity in the map, if the file's owner and group are both in the map |
| `dac_override` | Read, write and search such a file, whatever its mode |
| `dac_read_search` | Read and search such a file, whatever its mode |
| `fsetid` | Keep such a file's set-user-ID and set-group-ID bits when the file changes |
| `setgid`, `setuid` | Become another identity in the map, set its supplementary groups, and give such an identity in a socket's credentials |

Root programs use these to own files and switch identities. Package scripts,
`useradd` and `su` all do this. A [Debian](debian.md) or [Alpine](alpine.md)
bootstrap works under the profile, with either identity map.

The profile refuses every other capability, and a user namespace of the
command's own. The refusal that matters most is `sys_admin`. The kernel checks
for it on every mount, and for every kind of new namespace except a user
namespace. It also checks for it when a new user namespace gets its identity
map. So a command can't do any of these:

- Mount a filesystem, or change the mounts that the sandbox gave it.
- Create a namespace, as `unshare` does.
- Use a user namespace to build a sandbox of its own, as `bwrap`, a nested
  `fcage` and Chromium's sandbox do. Run such a program with its own sandbox
  turned off. For Chromium, the option is `--no-sandbox`.

When a capability is refused, the call that needed it fails in the command, with
`EPERM` or `EACCES`. The launch itself worked, so `fcage` reports nothing.
AppArmor writes the refusal to the kernel log, with the profile and the
capability:

```text
apparmor="DENIED" operation="capable" class="cap" profile="fcage//command" pid=3196 comm="bwrap" capability=21  capname="sys_admin"
```

The profile gives every launch on the host the same minimum protection. You can
restrict one launch further. `--drop-caps` leaves the command no capabilities,
and `--seccomp curated` refuses `ptrace` and every way to create a namespace.
[Hardening](hardening.md) describes both.

## What the profile holds

The profile confines your commands, and it keeps your other programs away from
what it allows. Each of these depends on something else being true. The third
section below is about what the profile can't protect: the kernel code that a
launch uses.

### Commands

Once the profile is installed, every command runs under `fcage//command`,
whatever the host's other settings are. The command is confined from the moment
it starts, and every program it runs stays under both profiles. No rule lets it
change to another profile. If a command uses `fcage` to start a sandbox, that
launch is refused a user namespace, and the error shows `fcage//command` as the
reason.

`fcage`'s own processes run under the `fcage` profile. A command can't trace
them, and can't read their memory or their files through `/proc`:

- A sandbox's command runs in a user namespace below theirs.
- A command run with `--restrict` is in the host's user namespace, beside those
  processes. Its Landlock domain keeps it away from them.

Under the profile, `fcage` therefore refuses a restriction that gives its
command no Landlock domain. By default, a restriction has a domain from Landlock
ABI 2. If you turn off its Landlock scopes or its unix-socket restriction, it
can end up without one. It then needs a grant.

A command at the path of `newuidmap` or `newgidmap` runs under
`fcage//idmap-helper` instead, and can't run any other program.

This protection depends on how you launch. If a command can connect to a service
that starts programs on request, it can have a program started outside the
profile. Your user's service manager and session bus are services like that, as
[the restriction fallback](restriction-fallback.md#configuring-a-restriction)
describes. A default sandbox hides both. These options make them available
again:

- `--reveal /run`
- A bind of `/run/user`
- `--share-net`, on a host whose session bus listens on an abstract socket

### The user's other programs

A program that runs under the `fcage` profile can do whatever `fcage` can, and
the restriction no longer applies to it. A user could get one of their own
programs under the profile in three ways, apart from the paths it attaches to. A
choice you make on the host closes each one:

| The way in | What closes it | What that costs |
| --- | --- | --- |
| Running `aa-exec -p fcage`, or using `change_profile`, from a program with no profile | `kernel.apparmor_restrict_unprivileged_unconfined = 1`. The program then runs under both `fcage` and the unconfined label, and the restriction still applies to it. | `aa-exec` and `change_profile` then work this way for every unprivileged program on the host that has no profile. Ubuntu 26.04 sets it, and Ubuntu 24.04 doesn't. |
| A tracer that starts `fcage` under `ptrace` and writes code into it before it runs | `kernel.yama.ptrace_scope = 2` or higher | Unprivileged users can't trace any process, even their own, so `gdb` and `strace` need root. Ubuntu's default is `1`. |
| `LD_PRELOAD` and the loader's other variables, which a dynamically linked `fcage` obeys under the profile | An `fcage` linked statically against musl, which runs no loader and loads no code while it runs | The build step above. In one measurement, the network stack moved 5 to 7% less data a second with musl's allocator. |

The install steps close the first and the third. Whether to close the second is
up to you, because it affects every user of the host. While `ptrace_scope` is
below `2`, a local user can still use a tracer to lift the restriction for a
program of their own.

Linking statically against glibc doesn't close the third way in. When `fcage`
looks up a mirror's name, glibc still loads the modules listed in
`nsswitch.conf`. It searches for them in `LD_LIBRARY_PATH`, which is still set
when `fcage` starts under the profile.

The paths the profile attaches to are safe only while root is the only one who
can write them. A user who can write one of them, or a directory above it, can
put their own program there, and it runs under the profile. The install steps
make sure of this for the binary. The directories above it must be the same, and
the host report lists any that aren't.

The second and third ways in aren't specific to this profile. They also work on
other profiles that attach to a program by its path, including some that Ubuntu
ships.

### The setup's kernel surface

Any user who can run the installed `fcage` can make it do what a launch does,
with inputs they choose:

- It mounts overlayfs, tmpfs and procfs in a user namespace, over directories
  they give it.
- It writes the file capabilities that a provisioned package has.
- It creates and configures a network namespace.

These are the parts of the kernel that the restriction is there to keep away
from unprivileged users. With the profile installed, a user who can run `fcage`
can get at a kernel bug in any of them. No host setting changes this, and it's
the same with any profile that lets `fcage` work.

You can limit who those users are with the binary's mode. To allow only some of
the host's users, install `fcage` for a group. Here the group is `sandbox`:

```sh
sudo install -o root -g sandbox -m 0750 "$HOME/fcage-build/bin/fcage" /usr/local/bin/fcage
```

## Checking the install

`fcage --host-report` has a table of what `fcage` can find out about the
install. It also gives a verdict on the first two protections above. This is the
output for an ordinary user on Ubuntu 24.04, after the steps above:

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

| Key | What it tells you |
| --- | --- |
| `binary` | The binary that printed the report |
| `in-force` | Whether it runs under the `fcage` profile, in enforce mode |
| `installed-file` | How `/etc/apparmor.d/fcage` compares with the profile this binary prints: `current`, `differs`, `missing` or `unreadable` |
| `statically-linked` | Whether the binary ran without a loader |
| `c-library` | The C library the binary is built against: `musl`, `glibc` or `other`. Only musl loads no code while the program runs. |
| `other-installed` | Any other `fcage` binaries at the paths the profile attaches to |
| `writable-by-others` | Which of the paths the profile attaches to, and the directories above them, a user other than root can write |
| `apparmor-restrict-unprivileged-unconfined`, `ptrace-scope` | The values of the two settings, if they could be read |
| `unread` | Each setting with no value, and why: `fcage` isn't allowed to read it, or the kernel doesn't have it |
| `commands-held` | A `verdict` of `holds` or `fails`, and the `reasons` if it fails |
| `other-code-kept-off` | A `verdict` of `holds`, `fails` or `unknown`, and the `reasons` if it isn't `holds` |

The second verdict is `unknown` if `fcage` isn't allowed to read a setting, and
nothing else makes it `fails`. If the kernel doesn't have the setting at all,
it's `fails`. Ubuntu's kernels let any user read both settings. Some kernels let
only root read `apparmor_restrict_unprivileged_unconfined`. On those, run the
report as root with `sudo /usr/local/bin/fcage --host-report`.

The report is about the binary that prints it. If the profile doesn't attach to
that copy, the report says that the profile isn't in force. It lists the
installed one under `other-installed`, and `other-code-kept-off` is `unknown`.

`fcage` can't list the profiles that the kernel has loaded, so it looks at the
installed file instead. If you replace that file and don't load it again, the
report says `current` while the old profile is still in force.

## Changing the profile

An upgrade replaces `/etc/apparmor.d/fcage`, so put your own changes in separate
files. The profile includes each of these if it exists:

| The file, under `/etc/apparmor.d` | What it adds |
| --- | --- |
| `tunables/fcage` | A path the profile attaches to |
| `local/fcage` | A rule for `fcage` |
| `local/fcage-idmap-helper` | A rule for `newuidmap` and `newgidmap` |
| `local/fcage-command` | A rule for the commands |

After you change one, load the profile again with the `apparmor_parser` command
above.

Be careful with paths. Any program at a path you add runs as `fcage`, with every
capability in its namespaces. The host report doesn't check the paths that you
add here. Only add a path that root alone can write, in directories that root
alone can write:

```text
@{fcage_paths} += /opt/tools/bin/fcage
```

A rule in `local/fcage-command` gives every command another capability. This one
lets a command change the mode of a file that another identity owns:

```text
capability fowner,
```

A `deny` rule in that file overrides what the profile allows. This one leaves
every command with no capabilities:

```text
audit deny capability,
```

With the single-identity map, a command seldom notices. With a range map, it
fails when it changes a file's owner or switches identity. A Debian bootstrap
with a range map therefore fails under this rule.

The helpers look up your user name in `/etc/passwd`. If a directory service
provides the host's users, that lookup goes through a socket to the service's
daemon. `fcage//idmap-helper` doesn't allow that, so a range map fails. To allow
it, add a rule for the socket to `local/fcage-idmap-helper`.

## Upgrading fcage

A newer `fcage` sometimes comes with a newer profile. After you install one,
compare the installed profile with the one in the binary:

```sh
/usr/local/bin/fcage --apparmor-profile | diff - /etc/apparmor.d/fcage
```

If they differ, print and load the profile again, as in [Installing the
profile](#installing-the-profile). `fcage --host-report` makes the same
comparison, and shows `installed-file = "differs"` until you do.

## Removing the profile

```sh
sudo apparmor_parser --remove /etc/apparmor.d/fcage
sudo rm /etc/apparmor.d/fcage
sudo rm /usr/local/bin/fcage
```

Also remove any files you added from [Changing the
profile](#changing-the-profile). Remove
`/etc/sysctl.d/60-apparmor-restrict-unconfined.conf` too, unless you want that
setting for other reasons. The setting stays on until the next boot, or until
you use `sysctl` to set it back to the host's default.

## A program that links the library

A program that links the library builds its sandboxes from its own binary. It
needs its own profile, attached to its own path. The library's crate has a
template at `apparmor/template`. The rules are the same as in `fcage`'s profile,
with the name `myprogram`:

```text
{{#include ../../crates/ferroday-cage/apparmor/template}}
```

Replace every `myprogram` with your program's name, and `/usr/bin/myprogram`
with the path it's installed at. For a program called `harness`:

```sh
sed -e 's|/usr/bin/myprogram|/usr/bin/harness|' -e 's/myprogram/harness/g' \
    template | sudo tee /etc/apparmor.d/harness > /dev/null
sudo apparmor_parser --replace /etc/apparmor.d/harness
```

This profile treats your program and its commands just as `fcage`'s profile
treats `fcage` and its commands. The flags of `fcage`, such as `--host-report`,
and the `tunables/fcage` file have no equivalent here. Any program at that path
gets the profile's permissions, so install yours somewhere only root can write.
The files for your own changes are `local/harness`, `local/harness-idmap-helper`
and `local/harness-command`.

You have four things to think about for your own program:

- **Every program it runs counts as a command.** The command profile applies to
  all of them, whether the library launched one in a sandbox or your program
  started it another way. If your program has a helper that needs a capability,
  a mount or a user namespace, that is refused. Give the helper its own profile,
  as `newuidmap` and `newgidmap` have, with only what it needs. A program at the
  helper's path in a sandbox's root also runs under that profile.
- **The loader's variables.** The install steps above avoid the third way in
  from [The user's other programs](#the-users-other-programs), with an `fcage`
  that's linked statically against musl. A program that links other libraries
  usually isn't. If yours isn't, a local user can use `LD_PRELOAD` to load their
  own code into it under the profile. The restriction is then lifted for that
  code. The same host settings close the other two.
- **Restrictions.** The command of a [restriction](restriction-fallback.md) runs
  in your program's own user namespace, beside your program's processes. Those
  processes have everything the profile allows. Without a Landlock domain, the
  command can read their files through `/proc`, and can trace them if Yama's
  `ptrace_scope` allows it. Under its profile, `fcage` only runs a restriction
  that has a domain, and your program should check the same thing. Look at the
  hardening that `Restriction::resolved_inputs` records. It lists a Landlock ABI
  only if the restriction makes a domain.
- **The setup's kernel surface.** Anyone who can run your program can use what
  its launches do, with whatever inputs it takes from them. [The setup's kernel
  surface](#the-setups-kernel-surface) applies to it too, and you can limit it
  with the binary's mode in the same way.
