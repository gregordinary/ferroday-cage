# Security policy

ferroday-cage is a sandbox. A defect in it can mean code that was supposed to
stay inside gets out, so security reports are handled separately from ordinary
bugs.

## Reporting a vulnerability

**Do not open a public issue.** Report privately through GitHub's [private
vulnerability reporting](https://github.com/gregordinary/ferroday-cage/security/advisories/new)
for this repository, which opens a draft advisory visible only to you and the
maintainers.

Please include, as far as you can:

- What the sandbox was configured to do, as a profile or as the builder calls.
- What escaped, was reached, or was observed that the configuration did not grant.
- The kernel version, the distribution, and the architecture.
- The library version. A tool built on the library carries its own version,
  which moves separately. `fcage --version` prints both, and any other consumer
  can read `ferroday_cage::VERSION`.
- Whether the host had unprivileged user namespaces, Landlock, and seccomp
  available, and the Landlock ABI if you know it.
- A reproducer, if you have one.

You will get an acknowledgement within a few days. Once a fix exists, the
advisory names the reporter unless you ask otherwise.

## What is in scope

The library's job is to build the boundary it says it builds. In scope:

- **Containment bypass.** Code inside the sandbox reaching a host path, host
  process, or host resource the configuration did not grant.
- **A restriction that does not restrict.** A configured Landlock grant or
  scope, seccomp filter, capability drop, or resource limit that is silently
  not applied, applied more permissively than configured, or escapable. A
  cgroup limit a launch was given is such a limit, and so is its cgroup, which
  the sandboxed command must not leave. A restriction builds with a cgroup only
  under the confinement that holds it there, as the [restriction
  chapter](https://gregordinary.github.io/ferroday-cage/restriction-fallback.html#cgroups)
  states. A Landlock right or scope narrowed away on a kernel that cannot
  enforce it, where the guide documents that narrowing, is not silently
  unapplied.
- **Identity-map defects.** A sandbox acting as an id outside its configured
  map, or a map established differently from what was requested.
- **Provisioning containment.** An archive or package that writes outside the
  destination during extraction, or a signature or digest check that can be
  bypassed.
- **Memory safety.** Any unsoundness in the crate's `unsafe` core, or any way
  safe consumer code can trigger undefined behavior.

## What is not in scope

- **The default profile as a boundary against hostile code.** It is not one,
  and the guide says so. Confinement of untrusted code is opt-in through the
  [hardening](https://gregordinary.github.io/ferroday-cage/hardening.html)
  layer. A report that untrusted code did something the default profile never
  claimed to prevent is a documentation question rather than a vulnerability.
- **Resource exhaustion outside the limits requested.** The library sets
  `setrlimit` values and cgroup limits on request, and a sandbox without them
  is bounded only by what the host imposes. I/O throttling and disk quotas are
  the host's, as the hardening chapter states.
- **A trusted profile doing what the trusted path allows.** A profile loaded
  through the trusted path is code-equivalent configuration and can bind any
  host path. Loading an untrusted profile through that path is the caller's
  bug, and `RestrictedProfile` is the path for one.
- **A restricted profile's command using the caller's authority.**
  `RestrictedProfile` bounds what a profile maps into the sandbox, not the
  authority the command holds there, which is the calling user's. The command
  can write the root the caller gives. A custom identity delegate must hold a
  profile's identity map to the caller's own authority, as the bundled
  delegates do. A command that reaches what its caller gave it is not a
  vulnerability.
- **Host misconfiguration.** A kernel without Landlock, without seccomp, or
  with unprivileged user namespaces disabled is reported as such rather than
  silently degraded. That reporting is the correct behavior.

If you are unsure which side of the line a finding falls on, report it
privately and we will work it out.

## The AppArmor profile

`fcage` ships an AppArmor profile for a host that restricts unprivileged user
namespaces. Its
[chapter](https://gregordinary.github.io/ferroday-cage/apparmor-profile.html)
gives the steps that install it. Installed by those steps, the profile makes
three statements, and a report is judged against them:

- **Commands are held to `fcage//command`.** A command at the path of one of the
  shadow suite's helpers, `newuidmap` and `newgidmap`, is held to
  `fcage//idmap-helper` instead. A command `--restrict` runs is a command too,
  and `fcage` runs a restriction under the profile only with a Landlock domain.
  In scope: a command that leaves its profile, holds a capability that profile
  refuses, or creates a user namespace of its own. Not in scope: a program a
  service starts for the command where the launch put that service in the
  command's reach. The user's service manager and session bus are such services,
  and a default sandbox hides both.
- **The user's other programs are kept off the `fcage` profile only on a
  hardened host.** That is a host with
  `kernel.apparmor_restrict_unprivileged_unconfined` at `1` and
  `kernel.yama.ptrace_scope` at `2` or higher. Its `fcage` is linked statically
  against musl, at paths only root can write. In scope: a program of the user's
  own that runs under the profile on such a host. Not in scope: one that does on
  a host without all of these, where the profile holds commands and nothing
  else. `fcage --host-report` weighs both of these statements for the binary
  that prints it.
- **The kernel surface a launch uses is open to every user who can run
  `fcage`.** A launch mounts filesystems in a user namespace and configures a
  network namespace, on the caller's inputs. A kernel flaw on those paths is
  the kernel's, and the profile does not claim to keep a user from it.

Code under the `fcage` profile reads two inputs it does not trust: the
caller's options, and the frames a command sends the network stack. A defect
that lets either one run code of its choosing under the profile is in scope.

The library's crate holds a template of the same rules for a program that
links the library. A flaw in those rules is in scope as one in the profile's
is. A profile made from the template is its program's own. Where it attaches,
how the program is linked, and what the program executes are that program's to
answer for.

## Supported versions

The crate is pre-1.0 and under active development. Fixes land on the latest
release, and older versions are not patched.
