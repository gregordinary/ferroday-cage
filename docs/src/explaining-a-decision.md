# Explaining a decision

Sometimes a sandbox refuses something and you want to know why. Sometimes you
want to know before you run a command you don't trust. The question is the
same: would this launch let the command do that, and which setting says so?
`fcage --explain` answers it for a path, a system call and a network
destination. It builds the launch that the flags and the profile describe,
answers, and exits. Nothing is started.

```sh
fcage --profile agent.toml --netstack \
    --explain path:/tmp/work/.git/config \
    --explain syscall:mount \
    --explain destination:tcp:registry.npmjs.org:443 \
    -- npm ci
```

```text
path /tmp/work/.git/config
  leads to   /home/me/project/.git/config on the host, /tmp/work/.git/config in the sandbox [mount /tmp/work in agent.toml]
  the mount  read-only [mount /tmp/work/.git in agent.toml]
  Landlock   not in force
  the file   a file of mode 0664, owned by 0:0, which the command opens as 0:0
  verdict    a write is refused, by the mount

syscall mount
  the network filter  allowed, whatever the arguments [allow-vsock, the default]
  the mount filter    EPERM, whatever the arguments [mount-filter, the default]
  the seccomp policy  EPERM, whatever the arguments [hardening.seccomp (the curated roster's entry for mount) in agent.toml]
  verdict             refused with EPERM, by the seccomp policy

destination tcp:registry.npmjs.org:443
  the network     reaches what the network stack carries [network isolated, the default]
  the nameserver  the question for registry.npmjs.org: admitted: the allow rule registry.npmjs.org admits it, and its HTTPS records are withheld [netstack.allow registry.npmjs.org in agent.toml]
  the stack       to a public address: admitted: the allow rule registry.npmjs.org admits it [netstack.allow registry.npmjs.org in agent.toml]
  the stack       to a private address: refused: the rule registry.npmjs.org admits the name but no address behind it on a private range or the host's own network [netstack.allow registry.npmjs.org in agent.toml]
  verdict         decided at launch, by what the name resolves to
```

The flag repeats, and the answers come in the order you asked. It works with
`--restrict` too. Like `--print-resolved`, it needs the root filesystem to be
there already, and `fcage` refuses the two together.

## Reading an answer

An answer has one line for each mechanism that has a say, in the order the
kernel meets them, and a verdict. Each line says what that mechanism decides,
and in brackets the setting behind it.

Every mechanism here can only take away. So one refusal is the answer, whatever
the other lines say. The verdict is one of these:

| Verdict | What it means |
| --- | --- |
| refused | A mechanism refuses it, and the verdict names which |
| not refused | No mechanism of the launch refuses it |
| a write is refused | For a path, each of a read, a write and an execute is judged on its own |
| depends on an argument | The query left out an argument that a filter reads |
| decided at launch | It rests on something that only a launch finds out, and the verdict says what |
| the launch fails | The launch itself would fail before the command runs |

"Not refused" is not "allowed". For a system call and a destination the
sandbox is all that decides, so the two are the same. For a path, the file's
own permissions decide last, and the answer states them without judging them.

## A path

`--explain path:PATH` takes an absolute path as the command names it. The
answer has up to four lines:

- **Leads to.** Where the path ends once every symbolic link on it is followed,
  through the sandbox's mounts. That is a file of the host's, a filesystem that
  the launch makes, such as `/tmp`, something hidden, or nothing. `fcage` reads
  this the way the launch does when it places its mounts.
- **The mount.** Whether the mount that the path ends in is read-only, and
  whether it runs programs. A path made read-only inside a writable bind shows
  up here, with the setting that did it.
- **Landlock.** What the filesystem grants allow at the path, if the launch has
  any. A grant covers everything beneath its path. It also covers the same
  directory under another name, because the kernel attaches a rule to the
  directory, not to the name.
- **The file.** The entry's kind, mode and owner, as the command sees them
  through the identity map. It also says whether the entry has an access
  control list, and which identity the command runs as.

A hidden path, a missing one and one whose links loop are refused whole.
Otherwise each way of opening the path is judged on its own:

| Refused | By |
| --- | --- |
| A write | A read-only mount |
| An execute | A mount that runs no program |
| Any of the three | A right that Landlock doesn't grant |

The mount is asked first, as the kernel asks it.

The last line is facts, and the verdict is never worked out from it. Whether a
mode of `0640` lets the command in depends on access control lists,
capabilities, and whatever a package script changed since. The kernel weighs
those, and it weighs them before the mount. A write to a file that the command
doesn't own fails with `EACCES`, even where the mount would have refused it
with `EROFS`.

The trees are read as they stand when you ask. If one changes before the
launch, the answer is out of date. A filesystem that can't be read beforehand,
such as `/proc`, gets the verdict "decided at launch".

## A system call

`--explain syscall:NAME` takes the kernel's name for the call, or its number on
the host's architecture. Add the arguments you know after it, separated by
commas, in decimal or in hexadecimal after `0x`. Leave an argument empty if you
don't know it:

```sh
fcage --host-rootfs --explain syscall:socket,40 -- true
fcage --host-rootfs --seccomp curated --explain syscall:ioctl,,0x5412 -- true
```

A launch installs up to six seccomp filters. Four are its own, each where the
configuration calls for it: the network, process, mount and memfd filters. A
fifth, the keyring filter, is there where the kernel won't give the launch a
session keyring. Your policy comes last. The kernel runs all of them over every
call and takes the most severe answer.
Between two that are equally severe, the filter installed last wins, which is
why your policy's errno is the one the command sees.

The answer runs the call through the same filter programs that the launch
installs. An argument that you left out is unknown, not zero. Where a filter
reads it, the answer follows both branches and lists each thing the filter can
answer:

```text
syscall socket
  the network filter  depends on argument 0: EAFNOSUPPORT or allowed [allow-vsock, the default]
  verdict             depends on argument 0
```

For your own policy, the bracket says which part of it has a say over the
call. That is the curated roster's entry, a rule or an errno of your own, a
relaxation, or the default action.

The keyring's calls are `add_key`, `request_key` and `keyctl`. They are
"decided at launch" unless something else refuses them. The keyring filter is
installed only where the kernel refuses the launch a keyring, and only a launch
finds that out.

The call is one of the host's own architecture. A 32-bit call on a 64-bit host
goes through the same filters and is not asked about here.

## A destination

`--explain destination:` takes one destination, written the way a
[destination rule](userspace-networking.md) is written:

| Query | What it asks about |
| --- | --- |
| `tcp:192.0.2.7:443`, `udp:[2001:db8::1]:53` | A flow to the address on that port |
| `192.0.2.7:443` | The same, over TCP |
| `example.com` | The question for the name, as the stack's nameserver would be asked it |
| `tcp:example.com:443` | The question, and a flow to an address that the name resolves to |

Three mechanisms have a say. The network that the launch gives the command
comes first: none, the sandbox's own, or the host's. Then Landlock's network
rights, which decide the TCP ports the command connects on if the launch grants
any. Then the network stack, if the run has `--netstack`. The stack's lines are
its own code's answers, with the rule that decided.

A stack learns things as it runs, and the answer says where that matters:

- **A name with a port.** A name rule admits the addresses that the name
  resolved to during the run. The answer decides the flow for a public address
  that the name could resolve to. It adds a line for a private address where
  the rules treat that differently. The verdict is "decided at launch, by what
  the name resolves to".
- **Asking.** With `--netstack-ask`, a destination that no rule decides is put
  to whoever answers. The answer names the rule that the stack would suggest.
- **The server a flow asks for.** Under a deny rule for a name, the stack reads
  the server name in a TLS handshake or an HTTP request. A flow to a bare
  address can't be judged for that ahead of time, and the verdict says so.

The sandbox's own loopback, and the address that the stack gives it, never
leave the sandbox. The stack isn't asked about them. On the host's network the
sandbox decides nothing about a destination beyond Landlock's ports.

An `@local` rule matches the host's own networks, which `fcage` reads as they
are when you ask.

## Which setting

The bracket at the end of a line names the setting behind it, the way your run
spelled it:

| It reads | Where the setting came from |
| --- | --- |
| `--hide /etc/shadow` | A flag on the command line |
| `mount /tmp/work in agent.toml` | A key of a profile, and the profile that states it |
| `allow-vsock, the default` | Nothing states it |

For a list, such as the mounts or the allow rules, the item is traced to the
profile that states that item. A profile that [extends](profiles.md) another
is where this helps most: the answer names the one that is responsible.

## As JSON

With `--json`, the answers are one document on one line. This is
`fcage --empty-rootfs --seccomp curated --explain syscall:mount --json`, broken
over several lines here:

```json
{"explanations": [{
  "findings": [
    {"decision": {"syscall": {"accepted": true, "answers": ["allow"], "complete": true, "reads": []}},
     "mechanism": "network-filter", "only-where": null,
     "settings": [{"from": {"default": "allow-vsock"}, "kind": "allow-vsock", "value": "false"}]},
    {"decision": {"syscall": {"accepted": true, "answers": [{"errno": 1}], "complete": true, "reads": []}},
     "mechanism": "seccomp-policy", "only-where": null,
     "settings": [{"from": {"flag": "--seccomp"}, "kind": "seccomp-roster", "value": "mount"}]}],
  "subject": {"syscall": {"arguments": [], "name": "mount", "number": 165}},
  "verdict": {"refused": {"by": 1}}}]}
```

A verdict's `by` is the place of the finding it points at, counted from 0. A setting's `from`
is `{"flag": ...}`, `{"profile": ..., "key": ...}` or `{"default": ...}`. The
members are part of the format, and the text is for a person: read the JSON
from a program.

## From a program

The library answers the same three questions, and `fcage` prints what it
returns. Ask a built [`Cage`] or [`Restriction`]:

```rust
use ferroday_cage::{Cage, NetStack, PathQuery, SyscallQuery, Verdict};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let cage = Cage::builder()
    .empty_rootfs()
    .bind_ro("/usr", "/usr")
    .command("/usr/bin/true")
    .build()?;

// A read-only bind refuses a write and nothing else.
let path = cage.explain_path(&PathQuery::new("/usr/bin/true")?);
assert!(matches!(path.verdict, Verdict::Partly { .. }));

// AF_VSOCK, which a launch refuses unless its caller allows vsock.
let call: SyscallQuery = "socket,40".parse()?;
assert!(matches!(cage.explain_syscall(&call).verdict, Verdict::Refused { .. }));

// A destination, as a launch with this stack attached would decide it.
let stack = NetStack::builder().allow("192.0.2.0/24".parse()?).build()?;
let flow = cage.explain_destination(Some(&stack), &"tcp:192.0.2.7:443".parse()?);
assert_eq!(flow.verdict, Verdict::NotRefused);
println!("{path}\n\n{flow}");
# Ok(())
# }
```

An [`Explanation`] holds the findings and the verdict as data, and its
`Display` writes the text above. The library names a setting by its builder
method. [`display_with`] lets you name each one your own way, as `fcage` does.
`explain_destination` comes with the `netstack` feature, and the Landlock
findings with `hardening`.

## What it can't tell you

- **What a launch finds out.** The addresses a name resolves to, and what
  someone answers when the stack asks. How many flows are open. Whether the
  kernel gives the launch a session keyring.
- **What the command does to itself.** Mounts that it makes, limits that it
  lowers, filters that it installs.
- **What confines `fcage` itself.** An AppArmor or SELinux policy over `fcage`
  can refuse more. `fcage --host-report` names it.
- **Why something was refused in a run that already happened.** The [event
  stream](driving-fcage-from-a-program.md#the-event-stream) says that: the
  seccomp reports, the stack's reports and the denial events.
- **Incoming connections**, published ports and `--forward-loopback`.

[`Cage`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Cage.html
[`Restriction`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Restriction.html
[`Explanation`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Explanation.html
[`display_with`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Explanation.html#method.display_with
