# Driving fcage from a program

`fcage` is the library at a shell prompt, and a program can drive it as a person
does. A program in any language then confines commands without a binding to the
library. Four parts of `fcage` are there for such a program:

- An [event stream](#the-event-stream), which carries what `fcage` says of its
  own as JSON, apart from the command's output
- A [profile and the listings in JSON](#json-profiles-and-listings)
- A [session](#a-session), which keeps one sandbox and runs many commands in
  it, each asked for over a unix socket
- [Requests](#answering-a-runs-requests) that a run makes before it refuses a
  destination, for the program to answer over a unix socket

The stream and both sockets share one vocabulary of events. [A client in
Python](#a-client-in-python) speaks the session's protocol whole, and [`fcage
--exec`](#fcage---exec) is the session's client at a shell prompt.

## The event stream

`--events PATH` writes everything `fcage` says of its own to `PATH`, as events.
Standard error then carries the command's output alone:

```sh
fcage --events /dev/fd/3 --rootfs ./root -- make test 3>events.jsonl
```

`fcage` opens `PATH` by name, for appending, and creates a file that is not
there. A program passes a pipe it reads as `/dev/fd/N`. The open does not wait
for a reader, so a pipe that nothing reads fails with `ENXIO`. So does a
socket, which no process opens by name. A stream that cannot be opened is a
failure on standard error, with exit code 125.

These rules hold for every stream, a launch's, a session's server's and `fcage
--exec`'s alike:

- Each event is one JSON object on a line of its own, in UTF-8, with no
  newline inside it.
- Each event names its kind in its `event` member.
- The first event is `hello`. Its `protocol` is the version of this
  vocabulary, which is 1, and its `fcage` is the release that writes the stream.
- A reader ignores the members and the kinds it does not know. Within one
  protocol version, events gain members and kinds and lose none. A change that
  breaks a reader arrives as a kind or a member under a new name.
- An event that has a line for a person carries it as `text`, the line
  standard error carries where a run has no stream. A reader that does not
  model a kind still has its words.
- A `text` holds no control character but a line break. Any other that `fcage`
  quotes, from a profile's key or a package's name, is written as an escape.
  Each line of a `text` after its first is indented, so a line that begins with
  `fcage: ` is one `fcage` began.
- A launch's last event is `exited` or `failed`, and its `shell-code` is the
  exit status of `fcage`.

A `failed` follows an `exited` where the command ended and `fcage` failed after
it, as a relay that lost output does. A run that only provisions ends with
neither.

No stream is open while `fcage` reads its command line. A command line it
refuses there is a usage error on standard error, with exit code 2. A usage
error found later is a `failed` event whose `error` is `usage`.

A launch whose seccomp filter refuses its command a call writes:

```json
{"event":"hello","protocol":1,"fcage":"0.8.1"}
{"event":"started","pid":220894}
{"event":"seccomp","report":"denied","syscall":"unshare","number":272,"audit-arch":"0xc000003e","thread":220895,"command":"unshare","arguments":["0x10000000","0x7ffe77868e70","0x0","0x8","0x7ffe77869060","0x0"],"errno":"EPERM","text":"fcage: the seccomp filter denied unshare to thread 220895 (unshare): EPERM"}
{"event":"exited","code":1,"core-dumped":false,"timed-out":false,"shell-code":1,"usage":{"user-time-us":0,"system-time-us":1623,"peak-rss-bytes":6840320}}
```

### Byte strings

A path, an argument, an environment value and a command's output are bytes on
Linux, and need not be text. `fcage` writes a byte string that is valid UTF-8
as a JSON string. It writes any other as an object, `{"base64": "..."}`, in the
standard alphabet of RFC 4648 with padding. A reader takes either back
exactly, so nothing is refused and nothing is changed.

A session's requests spell a byte string either way. The base64 form is read
only as `fcage` writes it: whole groups of four characters, padded, with the
unused bits of the last group zero.

### Kinds

| Kind | Written | Members |
| --- | --- | --- |
| `hello` | First, on every stream | `protocol`, `fcage` |
| `started` | Once the command is released | `pid` |
| `published` | For each port the network stack publishes, once it is bound | `guest-port`, `address` |
| [`network`](#network) | For each report of the network stack's that the run writes | See its section |
| [`seccomp`](#seccomp) | For each report of the seccomp filter's | See its section |
| `dropped` | Where reports were dropped | `source`, `count`, `text` |
| `provision` | For each step of a provisioning run | `report`, with `text`, or with `stream` and `output` |
| `warning` | For a line of `fcage`'s own that is neither a report nor an outcome | `text` |
| [`exited`](#exited) | Once the command has ended, or its timeout has expired | See its section |
| [`failed`](#failed) | For a failure that decides the exit status of `fcage` | See its section |
| [`serving`](#the-servers-events) | Once a session's server listens | `socket`, `pid`, `text` |
| [`ended`](#the-servers-events) | Once a session has ended, by its server | `reason`, `signal`, `code`, `shell-code`, `text` |
| [`asking`](#asking-asked-answered-and-granted) | Once the socket `--netstack-ask` names takes clients | `socket`, `text` |
| [`asked`](#asking-asked-answered-and-granted) | For each request about a destination | See its section |
| [`answered`](#asking-asked-answered-and-granted) | Once a request is answered, or its time runs out | See its section |
| [`granted`](#asking-asked-answered-and-granted) | At the end of a run whose answers allowed anything | `rules`, `text` |

A `started` event's `pid` is the host's process id of the process the launch's
handle holds. That is the sandbox's init where the sandbox has a PID namespace,
and the command otherwise.

A `published` event's `guest-port` is the sandbox's port, and its `address` is
the host's address and port that reach it. The stream carries one for every
publication. Standard error names only a port the kernel chose.

No report waits on the stream's reader. A report that a queue has no room for
is dropped and counted, and a `dropped` event's `count` says how many. Its
`source` names the queue:

- `network` is the network stack's own queue.
- `seccomp` is the seccomp filter's own queue.
- `fcage` is the queue of the thread that writes the stream, or a session's
  connection.

A `provision` event's `report` is `progress` or `output`. A `progress` event
carries a line of the run's progress as `text`. An `output` event carries what
a command the run ran wrote. Its `stream` is `stdout` or `stderr`. Its `output`
is the bytes as the command wrote them, which need not end a line.

### `network`

Under destination rules, `--netstack-allow` or `--netstack-deny`, a run writes
each refusal of the stack's, and so does one with `--netstack-ask`.
`--netstack-log` writes every report, and `--netstack-report-servers` with it has
the stack report the server each flow asks for.
[Reports](userspace-networking.md#reports) sets out what the stack reports and
why.

| Member | Value |
| --- | --- |
| `report` | `flow-admitted`, `flow-refused`, `question-relayed`, `question-refused`, `question-withheld`, `server-asked`, or `other` |
| `transport` | `tcp` or `udp`, for a flow |
| `guest` | The guest's address and port |
| `destination` | The destination's address and port, for a flow |
| `name` | The name a flow's destination was resolved from, or the name a question asks about |
| `record-type` | A question's record type, by the number DNS gives it |
| `admission` | Why the stack carried a flow or relayed a question: `default`, `allowed`, `granted` or `host-loopback` |
| `refusal` | Why the stack refused a flow or a question |
| `rule` | The destination rule that decided, as a rule is written. For the admission `granted` and the refusals `declined` and `server-name-declined`, it is one the run's answers allowed or refused |
| `cloud` | The cloud whose instance services a refused address belongs to |
| `server-name` | The server a flow asks for, or was refused for |
| `server-resolved` | Whether the server a flow asks for is at the flow's address: a name the stack resolved to it, or the address itself |
| `reason` | Why the server a flow asks for could not be read |
| `text` | The line standard error carries |

An event carries the members its report has. A `refusal` is the library's
[`FlowRefusal`] variant in kebab case, as `not-allowed` names
`FlowRefusal::NotAllowed`:

```json
{"event":"network","report":"question-refused","guest":"10.0.2.15:35209","name":"example.net","record-type":1,"refusal":"not-allowed","text":"fcage: the network stack refused the A question for example.net from 10.0.2.15:35209: no allow rule admits it"}
```

A run that [asks](#answering-a-runs-requests) has four refusals of its own:

- `declined`: an answer refused the destination.
- `server-name-declined`: the flow asks for a server whose name an answer refused.
- `unanswered`: no answer came in time.
- `too-many-asked`: too much else waited for an answer.

### `asking`, `asked`, `answered` and `granted`

A run with `--netstack-ask` writes what it asks and what came of it, whether or
not a client is connected:

```json
{"event":"asking","socket":"/run/user/1000/ask.sock","text":"fcage: asking on /run/user/1000/ask.sock before a destination is refused"}
{"event":"started","pid":41904}
{"event":"asked","id":"ask-1","name":"example.com","rule":"example.com","expires-in":120,"text":"fcage: ask-1: the sandbox asks for example.com; allowing it adds the rule example.com"}
{"event":"answered","id":"ask-1","rule":"example.com","outcome":"allowed","pid":41877,"text":"fcage: ask-1: example.com is allowed by process 41877"}
{"event":"granted","rules":["example.com"],"text":"fcage: allowed while it ran, for a profile's [netstack] table to keep: allow = [\"example.com\"]"}
```

`asking` comes before `started`, or before a session's `serving`. Its `socket` is
the path as `--netstack-ask` named it, a byte string.

An `asked` event has the request's `id` and the [members a client is
sent](#the-request). An `answered` event says what became of it:

| Member | Value |
| --- | --- |
| `id` | The request's, from its `asked` event |
| `rule` | The rule it was about, as a rule is written |
| `outcome` | `allowed`, `refused` or `unanswered` |
| `pid` | The host's process id of the client that answered, where its connection names one |
| `text` | The line standard error carries |

The `pid` is of the process that connected. One that handed its connection on is
still the one named, so the member is a record and proves nothing.

A request answered after its time has two `answered` events: `unanswered`, and
then what the answer was. One still open as the run ends is `unanswered`.

`granted` lists each rule allowed, once, as a profile's `[netstack]` table spells
it. A run that allowed none writes no such event, and neither does one that a
signal ends.

### `seccomp`

A launch whose seccomp filter [reports its
refusals](hardening.md#reporting-the-filters-refusals) writes one event for
each.

| Member | Value |
| --- | --- |
| `report` | `denied`, or `other` |
| `syscall` | The syscall's name, where the library knows it |
| `number` | The syscall's number, in the architecture the call was made in |
| `audit-arch` | That architecture, as its audit architecture value |
| `thread` | The thread that made the call, by the host's id for it |
| `command` | The thread's command name, where it was readable |
| `arguments` | The call's six arguments |
| `errno` | The errno the call was refused with |
| `text` | The line standard error carries |

The arguments and the architecture are strings of hexadecimal. Most arguments
are addresses, past the integers that every JSON reader holds exactly.

### `exited`

| Member | Value |
| --- | --- |
| `code` | The command's exit code, where it exited |
| `signal` | The signal that ended the command, by number, where one did |
| `core-dumped` | Whether that signal left a core dump |
| `timed-out` | Whether `--timeout` expired first |
| `shell-code` | The exit status of `fcage` |
| `usage` | What the command and its descendants used, where anything was read |

An event whose `timed-out` is true carries neither `code` nor `signal`,
whatever became of the command afterwards. Its `shell-code` is 124.

`usage` holds a member for each figure the launch read. [Resource
usage](process-model.md#resource-usage) says which processes each figure
covers.

| Member | Value |
| --- | --- |
| `user-time-us`, `system-time-us` | Processor time in user mode and in the kernel, in microseconds |
| `peak-rss-bytes` | The largest resident set of any one process |
| `cgroup-user-time-us`, `cgroup-system-time-us` | The same processor times for the whole tree, read from its cgroup |
| `cgroup-peak-memory-bytes` | The cgroup's peak memory |
| `cgroup-peak-processes` | The most processes the cgroup held at once |
| `cgroup-oom-kills` | How many processes the cgroup's memory limit killed |
| `cgroup-refused-processes` | How many forks the cgroup's process limit refused |

### `failed`

| Member | Value |
| --- | --- |
| `error` | What failed |
| `step` | The setup step that failed, where the failure names one |
| `errno` | The errno beneath the failure, where there is one |
| `shell-code` | The exit status of `fcage` |
| `text` | The line standard error carries |

An `error` that is the library's is its [`Error`] variant in kebab case, as
`setup` names `Error::Setup`. The others are `fcage`'s own:

- `usage` is a command line that `fcage` refuses.
- `relay` is a relay of the command's streams or of its terminal that failed.
- `reader-gone` is a reader of what the run writes that went away.
- `netstack` and `provision` are the network stack's and a provisioner's own
  failures.
- `fcage` is any other failure of `fcage`'s own.

On the stream of [`fcage --exec`](#fcage---exec), an exec that the session
refuses is named by the refusal's [code](#errors), such as `ending` or
`stream-refused`.

A `step` is the [`SetupStep`] variant in kebab case, as `mount-overlay` names
`SetupStep::MountOverlay`. An `errno` is the kernel's name for it, as `EACCES`
is, or its number in decimal where the kernel names none. A name the library
adds after a release of `fcage` reads `other` in that release, and the event's
`text` still says what it is.

A command that does not exist fails at the step that executes it:

```json
{"event":"hello","protocol":1,"fcage":"0.8.1"}
{"event":"failed","error":"setup","step":"exec","errno":"ENOENT","shell-code":127,"text":"fcage: sandbox setup failed while executing the command (\"/nonexistent\"): No such file or directory (os error 2)"}
```

### What the stream's integrity rests on

The stream says what the command did, so it is only as good as the command's
distance from it. The descriptor `fcage` writes through reaches no command.
`fcage` closes it on the way to the command, and the command cannot open it
through `fcage`'s own `/proc` entry.

The file is another matter. A sandbox's command reaches a path only where a
mount exposes it, so keep the stream's file out of every bind the launch
makes. A command under `--restrict` runs on the host's own tree, and only the
Landlock grants decide what it writes there. A pipe has no path, which is one
more reason for a program to pass one.

## JSON profiles and listings

`--profile` and `--restricted-profile` read a profile in JSON as well as in
TOML, in the same schema. [Profiles at the command
line](profiles.md#profiles-at-the-command-line) gives the rule that tells the
two apart, and what a JSON profile refuses. A program passes a profile through
a descriptor, as the shell does here, with no file to write and remove:

```sh
fcage --profile /dev/fd/3 --events /dev/fd/4 -- make test \
    3<profile.json 4>events.jsonl
```

A profile is the specification of the sandbox. What a launch adds around the
sandbox stays a flag: attaching the network stack, a forward, a timeout,
provisioning. A profile's paths are text in either format, so a path that is
not UTF-8 is given by a flag.

Five listings print one JSON document with `--json`, on a line of its own, on
standard output:

| Listing | Its document |
| --- | --- |
| `--host-report` | What the host offers a sandbox. The keys are the TOML document's, which [How a blocked host surfaces](host-requirements.md#how-a-blocked-host-surfaces) describes |
| `--print-resolved` | The inputs a launch resolves to, without starting it. The keys are the TOML document's, which [Recording what a build ran under](embedding.md#recording-what-a-build-ran-under) describes |
| `--print-profile` | `{"profile": {...}, "origins": {...}}`: the profile the `--profile` files compose, and in the same shape the file each setting came from. [Seeing the result](profiles.md#seeing-the-result) describes it |
| `--changes` | `{"changes": [...]}`, an entry for each change a run wrote through an overlay |
| `--apply-changes` | `{"applied": [...], "skipped": [...], "refused": [...]}`: the paths written and those passed over, or each change that refused the apply |

A listing follows the stream's rules for unknown members and for byte strings.
It carries no `protocol` member, since it versions with the rest of what
`fcage` prints. `--print-resolved` keys its environment by each variable's
name, so a name that is not UTF-8 is a failure there. Without `--json` it
prints TOML, which holds no byte string, and fails on any path or value that
is not UTF-8.

An entry of `changes` has these members. [What a change set
lists](provisioning.md#what-a-change-set-lists) says what each kind means.

| Member | Value |
| --- | --- |
| `kind` | `added`, `modified`, `removed` or `replaced` |
| `path` | Where the change is, relative to the top of the overlay, as a byte string |
| `before` | What the lowers held at the path: `file`, `directory`, `link` or `other` |
| `now` | What the run left at the path, in the same words |
| `size` | The size of the file the run left, holes included |
| `differs` | What a modified entry differs in: any of `content`, `mode`, `owner` and `attributes` |
| `readable` | Whether everything the change rests on was readable |

`--apply-changes` prints its document whether the apply ran or was refused. A
refused apply still exits 125 and says so on standard error, and its `applied`
and `skipped` lists are empty. An entry of `refused` names the change's `path`
and a `reason`, the library's [`ApplyRefusalReason`] variant in kebab case. A
`protected` reason comes with `protected-path` or `protected-name`, and a
`link-leads-out` reason with `link-target`. Each entry carries its line of the
listing's text as `text`. [Applying a change
set](provisioning.md#applying-a-change-set) sets out each refusal.

## A session

A launch builds a sandbox for one command and takes it down afterwards. A
program that runs many commands in one place keeps a session instead:

```sh
fcage --serve "$XDG_RUNTIME_DIR/build.sock" --events /dev/fd/3 \
    --host-rootfs --bind ~/project ~/project 3>session.jsonl &
```

`--serve SOCKET` starts the sandbox that its other flags and its profile
describe, with [no command of its
own](process-model.md#a-sandbox-with-no-command-of-its-own). It attaches what a
launch attaches: the network stack, its publications, the forwards and the
cgroup. It then serves requests on a unix socket it creates at `SOCKET`. Each
`exec` request runs a [further command](process-model.md#further-commands) in
the sandbox, confined as the launch confines a command.

A session takes a launch's flags, less the ones that have nothing to state:

| Refused with `--serve` | Because |
| --- | --- |
| A command, `--terminal`, `--timeout`, `--stdin` | Each `exec` request states its own |
| `--share-pid` | An init of the sandbox's own holds a session's sandbox |
| `--restrict` | A restriction is no sandbox for a further command to join |
| `--print-resolved` | It prints a launch's inputs and starts nothing |

A profile is held to the same. One that sets `pid-namespace = false`, or
states a `command`, its `args` or a standard stream other than `inherit`, is
refused as a usage error.

### The server's events

The server writes what concerns the sandbox as a whole on its own stream, or
as lines on standard error where it has none. What concerns one `exec` goes to
that exec's connection.

After `hello`, the server writes `serving` once the sandbox is up. That is the
session's readiness. A client that connects earlier waits until then, and one
whose session never starts finds its connection closed. Its `socket` is the path as `--serve` named it, a byte string, and its `pid` is the
host's process id of the sandbox's init.

While it serves, the server writes the `network`, `published` and `dropped`
events a launch writes. It writes a `warning` for a connection it refuses.

`ended` is written once the sandbox has ended and the socket is removed. A
program that reads `ended` finds the path free. It is the last event, unless
`fcage` failed after it, as where it cannot write the file `--netstack-learn`
names. A `failed` then follows, and its `shell-code` is the exit status.

| Member | Value |
| --- | --- |
| `reason` | `stop`, `signal`, `closed` or `sandbox-ended` |
| `signal` | For `signal`, the signal the server received. For `sandbox-ended`, the one that ended the init, where one did |
| `code` | For `sandbox-ended`, the init's exit code, where it exited |
| `shell-code` | The exit status of `fcage`, unless a `failed` follows |
| `text` | The line standard error carries, for `sandbox-ended` alone |

### How a session ends

Four things end a session, and `ended` names which as its `reason`:

- A `stop` request ends it, as `stop`.
- `SIGINT`, `SIGTERM`, `SIGHUP` or `SIGQUIT` sent to the server ends it, as
  `signal`. A second one, while the session ends, kills the sandbox at once.
- The end of the input that `--serve-until-closed PATH` names ends it, as
  `closed`.
- The sandbox's own end ends it, as `sandbox-ended`. A kill from outside and a
  cgroup limit that ends the init are two ways there.

`--serve-until-closed` ties a session to the program that started it. The
program passes the read end of a pipe as `/dev/fd/N` and keeps the write end.
Once the program exits, however it exits, the pipe reaches its end and the
session ends with it.

The server acts on each of these between its other work. Two waits can hold it:

- A [`pause`](#pause-and-resume) lasts until the sandbox has stopped, five seconds
  at the most.
- Starting an exec lasts until the command is executing.

Without `--landlock-scope signal` a command of the sandbox can stop another
before its exec. The start then fails at the step `join-sandbox` with
`ETIMEDOUT` after ten seconds, and the server goes on. That is the longest a
command can hold the server up.

To end, the server takes no further connection and sends `SIGTERM` to every
process of the sandbox. A paused sandbox is resumed, to act on it. The server
kills what is left `--kill-after` seconds later, 10 by default. Each exec still
running is answered with its outcome. The server then exits 0, or as the init
did where the sandbox ended on its own.

### The socket

The caller names the socket's path, and `fcage` holds the path to four rules:

- The directory belongs to the user `fcage` runs as, and neither its group nor
  others can write it. `$XDG_RUNTIME_DIR` is such a directory.
- Nothing exists at the path, but for a socket that nothing listens on, which
  an `fcage` that was killed leaves behind. `fcage` replaces such a socket. It
  refuses a live one, and anything else.
- The socket's mode is 0600 from the moment it exists.
- `fcage` removes the socket once the session is done.

`fcage` checks the path before it provisions or starts anything, so a path it
refuses costs nothing. The refusal is a failure with exit code 125. It creates
the socket once the root filesystem is there. A run that a signal ends while it
provisions therefore leaves no socket behind.

`fcage` binds through a descriptor of the directory. A path longer than the
108 bytes a unix socket's address holds therefore works. A client reaches such
a path the same way, as `/proc/self/fd/N/NAME` through a descriptor of the
directory. A relative path from inside the directory reaches it too.

### Who can use a session

A sandbox's processes run as the caller's own uid and gid, as the kernel
reports them to a socket. Neither a credential check nor the socket's mode
therefore tells a sandboxed command from the caller's own program. Two
defenses keep a sandboxed command out of a session, and each is enough alone:

- **Placement.** A sandbox's command reaches a path only where a mount exposes
  it. [The host's own root](how-the-sandbox-is-built.md#the-hosts-own-root)
  hides `/run`, and `$XDG_RUNTIME_DIR` with it, and a provisioned root holds no
  such path. Under the host's root, [Landlock's unix-socket
  restriction](hardening.md#landlock-and-unix-sockets) also refuses a
  connection to a socket the command did not create, where the kernel enforces
  it.
- **The peer's user namespace.** The server asks the kernel which user
  namespace each connection's peer runs in. It refuses a peer in any namespace
  but its own before it reads anything the peer sent. Every sandbox's command
  runs in a user namespace of the sandbox's, so that refuses this sandbox's
  commands and every other sandbox's.

A refused peer is sent one error, `peer-refused`, and the connection closes.
The server also refuses a peer it cannot place, such as one whose process it
cannot see.

The kernel names the peer most exactly from Linux 6.11. It gives the server a
descriptor that names the peer's process for as long as the server holds it.
From Linux 6.5 the server reads the namespace by the process's pid, and counts
the answer only where that process still runs afterwards.

Before Linux 6.5 a window remains between the connection and the check. Using
it takes a process that reached the socket, handed its connection to another
process, and exited. A process of the server's own namespace must then take
its pid before the check.

The session defends against a sandbox's commands and against other users. It
does not defend against the rest:

- Any process of the same user, outside a sandbox, can use the session. The
  directory's owner is the session's whole access list.
- Root reaches any socket, whatever its directory's mode.
- A sandboxed command that got past both defenses gets the session's methods.
  It runs further commands in the same sandbox, each confined as the launch
  confines one, and it stops the session. It reaches nothing outside the
  sandbox.
- A client passes its streams to whatever listens at the path it names.
  `fcage --exec` asks who that is first, and a client of your own relies on
  the directory.

Bind neither the socket nor its directory into a sandbox.

### The protocol

A connection carries messages both ways, each one JSON object on a line of its
own, as the event stream writes them:

- A request, from the client: `{"id": 1, "method": "exec", "params": {...}}`
- A response, from the server, one for each request: `{"id": 1, "result":
  {...}}` or `{"id": 1, "error": {...}}`
- An event of an exec's, from the server, with an `exec` member naming the
  request that started it

The shapes are JSON-RPC's without its `jsonrpc` member. The server reads a
request strictly, and refuses a member it does not know, in the request or in
its `params`. An `id` is a number, or a string of at most 256 bytes. An error
has a `code`, a `text`, and the members its code names.

**Descriptors travel with a message's first byte.** An `exec` request that
passes streams attaches them, as `SCM_RIGHTS`, to the `sendmsg` that sends its
first byte. The server reads the first byte of each message alone, so the
descriptors it takes are that message's. A descriptor that arrives anywhere
else in a message is a protocol error, which closes the connection.

The server sends a descriptor in one place only. The `started` event of [an
exec on a terminal](#an-exec-on-a-terminal) carries the terminal on its first
byte.

### `hello`

`hello` takes no `params` and answers `{"protocol": 1, "fcage": "0.8.1"}`, the
members of a stream's `hello` event. A client calls it to learn what the
server speaks, and need not.

### `exec`

`exec` runs a further command and answers once the command has ended.

| Member of `params` | Value | Where left out |
| --- | --- | --- |
| `command` | A byte string: an absolute path, or with path lookup a bare name | Required |
| `args` | A list of byte strings, the arguments after the command | None |
| `env` | A list of `[name, value]` pairs of byte strings, set in order over the launch's environment | None |
| `cwd` | A byte string, the working directory | The launch's |
| `path-lookup` | A boolean: whether a bare command name is looked up on `PATH` | The session's |
| `stdin`, `stdout`, `stderr` | `"passed"` or `"null"` | `"null"` |
| `terminal` | An object, for [an exec on a terminal](#an-exec-on-a-terminal) | No terminal |
| `timeout` | Seconds until the command is asked to end, as `--timeout` counts them | No timeout |
| `kill-after` | Seconds from that request to end until the command is killed | The session's `--kill-after` |

The request passes one descriptor for each stream it names `"passed"`, in the
order of standard input, standard output and standard error. The command gets
each descriptor as it is, with nothing between the command and the client. The
server therefore takes what a launch hands over: a pipe, a socket or a
character device. It refuses a file with `stream-refused`, for the reason [A
stream that is a file](streaming.md#a-stream-that-is-a-file) gives. A client
relays a file through a pipe of its own, as `fcage --exec` does.

The server answers in three parts:

1. A `started` event, whose `pid` is the host's process id of the command.
2. Each `seccomp` event as the filter reports a refusal, where the session's
   sandbox reports them. A `dropped` event follows where reports were dropped.
   A `warning` event follows where the command left a process running under
   the filter, whose later refusals are not written.
3. The response. Its `result` holds the members of an [`exited`](#exited)
   event, and a connection carries no `exited` event itself.

```json
{"event":"started","exec":1,"pid":222291}
{"id":1,"result":{"code":3,"core-dumped":false,"shell-code":3,"timed-out":false,"usage":{"peak-rss-bytes":7311360,"system-time-us":1455,"user-time-us":0}}}
```

A command that cannot start is answered with an error named as a
[`failed`](#failed) event names a failure. Its `code` is the failure's `error`,
and it carries `step`, `errno` and `shell-code` where the failure has them. A
command that does not exist is `setup`, at the step `exec`, with `ENOENT` and a
`shell-code` of 127.

A connection runs one exec at a time, and refuses a second as `busy`. Several
commands at once take a connection each.

**A connection's end ends its exec.** Once the client closes its socket, the
server sends the command `SIGTERM` and kills it `kill-after` seconds later. A
program that exits or crashes therefore leaves no command behind. A client
that only shuts down its sending side is still answered.

At a connection's end, and at the end of an exec's `timeout`, the kill reaches
what the command started only with a session cgroup. Under
`--cgroup-parent` each exec runs in a cgroup of its own beneath the sandbox's,
and the kill ends everything in it. Without a cgroup it ends the
command alone, and a process the command left running runs on until the sandbox
ends. A launch's `--timeout` ends its PID namespace, but an exec has none of
its own.

### An exec on a terminal

A `terminal` member runs the command on a pseudoterminal of its own, allocated
in the sandbox as [a first command's](terminal.md#where-the-terminal-comes-from)
is. The member states the window's size, `{"rows": 50, "cols": 132}`. A
dimension left out, or zero, is the default of 24 rows and 80 columns. The size
is part of the request because a command reads its window's size as it starts.

The terminal is the command's three streams, so the request passes none. The
server sends the terminal's primary to the client on the first byte of the
`started` event, and keeps no copy of it. The client reads that byte with
`recvmsg` and room for one descriptor.

From there the terminal is the client's. The client relays its own terminal to
the primary and resizes the primary itself. Closing the primary hangs the
terminal up, which sends the command `SIGHUP`. [A command another process
holds](terminal.md#a-command-another-process-holds) shows the relay for a
client written against the library.

### `signal`

`signal` delivers a signal to the exec the connection is running. Its `params`
are `{"exec": 1, "signal": 15}`: the `id` of the request that started the
exec, and the signal by number, as an `exited` event writes one. The server
answers `{}` once the signal is sent.

An exec that has ended is no longer the connection's, and a signal for it is
refused as `no-such-exec`. A client whose signal crossed the exec's end reads
that refusal and then the exec's response. A number the kernel names no signal
for is refused as `invalid-params`, and so is a real-time signal.

### `pause` and `resume`

`pause` stops every process of the sandbox, [as the library
does](process-model.md#pausing-a-sandbox), and answers `{}` once they have
stopped. `resume` lets them run on, and answers `{}`. Neither takes `params`, and
each answers alike where there is nothing to change. The session needs
`--cgroup-parent`. Without it both are refused as `no-cgroup`.

The pause is the session's, not the connection's. It lasts when the client that
asked for it goes, and any client can lift it. Meanwhile:

- An `exec` is refused as `sandbox-paused`.
- A running exec's `timeout` counts on. Its `SIGTERM` waits for the resume, and the
  kill after `kill-after` does not. A connection's end acts the same way.
- The end of the session resumes the sandbox.
- A server that is killed leaves the sandbox paused, since the init that would end it
  is paused too. Writing `0` to the `cgroup.freeze` of the sandbox's
  `fcage-<unique>` cgroup beneath the parent then ends it.

A sandbox that has not stopped within five seconds runs on, and the `pause` is
refused as `pause` with an `errno` of `ETIMEDOUT`.

### `stop`

`stop` takes no `params` and [ends the session](#how-a-session-ends). The
server answers `{}` once the sandbox has ended, and then closes the
connection.

### Errors

| Code | The request was refused because |
| --- | --- |
| `parse` | The message is not JSON |
| `invalid-request` | The message is not a request: it is no object, has no usable `id` or `method`, or has a member a request does not have |
| `invalid-params` | The `params` do not fit the method |
| `method-not-found` | The server has no such method |
| `busy` | The connection is already running an exec, or already has a `stop` waiting |
| `ending` | The session is ending, and starts no further exec |
| `sandbox-ended` | The sandbox has ended |
| `sandbox-paused` | The sandbox is paused, and starts no further exec |
| `no-cgroup` | The session has no cgroup to pause its sandbox through |
| `stream-refused` | A passed descriptor is a kind the command is not handed. `stream` names which |
| `no-such-exec` | The connection runs no exec that the named request started |
| `protocol` | The message broke the framing. The connection closes |
| `peer-refused` | The client runs outside the server's user namespace, or the server cannot tell. The connection closes |
| `too-many-connections` | The session already serves as many connections as it takes. The connection closes |
| An `error` of a [`failed`](#failed) event | The exec did not start, its outcome was lost, or the sandbox could not be paused or resumed |

An error the server cannot tie to a request has an `id` of `null`. That is
every `parse`, `protocol`, `peer-refused` and `too-many-connections` error, and
an `invalid-request` error whose request had no usable `id`.

### Bounds

A client is bounded in what it makes a session hold:

- A session serves at most 69 connections at once, and so runs at most 69
  commands at once.
- Each connection holds up to eleven of `fcage`'s descriptors while its
  command runs. Every descriptor `fcage` holds counts against the soft
  `RLIMIT_NOFILE` it was started with, usually 1024. A forward holds up to 257
  at its bound, and the network stack one for each flow it carries. A session
  that also forwards or carries flows can therefore meet the limit before it
  serves 69 connections.
- At the limit, a connection the session cannot take waits in the socket's
  queue, and the first such failure is reported on standard error. An exec it
  cannot start fails. `fcage` leaves the limit as it found it, since every
  command in the sandbox inherits it. For a busy session, raise the soft limit
  in the shell that starts it, as `ulimit -Sn "$(ulimit -Hn)"` does.
- A message is at most 8 MiB long, and carries at most three descriptors.
- The server never waits on a client that does not read. Past what the
  connection's socket takes, it holds 256 messages or 1 MiB for the client. A
  message beyond either closes the connection, which ends its exec.
- An exec's `seccomp` events are the one thing a connection drops. It holds 64
  unread, and a `dropped` event counts the rest.
- A client that broke the protocol has 2 seconds to read the error that says
  so.

### What an exec costs

An exec joins a sandbox that already stands, so it costs about a third of a
launch:

| What runs `/bin/true` | Median |
| --- | --- |
| An `exec` request, from a program already running | 1.1 ms |
| `fcage --exec` | 1.8 ms |
| A launch, `fcage --host-rootfs` | 3.0 ms |

The figures are medians of 300 runs of a release build on a 16-core x86_64
host, with every stream on `/dev/null`. Passing three descriptors adds nothing
measurable to a request.

## Answering a run's requests

A run with `--netstack-ask SOCKET` [asks before its network stack refuses a
destination](asking-before-a-refusal.md) that no rule matches. A program answers
over the socket. [`fcage --approve`](asking-before-a-refusal.md#at-a-terminal) is
the client for a person.

`SOCKET` is held to [the rules of a session's socket](#the-socket), and its clients
to [the same check](#who-can-use-a-session). A session that asks has two sockets,
and `fcage` refuses one path for both. A program that answers for a sandbox then
need not be one that runs commands in it.

`--netstack-ask` needs `--netstack`. It is refused beside `--print-resolved`, which
starts nothing, and beside `--netstack-learn`, whose run is held to no allow rule.
`--netstack-ask-timeout SECONDS` changes how long a request waits, which is 120
seconds.

The socket takes clients from before the command starts until the run ends, and a
client connects at any time between. The messages are [a session's](#the-protocol),
with one addition. The server sends its clients a request too, and they respond to
it as it responds to them:

```json
{"id":1,"method":"watch"}
{"id":1,"result":{}}
{"id":"ask-1","method":"allow-destination","params":{"expires-in":120,"name":"example.com","rule":"example.com","text":"fcage: ask-1: the sandbox asks for example.com; allowing it adds the rule example.com"}}
{"id":"ask-1","result":{"allow":true}}
{"event":"answered","id":"ask-1","rule":"example.com","outcome":"allowed","pid":41877,"text":"fcage: ask-1: example.com is allowed by process 41877"}
```

A client sends the first and the fourth of these. It has two methods, neither of
which takes `params`:

- `hello` answers as [a session's](#hello) does.
- `watch` answers `{}`. From then on the client is sent each request, beginning
  with those still in their time.

### The request

The `params` of an `allow-destination` request say what the sandbox attempted:

| Member | Value |
| --- | --- |
| `rule` | The rule an answer allows or refuses, as a rule is written |
| `name` | The name to be resolved. For a flow, the name its destination was resolved from, where there is one |
| `transport` | `tcp` or `udp`, for a flow |
| `destination` | The destination's address and port, for a flow |
| `local` | Whether a flow's destination is a [local address](asking-before-a-refusal.md#what-is-asked-about). A name has not been resolved, so its request leaves this out |
| `expires-in` | The whole seconds left to answer in |
| `text` | The line standard error carries |

A client ignores the members it does not know, as in an event.

### The answer

A client answers with the request's `id` and `{"allow": true}` or `{"allow":
false}`. It allows or refuses the request's `rule` for the rest of the run, and [no
other](asking-before-a-refusal.md#who-can-answer).

The first answer counts. Every client that watches is then sent the `answered`
event, the one that answered included. The stack has the answer before anyone is
told of it, so an attempt made on that news is decided by it.

Where nobody answers in time, the event's `outcome` is `unanswered`. The request
can still be answered, for the sandbox's next attempt. That holds until the sandbox
asks for the same rule again, which is a new request, or until 32 others have run
out. A client that connects later is not sent such a request.

### What is refused

An answer the server refuses leaves the request open. The error comes under the
`id` that was answered, with one of these codes or one of [a session's](#errors):

| Code | The message was refused because |
| --- | --- |
| `invalid-result` | The result is not `{"allow": true}` or `{"allow": false}`. One that states a `rule` or any other member is refused, and so is a response with an `error` |
| `no-such-request` | No request of that `id` can be answered. Another client has usually answered it first |
| `invalid-request` | The client answered before it sent `watch`, or the message has a member that a response does not have |
| `busy` | The client watches already |

The socket serves at most 16 clients at once. A message and what the server holds
for a client that does not read have [a session's bounds](#bounds).

### An answering program in Python

This program allows the names in one domain and refuses the rest:

```python
"""Answers an fcage --netstack-ask run: allows the names in one domain."""

import json
import socket
import sys


def allows(asked, domain):
    """Whether the sandbox may have what it asked for, a request's params."""
    if "destination" in asked:
        return False
    return asked["name"] == domain or asked["name"].endswith("." + domain)


def answer(path, domain):
    """Answers each request of the run at path until the run ends."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as run:
        run.connect(path)
        run.sendall(b'{"id": 1, "method": "watch"}\n')
        for received in run.makefile("rb"):
            message = json.loads(received)
            if message.get("method") == "allow-destination":
                result = {"allow": allows(message["params"], domain)}
                response = json.dumps({"id": message["id"], "result": result})
                run.sendall(response.encode() + b"\n")
            elif "error" in message:
                print(message["error"]["text"], file=sys.stderr)
            elif "text" in message:
                print(message["text"])


if __name__ == "__main__":
    answer(sys.argv[1], sys.argv[2])
```

```sh
python3 answer.py "$XDG_RUNTIME_DIR/ask.sock" example.com
```

It refuses every request about a flow. A connection to an allowed name goes without
a request, so such a request is about a bare address, a local one, or a datagram.

`fcage`'s own test suite runs this listing as printed too.

## A client in Python

This client runs one command in a session on its own standard streams, and
exits as the command did:

```python
"""Runs one command in the sandbox an fcage --serve session holds."""

import base64
import json
import os
import socket
import sys


def spell(argument):
    """A command-line argument, as the protocol spells a byte string."""
    raw = os.fsencode(argument)
    try:
        return raw.decode()
    except UnicodeDecodeError:
        return {"base64": base64.b64encode(raw).decode()}


def run(path, command, args, streams=(0, 1, 2)):
    """Runs command in the session at path, with streams as its three streams.

    Writes what the session reports of the command on standard error, and
    returns the response to the exec request.
    """
    params = {"command": spell(command), "args": [spell(arg) for arg in args]}
    params.update(stdin="passed", stdout="passed", stderr="passed")
    line = json.dumps({"id": 1, "method": "exec", "params": params}).encode() + b"\n"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as session:
        session.connect(path)
        # The three streams travel with the first byte of the request.
        socket.send_fds(session, [line[:1]], list(streams))
        session.sendall(line[1:])
        for received in session.makefile("rb"):
            message = json.loads(received)
            if "event" not in message:
                return message
            if "text" in message:
                print(message["text"], file=sys.stderr)
    raise ConnectionError("the session closed the connection before it answered")


if __name__ == "__main__":
    response = run(sys.argv[1], sys.argv[2], sys.argv[3:])
    if "error" in response:
        error = response["error"]
        print(f"{error['code']}: {error['text']}", file=sys.stderr)
        sys.exit(error.get("shell-code", 125))
    sys.exit(response["result"]["shell-code"])
```

```sh
python3 client.py "$XDG_RUNTIME_DIR/build.sock" /bin/sh -c 'echo hello; exit 3'
```

The client needs Python 3.9, whose `socket.send_fds` attaches the descriptors.
`fcage`'s own test suite runs the listing as this chapter prints it, against a
session, so it stays true to the protocol.

`run` returns the whole response. A program collects what a command writes by
passing pipes of its own in `streams`. The command writes straight into those
pipes, and blocks once one is full. The program therefore reads them on
another thread while `run` waits for the response.

The client leaves three things to its caller that `fcage --exec` does itself:

- It passes its streams as they are. The session refuses one that is a file,
  as `python3 client.py ... > log` makes standard output.
- It forwards no signal. A `^C` ends the client, the connection closes, and
  the session ends the command.
- It does not ask who listens at the path.

## `fcage --exec`

`fcage --exec SOCKET` is the session's client at a shell prompt, and the
client for a program that cannot pass a descriptor over a socket. Such a
program runs it as a child process, with pipes for its streams:

```sh
fcage --exec "$XDG_RUNTIME_DIR/build.sock" --chdir ~/project -- cargo test
```

It sends one `exec` request with its own three streams and waits for the
answer. It differs from the client above in what it takes care of:

- It relays a stream that is a file through a pipe, as a launch does.
- It forwards `SIGINT`, `SIGTERM`, `SIGHUP` and `SIGQUIT` to the command, as
  `signal` requests, each time one arrives.
- It passes its streams only to a server that its own user runs, in its own
  user namespace.
- It writes what a launch writes. With `--events`, that is `hello`, the exec's
  events, and then `exited` or `failed`. Without, it is each event's line on
  standard error.

It takes the flags of a launch that state a command: `--chdir`, `--setenv`,
`--path-lookup` and `--no-path-lookup`, `--stdin`, `--terminal`, `--timeout`
and `--kill-after`. `--kill-after` without `--timeout` is the grace the
session gives the command where the client goes first. The timeout and the
client's end reach the processes the command started only where the session
has a cgroup, as [an `exec`](#exec) says.

The client takes no signal for itself. A command that ignores all four
signals runs on, and a `^Z` does not stop the client. Ending the client with
`SIGKILL` closes its connection, which ends the command as [the end of any
connection](#exec) does.

| Exit status | Meaning |
| --- | --- |
| The command's own, or 128 plus a signal's number | The command ran and ended |
| 124 | `--timeout` expired |
| 125 | The session refused the exec, or the client failed: no session serves at the path, the server is not one it passes streams to, or the connection ended before the answer |
| 126, 127 | The command exists and was not executable, or does not exist |
| 141 | A reader of the client's own output went away, which also ends the command |

With `--terminal`, the client asks for [an exec on a
terminal](#an-exec-on-a-terminal) at the size of its own, and relays its
terminal to the command's. A typed `^C` is then a byte of the command's
terminal, and a signal reaches the client only from outside. The client forwards
the first, and a second kills the command, as a launch with `--terminal` does. A
shell in the session is interactive:

```sh
fcage --exec "$XDG_RUNTIME_DIR/build.sock" --terminal -- /bin/sh
```

[`FlowRefusal`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.FlowRefusal.html
[`Error`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.Error.html
[`SetupStep`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.SetupStep.html
[`ApplyRefusalReason`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/enum.ApplyRefusalReason.html
