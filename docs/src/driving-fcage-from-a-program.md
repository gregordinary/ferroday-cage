# Driving fcage from a program

You can run `fcage` from a program as well as from a shell. A program in any
language can then use sandboxes without linking the library. Four parts of
`fcage` are made for this:

- [Events](#the-event-stream): everything that `fcage` itself reports, as JSON,
  separate from the command's output
- [Profiles and listings in JSON](#json-profiles-and-listings)
- [Sessions](#a-session): one sandbox that stays open and runs many commands,
  which you ask for over a unix socket
- [Requests](#answering-a-runs-requests): before a run refuses a destination, it
  can ask your program over a unix socket

To make sure that `fcage` doesn't outlive your program, see [Ending fcage with
your program](#ending-fcage-with-your-program).

The events look the same in all of them. For the session's protocol, there's a
complete [client in Python](#a-client-in-python) in this chapter. At a shell
prompt, the client is [`fcage --exec`](#fcage---exec).

## The event stream

With `--events PATH`, `fcage` writes everything it reports to `PATH`, as events.
Standard error then has only the command's own output:

```sh
fcage --events /dev/fd/3 --rootfs ./root -- make test 3>events.jsonl
```

`fcage` opens `PATH` by name, for appending, and creates the file if it doesn't
exist. To use a pipe that your program reads, pass it as `/dev/fd/N`. `fcage`
doesn't wait for a reader, so opening a pipe that nobody has open for reading
fails with `ENXIO`. A socket fails in the same way, because it can't be opened
by name.

If `fcage` can't open the stream, it exits with 125 and says so on standard
error. If it can't write to the stream later, for example because the disk is
full, it says so once on standard error. The run continues, and its exit status
doesn't change.

These rules apply to every stream, from a launch, a session's server or
`fcage --exec`:

- Each event is one JSON object on its own line, in UTF-8.
- The `event` member says what kind of event it is.
- The first event is `hello`. Its `protocol` is the version of this format,
  which is 1. Its `fcage` is the version of `fcage` that writes the stream.
- Ignore any member or kind that you don't know. New ones can appear within one
  protocol version, and none are removed. If something has to change in a way
  that would break your program, it gets a new name.
- Many events have a `text`. It's the line that `fcage` would print on standard
  error if there were no stream. You can show it even for a kind of event that
  you don't know. Only `published` can have such a line without a `text`.
- The only control character in a `text` is the line break. Any other one, such
  as in a package's name, is written as an escape. Every line after the first is
  indented, so a line that starts with `fcage: ` really comes from `fcage`.
- The last event of a launch is `exited` or `failed`. For a session, it's
  `ended` or `failed`. Its `shell-code` is the exit status of `fcage`.

Sometimes a `failed` comes after an `exited`. The command ended normally, and
then `fcage` failed, for example because it lost some of the output. A run that
only provisions writes neither event, unless it fails. Its last event is then
`failed`.

`fcage` first reads its command line, and then opens the stream. If it finds a
mistake while it reads the command line, there's no stream yet. You then get an
error on standard error and exit code 2. If it finds a mistake later, you get a
`failed` event with the `error` `usage`.

This is a launch whose seccomp filter refuses a system call:

```json
{"event":"hello","protocol":1,"fcage":"0.9.0"}
{"event":"started","pid":220894}
{"event":"seccomp","report":"denied","syscall":"unshare","number":272,"audit-arch":"0xc000003e","thread":220895,"command":"unshare","arguments":["0x10000000","0x7ffe77868e70","0x0","0x8","0x7ffe77869060","0x0"],"errno":"EPERM","text":"fcage: the seccomp filter denied unshare to thread 220895 (unshare): EPERM"}
{"event":"exited","code":1,"core-dumped":false,"timed-out":false,"shell-code":1,"usage":{"user-time-us":0,"system-time-us":1623,"peak-rss-bytes":6840320}}
```

### Reading the stream

Read the stream for as long as `fcage` runs. If you stop, and the pipe fills up,
`fcage` waits for you before it writes the next event. Whatever comes after that
event waits too, such as starting the command, or the exit of `fcage`.
`--timeout` doesn't end the wait, because it only limits the command.

The reports that can come at any time during a run go through a queue, so the
sandbox's traffic doesn't wait for you. These are the `network`, `asked` and
`answered` events, and a `warning` about a forward or a session's connection. If
the queue is full, they're [dropped and counted](#kinds). The `seccomp` events
come from a queue too, so the command never waits for you to read one.

When the command has ended, `fcage` writes what's left in the queues, and then
the last events. It waits for you to read all of that.

### Byte strings

On Linux, a path, an argument, an environment value and a command's output are
all just bytes, and don't have to be text. If the bytes are valid UTF-8, `fcage`
writes a normal JSON string. If they aren't, it writes an object,
`{"base64": "..."}`, with the standard base64 alphabet of RFC 4648 and padding.
You can get the exact bytes back from either one.

In a request to a session, you can use either form too. The base64 must look
exactly as `fcage` would write it. That means whole groups of four characters,
padding, and zeros in the unused bits of the last group.

### Kinds

| Kind | When it's written | Members |
| --- | --- | --- |
| `hello` | First, on every stream | `protocol`, `fcage` |
| `started` | When the command has been released | `pid` |
| `published` | For each port that the network stack publishes, once it's bound | `guest-port`, `address` |
| [`network`](#network) | For each report from the network stack that the run writes | See its section |
| [`seccomp`](#seccomp) | For each report from the seccomp filter | See its section |
| `dropped` | When reports were dropped | `source`, `count`, `text` |
| `provision` | For each step of provisioning | `report`, with `text`, or with `stream` and `output` |
| `warning` | For any other line from `fcage` that isn't a report or a result | `text` |
| [`exited`](#exited) | When the command has ended, or its timeout has run out | See its section |
| [`failed`](#failed) | For a failure that decides the exit status of `fcage` | See its section |
| [`serving`](#the-servers-events) | When a session's server is listening | `socket`, `pid`, `text` |
| [`ended`](#the-servers-events) | When a session has ended, by its server | `reason`, `signal`, `code`, `shell-code`, `text` |
| [`asking`](#asking-asked-answered-and-granted) | When the `--netstack-ask` socket is ready for clients | `socket`, `text` |
| [`asked`](#asking-asked-answered-and-granted) | For each request about a destination | See its section |
| [`answered`](#asking-asked-answered-and-granted) | When a request is answered, or its time runs out | See its section |
| [`granted`](#asking-asked-answered-and-granted) | At the end of a run, if any answer allowed something | `rules`, `text` |

**`started`.** The `pid` is the process id on the host. If the sandbox has its
own PID namespace, this is the sandbox's init. Otherwise it's the command.

**`published`.** The `guest-port` is the port in the sandbox. The `address` is
the host's address and port that lead to it. The stream has one event for every
published port. Standard error only has a line for a port that the kernel chose.

**`dropped`.** `fcage` hands some events to a queue instead of waiting for you
to read them, as [Reading the stream](#reading-the-stream) explains. If a queue
is full, a new report is dropped and counted, and `count` says how many. The
`source` says which queue it was:

- `network`: the network stack's queue
- `seccomp`: the seccomp filter's queue
- `fcage`: the queue of the thread that writes the stream, or of a session's
  connection

**`provision`.** The `report` is one of these:

- `progress`: the `text` is a line about the run's progress.
- `output`: a command of the run wrote something. The `stream` is `stdout` or
  `stderr`, and `output` is the exact bytes. They don't have to end with a line
  break.

### `network`

What you get here depends on the flags:

- With destination rules, from flags or a profile, or with `--netstack-ask`, you
  get every refusal.
- With `--netstack-log`, you get every report.
- With `--netstack-report-servers`, which needs `--netstack-log`, you also get
  the server that each connection or UDP flow asks for.
- Every run with `--netstack` gets `flow-cut`. It means that the run ended before
  the other side of a connection took everything that the command sent, so some
  of it was lost.

[Reports](userspace-networking.md#reports) explains what the stack reports and
why. An event only has the members that its report has:

| Member | Value |
| --- | --- |
| `report` | `flow-admitted`, `flow-refused`, `flow-cut`, `question-relayed`, `question-refused`, `question-withheld`, `server-asked`, or `other` |
| `transport` | `tcp` or `udp`, for a flow |
| `guest` | The guest's address and port |
| `destination` | The destination's address and port, for a flow |
| `name` | The name that the destination of a flow was looked up from, or the name that a question asks about |
| `record-type` | The record type of a question, as its DNS number |
| `admission` | Why the stack allowed a flow or passed on a question: `default`, `allowed`, `granted` or `host-loopback` |
| `refusal` | Why the stack refused a flow or a question |
| `rule` | The destination rule that decided, as you would write it. For the admission `granted` and the refusals `declined` and `server-name-declined`, it's a rule that was allowed or refused during the run |
| `cloud` | The cloud whose instance services use a refused address |
| `server-name` | The server that a flow asks for, or was refused for |
| `server-resolved` | Whether that server is at the flow's address: a name that the stack looked up to it, or the address itself |
| `reason` | Why the server that a flow asks for couldn't be read |
| `text` | The line for standard error |

A `refusal` is the name of the library's [`FlowRefusal`] variant in kebab case.
For example, `not-allowed` is `FlowRefusal::NotAllowed`:

```json
{"event":"network","report":"question-refused","guest":"10.0.2.15:35209","name":"example.net","record-type":1,"refusal":"not-allowed","text":"fcage: the network stack refused the A question for example.net from 10.0.2.15:35209: no allow rule admits it"}
```

A run that [asks](#answering-a-runs-requests) has four more refusals:

- `declined`: an answer refused the destination.
- `server-name-declined`: the flow asks for a server whose name an answer
  refused.
- `unanswered`: no answer came in time.
- `too-many-asked`: too many other things were waiting for an answer.

### `asking`, `asked`, `answered` and `granted`

A run with `--netstack-ask` writes what it asks and what happened to each
request, even if no client is connected:

```json
{"event":"asking","socket":"/run/user/1000/ask.sock","text":"fcage: asking on /run/user/1000/ask.sock before a destination is refused"}
{"event":"started","pid":41904}
{"event":"asked","id":"ask-1","name":"example.com","rule":"example.com","expires-in":120,"text":"fcage: ask-1: the sandbox asks for example.com; allowing it adds the rule example.com"}
{"event":"answered","id":"ask-1","rule":"example.com","outcome":"allowed","pid":41877,"text":"fcage: ask-1: example.com is allowed by process 41877"}
{"event":"granted","rules":["example.com"],"text":"fcage: allowed while it ran, for a profile's [netstack] table to keep: allow = [\"example.com\"]"}
```

**`asking`** comes before `started`, or before a session's `serving`. Its
`socket` is the path as you gave it, as a byte string.

**`asked`** has the request's `id` and [the members that a client
gets](#the-request).

**`answered`** says what happened to it:

| Member | Value |
| --- | --- |
| `id` | The `id` from the `asked` event |
| `rule` | The rule it was about, as you would write it |
| `outcome` | `allowed`, `refused` or `unanswered` |
| `pid` | The host's process id of the client that answered, if its connection has one |
| `text` | The line for standard error |

The `pid` is the process that connected. If that process passed its connection
to another one, you still see the first. Treat it as information, and not as
proof.

If someone answers after the time has run out, you get two `answered` events:
`unanswered`, and then the real answer. A request that's still open when the run
ends is `unanswered`.

**`granted`** lists each allowed rule once, in the form that a profile's
`[netstack]` table uses. This event isn't written if nothing was allowed, or if
a signal kills `fcage`. A session that a signal ends still writes it.

### `seccomp`

If the launch [reports its seccomp
refusals](hardening.md#reporting-the-filters-refusals), you get one event for
each:

| Member | Value |
| --- | --- |
| `report` | `denied`, or `other` |
| `syscall` | The system call's name, if the library knows it |
| `number` | Its number, in the architecture that the call was made in |
| `audit-arch` | That architecture, as its audit value |
| `thread` | The host's id of the thread that made the call |
| `command` | The thread's command name, if it could be read |
| `arguments` | The call's six arguments |
| `errno` | The error that the call got |
| `text` | The line for standard error |

The arguments and the architecture are strings in hexadecimal. Most arguments
are addresses, and many JSON readers can't store numbers that large exactly.

### `exited`

| Member | Value |
| --- | --- |
| `code` | The command's exit code, if it exited |
| `signal` | The number of the signal that ended the command, if one did |
| `core-dumped` | Whether that signal left a core dump |
| `timed-out` | Whether `--timeout` ran out first |
| `shell-code` | The exit status of `fcage` |
| `usage` | What the command and its descendants used, if anything could be read |

If `timed-out` is true, the event has no `code` and no `signal`, however the
command ended afterwards. Its `shell-code` is 124.

`usage` has a member for each figure that could be read. [Resource
usage](process-model.md#resource-usage) says which processes each one covers.

| Member | Value |
| --- | --- |
| `user-time-us`, `system-time-us` | CPU time in user mode and in the kernel, in microseconds |
| `peak-rss-bytes` | The peak memory (resident set) of the largest single process |
| `cgroup-user-time-us`, `cgroup-system-time-us` | The same CPU times for all the processes together, from the cgroup |
| `cgroup-peak-memory-bytes` | The cgroup's peak memory |
| `cgroup-peak-processes` | The most processes in the cgroup at once |
| `cgroup-oom-kills` | How many processes the cgroup's memory limit killed |
| `cgroup-refused-processes` | How many new processes the cgroup's process limit refused |

### `failed`

| Member | Value |
| --- | --- |
| `error` | What failed |
| `step` | The setup step that failed, if the failure has one |
| `errno` | The error number behind the failure, if there is one |
| `shell-code` | The exit status of `fcage` |
| `usage` | What the command and its descendants used, with the members that [`exited`](#exited) has. Only if the command's outcome was lost and something could be read |
| `text` | The line for standard error |

If the error comes from the library, `error` is the name of its [`Error`]
variant in kebab case. For example, `setup` is `Error::Setup`. The others are
from `fcage` itself:

- `usage`: `fcage` refused the command line.
- `relay`: relaying the command's streams or its terminal failed.
- `reader-gone`: whoever was reading the run's output went away.
- `netstack`: the network stack failed.
- `provision`: a provisioner failed.
- `fcage`: any other failure in `fcage` itself.

With [`fcage --exec`](#fcage---exec), the session can refuse the command. The
`error` is then the [code](#errors) of that refusal, such as `ending` or
`stream-refused`.

`step` is the name of the [`SetupStep`] variant in kebab case. For example,
`mount-overlay` is `SetupStep::MountOverlay`. `errno` is the kernel's name for
the error, such as `EACCES`, or its number in decimal if it has no name. If the
library has a newer name that this version of `fcage` doesn't know, you get
`other`. The `text` still explains it.

The error `supervisor-lost` means that the sandbox's supervisor was killed
before it could report how the command ended. If the sandbox has a cgroup, `usage`
has the cgroup's figures. Check `cgroup-oom-kills` to see whether the memory
limit killed processes in the sandbox:

```json
{"event":"failed","error":"supervisor-lost","shell-code":125,"usage":{"cgroup-user-time-us":8123,"cgroup-system-time-us":41077,"cgroup-peak-memory-bytes":67108864,"cgroup-peak-processes":3,"cgroup-oom-kills":2,"cgroup-refused-processes":0},"text":"fcage: the sandbox supervisor exited without reporting the command's outcome"}
```

If the command doesn't exist, the step that runs it fails:

```json
{"event":"hello","protocol":1,"fcage":"0.9.0"}
{"event":"failed","error":"setup","step":"exec","errno":"ENOENT","shell-code":127,"text":"fcage: sandbox setup failed while executing the command (\"/nonexistent\"): No such file or directory (os error 2)"}
```

### What the stream's integrity rests on

The stream tells you what the command did, so the command must not be able to
write to it. It can't get at the descriptor that `fcage` writes to. `fcage`
closes that before the command starts, and the command can't open it through
`/proc` either.

The file itself is up to you. A command in a sandbox can only use paths that you
mount, so don't put the stream's file in any of the launch's binds. A command
under `--restrict` runs on the host's own files, and only the Landlock grants
decide where it can write. It's best to use a pipe, because a pipe has no path.

## JSON profiles and listings

`--profile` and `--restricted-profile` can read JSON as well as TOML, with the
same keys. [Profiles at the command
line](profiles.md#profiles-at-the-command-line) explains how `fcage` tells them
apart, and what it refuses in a JSON profile. Your program can pass a profile
through a descriptor, so it doesn't need to write a file:

```sh
fcage --profile /dev/fd/3 --events /dev/fd/4 -- make test \
    3<profile.json 4>events.jsonl
```

A profile describes the sandbox. Everything else about a launch needs a flag,
such as attaching the network stack, a forward, a timeout or provisioning. In
both formats, a profile's paths are text. If a path isn't valid UTF-8, use a
flag for it.

Six listings can print JSON. Add `--json` to get one document on one line of
standard output:

| Listing | Its document |
| --- | --- |
| `--host-report` | What the host can do for a sandbox. It has the same keys as the TOML version. See [Checking a host](host-requirements.md#checking-a-host). |
| `--print-resolved` | The final inputs of a launch, without starting it. It has the same keys as the TOML version. See [Recording what a build ran under](embedding.md#recording-what-a-build-ran-under). |
| `--print-profile` | `{"profile": {...}, "origins": {...}}`: the profile that the `--profile` files make together, and the file that each setting came from, in the same shape. See [Seeing the result](profiles.md#seeing-the-result). |
| `--explain` | `{"explanations": [...]}`: what a launch would decide about each thing asked, in the order asked. See [Explaining a decision](explaining-a-decision.md#as-json). |
| `--changes` | `{"changes": [...]}`, with an entry for each change that a run wrote through an overlay |
| `--apply-changes` | `{"applied": [...], "skipped": [...], "refused": [...]}`: the paths that were written, the named pipes, sockets and devices that were left out, or each change that made the apply fail |

As in the event stream, ignore members that you don't know, and expect [byte
strings](#byte-strings). The listings have no `protocol` member. Their format
belongs to the version of `fcage`, like everything else that it prints.

`--print-resolved` uses the names of environment variables as keys, so it fails
if a name isn't valid UTF-8. Without `--json`, it prints TOML, which has no byte
strings. It then also fails on a path or a value that isn't valid UTF-8.

An entry of `changes` has these members. [What a change set
lists](provisioning.md#what-a-change-set-lists) explains each kind.

| Member | Value |
| --- | --- |
| `kind` | `added`, `modified`, `removed` or `replaced` |
| `path` | Where the change is, from the top of the overlay, as a byte string |
| `before` | What was there before, in the overlay's lower layers: `file`, `directory`, `link` or `other` |
| `now` | What the run left there, in the same words |
| `size` | The size of the file that the run left, including holes |
| `differs` | How a modified entry differs: any of `content`, `mode`, `owner` and `attributes` |
| `readable` | Whether everything needed to work out the change could be read |

`--apply-changes` prints its document even when it refuses. It then exits with
125, explains why on standard error, and leaves `applied` and `skipped` empty.
Each entry of `refused` has these members:

- `path`: where the change is
- `reason`: the library's [`ApplyRefusalReason`] variant in kebab case
- `protected-path` or `protected-name`, if the reason is `protected`
- `link-target`, if the reason is `link-leads-out`
- `text`: the line that the listing prints without `--json`

[Applying a change set](provisioning.md#applying-a-change-set) explains each
reason.

## Ending fcage with your program

A sandbox stops when `fcage` ends, but `fcage` doesn't stop when your program
ends. If your program is killed, `fcage` and its command keep running. To change
that, use `--die-with-parent`:

```sh
fcage --die-with-parent --rootfs ./root -- make test
```

The kernel then kills `fcage` with `SIGKILL` when your program ends, however it
ends. The sandbox stops too, unless you also use `--no-stop-with-caller`. With
[`fcage --exec`](#fcage---exec), the session ends the command.

Before you use it, there are four things to know:

- **Start `fcage` from a thread that lives as long as you need it.** The kernel
  counts the thread that started `fcage` as its parent. If that thread ends,
  `fcage` is killed, even if the rest of your program is still running.
- **`fcage` can't clean up after itself.** It can leave the socket of a session,
  the sandbox's cgroup, or the staging directory of a provisioning run. The next
  session at that path replaces the socket, and the next provisioning run for
  that destination deletes the staging directory.
- **A paused session stays paused.** [`pause` and `resume`](#pause-and-resume)
  explains how to end its sandbox.
- **The tie starts once `fcage` does.** If your program ends before `fcage` has
  read its command line, `fcage` can miss it and keep running.

## A session

A normal launch makes a sandbox for one command, and removes it afterwards. If
your program runs many commands in the same place, use a session:

```sh
fcage --serve "$XDG_RUNTIME_DIR/build.sock" --events /dev/fd/3 \
    --host-rootfs --bind ~/project ~/project 3>session.jsonl &
```

`--serve SOCKET` starts a sandbox from the other flags and the profile, with [no
command of its own](process-model.md#a-sandbox-with-no-command-of-its-own). It
also attaches what a launch would: the network stack, published ports, forwards
and the cgroup. It then creates a unix socket at `SOCKET` and waits for
requests. Each `exec` request runs a [further
command](process-model.md#further-commands) in the sandbox, with the same
restrictions as any command of the launch.

You can use the flags of a launch, except these:

| Refused with `--serve` | Why |
| --- | --- |
| A command, `--terminal`, `--timeout`, `--stdin` | Each `exec` request sets its own |
| `--share-pid` | A session's sandbox needs an init of its own |
| `--restrict` | A restriction isn't a sandbox that another command can join |
| `--print-resolved` | It prints the inputs of a launch and starts nothing |
| `--explain` | It says what a launch would decide and starts nothing |

The same is true of a profile. `fcage` refuses it with a usage error if it has
`pid-namespace = false`, a `command` or `args`, or a standard stream other than
`inherit`.

A session can run for a long time while you work on the same files. If the host
[replaces a file that you hid or made
read-only](how-the-sandbox-is-built.md#when-the-host-replaces-a-protected-file),
the session no longer protects it. Many editors do this when they save. Protect
the directory that holds it if you can, or start a new session.

### The server's events

The server writes everything about the sandbox as a whole to its own stream, or
to standard error if it has none. Everything about one `exec` goes to that
exec's connection.

After `hello`, the server writes `serving` once the sandbox is ready. Wait for
this before you use the session. If a client connects earlier, it waits. If the
session never starts, its connection is closed. The `published` and `asking`
events come before `serving`, so it isn't always the second event.

The `socket` is the path as you gave it, as a byte string. The `pid` is the
host's process id of the sandbox's init.

While it runs, the server writes the same `network`, `published` and `dropped`
events as a launch. It writes a `warning` for problems that it can continue
after, such as a connection that it refuses. If it refuses several in a row
because it has too many, you only get the first.

It writes `ended` when the sandbox has ended and the socket is removed, so you
can use the path again. This is normally the last event. If the session fails
before it serves or while it serves, you only get a `failed`. If `fcage` fails
after `ended`, a `failed` follows, and its `shell-code` is the exit status. This
can happen if it can't write the file for `--netstack-learn`, for example.

| Member | Value |
| --- | --- |
| `reason` | `stop`, `signal`, `closed` or `sandbox-ended` |
| `signal` | For `signal`, the signal that the server got. For `sandbox-ended`, the signal that ended the init, if one did |
| `code` | For `sandbox-ended`, the init's exit code, if it exited |
| `shell-code` | The exit status of `fcage`, unless a `failed` follows |
| `text` | The line for standard error, only for `sandbox-ended` |

### How a session ends

Four things end a session. The `reason` in `ended` says which:

- `stop`: a client sent a `stop` request.
- `signal`: the server got `SIGINT`, `SIGTERM`, `SIGHUP` or `SIGQUIT`. If the
  session is already ending, for any of these reasons, such a signal kills the
  sandbox at once.
- `closed`: the input from `--serve-until-closed PATH` reached its end.
- `sandbox-ended`: the sandbox ended by itself. For example, something outside
  killed it, or a cgroup limit ended its init.

Use `--serve-until-closed` to end the session together with your program. Create
a pipe, pass its read end as `/dev/fd/N`, and keep the write end open. However
your program ends, the pipe then closes, and so does the session.

Then the session ends in these steps:

1. The server stops accepting connections.
2. It sends `SIGTERM` to every process in the sandbox. If the sandbox is paused,
   the server then resumes it, so that its processes can react.
3. After `--kill-after` seconds, 10 by default, it kills what's left.
4. It answers each exec that was still running with its result.
5. It exits with 0. If the sandbox ended by itself, it exits as the init did.

The server does this in between its other work, and two things can delay it:

- **A [`pause`](#pause-and-resume)** takes until the sandbox has stopped, and at
  most five seconds.
- **Starting an exec** takes until the command is running, and at most ten
  seconds. It's normally very quick. Without `--landlock-scope signal`, though,
  one command in the sandbox can stop another before it starts. That exec then
  fails at the step `join-sandbox` with `ETIMEDOUT`, and the server continues.

### The socket

You choose the path of the socket. `fcage` has these rules for it:

- The directory must belong to the user that `fcage` runs as, and its group and
  others must not be able to write to it. `$XDG_RUNTIME_DIR` is a directory like
  that.
- The path must not exist yet. The only exception is a socket that nothing
  listens on, which an `fcage` that was killed leaves behind. `fcage` replaces
  that one.
- The socket has mode 0600 from the start.
- `fcage` removes the socket when the session is over.

`fcage` checks the path first, before it provisions or starts anything. If it
refuses the path, it exits with 125. It creates the socket only when the root
filesystem is ready, so a run that you interrupt during provisioning leaves no
socket behind.

The address of a unix socket has room for only 108 bytes. `fcage` opens the
directory first and binds through that, so a longer path works too. A client can
connect to one through its own descriptor of the directory, as
`/proc/self/fd/N/NAME`. It can also use a relative path from inside the
directory.

### Who can use a session

The kernel reports a sandbox's processes to a socket with your own uid and gid.
The socket's mode, or a check of the client's user, therefore can't tell a
sandboxed command from your own program. Two other things keep sandboxed
commands out, and each is enough by itself:

- **The path.** A command in a sandbox can only use paths that you mount. [The
  host's own root](how-the-sandbox-is-built.md#the-hosts-own-root) hides `/run`,
  including `$XDG_RUNTIME_DIR`, and a provisioned root doesn't have that path.
  With the host's root, [Landlock's unix-socket
  restriction](hardening.md#landlock-and-unix-sockets) also refuses a connection
  to a socket that the command didn't create, if the kernel can enforce it.
- **The user namespace.** The server asks the kernel which user namespace a
  client is in. If it isn't the server's own, the server refuses the client
  before it reads anything from it. A sandbox has a user namespace of its own,
  so this refuses the commands of every sandbox. It doesn't refuse a command
  under `--restrict`, which has no namespaces.

A refused client gets one error, `peer-refused`, and the connection closes. The
server also refuses a client if it can't tell, for example because it can't see
the client's process.

How sure the server can be depends on the kernel:

| Linux | How the server checks the client |
| --- | --- |
| 6.11 and later | The kernel gives it a descriptor for the client's process, and the namespace directly from that. No process id is used. |
| 6.5 to 6.10 | It has the same descriptor, but looks up the namespace by process id. It only believes the result if the same process is still running afterwards. |
| Before 6.5 | It opens the client's process by its process id, and then does the same. There's a short gap between the connection and the check. |

To use that gap, a process that can get to the socket would have to pass its
connection to another process and exit. A process in the server's own namespace
would then have to get the same process id before the check.

The session protects you from sandboxed commands and from other users. It
doesn't protect you from these:

- **Your own processes.** Any process of your user outside a sandbox can use the
  session. The only access control is who owns the directory.
- **A command under `--restrict`**, if its Landlock grants or settings let it
  connect to the socket.
- **Root**, which can use any socket.
- **A sandboxed command that gets past both checks.** It could run more commands
  in the same sandbox, with the same restrictions, and it could stop the
  session. It still couldn't get at anything outside the sandbox.
- **Another server at the path.** A client gives its streams to whatever listens
  there. `fcage --exec` checks who that is first. If you write your own client,
  it depends on the directory being safe.

Never bind the socket or its directory into a sandbox.

### The protocol

A connection carries messages in both directions. Each one is a JSON object on
its own line, as in the event stream:

- **A request**, from the client: `{"id": 1, "method": "exec", "params": {...}}`
- **A response**, from the server, one for each request:
  `{"id": 1, "result": {...}}` or `{"id": 1, "error": {...}}`
- **An event** about an exec, from the server. Its `exec` member is the `id` of
  the request that started it. Only a `dropped` event about the connection
  itself doesn't have one.

This is the format of JSON-RPC, without the `jsonrpc` member. The server is
strict: it refuses a request with a member that it doesn't know, in the request
itself or in its `params`. An `id` is a number, or a string of at most 256
bytes. An error has a `code`, a `text`, and any other members that belong to its
code.

**Send descriptors with the first byte of a message.** If your `exec` request
passes streams, attach them as `SCM_RIGHTS` to the `sendmsg` call that sends the
first byte. The server reads that byte separately, so it knows which message the
descriptors belong to. A descriptor anywhere else in a message is an error, and
the server closes the connection.

The server sends you a descriptor in only one case. For [an exec on a
terminal](#an-exec-on-a-terminal), the terminal comes with the first byte of the
`started` event.

### `hello`

`hello` has no `params`. It returns `{"protocol": 1, "fcage": "0.9.0"}`, the
same members as a stream's `hello` event. Use it to find out what the server
supports. You don't have to call it.

### `exec`

`exec` runs a further command, and responds when the command has ended.

| Member of `params` | Value | Default |
| --- | --- | --- |
| `command` | A byte string: an absolute path, or a bare name if path lookup is on | Required |
| `args` | A list of byte strings, the arguments after the command | None |
| `env` | A list of `[name, value]` pairs of byte strings, set in order on top of the launch's environment | None |
| `cwd` | A byte string, the working directory | The launch's |
| `path-lookup` | A boolean: whether to look up a bare command name on `PATH` | The session's |
| `stdin`, `stdout`, `stderr` | `"passed"` or `"null"` | `"null"` |
| `terminal` | An object, for [an exec on a terminal](#an-exec-on-a-terminal) | No terminal |
| `timeout` | Seconds until the command is asked to end, as in `--timeout` | No timeout |
| `kill-after` | Seconds from then until the command is killed | The session's `--kill-after` |

Pass one descriptor for each stream that is `"passed"`, in the order standard
input, standard output, standard error. The command gets these descriptors
directly, with nothing between it and your program.

The server accepts the same kinds as a launch: a pipe, a socket or a character
device. It refuses a file with `stream-refused`. [A stream that is a
file](streaming.md#a-stream-that-is-a-file) explains why. To use a file, relay
it through a pipe of your own, as `fcage --exec` does.

The server answers in three parts:

1. **A `started` event.** Its `pid` is the host's process id of the command.
2. **`seccomp` events**, one for each refusal, if the session's sandbox reports
   them. If some were dropped, a `dropped` event follows. If the command left a
   process running under the filter, a `warning` event follows, and that
   process's later refusals aren't written.
3. **The response.** Its `result` has the members of an [`exited`](#exited)
   event. A connection has no `exited` event itself.

```json
{"event":"started","pid":222291,"exec":1}
{"id":1,"result":{"code":3,"core-dumped":false,"timed-out":false,"shell-code":3,"usage":{"user-time-us":0,"system-time-us":1455,"peak-rss-bytes":7311360}}}
```

If the command can't start, the response is an error. Its `code` is the `error`
that a [`failed`](#failed) event would have, and it also has the `step`,
`errno`, `usage` and `shell-code` if there are any. For a command that doesn't
exist, that's `setup`, at the step `exec`, with `ENOENT` and a `shell-code` of
127.

A connection runs one exec at a time, and refuses a second one with `busy`. To
run several commands at once, open a connection for each.

**When a connection ends, so does its exec.** If the client closes its socket,
the server sends `SIGTERM` to the command, and kills it `kill-after` seconds
later. If your program exits or crashes, its commands therefore end too. If you
only shut down the sending side, you still get the response.

What happens to the processes that the command started depends on the session's
cgroup:

- **With `--cgroup-parent`**, each exec has a cgroup of its own below the
  sandbox's. When the exec ends, everything in that cgroup is killed. This is
  true however it ends, even if the command exits normally. It needs Linux 5.14
  or later.
- **Without it**, only the command ends. Any process that it left running stays
  until the sandbox ends. A launch's `--timeout` can end a whole PID namespace,
  but an exec doesn't have one of its own.

If one command starts a server for the next one, don't use `--cgroup-parent`.

### An exec on a terminal

With a `terminal` member, the command runs on its own pseudoterminal. The
sandbox makes it in the same way as [for a first
command](terminal.md#where-the-terminal-comes-from). The member is the size of
the window, such as `{"rows": 50, "cols": 132}`. If you leave out a number, or
use zero, you get the default of 24 rows and 80 columns. The size is in the
request because a command reads it as soon as it starts.

The terminal is all three of the command's streams, so don't pass any. The
server sends you the terminal's primary with the first byte of the `started`
event, and doesn't keep a copy. Read that byte with `recvmsg`, with room for one
descriptor.

After that, the terminal is yours. You relay your own terminal to it, and you
resize it. If you close it, the terminal hangs up, and the command gets
`SIGHUP`. For a client that uses the library, [A command another process
holds](terminal.md#a-command-another-process-holds) shows the relay.

### `signal`

`signal` sends a signal to the exec that the connection is running. Its `params`
are `{"exec": 1, "signal": 15}`: the `id` of the request that started the exec,
and the signal's number. The server returns `{}` once it has sent the signal.

If the exec has already ended, the request is refused with `no-such-exec`. This
can happen when your signal and the end of the command cross. You then get that
error, followed by the exec's response. A number that the kernel has no signal
name for is refused with `invalid-params`, and so is a real-time signal.

### `pause` and `resume`

`pause` stops every process in the sandbox, [as in the
library](process-model.md#pausing-a-sandbox), and returns `{}` once they have
stopped. `resume` lets them continue, and returns `{}`. Neither has `params`. If
there's nothing to change, you still get `{}`. The session needs
`--cgroup-parent`. Without it, both are refused with `no-cgroup`.

The pause belongs to the session. It stays when the client that asked for it
leaves, and any client can end it. While the sandbox is paused:

- A new `exec` is refused with `sandbox-paused`.
- The `timeout` of a running exec continues to count. When it runs out, the
  `SIGTERM` reaches the paused command, and ends it if it doesn't handle the
  signal. A command that does handle it can only react after the resume. The
  kill, `kill-after` seconds later, doesn't wait for that. The same happens when
  a connection ends, and a `signal` request reaches a paused command in the same
  way.
- Ending the session resumes the sandbox.
- If the server is killed, the sandbox stays paused. Its init would normally end
  it, but that is paused too. Find the sandbox's `fcage-<unique>` cgroup below
  the parent, and write `0` to its `cgroup.freeze`. The sandbox then ends.

If the sandbox hasn't stopped after five seconds, it continues to run. The
`pause` is then refused with the code `pause` and the `errno` `ETIMEDOUT`.

### `stop`

`stop` [ends the session](#how-a-session-ends). It has no `params`. The server
returns `{}` once the sandbox has ended, and then closes the connection.

### Errors

| Code | Why the request was refused |
| --- | --- |
| `parse` | The message isn't JSON |
| `invalid-request` | The message isn't a request: it isn't an object, has no valid `id` or `method`, or has an unknown member |
| `invalid-params` | The `params` don't fit the method |
| `method-not-found` | The server has no such method |
| `busy` | The connection is already running an exec, or already has a `stop` waiting |
| `ending` | The session is ending. It starts no more execs and can't be paused |
| `sandbox-ended` | The sandbox has ended |
| `sandbox-paused` | The sandbox is paused, and starts no more execs |
| `no-cgroup` | The session has no cgroup, so it can't pause its sandbox |
| `stream-refused` | You passed a kind of descriptor that a command can't have. `stream` says which one |
| `no-such-exec` | That request has no exec running on this connection |
| `protocol` | The message broke the rules of the protocol. The connection closes |
| `peer-refused` | The client isn't in the server's user namespace, or the server can't tell. The connection closes |
| `too-many-connections` | The session already has as many connections as it allows. The connection closes |
| An `error` of a [`failed`](#failed) event | The exec didn't start, its result was lost, or the sandbox couldn't be paused or resumed |

If the server can't tell which request an error belongs to, the `id` is `null`.
This is always so for `parse`, `protocol`, `peer-refused` and
`too-many-connections`. It also happens with `invalid-request` if the request
had no valid `id`.

### Bounds

A session limits what its clients can use:

- **Connections:** at most 69 at once, and so at most 69 commands at once.
- **Messages:** at most 8 MiB each, with at most three descriptors.
- **Messages you haven't read:** the server never waits for you to read. Once
  the socket is full, it keeps up to 256 messages and up to 1 MiB for you. If
  there's more than either, it closes the connection, which ends the exec.
- **`seccomp` events you haven't read:** the server keeps 64, and drops the
  rest. A `dropped` event says how many. These are the only messages that it
  drops.
- **After a protocol error:** you have 2 seconds to read the error before the
  connection closes.

`fcage` also has a limit on open files, the soft `RLIMIT_NOFILE` that it was
started with. This is usually 1024. These count towards it:

- Up to 11 for each connection with a running command
- Up to 259 for each forward, or 260 if its target is a unix socket
- One for each TCP connection or UDP flow that the network stack carries

A busy session can therefore reach this limit before it has 69 connections. A
new connection then waits in the socket's queue, and `fcage` reports the first
one on standard error. An exec that it can't start fails. `fcage` doesn't raise
the limit itself, because every command in the sandbox would inherit the new
one. To raise it, run `ulimit -Sn "$(ulimit -Hn)"` in the shell before you start
the session.

### What an exec costs

The sandbox already exists, so an exec takes about a third of the time of a
launch:

| What runs `/bin/true` | Median |
| --- | --- |
| An `exec` request, from a program that's already running | 1.1 ms |
| `fcage --exec` | 1.8 ms |
| A launch, `fcage --host-rootfs` | 3.0 ms |

These are medians of 300 runs of a release build on a 16-core x86_64 host, with
every stream on `/dev/null`. Passing three descriptors makes no measurable
difference.

## Answering a run's requests

With `--netstack-ask SOCKET`, a run [asks before its network stack refuses a
destination](asking-before-a-refusal.md) that no rule matches. Your program can
answer over the socket. For a person, the client is
[`fcage --approve`](asking-before-a-refusal.md#at-a-terminal).

The socket follows [the same rules as a session's](#the-socket), and its clients
go through [the same check](#who-can-use-a-session). A session that asks has two
sockets, which must have different paths. The program that answers can therefore
be separate from the one that runs commands.

You need `--netstack` as well. You can't combine `--netstack-ask` with
`--print-resolved`, which starts nothing, or with `--netstack-learn`, which
doesn't apply allow rules. A request waits for 120 seconds, or for the time that
you set with `--netstack-ask-timeout SECONDS`.

The socket is ready before the command starts, and stays until the run ends. You
can connect at any time in between. The messages are the same as [in a
session](#the-protocol), with one difference. Here the server also sends
requests to you, and you send the responses:

```json
{"id":1,"method":"watch"}
{"id":1,"result":{}}
{"id":"ask-1","method":"allow-destination","params":{"name":"example.com","rule":"example.com","expires-in":120,"text":"fcage: ask-1: the sandbox asks for example.com; allowing it adds the rule example.com"}}
{"id":"ask-1","result":{"allow":true}}
{"event":"answered","id":"ask-1","rule":"example.com","outcome":"allowed","pid":41877,"text":"fcage: ask-1: example.com is allowed by process 41877"}
```

The first and the fourth of these come from the client. You can call two
methods, both without `params`:

- `hello` works [as in a session](#hello).
- `watch` returns `{}`. From then on, you get each request, starting with the
  ones that are still waiting.

### The request

The `params` of an `allow-destination` request say what the sandbox tried to do:

| Member | Value |
| --- | --- |
| `rule` | The rule that your answer allows or refuses, as you would write it |
| `name` | The name that the sandbox wants to look up. For a flow, the name that its destination was looked up from, if there is one |
| `transport` | `tcp` or `udp`, for a flow |
| `destination` | The destination's address and port, for a flow |
| `local` | Whether a flow's destination is a [local address](asking-before-a-refusal.md#what-is-asked-about). A request about a name doesn't have this, because the name hasn't been looked up yet |
| `expires-in` | How many whole seconds are left to answer |
| `text` | The line for standard error |

Ignore any member that you don't know, as in an event.

### The answer

Respond with the request's `id`, and `{"allow": true}` or `{"allow": false}`.
This allows or refuses the request's `rule` for the rest of the run. You [can't
choose another rule](asking-before-a-refusal.md#who-can-answer).

The first answer counts. Every client that called `watch` then gets the
`answered` event, including the one that answered. The stack already has the
answer by then, so if you react to the event by trying again, the answer
applies.

If nobody answers in time, the `outcome` in the event is `unanswered`. You can
still answer after that, and it counts for the sandbox's next attempt. This
works until one of these happens:

- The sandbox asks for the same rule again, which is a new request.
- Another 32 requests have run out.

A client that connects later doesn't get the requests that have already run out.

### What is refused

If the server refuses your answer, the request stays open. The error has the
`id` that you answered, and one of these codes or one from [a session](#errors):

| Code | Why the message was refused |
| --- | --- |
| `invalid-result` | The result isn't `{"allow": true}` or `{"allow": false}`. A result with a `rule` or any other member is refused, and so is a response with an `error` |
| `no-such-request` | There's no request with this `id` that can be answered. Usually another client has answered it first |
| `invalid-request` | You answered before you called `watch`, or the message has a member that a response doesn't have |
| `busy` | You have already called `watch` |

The socket has room for 16 clients at once. The limits for messages are [the
same as in a session](#bounds).

### An answering program in Python

This program allows the names in one domain, and refuses everything else:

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

It refuses every request about a flow. A connection to an allowed name doesn't
cause a request, so these are only about a bare address, a local address or a
datagram.

`fcage`'s own tests run this listing exactly as it's printed here.

## A client in Python

This client runs one command in a session, on its own standard streams, and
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

It needs Python 3.9 for `socket.send_fds`, which attaches the descriptors.
`fcage`'s own tests run this listing against a session, exactly as it's printed
here.

`run` returns the whole response. To collect what the command writes, pass pipes
of your own in `streams`. The command writes directly to them, and blocks when
one is full. Read them on another thread while `run` waits for the response.

This client leaves out three things that `fcage --exec` does:

- **Files as streams.** It passes its streams as they are, and the session
  refuses a file. This happens with `python3 client.py ... > log`, for example.
- **Signals.** It doesn't pass them on. A `^C` ends the client, the connection
  closes, and the session ends the command.
- **Checking the server.** It doesn't check who is listening at the path.

## `fcage --exec`

`fcage --exec SOCKET` runs a command in a session from a shell. You can also use
it from a program that can't pass descriptors over a socket. Start it as a child
process, with pipes for its streams:

```sh
fcage --exec "$XDG_RUNTIME_DIR/build.sock" --chdir ~/project -- cargo test
```

It sends one `exec` request with its own three streams, and waits for the
response. It does more than the client above:

- If a stream is a file, it relays it through a pipe, as a launch does.
- It passes on `SIGINT`, `SIGTERM`, `SIGHUP` and `SIGQUIT` to the command as
  `signal` requests, every time one arrives.
- It gives its streams only to a server that runs as the same user, in the same
  user namespace.
- It writes the same things as a launch. With `--events`, you get `hello`, the
  exec's events, and then `exited` or `failed`. Without it, you get each event's
  line on standard error.

You can use the launch flags that are about the command: `--chdir`, `--setenv`,
`--path-lookup`, `--no-path-lookup`, `--stdin`, `--terminal`, `--timeout` and
`--kill-after`. You can also use
[`--die-with-parent`](#ending-fcage-with-your-program). If you use `--kill-after` without `--timeout`, it sets how long
the command has to end after the client goes away. The processes that the
command started only end with it if the session has a cgroup. See
[`exec`](#exec).

The client itself doesn't react to those four signals. If the command ignores
them, it continues to run. A `^Z` doesn't stop the client either. If you end the
client with `SIGKILL`, its connection closes, and [the session ends the
command](#exec).

| Exit status | Meaning |
| --- | --- |
| The command's own, or 128 plus a signal's number | The command ran and ended |
| 2 | The command line is wrong |
| 124 | `--timeout` ran out |
| 125 | The session refused the exec, or the client failed: there's no session at the path, the client doesn't trust the server with its streams, the connection ended before the response, or some of the output was lost |
| 126, 127 | The command exists but can't be run, or doesn't exist |
| 141 | Whoever was reading the client's output went away. This also ends the command |

With `--terminal`, the client asks for [an exec on a
terminal](#an-exec-on-a-terminal) of the same size as yours, and relays between
the two. A `^C` that you type then goes to the command's terminal as a byte.
Only a signal from outside gets to the client. It passes on the first one, and
kills the command at the second, like a launch with `--terminal`. This gives you
an interactive shell in the session:

```sh
fcage --exec "$XDG_RUNTIME_DIR/build.sock" --terminal -- /bin/sh
```

[`FlowRefusal`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.FlowRefusal.html
[`Error`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.Error.html
[`SetupStep`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.SetupStep.html
[`ApplyRefusalReason`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/enum.ApplyRefusalReason.html
