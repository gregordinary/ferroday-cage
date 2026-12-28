# Asking before a refusal

[Destination rules](userspace-networking.md#destination-rules) state what a
sandbox reaches before it starts. A command often needs one destination more. The
[native network stack](userspace-networking.md#the-native-stack) refuses it, and
the caller widens the rules and runs the command again.

The stack can ask instead. It holds what the command attempted, asks its caller,
and carries or refuses it by the answer. The sandbox runs on meanwhile, and the
answer stands until it ends.

`fcage` puts each request to a person at a terminal, or to a program over a unix
socket. A program that links the library [answers in its own
code](#in-the-library).

## At a terminal

`--netstack-ask SOCKET` has a run ask. `fcage` creates the socket, in a directory
only its user can write:

```sh
fcage --host-rootfs --path-lookup --netstack \
    --netstack-allow example.org \
    --netstack-ask "$XDG_RUNTIME_DIR/ask.sock" -- ./fetch.sh
```

`fcage --approve SOCKET` answers it, in a second terminal:

```sh
fcage --approve "$XDG_RUNTIME_DIR/ask.sock"
```

It shows each request in turn. `y` allows it and `n` refuses it, for the rest of
the run:

```text
fcage: waiting for what the run asks about; end with ^D
fcage: ask-1: the sandbox asks for example.com; allowing it adds the rule example.com
fcage: ask-1: allow example.com for the rest of the run? [y/n] y
fcage: ask-1: example.com is allowed by process 41877
fcage: ask-2: the sandbox asks for tcp to 10.9.8.7:81, a local address; allowing it adds the rule tcp:10.9.8.7:81
fcage: ask-2: allow tcp:10.9.8.7:81 for the rest of the run? [y/n] n
fcage: ask-2: tcp:10.9.8.7:81 is refused by process 41877
fcage: the run closed the connection, as it does when it ends
```

At its end the run prints the rules that were allowed, for a
[profile](profiles.md) to keep. The next run then has nothing to ask about them:

```text
fcage: allowed while it ran, for a profile's [netstack] table to keep: allow = ["example.com"]
```

A run that a signal ends, as `^C` does, prints no such line. It also leaves its
socket behind, which the next run at that path replaces.

### What counts as an answer

The command writes to its own terminal, so nothing it prints appears among the
requests. Another client can settle a request while a person types. `fcage
--approve` therefore takes a line as an answer only where it was typed at the
request shown:

- Standard input and standard output must both be a terminal, so `yes` in a pipe
  approves nothing.
- What was typed before a request was shown is discarded.
- If another client settles the request shown, the next line typed is dropped,
  and only then is another request shown.
- A request whose time runs out stays shown, since [a late answer
  counts](#what-an-answer-does).

`fcage --approve` speaks only to an `fcage` that its own user runs, in its own
user namespace. It ends with the run or on `^D`, with exit status 0. The run goes
on without it, and another can connect. If it cannot connect, or has no terminal,
it exits 125.

A program answers through the same socket. [Answering a run's
requests](driving-fcage-from-a-program.md#answering-a-runs-requests) sets out the
protocol. A [session](driving-fcage-from-a-program.md#a-session) asks as a single
launch does, on a socket apart from its own.

## What is asked about

With asking on, the stack admits nothing by default. An allow rule admits what it
matches and a deny rule refuses it, both without a request. The stack asks about
the rest. With no allow rule, that is every destination.

Each request names the narrowest rule that admits the attempt:

| The command attempts | The rule | As in |
| --- | --- | --- |
| To resolve a name | The name, on every port | `crates.io` |
| A TCP connection to an address the stack resolved a name to | The name, on that port | `crates.io:8443` |
| A TCP connection to any other address, or to a local one | The address, on that port | `tcp:192.0.2.7:443` |
| A UDP datagram | The address, on that port | `udp:192.0.2.7:443` |

A name's port is unknown when it is resolved, so allowing the name allows each of
its ports. Where the rules admit a name on some ports alone, a connection on
another is asked about with its port.

A name rule [admits no local address](userspace-networking.md#names). A name that
resolves into the host's own network is therefore asked about twice: once as a
name, and then by address, as `a local address`. Read the second with care, since
anyone can point a name of theirs at a local address.

A UDP request is about one address, so a QUIC client asks again for each address
of a site. Refuse it, and the client falls back to TCP, which the name covers.

Some destinations are refused without a request:

- One that a deny rule matches.
- One the stack [always refuses](userspace-networking.md#what-the-stack-forwards),
  such as loopback, link-local and the clouds' instance services.
- [A server a flow asks for](userspace-networking.md#server-names) that no rule
  admits. The stack asks about a name as the command resolves it, and not as a
  flow names it.
- A question for a record other than an address or a service binding, such as TXT,
  before its name is allowed. Such a question can carry data out.
- A name no rule can spell.

Nothing about a destination leaves the host before the answer. A name is not
resolved first, so its request cannot say where it leads.

## What waits, and for how long

A lookup goes unanswered while its request is open, and a connection
unacknowledged. The command sees a slow network. Attempts that one rule admits
share one request, such as the lookups of a name's IPv4 and IPv6 addresses.

A request waits 120 seconds, or as long as `--netstack-ask-timeout SECONDS` says.
What waits is then refused, a lookup as NXDOMAIN and a connection by a reset. The
next attempt asks again.

Left alone, a resolver commonly gives up within ten seconds. `fcage` therefore
has the sandbox's resolver wait as long as the stack does, through an `options`
line in its `resolv.conf`. `--resolver-wait SECONDS` states another wait, and so
does the [profile key](profiles.md) `resolver-wait`. With a wait of a minute or
more, glibc and Go go on for two minutes and longer, and musl for one.

A program can give up sooner than its resolver. Waiting for a connection, Node's
`fetch` gives up after some 11 seconds. `go` and `cargo` give up after 30, and
curl, git and npm after two minutes. An answer that comes after the
program has gone counts for its next attempt.

The command decides how much is asked, so what waits is bounded. The stack holds
32 requests, 64 lookups, and the first frames of 64 connections or UDP flows. A
destination past that is refused at once. After 1,024 answers the stack asks
nothing more, and refuses what no rule and no answer admits.

## What an answer does

An answer changes the rules of this run and of nothing else:

- **Allowing** a rule admits everything it matches from then on. It admits what an
  allow rule of the launch does.
- **Refusing** a rule refuses everything it matches from then on. A program that
  retries is refused without another request.
- **No answer** refuses the attempt alone.

An answer that comes after its time still counts for the attempts that follow.

If several rules match a destination, the first of these decides it:

1. What the stack always refuses
2. The launch's deny rules
3. The launch's allow rules
4. The rules refused during the run
5. The rules allowed during the run

A refusal therefore stands against a broader rule allowed later. A caller that
refuses `api.example.com` and then allows `*.example.com` leaves the first refused.

No answer can be taken back while the sandbox runs. Allowing a rule is no
permission for one connection, either: a download is several, and the stack cannot
tell where one use ends.

## In the library

[`NetStackBuilder::ask`] turns asking on, with the time a request waits.
[`NetStackHandle::take_requests`] hands over the requests, which a thread of the
caller's answers:

```rust,no_run
use std::time::Duration;

use ferroday_cage::{Cage, NetStack, RequestedDestination};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let stack = NetStack::builder()
    .allow("example.com".parse()?)
    .ask(Duration::from_secs(120))
    .build()?;
let cage = Cage::builder()
    .rootfs("/srv/rootfs")
    .nameservers(stack.nameservers())
    .resolver_wait(stack.resolver_wait())
    .command("/usr/bin/job")
    .build()?;

let pending = cage.spawn_pending()?;
let mut handle = stack.attach(&pending)?;
let requests = handle.take_requests().expect("the stack asks");
let answers = std::thread::spawn(move || {
    while let Ok(request) = requests.recv() {
        match request.destination() {
            RequestedDestination::Name { name, .. } if name.ends_with(".example.com") => {
                request.allow();
            }
            _ => request.refuse(),
        }
    }
});
let mut running = pending.proceed()?;
let status = running.wait()?;
handle.stop()?;
answers.join().expect("the requests end with the stack");
# let _ = status;
# Ok(())
# }
```

[`CageBuilder::resolver_wait`] takes the wait the stack needs from
[`NetStack::resolver_wait`]. Take the requests before the command starts. The stack
asks whether or not anyone takes them, and an attempt nobody answers waits out its
time.

A [`NetStackRequest`] carries what the command attempted and the rule it
suggests. Three calls answer it:

- `allow` allows the suggested rule.
- `allow_rule` allows another rule in its place, such as `*.example.com`. A rule
  the builder refuses as an allow rule is an error, and the request stays open.
- `refuse` refuses the suggested rule.

Dropping a request while it is open refuses it. If the receiving end is dropped,
the stack asks nothing more, and refuses at once what no rule and no answer admits.

[`NetStack::forwards`] answers `false` for a destination the stack asks about. The
stack's [reports](userspace-networking.md#reports) say that it asks, and what each
attempt came to.

## Who can answer

Asking gives the person who launched the sandbox nothing new, since they chose its
rules. What is new is that others can widen a sandbox while it runs. Four things
decide who:

- **Only the launch turns asking on.** That is a builder call, or
  `--netstack-ask`. A profile that states it is refused, so a profile from
  elsewhere cannot open the way.
- **An answer over the socket is yes or no** to the rule the request shows. It
  cannot state a rule of its own.
- **A sandboxed command cannot answer.** The socket has [a session's
  defenses](driving-fcage-from-a-program.md#who-can-use-a-session): its placement,
  and a check that each client runs in `fcage`'s own user namespace. Bind neither
  the socket nor its directory into a sandbox.
- **Every other process of the same user can,** and so can root. The socket does
  not tell a person from a program.

The last one decides whether asking fits:

**An agent that also runs commands outside a sandbox.** Such a command runs as the
user, reaches the socket, and can approve what the agent's sandboxed commands ask
for. `fcage --approve` reads only a terminal, which prevents an accident and stops
no program. Ask only where everything the agent runs is sandboxed.

**An operator who is not to widen the rules.** Whoever launches the sandbox chooses
its rules, so that person cannot be held to them. Launch from a service with an
account of its own instead. The service owns the socket and its directory, which
keeps the operator out, and it decides which requests to pass on. A limit that has
to hold whatever the service does belongs in the network's own firewall.

**A destination that is never to be reached.** State it as a deny rule. The stack
does not ask about it, and no answer overrides it.

Each answer is recorded with the process id of the client that connected. It says
where to look afterwards, and authorizes nothing.

## Reading a request

The command chooses what is asked about, so a request is its claim on a person's
attention:

- Read a name from its right-hand end. `github.com.example.net` belongs to whoever
  holds `example.net`.
- A name says nothing of what is sent there. Allowing a host that takes uploads
  allows the command to send it whatever the sandbox can read.
- The request does not say which command asked. The stack serves the whole
  sandbox, and in a session that is every command in it.
- A command that asks for much wears its reader down. If the requests of a run stop
  making sense, end the run.

## An unattended run

Leave asking off where nobody answers. Each new destination then costs the run the
whole wait, where a refusal costs it nothing.

Without asking, the stack refuses at once and [reports](userspace-networking.md#reports)
what it refused. The rules change between runs, after someone has read the report.
[`--netstack-learn`](userspace-networking.md#learning-an-allowlist) writes the list
that a first run needs.

[`NetStackBuilder::ask`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackBuilder.html#method.ask
[`NetStackHandle::take_requests`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackHandle.html#method.take_requests
[`NetStackRequest`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackRequest.html
[`NetStack::resolver_wait`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStack.html#method.resolver_wait
[`NetStack::forwards`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStack.html#method.forwards
[`CageBuilder::resolver_wait`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.resolver_wait
