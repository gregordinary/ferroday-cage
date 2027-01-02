# Asking before a refusal

With [destination rules](userspace-networking.md#destination-rules), you decide
what a sandbox can connect to before it starts. Often, a command turns out to
need one more destination. The [native network
stack](userspace-networking.md#the-native-stack) refuses it, and you have to add
a rule and run the command again.

The stack can ask you instead. It holds the attempt, asks, and then allows or
refuses it depending on the answer. The rest of the sandbox keeps running in the
meantime, and the answer applies until the sandbox ends.

`fcage` can ask a person at a terminal, or a program over a unix socket. If your
program links the library, it can [answer in its own code](#in-the-library).

## At a terminal

To make a run ask, add `--netstack-ask SOCKET`. `fcage` creates the socket. Its
directory must be yours, and nobody else can have write access to it, or `fcage`
refuses to start:

```sh
fcage --host-rootfs --path-lookup --netstack \
    --netstack-allow example.org \
    --netstack-ask "$XDG_RUNTIME_DIR/ask.sock" -- ./fetch.sh
```

Then answer from a second terminal:

```sh
fcage --approve "$XDG_RUNTIME_DIR/ask.sock"
```

It shows one request at a time. Type `y` to allow it or `n` to refuse it, for
the rest of the run:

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

When the run ends, it prints the rules you allowed. Copy them to a
[profile](profiles.md), and the next run won't ask about them:

```text
fcage: allowed while it ran, for a profile's [netstack] table to keep: allow = ["example.com"]
```

If a signal ends the run, such as a `^C`, it doesn't print that line. It also
leaves its socket behind. The next run that uses the same path replaces it. A
session handles the signal, so it prints the line and removes its socket.

### What counts as an answer

The command writes to its own terminal, so it can't print anything among the
requests. Another client can also answer a request while you're typing. For that
reason, `fcage --approve` only accepts an answer that was typed at the request
on the screen:

- Standard input and output must both be a terminal, so piping `yes` into it
  approves nothing.
- Anything typed before a request appears is discarded.
- If another client answers the request on the screen, the next line you type is
  dropped. Only then does the next request appear.
- A request stays on the screen after its time runs out, because [a late answer
  still counts](#what-an-answer-does).

`fcage --approve` only connects to an `fcage` run by the same user, in the same
user namespace. It exits with 0 when the run ends, or if you type `^D`. The run
continues without it, and you can connect again. If it can't connect, or has no
terminal, it exits with 125.

A program can answer through the same socket. [Answering a run's
requests](driving-fcage-from-a-program.md#answering-a-runs-requests) describes
the protocol. A [session](driving-fcage-from-a-program.md#a-session) can ask in
the same way, on a second socket beside its own.

## What is asked about

When asking is on, nothing is allowed by default. The stack allows what an allow
rule matches and refuses what a deny rule matches, both without asking. It asks
about everything else. If you have no allow rules, that's every destination.

Each request suggests the narrowest rule that would allow the attempt:

| What the command tries | The rule it suggests | Example |
| --- | --- | --- |
| To look up a name | The name, on every port | `crates.io` |
| A TCP connection to an address that the stack looked up for a name | The name, on that port | `crates.io:8443` |
| A TCP connection to any other address, or to a local one | The address, on that port | `tcp:192.0.2.7:443` |
| A UDP datagram | The address, on that port | `udp:192.0.2.7:443` |

The stack doesn't know the port yet when a name is looked up, so if you allow a
name, you allow all its ports. If your rules allow a name only on certain ports,
a connection to another port is asked about with its port.

A rule for a name [doesn't allow a local
address](userspace-networking.md#names). If a name leads into the host's own
network, you're asked twice. The first request is about the name. The second is
about the address, and shows it as `a local address`. Be careful with the second
one, because anyone can point a name of theirs at a local address.

A UDP request is for one address. A QUIC client therefore asks again for every
address of a site. If you refuse, the client falls back to TCP, which the rule
for the name covers.

### What is refused without asking

- A destination that a deny rule matches.
- A destination that the stack [always
  refuses](userspace-networking.md#what-the-stack-forwards), such as loopback,
  link-local addresses and the cloud providers' metadata services.
- [A server that a connection asks for](userspace-networking.md#server-names)
  and no rule allows. The stack only asks about a name when the command looks it
  up, not when a connection mentions it.
- A lookup for anything other than an address or a service binding, such as a
  TXT record, before its name is allowed. Such a lookup can carry data out.
- A name that no rule can express.

Nothing about a destination leaves the host before you answer. The name isn't
looked up first, so the request can't tell you which address it leads to.

## What waits, and for how long

While a request is open, a lookup gets no reply and a connection isn't
acknowledged. To the command, it looks like a slow network. Attempts that lead
to the same suggested rule share one request, such as the IPv4 and IPv6 lookups
of a name.

A request waits for 120 seconds, or for the time you set with
`--netstack-ask-timeout SECONDS`. After that, the attempt is refused. A lookup
gets NXDOMAIN and a connection is reset. The next attempt asks again.

### Resolvers and programs that give up first

A resolver usually gives up within ten seconds. `fcage` therefore tells the
sandbox's resolver to wait as long as the stack does, with an `options` line in
its `resolv.conf`. Resolvers have a limit of their own, however long the stack
waits. For musl it's one minute, and for glibc two. To ask for another minimum,
use `--resolver-wait SECONDS` or the [profile key](profiles.md) `resolver-wait`.

Some programs give up before their resolver does. These are the times that some
of them wait for a connection:

- About 11 seconds: Node's `fetch`
- 30 seconds: `go` and `cargo`
- Two minutes: curl, git and npm

If you answer after the program has given up, the answer counts for its next
attempt. If you allow a connection that way, the other side can still see one
that opens and closes at once with nothing on it. The stack isn't told when a
program gives up on a connection that isn't open yet.

### Limits

The command decides how much there is to ask about, so the stack limits what it
holds at one time:

- 32 requests
- 64 lookups
- The first frames of 64 connections or UDP flows

A destination beyond that is refused at once. After 1,024 answers, the stack
stops asking and refuses whatever no rule or answer allows.

## What an answer does

An answer changes the rules of this run only:

- **Allow** a rule, and everything it matches is allowed from then on, except
  what you've refused during the run.
- **Refuse** a rule, and everything it matches is refused from then on. A
  program that tries again is refused without another request.
- **Don't answer**, and only this attempt is refused.

If you answer after the time has run out, the answer still counts for later
attempts.

A destination can match several rules. The first of these that matches decides:

1. What the stack always refuses
2. The deny rules you started with
3. The allow rules you started with
4. The rules you refused during the run
5. The rules you allowed during the run

So a refusal still holds if you allow a broader rule later. If you refuse
`api.example.com` and then allow `*.example.com`, the first one stays refused.

**A refused name can still get a connection if an allowed name has the same
address.** Many sites share one, and a connection only goes to an address. The
stack sees which site the command means when it uses TLS, HTTP or QUIC, and
refuses it there. With any other protocol, such as SSH, it can't tell. To keep a
command away from an address for certain, start with a deny rule for that
address.

You can't take an answer back while the sandbox runs. You also can't allow only
one connection. A single download can use several, and the stack can't tell when
one use ends and the next begins.

## In the library

Turn asking on with [`NetStackBuilder::ask`], which also sets how long a request
waits. [`NetStackHandle::take_requests`] gives you the requests, and you answer
them on a thread of your own:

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

If your program has an event loop, it can wait for the requests there instead of
on a thread, as [Reports and requests](embedding.md#reports-and-requests) shows.

Take the requests before the command starts. The stack asks whether or not
anyone is listening, and an attempt that nobody answers waits until its time
runs out. Also set [`CageBuilder::resolver_wait`] to the value from
[`NetStack::resolver_wait`], so that the sandbox's resolver waits long enough.

A [`NetStackRequest`] has the destination that the command tried, and the rule
it suggests. You can answer in three ways:

- `allow` allows the suggested rule.
- `allow_rule` allows another rule instead, such as `*.example.com`. If the
  builder wouldn't accept it as an allow rule, you get an error and the request
  stays open.
- `refuse` refuses the suggested rule.

If you drop a request while it's still open, that's the same as `refuse`. If its
time has already run out, dropping it does nothing. If you drop the receiver,
the stack stops asking, and refuses at once whatever no rule or answer allows.

[`NetStack::forwards`] returns `false` for a destination that the stack would
ask about. The stack's [reports](userspace-networking.md#reports) say when it
asks and what happened to each attempt.

## Who can answer

If you start a sandbox, you choose its rules, so being asked gives you no new
power. But it does let others widen the sandbox's rules while it runs. Four
things decide who can:

- **Only the launch can turn asking on**, with a builder call or
  `--netstack-ask`. A profile that tries to is refused, so a profile from
  someone else can't.
- **An answer over the socket is only yes or no** to the rule in the request. It
  can't give a rule of its own.
- **A sandboxed command can't answer.** The socket has [the same protection as a
  session's](driving-fcage-from-a-program.md#who-can-use-a-session): where it's
  placed, and a check that each client is in `fcage`'s own user namespace. Don't
  bind the socket or its directory into a sandbox.
- **Every other process of the same user can answer**, and so can root. The
  socket can't tell a person from a program.

Each answer is recorded with the process id of the client that connected. That
can help you find out later what happened. It doesn't prove who answered, and it
doesn't control who can.

### When asking isn't the right choice

Any process of your user can answer, so asking doesn't fit every situation:

**An agent that also runs commands outside a sandbox.** Those commands run as
your user and can connect to the socket, so they can approve what the sandboxed
ones ask for. `fcage --approve` only reads from a terminal, but that only
prevents accidents and doesn't stop a program. Turn asking on only if everything
the agent runs is sandboxed.

**An operator who must not widen the rules.** Whoever starts the sandbox chooses
its rules, so you can't hold that person to them. Start it from a service with
its own account instead. The service owns the socket and its directory, which
keeps the operator out, and it decides which requests to pass on. If a limit has
to hold whatever the service does, put it in the network's own firewall.

**A destination that must never be allowed.** Add a deny rule instead. The stack
doesn't ask about it, and no answer can override it.

## Reading a request

The command chooses what you're asked about, so read each request carefully:

- Read a name from the right. `github.com.example.net` belongs to whoever owns
  `example.net`.
- A name doesn't tell you what will be sent there. If you allow a host that
  accepts uploads, the command can send it anything that the sandbox can read.
- The request doesn't say which command is asking. The stack serves the whole
  sandbox, and in a session that means every command in it.
- A command that asks a lot can wear you down. If the requests stop making
  sense, end the run.

## An unattended run

If nobody is there to answer, don't turn asking on. Each new destination would
hold up the run for the full wait, while a refusal takes no time.

Without asking, a stack with at least one allow rule refuses at once and
[reports](userspace-networking.md#reports) what it refused. Keep at least one,
because a stack with no allow rules allows everything that no deny rule matches.
You can then read the report and change the rules for the next run. For a first
run, [`--netstack-learn`](userspace-networking.md#learning-an-allowlist) can
write the list of rules for you.

[`NetStackBuilder::ask`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackBuilder.html#method.ask
[`NetStackHandle::take_requests`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackHandle.html#method.take_requests
[`NetStackRequest`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackRequest.html
[`NetStack::resolver_wait`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStack.html#method.resolver_wait
[`NetStack::forwards`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStack.html#method.forwards
[`CageBuilder::resolver_wait`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.resolver_wait
