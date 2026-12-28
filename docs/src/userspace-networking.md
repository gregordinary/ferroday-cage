# Userspace networking

The default network is an isolated namespace whose only interface is loopback:
the sandbox can talk to itself and nothing else. [`Network::Host`] trades that
isolation for the host's interfaces, and [`Network::None`] removes even
loopback. Between them sits a third option — an isolated namespace that still
reaches the outside, through a *userspace network stack*.

A userspace network stack terminates the sandbox's network traffic in ordinary
host sockets: a tap interface inside the namespace carries the guest's packets,
a stack reads them, and it forwards the flows out through the host as any
application would. The library ships its own, the native stack, behind the
`netstack` feature; it also leaves the seam open for an external stack such as
[`pasta`] or [`slirp4netns`]. Either way the sandbox keeps its private
namespace and the host network policy stays outside it.

## The seam

Attaching a stack has an ordering requirement: the tap must exist before the
command relies on the network, or the command's first socket call races the
stack's startup. The seam is a pause that removes the race.

[`Cage::spawn_pending`] builds the sandbox — creating its namespaces — but
holds the command at a gate just before it runs, returning a [`Pending`]
handle instead of a running one. The handle exposes
[`netns_pid`][`Pending::netns_pid`], a host pid of a process inside the
sandbox's network namespace. A stack attaches to that namespace, and
[`proceed`][`Pending::proceed`] then releases the command and returns the usual
[`Running`] handle. Because the stack is up before the command runs, the
sandbox sees the network from its first instruction.

Dropping a `Pending` without proceeding tears the launch down — the supervisor
is killed and the launch stage reaped — so an aborted attach leaves no sandbox
running. [`spawn_pending_with`][`Cage::spawn_pending_with`] is the streaming
counterpart: it binds an observer that receives the command's output once
`proceed` releases it.

The seam is meaningful only where the sandbox has a private network namespace:
[`Network::Isolated`] (the default) or [`Network::None`]. Under
[`Network::Host`] the sandbox shares the host's namespace, where attaching a
stack is neither needed nor correct.

## A listener on the sandbox's loopback

A sandbox often needs exactly one way out: the command speaks TCP to a loopback
address, such as an HTTP base URL, and the service it reaches lives outside.
[`Pending::listen`] serves that without a stack. It makes a TCP listener on the
sandbox's loopback and hands it to the caller, which accepts the connections the
command makes there:

```rust,no_run
# use ferroday_cage::Cage;
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let cage = Cage::builder().rootfs("/srv/rootfs").command("/usr/bin/agent").build()?;
let pending = cage.spawn_pending()?;
let listener = pending.listen("127.0.0.1:4100".parse()?)?;
let mut running = pending.proceed()?;
std::thread::spawn(move || {
    for connection in listener.incoming() {
        // ... serve the command's request, or carry it elsewhere ...
        # let _ = connection;
    }
});
let status = running.wait()?;
# let _ = status;
# Ok(())
# }
```

The listener belongs to the sandbox's network namespace, and the caller holds
it. Nothing of the caller's runs inside the sandbox, so the command is the
sandbox's only program, and a [`terminate`][`Running::terminate`] reaches the
command itself rather than a relay standing in front of it. Made before
`proceed`, the listener is in place for the command's first connection.

The address is a loopback address, in `127.0.0.0/8` or `::1`, on any port. A
privileged port is as available as any other: a helper process makes the
listener inside the sandbox's user namespace, where it holds
`CAP_NET_BIND_SERVICE`. Only [`Network::Isolated`] gives the sandbox a loopback
of its own, so a sandbox under [`Network::None`] or [`Network::Host`] is refused
with [`Error::ListenRefused`], as is an address that is not a loopback one.

A socket keeps its network namespace alive. The listener therefore keeps the
sandbox's namespace in being until the caller closes it, and once the sandbox
has exited an `accept` on it waits for a connection that cannot come. The caller
closes the listener when its wait returns, and a thread of its own that accepts
is released by a `shutdown` of the listener's socket or by polling it beside a
signal of the caller's.

A Landlock network grant governs `connect` to every TCP port, loopback
included. A sandbox carrying one grants `NetAccess::CONNECT` on the listener's
port, or the command's connection is refused.

`fcage --forward-loopback PORT TARGET` is the command-line form, over the same
call. `PORT` is an `ADDRESS:PORT` or a bare port on `127.0.0.1`. `TARGET` is a
unix socket's absolute path, of any length, or an `ADDRESS:PORT` on the host. The
flag is repeatable, needs the isolated network, and composes with `--netstack`.

A unix target's directory is opened as the run starts, before the command runs,
and held until the run ends. Each connection looks the socket's name up in that
directory and connects to the entry it finds there. A symbolic link at the name
is not followed, and anything but a socket there fails the connection. A target
made again in the directory is found. A directory made again at the target's
path is not: the forward keeps the one it opened.

Keep a unix target, and every directory above it, outside every writable bind.
A command that can write the target's directory can put another socket at its
name. `fcage` then connects to that socket on the command's behalf, outside
every restriction the sandbox has.

Each forward is one thread of `fcage`'s, however many connections the command
makes. It accepts each connection and carries it to the target, each direction
ending on its own: a command that shuts down its sending half still receives the
reply. Its bounds are the network stack's for a published port:

- A forward holds at most 128 connections at once, counting those whose
  connection to the target is still being made. A connection past that is
  reset at once, so the command's first read fails rather than reading an
  empty reply. The first is reported on standard error, and later ones are
  not.
- A connection the target refuses, or does not take within 30 seconds, has
  the command's connection reset. The first such failure is reported on
  standard error, and later ones are not until a connection to the target is
  made again. A unix socket whose accept queue is full is tried again until
  then.
- Each direction holds at most 64 KiB on its way across, so a peer that stops
  reading stalls only the direction toward it.
- A connection holding what a side that has finished sending sent, and moving
  nothing for 100 seconds, is reset: the other side does not read it.
- An idle TCP connection is probed every 25 seconds, and a peer that answers
  three probes with nothing is taken for gone. An idle connection whose two
  sides live is held, half-closed or not: a command may shut down its sending
  half and wait for a reply for as long as the target takes.
- A forward never waits on standard error to report. Its reports go to one
  thread of `fcage`'s that writes them, so a reader that stops reading stalls
  no connection. A report past the 64 still waiting is dropped, and the number
  dropped is reported once the rest are written. The run's end waits for the
  reports to be written.

A connection ends in order once both directions have ended, or once one has and
the side it came from has gone, which leaves the other with the whole of what
was sent to it. Every other end resets it: a failure of either side resets the
other, as the network stack does for a flow, so a peer reading to the end never
takes a cut-off stream for a complete one. A unix target has no reset to read,
and reads an end of stream.
The run's end resets every forwarded connection still open, whatever its peers
are doing, and closes the listener. A connection still being made is abandoned,
and what a connection holds that its peer has not taken is dropped.

## The native stack

With the `netstack` feature, [`NetStack`] is the library's own stack, attached
from inside the caller's own process. It creates and configures
the tap device in the sandbox's namespace, terminates the guest's TCP and UDP
flows in an in-process TCP/IP implementation, and forwards each over an
ordinary host socket. The result is unprivileged outbound IPv4 and IPv6: the
host sees a normal application making connections, and the sandbox sees a
gateway to the world. Connections run the other way only through a port the
caller [publishes](#publishing-a-port).

A stack is built from a [`NetStackBuilder`], attached to a pending launch, and
stopped once the command has finished:

```rust,no_run
# use ferroday_cage::{Cage, NetStack};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let cage = Cage::builder().rootfs("/srv/rootfs").command("/usr/bin/job").build()?;
let stack = NetStack::builder().build()?;

let pending = cage.spawn_pending()?;
let handle = stack.attach(&pending)?; // the tap is up and configured
let mut running = pending.proceed()?; // the command runs with the network live
let status = running.wait()?;
handle.stop()?; // tear the stack down after the command
# let _ = status;
# Ok(())
# }
```

One `NetStack` attaches to any number of sandboxes; each attachment runs its
own pump and configures its guest independently. Their host resources are not
isolated from one another, though — see [Resource model and
tenancy](#resource-model-and-tenancy). [`NetStack::default`] is the default
configuration, ready to attach as-is.

### Defaults

The builder configures the addressing and interface. Within a configured
network the stack always places the gateway at host 2, its nameserver at host
3, and the guest at host 15. Each network is a [`GuestSubnetV4`] or a
[`GuestSubnetV6`], which holds what that plan asks of it when it is made: an
IPv4 prefix of 1 to 27 and an IPv6 prefix of 1 to 120, no bit set past the
prefix, and an ordinary unicast range.

| Setting | Default | Builder method |
|---|---|---|
| IPv4 | on | [`ipv4`][`NetStackBuilder::ipv4`] |
| IPv6 | on | [`ipv6`][`NetStackBuilder::ipv6`] |
| IPv4 network | `10.0.2.0/24` (guest `.15`, gateway `.2`) | [`ipv4_cidr`][`NetStackBuilder::ipv4_cidr`] |
| IPv6 network | `fd00::/64` (guest `::15`, gateway `::2`) | [`ipv6_cidr`][`NetStackBuilder::ipv6_cidr`] |
| MTU, from 576, or 1280 with IPv6 on, to 65,521 | 1500 | [`mtu`][`NetStackBuilder::mtu`] |
| Interface name | `tap0` | [`interface`][`NetStackBuilder::interface`] |
| Host-loopback mapping | off | [`host_loopback`][`NetStackBuilder::host_loopback`], [`host_loopback_port`][`NetStackBuilder::host_loopback_port`] |
| Published ports | none | [`publish`][`NetStackBuilder::publish`] |
| Nameserver | on, asking the host's resolver | [`nameserver`][`NetStackBuilder::nameserver`], [`upstream`][`NetStackBuilder::upstream`] |
| Destination rules | none | [`allow`][`NetStackBuilder::allow`], [`deny`][`NetStackBuilder::deny`] |
| Asking before a refusal | off | [`ask`][`NetStackBuilder::ask`] |

With the `serde` feature the builder is also the stack's profile format: it
serializes and deserializes as the stack specification, for embedding in a
consumer's own configuration. Keys are kebab-case, unknown keys are rejected,
the two networks read and write as `"address/length"` strings, and the `allow` and
`deny` lists hold each rule as its text. Each setting reads back through a
getter named for it, such as [`get_allow`][`NetStackBuilder::get_allow`] for
`allow`. A consumer can then inspect a specification it loaded before it
builds the stack. Asking is the one setting left out of the specification, and a
document that states it is refused.

### The handle owns the stack

[`attach`][`NetStack::attach`] returns a [`NetStackHandle`] that owns the pump
thread serving the tap. The pump holds the tap descriptor open, which pins the
device and, through it, the sandbox's network namespace — so the pump never
observes the sandbox's death on its own. Two rules follow:

- **Wait, then stop.** Wait for the command to finish, then call
  [`stop`][`NetStackHandle::stop`]. `stop` signals the pump, joins it, and
  reports any error the pump ended on. Stopping before the command exits
  simply cuts the network early. The host peer of each connection still open
  is reset, and the guest's side is left to the guest's own timeouts. The
  interface goes as the stack stops, so a connection the command opens after
  that fails at once as unreachable.
- **Dropping the handle is safe.** A dropped handle stops the pump the same
  way and discards its outcome. It never affects the sandbox: a running
  command merely loses connectivity. The stack is an attachment, not a
  lifeline.

[`is_running`][`NetStackHandle::is_running`] reports whether the pump is still
serving the tap — false after `stop`, or on its own if the pump hit an
unrecoverable error, which `stop` then reports.

### Resource model and tenancy

Each attachment bounds what one guest can consume. A guest serves at most 128
concurrent TCP flows of its own and 128 more through its published ports. It
tracks at most 256 UDP flows, and every flow holds a host socket. The TCP caps
count flows in flight rather than connections made. A flow's slot, buffers, and
host socket are released once the exchange has closed on both sides, whichever
closed first. A guest opening and closing connections back to back is therefore
not throttled by the table.

A connection that ends any other way ends with a reset to each peer it has.
That covers a reset from either peer, a host connect that fails, and a flow the
stack reclaims: one that has not established both sides within 30 seconds, or
one where a peer has finished sending and the other stops reading what it sent,
so that the flow moves nothing for 100 seconds. Neither peer is handed an end of
stream for a connection that did not finish, so a cut-off transfer never reads
as a complete one.

What a peer sent ahead of its own reset reaches the other before the reset does.
A server that refuses an upload commonly answers and closes with the rest of the
upload unread, which resets the connection. The guest reads the answer and then
the reset, as a client on the host does.

The buffers behind those flows bound what an attachment holds in memory:

- A TCP flow has 64 KiB each way, so 256 of them hold 32 MiB.
- Each UDP destination port in use has room for eight datagrams of the MTU each
  way, 24 KB at the default MTU. Where 256 flows go to as many ports, they hold
  about 6 MiB. The room grows with the [MTU](#one-datagram-one-packet). At the
  largest, 65,521 bytes, a port has 1 MiB and 256 of them 256 MiB.
- A UDP flow whose [QUIC Initials](#server-names) the stack reads holds at most
  32 datagrams, within 64 KiB, while a ClientHello on it is unfinished. It also
  holds the ClientHellos of four connections, 16 KiB each at most. Where every
  one of 256 flows holds that much, they take about 34 MiB.
- A TCP flow read [for its reports alone](#the-server-a-flow-asks-for) keeps at
  most 16 KiB of what each side sent beside its buffers. It keeps as much again
  of the head or ClientHello it is reading. The guest's 128 take about 7 MiB
  more.
- The names the stack resolved take a few hundred kilobytes at
  [their bound](#names), and more only where they are long. At worst, where a
  deny rule with ports matches the longest aliases each name can have, they take
  65 MiB.
- A TCP connection to the [nameserver](#dns) holds at most 512 KiB of answers,
  those waiting for the guest to read them and those still arriving. With 20 KiB
  of buffers beside each, the nameserver's 16 connections hold 8.3 MiB. Answers
  to datagrams wait in a queue of 64, one packet each at most: about 94 KB at
  the default MTU, and 4 MiB at the largest. Each of the 64 queries in flight
  holds about 8 KiB at most.
- A stack that [asks](asking-before-a-refusal.md) holds at most 64 questions of 4
  KiB each, and the first frame of at most 64 flows. The frames take about 96 KB
  at the default MTU, and 4 MiB at the largest.

Those caps are per attachment, not per process. The pump and every host socket
run in the caller's own process. Several attachments in one process therefore
share one descriptor table and one heap, which the per-guest caps do not
partition. Once the process reaches its `RLIMIT_NOFILE`, a guest that fills its
own budget can starve a co-resident attachment, or the caller's own opening of
descriptors.

The native stack is accordingly intended for one — or a few mutually trusted —
sandboxes per process. A caller that must isolate untrusted tenants from one
another should run each in its own process, or [supply an external
stack](#bring-your-own-stack) whose resource accounting is the operating
system's rather than one shared address space's.

### What the stack forwards

The stack is an egress NAT. A destination it accepts is reached from the host's
own network position and source address. The guest therefore reaches what the
host reaches, the host's network neighbors included. A host service bound to a
wildcard address, `0.0.0.0` or `::`, answers on the host's own addresses. The
guest reaches it there, though its loopback address is refused. A caller bounds
that with [destination rules](#destination-rules).

A [Landlock network rule](hardening.md#landlock-network-rules) bounds TCP
egress by port from inside the sandbox, and the stack carries no connection
past it. Once a stack is attached, the rule is that bound rather than an
addition to the namespace's, so [`attach`][`NetStack::attach`] refuses a sandbox
whose rule the kernel cannot enforce: below Landlock ABI 4, or without the LSM.
Landlock's network rights cover TCP alone. The stack carries UDP to every port
its [destination rules](#destination-rules) admit. Those rules are the bound for
UDP: an allow list, or a `udp:` rule.

Multicast, broadcast, unspecified, loopback, and link-local destinations are
always refused. Refusing loopback keeps the sandbox away from services bound to
the host's `127.0.0.1`.

Link-local covers the cloud metadata services at `169.254.169.254`. Clouds also
serve them at addresses the host routes like any other, so the stack refuses
those by name, and under NAT64's prefix as well:

- AWS's `fd00:ec2::/32`, which holds the metadata service at `fd00:ec2::254`,
  the DNS resolver, and the time service.
- Google Cloud's metadata server at `fd20:ce::254`.
- Oracle Cloud's metadata service at `fd00:c1::a9fe:a9fe`.
- Alibaba Cloud's metadata service at `100.100.100.200`, which serves the
  credentials of an instance's role.
- Azure's WireServer at `168.63.129.16`, which serves the VM agent's goal state
  and certificates, and the platform's DNS resolver. The stack's nameserver
  asks the host's resolver from the host, so its answers still reach the guest.

A metadata service at any other routable address is reachable.

Only TCP and UDP from the guest's own address are carried. A segment or datagram
from any other source is dropped, since no reply to it could be delivered.

A refused TCP connection is answered with a reset, so denial costs the guest
nothing. A refused UDP datagram is dropped. Whether the guest also receives an
ICMP port-unreachable depends on whether the stack holds a socket on that port
for another destination. Read nothing into either outcome. One refusal reaches
the guest by silence rather than by a reset, described below.

Two refusals follow from the same principle. The IPv4 `0.0.0.0/8` block is
refused in full rather than only the unspecified address, and an IPv6 address
that embeds an IPv4 one — the mapped `::ffff:a.b.c.d` and the deprecated
compatible `::a.b.c.d` alike — is refused so that an IPv4 refusal cannot be
re-expressed in the other family. The guest's own subnet is refused too: it is a
private link between the guest and the stack, and forwarding it would send the
guest's on-link traffic to the host's view of those addresses, which collides
with a real LAN wherever the default `10.0.2.0/24` overlaps one.

NAT64's well-known prefix, `64:ff9b::/96`, is how an IPv6-only host reaches IPv4
destinations, through a translator that connects to the IPv4 address in the last
32 bits. The guest reaches what the host reaches, so the prefix is carried. The
embedded address is held to the IPv4 rules, so `64:ff9b::169.254.169.254` is
refused and `64:ff9b::203.0.113.9` is carried. A network-specific translation
prefix looks like any other routable address, and the stack treats it as one.

That subnet refusal is the silent one. Those addresses are on-link from the
guest's point of view, so it resolves a hardware address before it sends a
segment, and the stack answers ARP and neighbor discovery only for the gateway.
Nothing replies, and the connection fails a few seconds later, when the guest's
own address resolution gives up.

### Destination rules

[`allow`][`NetStackBuilder::allow`] and [`deny`][`NetStackBuilder::deny`]
bound where the guest's flows go. Each takes a [`DestinationRule`], parsed from
the text `fcage` and the stack's profile format take as well:

| Rule | Matches |
|---|---|
| `192.0.2.7`, `2001:db8::1` | the address |
| `192.0.2.0/24`, `2001:db8::/32` | every address in the network |
| `example.com` | the name, by way of the stack's [nameserver](#names) |
| `*.example.com` | every name below `example.com`, at any depth, and not `example.com` itself |
| `@local` | every address in a private range or on one of the host's own networks |
| `RULE:443`, `RULE:80,443`, `RULE:8000-8999` | the rule, on those ports alone |
| `tcp:RULE`, `udp:RULE` | the rule, over that transport alone |

An IPv6 address or network with ports is bracketed, as in `[2001:db8::1]:443`.
Unbracketed, its colons are its own and it carries no ports. An address rule
covers TCP and UDP unless a transport says otherwise. A name rule admits TCP
alone, so `udp:` does not qualify one. A name is compared without regard to
case.

A rule in IPv6's mapped form, such as `::ffff:192.0.2.7`, is refused as it is
parsed. The stack refuses that form as a destination under every rule, so the
rule would match nothing. The IPv4 rule is the one to write.

`@local` is the local network, which no fixed address can name. It is the
private ranges and the host's own networks that an allow name rule admits no
address on, as [names](#names) lists them. The stack reads the host's networks
as it attaches. A LAN numbered from a global IPv6 prefix and the host's own
public addresses are therefore among them. It is an address rule like any other,
with transports and ports. `local` alone is a name.

The rules decide a destination together:

- A deny rule that matches refuses it, whatever else matches.
- Once any allow rule is given, a destination no allow rule admits is refused.
- With deny rules alone, a destination no deny rule refuses is carried.
- With no rules, the stack carries what it always has.

So allow rules alone read as "only these", and deny rules alone as "everything
but these":

```rust
# use ferroday_cage::{NetStack, Transport};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
// Only the mirror's network, and only over HTTPS.
let mirror = NetStack::builder()
    .allow("tcp:203.0.113.0/24:443".parse()?)
    .build()?;
assert!(mirror.forwards(Transport::Tcp, "203.0.113.9:443".parse()?));
assert!(!mirror.forwards(Transport::Tcp, "198.51.100.1:443".parse()?));

// Everything but the local network: the private ranges and the host's own
// networks.
let outward = NetStack::builder()
    .deny("@local".parse()?)
    .build()?;
assert!(outward.forwards(Transport::Udp, "198.51.100.1:53".parse()?));
assert!(!outward.forwards(Transport::Tcp, "192.168.1.1:80".parse()?));
# Ok(())
# }
```

A refused destination is refused as the stack refuses any other: a TCP
connection is reset and a datagram is dropped. The stack [reports](#reports)
each refusal, naming the rule that took it. The rules belong to the stack's
configuration, so every attachment of one `NetStack` applies them, and they do
not change while a sandbox runs.

The stack can also [ask its caller](asking-before-a-refusal.md) about a
destination that no rule matches, and hold the attempt for the answer. What the
caller allows holds for that attachment alone, and a deny rule still refuses
without a request.

Some of the stack's behaviour sits outside the rules:

- The refusals above stand under every rule. No rule admits loopback,
  link-local, multicast, a cloud's instance services, or the guest's own
  subnet.
- The gateway's [loopback mapping](#what-answers-and-what-checks-reachability)
  and the [published ports](#publishing-a-port) are grants of their own, and a
  rule neither widens nor narrows them.
- A connection to the [nameserver](#dns) is the stack's own too. The rules
  decide the questions it relays instead, as [names](#names) describes.
- An IPv4 rule covers the address's spelling under NAT64's well-known prefix,
  `64:ff9b::a.b.c.d`, too, since a translator carries a flow there to the IPv4
  address. So does a name rule, for a name resolved to the IPv4 address. A deny
  rule written for IPv4 cannot be passed by way of a translator on that prefix.
  A rule written inside the prefix, such as `64:ff9b::192.0.2.7`, is refused as
  it is parsed, since the IPv4 rule covers both spellings.
- No other prefix says in the address that it embeds an IPv4 one. An IPv4 rule
  does not cover an address under a network-specific translation prefix such
  as `64:ff9b:1::/48`, under 6to4's `2002::/16`, or in the translated form
  `::ffff:0:a.b.c.d`. Where the host reaches IPv4 through one of those, a rule
  of the caller's names the prefix itself.

#### Names

A name rule works through the stack's [nameserver](#dns), which the sandbox's
`resolv.conf` has to name. The nameserver holds each question to the rules
before it relays anything:

- A deny name rule without ports refuses the names it matches.
- Once any allow rule is given, a name no allow name rule matches is refused.
  An address rule admits no name.
- A question for any other name is relayed to the host's resolver.

A refused name is answered NXDOMAIN, and its question never leaves the stack.
Both glibc and musl take NXDOMAIN at once and as final. A refused lookup
therefore fails without a wait and without a retry. Where the guest's resolver reads EDNS,
the answer carries Extended DNS Error 15, "Blocked", with the reason, which
`dig` shows.

The nameserver reads each answer it relays. Every address the answer gives the
asked name, through any aliases on the way, is pinned to that name. A question
for A records pins the IPv4 addresses its answer gives, one for AAAA records the
IPv6 ones, and any other question none. A record's time to live does not end a
pin. Programs hold an address past it, and a content network's records often
live under a minute. A record in the answer for some other name pins nothing.

The stack holds 4,096 pins, a pin being one name at one address. An answer that
pins a name again renews its pin. Past the bound, each new pin evicts the one
taken or renewed longest ago. An address whose pins are all evicted is then one
the stack resolved no name to, as a literal is. That lasts until the guest
resolves the name again.

The aliases themselves, the names an answer's CNAME records lead to, are held to
the deny name rules. A deny rule therefore holds a name under whatever other name
the guest asks for:

- A deny name rule without ports refuses an answer that passes through an alias
  it matches. The question is answered NXDOMAIN, as one for the alias itself is,
  with the alias in the reason. That holds for an answer of any type and any
  response code, with addresses or without. A name's IPv4 and IPv6 lookups are
  therefore refused alike.
- A deny name rule with ports leaves the answer, and refuses the flows on those
  ports to its addresses.
- An answer the stack cannot read whole may pass through a name no rule was
  shown. Its aliases run past sixteen, or a record or an alias in it does not
  read. Under a deny name rule its question is answered SERVFAIL, or sent to TCP
  where the resolver cut the answer to fit a datagram.
- A response that does not repeat the question, holding none, several, or
  another, is no answer to it, and glibc discards one. Under any rules or none,
  its question is answered SERVFAIL.

No allow rule is asked of an alias. A name's aliases are its zone's to choose,
and an allow rule's grant is of the names the guest asks for.

A flow is then held to the names pinned at its address:

- An allow name rule admits a TCP flow to an address pinned to a name it
  matches.
- It admits no UDP flow there. A QUIC client falls back to TCP.
- It admits no address in a private range: `10.0.0.0/8`, `172.16.0.0/12`,
  `192.168.0.0/16`, `100.64.0.0/10` and `fc00::/7`. Nor does it admit one in a
  block no global route reaches that a network can route within itself:
  `192.0.0.0/24`, `198.18.0.0/15`, `240.0.0.0/4` and `fec0::/10`. A name anyone
  can register can be resolved to the host's own network, and a wildcard over
  such names would otherwise reach it.
- It admits no address on the host's own networks either, as they stand when
  the stack attaches. Each address the host's interfaces hold counts, with the
  network its prefix makes of it. So does each network any of the host's routing
  tables reaches without a gateway. That covers a LAN numbered from global
  addresses, whether its prefix is an address's or a router's advertisement, and
  the host's own public address, where a service bound to every address answers,
  whatever routes it has. A tunnel's default route is no network of the host's,
  whole or in the halves some tunnels give it in. A network the host joins later
  is not among them.
- A deny name rule refuses a flow on its ports to an address pinned to a name it
  matches, or reached through an alias it matches. It refuses both transports,
  unless `tcp:` qualifies it. It refuses a QUIC connection on a UDP flow that
  asks for such a name too, wherever its address was learned ([server
  names](#server-names)).

The stack asks the kernel for the host's own networks over rtnetlink, in the
network namespace of the thread that attaches it. An attachment that cannot read
them all fails with [`NetStackError::OwnNetworks`] rather than leave one out. A
service whose address families are restricted needs `AF_NETLINK` among them for
an allow name rule or an `@local` rule. An `@local` rule matches these networks
and the private ranges.

A flow is held to the names pinned as it opens: a TCP flow at its connection
attempt, and a UDP flow at its first datagram. It keeps that decision while it
lasts, whatever is pinned at its address later.

An address rule admits what a name rule leaves out. Under allow rules, the stack
refuses a flow to an address it resolved no name to, unless an address rule
admits it. Such an address is a literal, or one the guest learned from a
resolver of its own. Under deny rules alone such a flow is carried. A deny name
rule then holds only where the guest resolves through the stack, or names the
server on the flow ([server names](#server-names)).

Under any name rule, the nameserver answers a question for a name's HTTPS or
SVCB records with none. Those records carry the keys a client encrypts its
server name with. A question for every type, `ANY`, or for a zone, `AXFR` or
`IXFR`, is answered with none as well, since its answer would hold them. An
answer to any other question is relayed as it stands, whatever its sections
hold. A client that comes by the keys another way has its ClientHello refused
on a flow the stack [reads](#server-names).

[`build`][`NetStackBuilder::build`] refuses `*`, and a wildcard over the names
under one label such as `*.com`, as an allow rule, since either admits nearly
every name. The refusal guards against an obvious mistake and judges the
wildcard's shape, not its zone. An allow wildcard admits every name under it,
whoever registers or hosts that name. A wildcard over a public suffix of more
than one label builds and admits every registrant below it. `*.co.uk`,
`*.github.io` and one over a cloud provider's zone of customer names are all
such wildcards.

`build` also refuses an allow name rule where the nameserver is turned off,
since nothing then resolves the names it admits by. Both refusals are
[`NetStackError::RuleInvalid`]. A deny name rule builds without the nameserver,
and refuses the servers flows ask for. Parsing refuses a name whose last label
is a number, such as `2130706433` or `127.1`, since some resolvers read such a
name as an address.

#### Server names

Several names share an address wherever a content network serves them, and the
name a client sends picks the site. Under name rules the stack therefore reads
the server a TCP flow's first bytes ask for before it forwards anything the
guest sent:

- **TLS**: the server name of the ClientHello, read across as many records as it
  spans. First bytes are TLS where they begin a handshake record or an alert, of
  any version below `0x1000`, as Go's server reads them. Only the flow's first
  ClientHello is read.
- **HTTP/1**: the `Host` header, and the host of an absolute or a `CONNECT`
  target, of [each request](#http-connections) on the connection.
- **A PROXY protocol header** is refused rather than carried. A balancer writes
  one ahead of what its client sent, and no client writes one. A server that
  takes one reads the request or the ClientHello behind it.
- **Anything else** is carried as it stands. Its address was admitted when the
  guest connected. SSH to a Git host is the common case, and Git's own protocol
  is another. Whether bytes that open with a method are an HTTP request is
  judged as a lenient server judges it, so those one reads as a request are not
  carried unread, but for the two kinds named below. A protocol that opens with
  a word and a space, as a method would be, is held until it sends a line feed.

Under a deny name rule that covers UDP, the stack also reads the server each
QUIC connection on a UDP flow asks for. HTTP/3 runs over QUIC. A client opens a
connection with Initial packets, which carry its ClientHello. Anyone on the
path derives the keys that protect them from the connection ID the client
chose. The stack opens them as a server does, and reads the ClientHello as it
reads one over TCP:

- Every datagram of the flow is read, not only its first, since a server takes
  a new connection's Initial from any datagram on a flow. Each Initial a
  datagram holds is read, of QUIC version 1 or 2, whatever connection it names.
- A ClientHello is put together from as many Initials as carry it, in whatever
  order they and their frames arrive. While one is unfinished, every datagram of
  the flow waits, 32 at most within 64 KiB. Once the server is admitted, they
  are forwarded in the order they came. A client sends a ClientHello with a
  post-quantum key share in two datagrams.
- A later Initial of a connection the stack has read must carry the bytes of its
  ClientHello the stack read, wherever it carries them again.
- A datagram that holds no Initial of either version is carried as it stands.
  So are the packets a connection sends after its handshake, its other
  handshake packets, a packet of another version, and any other protocol.

The server is held to the rules on the flow's port:

- On a flow an allow name rule admitted, an allow name rule must admit the
  server too. A client that names no server is admitted by the name it
  resolved. That is a ClientHello without a server name, or a request without a
  `Host`. An address as the host is admitted only where it is the flow's own
  destination.
- On any flow it reads, a deny name rule refuses the server it matches.
- A flow an address rule admitted is held to the deny rules alone, since the
  address is the grant.

The stack holds the guest's bytes, not the connection. The host connect starts
when the guest's does, and a server that speaks first is heard at once.

A guest that has begun a ClientHello or a request must finish it within ten
seconds, or the flow is reset. So must one that has begun a line of a request's
framing, a chunk's size or a trailer. One that sends nothing is held to no
deadline. Nor do the ten seconds run while bytes the stack let through ahead of
the unfinished ones wait for the host to take them. A ClientHello not whole
within the stream's first 16 KiB, its records' headers counted, or a request
head within 16 KiB, is refused.

A QUIC connection whose ClientHello is unfinished ten seconds after the flow
began to hold for it is refused. The datagrams held are dropped.

A refusal of the first bytes is answered in the flow's own protocol, and the
flow is then closed:

| | TLS | HTTP |
|---|---|---|
| The rules refuse the server | alert `unrecognized_name` | `403 Forbidden` |
| The stack does not read the server | alert `decode_error` | `400 Bad Request` |

The alert is sent in the clear, as a server's own is before any key is agreed.
The HTTP response's body says why, in one line.

A QUIC connection refused is answered with a server Initial that closes it. Its
crypto error carries the same alert, `0x170` for `unrecognized_name` and `0x132`
for `decode_error`, and its reason says why. An Initial the stack could not open
is not answered. The flow carries on with the rest of what the guest sends, and
drops the refused connection's Initials when the client sends them again. Clients report the alert in
their TLS library's words:

- OpenSSL, under curl, Python and Node: `tlsv1 unrecognized name`.
- GnuTLS, under git on Debian and Ubuntu: `The server name sent was not
  recognized`.
- Go: `tls: unrecognized name`.

The stack refuses a ClientHello or a request a server could read another server
from than the stack would:

- A ClientHello naming two servers, or one whose first record carries a
  version other than TLS's, which no client writes and Go's server still reads.
- A ClientHello whose server name is an address, which RFC 6066 does not let a
  client send.
- An alert ahead of the ClientHello. Go's server and rustls pass over a warning
  alert there and read the ClientHello behind it. No client sends one.
- A ClientHello carrying Encrypted Client Hello, or Encrypted SNI before it. A
  server holding the key serves the name encrypted inside, which the stack
  cannot read. A browser without a key commonly sends a GREASE extension in its
  place, made to look like a real one, and that is refused the same way, so a
  browser's TLS is refused on a flow the stack reads.
- A request line opened by whitespace, spaced by anything but spaces and tabs,
  holding a control byte, or with more words than a method, a target and a
  version. So is one holding a byte outside ASCII that a server decoding the
  line as Latin-1 reads as a space, `0x85` or `0xa0`. A target written in raw
  UTF-8 can hold one. Clients percent-encode such a target.
- A line of a method and an absolute target whose third word names no HTTP
  version. A lenient server reads it as a request for the host the target
  names. RTSP's and ICAP's request lines are of this shape, so neither protocol
  is carried on a flow the stack reads.
- A header folded onto a further line, or a carriage return that ends no line.
- A head with lines that end in a line feed alone, and others in a carriage
  return and a line feed.
- Two `Host` headers, or user information in a target.
- HTTP/2 without TLS, whose host is in compressed headers.
- A PROXY protocol header, of either version, ahead of anything.
- A request two servers could find the end of in [different
  places](#http-connections).

The stack refuses a QUIC connection whose Initial it does not read:

- An Initial no key of its connection ID opens.
- An Initial that carries a frame no Initial carries.
- A ClientHello two of its frames disagree on, or one not whole within its first
  16 KiB or the flow's 32 datagrams.
- A connection opened beside four whose ClientHello is still being read.

A ClientHello in an Initial is held to the rules above, as it is over TCP.

A name rule is only as strong as the tie between a name and the site a flow
reaches:

- Inside TLS the stack sees neither the HTTP host nor anything after the
  ClientHello. A client can name an admitted server and ask it for another site,
  which is called domain fronting. It reaches that site wherever the content
  network still routes such a request. A name rule over a large content network
  or cloud host is weaker than it reads.
- A server that answers a request without reading the body it declares, and
  keeps the connection, can take that body for the next request. The stack
  carries the body unread.
- On plain HTTP the stack reads the server from the `Host` header and the
  target. A server, or a proxy in front of one, can route by `X-Forwarded-Host`
  or by `Forwarded: host=`. One that does takes the site from a header the stack
  does not read.
- A request is recognized by its method, a token as HTTP has it. A server that
  takes any word as a method, as Python's `wsgiref` does, reads a request from
  bytes the stack carries as another protocol's. So does one that takes any line
  of two words as a request line, as Python's waitress does.
- Only the first ClientHello of a TLS connection is read. A server that answers
  it with a HelloRetryRequest receives a second, which is carried unread. TLS
  1.3 has the client repeat its server name there, and a hostile client need
  not. So it is for a QUIC connection.
- The stack reads QUIC versions 1 and 2. A server that speaks another version,
  a draft or one still to come, reads a ClientHello the stack carries unread.
- A QUIC connection is held to the rules only where a deny name rule covers UDP
  on its flow's port. A rule that `tcp:` qualifies holds none.
- An alias is held to the deny rules where the upstream's answer writes it. A
  zone that gives another name's addresses as its own, as some DNS services
  flatten an alias, names no alias for a rule to match.
- A guest can spell data into names below an admitted wildcard, and those
  questions reach that zone's own servers. Questions for every name the rules
  refuse stay in the stack.

#### HTTP connections

An HTTP/1 connection asks for a server with each request it carries. The stack
reads every one of them on a flow it holds. Each request's head waits until it
is whole and decided, as the first does. The body after it is forwarded as it
comes.

A later request the rules refuse, or the stack does not read, resets the flow on
both sides. The server can still be answering the requests before it, so the
stack does not answer it.

Where a request ends is decided strictly, since a server that finds the end
elsewhere reads a request the stack did not. The stack refuses:

- A body framed by two headers, or by a `Transfer-Encoding` other than `chunked`
  under HTTP/1.1. So is one framed by a `Content-Length` that is not a plain
  number or writes a zero before its digits. Either name written with an
  underscore is refused too.
- A body under any method but `POST`, `PUT`, `PATCH`, `QUERY`, and the WebDAV
  methods that carry one. Those of WebDAV's versioning, ordering, access
  control, calendar, search and binding extensions are among them. Servers
  commonly answer a `GET`, a `HEAD`, a `DELETE` or an `OPTIONS` without reading
  one.
- A head that declares a body and ends its lines in a line feed alone.
- A chunk whose size is not a hexadecimal number of at most eight digits below
  2 GiB. So is one whose size is followed by anything but an extension of
  printable ASCII characters and spaces right behind it.
- A line of the framing that does not end in a carriage return and a line feed.
  So is a trailer that names a host or frames a body.
- Bytes after a request that begin none. A protocol that opens with an HTTP
  request and goes on in one of its own is refused where it does.

Two requests can take a connection out of HTTP. What the guest sends after either
waits on the server's answer:

- **`CONNECT`**, to an HTTP proxy. Its target's host is held to the rules on the
  flow's own port, the proxy's, as every server a flow asks for is. It is not
  held on the port the target names. So `deny example.com:443` does not refuse a
  tunnel to `example.com:443` through a proxy on port 3128, and
  `allow example.com:443` does not admit one. A `2xx` answer opens the tunnel,
  which is carried as it stands, unless it opens with an HTTP request. That is
  read, and those after it, since a server that is no proxy can answer a
  `CONNECT` as it answers any request.
- **`Upgrade: websocket`**, on a `GET`. A `101` answer begins the WebSocket, which
  is carried as it stands.

Any other answer leaves the connection HTTP, so a client can repeat a `CONNECT`
with the credentials a proxy asks for. To find the answer, the stack accepts such
a request only as a connection's first, or after others of its kind. A request to
upgrade to any other protocol is refused. That includes `h2c`, HTTP/2 without
TLS. A client that offers it by default, as Java's `HttpClient` does, needs to be
set to HTTP/1.1.

#### What the rules leave to the caller

The rules bound the flows the guest sends through the stack. A sandbox can have
other ways out, which the stack never sees:

- A socket in a directory bound into the sandbox, such as a service's unix
  socket. [`landlock_resolve_unix`](hardening.md#landlock-and-unix-sockets)
  refuses connections to the pathname sockets in view.
- The host's `/run`, which holds the sockets of its resolver and its message
  buses. [The host's own root](how-the-sandbox-is-built.md#the-hosts-own-root)
  hides it, and a `reveal` of it brings them back.
- A [listener on the sandbox's loopback](#a-listener-on-the-sandboxs-loopback),
  the gateway's loopback mapping, and a published port. Each is a grant of the
  caller's own.
- A device node a bind brings into view. On [the host's own
  root](how-the-sandbox-is-built.md#the-hosts-own-root) a device opens only
  where a bind names it. A bound `/dev/vhost-vsock` would carry connections to
  the host's vsock services, and the [network
  filter](how-the-sandbox-is-built.md#the-network-filter) refuses the requests
  that let it.

The stack decides by address, by name, and by each server a flow asks for. It
does not open TLS, so it holds no rule on a path, a method or a
header, and adds no credentials to a request. Those need the caller's keys and
certificate trust. A caller that needs them runs a proxy of its own. It gives
the sandbox that proxy through a listener on its loopback, or admits it with an
address rule.
[Confining an agent's tool commands](agent-tools.md) shows a listener beside a
stack bounded to package registries.

### Reports

The stack reports each decision it takes about a flow of the guest's. A flow is
a TCP connection attempt, or the datagrams between one port of the guest's and
one UDP destination. A [`NetStackReport`] names the transport, the guest's end,
and the destination, with the name the nameserver resolved to the destination's
address where it resolved one. It then says what admitted the flow or why the
stack refused it:

- A [`FlowAdmission`] says what admitted the flow: no rule refuses it, a named
  allow rule admits it, or the gateway's loopback mapping carries it. It can also
  name a rule the caller allowed during the run.
- A [`FlowRefusal`] says why the stack refused it: no allow rule admits it, or a
  named deny rule refuses it. A name rule's refusals say no name was resolved to
  the address. Otherwise they name the rule that leaves out a UDP flow or a
  private address. A refusal of what a flow asks for names the server, or says
  why the stack does not read it.
  Otherwise it names the kind of destination the stack always refuses, or says
  the stack already carries all the flows it holds. A stack that
  [asks](asking-before-a-refusal.md) has more to say: the caller refused the rule,
  no answer came in time, or too much else waits for one.

The nameserver's questions are reported too, each once: relayed to the host's
resolver, refused, or answered with no records under name rules. A question's
report names the guest's end, the name, the record type, and the decision. A
question whose answer passes through an alias a deny rule refuses is reported a
second time, refused.

A server the stack reads a flow to ask for is reported as well; see [The server
a flow asks for](#the-server-a-flow-asks-for). So is each request the stack makes
of its caller, as [`DestinationAsked`][`NetStackReport::DestinationAsked`].

A report writes as one line:

```text
carried tcp from 10.0.2.15:41236 to 192.0.2.7:443 (example.com): the allow rule example.com admits it
read tcp from 10.0.2.15:41236 to 192.0.2.7:443 (example.com): it asks for www.example.com
refused the AAAA question for example.net from 10.0.2.15:53140: no allow rule admits it
```

[`take_reports`][`NetStackHandle::take_reports`] hands over the receiving end, a
[`Reports`], which a thread of the caller's reads:

```rust,no_run
# use ferroday_cage::{Cage, NetStack};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let cage = Cage::builder().rootfs("/srv/rootfs").command("/usr/bin/job").build()?;
let stack = NetStack::builder()
    .allow("tcp:203.0.113.0/24:443".parse()?)
    .build()?;
let pending = cage.spawn_pending()?;
let mut handle = stack.attach(&pending)?;
let reports = handle.take_reports().expect("the reports are not yet taken");
let reader = std::thread::spawn(move || {
    while let Ok(report) = reports.recv() {
        if report.is_refusal() {
            eprintln!("{report}");
        }
    }
});
let mut running = pending.proceed()?;
let status = running.wait()?;
handle.stop()?;
reader.join().expect("the reader finishes");
# let _ = status;
# Ok(())
# }
```

A flow is reported once. A refused TCP attempt is answered with a reset, so the
guest does not repeat it. A refused UDP flow is reported at its first datagram.
It is reported again only after the guest has sent it nothing for two minutes,
as an idle flow expires. A TCP flow refused for what it asks for was carried
when the guest connected, and is reported a second time, refused. A UDP flow is
reported refused for each QUIC connection on it refused.

A flow the stack admits and cannot open on the host is not reported. That is one
to a protocol the host has no route for, say, or one the process has no
descriptor left for. The guest's attempt is reset, or its datagram dropped, as
the host's own refusal would have it. [`NetStack::forwards`] answers by the rules, so it
answers `true` for such a destination.

The pump never waits on the reader. Its queue holds 1024 reports, and a report
it has no room for is dropped and counted, which
[`dropped`][`Reports::dropped`] answers. A caller that never takes the
reports pays for the queue and nothing more. Dropping the receiving end stops
the stack making them. The reports end once the stack has stopped and
every queued report has been read, so a thread reading them ends after `stop`.

A command can fill the queue faster than a reader empties it, as with a new
server in each short request of one connection. A refusal can then be among the
reports dropped.

The stack's own grants are not reported: the connections a published port
accepts, and a connection or datagram to the nameserver. Its questions have
reports of their own.

A stack with no rules reports every flow it carries, with the name its
nameserver resolved for the destination. Its reports are therefore the list an
allowlist starts from, once they say which server each flow asks for. `fcage`
[writes one from them](#learning-an-allowlist).

#### The server a flow asks for

The name in a flow's report is the one last resolved to its address. Names on a
content network share addresses, so it can be another site's than the one the
client connected for. `pypi.org` and `files.pythonhosted.org` are two such
names. What the guest sends on the flow says which, in the way [Server
names](#server-names) sets out, and the stack reports it once it has read it:
[`ServerAsked`][`NetStackReport::ServerAsked`] carries the flow, the name its
other reports give, the server, and whether the stack resolved the server to the
flow's address.

The server is what the guest wrote, and a guest can ask any address for any
name. Where the stack did not resolve the server to the address, the report is no
evidence that the flow reached it. A flow through a proxy is one such case.

Each flow reports a server once, however many of its requests ask for it. The
stack remembers 16 servers of a flow, and past them reports one it has forgotten
again. A flow that names no server makes no such report.

The stack reads the flows a name rule holds, and reports each server the rules
admit. [`report_servers`][`NetStackBuilder::report_servers`] has it read every
other flow the guest opens too, whatever the rules, with these differences from a
flow it holds:

- Nothing waits. What the guest sends goes to the host as it comes, and is read
  once the host has taken it.
- Nothing is refused or answered. What the stack does not read is carried, and
  goes unreported. A ClientHello that carries Encrypted Client Hello is one, and
  browsers commonly send a decoy of it in every ClientHello. A QUIC ClientHello
  unfinished at the bounds a held flow has, ten seconds or 32 datagrams, is
  another, unless the client sends it again.
- What a client sends behind a `CONNECT` or a request to upgrade is read once the
  host has answered. Past 16 KiB sent ahead of that answer, the flow is read no
  further. Nor is it where a client sent several such requests at once and the
  answers arrive together.

### What answers, and what checks reachability

The stack holds the gateway's address in each family, and the nameserver's where
it serves one. It answers address resolution and ICMP echo for those and no
other. That is narrower than it sounds, because the interface accepts packets
for every destination so that routed traffic reaches its sockets, and accepting
a packet and answering for its address are the same question to the underlying
stack. The pump asks the narrower one instead: an address-resolution request or
an ICMP echo request naming an address the stack does not hold is dropped before
the interface can answer it.

The interface's error replies are not held to those addresses. A packet of a
protocol the stack does not carry, such as SCTP, is answered with ICMP
protocol-unreachable, or in IPv6 with a parameter problem. The answer comes in
the name of whatever destination the packet was sent to, so the guest's
connection fails at once. Nothing leaves the host for it, and nothing is
reported.

The stack answers ICMP echo for the addresses it holds, and a sandboxed command
cannot send one. `ping` needs a raw socket or an ICMP datagram socket, and the command holds
no capability over the sandbox's network namespace and is outside that
namespace's `ping_group_range`, so `ping` is refused in every sandbox, with a
stack attached or without one; [what the command gives
up](how-the-sandbox-is-built.md#what-the-command-gives-up) explains why. A
refused `ping` says nothing about the stack. A TCP or UDP connection is the
reachability check, since those are what the stack forwards: a connection to a
destination reports whether that destination answers.

The gateway address is the one deliberate exception. With
[`host_loopback(true)`][`NetStackBuilder::host_loopback`], a connection to the
gateway (`10.0.2.2` or `fd00::2` by default) is forwarded to the host's
`127.0.0.1` or `::1`, port preserved — the conventional way to reach a
host-local service, granted explicitly rather than by opening the whole
loopback range.

[`host_loopback_port`][`NetStackBuilder::host_loopback_port`] grants the same
mapping one port at a time. A command that needs the host's database and
nothing else names that database's port, and every other port of the gateway
stays refused. The two combine, so `host_loopback(true)` beside a named port
maps every port. TCP and UDP are mapped alike.

The mapping lands on that one address, so it reaches a host service only if the
service is bound there. A service on another loopback address is not reached,
and systemd-resolved's `127.0.0.53` stub is the case that catches people out:
it is a loopback destination like any other, so the guest cannot address it
directly, and the gateway mapping goes to `127.0.0.1` where the stub is not
listening.

### Publishing a port

Everything above is the guest reaching out. [`publish`][`NetStackBuilder::publish`]
runs a connection the other way, for a server inside the sandbox, such as a
development web server. The stack listens on a host address, and carries each
connection it accepts to a TCP port of the guest's:

```rust,no_run
# use ferroday_cage::{Cage, NetStack};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let cage = Cage::builder().rootfs("/srv/rootfs").command("/usr/bin/server").build()?;
let stack = NetStack::builder()
    .publish("127.0.0.1:8080".parse()?, 80)
    .build()?;
let pending = cage.spawn_pending()?;
let handle = stack.attach(&pending)?;
let mut running = pending.proceed()?;
// http://127.0.0.1:8080/ on the host reaches port 80 in the sandbox.
let status = running.wait()?;
handle.stop()?;
# let _ = status;
# Ok(())
# }
```

A published connection reaches the guest from the gateway address, on the
guest's address of the listener's family. A guest with nothing listening on the
port refuses it, and the stack resets the host side. Once both ends are up, a
published connection is forwarded like any other flow, with the same
half-closes and the same deadlines. It counts against a budget of its own, 128
published connections at once. The stack resets a connection past that on the
host side, so its peer's first read fails rather than reading an empty reply.
A peer holding published connections open cannot crowd out the guest's own
connections, nor the guest's crowd out the published ones.

The host address decides who can connect. `127.0.0.1` admits the host's own
processes, and every local user's process is among them. `0.0.0.0` or `::`
admits whatever reaches the host over the network. The stack listens where it is
told and imposes nothing further.

`attach` binds the listeners, so an address that something else holds fails
there, as `NetStackError::Publish`. Port 0 has the kernel choose a free one, and
[`NetStackHandle::published`] reports the address each listener is bound to.
Publishing covers TCP. A UDP service inside the sandbox is not reachable from
the host.

### One datagram, one packet

The stack does not fragment IP packets, in either direction. A UDP datagram
therefore has to fit in a single packet: the MTU less the family's IP header
and UDP's own eight bytes, so 1472 bytes over IPv4 and 1452 over IPv6 at the
default 1500-byte MTU. A larger reply from a host peer is dropped rather than
delivered in part, and a larger datagram from the guest never leaves it, since
the guest's own kernel fragments what it cannot send whole.

This matters mostly for DNS. A resolver that advertises a large EDNS receive
buffer asks for answers too long for one packet. Diagnostic tools commonly
advertise 4096 bytes, and DNSSEC answers do reach that size. The stack's
own [nameserver](#dns) answers such a query truncated, and the guest's resolver
asks again over TCP. A guest that asks a resolver past the stack directly gets
no such answer: the reply is dropped, and the guest sees a timeout rather than
an error. Raise the MTU with [`mtu`][`NetStackBuilder::mtu`] if the guest needs
larger datagrams from such a resolver, or configure the resolver for a smaller
EDNS buffer.

TCP is unaffected: the stack terminates the guest's connections, so each side
segments to its own path. The stack sends on what it has at once. Small writes
are held back only where the sender's own program leaves Nagle's algorithm on.

### DNS

The stack serves the guest's DNS. Its nameserver answers on port 53, over UDP
and TCP, at host 3 of each network: `10.0.2.3` and `fd00::3` by default, the
addresses [`nameservers`][`NetStack::nameservers`] returns. It relays each query
to a resolver of the host's and the answer back. That resolver is the first
nameserver the host's `/etc/resolv.conf` names when the stack attaches. Where
the file names none, the stack asks `127.0.0.1`, as the host's C library does.
[`upstream`][`NetStackBuilder::upstream`] names another, on any port.

The stack's sockets are the host's, so a resolver on the host's loopback is
reached, though the guest's own connections to loopback are refused. A host
running systemd-resolved names only its `127.0.0.53` stub, which is the common
case. A cloud host's link-local resolver is reached the same way. The stub then
resolves for the sandbox as it does for the host, split DNS and VPN routes
included.

The sandbox's `resolv.conf` has to name the nameserver for the guest to ask it.
[`CageBuilder::nameservers`] places one, a file of the sandbox's own, under the
same rules as the library's other managed mounts:

```rust,no_run
# use ferroday_cage::{Cage, NetStack};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let stack = NetStack::default();
let cage = Cage::builder()
    .rootfs("/srv/rootfs")
    .nameservers(stack.nameservers())
    .command("/usr/bin/job")
    .build()?;
let pending = cage.spawn_pending()?;
let handle = stack.attach(&pending)?;
let mut running = pending.proceed()?;
let status = running.wait()?;
handle.stop()?;
# let _ = status;
# Ok(())
# }
```

Under [destination rules](#names), the nameserver answers a question for a name
the rules refuse itself. The addresses its answers give are what a name rule
admits a flow by.

Each query goes upstream on a socket of its own, over the transport the guest
asked on. It goes under a transaction id the stack draws for it. A datagram from
the resolver's address under any other id is passed over. The id the guest
chose, which the guest knows, therefore cannot carry a forged answer.

The query goes with its CD bit clear, so a resolver that checks DNSSEC
signatures checks them for the answers the stack pins. Its other flags and its
additional records go as the guest wrote them. So do the EDNS options of its OPT
record, a Client Subnet option among them, which a resolver can pass to the
servers it asks. The answer comes back under the guest's id and CD bit.

A query that carries records in its answer or authority section, or sets the
TC bit, is answered FORMERR and goes no further. No resolver's query carries
either.

An answer too long for one packet is answered truncated, which sends the
guest's resolver to TCP. The nameserver relays at most 64 queries at once, each
given up after five seconds, and serves at most 16 TCP connections. A datagram
past those bounds is dropped, and a query on a TCP connection is answered with
SERVFAIL. So is a query the resolver refuses.

Where the stack [asks](asking-before-a-refusal.md), the guest's resolver waits
far longer before it repeats a query. The nameserver therefore sends a datagram's
query to the resolver a second time once five seconds have passed. It answers
SERVFAIL after five more.

[`nameserver(false)`][`NetStackBuilder::nameserver`] turns the nameserver off.
Host 3 is then refused, as the rest of the guest's subnet is. The sandbox
resolves through whatever its `resolv.conf` names that the stack forwards to.
[`forwards`][`NetStack::forwards`] answers that for each address, by the stack's
own rules.

### One namespace move, on a helper process

Joining the sandbox's network namespace requires `CAP_SYS_ADMIN` in the
caller's own user namespace as well as the target's, and acquiring that means
entering the sandbox's user namespace first — which the kernel refuses to a
multithreaded process. `attach` therefore does its namespace work on a
freshly forked, single-threaded helper process, which joins the user and
network namespaces, creates and configures the tap, hands the descriptor back,
and exits. The caller's own threads never change namespace. This is internal
to `attach`; a consumer sees only the call.

### The command line

The [`fcage`](quick-start.md) tool exposes the native stack with `--netstack`:

```sh
fcage --rootfs ./alpine --netstack /usr/bin/wget -qO- http://example.org
```

Every builder setting has a flag. `--netstack-cidr` and `--netstack-cidr6` set
the two networks, and refuse one the subnet's type refuses as the command line
is read. `--netstack-mtu` and `--netstack-interface` set the tap itself, and
`--netstack-host-loopback` maps the gateway address onto host `127.0.0.1`.
`--netstack-no-ipv4` and `--netstack-no-ipv6` run one protocol alone, for a host
or a workload where the other is unwanted; turning both off is refused, there
being no stack left to attach.

A profile's `[netstack]` table holds the same settings in the stack's own
format, and `--netstack` attaches the stack it configures. The flags compose
with it as with the rest of a profile, as [Profiles at the command
line](profiles.md#profiles-at-the-command-line) sets out. A policy can
therefore live in the profile beside the sandbox it bounds:

```toml
[netstack]
allow = ["index.crates.io:443", "static.crates.io:443"]
```

Without `--netstack` the table is unused, and `fcage` says so. A run whose
table holds destination rules is refused where its network is the host's, with
`--share-net` or `network = "host"`, since no rule holds there.

`--netstack-upstream ADDRESS` has the nameserver ask another resolver, on port 53
or on the port of an `ADDRESS:PORT`, and `--netstack-no-nameserver` turns the
nameserver off. `--netstack-allow RULE` and `--netstack-deny RULE` give the
[destination rules](#destination-rules), by address or by name, each as often
as needed. `--netstack-host-port PORT` maps one port of the gateway onto
host loopback.

Under destination rules, `fcage` writes each refusal the stack
[reports](#reports) on standard error, so the command's caller reads why a
connection failed:

```text
fcage: the network stack refused tcp from 10.0.2.15:41234 to 192.0.2.1:443: no allow rule admits it
```

`--netstack-log` writes every report, the flows the stack carries and the
questions it relays too. With no rules that is a log of where the sandbox goes,
by name. `--netstack-report-servers`, which requires `--netstack-log`, adds the
server each flow asks for, which the stack [reads from the
flow](#the-server-a-flow-asks-for). The log then tells apart the names that share
an address:

```text
fcage: the network stack read tcp from 10.0.2.15:41236 to 192.0.2.7:443 (example.com): it asks for www.example.com
```

`--netstack-learn FILE` [writes the allow rules](#learning-an-allowlist) that
admit what a run reached. `--netstack-ask SOCKET` has a person or a program [decide
while the command runs](asking-before-a-refusal.md).

`--netstack-publish HOST GUEST_PORT` publishes a guest port, where `HOST` is an
`ADDRESS:PORT` or a bare port on `127.0.0.1`. A publication on port 0 has
`fcage` report the port the kernel chose, on standard error, before the command
starts.

`--netstack` names the stack's nameserver in the sandbox's `resolv.conf`,
through [`nameservers`][`CageBuilder::nameservers`], under every root, the
host's own included. `--nameserver ADDRESS` names other servers in its place.

`--no-resolv-conf` opts out, and so does `--no-managed-mounts`, whose promise is
that the sandbox carries exactly the mounts the command line names. A profile
setting either toggle, or naming nameservers, governs it the same way. A mount
of the caller's own onto `/etc/resolv.conf` replaces the file rather than
sitting under it, whether `--bind`, `--ro-bind` or `--raw-mount` made it. So
does a host directory bound over `/etc`. These are the rules every managed
`resolv.conf` follows, read from
[`get_resolv_conf`][`CageBuilder::get_resolv_conf`].

With `--netstack-no-nameserver` nothing is named, and the sandbox keeps the
`resolv.conf` its rootfs ships. The flag conflicts with `--share-net` and with
`--restrict`.

#### Learning an allowlist

`--netstack-learn FILE` runs the command once and writes the allow rules that
admit what it reached, as a `[netstack]` table:

```sh
fcage --rootfs ./alpine --netstack --netstack-learn learned.toml -- ./fetch.sh
```

```toml
[netstack]
allow = [
    "files.pythonhosted.org:443",
    "pypi.org:443",
    # No server was read on a flow to it, which a name rule can refuse. This is the name last resolved to the address, which others can share.
    "git.example.org:22",
]
```

`--profile learned.toml --netstack` then holds a run to them. Given after another
profile, the file [adds its rules](profiles.md#profiles-over-profiles) to that
one's.

The list is for review. The run is held to no allow rule, so the list has
whatever the command asked for, wanted or not. Learn from a command whose inputs
are already reviewed. A profile's own allow rules are set aside for the run,
which `fcage` says, and `--netstack-allow` is refused. Deny rules hold, from the
profile and from `--netstack-deny`. What they refuse is not listed, and they are
not written to the file.

Each rule is one name or one address, on one port:

- A flow is listed by the server it asks for. Where the stack did not resolve
  that name to the flow's address, as behind a proxy, the name that led there is
  listed too.
- A TCP flow that asks for no server the stack reads is listed by the name last
  resolved to its address, with a comment. A ClientHello that carries Encrypted
  Client Hello is one of these, and a name rule [refuses it](#server-names).
- A flow to an address the stack's nameserver did not resolve is listed by
  address.
- A name rule admits no UDP, and no address `@local` matches: one in a private
  range, or on one of the [host's own networks](#names) as they stood when the run
  started. A flow to either is listed by address, beside the name whose lookup it
  needs. A QUIC connection is listed by its server's name alone, since its client
  falls back to TCP.
- A flow through a mapped gateway port is not listed, since no rule decides it.

Two notes ahead of the table say what no rule covers. One has the names the
command looked up that led to no rule, such as a service record's. A run held to
the list is refused those lookups. The other has each flow a deny rule
refused for what it asked for, where the stack read no server ahead of that.
Something can have been carried on it first.

The file never admits more than it lists. A run that reached nothing is written
as a table that denies everything, since a stack with an empty `allow` carries
everything. The file is marked `INCOMPLETE`, with the reason, where the stack
dropped a report or no rule can name what the command reached. `fcage` says so
too.

`FILE` must not exist. Keep it out of every directory the command can write.
Where the command moves the directory itself, `fcage` says so and writes no
file.

The file is written once the command has ended, whatever its status, or once its
`--timeout` has expired. A `--serve` session writes it at its end. A run whose
command never starts writes none, and neither does one whose `fcage` a signal
ends. Where the file cannot be written, `fcage` exits 125, whatever the
command's status. Where the host's own networks cannot be read, it exits 125
before the command starts.

### A worked example

The `fetch-sandbox` example provisions an Alpine root, attaches the stack, and
fetches a URL. It drives the stack's whole life in order, from the builder to
`stop`:

```sh
cargo run --example fetch-sandbox --features netstack,tarball -- \
    --rootfs ./alpine --tarball alpine-minirootfs.tar.gz http://example.org
```

## Bring your own stack

The seam also accepts an external stack. `slirp4netns` takes the target pid and
a tap name, creates the tap inside the namespace, and signals readiness by
writing one byte to a caller-provided descriptor. A consumer wires that
descriptor to the seam:

```rust,ignore
let pending = cage.spawn_pending()?;
let pid = pending.netns_pid();

// slirp4netns <pid> tap0 --configure --ready-fd=<fd>
let (ready_read, ready_write) = /* a pipe */;
let mut helper = Command::new("slirp4netns")
    .args([&pid.to_string(), "tap0", "--configure", "--ready-fd=3"])
    .fd(3, ready_write) // the ready descriptor as fd 3 in the child
    .spawn()?;

// Block until slirp4netns has created and configured the tap.
read_one_byte(&ready_read)?;

let mut running = pending.proceed()?;
let status = running.wait()?;

// The helper runs for the sandbox's lifetime; it exits when the namespace
// goes away, and the caller reaps it.
helper.wait()?;
```

The helper is the caller's process to own: it runs alongside the sandbox,
exits when the sandbox's network namespace is destroyed, and is reaped by the
caller. The library's responsibility ends at the namespace and the gate.

## What the seam provides

The seam gives a stack exactly two things: a network namespace with a live
process to target, and the guarantee that the command does not run until the
caller proceeds. Everything else — which stack, its addressing, port
forwarding, DNS — is the stack's, whether that is the native [`NetStack`] or an
external helper. A stack that needs the sandbox to reach it over loopback finds
loopback already up under [`Network::Isolated`]; one that configures every
interface itself can start from the bare namespace of [`Network::None`].

A stack carries what routes through the namespace and nothing else. Whichever
stack is attached, the command keeps [the network
filter](how-the-sandbox-is-built.md#the-network-filter), which refuses vsock and
the other routes out that a namespace does not cover. No rule of a stack holds
vsock where `allow_vsock` allows it. The stack itself runs
outside the sandbox and is not filtered.

[`Network::Host`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.Network.html
[`Network::Isolated`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.Network.html
[`Network::None`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.Network.html
[`Cage::spawn_pending`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Cage.html#method.spawn_pending
[`Cage::spawn_pending_with`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Cage.html#method.spawn_pending_with
[`Pending`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Pending.html
[`Pending::netns_pid`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Pending.html#method.netns_pid
[`Pending::proceed`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Pending.html#method.proceed
[`Running`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Running.html
[`Pending::listen`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Pending.html#method.listen
[`Running::terminate`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Running.html#method.terminate
[`Error::ListenRefused`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.Error.html#variant.ListenRefused
[`NetStack`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStack.html
[`NetStack::attach`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStack.html#method.attach
[`NetStack::default`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStack.html
[`NetStack::forwards`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStack.html#method.forwards
[`NetStack::nameservers`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStack.html#method.nameservers
[`CageBuilder::nameservers`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.nameservers
[`CageBuilder::get_resolv_conf`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.get_resolv_conf
[`NetStackBuilder`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackBuilder.html
[`NetStackBuilder::ipv4`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackBuilder.html#method.ipv4
[`NetStackBuilder::ipv6`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackBuilder.html#method.ipv6
[`GuestSubnetV4`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.GuestSubnetV4.html
[`GuestSubnetV6`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.GuestSubnetV6.html
[`NetStackBuilder::ipv4_cidr`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackBuilder.html#method.ipv4_cidr
[`NetStackBuilder::ipv6_cidr`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackBuilder.html#method.ipv6_cidr
[`NetStackBuilder::mtu`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackBuilder.html#method.mtu
[`NetStackBuilder::interface`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackBuilder.html#method.interface
[`NetStackBuilder::host_loopback`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackBuilder.html#method.host_loopback
[`NetStackBuilder::host_loopback_port`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackBuilder.html#method.host_loopback_port
[`NetStackBuilder::publish`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackBuilder.html#method.publish
[`NetStackBuilder::nameserver`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackBuilder.html#method.nameserver
[`NetStackBuilder::upstream`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackBuilder.html#method.upstream
[`NetStackBuilder::allow`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackBuilder.html#method.allow
[`NetStackBuilder::deny`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackBuilder.html#method.deny
[`NetStackBuilder::ask`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackBuilder.html#method.ask
[`NetStackReport::DestinationAsked`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.NetStackReport.html#variant.DestinationAsked
[`NetStackBuilder::get_allow`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackBuilder.html#method.get_allow
[`NetStackBuilder::build`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackBuilder.html#method.build
[`DestinationRule`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.DestinationRule.html
[`NetStackError::RuleInvalid`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.NetStackError.html#variant.RuleInvalid
[`NetStackError::OwnNetworks`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.NetStackError.html#variant.OwnNetworks
[`NetStackHandle::published`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackHandle.html#method.published
[`NetStackHandle`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackHandle.html
[`NetStackHandle::stop`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackHandle.html#method.stop
[`NetStackHandle::is_running`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackHandle.html#method.is_running
[`NetStackHandle::take_reports`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackHandle.html#method.take_reports
[`NetStackReport`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.NetStackReport.html
[`NetStackReport::ServerAsked`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.NetStackReport.html#variant.ServerAsked
[`NetStackBuilder::report_servers`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackBuilder.html#method.report_servers
[`Reports`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Reports.html
[`Reports::dropped`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Reports.html#method.dropped
[`FlowAdmission`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.FlowAdmission.html
[`FlowRefusal`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.FlowRefusal.html
[`pasta`]: https://passt.top/
[`slirp4netns`]: https://github.com/rootless-containers/slirp4netns
