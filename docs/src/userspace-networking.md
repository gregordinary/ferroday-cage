# Userspace networking

By default, a sandbox has its own network namespace with only a loopback
interface. The command can talk to itself and nothing else. [`Network::Host`]
gives it the host's network instead, and [`Network::None`] takes away loopback
too.

This chapter is about what's in between: a sandbox with its own network
namespace that can still connect to the outside. A *userspace network stack*
makes that possible. The sandbox gets a virtual network interface, and the stack
reads the packets that the command sends to it. It then makes ordinary
connections from the host for them. It doesn't need any privileges.

You have three options:

| Option | Use it if |
| --- | --- |
| [The native stack](#the-native-stack), with the `netstack` feature or `fcage --netstack` | The command needs the internet, or some of it. You can [limit where it connects](#destination-rules) |
| [A loopback listener](#a-listener-on-the-sandboxs-loopback) | The command only needs one service |
| [Your own stack](#bring-your-own-stack), such as [`pasta`] or [`slirp4netns`] | You already use one, or need the system to keep tenants apart |

## Attaching before the command starts

The network has to be ready before the command uses it. So you launch in three
steps:

1. [`Cage::spawn_pending`] creates the sandbox and its namespaces, but doesn't
   start the command yet. It returns a [`Pending`] handle.
2. Attach the stack or make the listener.
3. [`proceed`][`Pending::proceed`] starts the command and returns the usual
   [`Running`] handle.

If you drop a `Pending` without calling `proceed`, the launch is canceled and
everything is cleaned up. To receive the command's output, use
[`spawn_pending_with`][`Cage::spawn_pending_with`], which takes an observer.

This works with [`Network::Isolated`], the default, and [`Network::None`]. With
[`Network::Host`], the sandbox already uses the host's network, so there's
nothing to attach to.

## A listener on the sandbox's loopback

Some commands only need one service outside, and connect to it at a loopback
address. An HTTP base URL is a common example. You don't need a stack for that.
[`Pending::listen`] creates a TCP listener on the sandbox's loopback, and gives
it to your program. Your program then accepts the command's connections:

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

The listener is there before the command starts, so its first connection works.
None of your code runs in the sandbox, so [`terminate`][`Running::terminate`]
still goes to the command itself.

Keep these points in mind:

- **Addresses.** The address has to be a loopback one, in `127.0.0.0/8` or
  `::1`. Any port works, even one below 1024. Another address, or a sandbox with
  [`Network::None`] or [`Network::Host`], gives [`Error::ListenRefused`].
- **Closing it.** Close the listener when the command has finished. Until then,
  it keeps the network namespace alive, and an `accept` on it waits forever. If
  a thread is waiting there, call `shutdown` on the socket, or have the thread
  poll it together with a signal of your own.
- **With a Landlock network grant.** The grant applies to loopback too. Add
  `NetAccess::CONNECT` for the listener's port.

### Forwarding with `fcage`

`fcage --forward-loopback PORT TARGET` does this on the command line, and passes
each connection on to a target. You can repeat it, and combine it with
`--netstack`. It needs the isolated network. The arguments are:

- **`PORT`** is an `ADDRESS:PORT`, or just a port on `127.0.0.1`.
- **`TARGET`** is an `ADDRESS:PORT` on the host, or the absolute path of a unix
  socket.

**Keep a unix socket target, and every directory above it, outside your writable
binds.** If the command can write to that directory, it can put another socket
there. `fcage` would then connect to it from outside the sandbox, with none of
the sandbox's restrictions.

`fcage` opens the target's directory before the command starts, and looks up the
socket there for each connection. If the socket is created again, the new one is
used. If the whole directory is replaced, it isn't. A symbolic link or anything
else that isn't a socket fails the connection.

These limits apply to each forward:

- **128 connections at once.** The next one is reset.
- **30 seconds to connect to the target.** After that, or if the target refuses,
  the command's connection is reset. If a unix socket's queue is full, `fcage`
  keeps trying until then.
- **64 KiB waiting in each direction.** If one side stops reading, only that
  direction stops.
- **100 seconds without progress**, if one side has finished sending and the
  other doesn't read what's left. The connection is then reset.

An idle connection stays open as long as both sides are alive, even if one has
finished sending. For TCP, `fcage` checks that every 25 seconds, and gives up
after three checks with no answer.

If one side fails, the other one gets a reset, so a stream that was cut off
never looks complete. A unix socket can't be reset, so a unix target just sees
the end of the stream.

When the run ends, `fcage` first passes on what the command sent before it
exited. It waits up to five seconds for the target to take that, and tells you on
standard error if the target didn't. Then it resets every connection that's still
open.

`fcage` reports the first connection over the limit, and the first failed
connection to a target, on standard error. After a failure, it reports the next
one only if a connection has worked in between. If nobody reads standard error,
connections still work, but `fcage` doesn't exit until its reports are written.
Up to 64 reports wait. More are dropped, and the number of dropped ones is
reported later.

## The native stack

[`NetStack`] is the library's own stack. It runs in your program, creates the
interface in the sandbox, and forwards TCP and UDP over IPv4 and IPv6. To the
host, it looks like an ordinary program that makes connections. Nothing can
connect *to* the sandbox, unless you [publish a port](#publishing-a-port).

On the command line, add `--netstack`:

```sh
fcage --rootfs ./alpine --netstack /usr/bin/wget -qO- http://example.org
```

In a program, build a stack, attach it to a pending launch, and stop it after
the command has finished:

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

[`NetStack::default`] is a stack with the default settings. You can attach one
`NetStack` to several sandboxes. Each one is then set up separately, but they
share your program's memory and descriptors, as [Limits](#limits) explains.

### Settings

| Setting | Default | Builder method |
|---|---|---|
| IPv4 | on | [`ipv4`][`NetStackBuilder::ipv4`] |
| IPv6 | on | [`ipv6`][`NetStackBuilder::ipv6`] |
| IPv4 network | `10.0.2.0/24` | [`ipv4_cidr`][`NetStackBuilder::ipv4_cidr`] |
| IPv6 network | `fd00::/64` | [`ipv6_cidr`][`NetStackBuilder::ipv6_cidr`] |
| MTU | 1500 | [`mtu`][`NetStackBuilder::mtu`] |
| Interface name | `tap0` | [`interface`][`NetStackBuilder::interface`] |
| [Access to the host's loopback](#connecting-to-the-hosts-loopback) | off | [`host_loopback`][`NetStackBuilder::host_loopback`], [`host_loopback_port`][`NetStackBuilder::host_loopback_port`] |
| [Published ports](#publishing-a-port) | none | [`publish`][`NetStackBuilder::publish`] |
| [Nameserver](#dns) | on, using the host's resolver | [`nameserver`][`NetStackBuilder::nameserver`], [`upstream`][`NetStackBuilder::upstream`] |
| [Destination rules](#destination-rules) | none | [`allow`][`NetStackBuilder::allow`], [`deny`][`NetStackBuilder::deny`] |
| [Reports of every server that's asked for](#the-server-a-flow-asks-for) | off | [`report_servers`][`NetStackBuilder::report_servers`] |
| [Asking before a refusal](asking-before-a-refusal.md) | off | [`ask`][`NetStackBuilder::ask`] |

In each network, the gateway is host 2, the nameserver is host 3, and the
sandbox is host 15. By default, those are `10.0.2.2`, `10.0.2.3` and
`10.0.2.15`, or `fd00::2`, `fd00::3` and `fd00::15`.

The networks are a [`GuestSubnetV4`] and a [`GuestSubnetV6`]. An IPv4 prefix is
1 to 27 bits long, and an IPv6 one 1 to 120. The address can't have bits set
after the prefix, and has to be an ordinary unicast one. The MTU can be from 576
to 65,521, or from 1280 if IPv6 is on.

With the `serde` feature, you can also read and write the builder as part of
your own configuration. Keys use kebab-case, and unknown ones are refused.
Networks are strings such as `"10.0.2.0/24"`, and `allow` and `deny` are lists
of rules. Asking isn't part of the format, so a document that sets it is
refused. Each setting has a getter, such as
[`get_allow`][`NetStackBuilder::get_allow`].

### Stopping the stack

[`attach`][`NetStack::attach`] returns a [`NetStackHandle`], and the stack runs
on its own thread. The stack can't tell when the sandbox has ended, so you have
to stop it:

1. Wait for the command to finish.
2. Call [`stop`][`NetStackHandle::stop`]. It ends the thread, and returns any
   error that the stack stopped on.

A command can send something and exit before the other side has read it. So the
stack passes on what it still holds before it stops. That's usually immediate.
If the other side is slow, the stack waits up to five seconds, then resets the
connection and [reports](#reports) it as `FlowCut`.

If you stop it while the command is still running, the command loses its
network. Open connections are reset on the host's side. In the sandbox, they
stay until the command's own timeouts, but new connections fail at once.

Dropping the handle stops the stack too, but you don't get the error. Neither
one stops the sandbox. [`is_running`][`NetStackHandle::is_running`] says whether
the stack is still working.

### Limits

Each attached stack has these limits:

- 128 TCP connections from the sandbox, and 128 more through published ports.
- 256 UDP flows. A flow is all the datagrams between one port in the sandbox and
  one destination.

Each of these uses a socket on the host. A TCP connection only counts while it's
open, so a command can make any number of them one after another. A UDP flow
counts until it's been idle for two minutes. Over the limit, datagrams for a new
flow are dropped.

A connection is reset on both sides if it isn't established within 30 seconds.
The same happens if one side has finished sending, the other stops reading
what's left, and nothing moves for 100 seconds. A failed connection to the host,
or a reset from one side, is passed on as a reset too. So a transfer that was
cut off never looks complete.

Anything that a side sent before its reset is still delivered first. A server
that refuses an upload, for example, often answers and then resets the
connection. The command still gets the answer.

#### Memory

| What | At most |
| --- | --- |
| TCP connections, with 64 KiB in each direction | 32 MiB |
| UDP flows, with eight datagrams in each direction for each destination port | About 6 MiB at the default MTU, and 256 MiB at the largest |
| Reading [server names](#server-names) from QUIC, for 256 flows | About 34 MiB |
| Reading server names [only for reports](#the-server-a-flow-asks-for), for 128 connections | About 7 MiB |
| [Resolved names](#names) | Usually a few hundred KB, and 65 MiB in the worst case |
| The nameserver's TCP connections | 8.3 MiB |
| The nameserver's queued answers | About 94 KB at the default MTU, and 4 MiB at the largest |
| The nameserver's 64 open queries | 8 KiB each |
| Packets the stack has read from the sandbox and not yet handled | About 48 KB at the default MTU and 2 MiB at the largest, or three times that with [asking](asking-before-a-refusal.md) |
| Asking, for the waiting packets | About 96 KB at the default MTU, and 4 MiB at the largest |
| Asking, for 64 questions | 4 KiB each |

#### Several sandboxes in one program

These limits are for each stack, but all the stacks in your program share its
open-file limit and its memory. If your program reaches its `RLIMIT_NOFILE`, one
busy sandbox can keep the others from opening connections. It can also keep your
own code from opening files.

So use the native stack for one sandbox per process, or for a few that trust
each other. If your sandboxes belong to different tenants who don't, run each in
its own process, or [use an external stack](#bring-your-own-stack).

### What the stack forwards

The command can connect to anything that the host can, from the host's own
address. That includes other machines on your local network. It also includes
services on the host that listen on all addresses, because they can be reached
at the host's own address. Use [destination rules](#destination-rules) to limit
this.

The stack only forwards TCP and UDP, and only from the sandbox's own address.
These destinations are always refused, whatever your rules say:

- Loopback, link-local, multicast, broadcast and unspecified addresses,
  including all of `0.0.0.0/8`.
- The sandbox's own subnet.
- IPv6 addresses that contain an IPv4 one, in the forms `::ffff:a.b.c.d` and
  `::a.b.c.d`.
- The metadata services of cloud providers. They often have credentials.

The metadata service is usually at `169.254.169.254`, which is link-local. Some
providers also use other addresses, so the stack refuses these too:

| Provider | Address |
| --- | --- |
| AWS | `fd00:ec2::/32`, which also has the DNS resolver and the time service |
| Google Cloud | `fd20:ce::254` |
| Oracle Cloud | `fd00:c1::a9fe:a9fe` |
| Akamai Cloud (Linode) | `fd00:a9fe:a9fe::1` |
| Scaleway | `fd00:42::42` |
| Alibaba Cloud | `100.100.100.200` |
| Azure | `168.63.129.16`, which also has the DNS resolver. The [nameserver](#dns) can still use it |

If your provider has one at any other address, the command can connect to it
unless a rule prevents it.

#### NAT64

A host with only IPv6 can connect to IPv4 addresses through a translator, with
the prefix `64:ff9b::/96`. The stack forwards these, and applies the IPv4 rules
to the address inside. It refuses `64:ff9b::169.254.169.254`, for example. It
can't recognize a translator that uses another prefix.

#### What a refusal looks like

A refused TCP connection is reset, so the command finds out at once. A refused
UDP datagram is dropped. Sometimes the command also gets an ICMP "port
unreachable", but don't rely on it.

Connections to other addresses in the sandbox's own subnet are different. The
command looks for the other machine on the local link first and gets no reply,
so it fails after a few seconds. The gateway and the nameserver do reply, so a
port that they don't serve is reset at once.

#### With a Landlock network rule

[Landlock's network rules](hardening.md#landlock-network-rules) apply inside the
sandbox, before the stack sees a connection. If the kernel can't enforce the
rule, which takes Landlock ABI 4, [`attach`][`NetStack::attach`] fails. Landlock
doesn't cover UDP, so use the stack's destination rules for that.

### Connecting to the host's loopback

The command can't connect to services on the host's `127.0.0.1`. If you want it
to, turn on [`host_loopback(true)`][`NetStackBuilder::host_loopback`]. A
connection to the gateway, `10.0.2.2` or `fd00::2`, then goes to `127.0.0.1` or
`::1` on the host, with the same port.

To allow a single port, such as your database's, use
[`host_loopback_port`][`NetStackBuilder::host_loopback_port`]. If you use both,
every port is allowed. Both cover TCP and UDP.

This only works for services on exactly that address. The resolver of
systemd-resolved is on `127.0.0.53`, for example, so the command can't connect
to it this way.

### Testing a connection

`ping` doesn't work in a sandbox, with or without a stack, because the command
isn't allowed to send ICMP. [What the command gives
up](how-the-sandbox-is-built.md#what-the-command-gives-up) explains why. To test
the network, send a request over TCP or UDP and wait for the answer.

A TCP connection alone proves nothing, because the stack accepts it before it
has reached the destination. If the stack can't reach it, the connection is
reset.

Other protocols, such as SCTP, aren't forwarded. The command gets an ICMP error
for them at once. It looks as if it came from the destination, but nothing was
sent.

### Publishing a port

To let the host connect to a server in the sandbox, use
[`publish`][`NetStackBuilder::publish`]. The stack listens on an address of the
host, and forwards each connection to a TCP port in the sandbox:

```rust,no_run
# use ferroday_cage::{Cage, NetStack};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let cage = Cage::builder().rootfs("/srv/rootfs").command("/usr/bin/server").build()?;
let stack = NetStack::builder()
    .publish("127.0.0.1:8080".parse()?, 8000)
    .build()?;
let pending = cage.spawn_pending()?;
let handle = stack.attach(&pending)?;
let mut running = pending.proceed()?;
// http://127.0.0.1:8080/ on the host reaches port 8000 in the sandbox.
let status = running.wait()?;
handle.stop()?;
# let _ = status;
# Ok(())
# }
```

**The host address decides who can connect.** With `127.0.0.1`, that's every
program and every user on the host. With `0.0.0.0` or `::`, it's anyone who can
reach the host over the network. The stack doesn't check anything else.

In the sandbox, these connections come from the gateway's address and go to the
sandbox's own. That's `10.0.2.15` by default, or `fd00::15` if the host address
is an IPv6 one. A server that only listens on `127.0.0.1` in the sandbox doesn't
get them, so have it listen on `0.0.0.0` or `::`. It also has to use port 1024 or
above, because the command [can't listen on a lower
one](how-the-sandbox-is-built.md#what-the-command-gives-up).

If nothing is listening on the port, the connection is reset. After 128 open
connections, the next one is reset too. This limit is separate from the one for
the sandbox's own connections.

`attach` starts listening, so if the address is in use, it fails with
`NetStackError::Publish`. With port 0, the kernel chooses a free one, and
[`NetStackHandle::published`] returns it. You can't publish UDP.

### Large UDP datagrams

The stack doesn't split IP packets. A UDP datagram has to fit in one, which is
1472 bytes over IPv4 and 1452 over IPv6 at the default MTU. Anything larger is
dropped, in both directions.

This mostly affects DNS. The stack's own [nameserver](#dns) handles it: it marks
the answer as cut off, and the command's resolver asks again over TCP. If the
command asks another resolver directly, a long answer is lost and the query
times out. To avoid that, raise the [`mtu`][`NetStackBuilder::mtu`], or set a
smaller EDNS buffer in the resolver's options.

TCP isn't affected.

### A larger MTU

The stack reads and writes one packet at a time, so a command that moves a lot
of data over TCP is faster with larger packets. A large download from a server
on the same host takes about a third of the time with an MTU of 9000. With
`fcage`, that's `--netstack-mtu 9000`. An even larger MTU gains little more.

This doesn't change your TCP packets on the real network. The stack opens its
own connection to the server, and the host picks the packet size there.

For UDP it does make a difference, which is why the default is 1500. The stack
passes each datagram on whole, and the command believes that the whole path can
carry what the sandbox's interface can. So it can send datagrams that are too
large for the real network. The host splits those into fragments, which some
networks drop, and the command isn't told. If your command uses UDP beyond the
host, QUIC included, keep the default unless you know that the path carries more.

A larger MTU also takes more [memory](#memory) for UDP: up to 35 MiB at 9000.

### DNS

The stack has a nameserver for the sandbox, at `10.0.2.3` and `fd00::3` by
default, on port 53 over UDP and TCP. It passes each query on to the host's
resolver. That's the first nameserver in the host's `/etc/resolv.conf` when you
attach the stack, or `127.0.0.1` if there's none. To use another one, set
[`upstream`][`NetStackBuilder::upstream`].

This works even if the host's resolver is only on loopback, as with
systemd-resolved, or on a cloud's link-local address. Names then resolve in the
sandbox as they do on the host, including split DNS and VPNs.

The sandbox's `resolv.conf` has to name the nameserver. `fcage --netstack` does
that for you. In a program, pass [`nameservers`][`NetStack::nameservers`] to
[`CageBuilder::nameservers`]:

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

With [destination rules](#names), the nameserver also refuses names, and keeps
track of which addresses belong to which name.

To turn it off, use [`nameserver(false)`][`NetStackBuilder::nameserver`]. The
sandbox then uses whatever its `resolv.conf` has, if the stack forwards to it.
[`forwards`][`NetStack::forwards`] tells you that for an address.

#### Limits and details of the nameserver

- **Limits.** It handles 64 queries at once and 16 TCP connections, and gives up
  on a query after five seconds. A UDP query that's over the limit or takes too
  long gets no answer, and one over TCP gets `SERVFAIL`. A 17th TCP connection
  is reset. A query that the resolver doesn't accept gets `SERVFAIL` too.
- **When the stack [asks](asking-before-a-refusal.md),** a UDP query over the
  limit gets `SERVFAIL` too. For one that takes too long, the stack sends it a
  second time after five seconds, and answers `SERVFAIL` after five more.
  `fcage` has the command's resolver wait longer in this case. In a program, set
  `CageBuilder::resolver_wait` to the value from `NetStack::resolver_wait`.
- **Forged answers.** Each query has its own socket and a new random ID, so the
  command can't use the ID that it chose to forge an answer.
- **DNSSEC.** The query goes out with the CD bit off, so a resolver that checks
  signatures does so. Everything else is passed on as the command wrote it,
  including EDNS options such as Client Subnet.
- **Malformed queries** get `FORMERR`. Examples are queries with the TC bit, or
  with records in the answer or authority section.

## Destination rules

By default, the command can connect to anything that the stack forwards.
[`allow`][`NetStackBuilder::allow`] and [`deny`][`NetStackBuilder::deny`] limit
that. On the command line, use `--netstack-allow RULE` and `--netstack-deny
RULE`, as often as you need.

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

A [`DestinationRule`] is written like this:

| Rule | What it matches |
|---|---|
| `192.0.2.7`, `2001:db8::1` | The address |
| `192.0.2.0/24`, `2001:db8::/32` | Every address in the network |
| `example.com` | The name. This needs the stack's [nameserver](#names) |
| `*.example.com` | Every name under `example.com`, at any depth, but not `example.com` itself |
| `@local` | Every private address, and every address on the host's own networks |
| `RULE:443`, `RULE:80,443`, `RULE:8000-8999` | The rule, for those ports only |
| `tcp:RULE`, `udp:RULE` | The rule, for that protocol only |

Put an IPv6 address in brackets if you add a port, as in `[2001:db8::1]:443`.
Without them, `2001:db8::1:443` is a different address, and you get no error. An
address rule covers TCP and UDP. A rule that allows a name only covers TCP, and
`udp:` can't be used with a name. Upper and lower case are the same in names.

### How rules are combined

- If a deny rule matches, the destination is refused, whatever else matches.
- If there's at least one allow rule, everything that no allow rule matches is
  refused.
- If there are only deny rules, everything else is allowed.

So use allow rules for "only these", and deny rules for "everything except
these". The rules can't change while a sandbox is running. If you turn on
[asking](asking-before-a-refusal.md), the stack asks you about everything that
no rule matches, and waits for the answer. A deny rule still refuses without
asking.

### What the rules don't change

- **The destinations that are [always refused](#what-the-stack-forwards)** stay
  refused.
- **[Published ports](#publishing-a-port) and [the host's
  loopback](#connecting-to-the-hosts-loopback)** have settings of their own, and
  rules don't affect them.
- **Connections to the [nameserver](#dns)** are always allowed. The rules decide
  which names it resolves.

### The local network

`@local` stands for all private addresses, plus every network that the host
itself is on. The stack finds those out when you attach it. A network that the
host joins later isn't included, so `deny @local` doesn't refuse its public
addresses. The networks can include a local network with public IPv6 addresses,
and the host's own public address. [Which connections a name rule
allows](#which-connections-a-name-rule-allows) has the full list. Without the
`@`, `local` is just a name.

### IPv4 rules and IPv6 addresses

An IPv4 rule also covers the address behind the usual NAT64 prefix,
`64:ff9b::/96`. So does a name rule, if the name has that IPv4 address. A deny
rule can't be avoided that way.

Other ways to write an IPv4 address in IPv6 aren't recognized. Examples are
other translation prefixes such as `64:ff9b:1::/48`, 6to4's `2002::/16`, and the
form `::ffff:0:a.b.c.d`. If your host can reach IPv4 through one of these, add a
rule for the prefix.

You can't write a rule with an address inside `64:ff9b::/96` or in the form
`::ffff:192.0.2.7`. Write the IPv4 rule instead. A rule for the whole prefix,
`64:ff9b::/96`, works.

### Names

A rule with a name has two parts to it. The nameserver decides which names the
command can look up, and the stack remembers the addresses that it got for them.
It then compares each connection with those addresses.

For this, the sandbox's `resolv.conf` has to name the stack's nameserver.

#### Which names can be looked up

- A name that matches a deny rule without ports is refused.
- If there's any allow rule, a name that no allow rule with a name matches is
  refused. Address rules don't allow any names.
- Every other name is looked up.

A refused name gets the answer `NXDOMAIN`, which means that it doesn't exist.
The command's resolver accepts that at once and doesn't retry. The query isn't
sent to anyone. With `dig`, you can see the reason, as an Extended DNS Error
with code 15, "Blocked".

#### Which connections a name rule allows

The stack remembers which addresses each lookup returned. An allow rule with a
name lets the command open TCP connections to the addresses of that name, with
these exceptions:

- **UDP is never allowed by a name rule.** A program that tries HTTP/3 over QUIC
  falls back to TCP.
- **Private addresses are refused.** Otherwise, anyone who can register a
  matching name could point it at your local network. These are `10.0.0.0/8`,
  `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` and `fc00::/7`, and also
  `192.0.0.0/24`, `198.18.0.0/15`, `240.0.0.0/4` and `fec0::/10`.
- **Addresses on the host's own networks are refused.** That's every address of
  the host, the network that each one is in, and every network that the host's
  routing tables reach without a gateway. A tunnel's default route doesn't
  count. A network that the host joins later isn't included.

To allow an address like that, use an address rule.

If there are allow rules, an address that the stack didn't resolve is refused
unless an address rule allows it. That's the case if the command connects to an
address directly, or uses another resolver. If an address rule allows the
address, or if there are only deny rules, such a connection is allowed.

**A deny rule with a name can then be avoided.** It works if the command looked
the name up with the stack's nameserver. It also works if the stack can read
[the server's name](#server-names) from the connection. If the client names no
server or another one, the rule doesn't stop it. To be sure, use allow rules
with names instead.

A deny rule with a name and ports doesn't refuse the lookup. It refuses
connections on those ports to the addresses that the stack got when the command
looked up that name. It can't match an address that the command got in another
way. It covers TCP and UDP, or only TCP with `tcp:`.

The decision is made when a connection starts, or at the first datagram of a UDP
flow, and doesn't change while it lasts.

#### How long addresses are remembered

The stack ignores a record's time to live, because programs often use an address
for longer. It remembers 4,096 pairs of a name and an address. After that, the
one that was looked up longest ago is forgotten. If a name rule allowed the
connection, the command has to look up the name again first. A deny rule with a
name and ports no longer matches a forgotten address. The command can cause that
by looking up many names.

#### Aliases

A DNS name can be an alias of another one, through a CNAME record. Deny rules
also apply to every alias that an answer shows. An alias that it [doesn't
show](#what-name-rules-cant-guarantee) can't be matched. For those that it
shows:

- If a deny rule without ports matches an alias, the lookup gets `NXDOMAIN`.
- If the rule has ports, the lookup works, but connections on those ports are
  refused.
- If there's any deny rule with a name, and the stack can't read the whole
  answer, the lookup gets `SERVFAIL`. This includes an answer with more than 16
  aliases. If the answer was only cut off to fit in a datagram, the resolver
  asks again over TCP.

Allow rules aren't applied to aliases, because whoever runs a domain chooses its
aliases.

Whatever the rules are, an answer that doesn't repeat the question gets
`SERVFAIL`.

#### Records with encryption keys

A client can encrypt the name of the server that it connects to, with keys from
the name's HTTPS or SVCB records. The stack couldn't read the name then. So if
there's any rule with a name, lookups for these records return nothing. The same
goes for the query types `ANY`, `AXFR` and `IXFR`, which would include them.

#### Rules that are refused

`build` fails with [`NetStackError::RuleInvalid`] for these allow rules:

- `*`, and a wildcard directly under a top-level domain, such as `*.com`. Either
  one would allow nearly everything.
- Any rule with a name, if the nameserver is turned off. A deny rule with a name
  still works then, but only for [server names](#server-names) that the stack
  can read.

It doesn't recognize other wildcards that are too wide. `*.co.uk` and
`*.github.io` allow the domain of anyone who registers one there, and so does a
wildcard over a cloud provider's customer names.

A name whose last part is a number, such as `127.1` or `0x7f`, is refused in any
rule. Some resolvers read it as an address.

#### If the host's networks can't be read

The stack asks the kernel for the host's networks in three cases: an allow rule
with a name, `@local`, or [asking](asking-before-a-refusal.md) turned on. If it
can't read them all, `attach` fails with [`NetStackError::OwnNetworks`]. If your
service limits its address families, it has to allow `AF_NETLINK`.

### Server names

Many sites can share one address, for example on a content network. The address
alone then doesn't say which site the command is connecting to. So with rules
that have names, the stack also reads which server the command asks for, before
it sends anything on.

It reads a TCP connection if an allow rule with a name let it through. It also
reads one if a deny rule with a name covers its port. It doesn't read any other
TCP connection, and nothing in this section applies to those.

What it reads depends on the protocol:

- **TLS:** the server name in the ClientHello, the client's first message.
- **HTTP/1:** the `Host` header, and the host in the request line if there's
  one. This is checked for [every request](#http-connections) on the connection.
- **QUIC, which HTTP/3 uses:** the server name in the ClientHello of each
  connection. This is only read if a deny rule with a name covers UDP on that
  port. An allow rule with a name doesn't allow UDP at all.
- **Anything else,** such as SSH or Git's own protocol, is passed on, because
  the address was already allowed.

The server name is then compared with the rules:

- **If an allow rule with a name let the connection through,** one of those
  rules also has to match the server name, on the same port. If the client
  doesn't name a server, the name that it looked up counts. If it gives an
  address, that has to be the one it's connected to.
- **If an address rule let it through,** only the deny rules apply.
- **A deny rule that matches the server name** refuses the connection, if it
  covers the port and the protocol.

#### What the command sees

The connection to the server is opened as usual, so the command can already hear
from a server that speaks first. Only the command's own data waits. If the rules
refuse it, the stack answers in the same protocol and closes the connection:

| | TLS | HTTP | QUIC |
|---|---|---|---|
| The rules refuse the server | Alert `unrecognized_name` | `403 Forbidden` | Error `0x170` |
| The stack can't read the server's name | Alert `decode_error` | `400 Bad Request` | Error `0x132` |

The HTTP response has the reason in its body. TLS programs show the alert in
their own words:

- **OpenSSL,** which curl, Python and Node use: `tlsv1 unrecognized name`
- **GnuTLS,** which Git uses on Debian and Ubuntu: `The server name sent was not
  recognized`
- **Go:** `tls: unrecognized name`

#### Time and size limits

A client has to finish its ClientHello, or the head of its request, within ten
seconds after it starts sending it. The same applies to an HTTP chunk size or
trailer, but not to a request's body. Otherwise, a TCP connection is reset. For
QUIC, the waiting datagrams are dropped without an answer. A client that doesn't
send anything has no limit.

A ClientHello or the head of a request that's longer than 16 KiB is refused. For
QUIC, up to 32 datagrams or 64 KiB can wait until the ClientHello is complete.
Up to four connections on a flow can be incomplete at once.

#### What's refused because it's ambiguous

A server could understand some requests differently from the stack. The command
could use that to reach a server that you denied, so the stack refuses them.
Ordinary clients don't send most of these.

In TLS and QUIC:

- **A ClientHello with an encrypted server name,** through Encrypted Client
  Hello or the older Encrypted SNI. The stack can't tell a real one from the
  placeholder that browsers commonly send. **A browser's TLS connections are
  therefore refused** where the stack applies rules to the server name.
- A ClientHello with two server names, with an address as the name, or with a
  first record that has an unusual version.
- A TLS alert before the ClientHello.
- A QUIC packet that can't be decrypted, that has frames which don't belong
  there, or that contradicts an earlier one.

In HTTP:

- HTTP/2 without TLS, because its headers are compressed.
- Two `Host` headers, or a user name in the URL.
- A request line that starts with a space, has control characters, or has more
  than three parts. This includes one with the bytes `0x85` or `0xa0`, which can
  be in a URL that isn't percent-encoded.
- A request line with a full URL and something other than an HTTP version. RTSP
  and ICAP look like this, so they don't work.
- A header that continues on the next line, or line endings that are mixed or
  incomplete.
- A request that two servers could find the end of in [different
  places](#http-connections).

A PROXY protocol header is refused too. Load balancers send one before a
connection's own data, but ordinary clients don't.

A protocol that starts with a word and a space, as HTTP does, waits until the
first line is complete. If that takes more than ten seconds or 16 KiB, the
connection is refused.

#### How QUIC is read

The keys for the first packets of a QUIC connection come from a value that's in
the packet itself, so the stack can decrypt them. It reads versions 1 and 2. It
checks every datagram of a flow, because a new connection can start in any of
them. Other packets, and other protocols over UDP, are passed on.

If a connection is refused, the client gets a packet that closes it, and the
rest of the flow continues. A packet that can't be decrypted gets no answer.

### HTTP connections

An HTTP/1 connection can have several requests, each for a different server. The
stack checks all of them. If the first one is refused, the command gets an
answer. If a later one is, the connection is reset, because the server could
still be answering the ones before it.

The stack is strict about where a request ends. If the server saw the end
somewhere else, it could find a request that the stack didn't check. These are
refused:

- **An unclear body length.** That's two headers for it, a `Transfer-Encoding`
  other than `chunked`, or a `Content-Length` that isn't a plain number or
  starts with an extra zero. The header names written with an underscore are
  refused too.
- **A body where servers don't expect one,** such as with `GET`, `HEAD`,
  `DELETE` or `OPTIONS`. `POST`, `PUT`, `PATCH`, `QUERY` and the WebDAV methods
  that have a body are allowed.
- **A request with a body whose lines end in only a line feed.**
- **An invalid chunk.** The size has to be a hexadecimal number of up to eight
  digits, below 2 GiB. A trailer can't have a host or a body length.
- **Anything after a request that isn't another request.** A protocol that
  starts as HTTP and then changes to its own is refused at that point.

#### Proxies and WebSockets

Two kinds of request can turn a connection into something else. The stack waits
for the server's answer before it passes on what comes next:

- **`CONNECT`, for an HTTP proxy.** The rules with a name are applied to the host
  in the request, but with the *proxy's* port. With a proxy on port 3128, `deny
  example.com:443` doesn't refuse a tunnel to `example.com:443`, and `allow
  example.com:443` doesn't allow one. After a `2xx` answer, the tunnel's content
  is passed on, unless it starts with an HTTP request. Those are still checked.
- **`Upgrade: websocket`, on a `GET`.** After a `101` answer, everything is
  passed on.

**A rule with an address doesn't apply to what a proxy connects to.** It only
decides where the sandbox's own connections go. If you deny `192.0.2.7` but let
the command use a proxy, it can ask the proxy for `192.0.2.7`. The same goes for
a plain request through the proxy, and for `@local`. Set such limits on the
proxy, or don't let the command reach one.

With any other answer, the connection stays HTTP, so a client can repeat a
`CONNECT` with credentials. These requests are only accepted as the first ones
on a connection.

An upgrade to any other protocol is refused, including `h2c`, which is HTTP/2
without TLS. Some clients offer that by default, such as Java's `HttpClient`.
Set them to HTTP/1.1.

### What name rules can't guarantee

A rule with a name is only as good as the connection between the name and the
site:

- **Domain fronting.** Inside TLS, the stack can't see which site the command
  asks for. On a large content network, a client can name an allowed site and
  then ask for another one, if the network allows it. The same applies to a big
  cloud host.
- **Other HTTP headers.** Some servers choose the site by `X-Forwarded-Host` or
  `Forwarded`, which the stack doesn't read.
- **Lenient servers.** Some accept requests that the stack doesn't recognize as
  HTTP. Python's `wsgiref` accepts any word as a method, for example, and
  waitress accepts any line of two words.
- **Bodies that the server doesn't read.** If a server answers without reading
  the body of a request, it could treat that body as the next request.
- **A second ClientHello.** A TLS or QUIC server can ask the client for another
  one, and the stack doesn't read that. A hostile client can name another server
  there.
- **Other QUIC versions.** The stack passes them on without reading them, so a
  deny rule can't match their server name. It also doesn't check QUIC at all if
  your only deny rules for a port have `tcp:`.
- **Hidden aliases.** Some DNS services return an alias's addresses without
  saying that it's an alias, so a deny rule can't match it.
- **Data in names.** If you allow a wildcard, the command can look up any name
  under it. Those lookups go to that domain's own servers, so the names can
  contain data. Without any allow rules, it can look up every name that you
  didn't deny.

### Other ways out of the sandbox

The rules only cover what goes through the stack. Check these too:

- **Unix sockets in a directory that you bind.** Use
  [`landlock_resolve_unix`](hardening.md#landlock-and-unix-sockets) to refuse
  connections to them.
- **The host's `/run`,** which has the sockets of its resolver and message
  buses. [The host's own root](how-the-sandbox-is-built.md#the-hosts-own-root)
  hides it, unless you use `reveal`.
- **What you opened yourself:** a [loopback
  listener](#a-listener-on-the-sandboxs-loopback), the gateway's access to the
  host's loopback, and published ports.
- **Devices that you bind.** `/dev/vhost-vsock` can connect to the host's vsock
  services, for example, but [the network
  filter](how-the-sandbox-is-built.md#the-network-filter) refuses that unless
  you allow vsock. No rule of the stack covers vsock.

The stack doesn't decrypt TLS. It can't have rules about a URL's path, a method
or a header, and it can't add credentials to a request. If you need that, run a
proxy of your own, and give the sandbox access to it with a loopback listener or
an address rule. [Confining an agent's tool commands](agent-tools.md) has an
example.

## Reports

The stack reports each decision that it makes:

```text
carried tcp from 10.0.2.15:41236 to 192.0.2.7:443 (example.com): the allow rule example.com admits it
read tcp from 10.0.2.15:41236 to 192.0.2.7:443 (example.com): it asks for www.example.com
refused the AAAA question for example.net from 10.0.2.15:53140: no allow rule admits it
```

A [`NetStackReport`] is one of these:

- **A TCP connection or UDP flow,** with its source, its destination, and the
  name that the destination was looked up by. A [`FlowAdmission`] says what
  allowed it, or a [`FlowRefusal`] says why it was refused.
- **A DNS question,** with the name, the record type and what happened to it.
- **[The server that a flow asks for](#the-server-a-flow-asks-for).**
- **A question to your program,** as
  [`DestinationAsked`][`NetStackReport::DestinationAsked`], if the stack
  [asks](asking-before-a-refusal.md).
- **A TCP connection that was cut short** when the stack
  [stopped](#stopping-the-stack), as [`FlowCut`][`NetStackReport::FlowCut`]. The
  other side didn't take everything that the command sent.

In a program, [`take_reports`][`NetStackHandle::take_reports`] gives you a
[`Reports`]. Read it on a thread of its own:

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

The reports end after the stack has stopped and you've read them all, so the
thread ends by itself.

If your program has an event loop, it can wait for the reports there instead, as
[Reports and requests](embedding.md#reports-and-requests) shows.

### When something is reported

- **A flow is reported once.** If a UDP flow is refused, it's only reported
  again after two minutes without any datagrams.
- **A flow can be reported a second time, as refused.** That happens if a TCP
  connection was allowed at first, and then asked for a server that the rules
  refuse. For UDP, it happens for each QUIC connection that's refused. A DNS
  question is also reported again if an alias in its answer is refused.
- **A connection that the host can't even start isn't reported.** For example,
  the host might have no route, or your program no free descriptors.
  [`NetStack::forwards`] only goes by the rules, so it returns `true` for these.
  A connection that starts and then fails is reported as `carried`.
- **Connections to published ports and to the nameserver aren't reported.** The
  DNS questions themselves are.

### If you don't read them

The stack never waits for your program. The queue holds 1,024 reports, and more
are dropped and counted. [`dropped`][`Reports::dropped`] returns the count. A
command can fill the queue on purpose, so a refusal can be among the dropped
ones. If you drop the receiver, no more reports are made.

### The server a flow asks for

If a name rule decided about a flow, its report has the name that the rule
matched. Otherwise, it has the last name that was looked up for its address. If
several sites share the address, it can be the wrong one. `pypi.org` and
`files.pythonhosted.org` do, for example.

What the client sends says which one it wants.
[`ServerAsked`][`NetStackReport::ServerAsked`] reports that, once for each
server on a flow. The stack remembers 16 servers for each flow, and can report
one again after that. The report also says whether the stack resolved that
server to the flow's address. If it didn't, don't take the report as proof that
the command reached that server. A client can write any name there, and behind a
proxy the address is the proxy's.

By default, you only get this for the connections where [the stack applies name
rules](#server-names). To get it for all of them, use
[`report_servers`][`NetStackBuilder::report_servers`]. For those other
connections, nothing waits and nothing is refused. If the stack can't read a
server's name, it doesn't report one. That includes most browsers, because of
Encrypted Client Hello.

On those other connections, the stack stops reading after a `CONNECT` or an
upgrade in two cases. One is that the client sends more than 16 KiB before the
server answers. The other is that several of these requests were sent at once,
and their answers arrive together.

## The command line

| Flag | What it does |
| --- | --- |
| `--netstack` | Attaches the stack, and puts its nameserver in the sandbox's `resolv.conf` |
| `--netstack-allow RULE`, `--netstack-deny RULE` | Add a [destination rule](#destination-rules) |
| `--netstack-host-loopback`, `--netstack-host-port PORT` | Allow [the host's loopback](#connecting-to-the-hosts-loopback), or one port of it |
| `--netstack-publish HOST GUEST_PORT` | [Publishes a port](#publishing-a-port). `HOST` is an `ADDRESS:PORT`, or a port on `127.0.0.1`. With port 0, `fcage` prints the one it got |
| `--netstack-upstream ADDRESS` | Uses another resolver, on port 53 or with `ADDRESS:PORT` |
| `--netstack-no-nameserver` | Turns the nameserver off |
| `--netstack-cidr`, `--netstack-cidr6` | Set the networks |
| `--netstack-mtu`, `--netstack-interface` | Set the MTU and the interface's name |
| `--netstack-no-ipv4`, `--netstack-no-ipv6` | Turn off one protocol, but not both |
| `--netstack-log` | Prints every report |
| `--netstack-report-servers` | Also prints the server that each flow asks for. Needs `--netstack-log` |
| `--netstack-learn FILE` | [Writes allow rules](#learning-an-allowlist) for what the command connected to |
| `--netstack-ask SOCKET`, `--netstack-ask-timeout` | [Asks a person or a program](asking-before-a-refusal.md) while the command runs. Can't be used with `--netstack-learn` |

You can't use `--netstack` with `--share-net`, `--deny-net` or `--restrict`. A
profile that sets `network` to `host` or `none` is refused too.

If you have rules, `fcage` prints each refusal on standard error, so you can see
why a connection failed:

```text
fcage: the network stack refused tcp from 10.0.2.15:41234 to 192.0.2.1:443: no allow rule admits it
```

With `--netstack-log`, it also prints the connections that were allowed and the
names that were looked up. Add `--netstack-report-servers` to tell apart sites
that share an address:

```text
fcage: the network stack read tcp from 10.0.2.15:41236 to 192.0.2.7:443 (example.com): it asks for www.example.com
```

### In a profile

A profile's `[netstack]` table has the same settings, and `--netstack` turns
them on. The flags add to it or replace its values, as [Profiles at the command
line](profiles.md#profiles-at-the-command-line) describes.

```toml
[netstack]
allow = ["index.crates.io:443", "static.crates.io:443"]
```

Without `--netstack`, the table isn't used, and `fcage` tells you. If it has
rules and the sandbox uses the host's network, `fcage` refuses to run, because
the rules couldn't apply.

### The sandbox's `resolv.conf`

- To use other nameservers than the stack's, use `--nameserver ADDRESS`.
- With `--no-resolv-conf` or `--no-managed-mounts`, `fcage` doesn't add a
  `resolv.conf`. The same settings in a profile have the same effect.
- With `--netstack-no-nameserver`, the sandbox keeps the file from its root
  filesystem.
- If you mount something on `/etc/resolv.conf` yourself, or bind a host
  directory over `/etc`, that's used instead.

### Learning an allowlist

If you don't know what a command connects to, run it once with `--netstack-learn
FILE`. It writes allow rules for everything that the command used:

```sh
fcage --rootfs ./alpine --netstack --netstack-learn learned.toml -- ./fetch.sh
```

```toml
[netstack]
allow = [
    "files.pythonhosted.org:443",
    # No server was read on a flow to it, which a name rule can refuse. This is
    # the name last resolved to the address, which others can share.
    "git.example.org:22",
    "pypi.org:443",
]
```

Then use the file as a profile, with `--profile learned.toml --netstack`. After
another profile, [its rules are added](profiles.md#profiles-over-profiles) to
that one's.

**Check the list before you use it.** During this run, no allow rules apply, so
the list has everything that the command asked for, whether you want it or not.
Only use this with a command and inputs that you've already checked.

Deny rules do apply, from the profile and from `--netstack-deny`. What they
refuse isn't added to the list, and the deny rules aren't written to the file.
`fcage` ignores the profile's own allow rules and says so, and
`--netstack-allow` is refused.

#### What gets written

Each rule has one name or address, and one port:

- **Most connections** are listed by the server that they asked for. If that
  name didn't lead to the address, for example behind a proxy, the name that did
  is listed too.
- **A TCP connection whose server the stack can't read** is listed by the last
  name that was looked up for the address, with a comment. If that's because of
  Encrypted Client Hello, a name rule [refuses it](#server-names).
- **An address that wasn't looked up** is listed as an address.
- **UDP, and addresses that `@local` matches,** are listed as an address,
  because name rules don't allow them. The name is listed too if it was looked
  up.
- **QUIC** is only listed by its server's name if the stack could read that,
  because the client falls back to TCP. Otherwise, it's listed by address, like
  other UDP.
- **Connections to the host's loopback** through the gateway aren't listed,
  because no rule applies to them.

There can be two notes at the top of the file. One lists the names that were
looked up but didn't lead to a rule, such as those of service records. With the
list in use, those lookups are refused. The other lists connections that a deny
rule refused because of the server they asked for. It only has those where the
stack hadn't read a server before, so some data could already have been sent.

The file never allows more than it lists. If the command didn't connect to
anything, the file denies everything. If something is missing from the list, the
file is marked `INCOMPLETE`, with the reason, and `fcage` says so too. That
happens, for example, if a report was dropped, or if no rule can describe what
the command connected to.

#### The file

`FILE` must not exist yet. Keep it out of every directory that the command can
write to. If the command moves the directory, `fcage` tells you and doesn't
write the file.

It's written after the command has ended, with any exit status, or after a
`--timeout`. With `--serve`, it's written at the end of the session. If the
command never starts, or a signal ends `fcage` outside a session, there's no
file. `fcage` exits with 125 if it can't write the file. It does the same,
before the command starts, if it can't read the host's networks.

## A complete example

The `fetch-sandbox` example creates an Alpine root filesystem, attaches the
stack and downloads a URL:

```sh
cargo run --example fetch-sandbox --features netstack,tarball -- \
    --rootfs ./alpine --tarball alpine-minirootfs.tar.gz http://example.org
```

## Bring your own stack

You can also attach an external stack. [`netns_pid`][`Pending::netns_pid`] gives
you the ID of a process in the sandbox's network namespace, and most stacks take
that as an argument. `slirp4netns`, for example, creates the interface and then
writes a byte to a descriptor when it's ready:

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

// The helper's tap keeps the network namespace alive, so it does not exit by
// itself.
helper.kill()?;
helper.wait()?;
```

You start the helper, so you also have to stop it and wait for it. `slirp4netns`
keeps the interface open, and that keeps the network namespace alive after the
sandbox has ended. Its `--exit-fd` option is another way to stop it.

The library gives an external stack two things: the namespace, and the guarantee
that the command doesn't start until you call `proceed`. Addresses, DNS and
ports are up to the stack. With [`Network::Isolated`], loopback is already on.
With [`Network::None`], the namespace is empty.

Whichever stack you use, the command keeps [the network
filter](how-the-sandbox-is-built.md#the-network-filter), which refuses vsock and
other ways around a network namespace. The stack itself runs outside the
sandbox, so the filter doesn't apply to it.

## How the interface is created

To create the interface, a process has to enter the sandbox's user and network
namespaces. The kernel doesn't allow that for a process with several threads. So
`attach` starts a short-lived helper process that enters them, creates and
configures the interface, passes its descriptor back and exits. Your program's
own threads never change namespace.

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
[`NetStackReport::FlowCut`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.NetStackReport.html#variant.FlowCut
[`NetStackBuilder::get_allow`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackBuilder.html#method.get_allow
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
