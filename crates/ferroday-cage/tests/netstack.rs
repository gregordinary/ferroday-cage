//! Integration tests for the native network stack: tap creation inside the
//! sandbox's namespace, the shared-namespace refusal, the independence of the
//! handle's and the sandbox's lifetimes, and the flows the stack carries in
//! each direction.

mod common;

use common::dns::{self, KNOWN_NAME, Record, Resolver};
use common::{Collect, sleeper, wait_gone};

use std::fs::File;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::Command;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use common::probe;
use ferroday_cage::{
    Cage, CageBuilder, Decision, DestinationQuery, Explanation, FlowAdmission, FlowRefusal, FlowTo,
    NetStack, NetStackBuilder, NetStackError, NetStackReport, NetStackRequest, Network, RawMount,
    StackAnswer, Stdio, Transport, Verdict,
};

#[test]
fn attach_creates_the_guest_interface() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    // A sysfs instance scoped to the sandbox's namespaces lists its network
    // interfaces; the guest reports what it sees.
    let mut observer = Collect::default();
    let cage = Cage::builder()
        .rootfs(rootfs)
        .raw_mount(RawMount::new("/sys").fstype("sysfs"))
        .command("/bin/ls")
        .arg("/sys/class/net")
        .build()
        .expect("a valid sandbox configuration");
    let pending = cage
        .spawn_pending_with(&mut observer)
        .expect("the pending sandbox launches");

    let handle = NetStack::default()
        .attach(&pending)
        .expect("the stack attaches");
    assert!(handle.is_running(), "the pump serves the attachment");

    let mut running = pending.proceed().expect("the command is released");
    let status = running.wait().expect("the wait completes");
    assert!(status.success(), "listing the interfaces succeeds");
    handle.stop().expect("the stack stops cleanly");

    let listing = String::from_utf8_lossy(&observer.stdout).into_owned();
    assert!(listing.lines().any(|line| line == "tap0"), "{listing}");
    assert!(listing.lines().any(|line| line == "lo"), "{listing}");
}

#[test]
fn attach_refuses_a_host_network_sandbox() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    let pending = Cage::builder()
        .rootfs(rootfs)
        .network(Network::Host)
        .command("/bin/sleep")
        .arg("86399")
        .build()
        .expect("a valid sandbox configuration")
        .spawn_pending()
        .expect("the pending sandbox launches");
    // A host-network sandbox shares the caller's namespace; attaching there
    // would put a tap on the host network, so it is refused outright, and
    // no tun support is needed to decide that.
    let err = NetStack::default()
        .attach(&pending)
        .expect_err("a shared namespace is refused");
    assert!(matches!(err, NetStackError::SharedNamespace), "{err}");
    // Refused before a published port is listened on: one that cannot be, since
    // something else listens there, is not what refuses it.
    let taken = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("a listener binds");
    let err = NetStack::builder()
        .publish(taken.local_addr().expect("an address"), 80)
        .build()
        .expect("a valid stack configuration")
        .attach(&pending)
        .expect_err("a shared namespace is refused");
    assert!(matches!(err, NetStackError::SharedNamespace), "{err}");
    drop(pending);
}

/// Set inside a restriction to make [`probe_attach_where_landlock_is_absent`]
/// probe rather than return.
#[cfg(feature = "hardening")]
const NO_LANDLOCK_PROBE: &str = "FERRODAY_CAGE_TEST_NETSTACK_NO_LANDLOCK";

/// An attachment that would carry the command's connections past a network
/// grant the kernel does not enforce is refused.
///
/// The host's kernel enforces network grants, so the probe is this test binary
/// run again under a restriction whose seccomp policy answers
/// `landlock_create_ruleset` with `ENOSYS`, which is how a kernel without the
/// LSM answers. Below ABI 4 the same refusal is the unit tests'. The
/// restriction's unix-socket restriction is turned off: it is a filesystem
/// right, under which the kernel refuses the probe's sandbox its mounts.
#[cfg(feature = "hardening")]
#[test]
fn attach_refuses_a_network_grant_the_kernel_cannot_enforce() {
    use ferroday_cage::{SeccompPolicy, SeccompRules};

    let Some(_) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::seccomp() {
        return;
    }
    let landlock =
        SeccompRules::syscall("landlock_create_ruleset").expect("a syscall of this host");
    let enosys = SeccompRules::errno("ENOSYS").expect("an errno name");
    let test = common::test_name!(probe_attach_where_landlock_is_absent);
    let output = common::probing_restriction(&test, NO_LANDLOCK_PROBE, "1")
        .env(common::FIXTURE_DIR, common::cache_dir())
        .landlock_resolve_unix(false)
        .seccomp(SeccompPolicy::Rules(
            SeccompRules::denying([]).errno_for(landlock, enosys),
        ))
        .build()
        .expect("a valid restriction configuration")
        .output()
        .expect("the probe runs");
    common::probe_outcomes(&output, "Landlock absent");
}

/// Not a test of its own: with [`NO_LANDLOCK_PROBE`] set, attaches a stack to
/// a sandbox carrying a network grant where Landlock answers as absent, and
/// reports the refusal. Without the variable it does nothing.
#[cfg(feature = "hardening")]
#[test]
fn probe_attach_where_landlock_is_absent() {
    use ferroday_cage::NetAccess;

    if probe::asked(NO_LANDLOCK_PROBE).is_none() {
        return;
    }
    let rootfs =
        common::fixture_rootfs().expect("the parent runs the probe only where sandboxes launch");
    assert_eq!(
        ferroday_cage::host::landlock_abi(),
        None,
        "the probe's premise: Landlock answers as absent",
    );
    let pending = Cage::builder()
        .rootfs(rootfs)
        .command("/bin/true")
        .landlock_net(NetAccess::CONNECT, 443)
        .build()
        .expect("an isolated sandbox's grant is the namespace's to bound at build")
        .spawn_pending()
        .expect("the pending sandbox launches");
    let err = NetStack::default()
        .attach(&pending)
        .expect_err("a grant the kernel cannot enforce is refused");
    assert!(
        matches!(
            err,
            NetStackError::LandlockNetUnenforceable { abi: None, .. }
        ),
        "{err:?}",
    );
    probe::done();
}

#[test]
fn dropping_the_handle_does_not_kill_the_sandbox() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    let pending = sleeper(rootfs)
        .spawn_pending()
        .expect("the pending sandbox launches");
    let handle = NetStack::default()
        .attach(&pending)
        .expect("the stack attaches");
    let mut running = pending.proceed().expect("the command is released");

    // The stack is an attachment, not a lifeline: discarding it leaves the
    // sandbox running, merely without connectivity.
    drop(handle);
    assert!(
        running
            .wait_timeout(Duration::from_millis(300))
            .expect("the wait completes")
            .is_none(),
        "the sandbox must survive its stack",
    );

    running.kill().expect("the kill is delivered");
    let status = running.wait().expect("the wait completes after a kill");
    assert_eq!(status.signal(), Some(9));
}

/// The sandbox's user and network namespaces, held open past the sandbox.
struct Held {
    user: File,
    net: File,
}

impl Held {
    /// The namespaces of the process `pid`, one of a sandbox held at its gate.
    fn of(pid: u32) -> Held {
        let open =
            |kind: &str| File::open(format!("/proc/{pid}/ns/{kind}")).expect("the namespace opens");
        Held {
            user: open("user"),
            net: open("net"),
        }
    }

    /// Whether the network namespace has the stack's interface.
    fn has_tap(&self) -> bool {
        let path = |file: &File| format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd());
        let output = Command::new("nsenter")
            .arg("--preserve-credentials")
            .arg(format!("--user={}", path(&self.user)))
            .arg(format!("--net={}", path(&self.net)))
            .args(["cat", "/proc/self/net/dev"])
            .output()
            .expect("the host has util-linux's nsenter");
        let table = String::from_utf8_lossy(&output.stdout);
        // Loopback is in every network namespace, so its line says the table
        // was read.
        assert!(table.contains("lo:"), "{output:?}");
        table.contains("tap0:")
    }

    /// Whether the stack's interface goes from the network namespace. A launch
    /// on another of this process's threads can fork a copy of the tap's
    /// descriptor, which keeps the interface until the copy is closed a moment
    /// later, so it is given that moment.
    fn loses_tap(&self) -> bool {
        common::wait::within(Duration::from_secs(5), || !self.has_tap())
    }
}

/// Once the sandbox has ended, its tap is left to go with the network
/// namespace rather than removed as the stack stops, which would hold the
/// caller for as long as the kernel takes. One whose sandbox still runs, or has
/// no PID namespace to say that nothing of it does, is removed by the stop.
#[test]
fn a_tap_is_left_to_its_namespace_only_once_the_sandbox_has_ended() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    for (pid_namespace, ended, left) in [
        (true, true, true),
        (true, false, false),
        (false, true, false),
    ] {
        let what = format!("a PID namespace: {pid_namespace}, ended: {ended}");
        let pending = Cage::builder()
            .rootfs(rootfs)
            .command("/bin/sleep")
            .arg("86399")
            .pid_namespace(pid_namespace)
            // Its command outlives a failed assertion otherwise.
            .stop_with_caller(true)
            .build()
            .expect("a valid sandbox configuration")
            .spawn_pending()
            .expect("the pending sandbox launches");
        let handle = NetStack::default()
            .attach(&pending)
            .expect("the stack attaches");
        let held = Held::of(pending.netns_pid());
        let mut running = pending.proceed().expect("the command is released");
        assert!(held.has_tap(), "{what}");
        let mut end = || {
            running.kill().expect("the kill is delivered");
            running.wait().expect("the wait completes after a kill");
        };
        if ended {
            end();
            handle.stop().expect("the stack stops cleanly");
        } else {
            handle.stop().expect("the stack stops cleanly");
        }
        match left {
            true => assert!(held.has_tap(), "{what}"),
            false => assert!(held.loses_tap(), "{what}"),
        }
        if !ended {
            end();
        }
    }
}

/// A command still running when its stack stops finds the network gone at
/// once: a connection is refused as unreachable rather than left to time out on
/// an interface nothing serves.
#[test]
fn a_running_command_finds_the_network_unreachable_once_its_stack_stops() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    let (reader, mut writer) = std::io::pipe().expect("a pipe");
    let cage = Cage::builder()
        .rootfs(rootfs)
        .command("/bin/sh")
        .args(["-c", "read go; nc -w 20 192.0.2.1 80; true"])
        .stdin(Stdio::from_fd(reader.into()))
        .build()
        .expect("a valid sandbox configuration");
    let pending = cage.spawn_pending().expect("the pending sandbox launches");
    let handle = NetStack::default()
        .attach(&pending)
        .expect("the stack attaches");
    let held = Held::of(pending.netns_pid());
    let mut running = pending.proceed().expect("the command is released");
    handle.stop().expect("the stack stops cleanly");
    assert!(held.loses_tap(), "the interface goes with the stack");
    let asked = Instant::now();
    writer.write_all(b"go\n").expect("the command takes a line");
    let status = running.wait().expect("the wait completes");
    assert!(status.success());
    assert!(
        asked.elapsed() < Duration::from_secs(10),
        "the connection waited {:?}",
        asked.elapsed(),
    );
}

#[test]
fn abandoning_the_pending_launch_after_attach() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    let pending = sleeper(rootfs)
        .spawn_pending()
        .expect("the pending sandbox launches");
    let pid = pending.netns_pid();
    let handle = NetStack::default()
        .attach(&pending)
        .expect("the stack attaches");

    // Dropping the pending launch tears the sandbox down as usual; the
    // attachment does not keep it alive.
    drop(pending);
    assert!(
        wait_gone(pid, Duration::from_secs(5)),
        "the abandoned sandbox outlived its pending handle",
    );

    // The pump holds the namespace open past the sandbox's death, so the
    // stack still stops in an orderly way.
    assert!(handle.is_running(), "the pump outlives the sandbox");
    handle.stop().expect("the stack stops cleanly");
}

/// A host TCP listener bound to loopback that answers one connection with a
/// banner and echoes a line back. Returns its port and a receiver that
/// yields whatever the peer sent.
fn banner_listener(banner: &'static [u8]) -> (u16, mpsc::Receiver<Vec<u8>>) {
    banner_listener_on(Ipv4Addr::LOCALHOST, banner)
}

/// [`banner_listener`], bound to `address`.
fn banner_listener_on(address: Ipv4Addr, banner: &'static [u8]) -> (u16, mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind((address, 0)).expect("a host listener binds");
    let port = listener
        .local_addr()
        .expect("the listener has an address")
        .port();
    let (send, recv) = mpsc::channel();
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.write_all(banner);
            let mut received = Vec::new();
            let mut buf = [0u8; 256];
            // Read until the peer half-closes or a short idle passes.
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("the read timeout is set");
            while let Ok(read) = stream.read(&mut buf) {
                if read == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..read]);
                if received.contains(&b'\n') {
                    break;
                }
            }
            let _ = send.send(received);
        }
    });
    (port, recv)
}

#[test]
fn tcp_connects_to_a_host_listener_through_the_stack() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    let (port, received) = banner_listener(b"hello from the host\n");

    // The guest reaches the host listener through the gateway address,
    // which host_loopback maps to 127.0.0.1. nc sends a line and prints
    // the banner it receives.
    let mut observer = Collect::default();
    let cage = Cage::builder()
        .rootfs(rootfs)
        .command("/bin/sh")
        .args([
            "-c",
            &format!("echo ping | /usr/bin/nc -w 3 10.0.2.2 {port}"),
        ])
        .build()
        .expect("a valid sandbox configuration");
    let pending = cage
        .spawn_pending_with(&mut observer)
        .expect("the pending sandbox launches");
    let handle = NetStack::builder()
        .host_loopback(true)
        .build()
        .expect("a valid stack configuration")
        .attach(&pending)
        .expect("the stack attaches");
    let mut running = pending.proceed().expect("the command is released");
    let status = common::outcome_within(&mut running, Duration::from_secs(10));
    handle.stop().expect("the stack stops cleanly");

    assert!(status.success(), "nc connected and exchanged data");
    assert_eq!(
        String::from_utf8_lossy(&observer.stdout).trim(),
        "hello from the host",
        "the guest received the host's banner",
    );
    let from_guest = received
        .recv_timeout(Duration::from_secs(2))
        .expect("the host listener received the guest's line");
    assert_eq!(String::from_utf8_lossy(&from_guest).trim(), "ping");
}

/// A host TCP listener that answers one connection with `bytes` of payload and
/// closes immediately, the shape of a `Connection: close` response. Returns its
/// port.
fn bulk_listener(bytes: usize) -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a loopback listener binds");
    let port = listener
        .local_addr()
        .expect("the listener has an address")
        .port();
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            // Read the guest's request out first. Closing a socket with data
            // still unread makes the kernel send a reset instead of the FIN
            // this fixture is about.
            let mut request = Vec::new();
            let _ = stream.read_to_end(&mut request);
            let _ = stream.write_all(&vec![b'x'; bytes]);
            // Dropping the stream here is the point of the fixture: the peer's
            // FIN reaches the stack while the tail of the transfer is still
            // buffered on both sides of it.
        }
    });
    port
}

#[test]
fn tcp_delivers_a_bulk_transfer_that_ends_in_a_prompt_close() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    // Comfortably past the stack's 64 KiB transmit buffer, so the buffer is
    // full — and the host descriptor still holds unread bytes — when the host's
    // hangup is reported. Delivering every byte regardless is what separates
    // an end-of-stream from a reset.
    const PAYLOAD: usize = 1024 * 1024;
    let port = bulk_listener(PAYLOAD);

    let mut observer = Collect::default();
    let cage = Cage::builder()
        .rootfs(rootfs)
        .command("/bin/sh")
        .args([
            "-c",
            &format!("echo ping | /usr/bin/nc -w 10 10.0.2.2 {port} | wc -c"),
        ])
        .build()
        .expect("a valid sandbox configuration");
    let pending = cage
        .spawn_pending_with(&mut observer)
        .expect("the pending sandbox launches");
    let handle = NetStack::builder()
        .host_loopback(true)
        .build()
        .expect("a valid stack configuration")
        .attach(&pending)
        .expect("the stack attaches");
    let mut running = pending.proceed().expect("the command is released");
    let status = common::outcome_within(&mut running, Duration::from_secs(60));
    handle.stop().expect("the stack stops cleanly");

    assert!(status.success(), "the guest read the transfer to its end");
    assert_eq!(
        String::from_utf8_lossy(&observer.stdout).trim(),
        PAYLOAD.to_string(),
        "every byte of the transfer reached the guest",
    );
}

/// A host listener that answers each connection the way a `Connection: close`
/// server does — read the request, write a short response, close — and serves
/// `connections` of them one after another. Returns its port.
///
/// The close comes from the host, which is the point of the fixture: the stack
/// forwards it as the first FIN, so each finished exchange leaves the stack's
/// guest-facing socket in TIME_WAIT.
fn closing_listener(connections: usize) -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a loopback listener binds");
    let port = listener
        .local_addr()
        .expect("the listener has an address")
        .port();
    std::thread::spawn(move || {
        for _ in 0..connections {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            // Read the request out first: closing with the peer's bytes still
            // unread makes the kernel send a reset instead of the FIN this
            // fixture is about.
            let mut request = Vec::new();
            let mut buf = [0u8; 256];
            while let Ok(read) = stream.read(&mut buf) {
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..read]);
                if request.windows(4).any(|end| end == b"\r\n\r\n") {
                    break;
                }
            }
            let _ = stream.write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok");
            // Dropping the stream closes the connection from the host side.
        }
    });
    port
}

#[test]
fn back_to_back_connections_are_not_capped_by_finished_ones() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    // Comfortably more than the stack's 128 flow slots, so a stack that held a
    // slot for each finished exchange would run out. smoltcp keeps a closed
    // socket in TIME_WAIT for ten seconds, which would put the ceiling at
    // 12.8 connections a second; the guest below runs far faster than that, and
    // reports how many it completed either way.
    const CONNECTIONS: usize = 160;
    let port = closing_listener(CONNECTIONS);

    // wget is the client because it does not half-close before reading the
    // response: the host closes first, which is the shape that ends in
    // TIME_WAIT. nc would half-close as soon as its stdin ended, and the guest
    // closing first never reaches that state.
    let mut observer = Collect::default();
    let cage = Cage::builder()
        .rootfs(rootfs)
        .command("/bin/sh")
        .args([
            "-c",
            &format!(
                "i=0; while [ $i -lt {CONNECTIONS} ]; do \
                 /usr/bin/wget -q -O /dev/null http://10.0.2.2:{port}/ || break; \
                 i=$((i+1)); done; echo $i"
            ),
        ])
        .build()
        .expect("a valid sandbox configuration");
    let pending = cage
        .spawn_pending_with(&mut observer)
        .expect("the pending sandbox launches");
    let handle = NetStack::builder()
        .host_loopback(true)
        .build()
        .expect("a valid stack configuration")
        .attach(&pending)
        .expect("the stack attaches");
    let mut running = pending.proceed().expect("the command is released");
    let status = common::outcome_within(&mut running, Duration::from_secs(120));
    handle.stop().expect("the stack stops cleanly");

    assert!(status.success(), "the guest's loop ran to completion");
    assert_eq!(
        String::from_utf8_lossy(&observer.stdout).trim(),
        CONNECTIONS.to_string(),
        "every connection was admitted; a lower count is the flow table \
         filling with exchanges that are already over",
    );
}

#[test]
fn the_default_policy_blocks_a_host_local_service() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    let (port, _received) = banner_listener(b"unreachable\n");

    // Without host_loopback the gateway address is not mapped to loopback,
    // so the connection is refused (reset) and nc exits nonzero.
    let mut observer = Collect::default();
    let cage = Cage::builder()
        .rootfs(rootfs)
        .command("/bin/sh")
        .args([
            "-c",
            &format!("/usr/bin/nc -w 3 10.0.2.2 {port} < /dev/null"),
        ])
        .build()
        .expect("a valid sandbox configuration");
    let pending = cage
        .spawn_pending_with(&mut observer)
        .expect("the pending sandbox launches");
    let handle = NetStack::default()
        .attach(&pending)
        .expect("the stack attaches");
    let mut running = pending.proceed().expect("the command is released");
    let status = common::outcome_within(&mut running, Duration::from_secs(10));
    handle.stop().expect("the stack stops cleanly");

    assert!(
        !status.success(),
        "the default policy must refuse the host-local service",
    );
    // The decisive check: nc exits nonzero for many reasons, but the banner's
    // absence proves the connection never reached the host listener.
    let stdout = String::from_utf8_lossy(&observer.stdout);
    assert!(
        !stdout.contains("unreachable"),
        "the guest must not receive the host banner: {stdout:?}",
    );
}

/// A host UDP socket that echoes the first datagram back to its sender and
/// reports what it received. Returns its port and the receiver.
fn udp_echo() -> (u16, mpsc::Receiver<Vec<u8>>) {
    udp_echo_on(Ipv4Addr::LOCALHOST)
}

/// A host UDP socket on `address`, and its port.
fn udp_socket_on(address: Ipv4Addr) -> (u16, UdpSocket) {
    let socket = UdpSocket::bind((address, 0)).expect("a host UDP socket binds");
    let port = socket
        .local_addr()
        .expect("the socket has an address")
        .port();
    (port, socket)
}

/// [`udp_echo`], bound to `address`.
fn udp_echo_on(address: Ipv4Addr) -> (u16, mpsc::Receiver<Vec<u8>>) {
    let (port, socket) = udp_socket_on(address);
    let (send, recv) = mpsc::channel();
    std::thread::spawn(move || {
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("the read timeout is set");
        let mut buf = [0u8; 512];
        if let Ok((len, peer)) = socket.recv_from(&mut buf) {
            let _ = socket.send_to(&buf[..len], peer);
            let _ = send.send(buf[..len].to_vec());
        }
    });
    (port, recv)
}

/// Sends one datagram from the guest to the gateway's `port`, through a stack
/// built by `stack`, and asserts that the host echo on that port received it
/// and that the guest received the echo.
///
/// busybox `nc -u` sends the line and prints whatever comes back.
fn udp_round_trip(rootfs: &Path, port: u16, received: mpsc::Receiver<Vec<u8>>, stack: NetStack) {
    let mut observer = Collect::default();
    let cage = Cage::builder()
        .rootfs(rootfs)
        .command("/bin/sh")
        .args([
            "-c",
            &format!("echo datagram | /usr/bin/nc -u -w 3 10.0.2.2 {port}"),
        ])
        .build()
        .expect("a valid sandbox configuration");
    let pending = cage
        .spawn_pending_with(&mut observer)
        .expect("the pending sandbox launches");
    let handle = stack.attach(&pending).expect("the stack attaches");
    let mut running = pending.proceed().expect("the command is released");
    let _ = running.wait_timeout(Duration::from_secs(10));
    running.kill().ok();
    running.wait().ok();
    handle.stop().expect("the stack stops cleanly");

    let from_guest = received
        .recv_timeout(Duration::from_secs(2))
        .expect("the host socket received the guest's datagram");
    assert_eq!(String::from_utf8_lossy(&from_guest).trim(), "datagram");
    assert_eq!(
        String::from_utf8_lossy(&observer.stdout).trim(),
        "datagram",
        "the guest received the echoed datagram",
    );
}

#[test]
fn udp_reaches_a_host_socket() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    // The gateway address, which host_loopback maps to 127.0.0.1 on every
    // port.
    let (port, received) = udp_echo();
    let stack = NetStack::builder()
        .host_loopback(true)
        .build()
        .expect("a valid stack configuration");
    udp_round_trip(rootfs, port, received, stack);
}

#[test]
fn udp_reaches_a_host_socket_through_a_named_port() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    // The narrower grant maps UDP as it maps TCP: the one port it names.
    let (port, received) = udp_echo();
    let stack = NetStack::builder()
        .host_loopback_port(port)
        .build()
        .expect("a valid stack configuration");
    udp_round_trip(rootfs, port, received, stack);
}

// -- Destination rules -----------------------------------------------------
//
// The rules decide only what the stack would otherwise carry, which loopback
// never is, so the servers these tests reach listen on the host's own routable
// address.

/// The host's own routable IPv4 address, where these tests' servers listen, or
/// `None`, with the skip reported, where the host has none the stack carries
/// flows to.
fn routable() -> Option<Ipv4Addr> {
    let address = common::require::routable_v4()?;
    // A host whose own address falls in the guest's network would see every
    // flow to it refused as the guest's on-link traffic, rules or none.
    let carried = NetStack::default().forwards(Transport::Tcp, (address, 80).into());
    common::require::TUN
        .holds(
            carried,
            format!("the stack refuses the host's own address {address}"),
        )
        .then_some(address)
}

/// A stack with `allow` and `deny` rules, given as text, over `builder`.
fn ruled(builder: ferroday_cage::NetStackBuilder, allow: &[String], deny: &[String]) -> NetStack {
    let builder = allow.iter().fold(builder, |builder, rule| {
        builder.allow(rule.parse().expect("an allow rule"))
    });
    deny.iter()
        .fold(builder, |builder, rule| {
            builder.deny(rule.parse().expect("a deny rule"))
        })
        .build()
        .expect("address rules build")
}

/// Runs `script` in a sandbox with `stack` attached, for at most ten seconds,
/// and returns whether it exited successfully in that time and what it
/// printed. One still running then is killed.
fn run_under(rootfs: &Path, stack: &NetStack, script: &str) -> (bool, String) {
    let (ok, stdout, _) = run_reporting(rootfs, stack, script);
    (ok, stdout)
}

/// [`run_under`], returning the stack's reports too, each as [`summary`]
/// writes it.
fn run_reporting(rootfs: &Path, stack: &NetStack, script: &str) -> (bool, String, Vec<Summary>) {
    let (ok, stdout, reports) = run_collecting(&common::shell(rootfs, script), stack);
    (ok, stdout, reports.iter().map(summary).collect())
}

/// Runs `cage` with `stack` attached, for at most ten seconds, and returns
/// whether its command exited successfully in that time, what it printed, and
/// the stack's reports. One still running then is killed.
fn run_collecting(cage: &Cage, stack: &NetStack) -> (bool, String, Vec<NetStackReport>) {
    let mut observer = Collect::default();
    let pending = cage
        .spawn_pending_with(&mut observer)
        .expect("the pending sandbox launches");
    let mut handle = stack.attach(&pending).expect("the stack attaches");
    let reports = handle
        .take_reports()
        .expect("a fresh handle holds its reports");
    let mut running = pending.proceed().expect("the command is released");
    let status = running.wait_timeout(Duration::from_secs(10)).ok().flatten();
    if status.is_none() {
        let _ = running.kill();
        let _ = running.wait();
    }
    drop(running);
    handle.stop().expect("the stack stops cleanly");
    let reports = std::iter::from_fn(|| reports.recv().ok()).collect();
    (
        status.is_some_and(|status| status.success()),
        String::from_utf8_lossy(&observer.stdout).into_owned(),
        reports,
    )
}

/// What a report says of a flow: its transport, its destination, and the
/// decision, naming the rule that took it where one did, or the server it asks
/// for.
type Summary = (Transport, SocketAddr, String);

/// A report as a test compares it. The guest's port is left out, since the
/// guest's kernel chooses it; its address is the guest's own.
fn summary(report: &NetStackReport) -> Summary {
    let (transport, guest, destination, decision) = match report {
        NetStackReport::FlowAdmitted {
            transport,
            guest,
            destination,
            admission,
            ..
        } => (transport, guest, destination, admitted_as(admission)),
        NetStackReport::FlowRefused {
            transport,
            guest,
            destination,
            refusal,
            ..
        } => (transport, guest, destination, refused_as(refusal)),
        NetStackReport::ServerAsked {
            transport,
            guest,
            destination,
            server,
            ..
        } => (transport, guest, destination, format!("asks for {server}")),
        other => panic!("a report of something other than a flow: {other}"),
    };
    assert_eq!(guest.ip(), IpAddr::from([10, 0, 2, 15]), "{report}");
    (*transport, *destination, decision)
}

/// What admitted a flow or a question, as a test compares it, naming the rule
/// where one decided.
fn admitted_as(admission: &FlowAdmission) -> String {
    match admission {
        FlowAdmission::Allowed { rule, .. } => format!("allowed by {rule}"),
        other => format!("carried as {other:?}"),
    }
}

/// Why a flow or a question was refused, as a test compares it, naming the
/// rule where one decided.
fn refused_as(refusal: &FlowRefusal) -> String {
    match refusal {
        FlowRefusal::Denied { rule, .. } => format!("denied by {rule}"),
        FlowRefusal::PrivateBehindName { rule, .. } => format!("private behind {rule}"),
        FlowRefusal::NameOverUdp { rule, .. } => format!("over udp under {rule}"),
        FlowRefusal::ServerNameNotAllowed { name, .. } => format!("server {name} not allowed"),
        FlowRefusal::ServerNameDenied { name, rule, .. } => {
            format!("server {name} denied by {rule}")
        }
        other => format!("refused as {other:?}"),
    }
}

/// The summary of a flow over TCP to `destination`.
fn tcp(destination: impl Into<SocketAddr>, decision: impl Into<String>) -> Summary {
    (Transport::Tcp, destination.into(), decision.into())
}

/// Whether a host server's receiver stays empty: the guest never reached it.
fn never_reached(received: &mpsc::Receiver<Vec<u8>>) -> bool {
    received.recv_timeout(Duration::from_millis(500)).is_err()
}

/// What the stack answered a flow or a question, as its report says and as an
/// explanation's finding says.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Answered {
    Admitted(FlowAdmission),
    Refused(FlowRefusal),
}

impl Answered {
    /// What `answer`, an explanation's, says the stack does.
    fn explained(answer: &StackAnswer) -> Answered {
        match answer {
            StackAnswer::Admitted(admission) => Answered::Admitted(admission.clone()),
            StackAnswer::Refused(refusal) => Answered::Refused(refusal.clone()),
            other => panic!("{other} is neither an admission nor a refusal"),
        }
    }
}

/// What the stack's reports say it did with the flow over `transport` to
/// `target`: the one report of it.
#[track_caller]
fn reported_flow(reports: &[NetStackReport], transport: Transport, target: SocketAddr) -> Answered {
    let mut of_the_flow = reports.iter().filter_map(|report| match report {
        NetStackReport::FlowAdmitted {
            transport: over,
            destination,
            admission,
            ..
        } if (*over, *destination) == (transport, target) => {
            Some(Answered::Admitted(admission.clone()))
        }
        NetStackReport::FlowRefused {
            transport: over,
            destination,
            refusal,
            ..
        } if (*over, *destination) == (transport, target) => {
            Some(Answered::Refused(refusal.clone()))
        }
        _ => None,
    });
    let answered = of_the_flow
        .next()
        .unwrap_or_else(|| panic!("no report of a flow to {target}: {reports:?}"));
    // A refused connection is one the guest may try again, and each is told.
    assert!(of_the_flow.all(|again| again == answered), "{reports:?}");
    answered
}

/// What the stack's reports say its nameserver did with a question for
/// `name`'s addresses.
#[track_caller]
fn reported_question(reports: &[NetStackReport], name: &str) -> Answered {
    reports
        .iter()
        .find_map(|report| match report {
            NetStackReport::QuestionRelayed {
                name: asked,
                admission,
                ..
            } if asked == name => Some(Answered::Admitted(admission.clone())),
            NetStackReport::QuestionRefused {
                name: asked,
                refusal,
                ..
            } if asked == name => Some(Answered::Refused(refusal.clone())),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no report of a question for {name}: {reports:?}"))
}

/// The answer of the explanation's finding about a flow to `to`.
#[track_caller]
fn explained_flow(explanation: &Explanation, to: FlowTo) -> Answered {
    explanation
        .findings
        .iter()
        .find_map(|finding| match &finding.decision {
            Decision::Flow(flow) if flow.to == to => Some(Answered::explained(&flow.outcome)),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no finding of a flow to {to:?}:\n{explanation}"))
}

/// The answer of the explanation's finding about a question.
#[track_caller]
fn explained_question(explanation: &Explanation) -> Answered {
    explanation
        .findings
        .iter()
        .find_map(|finding| match &finding.decision {
            Decision::Question(question) => Some(Answered::explained(&question.outcome)),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no finding of a question:\n{explanation}"))
}

#[test]
fn a_flow_comes_to_what_its_explanation_said() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    let Some(host) = routable() else {
        return;
    };
    let (port, _received) = banner_listener_on(host, b"reached\n");
    let (local_port, _local) = banner_listener(b"reached on loopback\n");
    let on_host = SocketAddr::from((host, port));
    let gateway = SocketAddr::from(([10, 0, 2, 2], local_port));
    let loopback = SocketAddr::from(([127, 0, 0, 1], local_port));
    let guest = SocketAddr::from(([10, 0, 2, 15], local_port));
    let rules = |allow: &[String], deny: &[String]| ruled(NetStack::builder(), allow, deny);
    let mapped = ruled(NetStack::builder().host_loopback(true), &[], &[]);
    // Each stack, the flow tried through it, and whether the stack carries it,
    // or `None` where the flow is to an address of the sandbox's own and never
    // reaches the stack.
    let bounded = || rules(&["192.0.2.0/24".into()], &[]);
    let cases = [
        (rules(&[], &[]), Transport::Tcp, on_host, Some(true)),
        (
            rules(&[format!("{host}:{port}")], &[]),
            Transport::Tcp,
            on_host,
            Some(true),
        ),
        (bounded(), Transport::Tcp, on_host, Some(false)),
        (
            rules(&[], &[host.to_string()]),
            Transport::Tcp,
            on_host,
            Some(false),
        ),
        (
            rules(&[format!("tcp:{host}")], &[]),
            Transport::Udp,
            on_host,
            Some(false),
        ),
        (rules(&[], &[]), Transport::Udp, on_host, Some(true)),
        (rules(&[], &[]), Transport::Tcp, gateway, Some(false)),
        (mapped, Transport::Tcp, gateway, Some(true)),
        (bounded(), Transport::Tcp, loopback, None),
        (bounded(), Transport::Tcp, guest, None),
    ];
    for (stack, transport, target, carried) in cases {
        let what = format!("{transport}:{target} under {stack:?}");
        let (address, port) = (target.ip(), target.port());
        let script = match transport {
            Transport::Udp => format!("echo ping | /usr/bin/nc -u -w 1 {address} {port}; true"),
            _ => format!("echo ping | /usr/bin/nc -w 3 {address} {port}; true"),
        };
        let cage = common::shell(rootfs, &script);
        let query = DestinationQuery::to(transport, target);
        let explanation = cage.explain_destination(Some(&stack), &query);
        let (_, _, reports) = run_collecting(&cage, &stack);
        let Some(carried) = carried else {
            // The stack has no finding of it, and saw no flow.
            assert_eq!(explanation.findings.len(), 1, "{what}:\n{explanation}");
            assert_eq!(explanation.verdict, Verdict::NotRefused, "{what}");
            assert!(reports.is_empty(), "{what}: {reports:?}");
            continue;
        };
        let explained = explained_flow(&explanation, FlowTo::Address(target));
        assert_eq!(
            matches!(explained, Answered::Admitted(_)),
            carried,
            "{what}:\n{explanation}"
        );
        let verdict_refuses = matches!(explanation.verdict, Verdict::Refused { .. });
        assert_eq!(verdict_refuses, !carried, "{what}:\n{explanation}");
        assert_eq!(
            reported_flow(&reports, transport, target),
            explained,
            "{what}:\n{explanation}"
        );
    }
}

#[test]
fn a_name_comes_to_what_its_explanation_said() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    // The stand-in resolver answers the known name with one public address.
    let resolved = SocketAddr::from(([192, 0, 2, 1], 443));
    let script = format!("echo ping | /usr/bin/nc -w 1 {KNOWN_NAME} 443; true");
    let cases: [(&[&str], &[&str]); 4] = [
        (&[], &[]),
        (&[KNOWN_NAME], &[]),
        (&["198.51.100.0/24"], &[]),
        (&[], &[KNOWN_NAME]),
    ];
    for (allow, deny) in cases {
        let what = format!("allow {allow:?}, deny {deny:?}");
        let resolver = Resolver::new(1);
        let to_strings = |rules: &[&str]| rules.iter().map(ToString::to_string).collect::<Vec<_>>();
        let stack = ruled(
            NetStack::builder().upstream(resolver.address()),
            &to_strings(allow),
            &to_strings(deny),
        );
        let cage = Cage::builder()
            .rootfs(rootfs)
            .nameservers(["10.0.2.3".parse().expect("an address")])
            .command("/bin/sh")
            .args(["-c", &script])
            .build()
            .expect("the sandbox builds");
        let query = format!("{KNOWN_NAME}:443").parse().expect("a query");
        let explanation = cage.explain_destination(Some(&stack), &query);

        let (_, _, reports) = run_collecting(&cage, &stack);
        let question = explained_question(&explanation);
        assert_eq!(
            reported_question(&reports, KNOWN_NAME),
            question,
            "{what}:\n{explanation}"
        );
        // A name whose question is refused resolves to nothing, and no flow
        // follows. One that is relayed resolves to a public address here.
        match question {
            Answered::Refused(_) => {
                assert!(
                    matches!(explanation.verdict, Verdict::Refused { .. }),
                    "{what}:\n{explanation}"
                );
                let flows = reports.iter().filter(|report| {
                    matches!(
                        report,
                        NetStackReport::FlowAdmitted { .. } | NetStackReport::FlowRefused { .. }
                    )
                });
                assert_eq!(flows.count(), 0, "{what}: {reports:?}");
            }
            Answered::Admitted(_) => assert_eq!(
                reported_flow(&reports, Transport::Tcp, resolved),
                explained_flow(&explanation, FlowTo::Public),
                "{what}:\n{explanation}"
            ),
        }
    }
}

#[test]
fn an_allow_rule_carries_its_range_and_refuses_the_rest() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    let Some(host) = routable() else {
        return;
    };
    let connect = |port| format!("echo ping | /usr/bin/nc -w 3 {host} {port}");

    let (port, received) = banner_listener_on(host, b"admitted\n");
    let stack = ruled(NetStack::builder(), &[format!("{host}/32:{port}")], &[]);
    let (ok, stdout, reports) = run_reporting(rootfs, &stack, &connect(port));
    assert!(ok && stdout.contains("admitted"), "{stdout}");
    assert_eq!(
        reports,
        [tcp((host, port), format!("allowed by {host}:{port}"))]
    );
    let from_guest = received
        .recv_timeout(Duration::from_secs(2))
        .expect("the host's server heard from the guest");
    assert_eq!(String::from_utf8_lossy(&from_guest).trim(), "ping");

    // An allow rule that leaves the host out refuses it, as one admitting the
    // host on another port does.
    for allow in ["192.0.2.0/24".to_string(), format!("{host}:1")] {
        let (port, received) = banner_listener_on(host, b"refused\n");
        let stack = ruled(NetStack::builder(), std::slice::from_ref(&allow), &[]);
        let (ok, stdout, reports) = run_reporting(rootfs, &stack, &connect(port));
        assert!(!ok && !stdout.contains("refused"), "{allow}: {stdout}");
        assert!(never_reached(&received), "{allow}");
        assert_eq!(reports, [tcp((host, port), "refused as NotAllowed")]);
    }
}

#[test]
fn a_deny_rule_refuses_what_an_allow_rule_admits_and_alone_admits_the_rest() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    let Some(host) = routable() else {
        return;
    };
    let both = |denied: u16, carried: u16| {
        format!(
            "/usr/bin/nc -w 3 {host} {denied} < /dev/null; \
             echo ping | /usr/bin/nc -w 3 {host} {carried}"
        )
    };
    for allow in [vec![format!("{host}/32")], vec![]] {
        let (denied, denied_received) = banner_listener_on(host, b"denied\n");
        let (carried, carried_received) = banner_listener_on(host, b"carried\n");
        let stack = ruled(
            NetStack::builder(),
            &allow,
            &[format!("tcp:{host}:{denied}")],
        );
        let (_, stdout, reports) = run_reporting(rootfs, &stack, &both(denied, carried));
        assert!(
            !stdout.contains("denied") && stdout.contains("carried"),
            "under {allow:?}: {stdout}"
        );
        let admitted = match allow.is_empty() {
            true => "carried as Default".to_string(),
            false => format!("allowed by {host}"),
        };
        assert_eq!(
            reports,
            [
                tcp((host, denied), format!("denied by tcp:{host}:{denied}")),
                tcp((host, carried), admitted),
            ],
            "under {allow:?}"
        );
        assert!(never_reached(&denied_received), "under {allow:?}");
        carried_received
            .recv_timeout(Duration::from_secs(2))
            .expect("the carried port's server heard from the guest");
    }
}

/// The host's own address is local, whether a private range holds it or only
/// the host's own networks, which the stack reads as it attaches.
#[test]
fn local_matches_the_host_s_own_address() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    let Some(host) = routable() else {
        return;
    };
    let connect = |port| format!("echo ping | /usr/bin/nc -w 3 {host} {port}");

    let (port, received) = banner_listener_on(host, b"refused\n");
    let stack = ruled(NetStack::builder(), &[], &["@local".to_string()]);
    let (ok, stdout, reports) = run_reporting(rootfs, &stack, &connect(port));
    assert!(!ok && !stdout.contains("refused"), "{stdout}");
    assert!(never_reached(&received));
    assert_eq!(reports, [tcp((host, port), "denied by @local")]);

    let (port, received) = banner_listener_on(host, b"admitted\n");
    let allow = format!("tcp:@local:{port}");
    let stack = ruled(NetStack::builder(), std::slice::from_ref(&allow), &[]);
    let (ok, stdout, reports) = run_reporting(rootfs, &stack, &connect(port));
    assert!(ok && stdout.contains("admitted"), "{stdout}");
    assert_eq!(reports, [tcp((host, port), format!("allowed by {allow}"))]);
    received
        .recv_timeout(Duration::from_secs(2))
        .expect("the host's server heard from the guest");
}

#[test]
fn a_transport_rule_carries_its_own_transport_alone() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    let Some(host) = routable() else {
        return;
    };
    let send = |port| format!("echo datagram | /usr/bin/nc -u -w 2 {host} {port}");

    let (port, received) = udp_echo_on(host);
    let stack = ruled(NetStack::builder(), &[format!("udp:{host}")], &[]);
    let (_, stdout) = run_under(rootfs, &stack, &send(port));
    let from_guest = received
        .recv_timeout(Duration::from_secs(2))
        .expect("the host's socket received the guest's datagram");
    assert_eq!(String::from_utf8_lossy(&from_guest).trim(), "datagram");
    assert_eq!(stdout.trim(), "datagram", "the echo reached the guest");

    let (port, received) = udp_echo_on(host);
    let stack = ruled(NetStack::builder(), &[format!("tcp:{host}")], &[]);
    let (_, stdout) = run_under(rootfs, &stack, &send(port));
    assert!(never_reached(&received), "a TCP rule carried a datagram");
    assert!(stdout.trim().is_empty(), "{stdout}");
}

/// Every datagram that has reached `socket`, taken once the run that sent them
/// and the stack that carried them have ended, so that all of them are there.
fn datagrams_at(socket: &UdpSocket) -> Vec<Vec<u8>> {
    socket
        .set_read_timeout(Some(Duration::from_millis(50)))
        .expect("the read timeout is set");
    let mut buf = [0u8; 2048];
    std::iter::from_fn(|| {
        let (len, _) = socket.recv_from(&mut buf).ok()?;
        Some(buf[..len].to_vec())
    })
    .collect()
}

#[test]
fn a_quic_connection_is_held_to_the_deny_name_rules() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    let Some(host) = routable() else {
        return;
    };
    // RFC 9001's sample client Initial, which asks for `example.com`, sent from
    // the guest as one datagram.
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/quic");
    let initial = std::fs::read(fixtures.join("rfc9001-client-initial.bin"))
        .expect("the sample Initial is readable");
    let send = |port| {
        format!(
            "/usr/bin/nc -u -w 1 {host} {port} < /mnt/rfc9001-client-initial.bin; \
             echo datagram | /usr/bin/nc -u -w 1 {host} {port}; true"
        )
    };
    let run = |stack: &NetStack, port| {
        let mut observer = Collect::default();
        let pending = Cage::builder()
            .rootfs(rootfs)
            .bind_ro(&fixtures, "/mnt")
            .command("/bin/sh")
            .args(["-c", &send(port)])
            .build()
            .expect("a valid sandbox configuration")
            .spawn_pending_with(&mut observer)
            .expect("the pending sandbox launches");
        let mut handle = stack.attach(&pending).expect("the stack attaches");
        let reports = handle
            .take_reports()
            .expect("a fresh handle holds its reports");
        let mut running = pending.proceed().expect("the command is released");
        if running
            .wait_timeout(Duration::from_secs(10))
            .ok()
            .flatten()
            .is_none()
        {
            let _ = running.kill();
            let _ = running.wait();
        }
        drop(running);
        handle.stop().expect("the stack stops cleanly");
        std::iter::from_fn(|| reports.recv().ok())
            .map(|report| summary(&report))
            .collect::<Vec<_>>()
    };

    // Under a deny rule for another name, the Initial is carried as it is.
    let (port, socket) = udp_socket_on(host);
    let stack = ruled(NetStack::builder(), &[], &["other.example".to_string()]);
    let reports = run(&stack, port);
    let received = datagrams_at(&socket);
    assert_eq!(received, [initial.clone(), b"datagram\n".to_vec()]);
    let destination = SocketAddr::from((host, port));
    let reported = |decision: &str| (Transport::Udp, destination, decision.to_string());
    assert_eq!(
        reports,
        [
            reported("carried as Default"),
            reported("asks for example.com"),
            reported("carried as Default"),
        ]
    );

    // Under a deny rule for its name, the Initial is refused and reported, and
    // the flow carries the rest.
    let (port, socket) = udp_socket_on(host);
    let stack = ruled(NetStack::builder(), &[], &["example.com".to_string()]);
    let reports = run(&stack, port);
    let received = datagrams_at(&socket);
    assert_eq!(received, [b"datagram\n".to_vec()]);
    let destination = SocketAddr::from((host, port));
    assert!(
        reports.contains(&(
            Transport::Udp,
            destination,
            "server example.com denied by example.com".to_string()
        )),
        "{reports:?}"
    );
}

#[test]
fn rules_that_admit_nothing_leave_the_stacks_own_grants() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    let everything = ["0.0.0.0/0".to_string(), "::/0".to_string()];

    // The gateway's loopback mapping and the nameserver, under a deny over
    // both families whole.
    let (port, received) = banner_listener(b"mapped\n");
    let resolver = Resolver::new(1);
    let stack = ruled(
        NetStack::builder()
            .host_loopback_port(port)
            .upstream(resolver.address()),
        &[],
        &everything,
    );
    let mut observer = Collect::default();
    let pending = Cage::builder()
        .rootfs(rootfs)
        .nameservers(stack.nameservers())
        .command("/bin/sh")
        .args([
            "-c",
            &format!("echo ping | /usr/bin/nc -w 3 10.0.2.2 {port}; getent hosts {KNOWN_NAME}"),
        ])
        .build()
        .expect("a valid sandbox configuration")
        .spawn_pending_with(&mut observer)
        .expect("the pending sandbox launches");
    let handle = stack.attach(&pending).expect("the stack attaches");
    let mut running = pending.proceed().expect("the command is released");
    common::outcome_within(&mut running, Duration::from_secs(30));
    drop(running);
    handle.stop().expect("the stack stops cleanly");
    let printed = String::from_utf8_lossy(&observer.stdout);
    assert!(printed.contains("mapped"), "{printed}");
    assert!(
        printed.contains("192.0.2.1"),
        "the name resolved: {printed}"
    );
    received
        .recv_timeout(Duration::from_secs(2))
        .expect("the mapped port's server heard from the guest");

    // A published port, under the same deny.
    let mut observer = Collect::default();
    let pending = common::shell(rootfs, "echo hello from the guest | /usr/bin/nc -l -p 8000")
        .spawn_pending_with(&mut observer)
        .expect("the pending sandbox launches");
    let stack = ruled(
        NetStack::builder().publish((Ipv4Addr::LOCALHOST, 0).into(), 8000),
        &[],
        &everything,
    );
    let handle = stack.attach(&pending).expect("the stack attaches");
    let address = handle.published()[0];
    let mut running = pending.proceed().expect("the command is released");
    let (stream, greeting) = connect_published(address);
    assert_eq!(greeting, "hello from the guest\n");
    stream
        .shutdown(std::net::Shutdown::Both)
        .expect("the host closes");
    common::outcome_within(&mut running, Duration::from_secs(10));
    drop(running);
    handle.stop().expect("the stack stops cleanly");
}

// Each flow the stack decides is reported, carried or refused, to the queue the
// handle hands out. The destinations here are refused before anything leaves
// the host, or carried to a listener on the host's loopback, so no test needs a
// route outward.

#[test]
fn each_refusal_arrives_as_its_report() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    let (mapped, received) = banner_listener(b"mapped\n");
    let stack = ruled(
        NetStack::builder().host_loopback_port(mapped),
        &["tcp:198.51.100.0/24:443".to_string()],
        &["tcp:198.51.100.66".to_string()],
    );
    // A refused connection is reset, so each `nc` ends at once. The datagrams
    // are three from one socket, one flow.
    let script = format!(
        "echo ping | /usr/bin/nc -w 3 10.0.2.2 {mapped}; \
         for target in '192.0.2.1 443' '198.51.100.66 443' '169.254.169.254 80' \
             '10.0.2.2 9' '10.0.2.3 80'; do \
             /usr/bin/nc -w 3 $target < /dev/null; \
         done; \
         (echo a; sleep 0.2; echo b; sleep 0.2; echo c) | /usr/bin/nc -u -w 1 192.0.2.1 53; \
         true"
    );
    let (_, stdout, reports) = run_reporting(rootfs, &stack, &script);
    assert!(stdout.contains("mapped"), "{stdout}");
    received
        .recv_timeout(Duration::from_secs(2))
        .expect("the mapped port's server heard from the guest");
    assert_eq!(
        reports,
        [
            tcp(
                (Ipv4Addr::new(10, 0, 2, 2), mapped),
                "carried as HostLoopback"
            ),
            tcp(([192, 0, 2, 1], 443), "refused as NotAllowed"),
            tcp(([198, 51, 100, 66], 443), "denied by tcp:198.51.100.66"),
            tcp(([169, 254, 169, 254], 80), "refused as LinkLocal"),
            tcp(([10, 0, 2, 2], 9), "refused as GatewayUnmapped"),
            tcp(([10, 0, 2, 3], 80), "refused as GuestNetwork"),
            (
                Transport::Udp,
                ([192, 0, 2, 1], 53).into(),
                "refused as NotAllowed".to_string()
            ),
        ]
    );
}

#[test]
fn a_reader_that_never_reads_costs_reports_and_never_a_flow() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    // More refused connections than the queue holds, then one the stack
    // carries, while nothing reads the reports.
    const REFUSED: usize = 1100;
    const QUEUED: usize = 1024;
    let (mapped, received) = banner_listener(b"carried past the full queue\n");
    let script = format!(
        "i=0; while [ $i -lt {REFUSED} ]; do \
             /usr/bin/nc -w 1 10.0.2.2 9 < /dev/null 2> /dev/null; i=$((i + 1)); \
         done; \
         echo ping | /usr/bin/nc -w 3 10.0.2.2 {mapped}"
    );
    let mut observer = Collect::default();
    let pending = common::shell(rootfs, &script)
        .spawn_pending_with(&mut observer)
        .expect("the pending sandbox launches");
    let stack = NetStack::builder()
        .host_loopback_port(mapped)
        .build()
        .expect("a valid stack configuration");
    let mut handle = stack.attach(&pending).expect("the stack attaches");
    let reports = handle
        .take_reports()
        .expect("a fresh handle holds its reports");
    let mut running = pending.proceed().expect("the command is released");
    let status = common::outcome_within(&mut running, Duration::from_secs(60));
    drop(running);
    handle.stop().expect("the stack stops cleanly");

    assert!(status.success(), "{status:?}");
    assert!(
        String::from_utf8_lossy(&observer.stdout).contains("carried past the full queue"),
        "the last connection was carried"
    );
    received
        .recv_timeout(Duration::from_secs(2))
        .expect("the mapped port's server heard from the guest");

    // The queue kept the first reports it was offered, and counted the rest,
    // the carried connection's among them.
    let kept: Vec<NetStackReport> = std::iter::from_fn(|| reports.recv().ok()).collect();
    assert_eq!(kept.len(), QUEUED);
    assert!(
        kept.iter()
            .all(|report| summary(report) == tcp(([10, 0, 2, 2], 9), "refused as GatewayUnmapped")),
        "{kept:?}"
    );
    assert_eq!(
        reports.dropped(),
        u64::try_from(REFUSED + 1 - QUEUED).unwrap()
    );
}

#[test]
fn the_stack_resolves_only_for_the_gateway() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    // The interface accepts every destination so that routed traffic reaches
    // the flows' sockets. That switch would also have it answer address
    // resolution for the whole of the guest's link, which would make the stack
    // claim to be every address on it — and would leave the guest with a
    // resolved neighbour for a host that does not exist. Both families resolve:
    // ARP for IPv4, neighbor discovery for IPv6.
    let mut observer = Collect::default();
    let cage = Cage::builder()
        .rootfs(rootfs)
        .command("/bin/sh")
        .args([
            "-c",
            // The routed addresses resolve the gateway on their way out; the
            // on-link ones are asked after directly. `fd00::1:2` shares the
            // gateway's low sixteen bits, which is all smoltcp's own
            // solicited-node check compares.
            "/usr/bin/nc -w 2 203.0.113.9 80 </dev/null; \
             /usr/bin/nc -w 2 10.0.2.99 80 </dev/null; \
             /usr/bin/nc -w 2 2001:db8::9 80 </dev/null; \
             /usr/bin/nc -w 2 fd00::1:2 80 </dev/null; \
             cat /proc/net/arp; \
             /sbin/ip -6 neigh show",
        ])
        .build()
        .expect("a valid sandbox configuration");
    let pending = cage
        .spawn_pending_with(&mut observer)
        .expect("the pending sandbox launches");
    let handle = NetStack::default()
        .attach(&pending)
        .expect("the stack attaches");
    let mut running = pending.proceed().expect("the command is released");
    common::outcome_within(&mut running, Duration::from_secs(30));
    handle.stop().expect("the stack stops cleanly");

    // A completed ARP entry carries flags 0x2; one the guest asked after and
    // never heard back about stays at 0x0, or is absent entirely.
    let table = String::from_utf8_lossy(&observer.stdout);
    let resolved = |address: &str| {
        table
            .lines()
            .filter(|line| line.split_whitespace().next() == Some(address))
            .any(|line| line.split_whitespace().nth(2) == Some("0x2"))
    };
    assert!(
        resolved("10.0.2.2"),
        "the gateway is the stack, and answers for itself: {table}",
    );
    assert!(
        !resolved("10.0.2.99"),
        "nothing holds an on-link address other than the gateway: {table}",
    );

    // A resolved IPv6 neighbour carries the hardware address it resolved to;
    // a failed or incomplete one carries none.
    let resolved_v6 = |address: &str| {
        table
            .lines()
            .filter(|line| line.split_whitespace().next() == Some(address))
            .any(|line| line.split_whitespace().any(|field| field == "lladdr"))
    };
    assert!(
        resolved_v6("fd00::2"),
        "the gateway is the stack, and answers for itself: {table}",
    );
    assert!(
        !resolved_v6("fd00::1:2"),
        "nothing holds an on-link address other than the gateway: {table}",
    );
}

#[test]
fn stopping_after_the_sandbox_exits_is_clean() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    // A short-lived command: the sandbox exits well before the stack is
    // stopped, exercising the pump holding the dead namespace open.
    let cage = Cage::builder()
        .rootfs(rootfs)
        .command("/bin/true")
        .build()
        .expect("a valid sandbox configuration");
    let pending = cage.spawn_pending().expect("the pending sandbox launches");
    let handle = NetStack::default()
        .attach(&pending)
        .expect("the stack attaches");
    let mut running = pending.proceed().expect("the command is released");
    let status = running.wait().expect("the wait completes");
    assert!(status.success());

    // Give the pump a moment to notice nothing (it must not exit on its
    // own), then stop it.
    std::thread::sleep(Duration::from_millis(200));
    assert!(handle.is_running(), "the pump does not stop by itself");
    handle
        .stop()
        .expect("the stack stops cleanly after the sandbox");
}

#[test]
fn a_named_loopback_port_is_the_only_one_mapped() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    let (granted, _) = banner_listener(b"through the granted port\n");
    let (withheld, withheld_received) = banner_listener(b"through the withheld port\n");

    // Only `granted` maps onto the host's loopback. The guest tries both, and
    // reports what each gave it.
    let mut observer = Collect::default();
    let cage = Cage::builder()
        .rootfs(rootfs)
        .command("/bin/sh")
        .args([
            "-c",
            &format!(
                "echo ping | /usr/bin/nc -w 3 10.0.2.2 {granted}; \
                 /usr/bin/nc -w 3 10.0.2.2 {withheld} < /dev/null; true"
            ),
        ])
        .build()
        .expect("a valid sandbox configuration");
    let pending = cage
        .spawn_pending_with(&mut observer)
        .expect("the pending sandbox launches");
    let handle = NetStack::builder()
        .host_loopback_port(granted)
        .build()
        .expect("a valid stack configuration")
        .attach(&pending)
        .expect("the stack attaches");
    let mut running = pending.proceed().expect("the command is released");
    common::outcome_within(&mut running, Duration::from_secs(15));
    handle.stop().expect("the stack stops cleanly");

    let stdout = String::from_utf8_lossy(&observer.stdout);
    assert!(
        stdout.contains("through the granted port"),
        "the named port reaches the host service: {stdout:?}",
    );
    assert!(
        !stdout.contains("through the withheld port"),
        "a port not named is refused: {stdout:?}",
    );
    assert!(
        withheld_received
            .recv_timeout(Duration::from_millis(200))
            .is_err(),
        "the withheld service never saw a connection",
    );
}

/// Connects to a published port until the guest's server answers, returning
/// the connected stream and the first line it sent.
///
/// The host listener accepts at once, but the guest's server may not be
/// listening yet, and a connection the guest refuses is reset on the host side
/// before anything arrives. So each attempt reads, and one that ends empty is
/// retried.
fn connect_published(address: std::net::SocketAddr) -> (std::net::TcpStream, String) {
    let greeted = || {
        let mut stream = std::net::TcpStream::connect(address).ok()?;
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("the read timeout is set");
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        while let Ok(1) = stream.read(&mut byte) {
            line.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
        }
        (!line.is_empty()).then(|| (stream, String::from_utf8_lossy(&line).into_owned()))
    };
    let mut answered = None;
    common::wait::within(Duration::from_secs(10), || {
        answered = greeted();
        answered.is_some()
    });
    answered.unwrap_or_else(|| panic!("the guest's server never answered on {address}"))
}

#[test]
fn a_published_port_reaches_a_server_in_the_guest() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    // The guest serves one connection on its port 8000: it greets, then prints
    // whatever it is sent. The host reaches it through a port the kernel picks.
    let mut observer = Collect::default();
    let cage = common::shell(rootfs, "echo hello from the guest | /usr/bin/nc -l -p 8000");
    let pending = cage
        .spawn_pending_with(&mut observer)
        .expect("the pending sandbox launches");
    let handle = NetStack::builder()
        .publish((Ipv4Addr::LOCALHOST, 0).into(), 8000)
        .build()
        .expect("a valid stack configuration")
        .attach(&pending)
        .expect("the stack attaches");
    let address = handle.published()[0];
    assert_ne!(
        address.port(),
        0,
        "the handle reports the port the kernel chose"
    );
    let mut running = pending.proceed().expect("the command is released");

    let (mut stream, greeting) = connect_published(address);
    assert_eq!(greeting, "hello from the guest\n");
    stream.write_all(b"ping\n").expect("the host writes");
    stream
        .shutdown(std::net::Shutdown::Write)
        .expect("the host half-closes");
    let status = common::outcome_within(&mut running, Duration::from_secs(10));
    handle.stop().expect("the stack stops cleanly");

    assert!(status.success(), "the guest's server ran to completion");
    assert_eq!(
        String::from_utf8_lossy(&observer.stdout).trim(),
        "ping",
        "the host's line reached the guest",
    );
}

#[test]
fn a_published_port_already_in_use_is_refused_at_attach() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    let taken = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a loopback listener binds");
    let address = taken.local_addr().expect("the listener has an address");
    let cage = sleeper(rootfs);
    let pending = cage.spawn_pending().expect("the pending sandbox launches");
    let err = NetStack::builder()
        .publish(address, 80)
        .build()
        .expect("a valid stack configuration")
        .attach(&pending)
        .expect_err("the address is held by another listener");
    assert!(
        matches!(&err, NetStackError::Publish { host, .. } if *host == address),
        "{err:?}",
    );
}

#[test]
fn a_published_connection_the_guest_refuses_is_reset_on_the_host() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    // Nothing in the guest listens on the published port. The host listener
    // accepts regardless, so the guest's refusal, its kernel's reset, reaches
    // the host as a reset before any byte, never as an end of stream.
    let pending = sleeper(rootfs)
        .spawn_pending()
        .expect("the pending sandbox launches");
    let handle = NetStack::builder()
        .publish((Ipv4Addr::LOCALHOST, 0).into(), 8000)
        .build()
        .expect("a valid stack configuration")
        .attach(&pending)
        .expect("the stack attaches");
    let address = handle.published()[0];
    let mut running = pending.proceed().expect("the command is released");

    let mut stream = std::net::TcpStream::connect(address).expect("the host listener accepts");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("the read timeout is set");
    let mut buf = [0u8; 16];
    let outcome = stream.read(&mut buf);
    running.kill().expect("the kill is delivered");
    running.wait().expect("the wait completes after a kill");
    handle.stop().expect("the stack stops cleanly");

    assert!(
        matches!(&outcome, Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset),
        "the refused connection was not reset on the host side: {outcome:?}",
    );
}

#[test]
fn a_published_port_reaches_a_server_in_the_guest_over_ipv6() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    if !common::require::TUN.holds(
        TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).is_ok(),
        "the host has no IPv6 loopback",
    ) {
        return;
    }
    // An IPv6 listener carries its connections to the guest's IPv6 address,
    // from the gateway's.
    let mut observer = Collect::default();
    let cage = common::shell(rootfs, "echo hello over ipv6 | /usr/bin/nc -l -p 8000");
    let pending = cage
        .spawn_pending_with(&mut observer)
        .expect("the pending sandbox launches");
    let handle = NetStack::builder()
        .publish((Ipv6Addr::LOCALHOST, 0).into(), 8000)
        .build()
        .expect("a valid stack configuration")
        .attach(&pending)
        .expect("the stack attaches");
    let address = handle.published()[0];
    assert!(address.is_ipv6(), "{address}");
    let mut running = pending.proceed().expect("the command is released");

    let (mut stream, greeting) = connect_published(address);
    assert_eq!(greeting, "hello over ipv6\n");
    stream.write_all(b"ping\n").expect("the host writes");
    stream
        .shutdown(std::net::Shutdown::Write)
        .expect("the host half-closes");
    let status = common::outcome_within(&mut running, Duration::from_secs(10));
    handle.stop().expect("the stack stops cleanly");

    assert!(status.success(), "the guest's server ran to completion");
    assert_eq!(String::from_utf8_lossy(&observer.stdout).trim(), "ping");
}

/// Runs `script` in a sandbox whose `resolv.conf` names `nameservers`, with a
/// stack whose nameserver asks `resolver`, and returns what it printed.
fn resolve_in_guest(
    rootfs: &Path,
    resolver: &Resolver,
    nameservers: &[&str],
    script: &str,
) -> String {
    let mut observer = Collect::default();
    let cage = Cage::builder()
        .rootfs(rootfs)
        .nameservers(nameservers.iter().map(|address| address.parse().unwrap()))
        .command("/bin/sh")
        .args(["-c", script])
        .build()
        .expect("a valid sandbox configuration");
    let pending = cage
        .spawn_pending_with(&mut observer)
        .expect("the pending sandbox launches");
    let handle = NetStack::builder()
        .upstream(resolver.address())
        .build()
        .expect("a stack asking the stand-in resolver")
        .attach(&pending)
        .expect("the stack attaches");
    let mut running = pending.proceed().expect("the command is released");
    common::outcome_within(&mut running, Duration::from_secs(60));
    handle.stop().expect("the stack stops cleanly");
    String::from_utf8_lossy(&observer.stdout).into_owned()
}

#[test]
fn the_nameserver_answers_the_guest_from_its_upstream() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    // musl's resolver, through `getent`: a name the upstream knows, and one
    // it answers NXDOMAIN for, which reaches the guest as such.
    let resolver = Resolver::new(1);
    let printed = resolve_in_guest(
        rootfs,
        &resolver,
        &["10.0.2.3"],
        &format!(
            "getent hosts {KNOWN_NAME}; echo known=$?; \
             getent hosts missing.example; echo missing=$?"
        ),
    );
    assert!(printed.contains("192.0.2.1"), "{printed}");
    assert!(printed.contains(KNOWN_NAME), "{printed}");
    assert!(printed.contains("known=0"), "{printed}");
    assert!(
        printed.contains("missing=2"),
        "the name does not resolve: {printed}"
    );
    let (udp, tcp) = resolver.asked();
    assert!(udp > 0, "the queries went upstream over UDP");
    assert_eq!(tcp, 0, "nothing needed TCP");
}

#[test]
fn an_answer_too_long_for_one_packet_reaches_the_guest_over_tcp() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    // A hundred and twenty addresses make an answer of nearly 2,000 bytes,
    // past what one 1,500-byte packet carries. The nameserver answers the
    // datagram truncated, and the guest's resolver asks again over TCP, where
    // the whole answer goes.
    let resolver = Resolver::new(120);
    let printed = resolve_in_guest(
        rootfs,
        &resolver,
        &["10.0.2.3"],
        &format!("getent hosts {KNOWN_NAME}; echo known=$?"),
    );
    assert!(
        printed.contains("known=0"),
        "{printed} {:?}",
        resolver.asked()
    );
    assert!(printed.contains("192.0.2."), "{printed}");
    let (_, tcp) = resolver.asked();
    assert!(tcp > 0, "the guest asked again over TCP: {printed}");
}

#[test]
fn the_nameserver_answers_on_its_ipv6_address() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    let resolver = Resolver::new(1);
    let printed = resolve_in_guest(
        rootfs,
        &resolver,
        &["fd00::3"],
        &format!("getent hosts {KNOWN_NAME}; echo known=$?"),
    );
    assert!(printed.contains("known=0"), "{printed}");
    assert!(printed.contains("192.0.2.1"), "{printed}");
}

#[test]
fn a_tcp_connection_to_the_nameserver_carries_each_of_its_queries() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    // Two queries for the known name, ids 0x1234 and 0x1235, each with its
    // length prefix, sent back to back on one connection, which the guest then
    // closes. Each answer comes back framed, under its own id.
    let query = |id: &str| {
        format!(
            "\\000\\042{id}\\001\\000\\000\\001\\000\\000\\000\\000\\000\\000\\010resolver\\007example\\000\\000\\001\\000\\001"
        )
    };
    let resolver = Resolver::new(1);
    let printed = resolve_in_guest(
        rootfs,
        &resolver,
        &["10.0.2.3"],
        &format!(
            "printf '{}{}' | nc -w 5 10.0.2.3 53 | od -An -v -tx1 | tr -s ' \\n' ' '",
            query("\\022\\064"),
            query("\\022\\065"),
        ),
    );
    // The answer is 50 bytes: the 34-byte query, as a response, and one A
    // record of 16.
    let answer = |id: &str| format!("00 32 12 {id} 81 80 00 01 00 01 00 00 00 00 ");
    assert!(printed.contains(&answer("34")), "{printed}");
    assert!(printed.contains(&answer("35")), "{printed}");
    assert!(
        printed.contains("c0 0c 00 01 00 01 00 00 00 3c 00 04 c0 00 02 01"),
        "{printed}"
    );
    assert_eq!(
        resolver.asked(),
        (0, 2),
        "each query went upstream over TCP"
    );
}

// Name rules: the nameserver holds each question to the rules, and a flow is
// admitted by the names its answers resolved. The addresses are documentation
// ones, which a carried flow's host connect starts toward and nothing answers,
// so these tests need the host's route outward that `routable` reports.

/// What the name-rule tests' zone resolves its names to.
const ADMITTED: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
const REFUSED: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 8);
const EDGE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 9);
const STRAY: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 10);
const PRIVATE: Ipv4Addr = Ipv4Addr::new(10, 255, 255, 1);

/// Set inside a restriction to make [`probe_attach_where_netlink_is_refused`]
/// probe rather than return.
#[cfg(all(feature = "hardening", target_pointer_width = "64"))]
const NO_NETLINK_PROBE: &str = "FERRODAY_CAGE_TEST_NETSTACK_NO_NETLINK";

/// An attachment whose rules decide by the host's own networks is refused
/// where they cannot be read, and one whose rules do not attaches.
///
/// The probe is this test binary run again under a restriction whose seccomp
/// policy refuses a netlink socket, as a service whose address families are
/// restricted is refused one. The restriction's unix-socket restriction is
/// turned off: it is a filesystem right, under which the kernel refuses the
/// probe's sandbox its mounts. A 64-bit ABI's alone: there `socket` is a call
/// of its own, which a rule names, where 32-bit x86 can make one through
/// `socketcall`.
#[cfg(all(feature = "hardening", target_pointer_width = "64"))]
#[test]
fn attach_refuses_rules_the_host_s_own_networks_cannot_be_read_for() {
    use ferroday_cage::{SeccompArg, SeccompPolicy, SeccompRules};

    let Some(_) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::seccomp() || !common::require::tun() {
        return;
    }
    let netlink = u64::try_from(libc::AF_NETLINK).expect("a family is positive");
    let test = common::test_name!(probe_attach_where_netlink_is_refused);
    let output = common::probing_restriction(&test, NO_NETLINK_PROBE, "1")
        .env(common::FIXTURE_DIR, common::cache_dir())
        .landlock_resolve_unix(false)
        .seccomp(SeccompPolicy::Rules(
            SeccompRules::denying([]).rule(libc::SYS_socket, [SeccompArg::eq_dword(0, netlink)]),
        ))
        .build()
        .expect("a valid restriction configuration")
        .output()
        .expect("the probe runs");
    common::probe_outcomes(&output, "netlink refused");
}

/// Not a test of its own: with [`NO_NETLINK_PROBE`] set, attaches stacks where
/// no netlink socket can be opened, and reports the refusal of those whose
/// rules need the host's own networks, an allow name rule and an `@local`
/// rule. Without the variable it does nothing.
#[cfg(all(feature = "hardening", target_pointer_width = "64"))]
#[test]
fn probe_attach_where_netlink_is_refused() {
    if probe::asked(NO_NETLINK_PROBE).is_none() {
        return;
    }
    let rootfs =
        common::fixture_rootfs().expect("the parent runs the probe only where sandboxes launch");
    let attach = |rule: &str| {
        let pending = Cage::builder()
            .rootfs(rootfs)
            .command("/bin/true")
            .build()
            .expect("a valid sandbox configuration")
            .spawn_pending()
            .expect("the pending sandbox launches");
        let attached = NetStack::builder()
            .allow(rule.parse().expect("a destination rule"))
            .build()
            .expect("a valid stack configuration")
            .attach(&pending);
        drop(pending);
        attached
    };
    // Address rules decide by nothing the host lists.
    attach("192.0.2.0/24")
        .expect("a stack whose rules need none of the host's networks attaches")
        .stop()
        .expect("the stack stops cleanly");
    for rule in ["example.com", "tcp:@local:22"] {
        let err = attach(rule).expect_err("the rule needs the host's networks");
        let ahead = NetStack::builder()
            .allow(rule.parse().expect("a destination rule"))
            .build()
            .expect("a valid stack configuration")
            .with_own_networks()
            .expect_err("reading them ahead of an attachment fails too");
        for err in [err, ahead] {
            assert!(
                matches!(
                    &err,
                    NetStackError::OwnNetworks { source: Some(source), .. }
                        if source.raw_os_error() == Some(libc::EPERM)
                ),
                "{rule}: {err:?}",
            );
        }
    }
    NetStack::default()
        .with_own_networks()
        .expect("a stack without rules needs none of them");
    probe::done();
}

/// Set inside a sandbox to make [`probe_the_host_s_own_networks`] probe rather
/// than return.
const OWN_NETWORKS_PROBE: &str = "FERRODAY_CAGE_TEST_NETSTACK_OWN_NETWORKS";

/// `forwards` decides an `@local` rule by the host's own networks once they are
/// read, as an attachment does.
///
/// The probe is this test binary run again inside a sandbox, whose stack gives
/// it an address in a documentation block, which no private range holds: the
/// sandbox is the probe's host, and that block its own network.
#[test]
fn forwards_decides_by_the_host_s_own_networks_once_they_are_read() {
    if common::fixture_rootfs().is_none() || !common::require::tun() {
        return;
    }
    let mut observer = Collect::default();
    let test = common::test_name!(probe_the_host_s_own_networks);
    let host_root = Cage::builder().host_rootfs();
    let cage = common::probing_host_root(host_root, &test, OWN_NETWORKS_PROBE, "1")
        .build()
        .expect("a valid sandbox configuration");
    let pending = cage
        .spawn_pending_with(&mut observer)
        .expect("the pending sandbox launches");
    let handle = NetStack::builder()
        .ipv4_cidr("203.0.113.0/24".parse().expect("a subnet"))
        .build()
        .expect("a valid stack configuration")
        .attach(&pending)
        .expect("the stack attaches");
    let mut running = pending.proceed().expect("the command is released");
    let status = running.wait().expect("the wait completes");
    drop(running);
    handle.stop().expect("the stack stops cleanly");
    probe::outcomes(
        common::ended(status),
        &observer.stdout,
        b"",
        "the host's own networks",
    );
}

/// Not a test of its own: with [`OWN_NETWORKS_PROBE`] set, asks stacks about an
/// address on the network of its sandbox's interface before and after that
/// network is read. Without the variable it does nothing.
#[test]
fn probe_the_host_s_own_networks() {
    if probe::asked(OWN_NETWORKS_PROBE).is_none() {
        return;
    }
    let neighbour = SocketAddr::from(([203, 0, 113, 77], 443));
    let elsewhere = SocketAddr::from(([198, 51, 100, 7], 443));
    let build = |stack: NetStackBuilder| stack.build().expect("a valid stack configuration");
    let read = |stack: NetStack| stack.with_own_networks().expect("the networks are read");
    let local = || "@local".parse().expect("a destination rule");

    let inward = build(NetStack::builder().allow(local()));
    assert!(
        !inward.forwards(Transport::Tcp, neighbour),
        "nothing is read"
    );
    let inward = read(inward);
    assert!(inward.forwards(Transport::Tcp, neighbour));
    assert!(!inward.forwards(Transport::Tcp, elsewhere));

    let outward = read(build(NetStack::builder().deny(local())));
    assert!(!outward.forwards(Transport::Tcp, neighbour));
    assert!(outward.forwards(Transport::Tcp, elsewhere));
    probe::done();
}

/// The stand-in resolver the name-rule tests ask, with records of a second's
/// life.
fn naming_resolver() -> Resolver {
    Resolver::serving(
        vec![
            (
                "admitted.example",
                vec![
                    ("admitted.example", Record::A(ADMITTED)),
                    ("admitted.example", Record::Https),
                ],
            ),
            (
                "refused.example",
                vec![("refused.example", Record::A(REFUSED))],
            ),
            (
                "alias.example",
                vec![
                    ("alias.example", Record::Cname("edge.cdn.example")),
                    ("edge.cdn.example", Record::A(EDGE)),
                    ("stray.example", Record::A(STRAY)),
                ],
            ),
            (
                "private.example",
                vec![("private.example", Record::A(PRIVATE))],
            ),
        ],
        1,
    )
}

/// A stack asking `resolver`, with `allow` and `deny` rules given as text.
fn naming(resolver: &Resolver, allow: &[&str], deny: &[&str]) -> NetStack {
    let text = |rules: &[&str]| -> Vec<String> { rules.iter().map(ToString::to_string).collect() };
    ruled(
        NetStack::builder().upstream(resolver.address()),
        &text(allow),
        &text(deny),
    )
}

/// Runs `script` in the sandbox `cage` builds, its `resolv.conf` naming the
/// stack's nameserver, with `stack` attached, and returns what it printed,
/// every report the stack made, and how long the command ran.
fn run_naming(
    cage: CageBuilder,
    stack: &NetStack,
    script: &str,
) -> (String, Vec<NetStackReport>, Duration) {
    run_answering(cage, stack, script, drop)
}

/// As [`run_naming`], each request the stack makes answered by `answer`. The
/// requests are taken as a poll loop takes them, each only once their
/// descriptor says one waits.
fn run_answering(
    cage: CageBuilder,
    stack: &NetStack,
    script: &str,
    mut answer: impl FnMut(NetStackRequest) + Send,
) -> (String, Vec<NetStackReport>, Duration) {
    let mut observer = Collect::default();
    let pending = cage
        .nameservers(stack.nameservers())
        .resolver_wait(stack.resolver_wait())
        .command("/bin/sh")
        .args(["-c", script])
        .build()
        .expect("a valid sandbox configuration")
        .spawn_pending_with(&mut observer)
        .expect("the pending sandbox launches");
    let mut handle = stack.attach(&pending).expect("the stack attaches");
    let reports = handle
        .take_reports()
        .expect("a fresh handle holds its reports");
    let requests = handle.take_requests();
    let took = std::thread::scope(|scope| {
        scope.spawn(|| {
            let Some(requests) = &requests else {
                return;
            };
            // They end with the stack.
            let deadline = Instant::now() + Duration::from_secs(120);
            loop {
                assert!(
                    common::readable_by(requests, deadline),
                    "the requests' descriptor stayed quiet past the stack's end"
                );
                match requests.try_recv() {
                    Ok(request) => answer(request),
                    Err(mpsc::TryRecvError::Empty) => {}
                    Err(mpsc::TryRecvError::Disconnected) => break,
                }
            }
        });
        let started = Instant::now();
        let mut running = pending.proceed().expect("the command is released");
        common::outcome_within(&mut running, Duration::from_secs(30));
        let took = started.elapsed();
        drop(running);
        handle.stop().expect("the stack stops cleanly");
        took
    });
    (
        String::from_utf8_lossy(&observer.stdout).into_owned(),
        std::iter::from_fn(|| reports.recv().ok()).collect(),
        took,
    )
}

/// The question reports among `reports`, each as its name and its decision:
/// relayed by default or by a named rule, refused for a reason, or withheld.
fn questions(reports: &[NetStackReport]) -> Vec<(String, String)> {
    reports
        .iter()
        .filter_map(|report| match report {
            NetStackReport::QuestionRelayed {
                name, admission, ..
            } => Some((name.clone(), admitted_as(admission))),
            NetStackReport::QuestionRefused { name, refusal, .. } => {
                Some((name.clone(), refused_as(refusal)))
            }
            NetStackReport::QuestionWithheld { name, .. } => {
                Some((name.clone(), "withheld".to_string()))
            }
            _ => None,
        })
        .collect()
}

/// The flow reports among `reports`, each as its transport, its destination,
/// the name resolved to it, and its decision.
fn flows(reports: &[NetStackReport]) -> Vec<(Transport, SocketAddr, Option<String>, String)> {
    reports
        .iter()
        .filter_map(|report| match report {
            NetStackReport::FlowAdmitted {
                transport,
                destination,
                name,
                admission,
                ..
            } => Some((
                *transport,
                *destination,
                name.clone(),
                admitted_as(admission),
            )),
            NetStackReport::FlowRefused {
                transport,
                destination,
                name,
                refusal,
                ..
            } => Some((*transport, *destination, name.clone(), refused_as(refusal))),
            _ => None,
        })
        .collect()
}

#[test]
fn a_name_the_rules_refuse_does_not_resolve_and_fails_at_once() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    // musl's resolver from the fixture's root, and glibc's from the host's,
    // where the host has one.
    let mut libraries = vec![("musl", Cage::builder().rootfs(rootfs))];
    if Path::new("/usr/bin/getent").exists() {
        libraries.push(("glibc", Cage::builder().host_rootfs()));
    } else {
        common::require::premise_unmet("no getent on the host's root to resolve with glibc's");
    }
    for (library, cage) in libraries {
        for (allow, deny) in [
            (&["admitted.example"][..], &[][..]),
            (&[], &["refused.example"]),
        ] {
            let resolver = naming_resolver();
            let stack = naming(&resolver, allow, deny);
            let (printed, reports, _) = run_naming(
                cage.clone(),
                &stack,
                "getent hosts admitted.example; echo admitted=$?; \
                 getent hosts refused.example; echo refused=$?",
            );
            let under = format!("{library} under allow {allow:?}, deny {deny:?}");
            assert!(printed.contains("198.51.100.7"), "{under}: {printed}");
            assert!(printed.contains("admitted=0"), "{under}: {printed}");
            assert!(printed.contains("refused=2"), "{under}: {printed}");
            assert!(!printed.contains("198.51.100.8"), "{under}: {printed}");
            assert_eq!(resolver.asked_for("refused.example"), 0, "{under}");
            assert!(resolver.asked_for("admitted.example") > 0, "{under}");
            let (relayed, refused) = match allow.is_empty() {
                true => ("carried as Default", "denied by refused.example"),
                false => ("allowed by admitted.example", "refused as NotAllowed"),
            };
            let asked = questions(&reports);
            assert!(!asked.is_empty(), "{under}");
            for (name, decision) in asked {
                let expected = match name.as_str() {
                    "admitted.example" => relayed,
                    "refused.example" => refused,
                    other => panic!("{under}: a question for {other}"),
                };
                assert_eq!(decision, expected, "{under}: {name}");
            }

            // A refused name ends the lookup at once, where a refusal of
            // another kind would cost the resolver its timeout.
            let (printed, _, took) = run_naming(
                cage.clone(),
                &stack,
                "getent hosts refused.example; echo refused=$?",
            );
            assert!(printed.contains("refused=2"), "{under}: {printed}");
            assert!(took < Duration::from_secs(3), "{under}: {took:?}");
        }
    }
}

/// A command waits on the caller's answer as it would on a slow network, and
/// goes on or fails as the caller says.
#[test]
fn a_command_waits_for_the_caller_to_answer_about_a_destination() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    let Some(host) = routable() else {
        return;
    };
    let resolver = naming_resolver();
    let (port, received) = banner_listener_on(host, b"banner\n");
    let (refused_port, never) = banner_listener_on(host, b"never\n");
    let stack = NetStack::builder()
        .upstream(resolver.address())
        .ask(Duration::from_secs(20))
        .build()
        .expect("a stack that asks");
    let allowed = ["admitted.example".to_string(), format!("tcp:{host}:{port}")];
    let mut asked = Vec::new();
    let (printed, reports, took) = run_answering(
        Cage::builder().rootfs(rootfs),
        &stack,
        // Each asked about twice, the second time by an answer that stands.
        &format!(
            "cat /etc/resolv.conf; \
             getent hosts admitted.example; getent hosts admitted.example; \
             getent hosts refused.example; getent hosts refused.example; echo refused=$?; \
             echo hello | /usr/bin/nc -w 5 {host} {port}; \
             /usr/bin/nc -w 5 {host} {refused_port} < /dev/null; echo reset=$?"
        ),
        |request| {
            let rule = request.suggested().to_string();
            if rule == "admitted.example" {
                std::thread::sleep(Duration::from_secs(1));
            }
            assert_eq!(resolver.asked_for(&rule), 0, "{rule} was asked upstream");
            match allowed.contains(&rule) {
                true => request.allow(),
                false => request.refuse(),
            }
            asked.push(rule);
        },
    );
    assert_eq!(
        asked,
        [
            "admitted.example".to_string(),
            "refused.example".to_string(),
            format!("tcp:{host}:{port}"),
            format!("tcp:{host}:{refused_port}"),
        ],
        "each is asked about once"
    );
    assert!(
        printed.contains("\noptions timeout:20 attempts:4\n"),
        "{printed}"
    );
    assert_eq!(printed.matches("198.51.100.7").count(), 2, "{printed}");
    assert!(printed.contains("refused=2"), "{printed}");
    assert!(printed.contains("banner"), "{printed}");
    assert!(printed.contains("reset=1"), "{printed}");
    assert!(!printed.contains("never"), "{printed}");
    assert!(took >= Duration::from_secs(1), "{took:?}");
    assert_eq!(
        received.recv_timeout(Duration::from_secs(5)).as_deref(),
        Ok(&b"hello\n"[..])
    );
    assert!(never_reached(&never), "the refused connection arrived");
    assert_eq!(resolver.asked_for("refused.example"), 0);
    let requests = reports
        .iter()
        .filter(|report| matches!(report, NetStackReport::DestinationAsked { .. }));
    assert_eq!(requests.count(), asked.len());
}

#[test]
fn a_name_rule_admits_tcp_to_what_its_answers_resolved_for_the_sandboxs_life() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    if routable().is_none() {
        return;
    }
    // The answer reaches its address through an alias, beside a record for a
    // name off its chain, and lives a second; the connections come after two.
    let resolver = naming_resolver();
    let stack = naming(&resolver, &["alias.example"], &[]);
    let (printed, reports, _) = run_naming(
        Cage::builder().rootfs(rootfs),
        &stack,
        &format!(
            "getent hosts alias.example; sleep 2; \
             /usr/bin/nc -w 1 {EDGE} 443 < /dev/null; \
             /usr/bin/nc -w 1 {STRAY} 443 < /dev/null; \
             echo datagram | /usr/bin/nc -u -w 1 {EDGE} 443; true"
        ),
    );
    assert!(printed.contains("198.51.100.9"), "{printed}");
    let alias = || Some("alias.example".to_string());
    assert_eq!(
        flows(&reports),
        [
            (
                Transport::Tcp,
                (EDGE, 443).into(),
                alias(),
                "allowed by alias.example".to_string()
            ),
            (
                Transport::Tcp,
                (STRAY, 443).into(),
                None,
                "refused as NotResolved".to_string()
            ),
            (
                Transport::Udp,
                (EDGE, 443).into(),
                alias(),
                "over udp under alias.example".to_string()
            ),
        ]
    );
}

#[test]
fn a_name_rule_admits_no_private_address_and_an_address_rule_does() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    if routable().is_none() {
        return;
    }
    let script =
        format!("getent hosts private.example; /usr/bin/nc -w 1 {PRIVATE} 443 < /dev/null; true");
    let named = || Some("private.example".to_string());
    for (allow, decision) in [
        (&["private.example"][..], "private behind private.example"),
        (
            &["private.example", "10.255.255.1"],
            "allowed by 10.255.255.1",
        ),
    ] {
        let resolver = naming_resolver();
        let stack = naming(&resolver, allow, &[]);
        let (printed, reports, _) = run_naming(Cage::builder().rootfs(rootfs), &stack, &script);
        assert!(printed.contains("10.255.255.1"), "{allow:?}: {printed}");
        assert_eq!(
            flows(&reports),
            [(
                Transport::Tcp,
                (PRIVATE, 443).into(),
                named(),
                decision.to_string()
            )],
            "{allow:?}"
        );
    }
}

/// A shell `printf` format writing `bytes`, each as an octal escape.
fn printf_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("\\{byte:03o}")).collect()
}

/// A query under `id` for `name`'s records of `record_type`, with recursion
/// desired, and an OPT record where `edns` says.
fn raw_query(id: u16, name: &str, record_type: u16, edns: bool) -> Vec<u8> {
    let mut query = dns::query(id, name, record_type);
    if edns {
        // The header's additional count, then the record.
        query[11] = 1;
        query.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    }
    query
}

/// Lowercase hex, a space after each byte, as `od -An -tx1` writes it once
/// `tr` joins its lines.
fn spaced_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x} ")).collect()
}

#[test]
fn the_nameserver_gives_its_reason_and_withholds_service_bindings() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    let resolver = naming_resolver();
    let stack = naming(&resolver, &["admitted.example"], &[]);
    let ask = |query: Vec<u8>| {
        format!(
            "printf '{}' | /usr/bin/nc -u -w 2 10.0.2.3 53 | od -An -v -tx1 | tr -s ' \\n' ' '; \
             echo",
            printf_bytes(&query)
        )
    };
    let script = [
        ask(raw_query(0x1234, "refused.example", 1, true)),
        ask(raw_query(0x1235, "refused.example", 1, false)),
        ask(raw_query(0x1236, "admitted.example", 65, true)),
    ]
    .join("; ");
    let (printed, reports, _) = run_naming(Cage::builder().rootfs(rootfs), &stack, &script);
    let lines: Vec<&str> = printed.lines().map(str::trim).collect();
    assert_eq!(lines.len(), 3, "{printed}");

    // NXDOMAIN, with Extended DNS Error 15 and the reason where the query reads
    // EDNS, and the code alone where it does not.
    let reason = "no allow rule admits it";
    assert!(
        lines[0].starts_with("12 34 81 83 00 01 00 00 00 00 00 01"),
        "{}",
        lines[0]
    );
    let mut option = vec![0, 15];
    option.extend_from_slice(&u16::try_from(2 + reason.len()).unwrap().to_be_bytes());
    option.extend_from_slice(&[0, 15]);
    option.extend_from_slice(reason.as_bytes());
    assert!(
        lines[0].ends_with(spaced_hex(&option).trim_end()),
        "{}",
        lines[0]
    );
    assert!(
        lines[1].starts_with("12 35 81 83 00 01 00 00 00 00 00 00"),
        "{}",
        lines[1]
    );
    // An admitted name's HTTPS records: none, and none asked for upstream.
    assert!(
        lines[2].starts_with("12 36 81 80 00 01 00 00 00 00 00 01"),
        "{}",
        lines[2]
    );
    assert_eq!(resolver.asked(), (0, 0), "nothing was relayed");
    assert_eq!(
        questions(&reports),
        [
            (
                "refused.example".to_string(),
                "refused as NotAllowed".to_string()
            ),
            (
                "refused.example".to_string(),
                "refused as NotAllowed".to_string()
            ),
            ("admitted.example".to_string(), "withheld".to_string()),
        ]
    );
}

// -- First bytes -------------------------------------------------------------
//
// Under name rules the stack reads the server a TCP flow's first bytes ask
// for. These tests send them from the guest by hand, so what reaches the host,
// and what the guest is answered with, can be compared byte for byte.

/// A ClientHello naming `example.com`, as curl sent one.
const HELLO: &[u8] = include_bytes!("fixtures/client-hello/curl-8.5-openssl-3.0.bin");

/// A ClientHello naming `example.com`, as Node sent one: longer than one
/// segment carries, so the guest's kernel sends it in two.
const LONG_HELLO: &[u8] = include_bytes!("fixtures/client-hello/node-24.18.bin");

/// The fatal `unrecognized_name` alert the stack answers a refused server name
/// in TLS with, as `od` writes it.
const ALERT: &str = "15 03 03 00 02 02 70";

/// What [`carried_to`] sends a recording listener to end its record.
const END_OF_RECORD: &[u8] = b"end of record";

/// A host TCP listener on `address` that records what each connection sends,
/// until its peer finishes, resets, or falls silent for a second, and then
/// closes it. Returns its port and the receiver [`carried_to`] reads the
/// record from.
fn recording_listener_on(address: Ipv4Addr) -> (u16, mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind((address, 0)).expect("a host listener binds");
    let port = listener
        .local_addr()
        .expect("the listener has an address")
        .port();
    let (send, recv) = mpsc::channel();
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            stream
                .set_read_timeout(Some(Duration::from_secs(1)))
                .expect("the read timeout is set");
            let mut received = Vec::new();
            let mut buf = [0u8; 4096];
            while let Ok(read) = stream.read(&mut buf) {
                if read == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..read]);
            }
            if received == END_OF_RECORD || send.send(received).is_err() {
                return;
            }
        }
    });
    (port, recv)
}

/// What the connections to the recording listener on `port` of `address`
/// carried, in the order they arrived, once the stack that made them has
/// stopped.
///
/// A connection that carried nothing is left out. The stack reads a flow's
/// first bytes while its host connect proceeds, so a flow refused for them can
/// end before the listener has a connection of it, or after.
fn carried_to(address: Ipv4Addr, port: u16, received: &mpsc::Receiver<Vec<u8>>) -> Vec<Vec<u8>> {
    // The listener takes connections in turn, so this one comes after all of
    // the stack's.
    TcpStream::connect((address, port))
        .and_then(|mut last| last.write_all(END_OF_RECORD))
        .expect("the listener takes the end of the record");
    received.iter().filter(|bytes| !bytes.is_empty()).collect()
}

/// A shell command sending `bytes` to `port` of `address` with busybox `nc`
/// and printing, on a line of its own, what came back as `od` writes it.
fn exchange(address: Ipv4Addr, port: u16, bytes: &[u8]) -> String {
    format!(
        "printf '{}' | /usr/bin/nc -w 3 {address} {port} | od -An -v -tx1 | tr -s ' \\n' ' '; \
         echo",
        printf_bytes(bytes)
    )
}

/// The bytes `line`, as `od` wrote them, as text.
fn od_text(line: &str) -> String {
    let bytes: Vec<u8> = line
        .split_whitespace()
        .map(|byte| u8::from_str_radix(byte, 16).expect("od writes hex"))
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Asserts that `line`, as `od` wrote it, is an HTTP response of `status`
/// whose body ends in `why`.
fn assert_answered(line: &str, status: &str, why: &str) {
    let response = od_text(line);
    assert!(
        response.starts_with(&format!("HTTP/1.1 {status}\r\n")),
        "{response}"
    );
    assert!(response.trim_end().ends_with(why), "{response}");
}

#[test]
fn a_server_name_the_rules_refuse_is_answered_in_its_protocol() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    if routable().is_none() {
        return;
    }
    // The guest reaches an admitted name's address, and asks it for another
    // site, as a content network's shared address would be asked. The host's
    // own address is private, which a name rule never admits, so the address is
    // one the host's connect never reaches: the guest's side of each flow is
    // established against the stack, which refuses it before the host's side
    // would matter.
    let resolver = naming_resolver();
    let stack = naming(&resolver, &["admitted.example"], &[]);
    let requests = [
        HELLO.to_vec(),
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
        b"GET http://example.com/ HTTP/1.1\r\nHost: admitted.example\r\n\r\n".to_vec(),
        b"GET / HTTP/1.1\r\nHost: admitted.example\r\nHost: example.com\r\n\r\n".to_vec(),
        // A request a lenient server reads, opened by a space or spaced by a
        // vertical tab, is read and refused rather than carried unread.
        b" GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
        b"GET\x0b/ HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
        b"GET / HTTP/1.1\r\nHost: admitted.example\r\n\r\n".to_vec(),
    ];
    let script = std::iter::once("getent hosts admitted.example > /dev/null".to_string())
        .chain(
            requests
                .iter()
                .map(|request| exchange(ADMITTED, 443, request)),
        )
        .collect::<Vec<_>>()
        .join("; ");
    let (printed, reports, _) = run_naming(Cage::builder().rootfs(rootfs), &stack, &script);
    let lines: Vec<&str> = printed.lines().map(str::trim).collect();
    assert_eq!(lines.len(), requests.len(), "{printed}");

    // A TLS alert, in the clear, and HTTP responses saying why. The admitted
    // request waits on a server that never answers.
    assert_eq!(lines[0], ALERT);
    let not_allowed = "it asks for example.com, which no allow rule admits";
    assert_answered(lines[1], "403 Forbidden", not_allowed);
    assert_answered(lines[2], "403 Forbidden", not_allowed);
    assert_answered(
        lines[3],
        "400 Bad Request",
        "it carries more than one Host header",
    );
    assert_answered(
        lines[4],
        "400 Bad Request",
        "whitespace comes before its request line",
    );
    assert_answered(
        lines[5],
        "400 Bad Request",
        "its request line spaces its words with more than spaces and tabs",
    );
    assert_eq!(lines[6], "");

    let flow = |decision: &str| {
        (
            Transport::Tcp,
            SocketAddr::from((ADMITTED, 443)),
            Some("admitted.example".to_string()),
            decision.to_string(),
        )
    };
    let carried = flow("allowed by admitted.example");
    let refused = flow("server example.com not allowed");
    let unread = |reason: &str| {
        flow(&format!(
            "refused as ServerNameUnreadable {{ reason: {reason:?} }}"
        ))
    };
    assert_eq!(
        flows(&reports),
        [
            carried.clone(),
            refused.clone(),
            carried.clone(),
            refused.clone(),
            carried.clone(),
            refused,
            carried.clone(),
            unread("it carries more than one Host header"),
            carried.clone(),
            unread("whitespace comes before its request line"),
            carried.clone(),
            unread("its request line spaces its words with more than spaces and tabs"),
            carried,
        ]
    );
}

#[test]
fn a_flow_an_address_rule_admits_is_held_to_the_deny_name_rules() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    let Some(address) = routable() else {
        return;
    };
    let stack = ruled(
        NetStack::builder(),
        &[address.to_string()],
        &["other.example".to_string()],
    );
    let (port, received) = recording_listener_on(address);
    let carried = b"GET / HTTP/1.1\r\nHost: www.example.net\r\n\r\n";
    let script = [
        exchange(address, port, LONG_HELLO),
        exchange(
            address,
            port,
            b"GET / HTTP/1.1\r\nHost: other.example\r\n\r\n",
        ),
        exchange(address, port, carried),
    ]
    .join("; ");
    let (_, printed, reports) = run_reporting(rootfs, &stack, &script);
    let lines: Vec<&str> = printed.lines().map(str::trim).collect();
    assert_eq!(lines.len(), 3, "{printed}");
    assert_answered(
        lines[1],
        "403 Forbidden",
        "it asks for other.example, which the deny rule other.example refuses",
    );
    // The ClientHello reaches the server whole, both its segments, and so
    // does the admitted request; nothing of the refused one does.
    assert_eq!(
        carried_to(address, port, &received),
        [LONG_HELLO.to_vec(), carried.to_vec()]
    );
    let allowed = format!("allowed by {address}");
    assert_eq!(
        reports,
        [
            tcp((address, port), allowed.as_str()),
            tcp((address, port), "asks for example.com"),
            tcp((address, port), allowed.as_str()),
            tcp(
                (address, port),
                "server other.example denied by other.example"
            ),
            tcp((address, port), allowed.as_str()),
            tcp((address, port), "asks for www.example.net"),
        ]
    );
}

#[test]
fn a_deny_name_rule_holds_the_server_name_without_the_nameserver() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    let Some(address) = routable() else {
        return;
    };
    // The guest resolves nothing through the stack, here or with the
    // nameserver off; it connects to the address as a literal, which deny
    // rules alone carry, and names the server in its first bytes.
    for nameserver in [true, false] {
        let stack = ruled(
            NetStack::builder().nameserver(nameserver),
            &[],
            &["*.example.org".to_string(), "example.com".to_string()],
        );
        let (port, received) = recording_listener_on(address);
        let script = [
            exchange(address, port, HELLO),
            exchange(
                address,
                port,
                b"GET / HTTP/1.1\r\nHost: www.example.net\r\n\r\n",
            ),
        ]
        .join("; ");
        let (_, printed, reports) = run_reporting(rootfs, &stack, &script);
        let lines: Vec<&str> = printed.lines().map(str::trim).collect();
        assert_eq!(lines.first().copied(), Some(ALERT), "{printed}");
        assert_eq!(
            carried_to(address, port, &received),
            [b"GET / HTTP/1.1\r\nHost: www.example.net\r\n\r\n".to_vec()],
            "nameserver {nameserver}"
        );
        assert_eq!(
            reports,
            [
                tcp((address, port), "carried as Default"),
                tcp((address, port), "server example.com denied by example.com"),
                tcp((address, port), "carried as Default"),
                tcp((address, port), "asks for www.example.net"),
            ],
            "nameserver {nameserver}"
        );
    }
}

#[test]
fn each_request_of_a_connection_is_held_to_the_name_rules() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    let Some(address) = routable() else {
        return;
    };
    let stack = ruled(NetStack::builder(), &[], &["other.example".to_string()]);
    let (port, received) = recording_listener_on(address);
    let admitted = b"GET /1 HTTP/1.1\r\nHost: www.example.net\r\n\r\n";
    let posted = b"POST /2 HTTP/1.1\r\nHost: www.example.net\r\nContent-Length: 39\r\n\r\n\
                   GET / HTTP/1.1\r\nHost: other.example\r\n\r\n";
    let denied = b"GET /3 HTTP/1.1\r\nHost: other.example\r\n\r\n";
    // One connection carries two requests the rules admit, the second with a
    // body that reads as one they refuse. The other's second request is
    // refused, and the stack answers it with a reset and nothing of its own.
    let carried = [&admitted[..], posted].concat();
    let script = [
        exchange(address, port, &carried),
        exchange(address, port, &[&admitted[..], denied].concat()),
    ]
    .join("; ");
    let (_, printed, reports) = run_reporting(rootfs, &stack, &script);
    assert_eq!(printed.trim(), "", "nothing was answered");
    assert_eq!(carried_to(address, port, &received), [carried]);
    assert_eq!(
        reports,
        [
            tcp((address, port), "carried as Default"),
            tcp((address, port), "asks for www.example.net"),
            tcp((address, port), "carried as Default"),
            tcp((address, port), "asks for www.example.net"),
            tcp(
                (address, port),
                "server other.example denied by other.example"
            ),
        ]
    );
}

#[test]
fn a_server_that_speaks_first_is_heard_before_the_guest_sends() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::tun() {
        return;
    }
    let Some(address) = routable() else {
        return;
    };
    let stack = ruled(NetStack::builder(), &[], &["other.example".to_string()]);
    let (port, received) = banner_listener_on(address, b"220 ready\r\n");
    // The guest says nothing until a second after it has connected, by which
    // time the server's banner has arrived through the held flow; and then
    // something of no server name's, which the stack carries as it stands.
    let script = format!("(sleep 1; echo QUIT) | /usr/bin/nc -w 3 {address} {port}");
    let (_, printed, reports) = run_reporting(rootfs, &stack, &script);
    assert!(printed.starts_with("220 ready"), "{printed}");
    assert_eq!(
        received
            .recv_timeout(Duration::from_secs(5))
            .expect("the connection reached the host"),
        b"QUIT\n"
    );
    assert_eq!(reports, [tcp((address, port), "carried as Default")]);
}
