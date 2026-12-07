//! Published ports: where their connections run, the budget those count
//! against, the local ports they connect from, and a listener that cannot
//! accept and sits out a backoff.

use super::super::published::ACCEPT_BACKOFF;
use super::*;

#[test]
fn published_connections_have_a_budget_of_their_own() {
    let host = (Ipv4Addr::LOCALHOST, 0).into();
    let publication = Publication {
        host,
        guest_port: 8000,
    };
    let listener = listen(&publication).expect("the published port binds");
    let address = listener.bound;
    let plan = NetStack::builder()
        .publish(host, 8000)
        .host_loopback(true)
        .build()
        .expect("a valid configuration")
        .plan;
    let (tap, _guest) = tap_pair();
    let mut engine = engine(tap, plan, vec![listener]);

    // Fill the published budget with flows standing in for idle peers.
    let mut peers = Vec::new();
    for at in 0..tcp::MAX_PUBLISHED_FLOWS {
        let (host_side, peer) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .expect("a socket pair stands in for a published peer");
        let handle = engine.sockets.add(tcp_socket::Socket::new(
            tcp_socket::SocketBuffer::new(vec![0; 64]),
            tcp_socket::SocketBuffer::new(vec![0; 64]),
        ));
        let port = 50_000 + u16::try_from(at).expect("the budget fits a port range");
        engine.flows.push(TcpFlow::accepted(
            handle,
            IpEndpoint::new(GUEST.into(), 8000),
            IpEndpoint::new(GATEWAY.into(), port),
            host_side,
            std::time::Instant::now(),
        ));
        peers.push(peer);
    }

    // One more published connection is accepted and reset at once.
    let mut late = std::net::TcpStream::connect(address).expect("the listener accepts");
    late.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("the timeout is settable");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut ending = None;
    while ending.is_none()
        && engine.flows.len() == tcp::MAX_PUBLISHED_FLOWS
        && std::time::Instant::now() < deadline
    {
        engine.accept(0);
        let mut byte = [0u8; 1];
        use std::io::Read as _;
        match late.read(&mut byte) {
            Ok(0) => ending = Some("an end of stream"),
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {
                ending = Some("a reset");
            }
            _ => {}
        }
    }
    assert_eq!(
        ending,
        Some("a reset"),
        "a published connection past the budget was not refused with a reset",
    );
    assert_eq!(
        engine.flows.len(),
        tcp::MAX_PUBLISHED_FLOWS,
        "a published connection past the budget was carried",
    );

    // And the guest's own connections are not crowded out by them.
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let target = target.local_addr().expect("an address").port();
    assert!(engine.consider(classify(&syn_v4(GUEST, GATEWAY, target))));
    assert_eq!(
        engine.flows.len(),
        tcp::MAX_PUBLISHED_FLOWS + 1,
        "the guest's connection was refused for the published ones",
    );
    drop(peers);
}

#[test]
fn a_listener_that_fails_to_accept_sits_out_the_poll() {
    // Descriptor exhaustion is the failure this guards against, which a
    // test cannot arrange without starving every other test in the
    // process. A listener shut down for reading stands in for it: every
    // accept on it fails, and it reports itself ready on every poll, as a
    // listener with a connection it cannot accept does.
    let host = (Ipv4Addr::LOCALHOST, 0).into();
    let listener = listen(&Publication {
        host,
        guest_port: 8000,
    })
    .expect("the published port binds");
    rustix::net::shutdown(&listener.socket, rustix::net::Shutdown::Read)
        .expect("the listener shuts down");
    let mut ready = [PollFd::new(&listener.socket, PollFlags::IN)];
    assert_eq!(
        rustix::event::poll(&mut ready, Some(&crate::poll::timeout(Duration::ZERO))),
        Ok(1),
        "the stand-in is ready for good, as the failure it stands in for is",
    );
    assert!(rustix::net::accept(&listener.socket).is_err());
    let plan = NetStack::builder()
        .publish(host, 8000)
        .build()
        .expect("a valid configuration")
        .plan;

    let driven = Driven::start(plan, vec![listener]);
    std::thread::sleep(Duration::from_millis(200));
    let used = driven.ticks_over(Duration::from_secs(1));
    assert!(
        used < IDLE_TICKS,
        "the pump spun: {used} ticks in one second"
    );
}

#[test]
fn a_published_connection_takes_a_local_port_no_flow_to_its_guest_holds() {
    // The search starts at the range's first port and goes on from where the
    // last one stopped. It takes a port a flow toward another guest endpoint
    // holds, passes over one a flow toward the same endpoint holds, and wraps
    // at the range's end.
    let (tap, _guest) = tap_pair();
    let mut engine = engine(tap, mapping(9), Vec::new());
    let guest = IpEndpoint::new(GUEST.into(), 8000);
    let gateway = IpAddress::from(GATEWAY);
    let mut peers = Vec::new();
    for (guest_end, port) in [
        (guest, 65_535),
        (IpEndpoint::new(GUEST.into(), 8001), 49_152),
    ] {
        let (host_side, peer) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .expect("a socket pair stands in for a published peer");
        let handle = engine.sockets.add(tcp::guest_facing_socket());
        engine.flows.push(TcpFlow::accepted(
            handle,
            guest_end,
            IpEndpoint::new(gateway, port),
            host_side,
            std::time::Instant::now(),
        ));
        peers.push(peer);
    }

    let taken: Vec<_> = (49_152..=65_535)
        .map(|_| {
            engine
                .published
                .free_local_port(guest, gateway, &engine.flows)
        })
        .collect();
    let expected: Vec<_> = (49_152..65_535).chain([49_152]).map(Some).collect();
    assert!(
        taken == expected,
        "the ports taken differ from the search's order"
    );
}

#[test]
fn a_listener_is_polled_again_once_its_backoff_runs_out() {
    // The pump wakes for the end of a backoff, and the listener rejoins the
    // poll then and not before: a connection waiting on it is accepted once
    // the backoff has run out.
    let host = (Ipv4Addr::LOCALHOST, 0).into();
    let listener = listen(&Publication {
        host,
        guest_port: 8000,
    })
    .expect("the published port binds");
    let address = listener.bound;
    let plan = NetStack::builder()
        .publish(host, 8000)
        .build()
        .expect("a valid configuration")
        .plan;
    let (tap, guest) = tap_pair();
    let mut engine = engine(tap, plan, vec![listener]);
    guest_sends(&mut engine, &resolve_gateway());
    sent_to_guest(&guest);

    let started = std::time::Instant::now();
    engine.published.back_off(0);
    let _peer = std::net::TcpStream::connect(address).expect("the listener takes the connection");
    let (stop, polled) = Stop::new().expect("an eventfd");
    let pump = std::thread::spawn(move || engine.run(&polled));

    let deadline = started + Duration::from_secs(5);
    let mut accepted = None;
    while accepted.is_none() && ferroday_cage_testkit::fd::readable_by(&guest, deadline) {
        if sent_to_guest(&guest).iter().any(|segment| segment.syn) {
            accepted = Some(started.elapsed());
        }
    }
    stop.send();
    assert!(
        matches!(pump.join(), Ok(PumpExit::Clean)),
        "the pump did not stop cleanly",
    );
    let accepted = accepted.expect("the connection waiting on the listener was never accepted");
    assert!(
        accepted >= ACCEPT_BACKOFF,
        "the listener was polled during its backoff, after {accepted:?}",
    );
}

#[test]
fn a_published_connection_runs_from_the_gateway_to_the_guest_port_in_its_family() {
    // Each listener's connections are carried to the guest port its
    // publication names, from the gateway of the listener's family, and the
    // connections waiting on a readable listener are taken together.
    let v4_host = (Ipv4Addr::LOCALHOST, 0).into();
    let v6_host = (StdIpv6Addr::LOCALHOST, 0).into();
    let v4 = listen(&Publication {
        host: v4_host,
        guest_port: 8000,
    })
    .expect("the published port binds");
    let Ok(v6) = listen(&Publication {
        host: v6_host,
        guest_port: 8443,
    }) else {
        ferroday_cage_testkit::require::TUN.skip("the host has no IPv6 loopback");
        return;
    };
    let (v4_at, v6_at) = (v4.bound, v6.bound);
    let plan = NetStack::builder()
        .publish(v4_host, 8000)
        .publish(v6_host, 8443)
        .build()
        .expect("a valid configuration")
        .plan;
    let (tap, _guest) = tap_pair();
    let mut engine = engine(tap, plan, vec![v4, v6]);
    let _peers = [v4_at, v4_at, v6_at]
        .map(|at| std::net::TcpStream::connect(at).expect("the listener takes the connection"));

    engine.accept(0);
    engine.accept(1);
    let v4 = (
        IpEndpoint::new(GUEST.into(), 8000),
        IpAddress::from(GATEWAY),
    );
    let v6 = (
        IpEndpoint::new(IpAddress::v6(0xfd00, 0, 0, 0, 0, 0, 0, 0x15), 8443),
        IpAddress::v6(0xfd00, 0, 0, 0, 0, 0, 0, 2),
    );
    let ends: Vec<_> = engine
        .flows
        .iter()
        .map(|flow| (flow.guest, flow.destination.addr))
        .collect();
    assert_eq!(ends, [v4, v4, v6]);
}
