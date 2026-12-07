//! Published ports: the budget their connections count against, and a listener
//! that cannot accept.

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
