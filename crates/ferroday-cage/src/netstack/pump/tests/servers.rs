//! Flows read for the servers they ask for and held to nothing: what the guest
//! sends is forwarded as it comes, whatever it is, and each server is reported
//! once.

use super::held::{HeldFlow, LONG_HELLO, PeerEnd, SHORT_HELLO, asks_for};
use super::*;

/// An engine whose plan holds no rule, with a flow it watches, and what a test
/// drives them with.
fn watched() -> (Engine, Reports<NetStackReport>, OwnedFd, HeldFlow) {
    let (tap, guest) = tap_pair();
    let plan = ruled(&[], &[], None);
    let (mut engine, reports) = reporting_engine(tap, plan, Vec::new());
    let flow = HeldFlow::open(&mut engine, &guest, None);
    (engine, reports, guest, flow)
}

/// Has the guest connect from `guest_port` to `destination` and send `bytes`
/// once the stack has answered it.
fn connects_and_sends(
    engine: &mut Engine,
    guest: &OwnedFd,
    guest_port: u16,
    destination: IpEndpoint,
    bytes: &[u8],
) {
    let syn = syn_from(guest_port, destination);
    assert!(engine.consider(classify(&syn)), "the attempt is taken");
    guest_sends(engine, &syn);
    let sent = sent_to_guest(guest);
    let stack_next = sent
        .iter()
        .find(|segment| segment.syn)
        .expect("the stack answers the guest's SYN")
        .seq
        .wrapping_add(1);
    let IpAddress::Ipv4(address) = destination.addr else {
        panic!("an IPv4 destination");
    };
    for (control, payload) in [(TcpControl::None, &[][..]), (TcpControl::Psh, bytes)] {
        let ends = ((GUEST, guest_port), (address, destination.port));
        let next = GUEST_ISN + 1;
        guest_sends(
            engine,
            &tcp_v4(ends.0, ends.1, control, next, Some(stack_next), payload),
        );
    }
    let flow = engine.flows.last_mut().expect("the attempt opened a flow");
    flow.events = PollFlags::OUT;
    engine.service();
}

#[test]
fn two_names_at_one_address_are_told_apart() {
    use ferroday_cage_testkit::require;
    let Some(own) = require::routable_v4() else {
        return;
    };
    let site = TcpListener::bind((own, 0)).expect("a host socket binds");
    let destination = to(own, site.local_addr().expect("an address").port());
    let names = ["first.example", "second.example"];
    let request = |name| format!("GET / HTTP/1.1\r\nHost: {name}\r\n\r\n");

    // A deny name rule holds the flows, and refuses neither name. Then the same
    // without rules, where the plan asks for the servers.
    for deny in [&["other.example"][..], &[]] {
        let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a host socket binds");
        let address = upstream.local_addr().expect("an address");
        let mut plan = ruled(&[], deny, None);
        plan.report_servers = deny.is_empty();
        if !require::TUN.holds(
            host_target(Transport::Tcp, destination, &plan, None).is_ok(),
            format!("the stack refuses the host's own address {own}"),
        ) {
            return;
        }
        let (tap, guest) = tap_pair();
        let (mut engine, reports) = naming_engine(tap, plan, address);
        guest_sends(&mut engine, &resolve_gateway());
        for (resolved, name) in names.iter().enumerate() {
            resolve(&mut engine, &upstream, name, own);
            let pinned = |engine: &Engine| {
                let pins = engine.pins().expect("the stack serves names");
                pins.names(own.into()).count()
            };
            let patience = std::time::Instant::now() + Duration::from_secs(5);
            while pinned(&engine) <= resolved {
                assert!(std::time::Instant::now() < patience, "{name} was pinned");
                poll_once(&mut engine);
                engine.service();
            }
        }
        let _ = reported(&reports);

        for (guest_port, name) in (GUEST_PORT..).zip(names) {
            let bytes = request(name);
            connects_and_sends(
                &mut engine,
                &guest,
                guest_port,
                destination,
                bytes.as_bytes(),
            );
            let reports = reported(&reports);
            let [NetStackReport::FlowAdmitted { name: shown, .. }, asked] = &reports[..] else {
                panic!("the flow is carried and then read: {reports:?}");
            };
            // The address answers to one name whichever site is asked for, and
            // the report says the other is there too.
            assert_eq!(shown.as_deref(), Some("second.example"));
            assert!(
                matches!(asked, NetStackReport::ServerAsked { resolved: true, .. }),
                "{asked}"
            );
            assert_eq!(
                *asked,
                NetStackReport::asked(
                    Transport::Tcp,
                    from_guest(guest_port),
                    destination,
                    Some("second.example"),
                    &Host::Name(name.to_string()),
                    engine.pins(),
                )
            );
        }
    }
}

#[test]
fn a_flow_is_read_without_rules_only_where_the_plan_asks() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let port = listener.local_addr().expect("an address").port();
    for report_servers in [false, true] {
        let (tap, guest) = tap_pair();
        let mut plan = mapping(port);
        plan.report_servers = report_servers;
        let (mut engine, reports) = reporting_engine(tap, plan, Vec::new());
        guest_sends(&mut engine, &resolve_gateway());
        let destination = to(GATEWAY, port);
        connects_and_sends(&mut engine, &guest, GUEST_PORT, destination, SHORT_HELLO);
        let asked = reported(&reports)
            .iter()
            .filter(|report| matches!(report, NetStackReport::ServerAsked { .. }))
            .count();
        assert_eq!(asked, usize::from(report_servers));
    }
}

#[test]
fn a_watched_flow_is_forwarded_as_it_comes_and_its_server_reported() {
    let (mut engine, reports, _guest, mut flow) = watched();
    // A ClientHello in two segments, each of which reaches the host at once,
    // under no deadline.
    let (first, rest) = LONG_HELLO.split_at(1460);
    flow.guest_sends(&mut engine, TcpControl::Psh, first);
    assert_eq!(flow.host_receives(), (first.to_vec(), PeerEnd::Open));
    assert_eq!(deadline(&engine, std::time::Instant::now()), None);
    assert_eq!(reported(&reports), []);
    flow.guest_sends(&mut engine, TcpControl::Psh, rest);
    assert_eq!(flow.host_receives(), (rest.to_vec(), PeerEnd::Open));
    assert_eq!(reported(&reports), [asks_for("example.com")]);
}

#[test]
fn a_watched_flow_reports_each_server_its_requests_ask_for_once() {
    let (mut engine, reports, _guest, mut flow) = watched();
    let request = |host: &str| format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes();
    for (host, news) in [
        ("example.com", true),
        ("example.com", false),
        ("other.example", true),
        ("EXAMPLE.com:80", false),
    ] {
        let bytes = request(host);
        flow.guest_sends(&mut engine, TcpControl::Psh, &bytes);
        assert_eq!(flow.host_receives(), (bytes, PeerEnd::Open));
        let expected: Vec<_> = news.then(|| asks_for(host)).into_iter().collect();
        assert_eq!(reported(&reports), expected, "{host}");
    }
}

#[test]
fn a_watched_flow_is_read_on_once_the_host_declines_a_tunnel() {
    // What follows a request that asks to leave HTTP is a request where the
    // host answers it as any other, and is forwarded ahead of that answer.
    let (mut engine, reports, guest, mut flow) = watched();
    let tunnel = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
    flow.guest_sends(&mut engine, TcpControl::Psh, tunnel);
    let last = b"GET / HTTP/1.1\r\nHost: last.example\r\n\r\n";
    flow.guest_sends(&mut engine, TcpControl::Psh, last);
    assert_eq!(
        flow.host_receives(),
        ([&tunnel[..], last].concat(), PeerEnd::Open)
    );
    assert_eq!(reported(&reports), [asks_for("example.com")]);
    let answer = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
    flow.host_sends(&mut engine, &guest, answer);
    assert_eq!(reported(&reports), [asks_for("last.example")]);
}

#[test]
fn what_asks_for_no_server_or_does_not_read_is_carried_unreported() {
    // The ClientHello with its server name under an extension type no server
    // knows.
    let mut unnamed = SHORT_HELLO.to_vec();
    let name = unnamed
        .windows(11)
        .position(|window| window == b"example.com")
        .expect("the ClientHello names its server");
    let extension = name - 9;
    assert_eq!(unnamed[extension..extension + 2], [0, 0]);
    unnamed[extension..extension + 2].copy_from_slice(&[0xfe, 0x01]);

    for bytes in [
        &unnamed[..],
        // What a held flow is refused for: two hosts, a request for h2c, and a
        // ClientHello with a record of no TLS version.
        b"GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.example\r\nConnection: Upgrade, HTTP2-Settings\r\n\
          Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n",
        &[&[0x16, 0x09], &SHORT_HELLO[2..]].concat(),
        // Neither protocol, and first bytes left unfinished.
        b"SSH-2.0-OpenSSH_9.6\r\n",
        b"GET / HTTP/1.1\r\nHost: a.exam",
        &SHORT_HELLO[..100],
    ] {
        let (mut engine, reports, guest, mut flow) = watched();
        flow.guest_sends(&mut engine, TcpControl::Psh, bytes);
        assert_eq!(flow.host_receives(), (bytes.to_vec(), PeerEnd::Open));
        let later = std::time::Instant::now() + tcp::FIRST_BYTES_DEADLINE * 2;
        engine.reap(later);
        assert_eq!(engine.flows.len(), 1, "no deadline applies");
        // It carries on both ways.
        flow.host_sends(&mut engine, &guest, b"answer");
        flow.guest_sends(&mut engine, TcpControl::Psh, b"more");
        assert_eq!(flow.host_receives(), (b"more".to_vec(), PeerEnd::Open));
        flow.guest_sends(&mut engine, TcpControl::Fin, &[]);
        assert_eq!(flow.host_receives(), (Vec::new(), PeerEnd::Finished));
        assert_eq!(reported(&reports), [], "{}", bytes.escape_ascii());
    }
}
