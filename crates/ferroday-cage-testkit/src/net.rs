//! What the kernel holds for a listener a test connects to.

use std::net::{IpAddr, SocketAddr};

/// How many connections wait at the TCP listener bound to `address` to be
/// accepted.
///
/// A `connect` over the loopback can return before the connection has reached
/// the listener's queue: the peer's half is there once the listener's answer
/// arrives, and the listener's once the acknowledgement of that answer does. A
/// test that accepts without waiting asks this first, through
/// [`wait::until`](crate::wait::until). The listener's own readability says that
/// one connection waits, and not how many.
///
/// The kernel gives a listening socket's queue as its receive queue in
/// `/proc/net/tcp` and `/proc/net/tcp6`.
///
/// # Panics
///
/// Where the kernel lists no listener on `address`, or the list does not read.
pub fn waiting_connections(address: SocketAddr) -> usize {
    let list = match address.ip() {
        IpAddr::V4(_) => "/proc/thread-self/net/tcp",
        IpAddr::V6(_) => "/proc/thread-self/net/tcp6",
    };
    // Each word of the address is written as this machine's integer.
    let words = match address.ip() {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    let mut local: String = words
        .as_chunks()
        .0
        .iter()
        .map(|word| u32::from_ne_bytes(*word))
        .map(|word| format!("{word:08X}"))
        .collect();
    local.push_str(&format!(":{:04X}", address.port()));

    let contents = std::fs::read_to_string(list).expect("the kernel lists its sockets");
    let queues = contents
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        // The local address, the state, and the transmit and receive queues.
        .find(|fields| fields.get(1) == Some(&&*local) && fields.get(3) == Some(&LISTENING))
        .and_then(|fields| fields.get(4).map(|queues| queues.to_string()))
        .unwrap_or_else(|| panic!("{list} holds no listener on {address}"));
    let (_, waiting) = queues.split_once(':').expect("two queues");
    usize::from_str_radix(waiting, 16).expect("a count")
}

/// `TCP_LISTEN`, as the kernel's list writes a socket's state.
const LISTENING: &str = "0A";

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_connection_waits_until_it_is_accepted() {
        let patience = Duration::from_secs(10);
        for host in [
            IpAddr::from(Ipv4Addr::LOCALHOST),
            IpAddr::from(Ipv6Addr::LOCALHOST),
        ] {
            let Ok(listener) = TcpListener::bind((host, 0)) else {
                assert!(host.is_ipv6(), "the IPv4 loopback is there");
                continue;
            };
            let address = listener.local_addr().expect("an address");
            assert_eq!(waiting_connections(address), 0);
            let _peers = [(), ()].map(|()| TcpStream::connect(address).expect("it connects"));
            crate::wait::until(patience, "the connections never waited", || {
                waiting_connections(address) == 2
            });
            listener.accept().expect("a connection waits");
            assert_eq!(waiting_connections(address), 1);
        }
    }
}
