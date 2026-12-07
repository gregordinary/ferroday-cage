//! The published ports as the pump serves them: each port's listener, the
//! guest endpoint its connections are carried to, and the backoff a listener
//! that failed to accept sits out; and the local ports a published
//! connection's guest-facing socket connects from.

use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::time::Duration;

use smoltcp::wire::{IpAddress, IpEndpoint};

use super::super::Listener;
use super::super::plan::Plan;
use super::super::tcp::TcpFlow;

/// How long a published port's listener sits out of the poll after an accept
/// failed for a reason of the host's, descriptor exhaustion the likely one.
///
/// The connection that failed is still queued, so the listener stays readable,
/// and polling it again at once would spin the pump at full CPU until the host
/// recovers. Sitting it out bounds the retries to a few a second.
pub(super) const ACCEPT_BACKOFF: Duration = Duration::from_millis(250);

/// The ports a published connection's guest-facing socket connects from: the
/// dynamic range, where no guest service is expected to listen.
const LOCAL_PORTS: std::ops::RangeInclusive<u16> = 49152..=65535;

/// A published port as the pump serves it.
struct Inbound {
    /// The host listener.
    socket: OwnedFd,
    /// The guest endpoint each accepted connection is carried to.
    guest: IpEndpoint,
    /// The gateway address of the guest's family, which the connection
    /// arrives from.
    local: IpAddress,
    /// When a listener that failed to accept may be polled again.
    retry_at: Option<std::time::Instant>,
}

/// The published ports as the pump serves them, and the local ports their
/// connections' guest-facing sockets connect from.
pub(super) struct PublishedPorts {
    /// The ports, indexed as their listeners were handed over.
    ports: Vec<Inbound>,
    /// Where the search for a free local port for the next published
    /// connection starts, so successive connections spread over the range.
    next_local_port: u16,
}

impl PublishedPorts {
    /// The ports `listeners` publish under `plan`. The build refused a
    /// publication whose family is disabled, so each listener finds its guest
    /// address here.
    pub(super) fn new(listeners: Vec<Listener>, plan: &Plan) -> PublishedPorts {
        let ports = listeners
            .into_iter()
            .filter_map(|listener| {
                let (guest, local) = match listener.bound {
                    SocketAddr::V4(_) => {
                        let v4 = plan.v4.as_ref()?;
                        (IpAddress::from(v4.guest), IpAddress::from(v4.gateway))
                    }
                    SocketAddr::V6(_) => {
                        let v6 = plan.v6.as_ref()?;
                        (IpAddress::from(v6.guest), IpAddress::from(v6.gateway))
                    }
                };
                Some(Inbound {
                    socket: listener.socket,
                    guest: IpEndpoint::new(guest, listener.guest_port),
                    local,
                    retry_at: None,
                })
            })
            .collect();
        PublishedPorts {
            ports,
            next_local_port: *LOCAL_PORTS.start(),
        }
    }

    /// How many ports there are, each a slot in the poll set.
    pub(super) fn count(&self) -> usize {
        self.ports.len()
    }

    /// Ends each backoff that has run out at `now`, which returns its listener
    /// to the poll.
    pub(super) fn resume(&mut self, now: std::time::Instant) {
        for inbound in &mut self.ports {
            if inbound.retry_at.is_some_and(|at| at <= now) {
                inbound.retry_at = None;
            }
        }
    }

    /// The listeners to poll, by index: every one not sitting out a backoff,
    /// which is what keeps a connection it cannot accept from waking the loop.
    pub(super) fn interest(&self) -> impl Iterator<Item = (usize, &OwnedFd)> {
        self.ports
            .iter()
            .enumerate()
            .filter(|(_, inbound)| inbound.retry_at.is_none())
            .map(|(index, inbound)| (index, &inbound.socket))
    }

    /// How long from `now` until the nearest backoff runs out.
    pub(super) fn next_deadline(&self, now: std::time::Instant) -> Option<Duration> {
        self.ports
            .iter()
            .filter_map(|inbound| inbound.retry_at)
            .map(|at| at.saturating_duration_since(now))
            .min()
    }

    /// Port `index`'s listener.
    pub(super) fn listener(&self, index: usize) -> &OwnedFd {
        &self.ports[index].socket
    }

    /// Takes port `index`'s listener out of the poll for [`ACCEPT_BACKOFF`].
    pub(super) fn back_off(&mut self, index: usize) {
        self.ports[index].retry_at = std::time::Instant::now().checked_add(ACCEPT_BACKOFF);
    }

    /// The guest endpoint port `index`'s connections are carried to, and the
    /// gateway address they arrive from.
    pub(super) fn ends(&self, index: usize) -> (IpEndpoint, IpAddress) {
        (self.ports[index].guest, self.ports[index].local)
    }

    /// A local port on `local` that none of `flows` toward `guest` is using,
    /// searched from where the last search stopped.
    pub(super) fn free_local_port(
        &mut self,
        guest: IpEndpoint,
        local: IpAddress,
        flows: &[TcpFlow],
    ) -> Option<u16> {
        let span = usize::from(LOCAL_PORTS.end() - LOCAL_PORTS.start()) + 1;
        for _ in 0..span {
            let port = self.next_local_port;
            self.next_local_port = if port == *LOCAL_PORTS.end() {
                *LOCAL_PORTS.start()
            } else {
                port + 1
            };
            let taken = flows.iter().any(|flow| {
                flow.guest == guest && flow.destination == IpEndpoint::new(local, port)
            });
            if !taken {
                return Some(port);
            }
        }
        None
    }
}
