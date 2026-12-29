//! The flows that wait for the caller's answer: the first frame of each, held
//! before the interface sees it, and what becomes of it once its request ends
//! ([`requests`](crate::netstack::requests)).
//!
//! A held connection attempt is one the guest hears nothing of. Its frame is
//! put through ingestion again once the caller answers, which carries it or
//! resets it by the rules as they then stand, so the guest is never told it is
//! connected ahead of the answer.

use smoltcp::wire::IpEndpoint;

use super::super::nameserver::{Deciding, Nameserver};
use super::super::policy::{Refused, Transport, host_target};
use super::super::report::{FlowRefusal, NetStackReport};
use super::super::requests::{RequestId, RequestedDestination, Unasked};
use super::super::sniff::{self, Sniff};
use super::super::{tcp, udp};
use super::Engine;

/// The most frames held at once, each of at most one MTU and its Ethernet
/// header. A flow past it is refused.
pub(super) const MAX_HELD: usize = 64;

/// Written out as 64 in `NetStackBuilder::ask`'s and
/// `FlowRefusal::TooManyAsked`'s documentation.
const _: () = assert!(MAX_HELD == 64);

/// A flow of the guest's, by its transport and its two ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct GuestFlow {
    pub(super) transport: Transport,
    pub(super) guest: IpEndpoint,
    pub(super) destination: IpEndpoint,
}

/// What [`Engine::consider`] has ingestion do with a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Fate {
    /// The interface has it.
    Passed,
    /// Nothing has it: the guest hears nothing of it.
    Withheld,
    /// It is the first frame of this flow, which waits on this request.
    Held(RequestId, GuestFlow),
}

/// The frame that opens a flow whose destination the caller was asked about.
pub(super) struct HeldFrame {
    /// The request it waits on.
    request: RequestId,
    flow: GuestFlow,
    frame: Vec<u8>,
}

impl Engine {
    /// Has `flow`, which `refused` refuses, wait on the caller's answer, where
    /// the stack asks about it, or refuses it, and answers what is to become of
    /// its first frame.
    pub(super) fn ask_or_refuse(&mut self, flow: GuestFlow, refused: Refused) -> Fate {
        match self.ask_about(flow, refused) {
            Ok(request) => Fate::Held(request, flow),
            Err(refused) => {
                self.refuse(flow, refused);
                Fate::Passed
            }
        }
    }

    /// The request `flow`, which `refused` refuses, is to wait on, or the
    /// refusal where it is not to wait: the stack does not ask about it, or
    /// cannot.
    ///
    /// A flow the stack could not carry for want of room is refused without
    /// asking, since an answer would not make any, and is refused for that: no
    /// rule its caller adds would have it carried.
    fn ask_about(&mut self, flow: GuestFlow, mut refused: Refused) -> Result<RequestId, Refused> {
        let full = match flow.transport {
            Transport::Tcp => self.held(false) >= tcp::MAX_FLOWS,
            Transport::Udp => self.udp.flow_count() >= udp::MAX_FLOWS,
        };
        let Some(requests) = self.requests.as_mut() else {
            return Err(refused);
        };
        let Some(rule) = refused.ask.take() else {
            return Err(refused);
        };
        if full {
            return Err(Refused {
                refusal: FlowRefusal::TooManyFlows,
                ..refused
            });
        }
        let new = !self.held_frames.iter().any(|held| held.flow == flow);
        let asked = match new && self.held_frames.len() >= MAX_HELD {
            true => Err(Unasked::TooMany),
            false => {
                let destination = || RequestedDestination::Flow {
                    transport: flow.transport,
                    destination: flow.destination.into(),
                    name: refused.name.as_deref().map(str::to_owned),
                    local: self.plan.policy.is_local(flow.destination.addr.into()),
                };
                let now = std::time::Instant::now();
                requests.ask(*rule, destination, &mut self.reports, now)
            }
        };
        asked.map_err(|unasked| Refused {
            refusal: unasked.refusal(refused.refusal),
            ..refused
        })
    }

    /// Holds `frame`, which opens `flow`, until `request` ends.
    ///
    /// The guest sends a connection attempt again while it hears nothing, and
    /// the latest is the one kept: a guest that gave up and tries again from the
    /// same port waits for the answer to its new attempt. Of a UDP flow the
    /// first datagram is kept. The frame is copied, so that it holds its own
    /// length and not a buffer of the device's.
    fn hold_frame(&mut self, request: RequestId, flow: GuestFlow, frame: &[u8]) {
        match self.held_frames.iter_mut().find(|held| held.flow == flow) {
            Some(held) => {
                held.request = request;
                if flow.transport == Transport::Tcp {
                    held.frame.clear();
                    held.frame.extend_from_slice(frame);
                }
            }
            None => {
                if flow.transport == Transport::Udp {
                    self.udp.forget_refusal(flow.guest, flow.destination);
                }
                self.held_frames.push(HeldFrame {
                    request,
                    flow,
                    frame: frame.to_vec(),
                });
            }
        }
    }

    /// Takes the caller's answers that have come, ends the requests whose time
    /// is up as of `now`, and decides again what waits: a question
    /// ([`Nameserver::settle`]), and each held frame, which goes through
    /// ingestion as if it had just come. A flow the stack would still ask about
    /// waits on while its request is open, and is refused where that has ended.
    pub(super) fn settle_requests(&mut self, now: std::time::Instant) {
        let Some(requests) = &mut self.requests else {
            return;
        };
        let pins = self.nameserver.as_ref().map(Nameserver::pins);
        let Some(ended) = requests.settle(&mut self.plan, pins, now) else {
            return;
        };
        if let Some(nameserver) = &mut self.nameserver {
            let mut deciding = Deciding {
                policy: &self.plan.policy,
                requests: Some(requests),
                reports: &mut self.reports,
                now,
            };
            nameserver.settle(&ended, &mut deciding);
        }
        for held in std::mem::take(&mut self.held_frames) {
            let GuestFlow {
                transport,
                destination,
                ..
            } = held.flow;
            let undecided = host_target(transport, destination, &self.plan, self.pins())
                .err()
                .filter(|refused| refused.ask.is_some());
            let Some(refused) = undecided else {
                let frame = self.device.copy_of(&held.frame);
                self.ingest(frame);
                continue;
            };
            match ended.refusal(held.request, &refused.refusal) {
                None => self.held_frames.push(held),
                Some(refusal) => {
                    self.refuse(held.flow, Refused { refusal, ..refused });
                    // The interface answers it as it does any refused flow's.
                    let frame = self.device.copy_of(&held.frame);
                    self.device.enqueue(frame);
                }
            }
        }
    }

    /// Reports that the stack refuses `flow` as `refused` says. The interface
    /// answers its frame, with a reset for a connection attempt.
    fn refuse(&mut self, flow: GuestFlow, refused: Refused) {
        let GuestFlow {
            transport,
            guest,
            destination,
        } = flow;
        match transport {
            Transport::Tcp => self.reports.offer(|| {
                let name = refused.name.as_deref();
                NetStackReport::refused(transport, guest, destination, name, refused.refusal)
            }),
            Transport::Udp => {
                let now = std::time::Instant::now();
                self.udp
                    .refuse(guest, destination, refused, now, &mut self.reports);
            }
        }
    }

    /// Acts on one frame of the guest's, in a buffer of the device's, as
    /// [`consider`](Self::consider) has it. One the interface is to have is
    /// queued for it, which consumes it once the batch it came in has been read
    /// rather than during it.
    pub(super) fn ingest(&mut self, frame: Vec<u8>) {
        let sniff = sniff::classify(&frame);
        if matches!(sniff, Sniff::Udp { .. }) {
            self.make_room();
        }
        match self.consider(sniff) {
            Fate::Passed => {
                self.undrained += usize::from(matches!(sniff, Sniff::Udp { .. }));
                self.device.enqueue(frame);
            }
            Fate::Withheld => self.device.recycle(frame),
            Fate::Held(request, flow) => {
                self.hold_frame(request, flow, &frame);
                self.device.recycle(frame);
            }
        }
    }
}
