//! The servers one flow has asked for ([`Asked`]), so that each is reported
//! once however many requests on the flow ask for it.

use std::collections::VecDeque;

use super::server_name::Host;

/// The most servers a flow is remembered to have asked for. One past them takes
/// the place of the first, which is reported again if the flow asks for it
/// again.
///
/// A client keeps a connection for one server, or for the few a proxy reaches
/// for it. A guest can name a new server in every request, and what the stack
/// remembers of it is bounded by this.
const REMEMBERED: usize = 16;

/// Written out as 16 in `NetStackReport`'s documentation and in the guide's
/// userspace-networking chapter.
const _: () = assert!(REMEMBERED == 16);

/// The servers a flow has asked for, and those of them the pump has yet to
/// report.
#[derive(Debug, Default)]
pub(super) struct Asked {
    /// The servers reported, or waiting to be, in the order they were first
    /// asked for.
    known: VecDeque<Host>,
    /// Those waiting. A pass notes no more than the bytes it reads can name,
    /// and the pump takes them after each.
    waiting: Vec<Host>,
}

impl Asked {
    /// Notes that the flow asks for each of `hosts`.
    pub(super) fn note(&mut self, hosts: &[Host]) {
        for host in hosts {
            if self.known.contains(host) {
                continue;
            }
            if self.known.len() == REMEMBERED {
                self.known.pop_front();
            }
            self.known.push_back(host.clone());
            self.waiting.push(host.clone());
        }
    }

    /// Takes the servers noted since the last call and not reported before, in
    /// the order the flow asked for them.
    pub(super) fn take(&mut self) -> Vec<Host> {
        std::mem::take(&mut self.waiting)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> Host {
        Host::Name(text.to_string())
    }

    #[test]
    fn a_server_is_reported_once_however_often_it_is_asked_for() {
        let mut asked = Asked::default();
        let address = Host::Address("192.0.2.7".parse().unwrap());
        asked.note(&[name("a.example"), address.clone()]);
        asked.note(&[name("a.example")]);
        asked.note(&[]);
        assert_eq!(asked.take(), [name("a.example"), address]);
        asked.note(&[name("a.example")]);
        asked.note(&[name("b.example")]);
        assert_eq!(asked.take(), [name("b.example")]);
        assert_eq!(asked.take(), []);
    }

    #[test]
    fn the_servers_remembered_are_bounded() {
        let mut asked = Asked::default();
        let names: Vec<Host> = (0..=REMEMBERED).map(|n| name(&format!("n{n}"))).collect();
        asked.note(&names);
        assert_eq!(asked.take(), names, "each is reported");
        assert_eq!(asked.known.len(), REMEMBERED);
        // The last is remembered, and the first has made way for it.
        asked.note(&names[REMEMBERED..]);
        assert_eq!(asked.take(), []);
        asked.note(&names[..1]);
        assert_eq!(asked.take(), names[..1]);
    }
}
