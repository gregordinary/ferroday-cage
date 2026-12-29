//! The clients a server's socket has at once, each with what the server keeps
//! of it.
//!
//! [`Clients`] holds the [`Door`] and every [`Client`] that came through it. It
//! says what of them to poll, takes and reads them, and lets go of each once
//! nothing is left to do with it, so `fcage --serve` and `--netstack-ask` treat
//! a client alike. What a message asks for is each server's own, and so is what
//! it keeps of a connection, whose [`Kept`] says how long the connection stays.

use std::os::unix::net::{UnixListener, UnixStream};
use std::time::Instant;

use rustix::event::PollFlags;

use super::connection::{Client, Door, Heard, LAST_WORDS};
use crate::output::Reporter;
use crate::poll::PollSet;

/// What a server keeps of a connection beside its client.
pub(crate) trait Kept {
    /// Whether something is still to be written to a client that sends nothing
    /// more. Where nothing is, the connection ends once its client has taken
    /// what it is owed.
    fn awaits(&self) -> bool;

    /// Whether the connection keeps its place though its client has gone.
    fn outlives_client(&self) -> bool {
        false
    }
}

/// One client's connection.
struct Connection<T> {
    /// The client, until it has gone, its socket closed both ways, or must be
    /// taken for gone. The connection then holds nothing else of it.
    client: Option<Client>,
    /// What the server keeps of the connection.
    kept: T,
}

/// The clients of a server's socket, and the door they come through.
///
/// A connection is named by its index, which holds until the next
/// [`accept`](Self::accept) or [`sweep`](Self::sweep).
pub(crate) struct Clients<T> {
    door: Door,
    /// The connections, in the order they came.
    connections: Vec<Connection<T>>,
}

impl<T: Kept> Clients<T> {
    /// The clients `listener` takes for `server`, at most `most` at once.
    pub(crate) fn new(listener: UnixListener, server: &'static str, most: usize) -> Clients<T> {
        Clients {
            door: Door::new(listener, server, most),
            connections: Vec::new(),
        }
    }

    /// Watches each client, under the slot `slot` makes of its index. One
    /// already gone is watched for nothing.
    pub(crate) fn watch<'fd, S>(&'fd self, set: &mut PollSet<'fd, S>, slot: impl Fn(usize) -> S) {
        for (index, connection) in self.connections.iter().enumerate() {
            if let Some(client) = &connection.client {
                set.watch(slot(index), client.stream(), client.interest());
            }
        }
    }

    /// Watches for a client that waits to be taken, where the door is open.
    ///
    /// The last thing a server watches, and so the last it serves, since
    /// [`accept`](Self::accept) moves the connections the other slots name.
    pub(crate) fn watch_door<'fd, S>(&'fd self, set: &mut PollSet<'fd, S>, slot: S) {
        if let Some(listener) = self.door.listener() {
            set.watch(slot, listener, PollFlags::IN);
        }
    }

    /// The soonest deadline: a client's last words', or the listener's return to
    /// the poll.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.connections
            .iter()
            .filter_map(|connection| connection.client.as_ref()?.last_words())
            .chain(self.door.resumes())
            .min()
    }

    /// Takes the clients waiting that there is a place for, keeping what `kept`
    /// makes of each one's socket; see [`Door::accept`].
    ///
    /// The connections that have ended give their places back first.
    pub(crate) fn accept(&mut self, reporter: &Reporter, kept: impl Fn(&UnixStream) -> T) {
        self.sweep();
        let taken = self.door.accept(self.len(), reporter);
        self.connections
            .extend(taken.into_iter().map(|client| Connection {
                kept: kept(client.stream()),
                client: Some(client),
            }));
    }

    /// Reads the next message of client `index`'s, without waiting. A client
    /// that has gone is let go of.
    ///
    /// The last thing heard of a client is [`Heard::Gone`] or [`Heard::Broken`],
    /// one of them and once, so a server ends what it does for the client there.
    pub(crate) fn next(&mut self, index: usize) -> Heard {
        let connection = &mut self.connections[index];
        let Some(client) = &mut connection.client else {
            return Heard::Nothing;
        };
        let heard = client.next();
        if matches!(heard, Heard::Gone) {
            let broken = client.last_words().is_some();
            connection.client = None;
            if broken {
                return Heard::Nothing;
            }
        }
        heard
    }

    /// Hands client `index` a line it is owed, where there is a client to read
    /// it. A client the server has given up on is owed nothing more.
    pub(crate) fn answer(&self, index: usize, line: Vec<u8>) {
        if let Some(client) = self.client(index) {
            client.answer(line);
        }
    }

    /// Client `index`, until it has gone.
    pub(crate) fn client(&self, index: usize) -> Option<&Client> {
        self.connections[index].client.as_ref()
    }

    /// What the server keeps of connection `index`.
    pub(crate) fn kept(&mut self, index: usize) -> &mut T {
        &mut self.connections[index].kept
    }

    /// How many connections there are.
    pub(crate) fn len(&self) -> usize {
        self.connections.len()
    }

    /// What the server keeps of each connection, by its index, whether or not
    /// its client has gone.
    pub(crate) fn all_kept(&self) -> impl Iterator<Item = (usize, &T)> {
        let connections = self.connections.iter().enumerate();
        connections.map(|(index, connection)| (index, &connection.kept))
    }

    /// Hands `line` to every client whose connection `whose` holds of.
    pub(crate) fn tell(&self, line: &[u8], whose: impl Fn(&T) -> bool) {
        for connection in &self.connections {
            if let Some(client) = &connection.client
                && whose(&connection.kept)
            {
                client.answer(line.to_vec());
            }
        }
    }

    /// Lets go of every client whose last words were due by `now`, and returns a
    /// listener that has sat out its failure to the poll.
    pub(crate) fn expire(&mut self, now: Instant) {
        for connection in &mut self.connections {
            let due = |client: &mut Client| client.last_words().is_some_and(|at| at <= now);
            connection.client.take_if(due);
        }
        self.door.expire(now);
    }

    /// Lets go of every connection with nothing left to do, its client gone, and
    /// ends that of one that sends nothing more and is sent nothing.
    pub(crate) fn sweep(&mut self) {
        self.connections
            .retain(|connection| match &connection.client {
                Some(client) => {
                    if !client.is_read() && !connection.kept.awaits() {
                        client.end();
                    }
                    true
                }
                None => connection.kept.outlives_client(),
            });
    }

    /// Closes the door: no further client is taken.
    pub(crate) fn close(&mut self) {
        self.door.close();
    }

    /// Ends every connection, once its client has taken what it is owed, or at
    /// the end of its [`LAST_WORDS`].
    pub(crate) fn finish(self) {
        let deadline = Instant::now().checked_add(LAST_WORDS);
        let clients: Vec<Client> = self
            .connections
            .into_iter()
            .filter_map(|connection| connection.client)
            .collect();
        for client in &clients {
            client.end();
        }
        for client in clients {
            client.finish(deadline);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Shutdown;
    use std::os::fd::AsFd as _;
    use std::os::linux::net::SocketAddrExt as _;
    use std::os::unix::net::SocketAddr;

    use super::*;
    use crate::output::tests::Kept as Written;
    use crate::output::{Destination, Reports};
    use crate::session::fixture::descriptor;
    use crate::session::send_message;

    /// Whether the connection keeps its place without its client.
    struct Stays(bool);

    impl Kept for Stays {
        fn awaits(&self) -> bool {
            self.0
        }

        fn outlives_client(&self) -> bool {
            self.0
        }
    }

    /// A server of at most `most` clients under the abstract name `name`, and
    /// where it listens.
    fn serving(name: &str, most: usize) -> (Clients<Stays>, SocketAddr) {
        let name = format!("fcage-test-{name}-{}", std::process::id());
        let address = SocketAddr::from_abstract_name(name).expect("the name is short");
        let listener = UnixListener::bind_addr(&address).expect("the listener binds");
        listener.set_nonblocking(true).expect("it does not wait");
        (Clients::new(listener, "the test", most), address)
    }

    /// Reports to nobody.
    fn reports() -> Reports {
        Reports::start_to(Destination::Lines(Box::new(Written::default())))
            .expect("the reports thread starts")
    }

    /// A client connected to `address` that `clients` has taken.
    fn joined(clients: &mut Clients<Stays>, address: &SocketAddr, stays: bool) -> UnixStream {
        let stream = UnixStream::connect_addr(address).expect("the client connects");
        clients.accept(&reports().reporter(), |_| Stays(stays));
        stream
    }

    #[test]
    fn a_blank_message_is_skipped_unless_it_brings_a_descriptor() {
        let (mut clients, address) = serving("blank", 1);
        let stream = joined(&mut clients, &address, false);
        let passed = descriptor();
        send_message(&stream, b" \r\n", &[]).expect("sent");
        send_message(&stream, b" \r\n", &[passed.as_fd()]).expect("sent");
        assert!(matches!(clients.next(0), Heard::Blank));
        assert!(matches!(
            clients.next(0),
            Heard::Message(message, fds) if message == b" \r" && fds.len() == 1
        ));
        assert!(matches!(clients.next(0), Heard::Nothing));
    }

    #[test]
    fn a_client_that_has_gone_gives_its_place_back_before_another_is_taken() {
        for stays in [false, true] {
            let (mut clients, address) = serving(&format!("sweep-{stays}"), 1);
            let first = joined(&mut clients, &address, stays);
            first.shutdown(Shutdown::Both).expect("the client goes");
            assert!(matches!(clients.next(0), Heard::Gone));
            assert!(clients.client(0).is_none());
            let _second = joined(&mut clients, &address, stays);
            assert_eq!(clients.len(), 1);
            assert_eq!(clients.client(0).is_some(), !stays, "the place was held");
        }
    }

    #[test]
    fn a_client_that_broke_the_protocol_is_said_to_have_gone_once() {
        let (mut clients, address) = serving("broken", 1);
        let stream = joined(&mut clients, &address, false);
        let passed = descriptor();
        send_message(&stream, b"{", &[]).expect("sent");
        assert!(matches!(clients.next(0), Heard::Nothing));
        send_message(&stream, b"}\n", &[passed.as_fd()]).expect("sent");
        assert!(matches!(clients.next(0), Heard::Broken));
        assert!(clients.deadline().is_some(), "it has its last words");
        stream.shutdown(Shutdown::Both).expect("the client goes");
        assert!(matches!(clients.next(0), Heard::Nothing));
        assert!(clients.client(0).is_none(), "it is still held");
    }
}
