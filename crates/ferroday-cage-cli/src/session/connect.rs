//! A client's connection to a socket `fcage` serves: the way there, and the
//! check of what serves.
//!
//! Two clients take it. `fcage --exec` passes a session's server its standard
//! streams, and `fcage --approve` puts what a run's network stack asks to a
//! person. Neither has anything to do with a server that is not the user's own
//! `fcage`, and [`connect`] refuses one.

use std::io;
use std::os::fd::BorrowedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketFlags, SocketType};

use super::socket::{open_directory, place, socket_in};
use super::wire::send_message;
use crate::events::Fault;

/// A client of a socket `fcage` serves, in the words its refusals take.
pub(crate) struct Caller {
    /// The flag that names the socket.
    pub(crate) flag: &'static str,
    /// What serves there: "session".
    pub(crate) server: &'static str,
    /// The socket to name, for a path that names none.
    pub(crate) socket: &'static str,
    /// Why the server is held to be the user's own.
    pub(crate) trusts: &'static str,
    /// What a server in another user namespace is kept from.
    pub(crate) withheld: &'static str,
}

/// Connects `caller` to the socket at `path`, through a descriptor of its
/// directory, as the server binds it, so a path longer than a socket's address
/// is reached all the same. A server that is not the user's own is refused; see
/// [`check_server`].
pub(crate) fn connect(caller: &Caller, path: &Path) -> Result<UnixStream, Fault> {
    let Caller {
        flag,
        server,
        socket,
        ..
    } = caller;
    let refused = |what: &str| Fault::plain("fcage", format!("{flag} {}: {what}", path.display()));
    let failed =
        |err: &io::Error| Fault::doing("fcage", format!("connecting to {}", path.display()), err);
    let (parent, name) =
        place(path).ok_or_else(|| refused(&format!("the path names no socket; give {socket}")))?;
    let directory = open_directory(parent)
        .map_err(|err| Fault::doing("fcage", format_args!("opening {}", parent.display()), &err))?;
    // Held until the connect has been asked.
    let (_entry, address) = socket_in(&directory, name).map_err(|err| {
        match err.raw_os_error().map(Errno::from_raw_os_error) {
            Some(Errno::NOENT) => refused(&format!("no {server} serves there")),
            _ => failed(&err),
        }
    })?;
    let connection = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|errno| {
        Fault::doing(
            "fcage",
            format!("connecting to the {server}"),
            &io::Error::from(errno),
        )
    })?;
    rustix::net::connect(&connection, &address).map_err(|errno| match errno {
        Errno::CONNREFUSED => refused(&format!(
            "nothing listens there: the {server} has ended or not yet begun"
        )),
        errno => failed(&io::Error::from(errno)),
    })?;
    let stream = UnixStream::from(connection);
    check_server(caller, path, &stream)?;
    Ok(stream)
}

/// Refuses a server of another user's, or in another user namespace than the
/// client's.
///
/// The server holds its clients to the same: its socket is its user's alone, in
/// a directory only that user writes, and it asks each client's user namespace.
/// Root reaches any socket, and is held to this as any user is: a root client's
/// streams and answers are the more worth keeping from a server another user
/// runs.
fn check_server(caller: &Caller, path: &Path, stream: &UnixStream) -> Result<(), Fault> {
    let Caller {
        flag,
        trusts,
        withheld,
        ..
    } = caller;
    let refused =
        |what: String| Fault::plain("fcage", format!("{flag} {}: {what}", path.display()));
    let unread = |error: &io::Error| {
        Fault::doing(
            "fcage",
            format!(
                "{flag} {}: asking which process serves there",
                path.display()
            ),
            error,
        )
    };
    let user = rustix::process::geteuid().as_raw();
    let serving = ferroday_cage::host::peer_uid(stream).map_err(|error| unread(&error))?;
    if serving != user {
        return Err(refused(format!(
            "uid {serving} serves there, and fcage's user is uid {user}; {trusts}"
        )));
    }
    match ferroday_cage::host::peer_in_own_user_namespace(stream) {
        Ok(true) => Ok(()),
        Ok(false) => Err(refused(format!(
            "the process that serves there runs in another user namespace, as a sandbox's process \
             does, and {withheld}"
        ))),
        Err(error) => Err(unread(&error)),
    }
}

/// Sends `line` to the server, `fds` attached to its first byte.
///
/// A server that closed the connection first is not a failure to send: it has
/// said why, as it says it to a connection it does not serve, or has ended, and
/// either is read from the connection.
pub(crate) fn send_to_server(
    stream: &UnixStream,
    line: &[u8],
    fds: &[BorrowedFd<'_>],
) -> io::Result<()> {
    match send_message(stream, line, fds) {
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            ) =>
        {
            Ok(())
        }
        sent => sent,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_that_closed_first_is_not_a_failure_to_send() {
        let (client, server) = UnixStream::pair().expect("a socket pair");
        // Shut rather than dropped, since a test beside this one that forks
        // holds a copy of it until its child executes.
        server
            .shutdown(std::net::Shutdown::Both)
            .expect("the server's end shuts");
        let sent = send_message(&client, b"{}\n", &[]).expect_err("nothing reads it");
        assert_eq!(sent.kind(), io::ErrorKind::BrokenPipe);
        send_to_server(&client, b"{}\n", &[]).expect("the connection says why");
    }
}
