//! The socket a session serves on, and the input whose end ends a session.
//!
//! The server binds the socket with mode 0600 at the path `--serve` names,
//! refusing a directory another user owns or its group or others can write,
//! and a path that exists, and removes it once done, where the entry is still
//! the one its bind made. A run that provisions checks the path before it
//! starts and binds once the root filesystem is there. The bind and the
//! removal go through the descriptor of the directory whose ownership was
//! checked, so each acts on that directory whatever its path names by then.
//!
//! A client checks no directory. It opens the one the path names and connects
//! through that descriptor, so a path of any length is reached, and it holds
//! the process that answers to the client's own user and user namespace
//! instead.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use rustix::fs::{Access, AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};

use crate::events::Fault;

/// How many connections the listening socket queues before the server takes
/// them.
const BACKLOG: i32 = 64;

/// Where a session's socket goes, checked: a directory that only the caller's
/// user can write, held open, and a name in it that nothing holds.
pub struct Place {
    /// The path, as `--serve` named it.
    path: PathBuf,
    /// The directory, opened once, so what is checked of it and what is done
    /// in it are the same directory's.
    directory: OwnedFd,
    /// The socket's name in the directory.
    name: OsString,
    /// The address a bind in the directory takes.
    address: SocketAddrUnix,
}

impl Place {
    /// Checks `path` for a session's socket, creating nothing: refuses a
    /// directory another user owns, or its group or others can write, or
    /// `fcage` cannot, and a path that exists.
    ///
    /// A run that provisions checks first and [binds](Self::bind) once the
    /// root filesystem is there, after a check of its own. A path the session
    /// cannot use then costs no bootstrap, and a run that ends while it
    /// provisions, however it ends, has placed no socket to leave behind.
    pub fn check(path: &Path) -> Result<Place, Fault> {
        let refused = |message: String| Fault::plain("fcage", message);
        let (parent, name) = place(path).ok_or_else(|| {
            refused(format!(
                "--serve {}: the path names no socket; give the directory and the socket's \
                 name in it",
                path.display()
            ))
        })?;
        let name = name.to_os_string();
        let directory = open_directory(parent).map_err(|err| {
            Fault::doing("fcage", format_args!("opening {}", parent.display()), &err)
        })?;
        let held = rustix::fs::fstat(&directory).map_err(|errno| {
            Fault::doing(
                "fcage",
                format_args!("reading the status of {}", parent.display()),
                &io::Error::from(errno),
            )
        })?;
        let user = rustix::process::geteuid().as_raw();
        if held.st_uid != user {
            return Err(refused(format!(
                "--serve {}: {} belongs to uid {}, not to fcage's user, uid {user}; a session's \
                 socket goes in a directory only its user can write, such as \
                 $XDG_RUNTIME_DIR",
                path.display(),
                parent.display(),
                held.st_uid,
            )));
        }
        if held.st_mode & 0o022 != 0 {
            return Err(refused(format!(
                "--serve {}: {} is writable by its group or by others (mode {:o}); a session's \
                 socket goes in a directory only its user can write, such as $XDG_RUNTIME_DIR",
                path.display(),
                parent.display(),
                held.st_mode & 0o7777,
            )));
        }
        let address = address_in(&directory, &name).ok_or_else(|| {
            refused(format!(
                "--serve {}: the socket's name is too long for a unix socket's address",
                path.display()
            ))
        })?;
        match rustix::fs::statat(&directory, &name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => return Err(exists(path)),
            Err(Errno::NOENT) => {}
            Err(errno) => {
                return Err(Fault::doing(
                    "fcage",
                    format_args!("reading the status of {}", path.display()),
                    &io::Error::from(errno),
                ));
            }
        }
        // What a bind asks of the directory, which a read-only mount and a mode
        // that denies its owner write both refuse.
        rustix::fs::accessat(
            &directory,
            ".",
            Access::WRITE_OK | Access::EXEC_OK,
            AtFlags::empty(),
        )
        .map_err(|errno| {
            Fault::doing(
                "fcage",
                format_args!("binding {}", path.display()),
                &io::Error::from(errno),
            )
        })?;
        Ok(Place {
            path: path.to_path_buf(),
            directory,
            name,
            address,
        })
    }

    /// Binds the socket, mode 0600.
    ///
    /// Called while `fcage` holds one thread, since the mode comes from a
    /// process-wide umask set around the bind.
    pub fn bind(self) -> Result<Socket, Fault> {
        let Place {
            path,
            directory,
            name,
            address,
        } = self;
        let socket = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .map_err(|errno| {
            Fault::doing(
                "fcage",
                format_args!("creating the socket for --serve {}", path.display()),
                &io::Error::from(errno),
            )
        })?;
        // The bind creates the entry with the umask's permissions, so the
        // umask is narrowed to the owner around it, and the socket is 0600
        // from the moment it exists.
        let previous = rustix::process::umask(Mode::from_raw_mode(0o177));
        // Bound through the directory's descriptor, so the bind lands in the
        // directory checked above whatever its path names by now.
        let bound = rustix::net::bind(&socket, &address);
        rustix::process::umask(previous);
        bound.map_err(|errno| match errno {
            Errno::ADDRINUSE => exists(&path),
            errno => Fault::doing(
                "fcage",
                format_args!("binding {}", path.display()),
                &io::Error::from(errno),
            ),
        })?;
        let entry =
            rustix::fs::statat(&directory, &name, AtFlags::SYMLINK_NOFOLLOW).map_err(|errno| {
                Fault::doing(
                    "fcage",
                    format_args!("reading the status of {}", path.display()),
                    &io::Error::from(errno),
                )
            })?;
        Ok(Socket {
            path,
            directory,
            name,
            socket: Some(socket),
            made: (entry.st_dev, entry.st_ino),
        })
    }
}

/// The refusal of a `--serve` path that something holds already.
fn exists(path: &Path) -> Fault {
    Fault::plain(
        "fcage",
        format!(
            "--serve {}: the path exists; remove it, or name another",
            path.display()
        ),
    )
}

/// The socket a session serves on, bound at the path `--serve` names, in a
/// directory that only the caller's user can write.
///
/// Dropping it removes the socket from the directory, where the entry is still
/// the one this bind made.
pub struct Socket {
    /// The path, as `--serve` named it.
    path: PathBuf,
    /// The directory holding it, opened once: the bind and the removal go
    /// through it, so both act on the directory whose ownership was checked.
    directory: OwnedFd,
    /// The socket's name in the directory.
    name: OsString,
    /// The bound socket, until [`listen`](Self::listen) makes it the
    /// session's listener.
    socket: Option<OwnedFd>,
    /// The device and inode of the entry the bind made.
    made: (u64, u64),
}

impl Socket {
    /// The path, as `--serve` named it.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Starts listening, and hands the session the listener, which it takes
    /// connections from without waiting. A client that connects before this is
    /// refused rather than left waiting, and so is one after the listener has
    /// closed: the listener is the bound socket's one descriptor.
    pub fn listen(&mut self) -> io::Result<UnixListener> {
        let socket = self
            .socket
            .take()
            .ok_or_else(|| io::Error::other("the session's socket listens already"))?;
        rustix::net::listen(&socket, BACKLOG)?;
        let listener = UnixListener::from(socket);
        listener.set_nonblocking(true)?;
        Ok(listener)
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        // Removed only where the name still holds the entry the bind made.
        if let Ok(entry) =
            rustix::fs::statat(&self.directory, &self.name, AtFlags::SYMLINK_NOFOLLOW)
            && (entry.st_dev, entry.st_ino) == self.made
            && FileType::from_raw_mode(entry.st_mode) == FileType::Socket
        {
            let _ = rustix::fs::unlinkat(&self.directory, &self.name, AtFlags::empty());
        }
    }
}

/// The directory `path` names a socket or a file in, as a path `open` takes, and
/// its name there; `None` where the path names neither, as one that ends in a
/// slash does.
pub fn place(path: &Path) -> Option<(&Path, &OsStr)> {
    let name = path
        .file_name()
        .filter(|_| !path.as_os_str().as_bytes().ends_with(b"/"))?;
    // The library's `path::parent_of` answers this for itself; `fcage` is a
    // crate apart, and states the same fallback (`tools/idioms.toml`).
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    Some((parent, name))
}

/// Opens the directory a socket or a file is named in, to reach it through.
pub fn open_directory(parent: &Path) -> io::Result<OwnedFd> {
    Ok(rustix::fs::open(
        parent,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

/// The address of the socket `name` in `directory`, through the directory's
/// descriptor, for a bind to create the socket at; `None` where even that is
/// too long for a socket's address.
///
/// The server binds there, so the bind acts on the directory it opened whatever
/// the directory's path names by then, and a path too long for a socket's
/// address is bound all the same: the address holds the descriptor's number
/// and the name alone. A connect goes to a socket that exists, and reaches it
/// by [`socket_in`] instead.
pub fn address_in(directory: &OwnedFd, name: &OsStr) -> Option<SocketAddrUnix> {
    let mut through = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
    through.push(name);
    SocketAddrUnix::new(&through).ok()
}

/// The socket `name` names in `directory`, opened where it stands, and the
/// address a connect reaches it at; refused where anything but a socket stands
/// there, a symbolic link included.
///
/// The name is looked up once, in the directory held, without following a link
/// at it, and the address is `/proc/self/fd/N` of the entry that lookup opened.
/// A connect there reaches that socket and no other, whatever is renamed over
/// the name or linked at it after the lookup, and a name of any length is
/// reached, since the address holds the descriptor's number alone. The entry
/// returned is held until the connect has been asked.
pub fn socket_in(directory: &OwnedFd, name: &OsStr) -> io::Result<(OwnedFd, SocketAddrUnix)> {
    let entry = rustix::fs::openat(
        directory,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let kind = FileType::from_raw_mode(rustix::fs::fstat(&entry)?.st_mode);
    if kind != FileType::Socket {
        let shown = Path::new(name).display();
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            match kind {
                FileType::Symlink => {
                    format!("{shown} is a symbolic link, which is not followed to a socket")
                }
                _ => format!("{shown} is not a socket"),
            },
        ));
    }
    let address = SocketAddrUnix::new(format!("/proc/self/fd/{}", entry.as_raw_fd()))?;
    Ok((entry, address))
}

/// Opens the input `--serve-until-closed` names, whose end ends the session:
/// for reading, without waiting for a writer, so a pipe or a named pipe whose
/// writer is not there yet opens all the same.
pub fn open_until_closed(path: &Path) -> io::Result<File> {
    let opened = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    Ok(File::from(opened))
}
