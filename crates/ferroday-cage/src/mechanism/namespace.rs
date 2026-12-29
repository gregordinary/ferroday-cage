//! Which namespace a descriptor or a `/proc` entry names, as the kernel tells
//! one from another.

use std::io;
use std::os::fd::BorrowedFd;
use std::path::Path;

use rustix::fs::Stat;
use rustix::process::Pid;

/// A namespace of any kind, as the kernel identifies one: the device of the
/// namespace filesystem and the namespace's inode on it.
///
/// Two of these are the same namespace where they are equal, for as long as
/// something holds it open or runs in it: the kernel can give the inode to
/// another once nothing does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NamespaceId {
    device: u64,
    inode: u64,
}

impl NamespaceId {
    /// The user namespace of the calling process.
    pub(crate) fn own_user() -> io::Result<NamespaceId> {
        NamespaceId::at(Path::new("/proc/self/ns/user"))
    }

    /// The namespace of `kind`, such as `user` or `pid`, that `/proc` shows for
    /// the process `pid`.
    pub(super) fn of_process(pid: Pid, kind: &str) -> io::Result<NamespaceId> {
        NamespaceId::at(Path::new(&format!(
            "/proc/{}/ns/{kind}",
            pid.as_raw_nonzero()
        )))
    }

    /// The namespace a `/proc/<pid>/ns/` entry names.
    fn at(path: &Path) -> io::Result<NamespaceId> {
        Ok(NamespaceId::of_stat(&rustix::fs::stat(path)?))
    }

    /// The namespace a descriptor of one names.
    pub(super) fn of(namespace: BorrowedFd<'_>) -> io::Result<NamespaceId> {
        Ok(NamespaceId::of_stat(&rustix::fs::fstat(namespace)?))
    }

    /// The namespace whose status this is.
    fn of_stat(stat: &Stat) -> NamespaceId {
        NamespaceId {
            device: stat.st_dev,
            inode: stat.st_ino,
        }
    }
}
