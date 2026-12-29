//! A cgroup of the sandbox's own, beneath a directory the caller delegates.
//!
//! The library creates no hierarchy and needs no privilege. The caller hands it
//! a directory of a cgroup v2 hierarchy in which it may create cgroups: a
//! delegated subtree, such as systemd's `Delegate=yes` gives a service or a
//! scope. Each launch then creates a cgroup of its own beneath that directory,
//! enables the controllers its limits need, and writes the limits. Beneath it,
//! it creates one more cgroup, [`LEAF`], and opens the leaf's `cgroup.procs`.
//! The launch stage moves itself into the leaf through that descriptor before
//! it creates any namespace, so every process the sandbox runs is charged
//! there, and the cgroup namespace the sandbox creates is rooted at it.
//!
//! The limits sit one level above anything the sandbox can name. The kernel
//! creates a cgroup's files owned by the process that created it, the caller,
//! and a sandbox's root runs as the caller's own user on the host, as a
//! restriction's command does. Joined to the cgroup that holds the limits, a
//! command could write them, or move itself out through the parent's
//! `cgroup.procs`, wherever it can reach the cgroup's files. In the leaf it
//! can reach neither from its cgroup namespace:
//! the namespace's root is the leaf, which holds no limit and whose parent is
//! outside the namespace. A view of the host's own mount of the hierarchy
//! reaches past the namespace, and through it `clone3` can start a process in
//! another cgroup, which only a hierarchy mounted `nsdelegate` holds to the
//! namespace; a sandbox's build refuses such a view otherwise, unless its
//! seccomp policy refuses `clone3`, as
//! [`ConfigError::CgroupHierarchyInView`](crate::ConfigError::CgroupHierarchyInView)
//! says. A restriction shares the host's cgroup namespace, where what keeps its
//! command from the files is the confinement its build requires of a
//! restriction with a cgroup; see [`CgroupReach`].
//!
//! The leaf enables no controller for children of its own, so a process in it,
//! or in a cgroup the sandbox creates beneath it, is charged to the limits'
//! cgroup itself. Everything the crate reads or writes for the tree is there:
//! the usage files, `cgroup.events`, `cgroup.kill` and `cgroup.freeze`, each of
//! which covers the cgroup's descendants.
//!
//! The leaf is the sandbox's own to create cgroups beneath, as the caller's
//! user, through a cgroup filesystem it mounts in a namespace of its own, and
//! each holds kernel memory for as long as it stands. The limits' cgroup bounds
//! them, a further command's own among them, with [`HIERARCHY_BOUNDS`].
//!
//! The running handle reads what the whole tree used from the cgroup once the
//! command's outcome is known, and removes the leaf and the cgroup then if
//! nothing is left in them. A kill through the handle or one of its kill
//! handles ends the tree through `cgroup.kill`, where the kernel has one,
//! whether or not the outcome is known yet. The handles share the cgroup, and
//! the last of them to drop removes it, once a tree a kill ended has emptied.

use std::ffi::{CString, OsStr};
use std::fmt;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags};
use rustix::fs::{AtFlags, Mode, OFlags};
use rustix::io::Errno;

use crate::error::Error;
use crate::mechanism::frame::retry_on_intr;
use crate::provision::containment::open_child_dir;

/// A limit a sandbox's cgroup holds its whole process tree to.
///
/// Each is written to the file of the cgroup's interface that its variant
/// names, in that file's own units, when the sandbox's cgroup is created. A
/// limit needs its controller, which the parent directory must offer; see
/// [`CageBuilder::cgroup_parent`](crate::CageBuilder::cgroup_parent).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CgroupLimit {
    /// `memory.max`: the most memory the tree may use, in bytes. Past it the
    /// kernel reclaims, and where it cannot, its OOM killer ends a process of
    /// the tree.
    MemoryMax(u64),
    /// `memory.swap.max`: the most swap the tree may use, in bytes. `0` keeps
    /// the tree out of swap. The kernel offers it only where swap is accounted.
    MemorySwapMax(u64),
    /// `pids.max`: the most processes and threads the tree may hold at once. A
    /// `fork` past it fails with `EAGAIN`. At most 4,194,304, the most process
    /// ids a 64-bit kernel allocates. A tree with no cap on its processes is
    /// one without this limit.
    PidsMax(u64),
    /// `cpu.max`: at most `quota_micros` of processor time in each period of
    /// `period_micros`, both in microseconds. A quota above the period spans
    /// more than one processor. The period runs from 1,000 to 1,000,000, and
    /// the quota from 1,000 to 17,592,186,044,415, 2^44 - 1. A tree with no cap on its processor
    /// time is one without this limit.
    #[non_exhaustive]
    CpuMax {
        /// The processor time the tree may use in each period.
        quota_micros: u64,
        /// The length of a period.
        period_micros: u64,
    },
    /// `cpu.weight`: the tree's share of processor time against its siblings
    /// when they contend, from 1 to 10,000, with 100 a sibling's default.
    CpuWeight(u16),
}

/// The `cpu.weight` the kernel gives a cgroup nothing set one for: a weight
/// above it takes processor time from the siblings, and one at or below it
/// only gives way to them. The restricted profile policy is what reads it.
#[cfg(feature = "serde")]
pub(crate) const DEFAULT_CPU_WEIGHT: u16 = 100;

impl CgroupLimit {
    /// A [`CpuMax`](Self::CpuMax) limit of `quota_micros` in each period of
    /// `period_micros`.
    pub fn cpu_max(quota_micros: u64, period_micros: u64) -> CgroupLimit {
        CgroupLimit::CpuMax {
            quota_micros,
            period_micros,
        }
    }
}

impl std::str::FromStr for CgroupLimit {
    type Err = ParseCgroupLimitError;

    /// Parses `NAME=VALUE`, a limit named as a profile's `[cgroup]` table names
    /// it, in the units of the file it is written to.
    ///
    /// `memory-max`, `memory-swap-max`, and `pids-max` take a count, and
    /// `cpu-weight` a weight. `cpu-max` takes `QUOTA:PERIOD` in microseconds,
    /// or `QUOTA` alone, in each period of 100000, the kernel's own default.
    /// Whitespace around the name and the value is ignored. A value of the
    /// right form that the kernel would refuse parses, and is refused at build,
    /// as one a profile states is.
    fn from_str(s: &str) -> Result<CgroupLimit, ParseCgroupLimitError> {
        /// The period `cpu.max` holds where only a quota is written to it.
        const DEFAULT_PERIOD: &str = "100000";

        let error = |reason| ParseCgroupLimitError {
            text: s.to_string(),
            reason,
        };
        let (name, value) = s
            .split_once('=')
            .ok_or_else(|| error(CgroupLimitParse::Shape))?;
        let value = value.trim();
        let number = |text: &str| {
            crate::number::digits::<u64>(text.trim()).ok_or_else(|| error(CgroupLimitParse::Value))
        };
        Ok(match name.trim() {
            "memory-max" => CgroupLimit::MemoryMax(number(value)?),
            "memory-swap-max" => CgroupLimit::MemorySwapMax(number(value)?),
            "pids-max" => CgroupLimit::PidsMax(number(value)?),
            "cpu-max" => {
                let (quota, period) = value.split_once(':').unwrap_or((value, DEFAULT_PERIOD));
                CgroupLimit::cpu_max(number(quota)?, number(period)?)
            }
            "cpu-weight" => CgroupLimit::CpuWeight(
                crate::number::digits(value).ok_or_else(|| error(CgroupLimitParse::Value))?,
            ),
            _ => return Err(error(CgroupLimitParse::Name)),
        })
    }
}

/// The error from parsing a [`CgroupLimit`] that is not `NAME=VALUE` with a
/// limit's name and a value of its form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseCgroupLimitError {
    text: String,
    reason: CgroupLimitParse,
}

/// What made a limit's text unparsable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CgroupLimitParse {
    /// No `=` between a name and a value.
    Shape,
    /// A name no limit has.
    Name,
    /// A value not of the limit's form.
    Value,
}

impl ParseCgroupLimitError {
    /// The unparsed text, as it was given.
    ///
    /// Named `text` on every parse error in this crate, so a caller moving
    /// between them does not have to check.
    pub fn text(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for ParseCgroupLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = &self.text;
        match self.reason {
            CgroupLimitParse::Shape => {
                write!(f, "expected NAME=VALUE for a cgroup limit, not {text:?}")
            }
            CgroupLimitParse::Name => write!(
                f,
                "{text:?} names no cgroup limit; expected memory-max, memory-swap-max, \
                 pids-max, cpu-max, or cpu-weight"
            ),
            CgroupLimitParse::Value => write!(
                f,
                "{text:?} is not a value of its cgroup limit's form: a count, QUOTA[:PERIOD] \
                 for cpu-max, or a weight for cpu-weight"
            ),
        }
    }
}

impl std::error::Error for ParseCgroupLimitError {}

/// Why a sandbox could not be given a cgroup of its own beneath the parent the
/// caller named.
///
/// A launch reports it as [`Error::CgroupRefused`], and
/// [`host::cgroup_blocker`](crate::host::cgroup_blocker) answers it before a
/// launch, by the launch's own steps.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CgroupRefusal {
    /// Nothing is at the parent's path, or a component of it is not a
    /// directory.
    Missing,
    /// The parent is not a directory of a cgroup v2 hierarchy. A host that
    /// mounts only the v1 hierarchies offers none.
    NotCgroup2,
    /// The cgroup filesystem the parent is on is mounted read-only, as a
    /// container runtime mounts a container's by default.
    ReadOnly,
    /// This process may not create a cgroup beneath the parent, or enable a
    /// controller in it: the parent is not delegated to this process.
    NotDelegated,
    /// A limit needs a controller the parent does not offer: its
    /// `cgroup.controllers` lists only what its own parent enabled for it.
    #[non_exhaustive]
    ControllerUnavailable {
        /// The controller, such as `memory`.
        controller: &'static str,
    },
    /// The parent holds processes of its own, so it cannot enable a controller
    /// for its children: a cgroup v2 rule. The caller moves its own processes
    /// into a leaf cgroup beside the sandbox's first.
    ParentHoldsProcesses,
    /// A limit's file is not one the kernel offers, as `memory.swap.max` is
    /// absent where swap is not accounted.
    #[non_exhaustive]
    LimitUnsupported {
        /// The file the limit is written to.
        file: &'static str,
    },
    /// The launch cannot move into a cgroup beneath the parent from the cgroup
    /// this process runs in. The kernel lets a process move another, itself
    /// included, only where it may write the `cgroup.procs` of the nearest
    /// cgroup the two share, and only within its cgroup namespace, so a caller
    /// outside the delegated subtree cannot move a launch into it.
    CallerOutside,
}

impl fmt::Display for CgroupRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CgroupRefusal::Missing => f.write_str("it does not exist"),
            CgroupRefusal::NotCgroup2 => f.write_str(
                "it is not a directory of a cgroup v2 hierarchy, which a host that mounts only \
                 the v1 hierarchies has none of",
            ),
            CgroupRefusal::ReadOnly => f.write_str(
                "the cgroup filesystem it is on is mounted read-only, as a container runtime \
                 mounts a container's by default",
            ),
            CgroupRefusal::NotDelegated => f.write_str(
                "this process may not create a cgroup in it or enable its controllers; it is \
                 not delegated to this process, as systemd's Delegate=yes delegates a scope or \
                 a service",
            ),
            CgroupRefusal::ControllerUnavailable { controller } => write!(
                f,
                "it does not offer the {controller} controller a limit needs; its \
                 cgroup.controllers lists what its own parent enabled for it",
            ),
            CgroupRefusal::ParentHoldsProcesses => f.write_str(
                "it holds processes of its own, so it cannot enable a controller for its \
                 children; move them into a leaf cgroup beside the sandbox's first",
            ),
            CgroupRefusal::LimitUnsupported { file } => {
                write!(
                    f,
                    "the kernel offers no {file}, which a limit is written to"
                )
            }
            CgroupRefusal::CallerOutside => f.write_str(
                "a launch cannot move from the cgroup this process runs in to one beneath it, \
                 since the nearest cgroup the two share is not this process's to write; run \
                 the caller in a leaf cgroup beside the sandbox's",
            ),
        }
    }
}

/// What a restriction with a cgroup leaves its command, by which it could lift
/// the cgroup's limits or leave the cgroup: why its build is refused with
/// [`ConfigError::RestrictionCgroupReachable`](crate::ConfigError::RestrictionCgroupReachable).
///
/// A restriction's command runs as the caller's user in the host's cgroup
/// namespace, and the kernel gives a cgroup's files to the user that created
/// it, so the command owns the files that hold its limits and the parent's
/// `cgroup.procs`, which moves a process between the parent's cgroups. It has
/// three ways out. One is writing such a file by its path, which a Landlock
/// domain governing file writes refuses wherever it grants none. Another is
/// `clone3` with `CLONE_INTO_CGROUP`, which starts a process in a cgroup named
/// by a descriptor that may be opened with `O_PATH`, which Landlock does not
/// check, and which a seccomp policy refuses by letting no call of `clone3`
/// run. The third is asking a service manager to start a process, over its
/// unix socket or the session bus, which runs it in a cgroup of the manager's
/// and outside the restriction; a Landlock domain that keeps the command from
/// every unix socket created outside it refuses that. Each variant is one of
/// those left open.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CgroupReach {
    /// The restriction's Landlock domain does not govern writing files, which
    /// takes a filesystem grant, so it refuses no write to the cgroup's files.
    WritesUngoverned,
    /// A filesystem grant carrying write access reaches the cgroup v2
    /// hierarchy's files: by device and inode, it opens one of the
    /// hierarchy's files or directories, a mount of it, a directory above
    /// one, or the directory one covers, so it grants writing the cgroup's
    /// files.
    #[non_exhaustive]
    WriteGranted {
        /// The grant's path, as the restriction's build resolved it, which is
        /// the path its launches grant.
        grant: PathBuf,
        /// Where the cgroup v2 hierarchy is mounted.
        mount: PathBuf,
    },
    /// This process's mount table, which says where the cgroup v2 hierarchy
    /// is mounted, cannot be read, so no grant can be judged against it.
    MountTableUnread,
    /// The restriction's seccomp policy may let a call of `clone3` run: it has
    /// none, it is a precompiled program, which the build does not read, or it
    /// allows or only logs some call of `clone3`.
    Clone3Allowed,
    /// The restriction's Landlock domain does not restrict connecting to a
    /// pathname unix socket, such as the user's service manager's or the
    /// session bus's: the unix-socket restriction is turned off, or the kernel,
    /// below Landlock ABI 9, cannot enforce it.
    PathnameSocketsUnrestricted,
    /// A filesystem grant carrying `FsAccess::RESOLVE_UNIX` opens the unix
    /// sockets beneath it, any of which may be a service manager's.
    #[non_exhaustive]
    UnixSocketsGranted {
        /// The grant's path, as the restriction's build resolved it.
        grant: PathBuf,
    },
    /// The restriction's Landlock domain does not confine connecting to an
    /// abstract unix socket, where a session bus may listen: the
    /// abstract-socket scope is not among its scopes, or the kernel, below
    /// Landlock ABI 6, cannot enforce it.
    AbstractSocketsUnscoped,
}

impl fmt::Display for CgroupReach {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CgroupReach::WritesUngoverned => f.write_str(
                "its Landlock domain does not govern writing files, so the cgroup's files are \
                 the command's to write; a filesystem grant governs them",
            ),
            CgroupReach::WriteGranted { grant, mount } => write!(
                f,
                "the Landlock grant on {} allows writing the files of the cgroup v2 \
                 hierarchy mounted at {}, since the directory it opens is that mount's, lies \
                 above or beneath it, or is the one it covers",
                grant.display(),
                mount.display(),
            ),
            CgroupReach::MountTableUnread => f.write_str(
                "this process's mount table, which says where the cgroup v2 hierarchy is \
                 mounted, cannot be read",
            ),
            CgroupReach::Clone3Allowed => f.write_str(
                "its seccomp policy may let clone3 run, and clone3 starts a process in any \
                 cgroup the command can name; the curated policy answers it with ENOSYS",
            ),
            CgroupReach::PathnameSocketsUnrestricted => f.write_str(
                "its Landlock domain does not restrict connecting to pathname unix sockets, so \
                 the command can ask the user's service manager to start a process outside its \
                 cgroup; the unix-socket restriction, which needs Landlock ABI 9, closes that",
            ),
            CgroupReach::UnixSocketsGranted { grant } => write!(
                f,
                "the Landlock grant on {} opens the unix sockets beneath it, and a service \
                 manager listening on one starts a process outside the cgroup",
                grant.display(),
            ),
            CgroupReach::AbstractSocketsUnscoped => f.write_str(
                "its Landlock domain does not confine connecting to abstract unix sockets, so \
                 the command can ask a session bus to start a process outside its cgroup; the \
                 abstract-socket scope closes that",
            ),
        }
    }
}

/// The first of `mounts`, mount points of the cgroup v2 hierarchy, that `path`
/// lies at, above or beneath: a host path whose tree holds some of the
/// hierarchy, or one that lies in it. `None` where `path` and the hierarchy are
/// apart.
///
/// What a sandbox's view of the host is judged by. A sandbox shows the mounts
/// it binds, submounts included, so what it reaches of the hierarchy is a mount
/// of it in view, and a path names that. A restriction's grant is a different
/// question, which [`hierarchy_granted`] answers.
pub(crate) fn hierarchy_reached<'m>(path: &Path, mounts: &'m [PathBuf]) -> Option<&'m PathBuf> {
    mounts
        .iter()
        .find(|mount| path.starts_with(mount) || mount.starts_with(path))
}

/// The first of `mounts`, mount points of the cgroup v2 hierarchy, whose files
/// a Landlock rule on `grant` covers, or `None` where it covers none of them.
///
/// The second answer beside [`hierarchy_reached`], by device and inode rather
/// than by path, because Landlock binds a rule to the inode its path opens and
/// allows an access wherever a directory on the file's own walk up to the root
/// carries one. A grant therefore reaches the hierarchy where it is:
///
/// - a cgroup v2 filesystem's file or directory, under whatever name it is
///   mounted;
/// - a mount of the hierarchy, a directory beneath one, or a directory above
///   one, up to the root, as `..` climbs from it
///   ([`lies_within`](crate::provision::containment::lies_within) both ways);
/// - the directory a mount of the hierarchy covers, which `..` steps past: one
///   of the mount's own name in the directory the mount stands in.
///
/// A second name for any of them, such as a bind of `/` or `/sys` without its
/// submounts, or a second mount of the root filesystem, is the same inode, and
/// reaches the hierarchy as the first does. A grant or a mount the build cannot
/// open and ask is taken to reach it. The grant is opened as every launch
/// opens it, following no link.
#[cfg(feature = "hardening")]
pub(crate) fn hierarchy_granted<'m>(grant: &Path, mounts: &'m [PathBuf]) -> Option<&'m PathBuf> {
    use crate::provision::containment::lies_within;

    let first = mounts.first()?;
    let open = |path: &Path| -> Result<OwnedFd, Errno> {
        let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| Errno::INVAL)?;
        crate::mechanism::resolve::openat2(
            rustix::fs::CWD,
            &path,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            rustix::fs::ResolveFlags::NO_SYMLINKS,
        )
    };
    let up = |dir: BorrowedFd<'_>| {
        rustix::fs::openat(
            dir,
            c"..",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .and_then(rustix::fs::fstat)
    };
    let Ok(granted) = open(grant) else {
        return Some(first);
    };
    match rustix::fs::fstatfs(&granted) {
        Ok(stat) if stat.f_type != CGROUP2_SUPER_MAGIC => {}
        _ => return Some(first),
    }
    // A rule on anything but a directory covers that entry alone.
    match rustix::fs::fstat(&granted) {
        Ok(stat) if rustix::fs::FileType::from_raw_mode(stat.st_mode).is_dir() => {}
        Ok(_) => return None,
        Err(_) => return Some(first),
    }
    let grant_above = up(granted.as_fd());
    mounts.iter().find(|mount| {
        let Ok(at) = open(mount) else {
            return true;
        };
        let either_within = lies_within(at.as_fd(), granted.as_fd())
            .and_then(|above| Ok(above || lies_within(granted.as_fd(), at.as_fd())?));
        if either_within.unwrap_or(true) {
            return true;
        }
        let covered = grant.file_name().is_some() && grant.file_name() == mount.file_name();
        covered
            && match (&grant_above, up(at.as_fd())) {
                (Ok(grant), Ok(mount)) => {
                    (grant.st_dev, grant.st_ino) == (mount.st_dev, mount.st_ino)
                }
                _ => true,
            }
    })
}

/// Whether `policy` lets no call of `clone3` run, which closes the route into
/// any cgroup a command can name a directory of: `CLONE_INTO_CGROUP` takes the
/// cgroup as a descriptor, which an `O_PATH` open gives, and a filter cannot
/// read the flags `clone3` takes, so only the whole call can be refused.
#[cfg(feature = "hardening")]
pub(crate) fn clone3_never_runs(policy: Option<&crate::hardening::SeccompPolicy>) -> bool {
    let clone3 = i64::from(syscalls::Sysno::clone3.id());
    policy.is_some_and(|policy| policy.never_runs(clone3))
}

/// A step of giving a launch its cgroup whose failure can be a refusal: what
/// [`refusal`] reads an errno against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Opening the parent directory.
    OpenParent,
    /// Enabling a controller in the parent's `cgroup.subtree_control`.
    Enable,
    /// Creating the sandbox's cgroup beneath the parent, or its leaf.
    Create,
    /// Opening a file of the sandbox's cgroup to write: a limit, its
    /// `cgroup.kill`, or the leaf's `cgroup.procs`.
    OpenFile,
    /// Moving the launch stage into the sandbox's leaf.
    Join,
}

/// The refusal an errno from `step` stands for, where it stands for one; an
/// errno it does not name is a failure of the host's.
///
/// The one reading of what the kernel answered, whether the launch's own
/// steps met it or [`probe`] did on their behalf.
fn refusal(step: Step, errno: Errno) -> Option<CgroupRefusal> {
    Some(match (step, errno) {
        (Step::OpenParent, Errno::NOENT | Errno::NOTDIR) => CgroupRefusal::Missing,
        (Step::Enable | Step::Create | Step::OpenFile, Errno::ROFS) => CgroupRefusal::ReadOnly,
        (Step::OpenParent | Step::Enable | Step::Create, Errno::ACCESS | Errno::PERM) => {
            CgroupRefusal::NotDelegated
        }
        // A domain controller cannot be enabled where the parent holds
        // processes, and with only a threaded controller enabled the parent
        // accepts the child and its limits and then refuses the move.
        (Step::Enable, Errno::BUSY) | (Step::Join, Errno::OPNOTSUPP) => {
            CgroupRefusal::ParentHoldsProcesses
        }
        // The nearest cgroup the writer and the destination share is not the
        // writer's to write, or the destination lies outside its cgroup
        // namespace.
        (Step::Join, Errno::ACCESS | Errno::PERM | Errno::NOENT) => CgroupRefusal::CallerOutside,
        _ => return None,
    })
}

/// The refusal the launch stage's move into the sandbox's leaf failed with,
/// where its errno stands for one.
pub(crate) fn join_refusal(errno: Errno) -> Option<CgroupRefusal> {
    refusal(Step::Join, errno)
}

/// The parent's refusal of the sandbox's cgroup.
fn refused(parent: &Path, reason: CgroupRefusal) -> Error {
    Error::CgroupRefused {
        parent: parent.to_path_buf(),
        reason,
    }
}

/// An errno a step of the sandbox's own cgroup met beneath `parent`, as a
/// [`map_err`](Result::map_err) argument: the refusal it stands for, or else
/// the host's failure, named by what the step was doing.
fn step_failure<'a>(
    parent: &'a Path,
    step: Step,
    op: &'static str,
    path: &Path,
) -> impl FnOnce(Errno) -> Error + use<'a> {
    let failed = host_failure(op, path);
    move |errno| match refusal(step, errno) {
        Some(reason) => refused(parent, reason),
        None => failed(errno),
    }
}

/// A failure of the host's at a cgroup step, as a [`map_err`](Result::map_err)
/// argument: names what the step was doing and the path it concerned, and
/// takes the errno when it arrives.
///
/// [`Error::Cgroup`]'s form of the constructors `failure::path_io_error!`
/// declares for an error type with an `Io` variant, which the launch's error
/// has not: each of its host failures is a variant of its own.
fn host_failure(op: &'static str, path: &Path) -> impl FnOnce(Errno) -> Error + use<> {
    let path = path.to_path_buf();
    move |errno: Errno| Error::Cgroup {
        op,
        path,
        source: errno.into(),
    }
}

/// Whether a launch beneath `parent` holding the tree to `limits` would be
/// refused its cgroup, and why: [`host::cgroup_blocker`]'s answer.
///
/// The launch's own steps, carried out: [`Cgroup::create`], then a child of
/// this process moving itself into the leaf as the launch stage does, and
/// last the removal of the leaf and the cgroup. `None` where every step succeeded, and where one
/// failed for a reason of the host's rather than a refusal, or a value the
/// build refuses stopped the probe before it began.
///
/// [`host::cgroup_blocker`]: crate::host::cgroup_blocker
pub(crate) fn probe(parent: &Path, limits: &[CgroupLimit]) -> Option<CgroupRefusal> {
    let mut settings = CgroupSettings {
        parent: Some(parent.to_path_buf()),
        ..CgroupSettings::default()
    };
    for limit in limits {
        settings.set(*limit);
    }
    let plan = settings.plan().ok()??;
    let cgroup = match Cgroup::create(&plan, false) {
        Ok(cgroup) => cgroup,
        Err(Error::CgroupRefused { reason, .. }) => return Some(reason),
        Err(_) => return None,
    };
    match crate::mechanism::probe_cgroup_join(cgroup.procs()) {
        crate::mechanism::JoinProbe::Refused(errno) => join_refusal(errno),
        crate::mechanism::JoinProbe::Joined | crate::mechanism::JoinProbe::Inconclusive => None,
    }
}

/// The cgroup settings a builder holds, as the profile format's `[cgroup]`
/// table spells them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case", deny_unknown_fields)
)]
pub(crate) struct CgroupSettings {
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub(crate) parent: Option<PathBuf>,
    /// Whether a launch without a parent is refused (the default) or runs
    /// without the limits. `None` is the default.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub(crate) required: Option<bool>,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub(crate) memory_max: Option<u64>,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub(crate) memory_swap_max: Option<u64>,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub(crate) pids_max: Option<u64>,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub(crate) cpu_max: Option<CpuMax>,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub(crate) cpu_weight: Option<u16>,
}

/// `cpu.max`'s two values, in microseconds, as the `[cgroup]` table's
/// `cpu-max = { quota = …, period = … }` spells them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case", deny_unknown_fields)
)]
pub(crate) struct CpuMax {
    pub(crate) quota: u64,
    pub(crate) period: u64,
}

impl CgroupSettings {
    /// Whether nothing is set, which serializes as no table at all.
    #[cfg(feature = "serde")]
    pub(crate) fn is_unset(&self) -> bool {
        *self == CgroupSettings::default()
    }

    /// Records `limit`, replacing any earlier limit of its kind.
    pub(crate) fn set(&mut self, limit: CgroupLimit) {
        match limit {
            CgroupLimit::MemoryMax(bytes) => self.memory_max = Some(bytes),
            CgroupLimit::MemorySwapMax(bytes) => self.memory_swap_max = Some(bytes),
            CgroupLimit::PidsMax(count) => self.pids_max = Some(count),
            CgroupLimit::CpuMax {
                quota_micros,
                period_micros,
            } => {
                self.cpu_max = Some(CpuMax {
                    quota: quota_micros,
                    period: period_micros,
                });
            }
            CgroupLimit::CpuWeight(weight) => self.cpu_weight = Some(weight),
        }
    }

    /// The limits set, in a fixed order.
    pub(crate) fn limits(&self) -> Vec<CgroupLimit> {
        let mut limits = Vec::new();
        limits.extend(self.memory_max.map(CgroupLimit::MemoryMax));
        limits.extend(self.memory_swap_max.map(CgroupLimit::MemorySwapMax));
        limits.extend(self.pids_max.map(CgroupLimit::PidsMax));
        limits.extend(
            self.cpu_max
                .map(|cpu| CgroupLimit::cpu_max(cpu.quota, cpu.period)),
        );
        limits.extend(self.cpu_weight.map(CgroupLimit::CpuWeight));
        limits
    }

    /// Whether a launch without a parent is refused rather than run without
    /// the limits.
    pub(crate) fn required(&self) -> bool {
        self.required.unwrap_or(true)
    }

    /// The limits a launch leaves unapplied: every limit set, where no parent
    /// is named and the limits are not required.
    pub(crate) fn unapplied(&self) -> Vec<CgroupLimit> {
        match self.parent.is_none() && !self.required() {
            true => self.limits(),
            false => Vec::new(),
        }
    }

    /// The plan a launch carries out, or the reason the settings are not one.
    ///
    /// `None` where no parent is named, which is no cgroup at all. A limit
    /// without a parent is refused, since it would hold nothing, unless the
    /// limits are not [required](Self::required): the launch then runs
    /// without them, and [`unapplied`](Self::unapplied) names them. A limit's
    /// value is held to what the kernel takes either way, so a configuration
    /// does not build on one host and fail on the next for want of a parent.
    pub(crate) fn plan(&self) -> Result<Option<CgroupPlan>, crate::ConfigError> {
        let limits = self.limits();
        let writes = limits
            .iter()
            .map(|limit| LimitWrite::of(*limit))
            .collect::<Result<Vec<_>, _>>()?;
        let Some(parent) = &self.parent else {
            return match limits.is_empty() || !self.required() {
                true => Ok(None),
                false => Err(crate::ConfigError::CgroupLimitInvalid {
                    reason: "a cgroup limit needs a cgroup parent to create the sandbox's cgroup \
                             beneath, unless the limits are not required"
                        .to_string(),
                }),
            };
        };
        if crate::path::absolute_components(parent).is_err() {
            return Err(crate::ConfigError::CgroupLimitInvalid {
                reason: format!(
                    "the cgroup parent {} is not an absolute path of plain components",
                    parent.display()
                ),
            });
        }
        Ok(Some(CgroupPlan {
            parent: parent.clone(),
            limits,
            writes,
        }))
    }
}

/// What a launch does to give the sandbox a cgroup: where, and what it writes.
#[derive(Debug, Clone)]
pub(crate) struct CgroupPlan {
    /// The delegated directory the sandbox's cgroup is created beneath.
    pub(crate) parent: PathBuf,
    /// The limits, in [`CgroupSettings::limits`]' order.
    pub(crate) limits: Vec<CgroupLimit>,
    /// The limits, as the files and values they are written as.
    writes: Vec<LimitWrite>,
}

/// Writes `limits` as the profile format's `[cgroup]` table spells them, for
/// the record [`ResolvedCgroup`](crate::ResolvedCgroup) serializes to.
#[cfg(feature = "serde")]
pub(crate) fn serialize_limits<S: serde::Serializer>(
    limits: &[CgroupLimit],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let mut table = CgroupSettings::default();
    for limit in limits {
        table.set(*limit);
    }
    serde::Serialize::serialize(&table, serializer)
}

/// The most `pids.max` takes: `PID_MAX_LIMIT`, the most process ids a 64-bit
/// kernel allocates. A 32-bit kernel takes no more than 32,768, and refuses a
/// larger value at launch.
const PIDS_MAX_LIMIT: u64 = 4_194_304;

/// The largest quota `cpu.max` takes, in microseconds: the kernel refuses one
/// that would overflow its bandwidth arithmetic, which keeps the quota in
/// nanoseconds shifted left 20 bits.
const CPU_QUOTA_LIMIT: u64 = (1 << 44) - 1;

/// One limit, as the write that sets it.
#[derive(Debug, Clone)]
struct LimitWrite {
    /// The controller the file belongs to.
    controller: &'static str,
    /// The file of the cgroup's interface.
    file: &'static str,
    /// What is written to it.
    value: String,
}

impl LimitWrite {
    /// The write that sets `limit`, or why its value is not one the kernel
    /// takes.
    fn of(limit: CgroupLimit) -> Result<LimitWrite, crate::ConfigError> {
        let invalid = |reason: String| crate::ConfigError::CgroupLimitInvalid { reason };
        Ok(match limit {
            CgroupLimit::MemoryMax(bytes) => LimitWrite {
                controller: "memory",
                file: "memory.max",
                value: bytes.to_string(),
            },
            CgroupLimit::MemorySwapMax(bytes) => LimitWrite {
                controller: "memory",
                file: "memory.swap.max",
                value: bytes.to_string(),
            },
            CgroupLimit::PidsMax(count) => {
                if count > PIDS_MAX_LIMIT {
                    return Err(invalid(format!(
                        "the pids-max {count} is above the {PIDS_MAX_LIMIT} the kernel takes; a \
                         tree with no cap on its processes sets no pids-max"
                    )));
                }
                LimitWrite {
                    controller: "pids",
                    file: "pids.max",
                    value: count.to_string(),
                }
            }
            CgroupLimit::CpuMax {
                quota_micros,
                period_micros,
            } => {
                if !(1_000..=1_000_000).contains(&period_micros) {
                    return Err(invalid(format!(
                        "the cpu-max period of {period_micros} microseconds is outside the \
                         1000 to 1000000 the kernel takes"
                    )));
                }
                if quota_micros < 1_000 {
                    return Err(invalid(format!(
                        "the cpu-max quota of {quota_micros} microseconds is below the 1000 the \
                         kernel takes"
                    )));
                }
                if quota_micros > CPU_QUOTA_LIMIT {
                    return Err(invalid(format!(
                        "the cpu-max quota of {quota_micros} microseconds is above the \
                         {CPU_QUOTA_LIMIT} the kernel takes; a tree with no cap on its processor \
                         time sets no cpu-max"
                    )));
                }
                LimitWrite {
                    controller: "cpu",
                    file: "cpu.max",
                    value: format!("{quota_micros} {period_micros}"),
                }
            }
            CgroupLimit::CpuWeight(weight) => {
                if !(1..=10_000).contains(&weight) {
                    return Err(invalid(format!(
                        "the cpu-weight {weight} is outside the 1 to 10000 the kernel takes"
                    )));
                }
                LimitWrite {
                    controller: "cpu",
                    file: "cpu.weight",
                    value: weight.to_string(),
                }
            }
        })
    }
}

/// The filesystem magic of a cgroup v2 hierarchy, which `statfs` reports.
const CGROUP2_SUPER_MAGIC: rustix::fs::FsWord = 0x6367_7270;

/// The controllers whose accounting a sandbox's cgroup reports where the parent
/// offers them, whether or not a limit needs them.
const ACCOUNTED: [&str; 2] = ["memory", "pids"];

/// The bounds a sandbox's cgroup holds the cgroups beneath it to, each a file
/// of the cgroup core's interface and the value written to it before the
/// [`LEAF`] is created: at most 512 cgroups beneath it, the leaf and a further
/// command's own among them, and at most 16 levels of them, the leaf the
/// first. Creating one past either fails with `EAGAIN`.
///
/// The values are the library's, not a limit a caller sets. They hold a tree
/// that creates cgroups without end to a bound, and leave room for what a
/// sandbox legitimately nests: an init system of its own, which creates a
/// cgroup a unit, half a dozen levels deep, and the further commands of a
/// session, each of which is one more beneath the leaf.
const HIERARCHY_BOUNDS: [(&str, &str); 2] = [
    ("cgroup.max.descendants", "512"),
    ("cgroup.max.depth", "16"),
];

/// The name of the cgroup beneath a sandbox's own that the launch stage joins:
/// `<parent>/fcage-<unique>/sandbox`.
///
/// The limits are written to `fcage-<unique>`, and every process of the
/// sandbox runs in the leaf or beneath it, where neither the limits nor the
/// parent's `cgroup.procs` lie within the sandbox's cgroup namespace; see the
/// module documentation.
const LEAF: &str = "sandbox";

/// How long the drop of a cgroup whose tree a kill ended waits for the tree to
/// empty before it removes the cgroup.
///
/// A killed process leaves the cgroup as its exit completes: within a
/// millisecond for most, and within a fraction of a second for one releasing
/// gigabytes of memory. One in an uninterruptible sleep, on an unresponsive
/// filesystem, leaves only once that sleep ends, and past the bound its cgroup
/// stays beneath the parent rather than hold the drop.
const EMPTYING_BOUND: Duration = Duration::from_secs(5);

/// How long a pause waits for every process of the tree to stop before it is
/// undone.
///
/// The kernel stops a process as it next returns to user space, within a
/// millisecond for most. One in an uninterruptible sleep, on an unresponsive
/// filesystem, stops only once that sleep ends.
const PAUSING_BOUND: Duration = Duration::from_secs(5);

/// Written out as five seconds in `Running::pause`'s documentation, in the
/// guide's chapter on the process model and in its chapter on driving `fcage`
/// from a program.
const _: () = assert!(PAUSING_BOUND.as_secs() == 5);

/// The sandbox's cgroup and its [`LEAF`], from their creation before the
/// launch until their removal, or a further command's own beneath the leaf;
/// see [`beneath`](Self::beneath).
///
/// The running handle and each of its kill handles share it. The handle reads
/// what the tree used once the outcome is known, and removes the cgroup then
/// through [`remove_if_empty`](Self::remove_if_empty). A process the sandbox
/// left behind keeps it occupied past that, and the drop of the last owner
/// removes it instead: after a [`kill`](Self::kill), once the tree has emptied,
/// waiting up to [`EMPTYING_BOUND`] for it, and without one only if the tree
/// has emptied by itself. A cgroup still holding a process stays beneath the
/// parent. Where the launch ties the sandbox to its handles, the drop of the
/// last owner is the end of the tie, and it kills the tree itself first.
///
/// A further command's cgroup owns the sandbox's as well, which the kernel
/// removes only once no cgroup is beneath its leaf. The sandbox's is therefore
/// removed after the last of them, whichever handle of either drops last. One
/// whose handles drop while its command runs stays, and the sandbox's takes it
/// once it is empty; see [`left`](Self::left).
///
/// Its descriptors are the launch's, and are kept off the standard streams'
/// numbers as every descriptor of the launch's is; see
/// [`mechanism::above_stdio`](crate::mechanism::above_stdio). The launch stage
/// inherits them at the fork.
pub(crate) struct Cgroup {
    /// The parent directory, which the cgroup is removed from.
    parent: OwnedFd,
    /// The parent as the caller named it, for errors.
    parent_path: PathBuf,
    /// The cgroup's name beneath the parent.
    name: CString,
    /// The cgroup's own directory, which holds the limits and the leaf, or a
    /// further command's processes.
    dir: OwnedFd,
    /// Whether [`LEAF`] is beneath it, made with it and removed with it, as a
    /// sandbox's is and a further command's is not.
    leaf: bool,
    /// The `cgroup.procs` the launch's processes join through; see
    /// [`procs`](Self::procs).
    procs: OwnedFd,
    /// Its `cgroup.kill`, where the kernel has one (Linux 5.14).
    kill: Option<OwnedFd>,
    /// Whether [`kill`](Self::kill) has ended the tree, so that the drop waits
    /// for it to empty.
    killed: AtomicBool,
    /// Whether the launch ties the sandbox to its handles, as
    /// [`CageBuilder::stop_with_caller`](crate::CageBuilder::stop_with_caller)
    /// does, so that the drop kills the tree before it removes the cgroup.
    tied: bool,
    /// Whether [`remove_if_empty`](Self::remove_if_empty) has removed the
    /// cgroup, so that the drop has nothing to do.
    removed: AtomicBool,
    /// Whether [`pause`](Self::pause) holds the tree stopped. Held for as long
    /// as a pause or a resume takes, so the two do not cross.
    paused: Mutex<bool>,
    /// The sandbox's cgroup, where this is a further command's beneath it.
    sandbox: Option<Arc<Cgroup>>,
    /// The names beneath the [`LEAF`] of the further commands' cgroups whose
    /// handles dropped while something was still in them, for
    /// [`remove`](Self::remove) to take once nothing is. Only names the library
    /// made are here, so a cgroup the sandbox created keeps the leaf, whatever
    /// its name.
    left: Mutex<Vec<CString>>,
}

impl Cgroup {
    /// Creates the sandbox's cgroup beneath the plan's parent, enables the
    /// controllers its limits need, writes the limits and the
    /// [`HIERARCHY_BOUNDS`], and creates the [`LEAF`] beneath it that the
    /// launch stage joins.
    ///
    /// `tied` says whether the launch ties the sandbox to its handles, which
    /// the drop of the last of them then ends through the cgroup.
    ///
    /// # Errors
    ///
    /// [`Error::CgroupRefused`] where the parent cannot hold such a cgroup, and
    /// [`Error::Cgroup`] where a step fails for a reason of the host's that no
    /// [`CgroupRefusal`] names.
    pub(crate) fn create(plan: &CgroupPlan, tied: bool) -> Result<Cgroup, Error> {
        let parent = prepare_parent(plan)?;
        let name = unique_name("fcage");
        let made = make_child(
            &parent,
            &plan.parent,
            OsStr::from_bytes(name.as_bytes()),
            step_failure(
                &plan.parent,
                Step::Create,
                "creating the sandbox's cgroup beneath",
                &plan.parent,
            ),
            "opening the sandbox's cgroup",
            |dir, path| finish_sandbox_cgroup(plan, dir, path),
        )?;
        let parent_path = plan.parent.clone();
        Ok(Cgroup::made(parent, parent_path, name, made, tied, None))
    }

    /// A cgroup of a further command's own beneath this sandbox's [`LEAF`],
    /// which the further command joins in place of the leaf:
    /// `<parent>/fcage-<unique>/sandbox/exec-<unique>`.
    ///
    /// It holds no limit and enables no controller, as the leaf does not, so
    /// what runs in it is charged to the sandbox's cgroup and held to the
    /// sandbox's limits. What it adds is the further command's tree as one
    /// unit: its own `cgroup.kill` ends that tree and nothing else of the
    /// sandbox's, and its own `cpu.stat` accounts it. The command's processes
    /// go into it directly, with no leaf beneath it: it is below the root of
    /// the sandbox's cgroup namespace already. A process can still leave it for
    /// the leaf, through a cgroup filesystem it mounts, as one can leave a
    /// process group, and stays the sandbox's then.
    ///
    /// The sandbox's leaf cannot be removed while one of these is beneath it,
    /// so each is removed by its own command's handles, which share it as a
    /// sandbox's share its own, and holds the sandbox's until then; `tied` is
    /// the further command's tie to them.
    ///
    /// # Errors
    ///
    /// [`Error::Cgroup`] where a step fails: the sandbox's cgroup exists and
    /// is the caller's, so nothing here is a refusal of the parent's.
    pub(crate) fn beneath(self: &Arc<Cgroup>, tied: bool) -> Result<Cgroup, Error> {
        let leaf_path = self
            .parent_path
            .join(OsStr::from_bytes(self.name.as_bytes()))
            .join(LEAF);
        let leaf = open_child_dir(&self.dir, LEAF, OFlags::RDONLY)
            .and_then(kept)
            .map_err(host_failure(
                "opening the sandbox's leaf cgroup",
                &leaf_path,
            ))?;
        let name = unique_name("exec");
        let made = make_child(
            &leaf,
            &leaf_path,
            OsStr::from_bytes(name.as_bytes()),
            host_failure("creating a further command's cgroup beneath", &leaf_path),
            "opening a further command's cgroup",
            |dir, path| {
                let procs =
                    open_write(dir, "cgroup.procs")
                        .and_then(kept)
                        .map_err(host_failure(
                            "opening a further command's cgroup.procs",
                            path,
                        ))?;
                let kill = open_kill(dir).map_err(host_failure(
                    "opening a further command's cgroup.kill",
                    path,
                ))?;
                Ok((procs, kill))
            },
        )?;
        let sandbox = Some(Arc::clone(self));
        Ok(Cgroup::made(leaf, leaf_path, name, made, tied, sandbox))
    }

    /// The handle on a cgroup [`make_child`] has just made as `name` beneath
    /// `parent`: its directory, with the `cgroup.procs` its processes join
    /// through and its `cgroup.kill`. `sandbox` is the sandbox's cgroup for a
    /// further command's, and `None` for a sandbox's own, which is the one with
    /// a [`LEAF`].
    fn made(
        parent: OwnedFd,
        parent_path: PathBuf,
        name: CString,
        (dir, (procs, kill)): (OwnedFd, (OwnedFd, Option<OwnedFd>)),
        tied: bool,
        sandbox: Option<Arc<Cgroup>>,
    ) -> Cgroup {
        Cgroup {
            parent,
            parent_path,
            name,
            dir,
            leaf: sandbox.is_none(),
            procs,
            kill,
            killed: AtomicBool::new(false),
            tied,
            removed: AtomicBool::new(false),
            paused: Mutex::default(),
            sandbox,
            left: Mutex::default(),
        }
    }

    /// The `cgroup.procs` the launch's processes join through: the leaf's,
    /// which the launch stage writes `0` to, moving itself in, or a further
    /// command's own, which its command writes `0` to.
    pub(crate) fn procs(&self) -> BorrowedFd<'_> {
        self.procs.as_fd()
    }

    /// Ends every process of the tree through `cgroup.kill`, where the kernel
    /// has one, and nothing without it.
    ///
    /// Without it a paused tree is resumed. Where the launch stage supervises
    /// the command from outside, it is paused too, and has yet to report how
    /// the command its caller killed ended.
    ///
    /// A cgroup already removed has nothing left in it to end. The kernel
    /// answers a write to its `cgroup.kill` with `ENODEV`, or with `ENOENT`
    /// while the removal is under way, and neither is a failure here.
    pub(crate) fn kill(&self) -> Result<(), Errno> {
        let Some(kill) = &self.kill else {
            return self.resume();
        };
        match rustix::io::write(kill, b"1") {
            Ok(_) => {
                self.killed.store(true, Ordering::SeqCst);
                Ok(())
            }
            Err(Errno::NODEV | Errno::NOENT) => Ok(()),
            Err(errno) => Err(errno),
        }
    }

    /// Stops every process of the tree through `cgroup.freeze` (Linux 5.2), and
    /// returns once each has stopped. A tree already paused stays so.
    ///
    /// The file is the limits' cgroup's, above the leaf, so nothing in the
    /// sandbox can lift the pause. A cgroup already removed has nothing left in
    /// it to stop.
    ///
    /// # Errors
    ///
    /// The errno a step met, `ENOENT` where the kernel has no `cgroup.freeze`,
    /// and `ETIMEDOUT` where a process had not stopped within
    /// [`PAUSING_BOUND`]. The tree runs on after either, but where the write
    /// that undoes the pause fails: the errno is then that write's, and the
    /// tree is paused until a [`resume`](Self::resume).
    pub(crate) fn pause(&self) -> Result<(), Errno> {
        let mut paused = self.paused();
        if *paused || !self.freeze(true)? {
            return Ok(());
        }
        *paused = true;
        let stopped = self.await_event("frozen", 1, Instant::now().checked_add(PAUSING_BOUND));
        if stopped == Ok(true) {
            return Ok(());
        }
        self.freeze(false)?;
        *paused = false;
        Err(stopped.err().unwrap_or(Errno::TIMEDOUT))
    }

    /// Lets the tree a [`pause`](Self::pause) stopped run on, and does nothing
    /// to one that is not paused.
    pub(crate) fn resume(&self) -> Result<(), Errno> {
        let mut paused = self.paused();
        if *paused {
            self.freeze(false)?;
            *paused = false;
        }
        Ok(())
    }

    /// Whether the tree is paused, once any pause or resume under way is done.
    pub(crate) fn is_paused(&self) -> bool {
        *self.paused()
    }

    /// The pause's state. A thread that panicked holding it left it whole.
    fn paused(&self) -> MutexGuard<'_, bool> {
        self.paused
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Writes `cgroup.freeze`, and answers whether there was a cgroup to write
    /// it for: a removed one refuses the open or the write as
    /// [`kill`](Self::kill) says.
    fn freeze(&self, frozen: bool) -> Result<bool, Errno> {
        let state: &[u8] = if frozen { b"1" } else { b"0" };
        match write_file(&self.dir, "cgroup.freeze", state) {
            Ok(()) => Ok(true),
            // A kernel without the file still has the cgroup's others.
            Err(Errno::NOENT)
                if rustix::fs::accessat(
                    &self.dir,
                    "cgroup.events",
                    rustix::fs::Access::EXISTS,
                    AtFlags::empty(),
                )
                .is_ok() =>
            {
                Err(Errno::NOENT)
            }
            Err(Errno::NODEV | Errno::NOENT) => Ok(false),
            Err(errno) => Err(errno),
        }
    }

    /// Ends whatever a launch that failed left in its cgroup, so that the drop
    /// waits for it to be gone and removes the cgroup.
    ///
    /// A failed launch has ended its processes, but not every one need have
    /// exited yet: where the supervisor's pidfd never arrived, the init is
    /// asked to end and its exit cannot be awaited.
    pub(crate) fn abandon(cgroup: Option<&Cgroup>) {
        if let Some(cgroup) = cgroup {
            let _ = cgroup.kill();
        }
    }

    /// Removes the cgroup if nothing is left in it. One that still holds a
    /// process stays, for the drop to remove.
    pub(crate) fn remove_if_empty(&self) {
        if self.remove() {
            self.removed.store(true, Ordering::SeqCst);
        }
    }

    /// Removes the leaf, where the cgroup has one, and then the cgroup, and
    /// says whether the cgroup went.
    ///
    /// The kernel removes neither while it holds a process, nor the cgroup
    /// while the leaf is still there. A cgroup the sandbox created beneath the
    /// leaf keeps both, and one a further command created beneath its own
    /// keeps that, whatever its name. A further command's that was
    /// [left](Self::left) goes first, where nothing is in it any more.
    fn remove(&self) -> bool {
        if self.leaf {
            let mut left = self.left();
            if !left.is_empty()
                && let Ok(leaf) = open_child_dir(&self.dir, LEAF, OFlags::RDONLY)
            {
                left.retain(|name| {
                    !matches!(
                        rustix::fs::unlinkat(&leaf, name.as_c_str(), AtFlags::REMOVEDIR),
                        Ok(()) | Err(Errno::NOENT)
                    )
                });
            }
            let _ = rustix::fs::unlinkat(&self.dir, LEAF, AtFlags::REMOVEDIR);
        }
        rustix::fs::unlinkat(&self.parent, self.name.as_c_str(), AtFlags::REMOVEDIR).is_ok()
    }

    /// The further commands' cgroups left beneath the leaf. A thread that
    /// panicked holding them left them whole.
    fn left(&self) -> MutexGuard<'_, Vec<CString>> {
        self.left
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Waits until the `key` line of `cgroup.events` reads `value`, or `deadline`
    /// passes; `None` is no deadline. Answers whether it came to read so, as it
    /// does for a cgroup removed meanwhile, which has nothing left to wait for.
    ///
    /// `cgroup.events` reports whether the tree holds a process on its
    /// `populated` line, and whether every one of them is stopped on its
    /// `frozen` line. A change to the file raises `POLLPRI` and `POLLERR` on a descriptor of
    /// it until the descriptor reads the file again. `POLLIN` it raises
    /// whatever the state, so only `POLLPRI` is asked for, and each read comes
    /// before the poll it rearms. A cgroup removed meanwhile raises both at
    /// once and refuses the read, which ends the wait.
    fn await_event(&self, key: &str, value: u64, deadline: Option<Instant>) -> Result<bool, Errno> {
        let removed = |errno| match errno {
            Errno::NODEV | Errno::NOENT => Ok(true),
            errno => Err(errno),
        };
        let events = match rustix::fs::openat(
            &self.dir,
            "cgroup.events",
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        ) {
            Ok(events) => events,
            Err(errno) => return removed(errno),
        };
        // `populated 0` and `frozen 0`, one line each.
        let mut text = [0; 64];
        loop {
            let len = match retry_on_intr!(rustix::io::pread(&events, &mut text, 0)) {
                Ok(len) => len,
                Err(errno) => return removed(errno),
            };
            let read = std::str::from_utf8(&text[..len])
                .ok()
                .and_then(|text| keyed(text, key));
            if read == Some(value) {
                return Ok(true);
            }
            let timeout = deadline.map(crate::poll::until);
            let mut ready = [PollFd::new(&events, PollFlags::PRI)];
            match rustix::event::poll(&mut ready, timeout.as_ref()) {
                // The deadline passed.
                Ok(0) => return Ok(false),
                Ok(_) | Err(Errno::INTR) => {}
                Err(errno) => return Err(errno),
            }
        }
    }

    /// What the tree used, as far as the cgroup's files report it.
    pub(crate) fn usage(&self) -> CgroupUsage {
        let cpu = read_text(&self.dir, "cpu.stat").unwrap_or_default();
        let micros = |key: &str| keyed(&cpu, key).map(Duration::from_micros);
        let events = read_text(&self.dir, "memory.events").unwrap_or_default();
        let pids_events = read_text(&self.dir, "pids.events").unwrap_or_default();
        CgroupUsage {
            user_time: micros("user_usec"),
            system_time: micros("system_usec"),
            peak_memory_bytes: read_number(&self.dir, "memory.peak"),
            peak_processes: read_number(&self.dir, "pids.peak"),
            oom_kills: keyed(&events, "oom_kill"),
            refused_processes: keyed(&pids_events, "max"),
        }
    }
}

impl fmt::Debug for Cgroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cgroup")
            .field("parent", &self.parent_path)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl Drop for Cgroup {
    /// Removes the leaf and the cgroup, which the kernel allows once no process
    /// is left in them, waiting up to [`EMPTYING_BOUND`] for a tree a kill
    /// ended to empty. One that still holds processes, as a sandbox without a
    /// PID namespace can leave behind, stays beneath the parent, unless the
    /// launch tied the sandbox to its handles: this drop is then the last of
    /// them going, which ends the sandbox, and it ends the tree with it.
    ///
    /// A paused tree this leaves behind is resumed, since nothing else could.
    ///
    /// The supervisor's own teardown on that hangup is asynchronous, and
    /// without a PID namespace it ends only the command, so the drop does not
    /// rely on it.
    ///
    /// A further command's that stays is the sandbox's to remove, which this
    /// releases next.
    fn drop(&mut self) {
        if *self.removed.get_mut() {
            return;
        }
        if self.tied {
            let _ = self.kill();
        }
        if *self.killed.get_mut() {
            // Whatever keeps the wait from its end, the removal below asks again.
            let _ = self.await_event("populated", 0, Instant::now().checked_add(EMPTYING_BOUND));
        } else {
            // No handle is left to resume what a pause stopped.
            let _ = self.resume();
        }
        if !self.remove()
            && let Some(sandbox) = &self.sandbox
        {
            sandbox.left().push(std::mem::take(&mut self.name));
        }
    }
}

/// What a sandbox's whole process tree used, read from its cgroup.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct CgroupUsage {
    pub(crate) user_time: Option<Duration>,
    pub(crate) system_time: Option<Duration>,
    pub(crate) peak_memory_bytes: Option<u64>,
    pub(crate) peak_processes: Option<u64>,
    pub(crate) oom_kills: Option<u64>,
    pub(crate) refused_processes: Option<u64>,
}

/// Opens the plan's parent and readies it to hold the sandbox's cgroup: checks
/// that it is a cgroup v2 directory offering every controller the limits need,
/// and that it can hand them to a child, then enables them, and enables the
/// accounting a limit does not need where it can.
fn prepare_parent(plan: &CgroupPlan) -> Result<OwnedFd, Error> {
    let parent = rustix::fs::open(
        &plan.parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .and_then(kept)
    .map_err(step_failure(
        &plan.parent,
        Step::OpenParent,
        "opening the cgroup parent",
        &plan.parent,
    ))?;
    let magic = rustix::fs::fstatfs(&parent)
        .map_err(host_failure(
            "reading the cgroup parent's filesystem",
            &plan.parent,
        ))?
        .f_type;
    if magic != CGROUP2_SUPER_MAGIC {
        return Err(refused(&plan.parent, CgroupRefusal::NotCgroup2));
    }

    let offered = read_words(&parent, "cgroup.controllers").map_err(host_failure(
        "reading the parent's cgroup.controllers",
        &plan.parent,
    ))?;
    let mut needed: Vec<&'static str> = Vec::new();
    for write in &plan.writes {
        if !offered.iter().any(|offer| offer == write.controller) {
            return Err(refused(
                &plan.parent,
                CgroupRefusal::ControllerUnavailable {
                    controller: write.controller,
                },
            ));
        }
        if !needed.contains(&write.controller) {
            needed.push(write.controller);
        }
    }
    let enabled = read_words(&parent, "cgroup.subtree_control").map_err(host_failure(
        "reading the parent's cgroup.subtree_control",
        &plan.parent,
    ))?;
    // A parent with processes of its own cannot hand a controller to a
    // child: the kernel refuses enabling a domain controller there, and
    // refuses moving a process into a child once any controller is
    // enabled. Asked before anything is created, so the refusal names the
    // cause rather than the join it would otherwise surface at.
    let holds_processes = !read_text(&parent, "cgroup.procs")
        .map_err(host_failure(
            "reading the parent's cgroup.procs",
            &plan.parent,
        ))?
        .trim()
        .is_empty();
    if holds_processes && !(needed.is_empty() && enabled.is_empty()) {
        return Err(refused(&plan.parent, CgroupRefusal::ParentHoldsProcesses));
    }
    for controller in needed.iter().copied() {
        if enabled.iter().any(|on| on == controller) {
            continue;
        }
        enable(&parent, controller).map_err(step_failure(
            &plan.parent,
            Step::Enable,
            "enabling a controller in the parent's cgroup.subtree_control",
            &plan.parent,
        ))?;
    }
    // Accounting a limit does not need is enabled where it can be and left
    // out where it cannot: what is not enabled is reported as unknown.
    for controller in ACCOUNTED {
        if !holds_processes
            && !needed.contains(&controller)
            && offered.iter().any(|offer| offer == controller)
            && !enabled.iter().any(|on| on == controller)
        {
            let _ = enable(&parent, controller);
        }
    }
    Ok(parent)
}

/// Writes the plan's limits and the [`HIERARCHY_BOUNDS`] to the sandbox's
/// cgroup, `dir` at `path`.
fn write_limits(plan: &CgroupPlan, dir: &OwnedFd, path: &Path) -> Result<(), Error> {
    for write in &plan.writes {
        let limit = path.join(write.file);
        let file = open_write(dir, write.file).map_err(|errno| match errno {
            Errno::NOENT => refused(
                &plan.parent,
                CgroupRefusal::LimitUnsupported { file: write.file },
            ),
            errno => step_failure(
                &plan.parent,
                Step::OpenFile,
                "opening a limit of the sandbox's cgroup",
                &limit,
            )(errno),
        })?;
        rustix::io::write(&file, write.value.as_bytes())
            .map(drop)
            .map_err(host_failure(
                "writing a limit to the sandbox's cgroup",
                &limit,
            ))?;
    }
    // The cgroup core's own files, which every cgroup has, so nothing
    // here is a refusal of the parent's.
    for (file, value) in HIERARCHY_BOUNDS {
        let bound = path.join(file);
        let opened = open_write(dir, file).map_err(host_failure(
            "opening a bound of the sandbox's cgroup",
            &bound,
        ))?;
        rustix::io::write(&opened, value.as_bytes())
            .map(drop)
            .map_err(host_failure(
                "writing a bound to the sandbox's cgroup",
                &bound,
            ))?;
    }
    Ok(())
}

/// Finishes the sandbox's cgroup, `dir` at `path`, once [`make_child`] has made
/// it: writes the limits, and makes the [`LEAF`] beneath it. Returns the
/// leaf's `cgroup.procs`, which the launch stage joins through, and the
/// cgroup's `cgroup.kill`.
fn finish_sandbox_cgroup(
    plan: &CgroupPlan,
    dir: &OwnedFd,
    path: &Path,
) -> Result<(OwnedFd, Option<OwnedFd>), Error> {
    write_limits(plan, dir, path)?;
    // The leaf enables no controller for children of its own, so what
    // runs in it, or beneath it, is charged to this cgroup and held to
    // its limits.
    let leaf_path = path.join(LEAF);
    let (_leaf, opened) = make_child(
        dir,
        path,
        OsStr::new(LEAF),
        step_failure(
            &plan.parent,
            Step::Create,
            "creating the sandbox's leaf cgroup",
            &leaf_path,
        ),
        "opening the sandbox's leaf cgroup",
        |leaf, leaf_path| {
            let procs = open_write(leaf, "cgroup.procs")
                .and_then(kept)
                .map_err(step_failure(
                    &plan.parent,
                    Step::OpenFile,
                    "opening the leaf cgroup's cgroup.procs",
                    leaf_path,
                ))?;
            let kill = open_kill(dir).map_err(step_failure(
                &plan.parent,
                Step::OpenFile,
                "opening the sandbox's cgroup.kill",
                path,
            ))?;
            Ok((procs, kill))
        },
    )?;
    Ok(opened)
}

/// Makes the cgroup `name` beneath `parent` and opens it, then has `build`
/// finish it, given its directory and its path; where the open or `build`
/// fails, removes the cgroup again and returns the failure.
///
/// Every cgroup a launch makes is made so: the sandbox's own, the [`LEAF`]
/// beneath it, and a further command's beneath that. The kernel removes no
/// cgroup with another beneath it, so a `build` that makes one removes it
/// first where it fails, as one made through this function is.
///
/// `parent_path` names `parent`, and the cgroup's path is composed from it. The
/// `mkdir` is named by `create_failed`, since only a cgroup of the sandbox's
/// own can be refused by its parent, and the open by `open_op`.
fn make_child<T>(
    parent: &OwnedFd,
    parent_path: &Path,
    name: &OsStr,
    create_failed: impl FnOnce(Errno) -> Error,
    open_op: &'static str,
    build: impl FnOnce(&OwnedFd, &Path) -> Result<T, Error>,
) -> Result<(OwnedFd, T), Error> {
    rustix::fs::mkdirat(parent, name, Mode::from_raw_mode(0o755)).map_err(create_failed)?;
    let path = parent_path.join(name);
    // From here on a failure removes what was created.
    let made = rustix::fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .and_then(kept)
    .map_err(host_failure(open_op, &path))
    .and_then(|dir| build(&dir, &path).map(|built| (dir, built)));
    if made.is_err() {
        let _ = rustix::fs::unlinkat(parent, name, AtFlags::REMOVEDIR);
    }
    made
}

/// A name for a cgroup beneath a parent others make cgroups in too:
/// `<prefix>-<unique>`.
fn unique_name(prefix: &str) -> CString {
    CString::new(format!("{prefix}-{}", crate::host::unique_hex()))
        .expect("a hex name holds no NUL")
}

/// Opens a cgroup's `cgroup.kill` to write: `None` on a kernel before Linux
/// 5.14, which has none, and where the tree is then ended only as far as the
/// supervisor's death reaches. Any other failure to open it is one of the
/// host's, returned rather than read as that kernel.
fn open_kill(dir: &OwnedFd) -> Result<Option<OwnedFd>, Errno> {
    match open_write(dir, "cgroup.kill").and_then(kept) {
        Ok(kill) => Ok(Some(kill)),
        Err(Errno::NOENT) => Ok(None),
        Err(errno) => Err(errno),
    }
}

/// `fd`, moved off the standard streams' numbers, as every descriptor a cgroup
/// keeps is; see [`Cgroup`].
fn kept(mut fd: OwnedFd) -> Result<OwnedFd, Errno> {
    crate::mechanism::above_stdio(&mut fd).map(|()| fd)
}

/// Writes `+controller` to `parent`'s `cgroup.subtree_control`.
fn enable(parent: &OwnedFd, controller: &str) -> Result<(), Errno> {
    write_file(
        parent,
        "cgroup.subtree_control",
        format!("+{controller}").as_bytes(),
    )
}

/// Writes `value` to a file of a cgroup's interface, for a caller to
/// which a refused open and a refused write are one failure.
fn write_file(dir: &OwnedFd, file: &str, value: &[u8]) -> Result<(), Errno> {
    let file = open_write(dir, file)?;
    rustix::io::write(&file, value).map(drop)
}

/// Opens a file of a cgroup's interface for writing.
fn open_write(dir: &OwnedFd, file: &str) -> Result<OwnedFd, Errno> {
    rustix::fs::openat(
        dir,
        file,
        OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
}

/// Reads a file of a cgroup's interface whole.
///
/// The files are the kernel's, and are read whole as a kernel file is:
/// `cpu.stat`, `memory.events` and `pids.events` are a few hundred bytes, and
/// `cgroup.procs`, which grows with what runs in the cgroup, is asked only
/// whether it is empty.
fn read_text(dir: &OwnedFd, file: &str) -> Result<String, Errno> {
    use std::io::Read;

    let fd = rustix::fs::openat(
        dir,
        file,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )?;
    let mut text = String::new();
    std::fs::File::from(fd)
        .read_to_string(&mut text)
        .map_err(|err| Errno::from_io_error(&err).unwrap_or(Errno::IO))?;
    Ok(text)
}

/// The space-separated words of a file of a cgroup's interface.
fn read_words(dir: &OwnedFd, file: &str) -> Result<Vec<String>, Errno> {
    Ok(read_text(dir, file)?
        .split_whitespace()
        .map(str::to_string)
        .collect())
}

/// A file of a cgroup's interface holding one number, or `None` where the
/// kernel offers no such file or it holds none.
fn read_number(dir: &OwnedFd, file: &str) -> Option<u64> {
    crate::number::digits(read_text(dir, file).ok()?.trim())
}

/// The value of `key` in a flat-keyed file such as `cpu.stat`, one
/// `key value` pair a line.
fn keyed(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let (name, value) = line.split_once(' ')?;
        (name == key).then(|| crate::number::digits(value.trim()))?
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_limit_parses_from_its_name_and_value() {
        let parsed = |text: &str| text.parse::<CgroupLimit>();
        assert_eq!(
            parsed("memory-max=1048576"),
            Ok(CgroupLimit::MemoryMax(1 << 20))
        );
        assert_eq!(parsed(" pids-max = 64 "), Ok(CgroupLimit::PidsMax(64)));
        assert_eq!(
            parsed("cpu-max=50000:200000"),
            Ok(CgroupLimit::cpu_max(50_000, 200_000))
        );
        assert_eq!(
            parsed("cpu-max=50000"),
            Ok(CgroupLimit::cpu_max(50_000, 100_000)),
            "the kernel's own default period",
        );
        assert_eq!(parsed("cpu-weight=200"), Ok(CgroupLimit::CpuWeight(200)));
        for (text, says) in [
            ("pids-max", "NAME=VALUE"),
            ("memory-maximum=1", "names no cgroup limit"),
            ("pids-max=many", "not a value"),
            ("cpu-max=1:", "not a value"),
            ("cpu-weight=70000", "not a value"),
            ("pids-max=+64", "not a value"),
            ("cpu-max=+50000", "not a value"),
            ("cpu-max=50000:+100000", "not a value"),
            ("cpu-weight=+200", "not a value"),
        ] {
            let error = parsed(text).expect_err(text);
            assert_eq!(error.text(), text);
            assert!(error.to_string().contains(says), "{text}: {error}");
        }
    }

    /// Every name the parse takes is the key a profile's `[cgroup]` table
    /// spells the same limit with, which the table's field names decide.
    #[cfg(feature = "serde")]
    #[test]
    fn a_limits_name_is_its_profile_key() {
        for limit in [
            "memory-max=1048576",
            "memory-swap-max=0",
            "pids-max=64",
            "cpu-weight=200",
        ] {
            let (name, value) = limit.split_once('=').expect("a name and a value");
            let table: CgroupSettings =
                toml::from_str(&format!("{name} = {value}\n")).expect("the table reads");
            assert_eq!(table.limits(), [limit.parse::<CgroupLimit>().expect(limit)]);
        }
        let table: CgroupSettings =
            toml::from_str("cpu-max = { quota = 50000, period = 100000 }\n")
                .expect("the table reads");
        assert_eq!(
            table.limits(),
            ["cpu-max=50000:100000".parse().expect("cpu-max")]
        );
    }

    #[test]
    fn a_flat_keyed_file_is_read_by_its_key() {
        let stat = "usage_usec 1500\nuser_usec 1000\nsystem_usec 500\nnr_periods 0\n";
        assert_eq!(keyed(stat, "user_usec"), Some(1000));
        assert_eq!(keyed(stat, "system_usec"), Some(500));
        assert_eq!(keyed(stat, "usage"), None, "a key is matched whole");
        assert_eq!(keyed("oom 0\noom_kill 2\n", "oom_kill"), Some(2));
    }

    #[test]
    fn each_limit_is_written_to_its_file_in_its_units() {
        let write = |limit| LimitWrite::of(limit).expect("a limit the kernel takes");
        let cpu = write(CgroupLimit::cpu_max(50_000, 100_000));
        assert_eq!(
            (cpu.controller, cpu.file, cpu.value.as_str()),
            ("cpu", "cpu.max", "50000 100000")
        );
        let memory = write(CgroupLimit::MemoryMax(1 << 20));
        assert_eq!(
            (memory.file, memory.value.as_str()),
            ("memory.max", "1048576")
        );
        assert_eq!(write(CgroupLimit::PidsMax(64)).controller, "pids");
        assert_eq!(write(CgroupLimit::CpuWeight(100)).file, "cpu.weight");
    }

    #[test]
    fn a_value_the_kernel_refuses_is_refused_at_build() {
        for limit in [
            CgroupLimit::cpu_max(50_000, 999),
            CgroupLimit::cpu_max(50_000, 1_000_001),
            CgroupLimit::cpu_max(999, 100_000),
            CgroupLimit::cpu_max(CPU_QUOTA_LIMIT + 1, 100_000),
            // The kernel reads this quota as `max`, which is no limit.
            CgroupLimit::cpu_max(u64::MAX, 100_000),
            CgroupLimit::PidsMax(PIDS_MAX_LIMIT + 1),
            CgroupLimit::PidsMax(u64::MAX),
            CgroupLimit::CpuWeight(0),
            CgroupLimit::CpuWeight(10_001),
        ] {
            assert!(
                matches!(
                    LimitWrite::of(limit),
                    Err(crate::ConfigError::CgroupLimitInvalid { .. })
                ),
                "{limit:?}",
            );
        }
        // The bounds themselves are values the kernel takes.
        for limit in [
            CgroupLimit::cpu_max(CPU_QUOTA_LIMIT, 100_000),
            CgroupLimit::PidsMax(PIDS_MAX_LIMIT),
            CgroupLimit::PidsMax(0),
        ] {
            assert!(LimitWrite::of(limit).is_ok(), "{limit:?}");
        }
    }

    #[test]
    fn a_limit_is_held_to_what_the_kernel_takes_with_or_without_a_parent() {
        let mut settings = CgroupSettings::default();
        settings.set(CgroupLimit::PidsMax(u64::MAX));
        for required in [true, false] {
            settings.required = Some(required);
            assert!(settings.plan().is_err(), "required {required}");
        }
    }

    #[test]
    fn an_errno_reads_as_the_refusal_its_step_stands_for() {
        let cases = [
            (Step::OpenParent, Errno::NOENT, Some(CgroupRefusal::Missing)),
            (
                Step::OpenParent,
                Errno::NOTDIR,
                Some(CgroupRefusal::Missing),
            ),
            (Step::Create, Errno::ROFS, Some(CgroupRefusal::ReadOnly)),
            (Step::Enable, Errno::ROFS, Some(CgroupRefusal::ReadOnly)),
            (
                Step::Create,
                Errno::ACCESS,
                Some(CgroupRefusal::NotDelegated),
            ),
            (Step::Enable, Errno::PERM, Some(CgroupRefusal::NotDelegated)),
            (
                Step::Enable,
                Errno::BUSY,
                Some(CgroupRefusal::ParentHoldsProcesses),
            ),
            (
                Step::Join,
                Errno::OPNOTSUPP,
                Some(CgroupRefusal::ParentHoldsProcesses),
            ),
            (
                Step::Join,
                Errno::ACCESS,
                Some(CgroupRefusal::CallerOutside),
            ),
            (Step::Join, Errno::NOENT, Some(CgroupRefusal::CallerOutside)),
            // A failure no refusal names stays the host's.
            (Step::Create, Errno::NOSPC, None),
            (Step::OpenFile, Errno::MFILE, None),
            (Step::Join, Errno::NOMEM, None),
        ];
        for (step, errno, expected) in cases {
            assert_eq!(refusal(step, errno), expected, "{step:?} {errno:?}");
        }
        assert_eq!(
            join_refusal(Errno::ACCESS),
            Some(CgroupRefusal::CallerOutside)
        );
    }

    #[test]
    fn each_reach_reads_as_one_clause_of_the_refusal() {
        for reach in [
            CgroupReach::WritesUngoverned,
            CgroupReach::WriteGranted {
                grant: PathBuf::from("/"),
                mount: PathBuf::from("/sys/fs/cgroup"),
            },
            CgroupReach::MountTableUnread,
            CgroupReach::Clone3Allowed,
            CgroupReach::PathnameSocketsUnrestricted,
            CgroupReach::UnixSocketsGranted {
                grant: PathBuf::from("/run/user/1000"),
            },
            CgroupReach::AbstractSocketsUnscoped,
        ] {
            let refusal = crate::ConfigError::RestrictionCgroupReachable {
                reach: reach.clone(),
            }
            .to_string();
            assert!(
                !refusal.contains("  ") && refusal.ends_with(&reach.to_string()),
                "{refusal}"
            );
        }
    }

    #[test]
    fn a_limit_needs_an_absolute_parent() {
        let mut settings = CgroupSettings::default();
        assert!(settings.plan().expect("nothing set").is_none());
        settings.set(CgroupLimit::PidsMax(8));
        assert!(settings.plan().is_err(), "a limit without a parent");
        for parent in ["relative", "/sys/fs/cgroup/../delegated"] {
            settings.parent = Some(PathBuf::from(parent));
            assert!(settings.plan().is_err(), "{parent}");
        }
        settings.parent = Some(PathBuf::from("/sys/fs/cgroup/delegated"));
        let plan = settings.plan().expect("a valid plan").expect("a cgroup");
        assert_eq!(plan.writes.len(), 1);
        assert_eq!(plan.limits, [CgroupLimit::PidsMax(8)]);
        assert!(settings.unapplied().is_empty(), "a parent applies them");
    }

    #[test]
    fn limits_not_required_and_without_a_parent_are_named_rather_than_refused() {
        let mut settings = CgroupSettings::default();
        settings.set(CgroupLimit::PidsMax(8));
        settings.required = Some(false);
        assert!(settings.plan().expect("not refused").is_none());
        assert_eq!(settings.unapplied(), [CgroupLimit::PidsMax(8)]);
        settings.required = Some(true);
        assert!(settings.plan().is_err(), "required is the default's answer");
        assert!(settings.unapplied().is_empty());
    }
}
