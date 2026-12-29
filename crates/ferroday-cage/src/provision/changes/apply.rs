//! Writing a change set into a tree.
//!
//! An apply checks every change it is given before it writes anything,
//! stages what it writes in a directory of its own at the target's top, and
//! only then gives each entry its name. See [`Apply`].

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString, OsStr};
use std::fmt;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use rustix::fs::{self, AtFlags, FileType, Mode, OFlags, Stat, StatxFlags};
use rustix::io::Errno;

use super::super::containment;
use super::super::data::copy_data;
use super::super::status::EntryId;
use super::super::walk::read_names;
use super::super::xattr::{self, Holder};
use super::super::{Delegate, ProvisionError};
use super::entry::{Cursor, carries, climb, drop_inherited_lists, open_dir, resolve, split};
use super::git;
use super::protect::{self, Protected, ProtectedSet};
use super::{Change, ChangeKind, ChangeSet, EntryKind, UpperEntry, file_type};
use crate::mechanism::delete_tree;

/// Whether a change of `kind` takes away what the target holds at its path.
pub(super) fn removes(kind: ChangeKind) -> bool {
    matches!(kind, ChangeKind::Removed | ChangeKind::Replaced)
}

/// Whether a symbolic link at `path`, from the target's top, whose target is
/// `target`, leads out of the target, as [Links that lead
/// out](Apply#links-that-lead-out) states: `target` is absolute, climbs above
/// the top from the directory `path` lies in, or climbs after a name.
///
/// Read from the text alone, so the answer does not depend on what the target
/// holds when it is asked. Every `..` before the first name climbs from a
/// directory the apply reaches without following a link, and a link it holds
/// along the way, the target's own or one this apply writes, is judged where
/// it lies. The target is split here rather than by `path::tree_components`,
/// which refuses the `..` this counts.
fn leads_out(path: &Path, target: &[u8]) -> bool {
    if target.first() == Some(&b'/') {
        return true;
    }
    let mut depth = path.components().count().saturating_sub(1);
    let mut named = false;
    for component in target.split(|byte| *byte == b'/') {
        match component {
            b"" | b"." => {}
            b".." if named => return true,
            b".." => match depth.checked_sub(1) {
                Some(above) => depth = above,
                None => return true,
            },
            _ => named = true,
        }
    }
    false
}

/// Writes chosen changes of a [`ChangeSet`] into a target directory, usually
/// the lower the run started from.
///
/// Made with [`ChangeSet::apply`], configured, then [`run`](Self::run).
///
/// ```no_run
/// use ferroday_cage::Overlay;
/// use ferroday_cage::provision::{ChangeSet, Remove};
///
/// # fn main() -> Result<(), ferroday_cage::provision::ProvisionError> {
/// let tree = "/home/user/project";
/// let overlay = Overlay::new()
///     .lower(tree)
///     .upper("/home/user/.cache/runs/1/upper");
/// let changes = ChangeSet::read(&overlay)?;
/// changes
///     .apply(tree)
///     .filter(|change| !change.path().starts_with("target"))
///     .run()?;
/// Remove::overlay_upper("/home/user/.cache/runs/1/upper").run()?;
/// # Ok(())
/// # }
/// ```
///
/// # What is refused
///
/// Every chosen change is checked before anything is written, and one that is
/// refused refuses the whole apply with [`ProvisionError::ApplyRefused`],
/// which names each refused path and why ([`ApplyRefusal`]). The caller's
/// [`filter`](Self::filter) leaves a refused path out on the next call, and
/// [`check`](Self::check) lists the refusals without writing anything. A change
/// is refused where:
///
/// - it touches a [protected path](Protected), by default
///   [`Protected::defaults`], or the place the target's own symbolic links
///   lead one to. A run writes through a link, so with the target's `.bashrc`
///   a link to `dotfiles/bashrc`, an append to `.bashrc` is a change at
///   `dotfiles/bashrc`, and that is protected with `.bashrc`. Each protected
///   path is resolved through the target's links, and the place it leads to is
///   protected with each link on the way; so is what each link inside a
///   protected directory leads to. A protected name is looked up in the
///   target's top and in each directory on a change's path, where git's
///   repositories are read too, and what an entry of it found there leads to
///   is protected;
/// - the target changed it after the run began: an entry at a path the change
///   modifies, removes or replaces whose change time is not before the
///   reference time (below), anything beneath a directory the change removes
///   included. An added path the target now holds is refused, and so is a
///   modified, removed or replaced one the target no longer holds as the
///   lowers did;
/// - the directory it lies in is neither in the target nor added by a chosen
///   change, or a component of its path is a symbolic link in the target;
/// - it lies on another filesystem than the target's top, where the apply
///   stages what it writes, or across a mount from it, a bind mount of the same
///   filesystem included: the entry itself, or anything beneath a directory the
///   change removes. Before Linux 5.8, which first says which mount an entry is
///   reached through, a mount is told by its directory's device alone;
/// - it removes or replaces a directory the caller may not check and remove
///   whole, which would leave it half removed: the directory it lies in denies
///   the caller write, where no chosen change modifies that one; another user's
///   beneath it does; or one beneath it, the caller's own included, denies the
///   caller the read and search that say what it holds;
/// - the reader could not read it whole ([`Change::is_readable`]);
/// - it writes a symbolic link that leads out of the target, unless
///   [`links_leading_out`](Self::links_leading_out) allows one (below).
///
/// # Links that lead out
///
/// A link the run wrote is the run's, and the next tool that writes through it
/// writes where it leads: a link at `.bashrc` naming `/home/user/.bashrc`, or
/// one naming `../../.ssh/authorized_keys`, takes that write out of the tree.
/// So a link is refused where its target is absolute, or where its target,
/// read from the directory the link lies in, climbs above the target's top
/// with `..`. A `..` that follows a name is refused too, wherever it would
/// lead: the name may itself be a link, which the kernel follows before it
/// climbs, so the text alone does not say where such a target ends. A link
/// the target already holds, which a target may lead through, is the
/// target's own.
///
/// # The reference time
///
/// A run begins after its upper is created, so by default the apply holds the
/// target to the upper's birth time, where its filesystem records one. An
/// upper [`ChangeSet::fork`] made is created after the run whose changes it
/// holds began, and the apply holds the target to the reference the fork
/// recorded on it, the one the change set it was forked from held.
/// [`since`](Self::since) names another, such as when a session began. A
/// change the caller made while the run had the overlay mounted is one the run
/// may not have seen (the kernel does not define what a mounted overlay shows
/// of a lower that changes), so it is refused rather than written over. A
/// margin of ten milliseconds is taken off the reference, for a kernel that
/// stamps a change time from a clock a tick behind: a change made in those
/// milliseconds before the run counts as one made after it.
///
/// # What is written
///
/// A file's content, with a sparse file's holes kept, and a symbolic link as a
/// link, never followed. The permission bits, without the set-user-ID and
/// set-group-ID bits, and without what the caller's umask withholds from the
/// group and from others, except what the target's entry gives them already: a
/// file the run made writable by anyone is not made so in the tree. An entry's
/// access control list says what its group is given, and is carried as it is. A
/// directory's default list is held to the umask the same way, since the kernel
/// gives what is made in the directory that list's permissions in place of the
/// umask's: its entry for others, and its owning group's where it names no one.
/// The extended attributes in the `user.` namespace and the
/// access control lists, without those the host assigns, and no list that a
/// default list in the target would give a new entry. Owners, times and file
/// capabilities are not carried: what is written is the caller's, written now,
/// with the group the kernel gives what is made in its directory, which is the
/// directory's own where it has the set-group-ID bit. A directory keeps that
/// bit where the target's has it, or the kernel gave it one made in a directory
/// that has it; the run's own set-id bits are not carried.
/// A named pipe, a socket or a device is not written, and the report lists it as
/// skipped: what the target holds where the run left one stays as it is.
/// Names that share an inode in the upper are linked in the target where each
/// is applied. A modified file is replaced by a new one, so another name the
/// target gave the old one keeps the old content.
///
/// # How it is written
///
/// Every file and link is first written in full in a staging directory the
/// apply creates at the target's top, under a hidden name, `.apply.`, sixteen
/// hexadecimal digits and `.partial`.
/// A failure while writing removes the staging directory and leaves the
/// target as it was. An apply that is killed leaves the directory behind, and no
/// later one removes it, since nothing says for certain that the apply it
/// belongs to has ended: remove it once no apply to the target is running. Then, deepest first, what the changes remove is removed;
/// then, in path order, each directory is created and each staged entry is
/// renamed to its name; then each directory's mode and attributes are set,
/// deepest first. Each name is checked again just before it is given, as the
/// plan checked it, and a name the plan found free is taken only while it is
/// free. Everything beneath a directory a change removes is checked again just
/// before the directory goes, since the directory's own change time says nothing
/// of an edit further down; one made between that check and the removal still
/// goes with it. Taking a name away moves the change time of the file it
/// named, so a file whose other name this apply removed or replaced is held to
/// being the file the plan found, and, where the apply read its change time
/// just after, to that time. A
/// directory of the caller's that a change modifies, and whose mode denies its
/// owner, is opened to its owner alone until it is given its own, so the changes
/// in it are written whichever of the two modes allows it; one no chosen change
/// modifies keeps its mode, and refuses what goes into it. One a removed
/// directory holds is opened to its owner too, so that the removal empties it.
///
/// A tree cannot be replaced atomically, so a failure in this second step stops
/// it. Each directory written by then is still given its mode and attributes,
/// one not reached is given back the mode it had, the staging directory is
/// removed, and [`ProvisionError::ApplyIncomplete`] reports what was applied.
///
/// The upper is held to what [`ChangeSet::read`] found: an entry written since,
/// by a sandbox still running on it, is refused with
/// [`ProvisionError::SourceChanged`] rather than written unread. The check is
/// of each entry's change time, which the kernel moves for every call that
/// writes a file. It does not move it for a store through a shared memory
/// mapping, and a process that mapped a file before the read can change its
/// bytes after it unseen. So read the changes, review them and apply them once
/// every sandbox on the upper has ended, or with each command that ran in one
/// ended and nothing it started left.
///
/// Every path in the target is resolved by descriptor from its top, beneath it
/// and never through a symbolic link, and afresh for each change. Apply to a tree no sandbox has mounted
/// as a lower: the kernel does not define what a mounted overlay shows of a
/// lower that changes beneath it.
pub struct Apply<'a> {
    changes: &'a ChangeSet,
    target: PathBuf,
    filter: Option<Box<ChangePredicate<'a>>>,
    protected: Vec<Protected>,
    since: Option<SystemTime>,
    links_leading_out: bool,
}

/// What [`Apply::filter`] takes: a predicate over a change, `Send` and `Sync`
/// as an export's filter is, so an apply can be built on one thread and run on
/// another.
type ChangePredicate<'a> = dyn Fn(&Change) -> bool + Send + Sync + 'a;

impl fmt::Debug for Apply<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Destructured whole, so a field added is one this decides about. The
        // change set is left out for its length.
        let Apply {
            changes: _,
            target,
            filter,
            protected,
            since,
            links_leading_out,
        } = self;
        f.debug_struct("Apply")
            .field("target", target)
            .field("filter", &filter.as_ref().map(|_| Delegate("dyn Fn")))
            .field("protected", protected)
            .field("since", since)
            .field("links_leading_out", links_leading_out)
            .finish_non_exhaustive()
    }
}

impl ChangeSet {
    /// An apply of these changes to `target`, a directory, usually the lower
    /// the run started from. See [`Apply`].
    pub fn apply(&self, target: impl AsRef<Path>) -> Apply<'_> {
        Apply {
            changes: self,
            target: target.as_ref().to_path_buf(),
            filter: None,
            protected: Protected::defaults(),
            since: None,
            links_leading_out: false,
        }
    }
}

impl<'a> Apply<'a> {
    /// Applies only the changes `filter` admits.
    pub fn filter(mut self, filter: impl Fn(&Change) -> bool + Send + Sync + 'a) -> Apply<'a> {
        self.filter = Some(Box::new(filter));
        self
    }

    /// Adds `protected` to the paths the apply refuses to change.
    pub fn protect(mut self, protected: Protected) -> Apply<'a> {
        self.protected.push(protected.settled());
        self
    }

    /// Replaces the paths the apply refuses to change, [`Protected::defaults`]
    /// to begin with, with `protected`; an empty set protects nothing.
    pub fn protected(mut self, protected: impl IntoIterator<Item = Protected>) -> Apply<'a> {
        self.protected = protected.into_iter().map(Protected::settled).collect();
        self
    }

    /// Holds the target to `since` rather than to the change set's own
    /// reference: an entry the target changed at or after it is refused.
    ///
    /// The change set's reference is its upper's birth time, or for an upper
    /// [`ChangeSet::fork`] made, the reference of the change set it was forked
    /// from, which the fork records. A session that began before its upper was
    /// created names when it began here.
    pub fn since(mut self, since: SystemTime) -> Apply<'a> {
        self.since = Some(since);
        self
    }

    /// Writes a symbolic link that leads out of the target where `allow`,
    /// rather than refusing it with [`ApplyRefusalReason::LinkLeadsOut`]. See
    /// [Links that lead out](Self#links-that-lead-out).
    ///
    /// For a tree whose links lead out by design, such as a root filesystem's
    /// absolute links. Every such link the run wrote is then written, wherever
    /// it leads, so [`check`](Self::check) the apply without it first.
    pub fn links_leading_out(mut self, allow: bool) -> Apply<'a> {
        self.links_leading_out = allow;
        self
    }

    /// The changes the apply would refuse, each with why, writing nothing.
    /// Empty where [`run`](Self::run) would write every chosen change.
    ///
    /// # Errors
    ///
    /// [`ProvisionError::Io`] where the target cannot be read, and where no
    /// reference time is known: the upper's filesystem records no birth time,
    /// or the change set it was forked from knew none, and none was given with
    /// [`since`](Self::since).
    pub fn check(&self) -> Result<Vec<ApplyRefusal>, ProvisionError> {
        Ok(self.plan()?.refusals)
    }

    /// Writes the chosen changes into the target.
    ///
    /// # Errors
    ///
    /// [`ProvisionError::ApplyRefused`] where a chosen change is refused, with
    /// nothing written; [`ProvisionError::SourceChanged`] where the upper
    /// changed since it was read, and [`ProvisionError::Io`] where staging
    /// failed, with the target as it was; and
    /// [`ProvisionError::ApplyIncomplete`] where giving the staged entries
    /// their names failed part way.
    pub fn run(self) -> Result<ApplyReport, ProvisionError> {
        let plan = self.plan()?;
        if !plan.refusals.is_empty() {
            return Err(ProvisionError::ApplyRefused {
                target: self.target.clone(),
                refusals: plan.refusals,
            });
        }
        let staged = plan.stage(&self.changes.upper)?;
        plan.commit(staged, &self.changes.upper)
    }

    /// The chosen changes, checked against the target.
    fn plan(&self) -> Result<Plan<'_>, ProvisionError> {
        let target = fs::open(
            &self.target,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(ProvisionError::at("applying changes to", &self.target))?;
        let applying =
            |errno: Errno| ProvisionError::io("applying changes to", &self.target, errno.into());
        let top = Seen::at(target.as_fd(), c"").map_err(applying)?;
        let since = self.since.or(self.changes.born).ok_or_else(|| {
            ProvisionError::io(
                "finding when the run began, for",
                &self.changes.upper,
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "the upper's filesystem records no birth time, or the upper is a fork of \
                     one that did not, and no reference time was given with Apply::since",
                ),
            )
        })?;
        let chosen: Vec<&Change> = self
            .changes
            .changes
            .iter()
            .filter(|change| self.filter.as_ref().is_none_or(|filter| filter(change)))
            .collect();
        let mut protected = ProtectedSet::new(self.protected.iter().cloned());
        let git_directories = protected.covers_git();
        protected.extend(
            protect::through_target(target.as_fd(), &self.target, &protected, &chosen).map_err(
                |(path, errno)| ProvisionError::io("reading", self.target.join(path), errno.into()),
            )?,
        );
        let cursor = RefCell::new(Cursor::new(target.as_fd()).map_err(applying)?);
        let mut plan = Plan {
            target_path: &self.target,
            target,
            cursor,
            top,
            fence: fence(since),
            chosen,
            refusals: Vec::new(),
            planned: Vec::new(),
            modes: Vec::new(),
            protected,
            git_directories,
            links_leading_out: self.links_leading_out,
        };
        plan.check()?;
        Ok(plan)
    }
}

/// The margin taken off the reference time, for a kernel that stamps a change
/// time from a clock a tick behind the one a reference is read from.
const CLOCK_MARGIN: Duration = Duration::from_millis(10);

/// The change time, in nanoseconds since the epoch, at or after which an entry
/// counts as changed after the run began.
fn fence(since: SystemTime) -> i128 {
    let since = since
        .checked_sub(CLOCK_MARGIN)
        .unwrap_or(SystemTime::UNIX_EPOCH);
    match since.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(after) => after.as_nanos() as i128,
        Err(before) => -(before.duration().as_nanos() as i128),
    }
}

/// An entry of the target as the check and the commit judge one, with the mount
/// it is reached through.
#[derive(Clone, Copy)]
struct Seen {
    kind: FileType,
    id: EntryId,
    /// Its permission and set-id bits.
    mode: u32,
    /// The host id of the user who owns it.
    uid: u32,
    nlink: u64,
    /// Its change time, seconds and nanoseconds.
    ctime: (i64, i64),
    /// The id of the mount it is reached through, or `None` where the kernel
    /// does not say: before Linux 5.8, which added it, or where `statx` is
    /// refused.
    mount: Option<u64>,
}

impl Seen {
    /// The entry `name` of `dir`, not following a link at it, or `dir` itself
    /// where `name` is empty.
    ///
    /// One call answers all of it. The mount of a name a walk reaches is the
    /// one at the name, where the name is a mount point. The launch asks
    /// whether two descriptors name one directory of one mount, after a fork,
    /// and answers that in `mechanism::child`.
    fn at(dir: BorrowedFd<'_>, name: &CStr) -> Result<Seen, Errno> {
        let flags = AtFlags::SYMLINK_NOFOLLOW | AtFlags::NO_AUTOMOUNT | AtFlags::EMPTY_PATH;
        let asked = StatxFlags::BASIC_STATS | StatxFlags::MNT_ID;
        let statx = match fs::statx(dir, name, flags, asked) {
            Ok(statx) => statx,
            Err(Errno::NOSYS | Errno::PERM) => {
                let flags = AtFlags::SYMLINK_NOFOLLOW | AtFlags::EMPTY_PATH;
                return Ok(Seen::of(&fs::statat(dir, name, flags)?));
            }
            Err(errno) => return Err(errno),
        };
        let says_mount = statx.stx_mask & StatxFlags::MNT_ID.bits() != 0;
        Ok(Seen {
            kind: FileType::from_raw_mode(statx.stx_mode.into()),
            id: EntryId::of_statx(&statx),
            mode: u32::from(statx.stx_mode) & 0o7777,
            uid: statx.stx_uid,
            nlink: statx.stx_nlink.into(),
            ctime: (statx.stx_ctime.tv_sec, statx.stx_ctime.tv_nsec.into()),
            mount: says_mount.then_some(statx.stx_mnt_id),
        })
    }

    /// The entry `stat` describes, which does not say its mount.
    fn of(stat: &Stat) -> Seen {
        let UpperEntry {
            id,
            nlink,
            mode,
            ctime,
        } = UpperEntry::of(stat);
        Seen {
            kind: file_type(stat),
            id,
            mode,
            uid: stat.st_uid,
            nlink,
            ctime,
            mount: None,
        }
    }

    /// Its change time, in nanoseconds since the epoch.
    fn changed_at(&self) -> i128 {
        i128::from(self.ctime.0) * 1_000_000_000 + i128::from(self.ctime.1)
    }

    /// Whether it is the caller's own, who may then give it a mode.
    fn is_callers(&self) -> bool {
        self.uid == rustix::process::geteuid().as_raw()
    }
}

/// What an apply wrote.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplyReport {
    applied: Vec<PathBuf>,
    skipped: Vec<PathBuf>,
}

impl ApplyReport {
    /// The paths of the changes written, in the order they were written:
    /// removals first, deepest first, then the rest in path order.
    pub fn applied(&self) -> &[PathBuf] {
        &self.applied
    }

    /// The paths of chosen changes not written: a named pipe, a socket, or a
    /// device the run made. What the target held at each is still there.
    pub fn skipped(&self) -> &[PathBuf] {
        &self.skipped
    }
}

/// A change an [`Apply`] refuses, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyRefusal {
    path: PathBuf,
    reason: ApplyRefusalReason,
}

impl ApplyRefusal {
    /// The change's path, relative to the top of the overlay and the target.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Why the change is refused.
    pub fn reason(&self) -> &ApplyRefusalReason {
        &self.reason
    }
}

impl fmt::Display for ApplyRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.path, self.reason)
    }
}

impl std::error::Error for ApplyRefusal {}

/// Why an [`Apply`] refuses a change.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApplyRefusalReason {
    /// The change touches this protected path.
    Protected(Protected),
    /// The target changed its entry at the path, or one beneath a directory
    /// the change removes, after the run began.
    Changed,
    /// The change adds an entry where the target now holds one.
    Occupied,
    /// The change modifies, removes or replaces an entry the target no longer
    /// holds as the lowers did.
    Missing,
    /// The directory the change lies in is neither in the target nor added by
    /// a chosen change.
    ParentMissing,
    /// A component of the change's path in the target is a symbolic link, or
    /// holds something other than a directory.
    Link,
    /// The change, or something beneath a directory it removes, lies on another
    /// filesystem than the target's top, or across a mount from it.
    OtherFilesystem,
    /// The reader could not read the change whole.
    Unreadable,
    /// The change writes a symbolic link to this target, which leads out of
    /// the target directory. See [Links that lead out](Apply#links-that-lead-out).
    LinkLeadsOut(PathBuf),
    /// The change removes or replaces a directory the caller may not check and
    /// remove whole: the directory it lies in, or one it holds, denies the
    /// caller.
    Denied,
}

impl fmt::Display for ApplyRefusalReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApplyRefusalReason::Protected(protected) => write!(f, "it touches {protected}"),
            ApplyRefusalReason::Changed => {
                f.write_str("the target changed what is there after the run began")
            }
            ApplyRefusalReason::Occupied => f.write_str("the target now holds an entry there"),
            ApplyRefusalReason::Missing => {
                f.write_str("the target no longer holds there what the lowers held")
            }
            ApplyRefusalReason::ParentMissing => f.write_str(
                "the directory it lies in is neither in the target nor added by a chosen change",
            ),
            ApplyRefusalReason::Link => f.write_str(
                "a component of its path in the target is a symbolic link or not a directory",
            ),
            ApplyRefusalReason::OtherFilesystem => f.write_str(
                "it reaches another filesystem than the target's top, or across a mount from it",
            ),
            ApplyRefusalReason::Unreadable => f.write_str("the change could not be read whole"),
            ApplyRefusalReason::LinkLeadsOut(target) => write!(
                f,
                "it is a symbolic link to {target:?}, which leads out of the target"
            ),
            ApplyRefusalReason::Denied => f.write_str(
                "the directory it lies in, or one it holds, denies the caller, so it could not \
                 be removed whole",
            ),
        }
    }
}

/// The chosen changes of one apply, and what checking them found.
struct Plan<'p> {
    /// The target's top, as the caller named it, which names it in a failure.
    target_path: &'p Path,
    /// The target's top, opened as the caller named it.
    target: OwnedFd,
    /// The target's top, from which the check resolves each change's
    /// directory, a change from where the one before left off. What is written
    /// resolves its directory afresh, from `target`.
    cursor: RefCell<Cursor>,
    /// The target's top, as it was opened, whose filesystem and mount every
    /// entry is held to.
    top: Seen,
    /// The change time from which an entry counts as changed after the run
    /// began; see [`fence`].
    fence: i128,
    chosen: Vec<&'p Change>,
    refusals: Vec<ApplyRefusal>,
    /// The file the target held at each chosen change's path when the plan
    /// judged it, by its device and inode and by the change's index among the
    /// chosen, where the change takes it away or rewrites it.
    planned: Vec<Option<EntryId>>,
    /// The permission bits the target's entry has at each chosen change's path
    /// where the change modifies it, and none elsewhere, by the change's index
    /// among the chosen.
    modes: Vec<u32>,
    /// The paths the apply refuses to change: the caller's, and with `.git`
    /// among them what a repository's `.git` leads to.
    protected: ProtectedSet,
    /// Whether `.git` is protected, under which a directory beneath one a change
    /// removes that git takes for a git directory is refused too.
    git_directories: bool,
    /// Whether a symbolic link that leads out of the target is written.
    links_leading_out: bool,
}

/// What the plan found of one chosen change in the target.
#[derive(Default)]
struct Judged {
    /// Why the change is refused, or `None`.
    refusal: Option<ApplyRefusalReason>,
    /// The file the target holds at the change's path, where the change takes
    /// it away or rewrites it.
    held: Option<EntryId>,
    /// The permission bits of the entry the change modifies.
    mode: u32,
}

impl Judged {
    fn refused(reason: ApplyRefusalReason) -> Judged {
        Judged {
            refusal: Some(reason),
            ..Judged::default()
        }
    }
}

/// What [`Plan::beneath`] found of a directory a change removes.
#[derive(Default)]
struct Removing {
    /// Each file beneath it that has another name besides: removing the
    /// directory moves its change time.
    linked: Vec<EntryId>,
    /// Each directory of the caller's, the one removed included, whose mode
    /// denies its owner, from the target's top, one above another first: each
    /// is opened to its owner for the removal.
    denying: Vec<PathBuf>,
}

/// The files of the target a commit has taken a name of away, or replaced one
/// of, each with its change time just after, where the commit read it.
///
/// Taking a name away moves the change time of the file it named, which still
/// has its other names, so a later change at another of them finds a time at
/// or after the reference that is the apply's own doing. A file whose names
/// went with a directory the commit removed has no time read: nothing the
/// commit holds names it once the directory is gone.
#[derive(Default)]
struct Touched(HashMap<EntryId, Option<(i64, i64)>>);

impl Touched {
    /// Whether the change time of the entry `seen`, which the plan judged as
    /// `planned`, is this commit's doing: it is still the file the
    /// plan judged, the commit took one of its other names, and no one changed
    /// it since, where the commit read its time then.
    fn explains(&self, seen: &Seen, planned: Option<EntryId>) -> bool {
        planned == Some(seen.id) && self.moved(seen)
    }

    /// Whether the change time of the entry `seen` is the one this commit left
    /// it with, by taking another of its names.
    fn moved(&self, seen: &Seen) -> bool {
        self.0
            .get(&seen.id)
            .is_some_and(|after| after.is_none_or(|after| after == seen.ctime))
    }

    /// Takes away or replaces the name `leaf` of `dir`, whose entry is `seen`,
    /// with `op`, recording the change time the file has after it where the file
    /// keeps another name. The file is held across `op`, so the time read is
    /// that of the file the name held.
    fn record(
        &mut self,
        dir: BorrowedFd<'_>,
        leaf: &CStr,
        seen: &Seen,
        op: impl FnOnce() -> Result<(), Errno>,
    ) -> Result<(), io::Error> {
        if seen.kind == FileType::Directory || seen.nlink < 2 {
            return Ok(op()?);
        }
        let held = fs::openat(
            dir,
            leaf,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        op()?;
        let after = Seen::at(held.as_fd(), c"")?;
        if after.id == seen.id {
            self.0.insert(seen.id, Some(after.ctime));
        }
        Ok(())
    }

    /// Records the files in `inodes`, whose names went with a directory the
    /// commit removed, with no time read.
    fn removed_with_directory(&mut self, inodes: &[EntryId]) {
        for inode in inodes {
            self.0.insert(*inode, None);
        }
    }
}

/// What staging wrote: the staging directory's name at the target's top, its
/// descriptor, and the staged name of each chosen change that has one, by its
/// index among the chosen, with the upper's top it was read from, from which
/// each change's directory there is resolved.
struct Staged {
    name: CString,
    dir: OwnedFd,
    entries: HashMap<usize, CString>,
    upper: RefCell<Cursor>,
    /// What the caller's umask withholds from the group and from others.
    withheld: u32,
}

/// The directories a commit gives their modes and attributes last, by their
/// index among the chosen changes.
#[derive(Default)]
struct Directories {
    /// Those opened to their owner, each with the mode it had.
    opened: HashMap<usize, u32>,
    /// Those created, or checked again and found as the lowers held them.
    named: HashSet<usize>,
}

/// The permissions a directory's owner needs to act on what is in it.
const OWNER: u32 = 0o700;

/// One directory beneath one a change removes, as [`Plan::beneath`] walks it.
struct Beneath {
    /// The directory, while the walk is in it and not beneath it.
    dir: Option<OwnedFd>,
    /// Its device and inode, which the walk holds the directory it climbs back
    /// to.
    id: EntryId,
    /// Its path from the target's top.
    path: PathBuf,
    /// The names still to visit.
    names: std::vec::IntoIter<CString>,
}

impl Plan<'_> {
    /// Checks every chosen change against the target, recording each refusal.
    fn check(&mut self) -> Result<(), ProvisionError> {
        // Whether each chosen change lies beneath a directory a chosen change
        // creates, where the target holds nothing yet.
        let created = beneath_created(&self.chosen);
        let modified: HashSet<&Path> = self
            .chosen
            .iter()
            .filter(|change| modifies_dir(change))
            .map(|change| change.path())
            .collect();
        let mut refusals = Vec::new();
        let mut planned = Vec::with_capacity(self.chosen.len());
        let mut modes = Vec::with_capacity(self.chosen.len());
        for (index, change) in self.chosen.iter().enumerate() {
            let judged = self.judge(change, created[index], &modified)?;
            if let Some(reason) = judged.refusal {
                refusals.push(ApplyRefusal {
                    path: change.path().to_path_buf(),
                    reason,
                });
            }
            planned.push(judged.held);
            modes.push(judged.mode);
        }
        self.refusals = refusals;
        self.planned = planned;
        self.modes = modes;
        Ok(())
    }

    /// What the plan finds of `change` in the target: why it is refused, if it
    /// is, and the files it takes away or rewrites. `created` says whether it
    /// lies beneath a directory the chosen changes create, and `modified` holds
    /// the directories they modify.
    fn judge(
        &self,
        change: &Change,
        created: bool,
        modified: &HashSet<&Path>,
    ) -> Result<Judged, ProvisionError> {
        let kind = change.kind();
        if !change.is_readable() {
            return Ok(Judged::refused(ApplyRefusalReason::Unreadable));
        }
        if let Some(protected) = self.protected.touched_by(change) {
            return Ok(Judged::refused(ApplyRefusalReason::Protected(
                protected.clone(),
            )));
        }
        if !self.links_leading_out
            && let Some(target) = change.link()
            && leads_out(change.path(), target)
        {
            return Ok(Judged::refused(ApplyRefusalReason::LinkLeadsOut(
                PathBuf::from(OsStr::from_bytes(target)),
            )));
        }
        let (parent, leaf) = split(change.path()).map_err(ProvisionError::at(
            "reading",
            self.target_path.join(change.path()),
        ))?;
        // Beneath a directory a chosen change creates, the target holds
        // nothing to check: the change is an addition into it.
        if created {
            return Ok(Judged::default());
        }
        let named = self.target_path.join(change.path());
        let io = |errno: Errno| ProvisionError::io("reading", &named, errno.into());
        let resolved = self.cursor.borrow_mut().resolve(parent);
        let dir = match resolved {
            Ok(dir) => dir,
            Err(Errno::NOENT) => return Ok(Judged::refused(ApplyRefusalReason::ParentMissing)),
            Err(Errno::NOTDIR | Errno::LOOP) => {
                return Ok(Judged::refused(ApplyRefusalReason::Link));
            }
            Err(errno) => return Err(io(errno)),
        };
        let lies_in = Seen::at(dir.as_fd(), c"").map_err(io)?;
        if self.is_elsewhere(&lies_in) {
            return Ok(Judged::refused(ApplyRefusalReason::OtherFilesystem));
        }
        let held = match Seen::at(dir.as_fd(), &leaf) {
            Ok(seen) => Some(seen),
            Err(Errno::NOENT) => None,
            Err(errno) => return Err(io(errno)),
        };
        if kind != ChangeKind::Added
            && let Some(seen) = &held
            && self.is_elsewhere(seen)
        {
            return Ok(Judged::refused(ApplyRefusalReason::OtherFilesystem));
        }
        let mut judged = Judged {
            held: held
                .as_ref()
                .filter(|_| kind != ChangeKind::Added)
                .map(|seen| seen.id),
            mode: held
                .as_ref()
                .filter(|_| kind == ChangeKind::Modified)
                .map_or(0, |seen| seen.mode & 0o777),
            ..Judged::default()
        };
        judged.refusal = match (kind, held) {
            (ChangeKind::Added, None) => None,
            (ChangeKind::Added, Some(_)) => Some(ApplyRefusalReason::Occupied),
            (_, None) => Some(ApplyRefusalReason::Missing),
            (_, Some(seen)) if Some(seen.kind) != change.before => {
                Some(ApplyRefusalReason::Missing)
            }
            (_, Some(seen)) if seen.changed_at() >= self.fence => Some(ApplyRefusalReason::Changed),
            (kind, Some(seen)) if removes(kind) && seen.kind == FileType::Directory => {
                // What the directory holds goes before its own name does, so a
                // name that cannot be taken away is refused before either.
                let opened = modified.contains(parent) && lies_in.is_callers();
                if !opened && denies(dir.as_fd()).map_err(io)? {
                    Some(ApplyRefusalReason::Denied)
                } else {
                    self.beneath(dir.as_fd(), &leaf, change.path(), &Touched::default())?
                        .err()
                }
            }
            _ => None,
        };
        Ok(judged)
    }

    /// Whether the entry `seen` lies on another filesystem than the target's
    /// top, or across a mount from it.
    ///
    /// A mount is told by its id, which a bind mount of the target's own
    /// filesystem differs in and its device does not. A directory is held to
    /// its device as well: a subvolume is no mount of its own, and nothing
    /// staged at the target's top can be renamed into one. A file's device says
    /// nothing, since an overlay whose layers lie on several filesystems gives
    /// a file that of its layer.
    fn is_elsewhere(&self, seen: &Seen) -> bool {
        if seen.kind == FileType::Directory && seen.id.device() != self.top.id.device() {
            return true;
        }
        match (seen.mount, self.top.mount) {
            (Some(theirs), Some(ours)) => theirs != ours,
            _ => false,
        }
    }

    /// The target's directory at `path`, opened to make `change` in, and
    /// refused where a mount made since the change was checked stands over it.
    fn opened(&self, path: &Path, change: &Change) -> Result<OwnedFd, io::Error> {
        self.on_target(resolve(self.target.as_fd(), path)?, change)
    }

    /// `dir`, a directory of the target opened to make `change` in or of,
    /// refused where it lies on another filesystem or across a mount.
    fn on_target(&self, dir: OwnedFd, change: &Change) -> Result<OwnedFd, io::Error> {
        if self.is_elsewhere(&Seen::at(dir.as_fd(), c"")?) {
            return Err(io::Error::other(refusal(
                change,
                ApplyRefusalReason::OtherFilesystem,
            )));
        }
        Ok(dir)
    }

    /// What removing the directory `leaf` of `dir`, at `path`, takes, or why it
    /// is refused for what the target holds beneath it: an entry changed after
    /// the run began, one a protected path covers, one on another filesystem or
    /// across a mount, or one in a directory that denies the caller reading it,
    /// or another user's that denies the caller writing it.
    ///
    /// Asked by the plan, and again just before the directory is removed, when
    /// `touched` holds the files the commit has taken a name of: the change
    /// time of a directory says nothing of an edit further down, so nothing
    /// short of the walk does.
    ///
    /// The walk holds open only the directory it is in, and climbs back to the
    /// one above, as the reader's does, so neither a directory's width nor its
    /// depth costs descriptors.
    fn beneath(
        &self,
        dir: BorrowedFd<'_>,
        leaf: &CStr,
        path: &Path,
        touched: &Touched,
    ) -> Result<Result<Removing, ApplyRefusalReason>, ProvisionError> {
        let mut removing = Removing::default();
        let io = |path: &Path, errno: Errno| {
            ProvisionError::io("reading", self.target_path.join(path), errno.into())
        };
        // The level for a directory the walk enters, or `None` for one the
        // caller may not list, or that holds something the caller may not
        // remove.
        let mut level = |dir: OwnedFd, path: PathBuf| -> Result<Option<Beneath>, ProvisionError> {
            let names = match read_names(dir.as_fd(), &self.target_path.join(&path)) {
                Ok(names) => names,
                Err(ProvisionError::Io { source, .. })
                    if source.kind() == io::ErrorKind::PermissionDenied =>
                {
                    return Ok(None);
                }
                Err(err) => return Err(err),
            };
            let seen = Seen::at(dir.as_fd(), c"").map_err(|errno| io(&path, errno))?;
            if !names.is_empty() {
                if seen.is_callers() {
                    if seen.mode & OWNER != OWNER {
                        removing.denying.push(path.clone());
                    }
                } else if denies(dir.as_fd()).map_err(|errno| io(&path, errno))? {
                    return Ok(None);
                }
            }
            Ok(Some(Beneath {
                dir: Some(dir),
                id: seen.id,
                path,
                names: names.into_iter(),
            }))
        };
        let top = match containment::open_child_dir(dir, leaf, OFlags::RDONLY) {
            Ok(top) => top,
            Err(Errno::ACCESS) => return Ok(Err(ApplyRefusalReason::Denied)),
            Err(errno) => return Err(io(path, errno)),
        };
        let Some(top) = level(top, path.to_path_buf())? else {
            return Ok(Err(ApplyRefusalReason::Denied));
        };
        let mut stack = vec![top];
        while let Some(at) = stack.len().checked_sub(1) {
            let Some(name) = stack[at].names.next() else {
                let left = stack
                    .pop()
                    .expect("the stack holds the directory the walk is in");
                if let Some(above) = stack.last_mut() {
                    let below = left.dir.expect("the walk holds the directory it is in");
                    above.dir = Some(climb(below.as_fd(), above.id, OFlags::RDONLY).map_err(
                        ProvisionError::at("reading", self.target_path.join(&above.path)),
                    )?);
                }
                continue;
            };
            let at = &mut stack[at];
            let dir = at
                .dir
                .as_ref()
                .expect("the walk holds the directory it is in");
            let leaf = OsStr::from_bytes(name.to_bytes());
            // The change's own path was asked before the walk, and each
            // directory on the way here as the walk met it.
            if let Some(protected) = self.protected.holds_in(&at.path, leaf) {
                return Ok(Err(ApplyRefusalReason::Protected(protected.clone())));
            }
            let io = |errno: Errno| io(&at.path.join(leaf), errno);
            let seen = match Seen::at(dir.as_fd(), &name) {
                Ok(seen) => seen,
                Err(Errno::ACCESS) => return Ok(Err(ApplyRefusalReason::Denied)),
                Err(errno) => return Err(io(errno)),
            };
            if self.is_elsewhere(&seen) {
                return Ok(Err(ApplyRefusalReason::OtherFilesystem));
            }
            if seen.changed_at() >= self.fence && !touched.moved(&seen) {
                return Ok(Err(ApplyRefusalReason::Changed));
            }
            if seen.kind != FileType::Directory && seen.nlink > 1 {
                removing.linked.push(seen.id);
            }
            if seen.kind == FileType::Directory {
                let child = match containment::open_child_dir(dir, &name, OFlags::RDONLY) {
                    Ok(child) => child,
                    Err(Errno::ACCESS) => return Ok(Err(ApplyRefusalReason::Denied)),
                    Err(errno) => return Err(io(errno)),
                };
                let entry = at.path.join(leaf);
                if self.git_directories && git::is_git_directory(child.as_fd()).map_err(io)? {
                    return Ok(Err(ApplyRefusalReason::Protected(Protected::Path(entry))));
                }
                at.dir = None;
                let Some(next) = level(child, entry)? else {
                    return Ok(Err(ApplyRefusalReason::Denied));
                };
                stack.push(next);
            }
        }
        Ok(Ok(removing))
    }

    /// Writes every chosen file and link in full in a staging directory at the
    /// target's top, removing it again on a failure.
    fn stage(&self, upper: &Path) -> Result<Staged, ProvisionError> {
        let upper_top = fs::open(
            upper,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .and_then(|top| Cursor::new(top.as_fd()))
        .map_err(ProvisionError::at("reading", upper))?;
        let name = CString::new(format!(".apply.{}.partial", crate::host::unique_hex()))
            .expect("a formatted name holds no NUL");
        let staging =
            |errno: Errno| ProvisionError::io("staging changes in", self.target_path, errno.into());
        fs::mkdirat(&self.target, &name, Mode::from_raw_mode(0o700)).map_err(staging)?;
        let dir = containment::open_child_dir(&self.target, &name, OFlags::RDONLY)
            .and_then(|dir| drop_inherited_lists(dir.as_fd()).map(|()| dir));
        let dir = dir.and_then(|dir| withheld(dir.as_fd()).map(|withheld| (dir, withheld)));
        let (dir, withheld) = match dir {
            Ok(dir) => dir,
            Err(errno) => {
                let _ = delete_tree(self.target.as_fd(), &name);
                return Err(staging(errno));
            }
        };
        let mut staged = Staged {
            name,
            dir,
            entries: HashMap::new(),
            upper: RefCell::new(upper_top),
            withheld,
        };
        match self.stage_entries(upper, &mut staged) {
            Ok(()) => Ok(staged),
            Err(err) => {
                let _ = delete_tree(self.target.as_fd(), &staged.name);
                Err(err)
            }
        }
    }

    /// Stages each chosen file and link into `staged`, a file shared by several
    /// chosen names once, and holds each chosen directory to what was read.
    fn stage_entries(&self, upper: &Path, staged: &mut Staged) -> Result<(), ProvisionError> {
        let mut linked: HashSet<EntryId> = HashSet::new();
        for (index, change) in self.chosen.iter().enumerate() {
            let (Some(now), Some(entry)) = (change.now(), change.upper) else {
                continue;
            };
            if !matches!(now, EntryKind::File | EntryKind::Symlink) {
                continue;
            }
            if now == EntryKind::File && entry.nlink > 1 && !linked.insert(entry.id) {
                continue;
            }
            let named = upper.join(change.path());
            let (parent, leaf) =
                split(change.path()).map_err(ProvisionError::at("reading", &named))?;
            let io = |errno: Errno| ProvisionError::io("reading", &named, errno.into());
            let dir = staged.upper.borrow_mut().resolve(parent).map_err(io)?;
            let stat = fs::statat(&dir, &leaf, AtFlags::SYMLINK_NOFOLLOW).map_err(io)?;
            let unchanged = |stat: &Stat| ProvisionError::SourceChanged {
                path: named.clone(),
                recorded: stat.st_size as u64,
            };
            if !entry.holds(&stat) {
                return Err(unchanged(&stat));
            }
            let staged_name = CString::new(format!("{index}")).expect("a number holds no NUL");
            let target_io = |errno: Errno| ProvisionError::io("staging", &named, errno.into());
            match now {
                // The target the reader read, which the plan judged. A link's
                // target cannot change without a new inode, and the upper
                // still holds the inode the reader read it from.
                EntryKind::Symlink => {
                    let Some(target) = change.link() else {
                        return Err(unchanged(&stat));
                    };
                    fs::symlinkat(OsStr::from_bytes(target), &staged.dir, &staged_name)
                        .map_err(target_io)?;
                }
                _ => {
                    let source =
                        containment::open_typed_file(dir.as_fd(), &leaf, &stat, OFlags::RDONLY)
                            .map_err(|errno| match errno {
                                Errno::STALE => unchanged(&stat),
                                errno => io(errno),
                            })?;
                    let file = fs::openat(
                        &staged.dir,
                        &staged_name,
                        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
                        Mode::from_raw_mode(0o600),
                    )
                    .map_err(target_io)?;
                    copy_data(source.as_fd(), file.as_fd(), stat.st_size as u64).map_err(
                        |errno| match errno {
                            Errno::STALE => unchanged(&stat),
                            errno => ProvisionError::io("copying", &named, errno.into()),
                        },
                    )?;
                    let after = fs::fstat(&source).map_err(io)?;
                    if !entry.holds(&after) {
                        return Err(unchanged(&after));
                    }
                    let carried = carried_attributes(source.as_fd()).map_err(io)?;
                    xattr::set_all(Holder::Fd(file.as_fd()), &carried).map_err(
                        ProvisionError::at(
                            "setting the extended attributes of",
                            self.target_path.join(change.path()),
                        ),
                    )?;
                    let mode =
                        carried_mode(entry.mode, staged.withheld & !self.modes[index], &carried);
                    fs::fchmod(&file, Mode::from_raw_mode(mode)).map_err(target_io)?;
                }
            }
            staged.entries.insert(index, staged_name);
        }
        self.directories_unchanged(upper, staged)
    }

    /// Refuses the upper where a chosen directory of it changed since it was
    /// read, while the target is as it was.
    ///
    /// Asked once everything is staged, which is what takes time, and again of
    /// each directory as it is given its mode and attributes, which are read
    /// only then.
    fn directories_unchanged(&self, upper: &Path, staged: &Staged) -> Result<(), ProvisionError> {
        for change in &self.chosen {
            let (Some(EntryKind::Directory), Some(entry)) = (change.now(), change.upper) else {
                continue;
            };
            let named = upper.join(change.path());
            let io = |errno: Errno| ProvisionError::io("reading", &named, errno.into());
            let dir = staged
                .upper
                .borrow_mut()
                .open_dir(change.path(), OFlags::PATH)
                .map_err(io)?;
            let stat = fs::fstat(&dir).map_err(io)?;
            if !entry.holds(&stat) {
                return Err(ProvisionError::SourceChanged {
                    path: named,
                    recorded: stat.st_size as u64,
                });
            }
        }
        Ok(())
    }

    /// Gives each staged entry its name, removes what the changes remove,
    /// creates each directory, and sets each directory's mode and attributes.
    ///
    /// The last of these whatever the others came to, so each directory the
    /// report names holds its change whole, and none is left as this opened it.
    fn commit(&self, staged: Staged, upper: &Path) -> Result<ApplyReport, ProvisionError> {
        let mut report = ApplyReport::default();
        let mut directories = Directories::default();
        let named = self
            .open_to_owner(&mut directories)
            .and_then(|()| self.commit_entries(&staged, &mut directories, &mut report));
        let settled = self.settle(&staged, upper, &directories, &mut report);
        let _ = delete_tree(self.target.as_fd(), &staged.name);
        match named.and(settled) {
            Ok(()) => Ok(report),
            Err((path, source)) => Err(ProvisionError::ApplyIncomplete {
                target: self.target_path.to_path_buf(),
                applied: report.applied,
                path,
                source,
            }),
        }
    }

    /// Opens to its owner, the caller, each directory a chosen change modifies
    /// that denies its owner anything, recording the mode it had.
    ///
    /// What the changes put in such a directory, what they remove from it, and
    /// the attributes they give it each take its owner's permissions, which the
    /// mode it is given last may grant and the one it has may not. Only the
    /// owner's bits are added, so no one else is let into it meanwhile. A
    /// directory another user owns is left as it is: the caller reaches it by
    /// the permissions it has as anyone does, and cannot give it a mode.
    fn open_to_owner(&self, directories: &mut Directories) -> Result<(), (PathBuf, io::Error)> {
        for (index, change) in self.chosen.iter().enumerate() {
            if !modifies_dir(change) {
                continue;
            }
            let (parent, leaf) =
                split(change.path()).map_err(|errno| failed(change, errno.into()))?;
            let dir = self
                .opened(parent, change)
                .map_err(|err| failed(change, err))?;
            let seen = self
                .recheck(dir.as_fd(), &leaf, change, None)
                .map_err(|err| failed(change, err))?;
            let mode = seen.mode;
            if !seen.is_callers() || mode & OWNER == OWNER {
                continue;
            }
            // Held rather than opened: a mode that denies its owner read
            // opens for nothing a mode could be set through.
            let held = self
                .directory(change, OFlags::PATH)
                .map_err(|err| failed(change, err))?;
            containment::chmod_held(held.as_fd(), Mode::from_raw_mode(mode | OWNER))
                .map_err(|errno| failed(change, errno.into()))?;
            directories.opened.insert(index, mode);
        }
        Ok(())
    }

    /// The target's directory at `change`'s path, opened for `access` to act
    /// on it.
    fn directory(&self, change: &Change, access: OFlags) -> Result<OwnedFd, io::Error> {
        let dir = open_dir(self.target.as_fd(), change.path(), access)?;
        self.on_target(dir, change)
    }

    /// Removes what the changes remove, and gives each staged entry its name
    /// and each directory its place, stopping at the first failure with the
    /// path it failed at.
    fn commit_entries(
        &self,
        staged: &Staged,
        directories: &mut Directories,
        report: &mut ApplyReport,
    ) -> Result<(), (PathBuf, io::Error)> {
        let mut touched = Touched::default();
        self.remove_taken(&mut touched, report)?;
        self.place_entries(staged, directories, &mut touched, report)
    }

    /// Removes what the changes take away, reporting each removal.
    fn remove_taken(
        &self,
        touched: &mut Touched,
        report: &mut ApplyReport,
    ) -> Result<(), (PathBuf, io::Error)> {
        // What the changes take away, deepest first, so nothing is removed
        // from beneath a directory already gone. What is replaced by an entry
        // that is not written stays.
        for (index, change) in
            self.chosen.iter().enumerate().rev().filter(|(_, change)| {
                removes(change.kind()) && change.now() != Some(EntryKind::Other)
            })
        {
            let (parent, leaf) =
                split(change.path()).map_err(|errno| failed(change, errno.into()))?;
            let dir = self
                .opened(parent, change)
                .map_err(|err| failed(change, err))?;
            let seen = self
                .recheck(dir.as_fd(), &leaf, change, Some((index, touched)))
                .map_err(|err| failed(change, err))?;
            // A change time says what was done to an entry, not to what lies
            // beneath it, so what the directory holds is looked at again too.
            let removing = match seen.kind {
                FileType::Directory => self
                    .beneath(dir.as_fd(), &leaf, change.path(), touched)
                    .map_err(io::Error::other)
                    .and_then(|found| {
                        found.map_err(|reason| io::Error::other(refusal(change, reason)))
                    })
                    .map_err(|err| failed(change, err))?,
                _ => Removing::default(),
            };
            let opened = self.open_denying(&removing, change)?;
            let removed = touched.record(dir.as_fd(), &leaf, &seen, || {
                delete_tree(dir.as_fd(), &leaf)
            });
            if let Err(err) = removed {
                // What the removal left is no more open than it was.
                for (path, mode) in opened {
                    if let Ok(dir) = open_dir(self.target.as_fd(), path, OFlags::PATH) {
                        let _ = containment::chmod_held(dir.as_fd(), mode);
                    }
                }
                return Err(failed(change, err));
            }
            touched.removed_with_directory(&removing.linked);
            if change.kind() == ChangeKind::Removed {
                report.applied.push(change.path().to_path_buf());
            }
        }
        Ok(())
    }

    /// Opens to its owner, the caller, each directory `change` removes whose mode
    /// denies its owner, so the removal can empty it, and returns each with the
    /// mode it had.
    ///
    /// The run removed them as its namespace's root, whom a mode does not bind,
    /// and a removal that met one as its owner would stop there, with whatever
    /// it had reached by then gone. `provision::remove_tree` re-enters a mapped
    /// namespace for the same; here the caller owns every one `removing` lists.
    fn open_denying<'r>(
        &self,
        removing: &'r Removing,
        change: &Change,
    ) -> Result<Vec<(&'r Path, Mode)>, (PathBuf, io::Error)> {
        let mut opened = Vec::new();
        for path in &removing.denying {
            let open = || -> Result<Mode, io::Error> {
                let dir = open_dir(self.target.as_fd(), path, OFlags::PATH)?;
                let dir = self.on_target(dir, change)?;
                let mode = Mode::from_raw_mode(fs::fstat(&dir)?.st_mode & 0o7777);
                containment::chmod_held(dir.as_fd(), mode | Mode::from_raw_mode(OWNER))?;
                Ok(mode)
            };
            opened.push((path.as_path(), open().map_err(|err| failed(change, err))?));
        }
        Ok(opened)
    }

    /// Gives each staged entry its name and each directory its place.
    fn place_entries(
        &self,
        staged: &Staged,
        directories: &mut Directories,
        touched: &mut Touched,
        report: &mut ApplyReport,
    ) -> Result<(), (PathBuf, io::Error)> {
        // The rest in path order, so a directory exists before what is put in
        // it; each directory's own mode waits, since one denying its owner
        // write would refuse what goes into it.
        let mut first_of: HashMap<EntryId, &Change> = HashMap::new();
        for (index, change) in self.chosen.iter().enumerate() {
            let (Some(now), Some(entry)) = (change.now(), change.upper) else {
                continue;
            };
            if now == EntryKind::Other {
                report.skipped.push(change.path().to_path_buf());
                continue;
            }
            let (parent, leaf) =
                split(change.path()).map_err(|errno| failed(change, errno.into()))?;
            let dir = self
                .opened(parent, change)
                .map_err(|err| failed(change, err))?;
            // What the name holds now, which a modified file or link replaces.
            // Nothing holds an added entry's, or a replaced one's by now, and
            // each is given its name by a call that replaces nothing, so what
            // took the name since the plan looked stays and is refused.
            let replaced = if change.kind() == ChangeKind::Modified {
                // A directory's change time moves with every entry written or
                // removed in it, this apply's own among them, so it is held to
                // its type alone here; the plan checked its time.
                let time = (now != EntryKind::Directory).then_some((index, &*touched));
                Some(
                    self.recheck(dir.as_fd(), &leaf, change, time)
                        .map_err(|err| failed(change, err))?,
                )
            } else {
                None
            };
            let occupied = |errno: Errno| match errno {
                Errno::EXIST => io::Error::other(refusal(change, ApplyRefusalReason::Occupied)),
                errno => errno.into(),
            };
            match now {
                EntryKind::Directory => {
                    if change.kind() != ChangeKind::Modified {
                        fs::mkdirat(&dir, &leaf, Mode::from_raw_mode(0o700))
                            .map_err(|errno| failed(change, occupied(errno)))?;
                    }
                    directories.named.insert(index);
                }
                EntryKind::File if entry.nlink > 1 && first_of.contains_key(&entry.id) => {
                    let first = first_of[&entry.id];
                    let (first_parent, first_leaf) =
                        split(first.path()).map_err(|errno| failed(change, errno.into()))?;
                    let first_dir = self
                        .opened(first_parent, first)
                        .map_err(|err| failed(change, err))?;
                    let (from, to) = (first_dir.as_fd(), dir.as_fd());
                    match &replaced {
                        Some(seen) => touched.record(to, &leaf, seen, || {
                            containment::link_replacing(from, &first_leaf, to, &leaf)
                        }),
                        None => fs::linkat(from, &first_leaf, to, &leaf, AtFlags::empty())
                            .map_err(occupied),
                    }
                    .map_err(|err| failed(change, err))?;
                }
                EntryKind::File | EntryKind::Symlink => {
                    let staged_name = &staged.entries[&index];
                    let (from, to) = (staged.dir.as_fd(), dir.as_fd());
                    group_of_made(from, staged_name, to).map_err(|err| failed(change, err))?;
                    match &replaced {
                        Some(seen) => touched.record(to, &leaf, seen, || {
                            fs::renameat(from, staged_name, to, &leaf)
                        }),
                        None => containment::rename_noreplace(from, staged_name, to, &leaf)
                            .map_err(occupied),
                    }
                    .map_err(|err| failed(change, err))?;
                    if now == EntryKind::File && entry.nlink > 1 {
                        first_of.insert(entry.id, change);
                    }
                }
                EntryKind::Other => unreachable!("skipped above"),
            }
            report.applied.push(change.path().to_path_buf());
        }
        Ok(())
    }

    /// Gives each directory named its mode and attributes, deepest first, and
    /// gives one opened to its owner and not named, where naming stopped before
    /// it, the mode it had.
    ///
    /// One that cannot be given them is taken out of the report and is no more
    /// open than it was; the first is the failure returned, and the rest are
    /// still given theirs.
    fn settle(
        &self,
        staged: &Staged,
        upper: &Path,
        directories: &Directories,
        report: &mut ApplyReport,
    ) -> Result<(), (PathBuf, io::Error)> {
        let mut outcome = Ok(());
        for (index, change) in self.chosen.iter().enumerate().rev() {
            let had = directories.opened.get(&index).copied();
            if directories.named.contains(&index) {
                if let Err(err) = self.settle_directory(staged, upper, change, had) {
                    report.applied.retain(|path| path != change.path());
                    outcome = outcome.and(Err(failed(change, err)));
                }
            } else if let Some(mode) = had
                && let Ok(dir) = self.directory(change, OFlags::RDONLY)
            {
                let _ = fs::fchmod(&dir, Mode::from_raw_mode(mode));
            }
        }
        outcome
    }

    /// Gives the directory at `change`'s path its mode and attributes, or, where
    /// that fails and the target already held it, the mode it had, which is
    /// `had` where it was opened to its owner.
    fn settle_directory(
        &self,
        staged: &Staged,
        upper: &Path,
        change: &Change,
        had: Option<u32>,
    ) -> Result<(), io::Error> {
        let entry = change.upper.expect("a directory the view holds was read");
        let dir = self.directory(change, OFlags::RDONLY)?;
        let had = match had {
            Some(mode) => mode,
            None => fs::fstat(&dir)?.st_mode & 0o7777,
        };
        let give = || -> Result<(), io::Error> {
            let source = staged
                .upper
                .borrow_mut()
                .open_dir(change.path(), OFlags::RDONLY)?;
            if !entry.holds(&fs::fstat(&source)?) {
                return Err(io::Error::other(format!(
                    "the upper's {:?} changed since it was read",
                    upper.join(change.path())
                )));
            }
            // Cut to what both modes let others do before the lists change: a
            // list taken off leaves its mask behind as the owning group's own
            // permissions, whatever the list gave the group.
            let mut carried = carried_attributes(source.as_fd())?;
            let (gives, gives_new) = match change.kind() {
                ChangeKind::Modified => (had, default_gives(dir.as_fd())?),
                _ => (0, 0),
            };
            held_default_list(&mut carried, staged.withheld & !gives_new);
            // A directory keeps the set-group-ID bit the target gave it, as the
            // kernel gives it one made in a directory that has it.
            let mode =
                carried_mode(entry.mode, staged.withheld & !gives, &carried) | (had & SET_GROUP_ID);
            fs::fchmod(&dir, Mode::from_raw_mode((had & mode) | OWNER))?;
            align_attributes(&carried, dir.as_fd())?;
            fs::fchmod(&dir, Mode::from_raw_mode(mode))?;
            Ok(())
        };
        let given = give();
        if given.is_err() && change.kind() == ChangeKind::Modified {
            let _ = fs::fchmod(&dir, Mode::from_raw_mode(had));
        }
        given
    }

    /// Checks again, just before it is changed, that the target's entry
    /// `leaf` in `dir` is still what the lowers held, on the target's own
    /// mount, and where `time` asks, unchanged since the run began, and
    /// returns what it holds.
    ///
    /// `time` is the change's index among the chosen and the files the commit
    /// has touched so far. A change time at or after the reference is refused
    /// unless the commit's own removal of another name of the file the plan
    /// judged there explains it, as [`Touched::explains`] says.
    fn recheck(
        &self,
        dir: BorrowedFd<'_>,
        leaf: &CStr,
        change: &Change,
        time: Option<(usize, &Touched)>,
    ) -> Result<Seen, io::Error> {
        let missing = || io::Error::other(refusal(change, ApplyRefusalReason::Missing));
        let seen = match Seen::at(dir, leaf) {
            Ok(seen) => seen,
            Err(Errno::NOENT) => return Err(missing()),
            Err(errno) => return Err(errno.into()),
        };
        if Some(seen.kind) != change.before {
            return Err(missing());
        }
        if self.is_elsewhere(&seen) {
            return Err(io::Error::other(refusal(
                change,
                ApplyRefusalReason::OtherFilesystem,
            )));
        }
        if let Some((index, touched)) = time
            && seen.changed_at() >= self.fence
            && !touched.explains(&seen, self.planned[index])
        {
            return Err(io::Error::other(refusal(
                change,
                ApplyRefusalReason::Changed,
            )));
        }
        Ok(seen)
    }
}

/// The refusal of `change` for `reason`.
fn refusal(change: &Change, reason: ApplyRefusalReason) -> ApplyRefusal {
    ApplyRefusal {
        path: change.path().to_path_buf(),
        reason,
    }
}

/// A failure at `change`'s path, as committing reports one.
fn failed(change: &Change, err: io::Error) -> (PathBuf, io::Error) {
    (change.path().to_path_buf(), err)
}

/// For each of `changes`, sorted by path as a change set lists them, whether it
/// lies beneath a directory one of them creates.
///
/// A change set lists what lies beneath a directory right after it, so one
/// pass that remembers the outermost directory created answers each change.
/// Asking each change's ancestors would cost a lookup an ancestor, a time that
/// grows with the cube of the depth where the changes nest.
pub(super) fn beneath_created(changes: &[&Change]) -> Vec<bool> {
    let mut created: Option<&Path> = None;
    let mut beneath = Vec::with_capacity(changes.len());
    for change in changes {
        let within = created.is_some_and(|created| change.path().starts_with(created));
        if !within {
            created = creates_dir(change).then(|| change.path());
        }
        beneath.push(within);
    }
    beneath
}

/// The set-group-ID bit of a mode.
const SET_GROUP_ID: u32 = 0o2000;

/// Gives the entry `name` of `staged`, staged to be named in the directory
/// `dir`, the group the kernel gives what is made there: the directory's own
/// where it has the set-group-ID bit, and the caller's otherwise.
///
/// Every entry is staged in one directory at the target's top and renamed into
/// place, and a rename keeps the group the entry was made with, which is the
/// top's own where the top has the bit and the caller's where it does not. A
/// group the caller is not a member of is not the caller's to give, and the
/// entry keeps the one it has, as it would where an unprivileged copy made
/// it.
fn group_of_made(
    staged: BorrowedFd<'_>,
    name: &CStr,
    dir: BorrowedFd<'_>,
) -> Result<(), io::Error> {
    let there = fs::fstat(dir)?;
    let group = match there.st_mode & SET_GROUP_ID {
        0 => rustix::process::getegid().as_raw(),
        _ => there.st_gid,
    };
    if fs::statat(staged, name, AtFlags::SYMLINK_NOFOLLOW)?.st_gid == group {
        return Ok(());
    }
    match fs::chownat(
        staged,
        name,
        None,
        Some(rustix::fs::Gid::from_raw(group)),
        AtFlags::SYMLINK_NOFOLLOW,
    ) {
        Ok(()) | Err(Errno::PERM) => Ok(()),
        Err(errno) => Err(errno.into()),
    }
}

/// Whether `change` creates a directory the target does not hold yet.
pub(super) fn creates_dir(change: &Change) -> bool {
    change.now() == Some(EntryKind::Directory)
        && matches!(change.kind(), ChangeKind::Added | ChangeKind::Replaced)
}

/// Whether `change` modifies a directory the target holds.
fn modifies_dir(change: &Change) -> bool {
    change.now() == Some(EntryKind::Directory) && change.kind() == ChangeKind::Modified
}

/// Whether the directory `dir` denies the caller taking away a name in it,
/// which takes write and search.
fn denies(dir: BorrowedFd<'_>) -> Result<bool, Errno> {
    let access = fs::Access::WRITE_OK | fs::Access::EXEC_OK;
    match fs::accessat(dir, c".", access, AtFlags::EACCESS) {
        Ok(()) => Ok(false),
        Err(Errno::ACCESS | Errno::PERM | Errno::ROFS) => Ok(true),
        Err(errno) => Err(errno),
    }
}

/// The mode an apply gives an entry the upper holds at `mode`, with the
/// attributes `carried`: its permission bits and the sticky bit, without the
/// set-user-ID and set-group-ID bits the run set, and without `withheld`, what
/// the umask keeps from the group and from others and the target's entry does
/// not give them.
///
/// Where the entry carries an access control list, the group's bits are the
/// list's mask, which says what every user and group it names is given, so they
/// are the list's to state and are kept.
fn carried_mode(mode: u32, withheld: u32, carried: &xattr::Named) -> u32 {
    let listed = carried
        .iter()
        .any(|(name, _)| name.as_slice() == xattr::ACCESS_ACL.to_bytes());
    let withheld = match listed {
        true => withheld & 0o007,
        false => withheld,
    };
    mode & 0o1777 & !withheld
}

/// `carried`, a directory's attributes, with its default access control list
/// held to `withheld`, what the caller's umask keeps from the group and from
/// others and the target's own default list does not give them.
///
/// Where a directory has a default list, the kernel gives what is made in it
/// that list's permissions and not the umask's, so a list a run carried in
/// with `other::rwx` would make each file made there later writable by anyone,
/// whatever the umask. So the list's entry for others is held to what the umask
/// leaves them. Where the list names no one, its owning group's entry is held
/// to what the umask leaves the group; where it names someone, its mask says
/// what each is given, and the list's entries for the group are its own to
/// state, as an entry's own list's are ([`carried_mode`]). A list that cannot
/// be read is not carried.
fn held_default_list(carried: &mut xattr::Named, withheld: u32) {
    carried.retain_mut(|(name, value)| {
        if name.as_slice() != xattr::DEFAULT_ACL.to_bytes() {
            return true;
        }
        let Ok(Some(list)) = file_acl::xattr::decode(value) else {
            return false;
        };
        let withheld = match list.mask() {
            Some(_) => withheld & 0o007,
            None => withheld,
        };
        *value = file_acl::xattr::encode(&list.with_mode(list.mode_bits() & !withheld));
        true
    });
}

/// The permissions the default access control list of the directory `dir`
/// gives the group and others, or none where it holds no list.
fn default_gives(dir: BorrowedFd<'_>) -> Result<u32, Errno> {
    Ok(xattr::read(Holder::Fd(dir), xattr::DEFAULT_ACL)?
        .and_then(|value| file_acl::xattr::decode(&value).ok().flatten())
        .map_or(0, |list| list.mode_bits() & 0o077))
}

/// What the caller's umask withholds from the group and from others, as a file
/// made in the staging directory `dir`, which holds no default list, shows it.
///
/// The umask is the process's, and the one call that reads it sets it, so
/// another thread making a file meanwhile would make it under the other. The
/// kernel applies it to the file made here, whose mode then says what it is.
fn withheld(dir: BorrowedFd<'_>) -> Result<u32, Errno> {
    let name = c"umask";
    let made = fs::openat(
        dir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o777),
    )?;
    let given = fs::fstat(&made)?.st_mode;
    fs::unlinkat(dir, name, AtFlags::empty())?;
    Ok(!given & 0o077)
}

/// The attributes of the upper's entry `from` that an apply carries: those in
/// the `user.` namespace and the access control lists, without those the host
/// assigns.
fn carried_attributes(from: BorrowedFd<'_>) -> Result<xattr::Named, Errno> {
    xattr::read_all(Holder::Fd(from), &carries)
}

/// Gives the directory `to` the attributes `carried`, and removes those an
/// apply carries that `to` holds and they do not, as a run that removed one
/// from its copy of the directory did.
fn align_attributes(carried: &xattr::Named, to: BorrowedFd<'_>) -> Result<(), Errno> {
    let holder = Holder::Fd(to);
    xattr::set_all(holder, carried)?;
    for name in xattr::names(holder)? {
        let held = name.to_bytes();
        if carries(held) && !carried.iter().any(|(kept, _)| kept == held) {
            fs::fremovexattr(to, &name)?;
        }
    }
    Ok(())
}

/// Layers the tests of an apply, and of what it protects, write and read.
#[cfg(test)]
pub(super) mod fixture {
    use std::path::PathBuf;
    use std::time::SystemTime;

    use ferroday_cage_testkit::scratch::Scratch;

    use super::CLOCK_MARGIN;
    use crate::Overlay;

    /// A scratch tree holding a lower and an upper, and the overlay of them.
    pub(in crate::provision::changes) fn layers(
        name: &str,
    ) -> (Scratch, Overlay, PathBuf, PathBuf) {
        let scratch = Scratch::new(name);
        let (lower, upper) = (scratch.join("lower"), scratch.join("upper"));
        std::fs::create_dir(&lower).unwrap();
        std::fs::create_dir(&upper).unwrap();
        let overlay = Overlay::new().lower(&lower).upper(&upper);
        (scratch, overlay, lower, upper)
    }

    pub(in crate::provision::changes) fn write(path: PathBuf, content: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    /// A reference time after everything laid out so far, by more than the
    /// margin the apply takes off it.
    pub(in crate::provision::changes) fn after_a_tick() -> SystemTime {
        std::thread::sleep(CLOCK_MARGIN * 2);
        let now = SystemTime::now();
        std::thread::sleep(CLOCK_MARGIN * 2);
        now
    }
}

#[cfg(test)]
mod tests;
