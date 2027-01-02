//! What a launch decides about a path its command could open.
//!
//! Four things are found, in the order the kernel meets them: where the path
//! leads, what the mount it ends in allows, what Landlock allows there, and
//! what the entry's own permissions are. The first three are the sandbox's,
//! and the verdict is over them alone. The fourth is stated as facts: the
//! entry's mode and owner as the command sees them, and the identity the
//! command runs as. Whether those admit the command is the kernel's to work
//! out, with access control lists, capabilities and whatever a package script
//! changed since, and no verdict is worked out from them here.
//!
//! Where a path leads is read by the build's own reading of its mounts
//! ([`Landings`]), over the trees as they stand now. A tree changed before the
//! launch outdates the answer, as it outdates the build's.

use std::ffi::CString;
use std::fmt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use super::{
    Decision, DependsOn, Explanation, Finding, Mechanism, Setting, SettingKind, Subject, Verdict,
};
use crate::mechanism::{Confinement, IdentityPlan, LaunchPlan, MountAction, RootPlan, frozen_path};
use crate::roster::write_series;
use crate::spec::{Flagged, Landings, Stands, Unreached, sandbox_path, sandbox_target};

/// A path to explain: what a launch would decide about its command opening
/// it.
///
/// The path is an absolute one as the command names it: a path of the sandbox
/// for a [`Cage`](crate::Cage), and of the host for a `Restriction`, whose
/// command sees the host's own tree. It holds no `..`, as a mount target holds none.
///
/// ```
/// use ferroday_cage::PathQuery;
///
/// let query: PathQuery = "/work/.git/config".parse().unwrap();
/// assert_eq!(query.path().to_str(), Some("/work/.git/config"));
/// assert!("work/config".parse::<PathQuery>().is_err());
/// assert!("/work/../etc".parse::<PathQuery>().is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PathQuery {
    /// The path as it was given.
    path: PathBuf,
    /// The same, as the launch freezes a path of the sandbox: relative to the
    /// root, and empty for the root itself.
    target: CString,
}

impl PathQuery {
    /// A query about `path`, or the reason it names no path a command could
    /// open: it is relative, or holds a `..` or a NUL.
    pub fn new(path: impl AsRef<Path>) -> Result<PathQuery, ParsePathQueryError> {
        let path = path.as_ref();
        // The root is no mount target, and is a path all the same.
        let target = match path == Path::new("/") {
            true => CString::default(),
            false => sandbox_target(path).map_err(|_| ParsePathQueryError {
                text: path.to_string_lossy().into_owned(),
            })?,
        };
        Ok(PathQuery {
            path: path.to_path_buf(),
            target,
        })
    }

    /// The path asked about, as it was given.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl fmt::Display for PathQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.path.display().fmt(f)
    }
}

impl FromStr for PathQuery {
    type Err = ParsePathQueryError;

    fn from_str(text: &str) -> Result<PathQuery, ParsePathQueryError> {
        PathQuery::new(text)
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for PathQuery {
    /// A query serializes as its path.
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.path.serialize(serializer)
    }
}

crate::roster::parse_error! {
    /// The error from parsing a [`PathQuery`] that names no path a command
    /// could open.
    pub struct ParsePathQueryError;
    /// The unparsed path, as it was given.
    fn text;
    |text, f| write!(
        f,
        "{text:?} is no path to explain: it is an absolute path with no `..` in it"
    )
}

/// Reads `bytes` as a path query's text, for a fuzz target: it may not panic,
/// a refusal names the text refused, and a query that parses is written back
/// as it was given.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise(bytes: &[u8]) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    match text.parse::<PathQuery>() {
        Ok(query) => {
            assert_eq!(query.to_string(), text);
            assert!(text.starts_with('/'), "{text:?}");
        }
        Err(err) => assert_eq!(err.text(), text),
    }
}

/// A way a command opens a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub enum PathAccess {
    /// Reading a file, or listing a directory.
    Read,
    /// Writing a file, or making an entry in a directory.
    Write,
    /// Running a file as a program.
    Execute,
}

impl fmt::Display for PathAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PathAccess::Read => "a read",
            PathAccess::Write => "a write",
            PathAccess::Execute => "an execute",
        })
    }
}

/// One way of opening a path that the sandbox refuses, and the finding that
/// refuses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct AccessRefusal {
    /// The way of opening it.
    pub access: PathAccess,
    /// The finding that refuses it, by its place in
    /// [`findings`](Explanation::findings).
    pub by: usize,
}

/// Where a path leads, once every link on it is followed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct PathLanding {
    /// What it comes to.
    pub kind: LandingKind,
    /// The path the command ends at, with no link on it: a path of the
    /// sandbox, or for a restriction of the host. `None` where the path ends
    /// nowhere.
    pub resolved: Option<PathBuf>,
    /// Where that is on the host, for an entry of the host's: in the root's
    /// own tree, in a bind's source, or in the layer of an overlay that holds
    /// it.
    pub host: Option<PathBuf>,
    /// Whether a directory stands there. A directory is no program, so no
    /// verdict is given on running one.
    pub directory: bool,
}

/// What a path comes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub enum LandingKind {
    /// An entry of the host's, which the sandbox shows.
    Host,
    /// An entry of a filesystem the launch makes for the sandbox, which holds
    /// what the launch and the command put in it.
    Own,
    /// What the host holds there is hidden, and the command finds an empty
    /// directory or an empty file in its place.
    Hidden,
    /// Nothing stands there.
    Missing,
    /// A filesystem that cannot be read before a launch: a procfs, a devpts,
    /// or what a raw mount brings.
    Unseen,
    /// The links on the path lead on past what the kernel follows, as those
    /// of a loop do.
    Loops,
    /// The trees could not be read far enough to say.
    Unread,
}

impl fmt::Display for PathLanding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let at = |f: &mut fmt::Formatter<'_>| match &self.resolved {
            Some(resolved) => write!(f, " at {}", resolved.display()),
            None => Ok(()),
        };
        match (self.kind, &self.host) {
            (LandingKind::Host, Some(host)) => {
                write!(f, "{} on the host", host.display())?;
                match &self.resolved {
                    Some(resolved) if resolved != host => {
                        write!(f, ", {} in the sandbox", resolved.display())
                    }
                    _ => Ok(()),
                }
            }
            (LandingKind::Host, None) => {
                f.write_str("an entry of the host's")?;
                at(f)
            }
            (LandingKind::Own, _) => {
                f.write_str("an entry of a filesystem the launch makes")?;
                at(f)
            }
            (LandingKind::Hidden, _) => {
                f.write_str("hidden")?;
                at(f)
            }
            (LandingKind::Missing, _) => {
                f.write_str("nothing")?;
                at(f)
            }
            (LandingKind::Unseen, _) => {
                f.write_str("a filesystem that cannot be read before a launch")?;
                at(f)
            }
            (LandingKind::Loops, _) => f.write_str("nowhere: its links loop"),
            (LandingKind::Unread, _) => {
                f.write_str("somewhere the trees cannot be read far enough to say")
            }
        }
    }
}

/// What the mount a path ends in allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct MountDecision {
    /// Whether the mount is read-only.
    pub read_only: bool,
    /// Whether the mount runs no program.
    pub noexec: bool,
}

impl fmt::Display for MountDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match (self.read_only, self.noexec) {
            (true, true) => "read-only, and runs no program",
            (true, false) => "read-only",
            (false, true) => "writable, and runs no program",
            (false, false) => "writable",
        })
    }
}

/// What Landlock allows at a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct LandlockDecision {
    /// Whether Landlock governs the command's access to files at all.
    pub state: LandlockState,
    /// Whether the grants over the path let the command read it. `true` where
    /// Landlock does not govern files.
    pub read: bool,
    /// Whether they let the command write it.
    pub write: bool,
    /// Whether they let the command run it.
    pub execute: bool,
}

/// Whether Landlock governs a launch's access to files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub enum LandlockState {
    /// The launch grants no path, so Landlock governs no file.
    NotInForce,
    /// The launch grants paths, and the running kernel has no Landlock to hold
    /// the command to them.
    Unenforced,
    /// The command reaches what the grants allow and nothing else.
    InForce,
    /// A grant names a path that holds a symbolic link, or that nothing
    /// stands at. The launch fails where it opens the grant.
    GrantUnusable,
}

impl fmt::Display for LandlockDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.state {
            LandlockState::NotInForce => f.write_str("not in force"),
            LandlockState::Unenforced => f.write_str("not enforced by this kernel"),
            LandlockState::GrantUnusable => f.write_str(
                "a grant names a path that holds a link or that nothing stands at, which \
                 fails the launch",
            ),
            LandlockState::InForce => {
                let allowed: Vec<&str> = [
                    (self.read, "read"),
                    (self.write, "write"),
                    (self.execute, "execute"),
                ]
                .into_iter()
                .filter_map(|(granted, name)| granted.then_some(name))
                .collect();
                match allowed.is_empty() {
                    true => f.write_str("no grant covers the path"),
                    false => {
                        f.write_str("allows ")?;
                        write_series(f, &allowed, " and ")
                    }
                }
            }
        }
    }
}

/// What kind of entry stands at a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub enum FileKind {
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// A device, a named pipe or a socket, which a read-only mount still lets
    /// a command write to.
    Special,
}

/// The permissions of the entry a path leads to, and the identity the command
/// would open it as. Facts, from which no verdict is worked out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct FileFacts {
    /// What kind of entry it is.
    pub kind: FileKind,
    /// Its permission bits, the set-id and sticky bits among them.
    pub mode: u32,
    /// The user that owns it, as the command sees it: the id the sandbox's
    /// identity map gives the owner, or the kernel's overflow id where the map
    /// holds none for it.
    pub uid: u32,
    /// The group that owns it, as the command sees it.
    pub gid: u32,
    /// Whether it carries an access control list, which decides ahead of its
    /// group bits.
    pub acl: bool,
    /// The user the command runs as, inside the sandbox.
    pub command_uid: u32,
    /// The group the command runs as, inside the sandbox.
    pub command_gid: u32,
}

impl fmt::Display for FileFacts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self.kind {
            FileKind::File => "a file",
            FileKind::Directory => "a directory",
            FileKind::Special => "a device, a pipe or a socket",
        };
        write!(
            f,
            "{kind} of mode {:04o}, owned by {}:{}",
            self.mode, self.uid, self.gid
        )?;
        if self.acl {
            f.write_str(", with an access control list")?;
        }
        write!(
            f,
            ", which the command opens as {}:{}",
            self.command_uid, self.command_gid
        )
    }
}

/// The device and inode of the entry at `path` on the host, which name it
/// whatever path reaches it, or `None` where it cannot be read.
#[cfg(feature = "hardening")]
fn identity(path: &Path) -> Option<(u64, u64)> {
    let entry = std::fs::symlink_metadata(path).ok()?;
    Some((entry.dev(), entry.ino()))
}

/// Whether the mount `path` is on, on the host, is read-only, and whether it
/// runs no program. A bind keeps both from its source, whatever the plan
/// adds.
fn host_flags(path: &Path) -> (bool, bool) {
    use rustix::fs::StatVfsMountFlags;

    match rustix::fs::statvfs(path) {
        Ok(mount) => (
            mount.f_flag.contains(StatVfsMountFlags::RDONLY),
            mount.f_flag.contains(StatVfsMountFlags::NOEXEC),
        ),
        Err(_) => (false, false),
    }
}

/// The ids the command sees an entry's host owner as, and the ids it runs as,
/// under the identity map of a launch of `plan`.
fn seen_ids(plan: &LaunchPlan, uid: u32, gid: u32) -> ((u32, u32), (u32, u32)) {
    // The identity the sandbox's root is presented as, where it is not 0:0.
    let presented = plan.present_as.as_ref().map(|plan| (plan.uid, plan.gid));
    let command = match (&plan.run_as, presented) {
        (Some(run_as), _) => (run_as.uid.as_raw(), run_as.gid.as_raw()),
        (None, Some(presented)) => presented,
        (None, None) => (0, 0),
    };
    if !matches!(plan.confinement, Confinement::Container) {
        // A restriction's command is the caller, among the host's own ids.
        let own = (
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
        );
        return ((uid, gid), own);
    }
    let (overflow_uid, overflow_gid) = crate::host::overflow_ids();
    let (mapped_uid, mapped_gid) = match &plan.identity {
        // The caller alone is mapped, as the sandbox's root.
        IdentityPlan::Single => (
            (uid == rustix::process::geteuid().as_raw()).then_some(0),
            (gid == rustix::process::getegid().as_raw()).then_some(0),
        ),
        IdentityPlan::Ranged { map, .. } => (
            crate::idmap::inside_id(map.uid(), uid),
            crate::idmap::inside_id(map.gid(), gid),
        ),
    };
    // The sandbox's root is seen as the presented identity, where there is one.
    let shown = |mapped: Option<u32>, presented: Option<u32>, overflow: u32| match mapped {
        Some(0) => presented.unwrap_or(0),
        Some(id) => id,
        None => overflow,
    };
    (
        (
            shown(mapped_uid, presented.map(|ids| ids.0), overflow_uid),
            shown(mapped_gid, presented.map(|ids| ids.1), overflow_gid),
        ),
        command,
    )
}

/// The facts of the entry at `host`, as a command of a launch of `plan` sees
/// them, or `None` where the entry cannot be read.
fn file_facts(plan: &LaunchPlan, host: &Path) -> Option<FileFacts> {
    let entry = std::fs::symlink_metadata(host).ok()?;
    let kind = entry.file_type();
    let kind = if kind.is_dir() {
        FileKind::Directory
    } else if kind.is_char_device() || kind.is_block_device() || kind.is_fifo() || kind.is_socket()
    {
        FileKind::Special
    } else {
        FileKind::File
    };
    let ((uid, gid), (command_uid, command_gid)) = seen_ids(plan, entry.uid(), entry.gid());
    // An empty buffer asks only whether the attribute is there.
    let acl = rustix::fs::lgetxattr(host, c"system.posix_acl_access", &mut [0u8; 0]).is_ok();
    Some(FileFacts {
        kind,
        mode: entry.mode() & 0o7777,
        uid,
        gid,
        acl,
        command_uid,
        command_gid,
    })
}

/// One Landlock grant, as an explanation weighs it against a path.
#[cfg(feature = "hardening")]
struct Grant {
    /// Whether the grant's path is the path asked about or a directory above
    /// it, by name.
    above: bool,
    /// The device and inode of what the grant names, which Landlock binds the
    /// rule to.
    identity: Option<(u64, u64)>,
    /// The `LANDLOCK_ACCESS_FS_*` rights it allows.
    access: u64,
    /// The grant, as a setup error names it.
    label: String,
}

/// What Landlock decides at a path whose chain of directories, from the entry
/// up to the top, has the identities `chain`, under `grants`.
///
/// Landlock walks up from the entry a command opens, through each mount to
/// the directory it stands on, and takes the rights of every rule bound to an
/// inode on the way. So a grant counts where it names a directory above the
/// path, and where it names the same directory by another path.
#[cfg(feature = "hardening")]
fn landlock_finding(
    plan: &LaunchPlan,
    grants: &[Grant],
    chain: &[(u64, u64)],
    directory: bool,
    unusable: bool,
) -> Finding {
    use crate::mechanism::landlock::fs_access;

    let files = fs_access::READ_FILE | fs_access::WRITE_FILE | fs_access::EXECUTE;
    let governs = plan.hardening.landlock_handled & files != 0;
    let covering: Vec<&Grant> = grants
        .iter()
        .filter(|grant| {
            grant.above
                || grant
                    .identity
                    .is_some_and(|identity| chain.contains(&identity))
        })
        .collect();
    let rights = covering
        .iter()
        .fold(0, |rights, grant| rights | grant.access);
    let (read, write) = match directory {
        true => (fs_access::READ_DIR, fs_access::MAKE_REG),
        false => (fs_access::READ_FILE, fs_access::WRITE_FILE),
    };
    let state = if !governs {
        LandlockState::NotInForce
    } else if unusable {
        LandlockState::GrantUnusable
    } else if crate::host::landlock_abi().is_none() {
        LandlockState::Unenforced
    } else {
        LandlockState::InForce
    };
    let held = state == LandlockState::InForce;
    let labels: Vec<&String> = match (held, covering.is_empty()) {
        (false, _) => Vec::new(),
        // Every grant has a part in a path that none of them covers.
        (true, true) => grants.iter().map(|grant| &grant.label).collect(),
        (true, false) => covering.iter().map(|grant| &grant.label).collect(),
    };
    Finding {
        mechanism: Mechanism::LandlockFs,
        decision: Decision::Landlock(LandlockDecision {
            state,
            read: !held || rights & read != 0,
            write: !held || rights & write != 0,
            execute: !held || rights & fs_access::EXECUTE != 0,
        }),
        settings: labels
            .into_iter()
            .map(|label| Setting::new(SettingKind::LandlockFs, label))
            .collect(),
        only_where: None,
    }
}

/// The setting that makes the root of a launch of `plan` what it is.
fn root_setting(plan: &LaunchPlan) -> Vec<Setting> {
    match &plan.root {
        RootPlan::Bind { rootfs, .. } => vec![Setting::new(
            SettingKind::Rootfs,
            frozen_path(rootfs).to_string_lossy(),
        )],
        RootPlan::Overlay { .. } => vec![Setting::new(SettingKind::Overlay, "")],
        RootPlan::Empty => vec![Setting::new(SettingKind::EmptyRootfs, "true")],
        RootPlan::HostReadOnly => vec![Setting::new(SettingKind::HostRootfs, "true")],
        RootPlan::Host => Vec::new(),
    }
}

/// The setting the `at`th mount op of `plan` came from.
fn op_setting(plan: &LaunchPlan, at: usize) -> Vec<Setting> {
    plan.op_origins.get(at).cloned().into_iter().collect()
}

/// What a launch of `plan` would decide about the path `query` names.
pub(crate) fn explain(plan: &LaunchPlan, query: &PathQuery) -> Explanation {
    let findings = match plan.confinement {
        Confinement::Container => in_sandbox(plan, query),
        #[cfg(feature = "hardening")]
        Confinement::Restriction => on_host(plan, query),
    };
    let verdict = verdict(&findings);
    Explanation {
        subject: Subject::Path(query.clone()),
        findings,
        verdict,
    }
}

/// A finding of where a path leads, to a directory or not.
fn landing(kind: LandingKind, resolved: Option<PathBuf>, host: Option<PathBuf>) -> Finding {
    Finding {
        mechanism: Mechanism::Landing,
        decision: Decision::Leads(PathLanding {
            kind,
            resolved,
            host,
            directory: false,
        }),
        settings: Vec::new(),
        only_where: None,
    }
}

/// The findings of a path of a sandbox.
fn in_sandbox(plan: &LaunchPlan, query: &PathQuery) -> Vec<Finding> {
    let ops = &plan.ops[..];
    let landings = Landings::read(ops, &plan.root);
    let reached = match landings.reached(ops, &query.target) {
        Ok(reached) => reached,
        Err(Unreached::Loops) => return vec![landing(LandingKind::Loops, None, None)],
        Err(Unreached::Unread) => return vec![landing(LandingKind::Unread, None, None)],
    };
    let hidden = reached
        .within
        .and_then(|at| ops.get(at))
        .is_some_and(|op| matches!(op.action, MountAction::Hide { .. }));
    let kind = match reached.stands {
        _ if hidden => LandingKind::Hidden,
        Stands::Nothing => LandingKind::Missing,
        Stands::Unseen => LandingKind::Unseen,
        Stands::Directory | Stands::Other if reached.host.is_some() => LandingKind::Host,
        Stands::Directory | Stands::Other => LandingKind::Own,
    };
    let mut led = landing(
        kind,
        Some(sandbox_path(&reached.path)),
        reached.host.clone(),
    );
    led.settings = match reached.within {
        Some(at) => op_setting(plan, at),
        None => root_setting(plan),
    };
    if let Decision::Leads(led) = &mut led.decision {
        led.directory = reached.stands == Stands::Directory;
    }
    let mut findings = vec![led];
    if matches!(kind, LandingKind::Hidden | LandingKind::Missing) {
        return findings;
    }

    let (read_only, noexec) = landings.flagged(ops, &plan.root, &reached);
    let (host_read_only, host_noexec) = reached.host.as_deref().map_or((false, false), host_flags);
    let by = |flagged: Option<Flagged>| match flagged {
        Some(Flagged::Op(at)) => op_setting(plan, at),
        // A root that is read-only because of what it is names itself.
        Some(Flagged::Root) => match &plan.root {
            RootPlan::Bind { .. } | RootPlan::Overlay { .. } => {
                vec![Setting::new(SettingKind::ReadOnlyRootfs, "true")]
            }
            _ => root_setting(plan),
        },
        None => Vec::new(),
    };
    let mut settings = by(read_only);
    // A writable bind, an overlay or a tmpfs of the profile's runs no program
    // where the launch lets no writable mount run one, which is the setting
    // to name beside the mount's own.
    let by_the_posture = plan.noexec_writable
        && matches!(noexec, Some(Flagged::Op(at)) if matches!(
            ops.get(at).map(|op| &op.action),
            Some(MountAction::Bind { .. } | MountAction::Overlay { .. } | MountAction::Tmpfs { .. })
        ));
    let posture = by_the_posture.then(|| Setting::new(SettingKind::NoexecWritable, "true"));
    for setting in by(noexec).into_iter().chain(posture) {
        if !settings.contains(&setting) {
            settings.push(setting);
        }
    }
    findings.push(Finding {
        mechanism: Mechanism::Mount,
        decision: Decision::Mount(MountDecision {
            read_only: read_only.is_some() || host_read_only,
            noexec: noexec.is_some() || host_noexec,
        }),
        settings,
        only_where: None,
    });

    #[cfg(feature = "hardening")]
    findings.push(sandbox_landlock(plan, &landings, &reached));
    if let Some(facts) = reached
        .host
        .as_deref()
        .and_then(|host| file_facts(plan, host))
    {
        findings.push(Finding {
            mechanism: Mechanism::File,
            decision: Decision::File(facts),
            settings: Vec::new(),
            only_where: None,
        });
    }
    findings
}

/// What Landlock decides at `reached`, a path of a sandbox.
///
/// A sandbox's grant names a path of the sandbox, which the launch opens after
/// the pivot without following a link. So each is looked up as the path asked
/// about is, and one that leads through a link, or to nothing, is one the
/// launch fails at.
#[cfg(feature = "hardening")]
fn sandbox_landlock(
    plan: &LaunchPlan,
    landings: &Landings,
    reached: &crate::spec::Reached,
) -> Finding {
    use std::os::unix::ffi::OsStrExt;

    use crate::spec::covers;

    let ops = &plan.ops[..];
    let hardening = &plan.hardening;
    let mut unusable = false;
    let grants: Vec<Grant> = (hardening.landlock.iter().zip(&hardening.landlock_labels))
        .map(|(rule, label)| {
            let named = frozen_path(&rule.path);
            let target = match named == Path::new("/") {
                true => Ok(CString::default()),
                false => sandbox_target(named),
            };
            let granted = target.ok().and_then(|target| {
                let granted = landings.reached(ops, &target).ok()?;
                let stands = matches!(granted.stands, Stands::Directory | Stands::Other);
                (granted.path == target && stands).then_some(granted)
            });
            unusable |= granted.is_none();
            Grant {
                above: granted
                    .as_ref()
                    .is_some_and(|granted| covers(&granted.path, &reached.path)),
                identity: granted.and_then(|granted| identity(granted.host.as_deref()?)),
                access: rule.access,
                label: label.clone(),
            }
        })
        .collect();
    // The directories from the entry up to the top, each where the sandbox
    // shows it from.
    let chain: Vec<(u64, u64)> = frozen_path(&reached.path)
        .ancestors()
        .filter_map(|above| {
            let host = match above == frozen_path(&reached.path) {
                true => reached.host.clone(),
                false => CString::new(above.as_os_str().as_bytes())
                    .ok()
                    .and_then(|above| landings.reached(ops, &above).ok()?.host),
            };
            identity(&host?)
        })
        .collect();
    let directory = reached.stands == Stands::Directory;
    landlock_finding(plan, &grants, &chain, directory, unusable)
}

/// The findings of a path of the host's, for a restriction, whose command
/// sees the host's own tree.
#[cfg(feature = "hardening")]
fn on_host(plan: &LaunchPlan, query: &PathQuery) -> Vec<Finding> {
    use std::io::ErrorKind;

    let host = match std::fs::canonicalize(&query.path) {
        Ok(host) => host,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return vec![landing(LandingKind::Missing, None, None)];
        }
        // What `canonicalize` reports of a loop has no stable kind.
        Err(err) if err.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) => {
            return vec![landing(LandingKind::Loops, None, None)];
        }
        Err(_) => return vec![landing(LandingKind::Unread, None, None)],
    };
    let mut led = landing(LandingKind::Host, Some(host.clone()), Some(host.clone()));
    if let Decision::Leads(led) = &mut led.decision {
        led.directory = host.is_dir();
    }
    let mut findings = vec![led];
    let (read_only, noexec) = host_flags(&host);
    findings.push(Finding {
        mechanism: Mechanism::Mount,
        decision: Decision::Mount(MountDecision { read_only, noexec }),
        settings: Vec::new(),
        only_where: None,
    });
    let hardening = &plan.hardening;
    // A restriction's grants are canonical paths of the host's, frozen at the
    // build.
    let grants: Vec<Grant> = (hardening.landlock.iter().zip(&hardening.landlock_labels))
        .map(|(rule, label)| {
            let granted = frozen_path(&rule.path);
            Grant {
                above: host.starts_with(granted),
                identity: identity(granted),
                access: rule.access,
                label: label.clone(),
            }
        })
        .collect();
    let chain: Vec<(u64, u64)> = host.ancestors().filter_map(identity).collect();
    findings.push(landlock_finding(
        plan,
        &grants,
        &chain,
        host.is_dir(),
        false,
    ));
    if let Some(facts) = file_facts(plan, &host) {
        findings.push(Finding {
            mechanism: Mechanism::File,
            decision: Decision::File(facts),
            settings: Vec::new(),
            only_where: None,
        });
    }
    findings
}

/// What the findings of a path come to.
///
/// A path that leads nowhere, to nothing, or to what is hidden is refused
/// whole. Otherwise each way of opening it is refused or not on its own: a
/// write by a read-only mount, an execute by a mount that runs no program, and
/// any of the three by a right Landlock does not grant. The mount is asked
/// first, as the kernel asks it. The entry's own permissions are not asked.
fn verdict(findings: &[Finding]) -> Verdict {
    let mut kind = None;
    let mut directory = false;
    let mut mount = None;
    let mut landlock = None;
    let mut entry = None;
    for (at, finding) in findings.iter().enumerate() {
        match &finding.decision {
            Decision::Leads(led) => (kind, directory) = (Some(led.kind), led.directory),
            Decision::Mount(flags) => mount = Some((at, *flags)),
            Decision::Landlock(rights) => landlock = Some((at, *rights)),
            Decision::File(facts) => entry = Some(facts.kind),
            _ => {}
        }
    }
    match kind {
        Some(LandingKind::Hidden | LandingKind::Missing | LandingKind::Loops) => {
            return Verdict::Refused { by: 0 };
        }
        Some(LandingKind::Unseen | LandingKind::Unread) | None => {
            return Verdict::Depends {
                on: vec![DependsOn::Contents],
            };
        }
        Some(LandingKind::Host | LandingKind::Own) => {}
    }
    if let Some((by, rights)) = landlock
        && rights.state == LandlockState::GrantUnusable
    {
        return Verdict::FailsLaunch { by };
    }
    let mut refused = Vec::new();
    let mut refuse = |access, by| {
        refused.push(AccessRefusal { access, by });
    };
    // No program is a directory, and a device, a pipe or a socket takes a
    // write whatever its mount.
    let runs = !directory;
    let by_mount = |access| match (mount, access) {
        (Some((by, flags)), PathAccess::Write) => {
            (flags.read_only && entry != Some(FileKind::Special)).then_some(by)
        }
        (Some((by, flags)), PathAccess::Execute) => flags.noexec.then_some(by),
        _ => None,
    };
    let by_landlock = |access| {
        let (by, rights) = landlock?;
        let granted = match access {
            PathAccess::Read => rights.read,
            PathAccess::Write => rights.write,
            PathAccess::Execute => rights.execute,
        };
        (!granted).then_some(by)
    };
    for access in [PathAccess::Read, PathAccess::Write, PathAccess::Execute] {
        if access == PathAccess::Execute && !runs {
            continue;
        }
        if let Some(by) = by_mount(access).or_else(|| by_landlock(access)) {
            refuse(access, by);
        }
    }
    match refused.is_empty() {
        true => Verdict::NotRefused,
        false => Verdict::Partly { refused },
    }
}

/// Writes the verdict of a path's explanation as a sentence without its full
/// stop.
pub(super) fn write_verdict(explanation: &Explanation, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let mechanism = |at: usize| explanation.finding(at).map(|finding| finding.mechanism);
    match &explanation.verdict {
        Verdict::Refused { .. } => {
            let kind = explanation.findings.iter().find_map(|finding| {
                let Decision::Leads(led) = &finding.decision else {
                    return None;
                };
                Some(led.kind)
            });
            f.write_str(match kind {
                Some(LandingKind::Hidden) => "refused: what the host holds there is hidden",
                Some(LandingKind::Missing) => "refused: nothing stands there",
                Some(LandingKind::Loops) => "refused: the path's links loop",
                _ => "refused",
            })
        }
        Verdict::NotRefused => f.write_str(
            "not refused by the launch, which leaves the rest to the entry's own permissions",
        ),
        Verdict::Partly { refused } => {
            for (at, refusal) in refused.iter().enumerate() {
                if at > 0 {
                    f.write_str("; ")?;
                }
                write!(f, "{} is refused", refusal.access)?;
                if let Some(mechanism) = mechanism(refusal.by) {
                    write!(f, ", by {mechanism}")?;
                }
            }
            Ok(())
        }
        Verdict::Depends { on } => {
            f.write_str("decided at launch, by ")?;
            write_series(f, on, " and ")
        }
        Verdict::FailsLaunch { .. } => {
            f.write_str("the launch fails: Landlock cannot open one of its grants")
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;
    use crate::{Cage, CageBuilder};

    /// A tree holding `data.txt`, `sub/inner.txt`, a link `link` to the first,
    /// a link `out` that leaves the tree for `/other/far.txt`, and a link
    /// `round` to itself.
    fn tree(name: &str) -> Scratch {
        let tree = Scratch::new(name);
        fs::create_dir(tree.join("sub")).expect("a directory");
        fs::write(tree.join("data.txt"), b"data").expect("a file");
        fs::write(tree.join("sub/inner.txt"), b"inner").expect("a file");
        symlink("data.txt", tree.join("link")).expect("a link");
        symlink("/other/far.txt", tree.join("out")).expect("a link");
        symlink("round", tree.join("round")).expect("a link");
        tree
    }

    /// A sandbox on an empty root.
    fn empty() -> CageBuilder {
        Cage::builder().empty_rootfs().command("/bin/true")
    }

    /// What a launch of `builder` decides about `path`.
    fn explained(builder: CageBuilder, path: &str) -> Explanation {
        let cage = builder.build().expect("the sandbox builds");
        cage.explain_path(&path.parse().expect("a path"))
    }

    /// Where the explanation says the path leads.
    fn led(explanation: &Explanation) -> &PathLanding {
        match &explanation.findings[0].decision {
            Decision::Leads(landing) => landing,
            other => panic!("{other:?} is no landing"),
        }
    }

    /// The finding of `mechanism`, and its place.
    fn found(explanation: &Explanation, mechanism: Mechanism) -> Option<(usize, &Finding)> {
        (explanation.findings.iter().enumerate())
            .find(|(_, finding)| finding.mechanism == mechanism)
    }

    /// The settings of the finding of `mechanism`, as text.
    fn settings(explanation: &Explanation, mechanism: Mechanism) -> Vec<String> {
        let (_, finding) = found(explanation, mechanism)
            .unwrap_or_else(|| panic!("no finding of {mechanism}:\n{explanation}"));
        finding.settings.iter().map(ToString::to_string).collect()
    }

    /// The ways of opening the path that are refused, each with the mechanism
    /// that refuses it.
    fn refused(explanation: &Explanation) -> Vec<(PathAccess, Mechanism)> {
        match &explanation.verdict {
            Verdict::NotRefused => Vec::new(),
            Verdict::Partly { refused } => refused
                .iter()
                .map(|refusal| (refusal.access, explanation.findings[refusal.by].mechanism))
                .collect(),
            other => panic!("{other:?} is no verdict by access:\n{explanation}"),
        }
    }

    #[test]
    fn a_query_is_an_absolute_path_that_climbs_nowhere() {
        let query: PathQuery = "/work/.git/config".parse().expect("a path");
        assert_eq!(query.path(), Path::new("/work/.git/config"));
        assert_eq!(query.to_string(), "/work/.git/config");
        assert_eq!(query.target.as_c_str(), c"work/.git/config");
        assert_eq!(
            PathQuery::new("/").expect("the root").target.as_c_str(),
            c""
        );
        for refused in ["", "work", "./work", "/work/../etc", "/a\0b"] {
            let error = refused.parse::<PathQuery>().expect_err(refused);
            assert_eq!(error.text(), refused);
            assert!(error.to_string().contains("is no path to explain"));
        }
        // A `.` and a doubled slash name the directory they stand in.
        let dotted: PathQuery = "/work/./x//y".parse().expect("a path");
        assert_eq!(dotted.target.as_c_str(), c"work/x/y");
        for text in ["/", "/a", "/a/b", "a", "", "/a//b", "/a/./b", "/\u{e9}"] {
            exercise(text.as_bytes());
        }
    }

    #[test]
    fn a_path_leads_through_its_links_to_an_entry_of_the_host_s() {
        let tree = tree("explain-path-leads");
        let other = Scratch::new("explain-path-other");
        fs::write(other.join("far.txt"), b"far").expect("a file");
        let bound = || empty().bind(&*tree, "/work").bind(&*other, "/other");

        let direct = explained(bound(), "/work/data.txt");
        let landing = led(&direct);
        assert_eq!(landing.kind, LandingKind::Host);
        assert_eq!(
            landing.resolved.as_deref(),
            Some(Path::new("/work/data.txt"))
        );
        assert_eq!(landing.host, Some(tree.join("data.txt")));
        assert_eq!(settings(&direct, Mechanism::Landing), ["bind: /work"]);
        assert_eq!(direct.verdict, Verdict::NotRefused);

        // A link inside the tree, and one that leaves it for another mount.
        let linked = explained(bound(), "/work/link");
        assert_eq!(led(&linked), led(&direct));
        let left = explained(bound(), "/work/out");
        assert_eq!(led(&left).host, Some(other.join("far.txt")));
        assert_eq!(
            led(&left).resolved.as_deref(),
            Some(Path::new("/other/far.txt"))
        );
        assert_eq!(settings(&left, Mechanism::Landing), ["bind: /other"]);

        // A later mount at a path beneath an earlier one is the one in view.
        let over = explained(bound().bind(&*other, "/work/sub"), "/work/sub/far.txt");
        assert_eq!(led(&over).host, Some(other.join("far.txt")));
        assert_eq!(settings(&over, Mechanism::Landing), ["bind: /work/sub"]);

        let text = direct.to_string();
        assert!(
            text.starts_with(&format!(
                "path /work/data.txt\n  leads to   {} on the host, /work/data.txt in the sandbox \
                 [bind: /work]\n  the mount  writable\n",
                tree.join("data.txt").display()
            )),
            "{text}"
        );
        assert!(
            text.ends_with(
                "verdict    not refused by the launch, which leaves the rest to the entry's own \
                 permissions"
            ),
            "{text}"
        );
    }

    #[test]
    fn a_path_that_ends_at_nothing_is_refused_whole() {
        let tree = tree("explain-path-nothing");
        let bound = || empty().bind(&*tree, "/work");
        let said = |builder: CageBuilder, path: &str, kind: LandingKind, ends: &str| {
            let explanation = explained(builder, path);
            assert_eq!(led(&explanation).kind, kind, "{path}");
            assert_eq!(explanation.verdict, Verdict::Refused { by: 0 }, "{path}");
            assert_eq!(explanation.findings.len(), 1, "{path}");
            assert!(explanation.to_string().ends_with(ends), "{explanation}");
        };
        said(
            bound(),
            "/work/absent",
            LandingKind::Missing,
            "refused: nothing stands there",
        );
        // Nothing of the host's is where the sandbox mounts nothing.
        said(
            bound(),
            "/home",
            LandingKind::Missing,
            "refused: nothing stands there",
        );
        said(
            bound(),
            "/work/round",
            LandingKind::Loops,
            "refused: the path's links loop",
        );
        // A hidden file, reached by its own name and through a link, and what
        // lies beneath a hidden directory.
        let hidden = "refused: what the host holds there is hidden";
        let hiding = || bound().hide("/work/data.txt").hide("/work/sub");
        for path in [
            "/work/data.txt",
            "/work/link",
            "/work/sub",
            "/work/sub/inner.txt",
        ] {
            said(hiding(), path, LandingKind::Hidden, hidden);
        }
        let by_name = explained(hiding(), "/work/link");
        assert_eq!(
            settings(&by_name, Mechanism::Landing),
            ["hide: /work/data.txt"]
        );
        let by_pattern = explained(bound().hide_matching("/work", ["*.txt"]), "/work/link");
        assert_eq!(led(&by_pattern).kind, LandingKind::Hidden);
        assert_eq!(
            settings(&by_pattern, Mechanism::Landing),
            ["hide_matching: /work"]
        );
    }

    #[test]
    fn a_mount_refuses_a_write_where_it_is_read_only_and_a_run_where_it_runs_nothing() {
        let tree = tree("explain-path-mount");
        let by_mount = |access| (access, Mechanism::Mount);

        let read_only = explained(empty().bind_ro(&*tree, "/work"), "/work/data.txt");
        assert_eq!(refused(&read_only), [by_mount(PathAccess::Write)]);
        assert_eq!(settings(&read_only, Mechanism::Mount), ["bind: /work"]);
        assert!(
            read_only
                .to_string()
                .ends_with("verdict    a write is refused, by the mount"),
            "{read_only}"
        );

        // A path made read-only inside a writable bind, and one beside it.
        let part = || empty().bind(&*tree, "/work").read_only("/work/sub");
        let inside = explained(part(), "/work/sub/inner.txt");
        assert_eq!(refused(&inside), [by_mount(PathAccess::Write)]);
        assert_eq!(
            settings(&inside, Mechanism::Mount),
            ["read_only: /work/sub"]
        );
        assert_eq!(settings(&inside, Mechanism::Landing), ["bind: /work"]);
        assert_eq!(refused(&explained(part(), "/work/data.txt")), []);

        // Where no writable mount runs a program, a writable bind runs none,
        // and a directory is no program to refuse.
        let posture = || empty().noexec_writable(true).bind(&*tree, "/work");
        let file = explained(posture(), "/work/data.txt");
        assert_eq!(refused(&file), [by_mount(PathAccess::Execute)]);
        assert_eq!(
            settings(&file, Mechanism::Mount),
            ["bind: /work", "noexec_writable: true"]
        );
        assert_eq!(refused(&explained(posture(), "/work/sub")), []);

        // The root of the sandbox's own is read-only, and its /tmp is not.
        let root = explained(empty(), "/");
        assert_eq!(led(&root).kind, LandingKind::Own);
        assert_eq!(refused(&root), [by_mount(PathAccess::Write)]);
        assert_eq!(settings(&root, Mechanism::Mount), ["empty_rootfs: true"]);
        let tmp = explained(empty(), "/tmp");
        assert_eq!(led(&tmp).kind, LandingKind::Own);
        assert_eq!(settings(&tmp, Mechanism::Landing), ["mount_tmp: true"]);
        assert_eq!(refused(&tmp), []);
        // It holds only what a launch puts in it.
        let made = explained(empty(), "/tmp/made");
        assert_eq!(made.verdict, Verdict::Refused { by: 0 });
    }

    #[test]
    fn a_filesystem_the_build_cannot_read_leaves_the_verdict_to_the_launch() {
        let status = explained(empty(), "/proc/self/status");
        assert_eq!(led(&status).kind, LandingKind::Unseen);
        assert_eq!(
            status.verdict,
            Verdict::Depends {
                on: vec![DependsOn::Contents]
            }
        );
        assert!(
            status
                .to_string()
                .ends_with("decided at launch, by what the filesystem there holds"),
            "{status}"
        );
    }

    #[test]
    fn the_entry_s_own_permissions_are_stated_as_the_command_sees_them() {
        let tree = tree("explain-path-facts");
        let data = tree.join("data.txt");
        fs::set_permissions(&data, fs::Permissions::from_mode(0o640)).expect("a mode");
        let explanation = explained(empty().bind(&*tree, "/work"), "/work/data.txt");
        let (_, finding) = found(&explanation, Mechanism::File).expect("the entry's facts");
        let Decision::File(facts) = &finding.decision else {
            panic!("the entry's facts:\n{explanation}");
        };
        // The caller is the sandbox's root, and so is the owner of what the
        // caller made.
        assert_eq!(
            (facts.kind, facts.mode, facts.uid, facts.gid),
            (FileKind::File, 0o640, 0, 0)
        );
        assert_eq!((facts.command_uid, facts.command_gid), (0, 0));
        assert!(!facts.acl);
        assert!(
            finding
                .decision
                .to_string()
                .starts_with("a file of mode 0640, owned by 0:0, which the command opens as 0:0"),
            "{explanation}"
        );
        let directory = explained(empty().bind(&*tree, "/work"), "/work/sub");
        let (_, finding) = found(&directory, Mechanism::File).expect("the entry's facts");
        assert!(
            matches!(&finding.decision, Decision::File(facts) if facts.kind == FileKind::Directory)
        );
        // A tree of the launch's own has no entry on the host to state.
        assert!(found(&explained(empty(), "/tmp"), Mechanism::File).is_none());
    }

    #[cfg(feature = "serde")]
    #[test]
    fn a_path_s_explanation_serializes_every_key() {
        let tree = tree("explain-path-serde");
        let explanation = explained(empty().bind_ro(&*tree, "/work"), "/work/data.txt");
        let rendered = toml::to_string(&explanation).expect("the explanation serializes");
        let keys = crate::spec::fixture::profile_keys(&rendered);
        // The Landlock finding is there only with the hardening layer.
        let keys: Vec<&str> = keys
            .iter()
            .map(String::as_str)
            .filter(|key| !key.starts_with("findings[].decision.landlock"))
            .collect();
        assert_eq!(
            keys,
            [
                "findings",
                "findings[].decision",
                "findings[].decision.file",
                "findings[].decision.file.acl",
                "findings[].decision.file.command-gid",
                "findings[].decision.file.command-uid",
                "findings[].decision.file.gid",
                "findings[].decision.file.kind",
                "findings[].decision.file.mode",
                "findings[].decision.file.uid",
                "findings[].decision.leads",
                "findings[].decision.leads.directory",
                "findings[].decision.leads.host",
                "findings[].decision.leads.kind",
                "findings[].decision.leads.resolved",
                "findings[].decision.mount",
                "findings[].decision.mount.noexec",
                "findings[].decision.mount.read-only",
                "findings[].mechanism",
                "findings[].settings",
                "findings[].settings[].kind",
                "findings[].settings[].value",
                "subject",
                "subject.path",
                "verdict",
                "verdict.partly",
                "verdict.partly.refused",
                "verdict.partly.refused[].access",
                "verdict.partly.refused[].by",
            ],
            "{rendered}"
        );
        assert!(rendered.contains("path = \"/work/data.txt\""), "{rendered}");
        assert!(rendered.contains("access = \"write\""), "{rendered}");
        assert!(rendered.contains("mechanism = \"landing\""), "{rendered}");
        assert!(rendered.contains("kind = \"host\""), "{rendered}");
    }

    /// The tests of Landlock's filesystem rights, which need the hardening
    /// layer, and a kernel with Landlock for a grant to be in force.
    #[cfg(feature = "hardening")]
    mod hardened {
        use super::*;
        use crate::{FsAccess, Restriction};

        /// Whether the kernel has Landlock, reporting the skip where it has
        /// none.
        fn landlock() -> bool {
            let there = crate::host::landlock_abi().is_some();
            if !there {
                eprintln!("skipped: the kernel offers no Landlock support");
            }
            there
        }

        /// The Landlock finding's state and the three rights.
        fn rights(explanation: &Explanation) -> (LandlockState, [bool; 3]) {
            let (_, finding) =
                found(explanation, Mechanism::LandlockFs).expect("Landlock's finding");
            match &finding.decision {
                Decision::Landlock(decision) => (
                    decision.state,
                    [decision.read, decision.write, decision.execute],
                ),
                other => panic!("{other:?} is not Landlock's"),
            }
        }

        #[test]
        fn landlock_is_not_in_force_where_the_launch_grants_no_path() {
            let tree = tree("explain-path-ungranted");
            let explanation = explained(empty().bind(&*tree, "/work"), "/work/data.txt");
            assert_eq!(
                rights(&explanation),
                (LandlockState::NotInForce, [true, true, true])
            );
            assert!(explanation.to_string().contains("Landlock   not in force"));
            assert_eq!(explanation.verdict, Verdict::NotRefused);
        }

        #[test]
        fn a_grant_covers_its_path_and_what_lies_beneath_it() {
            if !landlock() {
                return;
            }
            let tree = tree("explain-path-granted");
            let granted = || {
                empty()
                    .bind(&*tree, "/work")
                    .landlock_fs(FsAccess::READ, "/work")
                    .landlock_fs(FsAccess::WRITE, "/work/sub")
            };
            let by_landlock = |access| (access, Mechanism::LandlockFs);

            let file = explained(granted(), "/work/data.txt");
            assert_eq!(
                rights(&file),
                (LandlockState::InForce, [true, false, false])
            );
            assert_eq!(
                refused(&file),
                [
                    by_landlock(PathAccess::Write),
                    by_landlock(PathAccess::Execute)
                ]
            );
            assert_eq!(
                settings(&file, Mechanism::LandlockFs),
                ["landlock_fs: r on /work"]
            );
            assert!(
                file.to_string()
                    .contains("Landlock   allows read [landlock_fs: r on /work]"),
                "{file}"
            );
            // Both grants cover what lies beneath the second.
            let inner = explained(granted(), "/work/sub/inner.txt");
            assert_eq!(rights(&inner).1, [true, true, false]);
            assert_eq!(
                settings(&inner, Mechanism::LandlockFs),
                ["landlock_fs: r on /work", "landlock_fs: w on /work/sub"]
            );
            // A link is followed before the grants are asked.
            assert_eq!(
                rights(&explained(granted(), "/work/link")).1,
                [true, false, false]
            );
            // No grant covers the sandbox's /tmp, and every grant is why.
            let tmp = explained(granted(), "/tmp");
            assert_eq!(
                rights(&tmp),
                (LandlockState::InForce, [false, false, false])
            );
            assert_eq!(settings(&tmp, Mechanism::LandlockFs).len(), 2);
            assert_eq!(
                refused(&tmp),
                [
                    by_landlock(PathAccess::Read),
                    by_landlock(PathAccess::Write)
                ]
            );
            assert!(
                tmp.to_string().contains("no grant covers the path"),
                "{tmp}"
            );
        }

        #[test]
        fn a_read_only_mount_is_asked_before_landlock() {
            if !landlock() {
                return;
            }
            let tree = tree("explain-path-both");
            let both = empty()
                .bind_ro(&*tree, "/work")
                .landlock_fs(FsAccess::READ, "/work");
            let file = explained(both, "/work/data.txt");
            assert_eq!(
                refused(&file),
                [
                    (PathAccess::Write, Mechanism::Mount),
                    (PathAccess::Execute, Mechanism::LandlockFs)
                ]
            );
            assert!(
                file.to_string().ends_with(
                    "a write is refused, by the mount; an execute is refused, by Landlock"
                ),
                "{file}"
            );
        }

        #[test]
        fn a_grant_reaches_the_same_directory_by_another_name() {
            if !landlock() {
                return;
            }
            // Landlock binds a rule to the directory, whichever mount shows it.
            let tree = tree("explain-path-alias");
            let twice = empty()
                .bind(&*tree, "/work")
                .bind(&*tree, "/again")
                .landlock_fs(FsAccess::READ, "/work");
            let alias = explained(twice, "/again/sub/inner.txt");
            assert_eq!(
                rights(&alias),
                (LandlockState::InForce, [true, false, false])
            );
            assert_eq!(
                settings(&alias, Mechanism::LandlockFs),
                ["landlock_fs: r on /work"]
            );
        }

        #[test]
        fn a_grant_through_a_link_or_to_nothing_fails_the_launch() {
            let tree = tree("explain-path-unusable");
            for grant in ["/work/link", "/work/absent"] {
                let unusable = empty()
                    .bind(&*tree, "/work")
                    .landlock_fs(FsAccess::READ, grant);
                let explanation = explained(unusable, "/work/data.txt");
                assert_eq!(
                    rights(&explanation).0,
                    LandlockState::GrantUnusable,
                    "{grant}"
                );
                let (at, _) = found(&explanation, Mechanism::LandlockFs).expect("found");
                assert_eq!(explanation.verdict, Verdict::FailsLaunch { by: at });
                assert!(
                    explanation
                        .to_string()
                        .ends_with("the launch fails: Landlock cannot open one of its grants"),
                    "{explanation}"
                );
            }
        }

        #[test]
        fn a_restriction_s_path_is_the_host_s_own() {
            if !landlock() {
                return;
            }
            let tree = tree("explain-path-restricted");
            let canonical = fs::canonicalize(&*tree).expect("the tree is there");
            let restriction = Restriction::builder()
                .command("/bin/true")
                .landlock_fs(FsAccess::READ, &*tree)
                .build()
                .expect("the restriction builds");
            let explain = |path: &Path| {
                restriction.explain_path(&PathQuery::new(path).expect("an absolute path"))
            };
            let file = explain(&tree.join("link"));
            let landing = led(&file);
            assert_eq!(landing.kind, LandingKind::Host);
            assert_eq!(landing.host, Some(canonical.join("data.txt")));
            assert_eq!(
                rights(&file),
                (LandlockState::InForce, [true, false, false])
            );
            assert!(found(&file, Mechanism::File).is_some());
            // A path no grant covers, one that is not there, and a loop.
            let outside = explain(Path::new("/etc"));
            assert_eq!(rights(&outside).1, [false, false, false]);
            let absent = explain(&tree.join("absent"));
            assert_eq!(led(&absent).kind, LandingKind::Missing);
            assert_eq!(absent.verdict, Verdict::Refused { by: 0 });
            assert_eq!(led(&explain(&tree.join("round"))).kind, LandingKind::Loops);
        }
    }
}
