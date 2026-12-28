//! The mounts a caller configures over the root: binds, symbolic links,
//! hidden and read-only paths, overlays, and raw mounts, each a value the
//! builder takes and a profile names.

use std::path::{Path, PathBuf};

/// A raw mount operation, for options the typed profile does not model yet.
///
/// A raw mount is passed to the kernel as given: the source, filesystem
/// type, flags, and data string go into the `mount` syscall verbatim, and a
/// refused mount surfaces as a setup error naming this mount. Only the
/// target is validated and confined — it must be a normal absolute path,
/// resolved inside the rootfs, and missing directories along it are
/// created.
///
/// Raw mounts and bind mounts share one sequence, applied in the order they
/// are configured.
///
/// # Example
///
/// ```
/// use ferroday_cage::RawMount;
///
/// // MS_NOSUID | MS_NODEV | MS_NOEXEC
/// let sysfs = RawMount::new("/sys").fstype("sysfs").flags(0xE);
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case", deny_unknown_fields)
)]
pub struct RawMount {
    /// The mount target, an absolute path inside the sandbox.
    pub(super) target: PathBuf,
    /// The mount source, passed to the kernel verbatim.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub(super) source: Option<PathBuf>,
    /// The filesystem type.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub(super) fstype: Option<String>,
    /// Mount flags: the kernel's raw `MS_*` bits.
    #[cfg_attr(feature = "serde", serde(default))]
    pub(super) flags: u64,
    /// The filesystem data string.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub(super) data: Option<String>,
}

impl RawMount {
    /// Returns a raw mount of the given target, an absolute path inside the
    /// sandbox.
    pub fn new(target: impl AsRef<Path>) -> RawMount {
        RawMount {
            target: target.as_ref().to_path_buf(),
            source: None,
            fstype: None,
            flags: 0,
            data: None,
        }
    }

    /// Sets the mount source, passed to the kernel verbatim.
    pub fn source(mut self, source: impl AsRef<Path>) -> RawMount {
        self.source = Some(source.as_ref().to_path_buf());
        self
    }

    /// Sets the filesystem type.
    pub fn fstype(mut self, fstype: impl Into<String>) -> RawMount {
        self.fstype = Some(fstype.into());
        self
    }

    /// Sets the mount flags: the kernel's raw `MS_*` bits.
    pub fn flags(mut self, flags: u64) -> RawMount {
        self.flags = flags;
        self
    }

    /// Sets the filesystem data string.
    pub fn data(mut self, data: impl Into<String>) -> RawMount {
        self.data = Some(data.into());
        self
    }

    /// The mount target inside the sandbox.
    pub fn get_target(&self) -> &Path {
        &self.target
    }

    /// The mount source, when one was set.
    pub fn get_source(&self) -> Option<&Path> {
        self.source.as_deref()
    }

    /// The filesystem type, when one was set.
    pub fn get_fstype(&self) -> Option<&str> {
        self.fstype.as_deref()
    }

    /// The raw `MS_*` mount flags.
    pub fn get_flags(&self) -> u64 {
        self.flags
    }

    /// The filesystem data string, when one was set.
    pub fn get_data(&self) -> Option<&str> {
        self.data.as_deref()
    }
}

/// One bind mount a sandbox carries: a host path presented at a path inside.
///
/// Added with [`CageBuilder::bind`] or [`CageBuilder::bind_ro`], or as a
/// `[[mount]]` table with `kind = "bind"` in a profile, and read back through
/// [`CageBuilder::get_binds`].
///
/// [`CageBuilder::bind`]: crate::spec::CageBuilder::bind
/// [`CageBuilder::bind_ro`]: crate::spec::CageBuilder::bind_ro
/// [`CageBuilder::get_binds`]: crate::spec::CageBuilder::get_binds
#[derive(Debug, Clone)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case", deny_unknown_fields)
)]
pub struct Bind {
    pub(super) source: PathBuf,
    pub(super) target: PathBuf,
    #[cfg_attr(feature = "serde", serde(default))]
    pub(super) read_only: bool,
    #[cfg_attr(feature = "serde", serde(default))]
    pub(super) noexec: bool,
}

impl Bind {
    /// Returns a read-write bind of `source`, a host path, at `target`, an
    /// absolute path inside the sandbox.
    ///
    /// [`CageBuilder::bind`] and [`CageBuilder::bind_ro`] are the ordinary way
    /// to add one. This constructor is for a consumer assembling a
    /// [`Mount`] sequence directly, which [`CageBuilder::mount`] and
    /// [`CageBuilder::mounts`] add.
    ///
    /// [`CageBuilder::bind`]: crate::spec::CageBuilder::bind
    /// [`CageBuilder::bind_ro`]: crate::spec::CageBuilder::bind_ro
    /// [`CageBuilder::mount`]: crate::spec::CageBuilder::mount
    /// [`CageBuilder::mounts`]: crate::spec::CageBuilder::mounts
    pub fn new(source: impl AsRef<Path>, target: impl AsRef<Path>) -> Bind {
        Bind {
            source: source.as_ref().to_path_buf(),
            target: target.as_ref().to_path_buf(),
            read_only: false,
            noexec: false,
        }
    }

    /// Sets whether the bind is remounted read-only.
    pub fn read_only(mut self, read_only: bool) -> Bind {
        self.read_only = read_only;
        self
    }

    /// Sets whether the bind is `noexec`, so that nothing in it runs (default
    /// `false`, which leaves the bind the flags its source has on the host).
    ///
    /// Executing a file the bind shows then fails with `EACCES`, and mapping one
    /// executable, as a dynamic loader does, with `EPERM`. It takes in every
    /// mount beneath the source, and the command cannot clear it, as it cannot
    /// clear a [read-only bind's](crate::spec::CageBuilder::bind_ro) flag. A
    /// mount declared after it, at a path beneath it, keeps its own flags.
    ///
    /// With [`read_only`](Self::read_only) it is how a sandbox is handed input
    /// that is data and nothing else:
    ///
    /// ```no_run
    /// use ferroday_cage::{Bind, Cage, Mount};
    ///
    /// # fn main() -> ferroday_cage::Result<()> {
    /// let input = Bind::new("/srv/inbox/report.pdf", "/in/report.pdf")
    ///     .read_only(true)
    ///     .noexec(true);
    /// let cage = Cage::builder()
    ///     .rootfs("/srv/rootfs/alpine")
    ///     .mount(Mount::Bind(input))
    ///     .command("/usr/bin/pdftotext")
    ///     .args(["/in/report.pdf", "-"])
    ///     .build()?;
    /// # let _ = cage;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The flag is on this mount and not on the files. What the command reads
    /// here it can copy to a mount that runs programs, and another mount that
    /// shows the same files runs them.
    /// [`CageBuilder::noexec_writable`](crate::spec::CageBuilder::noexec_writable)
    /// closes the first, and makes every writable bind `noexec` whatever this
    /// says. An interpreter reads a script here as it reads any file.
    ///
    /// It needs Linux 5.12: below it, a launch fails at
    /// [`SetupStep::NoexecMount`](crate::SetupStep::NoexecMount).
    pub fn noexec(mut self, noexec: bool) -> Bind {
        self.noexec = noexec;
        self
    }

    /// The host path the bind presents.
    pub fn get_source(&self) -> &Path {
        &self.source
    }

    /// The path inside the sandbox it is presented at.
    pub fn get_target(&self) -> &Path {
        &self.target
    }

    /// Whether the bind is remounted read-only.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Whether the bind is [`noexec`](Self::noexec) by its own setting.
    pub fn is_noexec(&self) -> bool {
        self.noexec
    }
}

/// One symbolic link a sandbox creates: a link at a path inside, pointing at a
/// target.
///
/// Added with [`CageBuilder::symlink`], or as a `[[mount]]` table with
/// `kind = "symlink"` in a profile, and read back through
/// [`CageBuilder::get_mounts`]. It takes its place in the mount sequence, so a
/// link is made after the mounts declared before it and before those declared
/// after. That is what lays out the links of a root composed from binds, such
/// as `/bin` pointing at `usr/bin` beside a bind of the host's `/usr`.
///
/// The link is made in whatever holds its path at that point: an
/// [empty root](crate::spec::CageBuilder::empty_rootfs), a tmpfs mounted
/// earlier, or a plain rootfs on the host, where it stays after the sandbox
/// exits. A path that already holds a link with the same target is left as it
/// is, so a sandbox over a persistent rootfs launches again. Anything else at
/// the path fails the launch.
///
/// [`CageBuilder::get_mounts`]: crate::spec::CageBuilder::get_mounts
/// [`CageBuilder::symlink`]: crate::spec::CageBuilder::symlink
#[derive(Debug, Clone)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case", deny_unknown_fields)
)]
pub struct Symlink {
    pub(super) target: PathBuf,
    pub(super) path: PathBuf,
}

impl Symlink {
    /// Returns a link at `path`, an absolute path inside the sandbox, pointing
    /// at `target`.
    ///
    /// The target is written into the link as given, in the order `ln -s`
    /// takes them. A relative target resolves from the link's directory, and
    /// an absolute one inside the sandbox, as every link the command follows
    /// does. [`CageBuilder::symlink`] is the ordinary way to add one.
    ///
    /// [`CageBuilder::symlink`]: crate::spec::CageBuilder::symlink
    pub fn new(target: impl AsRef<Path>, path: impl AsRef<Path>) -> Symlink {
        Symlink {
            target: target.as_ref().to_path_buf(),
            path: path.as_ref().to_path_buf(),
        }
    }

    /// The path the link points at, as written.
    pub fn get_target(&self) -> &Path {
        &self.target
    }

    /// The link's own path inside the sandbox.
    pub fn get_path(&self) -> &Path {
        &self.path
    }
}

/// A path inside the sandbox the command finds empty: a directory holding
/// nothing, or an empty file, either on a read-only mount.
///
/// Added with [`CageBuilder::hide`], or as a `[[mount]]` table with
/// `kind = "hide"` in a profile. It takes its place in the mount sequence, and
/// works on every kind of root.
///
/// What is at the path when the sequence reaches it decides what hides it. A
/// directory gets an empty tmpfs of the sandbox's own, mounted `nosuid`,
/// `nodev` and `noexec`, and made read-only once the mount profile is in
/// place, so a later mount can still be made beneath it: a working tree bound
/// back into a hidden home directory, for one. Anything else gets an empty
/// regular file bound over it from a tmpfs of the sandbox's own, read-only
/// from the start. Reads find nothing there, and a write fails with `EROFS`
/// wherever the file's permissions, `0644` to the sandbox's root, admit one.
///
/// A path with nothing at it, one that goes on past a file among them, hides
/// nothing and is not an error, so one list of paths serves hosts that hold
/// different subsets of them. A mount declared after it, beneath that path,
/// lands where it would with no hide: in the root, where a file target the
/// launch creates is removed once the sandbox is gone, or, on the host's own
/// root, at a target the host must already hold. A symbolic link at the path, or
/// in a directory above it, is followed as the command follows it, out of the
/// directory bound into the sandbox that holds it where it leads out, and what
/// the command finds there is hidden. An `.env` that is a link to
/// `/work/config/env` hides that file. One that leads back to itself fails the
/// launch at [`SetupStep::OpenMountTarget`](crate::SetupStep::OpenMountTarget),
/// naming the path. A path through a procfs's `self`, which leads the sandbox's
/// init and the command to different entries, is refused (see
/// [`ConfigError::MountTargetOwnProcess`](crate::ConfigError::MountTargetOwnProcess)).
///
/// A path inside a directory bound into the sandbox is the exception. Where
/// the path leads to an entry when the sandbox is built, a
/// launch that finds nothing there fails with
/// [`SetupStep::OpenMountTarget`](crate::SetupStep::OpenMountTarget), naming
/// the hide: the entry was moved or removed since, and one moved is under a
/// name the hide does not reach.
///
/// The command cannot move the entry itself, which is a mount point in the mount
/// namespace it runs in. In a tree the command can write, the launch keeps it in
/// that namespace, unless [`CageBuilder::mount_filter`] says otherwise.
///
/// A process on the host can. What is hidden is the entry the launch found, not
/// its name, so one that replaces the entry while the sandbox runs, by renaming
/// a new file over it or by removing it and making it again, leaves the new one
/// in the command's view. Many editors save a file that way. Hiding the
/// directory that holds the entry covers whatever is put in it later.
///
/// [`CageBuilder::hide`]: crate::spec::CageBuilder::hide
/// [`CageBuilder::mount_filter`]: crate::spec::CageBuilder::mount_filter
#[derive(Debug, Clone)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case", deny_unknown_fields)
)]
pub struct Hide {
    pub(super) target: PathBuf,
}

impl Hide {
    /// Hides `target`, an absolute path inside the sandbox.
    ///
    /// [`CageBuilder::hide`] is the ordinary way to add one.
    ///
    /// [`CageBuilder::hide`]: crate::spec::CageBuilder::hide
    pub fn new(target: impl AsRef<Path>) -> Hide {
        Hide {
            target: target.as_ref().to_path_buf(),
        }
    }

    /// The path inside the sandbox it hides.
    pub fn get_target(&self) -> &Path {
        &self.target
    }
}

/// Entries beneath a directory inside the sandbox left empty by name: each whose
/// name matches a pattern is hidden as [`Hide`] hides a path.
///
/// Added with [`CageBuilder::hide_matching`], or as a `[[mount]]` table with
/// `kind = "hide-matching"` in a profile. It is for the files a tree keeps its
/// credentials in by convention, wherever in the tree they are: `.env*`,
/// `.npmrc`, `.pypirc`, `.netrc`, `*.pem`.
///
/// # Which entries
///
/// [`CageBuilder::build`] reads the directory and every directory beneath it, as
/// the mounts before this one in the sequence leave them, and puts a [`Hide`] in
/// the sequence for each entry that matches. [`Cage::resolved_inputs`] lists them. An
/// entry matches by its own name, at any depth, and whatever its kind:
///
/// - A directory that matches is hidden whole, and not read further.
/// - A symbolic link that matches has what it leads to hidden, where that is in
///   the sandbox. One that leads nowhere, or back to itself, hides nothing. No
///   other link is followed.
///
/// An entry made after the build is not hidden, so a file the command creates,
/// or one that appears in the tree while it runs, is in its view whatever its
/// name. Neither is the same content under a name that does not match, such as
/// a hard link or a copy an editor left, nor a new file the host puts at a
/// hidden name while the sandbox runs, as [`Hide`] says. Inside a directory bound into the
/// sandbox, an entry the build hid that is gone when a launch looks for it fails
/// that launch, as [`Hide`] says.
///
/// # Patterns
///
/// A pattern is matched against a whole name, one byte at a time, as `fnmatch(3)`
/// does in the C locale: `*` is any run of bytes, `?` any one, `[a-z]` a set, and
/// a `\` takes the next byte as itself. A `*` takes a leading dot. Case counts.
///
/// A pattern that is empty, that holds a `/`, or that is `.` or `..` names no
/// entry, and is refused with
/// [`ConfigError::HideMatchingInvalid`](crate::ConfigError::HideMatchingInvalid),
/// as an empty list of them is. So is one with a `\` inside a set, which one
/// `fnmatch` reads as a member and another as a quote. A set needs none: a `]` is
/// a member of it where it comes first, and a `-` where it comes first or last.
///
/// # What the build cannot read
///
/// A directory missing from the sandbox hides nothing. One the build cannot list
/// or search, as this process, may hold a name that matches, so it is refused
/// with [`ConfigError::HideMatchingUnread`](crate::ConfigError::HideMatchingUnread).
/// The exception is one the command cannot search either: another user's, closed
/// to this one, in a sandbox that maps only the caller's identity. A directory
/// that is refused is left out by hiding it, ahead of this in the sequence.
///
/// The hides count among the mounts a sandbox takes, and more matches than it
/// has room for are refused with
/// [`ConfigError::HideMatchingTooMany`](crate::ConfigError::HideMatchingTooMany).
///
/// [`Cage::resolved_inputs`]: crate::spec::Cage::resolved_inputs
/// [`CageBuilder::build`]: crate::spec::CageBuilder::build
/// [`CageBuilder::hide_matching`]: crate::spec::CageBuilder::hide_matching
#[derive(Debug, Clone)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case", deny_unknown_fields)
)]
pub struct HideMatching {
    pub(super) target: PathBuf,
    pub(super) names: Vec<String>,
}

impl HideMatching {
    /// Hides what is beneath `target`, an absolute path inside the sandbox, by
    /// a name that matches any of `names`.
    ///
    /// [`CageBuilder::hide_matching`] is the ordinary way to add one.
    ///
    /// [`CageBuilder::hide_matching`]: crate::spec::CageBuilder::hide_matching
    pub fn new(
        target: impl AsRef<Path>,
        names: impl IntoIterator<Item = impl Into<String>>,
    ) -> HideMatching {
        HideMatching {
            target: target.as_ref().to_path_buf(),
            names: names.into_iter().map(Into::into).collect(),
        }
    }

    /// The directory inside the sandbox it hides entries beneath.
    pub fn get_target(&self) -> &Path {
        &self.target
    }

    /// The patterns of the names it hides.
    pub fn get_names(&self) -> &[String] {
        &self.names
    }
}

/// A path inside the sandbox made read-only where it stands: the tree at the
/// path is bound onto itself, read-only, with every mount beneath it, and its
/// name is held. On a kernel that predates `mount_setattr` (before Linux 5.12)
/// only the top mount of the tree is made read-only, and a mount beneath the
/// path keeps its own flags, as with [`CageBuilder::bind_ro`].
///
/// Added with [`CageBuilder::read_only`], or as a `[[mount]]` table with
/// `kind = "read-only"` in a profile. It takes its place in the mount
/// sequence, after the mount that brought the path, and works on every kind
/// of root. It protects a path inside a writable bind, such as a submodule's
/// `.git` file in a working tree, without naming the host path the bind came
/// from, so it holds wherever the tree is bound from.
///
/// The command cannot write the path, nor rename or remove it, which is a
/// mount point. Renaming a directory above it would carry the bind away and
/// leave the name free for a new entry, which whatever reads the tree by name
/// afterwards would read instead. So once the profile is in place, every
/// directory between the path and the nearest mount above it is bound onto
/// itself as well, and renaming or removing one fails with `EBUSY` while
/// writes inside it are as allowed as before. Each is a mount of its own, so
/// moving or linking an entry from one into another fails with `EXDEV`. A
/// failure to hold one is
/// [`SetupStep::HoldReadOnlyName`](crate::SetupStep::HoldReadOnlyName).
///
/// The kernel holds a mount point's name only from the mount namespace the mount
/// is in, so the launch keeps the command in it: wherever a path is made
/// read-only, the command changes no mount and enters no other mount namespace,
/// unless [`CageBuilder::mount_filter`] says otherwise.
///
/// The path must exist when the sequence reaches it, or the launch fails at
/// [`SetupStep::OpenMountTarget`](crate::SetupStep::OpenMountTarget): a path
/// left writable because it was missing is one the command could create. A
/// symbolic link at the path, or in a directory above it, is followed as the
/// command follows it, as every mount target's is, and a path through a
/// procfs's `self` is refused (see
/// [`ConfigError::MountTargetOwnProcess`](crate::ConfigError::MountTargetOwnProcess)).
/// What is held is where the link leads: the link itself is an entry the
/// command can replace, so a name reached through one holds only as long as the
/// link does.
///
/// All of this binds the command, and not a process on the host. One that
/// replaces the entry while the sandbox runs, by renaming a new file over it or by
/// removing it and making it again, leaves the command a writable one. Many
/// editors save a file that way. Making the directory that holds the entry
/// read-only covers whatever is put in it later.
///
/// [`CageBuilder::bind_ro`]: crate::spec::CageBuilder::bind_ro
/// [`CageBuilder::mount_filter`]: crate::spec::CageBuilder::mount_filter
/// [`CageBuilder::read_only`]: crate::spec::CageBuilder::read_only
#[derive(Debug, Clone)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case", deny_unknown_fields)
)]
pub struct ReadOnly {
    pub(super) target: PathBuf,
}

impl ReadOnly {
    /// Makes `target`, an absolute path inside the sandbox, read-only.
    ///
    /// [`CageBuilder::read_only`] is the ordinary way to add one.
    ///
    /// [`CageBuilder::read_only`]: crate::spec::CageBuilder::read_only
    pub fn new(target: impl AsRef<Path>) -> ReadOnly {
        ReadOnly {
            target: target.as_ref().to_path_buf(),
        }
    }

    /// The path inside the sandbox it makes read-only.
    pub fn get_target(&self) -> &Path {
        &self.target
    }
}

/// One mount a consumer adds to a sandbox: a bind, a raw mount, a symbolic
/// link, a hidden path, the entries a pattern names hidden, a path made
/// read-only, or an overlay.
///
/// The sandbox applies these in the order they are declared, after the
/// managed mount profile. Holding every kind in one sequence is what makes
/// that order expressible: a raw tmpfs and the binds that populate it can be
/// interleaved, which a bind-then-raw arrangement cannot express.
///
/// Added with [`CageBuilder::bind`], [`CageBuilder::bind_ro`],
/// [`CageBuilder::raw_mount`], [`CageBuilder::symlink`], [`CageBuilder::hide`],
/// [`CageBuilder::hide_matching`], [`CageBuilder::read_only`], and
/// [`CageBuilder::overlay_at`], whole with [`CageBuilder::mount`] and
/// [`CageBuilder::mounts`], or as a `[[mount]]` table in a profile, and read
/// back through [`CageBuilder::get_mounts`].
///
/// [`CageBuilder::bind`]: crate::spec::CageBuilder::bind
/// [`CageBuilder::bind_ro`]: crate::spec::CageBuilder::bind_ro
/// [`CageBuilder::get_mounts`]: crate::spec::CageBuilder::get_mounts
/// [`CageBuilder::hide`]: crate::spec::CageBuilder::hide
/// [`CageBuilder::hide_matching`]: crate::spec::CageBuilder::hide_matching
/// [`CageBuilder::mount`]: crate::spec::CageBuilder::mount
/// [`CageBuilder::mounts`]: crate::spec::CageBuilder::mounts
/// [`CageBuilder::overlay_at`]: crate::spec::CageBuilder::overlay_at
/// [`CageBuilder::raw_mount`]: crate::spec::CageBuilder::raw_mount
/// [`CageBuilder::read_only`]: crate::spec::CageBuilder::read_only
/// [`CageBuilder::symlink`]: crate::spec::CageBuilder::symlink
#[derive(Debug, Clone)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(tag = "kind", rename_all = "kebab-case")
)]
pub enum Mount {
    /// A bind mount of a host path.
    Bind(Bind),
    /// A raw mount, passed to the kernel verbatim.
    Raw(RawMount),
    /// A symbolic link, created in the sandbox's filesystem.
    Symlink(Symlink),
    /// A path the command finds empty.
    Hide(Hide),
    /// A path made read-only where it stands.
    ReadOnly(ReadOnly),
    /// An overlay mounted at a path.
    Overlay(OverlayMount),
    /// The entries beneath a directory the command finds empty, by name.
    HideMatching(HideMatching),
}

impl Mount {
    /// The path inside the sandbox the mount is established at.
    ///
    /// For a [`Symlink`](Self::Symlink) this is the link itself, not the path
    /// it points at, as [`ResolvedMount::get_target`] reports it. For a
    /// [`HideMatching`](Self::HideMatching) it is the directory whose entries are
    /// hidden, at which nothing is mounted.
    ///
    /// [`ResolvedMount::get_target`]: crate::ResolvedMount::get_target
    pub fn get_target(&self) -> &Path {
        match self {
            Mount::Bind(bind) => bind.get_target(),
            Mount::Raw(raw) => raw.get_target(),
            Mount::Symlink(symlink) => symlink.get_path(),
            Mount::Hide(hide) => hide.get_target(),
            Mount::ReadOnly(read_only) => read_only.get_target(),
            Mount::Overlay(overlay) => overlay.get_target(),
            Mount::HideMatching(matching) => matching.get_target(),
        }
    }
}

/// An overlay root: an ordered stack of read-only lower layers, and the upper
/// layer every write lands in.
///
/// Set on a builder with [`CageBuilder::overlay`]. The command sees a merged
/// view: the lowers stay pristine, while every create, modify, and delete the
/// sandbox performs lands in the upper. Discarding the upper afterward reverts
/// the sandbox's changes — the "run against a base, discard the changes" model,
/// and the basis for staging a build root of `base + increment` over a shared,
/// unmodified base.
///
/// # Example
///
/// ```no_run
/// use ferroday_cage::{Cage, Overlay};
///
/// # fn main() -> Result<(), ferroday_cage::Error> {
/// let cage = Cage::builder()
///     .overlay(
///         Overlay::new()
///             .lower("/srv/base")
///             .lower("/srv/patches")
///             .upper("/srv/scratch/run-1"),
///     )
///     .command("/bin/sh")
///     .build()?;
/// # let _ = cage;
/// # Ok(())
/// # }
/// ```
///
/// # Where the upper lives
///
/// The upper and its work directory are the one part of an overlay root the
/// library creates on the host, and they should live under a directory the
/// calling user controls, not a world-writable one such as `/var/tmp` — the same
/// requirement [`CageBuilder::rootfs`] states for a plain root.
///
/// No other user should reach the upper either. What the sandbox writes there
/// is live on the host: a file it makes setuid is setuid to the calling user
/// for anyone who can reach it, and a directory it makes world-writable is
/// theirs to write into. The missing directories above the upper and the work
/// directory are created owner-only, mode `0700`. One that already exists keeps
/// its mode.
///
/// An entry already at either path is adopted only when it is a directory
/// belonging to the calling user, and is otherwise refused with
/// [`ConfigError::OverlayDirUnowned`], so a symbolic link another user planted
/// there is never followed. That check closes the create. Each launch then
/// opens every layer without following a link, so a link put at a layer's path
/// or above it since fails the launch rather than redirecting it. Neither makes
/// a shared parent safe: a directory another user puts at a layer's path is the
/// directory a launch mounts.
///
/// [`ConfigError::OverlayDirUnowned`]: crate::ConfigError::OverlayDirUnowned
///
/// # Disjoint layers
///
/// Every layer lies outside every other: no lower, upper, or work directory is
/// another, or lies beneath one. The kernel mounts an upper or a work
/// directory beneath a lower, and every write the sandbox makes then lands in
/// that lower, so [`build`](crate::spec::CageBuilder::build) refuses the
/// overlap with [`ConfigError::OverlayLayersOverlap`] before it creates
/// anything on the host. It refuses the overlaps the kernel itself refuses at
/// mount as well.
///
/// The comparison is between the paths the launch opens. Every lower is
/// canonicalized, and the upper and the work directory are their parent's
/// canonical path joined with their own name, a parent that does not exist yet
/// resolved as it will be once created. A symbolic link above a layer is
/// therefore followed, and two spellings of one directory compare equal. A
/// directory a bind mount presents at a second path is not recognised there.
///
/// [`ConfigError::OverlayLayersOverlap`]: crate::ConfigError::OverlayLayersOverlap
///
/// # Layer order
///
/// Lowers stack base-first, the way image layers do: the first added is the
/// base, and each later one is laid over it, so a later lower shadows an earlier
/// one where both hold the same path. The first lower is also the directory the
/// overlay is mounted over, and the one the sandbox pivots into.
///
/// (The kernel takes its lowers highest-precedence-first, the reverse of this
/// order; the launch hands them over reversed to match.)
///
/// A stack holds at most 160 lowers, the base included; a longer one is refused
/// with [`ConfigError::OverlayTooManyLowers`].
///
/// [`ConfigError::OverlayTooManyLowers`]: crate::ConfigError::OverlayTooManyLowers
/// [`CageBuilder::overlay`]: crate::spec::CageBuilder::overlay
/// [`CageBuilder::rootfs`]: crate::spec::CageBuilder::rootfs
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(default, rename_all = "kebab-case", deny_unknown_fields)
)]
pub struct Overlay {
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Vec::is_empty"))]
    pub(super) lower: Vec<PathBuf>,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub(super) upper: Option<PathBuf>,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub(super) work: Option<PathBuf>,
}

impl Overlay {
    /// Returns an empty overlay, to be given at least one lower and an upper.
    pub fn new() -> Overlay {
        Overlay::default()
    }

    /// Appends a read-only lower layer, over any already added.
    ///
    /// Repeatable and ordered: the first lower is the base the overlay is
    /// mounted over, and each later one is laid over it, shadowing what an
    /// earlier lower holds at the same path. Each must exist and be a directory,
    /// exactly as [`CageBuilder::rootfs`] requires.
    ///
    /// [`CageBuilder::rootfs`]: crate::spec::CageBuilder::rootfs
    pub fn lower(mut self, path: impl AsRef<Path>) -> Overlay {
        self.lower.push(path.as_ref().to_path_buf());
        self
    }

    /// Sets the upper layer, where every write lands.
    ///
    /// Created if absent, and persists on the host after the sandbox exits: it
    /// is the caller's to keep or discard. Its filesystem must record `user.*`
    /// extended attributes, so an on-disk filesystem (ext4, xfs, btrfs) works on
    /// Linux 5.11 and later, while a tmpfs upper needs Linux 6.6.
    ///
    /// It must live under a directory the calling user controls, not a
    /// world-writable one — see [Where the upper lives](Overlay#where-the-upper-lives).
    /// The upper is also not the filesystem root: it needs a parent directory
    /// for the work directory beside it.
    pub fn upper(mut self, path: impl AsRef<Path>) -> Overlay {
        self.upper = Some(path.as_ref().to_path_buf());
        self
    }

    /// Overrides the work directory the overlay requires.
    ///
    /// By default the library manages a hidden sibling of the upper. A caller
    /// naming its own must place it on the same filesystem as the upper, which
    /// the overlay requires so it can move files between them; a work directory
    /// on another filesystem is refused at build time rather than at the mount.
    /// It carries the same parent-directory requirement the upper does — see
    /// [Where the upper lives](Overlay#where-the-upper-lives).
    ///
    /// The work area holds a directory the kernel creates mode `0`, which the
    /// calling user cannot read into. Discard a work directory named here with
    /// [`provision::Remove`](crate::provision::Remove) under the map the
    /// sandbox ran under, declining the lock: a removal it refuses escalates
    /// through that map.
    pub fn work(mut self, path: impl AsRef<Path>) -> Overlay {
        self.work = Some(path.as_ref().to_path_buf());
        self
    }

    /// The read-only lower layers, base-first.
    pub fn get_lowers(&self) -> &[PathBuf] {
        &self.lower
    }

    /// The upper layer every write lands in, when one was set.
    pub fn get_upper(&self) -> Option<&Path> {
        self.upper.as_deref()
    }

    /// The caller-named work directory, when one was set. `None` means the
    /// library manages a hidden sibling of the upper.
    pub fn get_work(&self) -> Option<&Path> {
        self.work.as_deref()
    }
}

/// An [`Overlay`] mounted at a path inside the sandbox, in a root of any kind.
///
/// The command sees the lowers merged at the target, and every write it makes
/// there lands in the upper, as in an [overlay
/// root](crate::spec::CageBuilder::overlay). It is how a sandbox on the [host's
/// own root](crate::spec::CageBuilder::host_rootfs), which no overlay root can
/// take as a lower, keeps the writes to one directory, a working tree, apart
/// from the directory itself:
///
/// ```no_run
/// use ferroday_cage::{Cage, Overlay};
///
/// # fn main() -> ferroday_cage::Result<()> {
/// let tree = "/home/user/project";
/// let cage = Cage::builder()
///     .host_rootfs()
///     .overlay_at(
///         tree,
///         Overlay::new()
///             .lower(tree)
///             .upper("/home/user/.cache/runs/1/upper"),
///     )
///     .current_dir(tree)
///     .command("/usr/bin/make")
///     .build()?;
/// # let _ = cage;
/// # Ok(())
/// # }
/// ```
///
/// Everything [`Overlay`] states holds here: where the upper lives, disjoint
/// layers, the order of the lowers, the upper's filesystem. The layers of every
/// overlay a sandbox mounts, its root among them, are disjoint from each
/// other's writable layers as well, since two overlays writing one upper, or one
/// writing into another's lower, show neither what was written.
///
/// A mount point the launch creates beneath the target, for a bind declared
/// after it, is created in the upper. An empty file made for a file bind is
/// removed again once the sandbox is gone, as in an overlay root; a directory is
/// left, as a mount point directory is everywhere.
///
/// The lowers are the caller's to leave alone while a sandbox has them
/// mounted: the kernel does not define what an overlay shows of a lower that
/// changes beneath it.
///
/// Added with [`CageBuilder::overlay_at`], or as a `[[mount]]` table with
/// `kind = "overlay"` in a profile, which names the target and the overlay's
/// keys beside it:
///
/// ```toml
/// [[mount]]
/// kind = "overlay"
/// target = "/home/user/project"
/// lower = ["/home/user/project"]
/// upper = "/home/user/.cache/runs/1/upper"
/// ```
///
/// [`CageBuilder::overlay_at`]: crate::spec::CageBuilder::overlay_at
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(from = "OverlayMountFields", into = "OverlayMountFields")
)]
pub struct OverlayMount {
    pub(super) target: PathBuf,
    pub(super) overlay: Overlay,
}

impl OverlayMount {
    /// Returns `overlay` mounted at `target`, an absolute path inside the
    /// sandbox.
    ///
    /// [`CageBuilder::overlay_at`] is the ordinary way to add one. This
    /// constructor is for a consumer assembling a [`Mount`] sequence directly.
    ///
    /// [`CageBuilder::overlay_at`]: crate::spec::CageBuilder::overlay_at
    pub fn new(target: impl AsRef<Path>, overlay: Overlay) -> OverlayMount {
        OverlayMount {
            target: target.as_ref().to_path_buf(),
            overlay,
        }
    }

    /// The path inside the sandbox the overlay is mounted at.
    pub fn get_target(&self) -> &Path {
        &self.target
    }

    /// The overlay's layers.
    pub fn get_overlay(&self) -> &Overlay {
        &self.overlay
    }
}

/// An [`OverlayMount`] as a profile spells it: the target and the overlay's own
/// keys in one table, which `deny_unknown_fields` cannot hold to a flattened
/// field.
#[cfg(feature = "serde")]
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct OverlayMountFields {
    target: PathBuf,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    lower: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    upper: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    work: Option<PathBuf>,
}

#[cfg(feature = "serde")]
impl From<OverlayMountFields> for OverlayMount {
    fn from(fields: OverlayMountFields) -> OverlayMount {
        OverlayMount {
            target: fields.target,
            overlay: Overlay {
                lower: fields.lower,
                upper: fields.upper,
                work: fields.work,
            },
        }
    }
}

#[cfg(feature = "serde")]
impl From<OverlayMount> for OverlayMountFields {
    fn from(mount: OverlayMount) -> OverlayMountFields {
        OverlayMountFields {
            target: mount.target,
            lower: mount.overlay.lower,
            upper: mount.overlay.upper,
            work: mount.overlay.work,
        }
    }
}
