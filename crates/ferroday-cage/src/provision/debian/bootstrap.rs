//! Stage two: configuring the unpacked packages by running dpkg in the cage.
//!
//! With every package's files laid out in the staging tree, the packages
//! still have to be registered and configured — their maintainer scripts run
//! — for the rootfs to hold a consistent dpkg database. That is what dpkg
//! does, and this library is an unprivileged chroot, so dpkg runs inside a
//! [`Cage`] whose root is the staging tree. The wave sequence follows
//! `debootstrap`'s second stage.
//!
//! The configured identity map decides how Debian's ownership expectations
//! are met. Under a range map the system ids are real: every `chown` a
//! maintainer script or a compiled tool performs genuinely happens, and the
//! cages need no accompaniment. Under the default single-identity map no id
//! but root exists, so the host-side preparation between waves reconciles
//! the difference — a statoverride seed, ownership stubs, and shadow-file
//! pre-creation, each documented where it happens — at the cost of
//! flattening the affected ownership to root in the finished tree.
//!
//! Every host-side step goes through [`Rooted`] rather than through a path
//! composed with the tree's own. The steps interleave with the waves, so most
//! of them run after arbitrary maintainer scripts have executed inside a cage
//! rooted at the tree, as root of its namespace; a script that leaves a
//! symbolic link where a step is about to write would otherwise redirect that
//! write out of the tree, resolved against the host's root and performed as the
//! calling user. Anchored to a descriptor for the tree, the same link resolves
//! within the tree — which is what it means to dpkg reading it from inside the
//! cage — and the write lands there.

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::path::Path;
use std::sync::Arc;

use super::repository::{Repository, Trust};
use super::{DebianError, DebianEvent, DebianObserver};
use crate::provision::Stream;
use crate::provision::accounts;
use crate::provision::document;
use crate::provision::identity::Ownership;
use crate::provision::layer::{Forward, Rooting};
use crate::provision::rooted::Rooted;
use crate::{IdMapper, IdentityMap};

/// The core packages configured before the rest, in dependency order, so the
/// base system (accounts, directories, the C library, dpkg itself) is in
/// place before other packages' maintainer scripts run. `mawk` is installed
/// last, on its own, once the temporary `awk` symlink is removed.
const CORE_ORDER: [&str; 5] = ["base-passwd", "base-files", "dpkg", "libc6", "perl-base"];

/// The commands whose direct invocation the single-identity map breaks: a
/// maintainer script's `chown root:mail` names a group that is not mapped and
/// fails. They are replaced with a stub that succeeds while packages
/// configure, and restored afterward. A range map leaves the real tools in
/// place, because the chowns genuinely work there.
///
/// Substituting a command covers only a script that runs one. A compiled helper
/// calls `fchownat()` itself and is unreachable from here — see
/// [`precreate_shadow`], which exists because `pwconv` is one — as is a POSIX
/// ACL, which goes through `acl_set_file()` and has no dpkg record besides.
/// `setfacl` is deliberately not on this list: the stub is only honest because
/// [`StatOverride`] keeps the ownership the rootfs intends, and there is no
/// such record for an ACL to keep, so stubbing it would discard the intent
/// instead of deferring it. The coverage is documented for callers on
/// [`IdentityMap::Single`].
const OWNERSHIP_TOOLS: [&str; 2] = ["chown", "chgrp"];

/// The body of an ownership-tool stub: a shell script that succeeds and does
/// nothing. Also the marker that identifies a stub as one this bootstrap
/// wrote, so the restore can delete a stub it has no real tool to put back.
const OWNERSHIP_STUB: &str = "#!/bin/sh\nexit 0\n";

/// The file-name stem a trust anchor the bootstrap writes for the primary
/// repository takes in the finished rootfs, and so a name an additional
/// repository may not claim: [`repository::validate_distinct_entries`] refuses
/// a set that would write a second keyring here.
///
/// A stem no package ships, so nothing the root goes on to upgrade replaces
/// what is written here. It holds a caller's keyring, which the caller keeps
/// current, or the embedded archive keyring where the root has no
/// `debian-archive-keyring` package to name instead; see
/// [`write_repository_sources`].
///
/// [`repository::validate_distinct_entries`]: super::repository::validate_distinct_entries
pub(crate) const TRUST_ANCHOR_STEM: &str = "fcage-archive-keyring";

/// The package that ships Debian's archive keyring. `apt` depends on it, so
/// every root with `apt` holds it, and its upgrades are how a root learns the
/// keys the archive rotates to.
pub(crate) const ARCHIVE_KEYRING_PACKAGE: &str = "debian-archive-keyring";

/// The file-name stem of the keyring [`ARCHIVE_KEYRING_PACKAGE`] installs,
/// which no repository's anchor may take: the package's upgrades replace the
/// file, and a default primary's `sources.list` names it.
pub(crate) const PACKAGE_KEYRING_STEM: &str = "debian-archive-keyring";

/// Where a repository's keyring is in the finished rootfs, and the `signed-by`
/// its [sources file](write_repository_sources) references.
///
/// The primary's stem is [`PACKAGE_KEYRING_STEM`] where it names the package's
/// keyring, and [`TRUST_ANCHOR_STEM`] where the bootstrap writes one; an
/// additional repository's is its [`entry_stem`](Repository::entry_stem). All
/// of them land in this one directory, which is why they share one collision
/// set rather than two.
pub(crate) fn keyring_path(stem: &str) -> String {
    format!("/usr/share/keyrings/{stem}.gpg")
}

/// The dpkg statoverride: one record per path whose ownership or mode differs
/// from what its package shipped.
const STATOVERRIDE: &str = "var/lib/dpkg/statoverride";

/// The dpkg status database, which records what is installed and configured.
pub(super) const STATUS: &str = "var/lib/dpkg/status";

/// dpkg's access-method selection.
const CMETHOPT: &str = "var/lib/dpkg/cmethopt";

/// The daemon-startup policy that suppresses service starts while the rootfs is
/// half-built.
const POLICY_RC_D: &str = "usr/sbin/policy-rc.d";

/// The daemon launcher a maintainer script reaches when it starts a service
/// directly rather than through `invoke-rc.d`, which [`POLICY_RC_D`] therefore
/// does not stop. Policy forbids the shortcut and some scripts take it, so
/// `debootstrap` and `mmdebstrap` both replace the launcher while packages
/// configure, and so does this.
const START_STOP_DAEMON: &str = "usr/sbin/start-stop-daemon";

/// The launcher's stand-in: it starts nothing and succeeds, saying so, in the
/// words `debootstrap`'s stand-in uses. Also the marker that identifies a file
/// as the stand-in this bootstrap wrote.
const START_STOP_DAEMON_STUB: &str =
    "#!/bin/sh\necho\necho \"Warning: Fake start-stop-daemon called, doing nothing\"\n";

/// The temporary `awk` the core install resolves the virtual dependency
/// through, before the real mawk is configured.
const AWK: &str = "usr/bin/awk";

/// The apt configuration the single-identity map needs.
const APT_SANDBOX_USER: &str = "etc/apt/apt.conf.d/00fcage-single-identity";

/// What the configure waves record of their own run, which a finished root
/// does not keep.
///
/// Each describes the run rather than the root. dpkg's log and
/// `update-alternatives`' log time-stamp every action the waves took, and
/// `ldconfig`'s auxiliary cache records the inode and change time of every
/// library it read, which differ between two trees holding the same files.
/// Nothing needs them: the logs are history, and `ldconfig` rebuilds its cache
/// on its next run. The list is `mmdebstrap`'s, less the apt logs a bootstrap
/// that drives dpkg directly never writes.
const RUN_RECORDS: [&str; 3] = [
    "var/log/dpkg.log",
    "var/log/alternatives.log",
    "var/cache/ldconfig/aux-cache",
];

/// The system's machine id.
///
/// `systemd`'s configuration writes a random one, which every machine a root is
/// deployed to would then share. `machine-id(5)` asks a generic image to carry
/// the file missing or empty, and `systemd` generates a fresh id at boot from
/// either. Empty is the state kept, as `mmdebstrap` keeps it. A missing file
/// also makes that boot a first boot, which runs the first-boot units and
/// presets, and whether a root's first boot does that is the deployment's
/// decision rather than the bootstrap's.
const MACHINE_ID: &str = "etc/machine-id";

/// The most of the dpkg status database a host-side step reads.
///
/// The database records a stanza of about a kilobyte per installed package:
/// a desktop's two thousand packages come to under three megabytes. This is far
/// past a root holding every package an archive publishes, and it is what a
/// maintainer script that grew the file without writing to it meets first.
const MAX_STATUS: u64 = 256 * 1024 * 1024;

/// The most of a statoverride database a host-side step reads: a line of a few
/// dozen bytes per overridden path, for a few paths a root.
const MAX_STATOVERRIDE: u64 = 16 * 1024 * 1024;

/// The most of one package's dpkg file list a host-side step reads: a line per
/// path the package installed, which for the largest packages is tens of
/// thousands of lines and a few megabytes.
const MAX_FILE_LIST: u64 = 64 * 1024 * 1024;

/// D-Bus's own copy of the machine id, which its configuration copies from
/// [`MACHINE_ID`] or generates. Removed rather than emptied, as `mmdebstrap`
/// removes it: D-Bus reads the system's id when its own is absent.
const DBUS_MACHINE_ID: &str = "var/lib/dbus/machine-id";

/// The mount point the downloaded packages are bound to inside the cage.
///
/// Deliberately not `/var/cache/apt/archives`: the `apt` package ships and
/// writes to that directory during its own unpack, and a read-only bind there
/// would block it. A neutral path keeps the archive cache a normal, writable
/// part of the rootfs.
pub(crate) const ARCHIVES: &str = "/fcage-debs";

/// A package to install: its name, the path to its `.deb` inside the cage, and
/// the digests the `.deb` was acquired under, which the extraction verifies the
/// file `dpkg` goes on to read against.
pub(crate) struct Installable {
    pub name: String,
    pub deb_path: String,
    pub digests: super::digests::Digests,
}

/// The dpkg statoverride a bootstrap derives: one `<user> <group> <mode>
/// <path>` record per path a package ships with non-root ownership.
///
/// Records are keyed on the path, because dpkg treats two records for one path
/// as an unrecoverable fatal error: `dpkg-statoverride --list` aborts on the
/// duplicate, and so does every dpkg invocation the bootstrap makes after the
/// file is written, with a message that says nothing about which package
/// produced it. A closure reaches a duplicate honestly — two selected packages
/// shipping one path, as a package that `Replaces` another's files without
/// conflicting with it does; a `data.tar` listing a path twice, which tar
/// permits; or an increment re-shipping a path its base already overrode — so
/// the duplicate is collapsed here rather than handed to dpkg.
///
/// The last record for a path wins, which is the extraction's own rule: a later
/// entry supersedes an earlier one, so the surviving record describes the file
/// that survived.
///
/// A record is held as its whole line, so one read back from a file dpkg or a
/// maintainer script wrote keeps the owner it names; only the derived ones are
/// `root root`. Rendering is in path order, so the file a bootstrap writes is a
/// function of what it extracted rather than of the order it extracted in.
#[derive(Default)]
pub(crate) struct StatOverride {
    records: BTreeMap<String, String>,
}

impl StatOverride {
    /// Records `path` as root-owned at `mode`, replacing any record already held
    /// for that path.
    pub(super) fn record(&mut self, mode: u32, path: String) {
        self.records
            .insert(path.clone(), format!("root root {mode:o} {path}"));
    }

    /// Reads the records an existing statoverride file holds.
    ///
    /// A line that is not a record — blank, or missing one of the four fields —
    /// is dropped rather than carried forward, since it is not something dpkg
    /// would read either.
    fn read(text: &str) -> StatOverride {
        let mut overrides = StatOverride::default();
        for line in text.lines() {
            if let Some(path) = record_path(line) {
                overrides.records.insert(path.to_string(), line.to_string());
            }
        }
        overrides
    }

    /// Lays `later`'s records over these, `later` winning wherever both name a
    /// path.
    fn layer(&mut self, later: &StatOverride) {
        for (path, record) in &later.records {
            self.records.insert(path.clone(), record.clone());
        }
    }

    /// The file's content: one newline-terminated record per line, in path
    /// order. Empty when nothing was recorded.
    pub(super) fn render(&self) -> String {
        let mut text = String::new();
        for record in self.records.values() {
            text.push_str(record);
            text.push('\n');
        }
        text
    }
}

/// The path a statoverride record names: everything after the user, group, and
/// mode fields, so a path containing a space survives.
///
/// Returns `None` for a line that does not carry all four fields.
fn record_path(line: &str) -> Option<&str> {
    let mut rest = line;
    for _ in 0..3 {
        rest = rest.split_once(' ')?.1;
    }
    (!rest.is_empty()).then_some(rest)
}

/// What a configure wave installs, and the environment it installs it in.
///
/// The same values travel from a bootstrap down through `configure`,
/// `core_install` and `run_dpkg`, and were threaded through each positionally.
/// Gathered here, a step names what it reads.
pub(crate) struct Configure<'a> {
    /// The host directory the `.deb` files are installed from, bound read-only
    /// into each dpkg cage: one only this run writes, so what `dpkg` reads is
    /// what the extraction verified.
    pub(crate) archives_host: &'a Path,
    /// The packages to install, in the order they were resolved.
    pub(crate) installables: &'a [Installable],
    /// The ownership and mode records dpkg is seeded with.
    pub(crate) statoverride: &'a StatOverride,
    /// The map the wave's cages run under, deciding whether the
    /// single-identity ownership reconciliation happens at all.
    pub(crate) identity_map: &'a IdentityMap,
    /// The delegate a range map is established through, where the caller
    /// supplied one.
    pub(crate) id_mapper: Option<&'a Arc<dyn IdMapper>>,
    /// The maintainer-script environment.
    pub(crate) env: &'a [(String, String)],
    /// The `SOURCE_DATE_EPOCH` that environment carries, if any, by which the
    /// accounts the scripts create are [dated](date_accounts).
    pub(crate) source_date_epoch: Option<i64>,
}

/// Configures every unpacked package, leaving a consistent dpkg database.
///
/// `wave` carries the packages, the maintainer-script environment, and the
/// identity map the cages run under, which decides whether the single-identity
/// ownership reconciliation happens at all. `repositories` compose the
/// `sources.list` and `sources.list.d` entries written into the finished
/// rootfs, each signed repository's keyring written there as its `signed-by`
/// trust anchor so the sources verify. `observer` receives dpkg's output.
///
/// Once the last wave has run, what it recorded of its own run is
/// [cleared](clear_run_state), so the finished rootfs carries no log of the
/// bootstrap and no machine identity it generated. With an epoch, the accounts
/// the scripts created are [dated](date_accounts) by it.
///
/// Under the single-identity map the reconciliation neutralizes the
/// [`chown`/`chgrp` commands](OWNERSHIP_TOOLS), so a maintainer script that
/// shells out to one to assign an id the map cannot represent succeeds. That is
/// the whole of the coverage: a script reaching `fchownat()` through a compiled
/// helper, or setting a POSIX ACL, fails with `EINVAL`, and a package that does
/// so cannot be configured under this map at all.
pub(crate) fn configure(
    staging: &Path,
    wave: &Configure<'_>,
    repositories: &[Repository],
    overlay: Option<&Path>,
    observer: &mut dyn DebianObserver,
) -> Result<(), DebianError> {
    let &Configure {
        installables,
        statoverride,
        identity_map,
        source_date_epoch,
        // Read by the dpkg waves this hands the gathered value down to.
        archives_host: _,
        id_mapper: _,
        env: _,
    } = wave;
    // Under a range map every id Debian assigns is real and every chown
    // works; the reconciliation below exists solely for the single-identity
    // map, where no id but root can be represented.
    let single = matches!(identity_map, IdentityMap::Single);

    // Every host-side step below is anchored to this descriptor, so a symbolic
    // link a maintainer script leaves behind cannot redirect one out of the
    // tree. The cages are rooted by path, which the kernel resolves once, at
    // the pivot.
    let tree = open_tree(staging)?;
    // What the accounts' dates were before any script ran, so that afterwards
    // the ones the run wrote can be told from the ones it found.
    let found = found_dates(source_date_epoch, &tree, None)?;

    // Suppress daemon startup and, under the single-identity map, neutralize
    // direct chown/chgrp for the whole configuration, before any maintainer
    // script runs.
    let stand_ins = StandIns { single };
    write_policy_rc_d(&tree)?;
    stand_ins.before_unpack(&tree)?;
    symlink_awk(&tree)?;

    // base-passwd is configured first: it creates /etc/passwd, so the
    // statoverride can name `root` when it is written, which dpkg reads on
    // every subsequent invocation. A range map wants the packages' own
    // ownership and modes, so no override is seeded and the shadow files are
    // left for pwconv to create with their real root:shadow ownership.
    core_install("base-passwd", staging, wave, observer)?;
    if single {
        write_statoverride(&tree, statoverride)?;
        precreate_shadow(&tree)?;
    }

    // The rest of the base system.
    for name in &CORE_ORDER[1..] {
        core_install(name, staging, wave, observer)?;
    }
    // The real mawk replaces the temporary awk symlink.
    remove_awk_symlink(&tree)?;
    core_install("mawk", staging, wave, observer)?;

    // Unpack registers every package in the database and lays its files;
    // this re-lays coreutils, so the ownership stubs are reinstalled before
    // configuration runs the maintainer scripts.
    write_dselect_method(&tree)?;
    let mut unpack: Vec<&str> = vec!["--force-depends", "--unpack"];
    unpack.extend(installables.iter().map(|p| p.deb_path.as_str()));
    run_dpkg("unpack", staging, Rooting::Whole, &unpack, wave, observer)?;
    stand_ins.before_configure(&tree)?;

    // Every package is now unpacked, so every preinst has run, and the core
    // packages above are configured; no other package's postinst has run. Lay
    // the caller's pre-configure overlay here, so it overwrites the packages'
    // just-unpacked files — a shipped conffile among them — and the configure
    // wave's postinst scripts read the injected values. Placing it before the
    // unpack wave instead would leave the files for dpkg to treat as conffile
    // conflicts; placing it after configuration would be too late to steer it.
    if let Some(overlay) = overlay {
        super::super::extract::overlay_tree(staging, overlay, None)
            .map_err(DebianError::Overlay)?;
    }

    run_dpkg(
        "configure",
        staging,
        Rooting::Whole,
        &[
            "--configure",
            "--pending",
            "--force-configure-any",
            "--force-depends",
        ],
        wave,
        observer,
    )?;

    // Restore the real tools, remove the bootstrap-only files and what the
    // waves recorded of the run, then write the finished rootfs's apt sources.
    stand_ins.restore(&tree)?;
    remove_policy_rc_d(&tree)?;
    clear_run_state(&tree)?;
    if let (Some(epoch), Some(found)) = (source_date_epoch, &found) {
        date_accounts(&tree, found, epoch)?;
    }
    write_repository_sources(&tree, repositories)?;
    if single {
        write_apt_sandbox_user(&tree)?;
    }

    verify_installed(
        &tree,
        &installables
            .iter()
            .map(|p| p.name.clone())
            .collect::<Vec<_>>(),
    )
}

/// Configures the increment of a layered build over its base, leaving a
/// consistent merged dpkg database.
///
/// The increment's files are already extracted into `upper`; this registers and
/// configures its packages by running dpkg in a cage rooted on an overlay of the
/// pristine base (`lower`) and the increment (`upper`), so dpkg reads the base's
/// configured database — its installed set, its `base-passwd` accounts — and
/// lands the increment's state in the disposable upper, the base untouched.
///
/// It is the full bootstrap's [`configure`] restricted to the increment: no
/// base-system priming (base-passwd first, the awk shim, shadow pre-creation),
/// since the base already supplies all of it. Under the single-identity map it
/// still neutralizes `chown`/`chgrp` and seeds a merged statoverride, so a
/// maintainer script that shells out to one of those commands to assign an id
/// the map cannot represent succeeds. The [stand-ins](StandIns) are the full
/// bootstrap's, over the upper: one the increment ships is set aside and put
/// back, and one only the base holds is shadowed and revealed again. The
/// coverage stops exactly
/// where [`configure`]'s does — a compiled helper or a POSIX ACL still fails —
/// and the overlay is not the variable: an increment runs under the map of the
/// base it increments, so a package needing real ids fails here for the same
/// reason it fails in a full bootstrap. What the increment's waves record of
/// their run is [cleared](clear_run_state) from the upper as a full bootstrap
/// clears it from the rootfs, and with an epoch the accounts they created are
/// [dated](date_accounts) there.
///
/// `overlay_source` is the caller's pre-configure overlay, laid over the upper
/// between the unpack and configure waves exactly as for a full bootstrap.
///
/// An increment with nothing in it runs no wave: there is nothing to register or
/// configure, dpkg refuses an unpack of nothing, and no maintainer script runs
/// for a stand-in to serve. It is everything else an increment is, the overlay
/// and what is cleared and dated after it included.
pub(crate) fn configure_delta(
    lower: &Path,
    upper: &Path,
    wave: &Configure<'_>,
    overlay_source: Option<&Path>,
    observer: &mut dyn DebianObserver,
) -> Result<(), DebianError> {
    let &Configure {
        installables,
        statoverride,
        identity_map,
        source_date_epoch,
        id_mapper,
        // Read by the dpkg waves this hands the gathered value down to.
        archives_host: _,
        env: _,
    } = wave;
    let single = matches!(identity_map, IdentityMap::Single);
    // What a directory the host side carries up from the base is re-owned
    // through: the map the waves run under.
    let ownership = Ownership::new(identity_map, id_mapper);

    // The increment's own tree, which every host-side step below is anchored
    // to, over the base so a directory a step creates never hides a link the
    // base holds; the base is otherwise opened where it is read.
    let base = open_tree(lower)?;
    let tree = open_tree(upper)?
        .over(Some(&base))
        .map_err(DebianError::at("opening the tree", upper))?
        .owned_through(ownership.clone());
    // The accounts' dates before any script runs, the base's where the upper
    // holds no file of its own yet.
    let found = found_dates(source_date_epoch, &tree, Some(&base))?;

    let waves = !installables.is_empty();
    let stand_ins = StandIns { single };
    if waves {
        // Suppress daemon startup and, under the single-identity map,
        // neutralize direct chown/chgrp and seed the merged statoverride,
        // before any maintainer script runs. The base's own base-passwd is
        // already configured, so `root` resolves from the start; no shadow
        // pre-creation or awk shim is needed.
        write_policy_rc_d(&tree)?;
        stand_ins.before_unpack(&tree)?;
        if single {
            write_delta_statoverride(lower, &tree, statoverride)?;
        }

        // Register the increment against the base's database, seen through the
        // overlay. The files are already laid in the upper; the unpack wave
        // records the packages in the database and, honoring the statoverride,
        // keeps their ownership representable.
        let mut unpack: Vec<&str> = vec!["--force-depends", "--unpack"];
        unpack.extend(installables.iter().map(|p| p.deb_path.as_str()));
        run_dpkg(
            "unpack",
            upper,
            Rooting::Over(lower),
            &unpack,
            wave,
            observer,
        )?;
        stand_ins.before_configure(&tree)?;
    }

    // The caller's pre-configure overlay, after unpack so it overwrites the
    // just-unpacked files — a shipped conffile among them — and before configure
    // so the maintainer scripts read the injected values.
    if let Some(source) = overlay_source {
        super::super::extract::overlay_tree(upper, source, Some((lower, &ownership)))
            .map_err(DebianError::Overlay)?;
    }

    if waves {
        run_dpkg(
            "configure",
            upper,
            Rooting::Over(lower),
            &[
                "--configure",
                "--pending",
                "--force-configure-any",
                "--force-depends",
            ],
            wave,
            observer,
        )?;

        // Put back the increment's own programs and reveal the base's, and drop
        // the daemon-startup policy.
        stand_ins.restore(&tree)?;
        remove_policy_rc_d(&tree)?;
    }

    // What the increment's waves recorded of their run. Removing a record from
    // the upper reveals whatever copy the base holds at that path, which is the
    // base's own; a base this library bootstrapped holds none.
    clear_run_state(&tree)?;
    if let (Some(epoch), Some(found)) = (source_date_epoch, &found) {
        date_accounts(&tree, found, epoch)?;
    }

    if !waves {
        return Ok(());
    }
    // dpkg copied the base's status database up into the upper on its first
    // write, so the merged database — base plus increment — is read from the
    // upper. Verify the increment's own packages reached the installed state.
    verify_installed(
        &tree,
        &installables
            .iter()
            .map(|p| p.name.clone())
            .collect::<Vec<_>>(),
    )
}

/// Writes the increment's statoverride into the upper, carrying the base's
/// records as well.
///
/// The upper's statoverride shadows the base's copy in the lower through the
/// overlay, so it must hold the base's records as well as the increment's or the
/// merged view would lose the base's overrides. The base's file is read (an
/// absent one is treated as empty) and the increment's records laid over it, so
/// a path both describe carries the increment's mode — the mode of the file the
/// upper now shadows the base's with — and carries it once, which is the only
/// count dpkg accepts.
fn write_delta_statoverride(
    lower: &Path,
    upper: &Rooted,
    delta: &StatOverride,
) -> Result<(), DebianError> {
    // The base is a caller-supplied tree, so its statoverride is read through a
    // descriptor for it: a symbolic link at that path would otherwise make this
    // an arbitrary host-file read whose contents are written into the tree the
    // caller goes on to export.
    let base_tree = open_tree(lower)?;
    let base = match base_tree.read_text_if_present(STATOVERRIDE, MAX_STATOVERRIDE) {
        Ok(text) => text.unwrap_or_default(),
        Err(source) => {
            return Err(DebianError::io(
                "reading the base statoverride",
                base_tree.path(STATOVERRIDE),
                source,
            ));
        }
    };
    let mut merged = StatOverride::read(&base);
    merged.layer(delta);
    upper
        .write(STATOVERRIDE, merged.render().as_bytes())
        .map_err(at("writing", upper, STATOVERRIDE))
}

/// How much of a wave's stderr is kept to read its failure list out of. The
/// whole of it is unbounded — a line per package acted on, plus whatever the
/// maintainer scripts write — while the list sits at its end.
const DPKG_STDERR_KEPT: usize = 64 * 1024;

/// The line dpkg prints before listing the packages a wave failed on. Each name
/// follows on its own line, indented by one space.
///
/// dpkg translates this message, so reading it is sound only because the wave's
/// locale is this library's to set rather than a caller's: [`maintainer_env`]
/// pins `LC_ALL=C.UTF-8` and is internal, so no caller can put dpkg into a
/// locale that renders the line otherwise.
///
/// [`maintainer_env`]: super::maintainer_env
const DPKG_ERROR_LIST: &str = "Errors were encountered while processing:";

/// The packages dpkg named under [`DPKG_ERROR_LIST`], in the order it listed
/// them.
///
/// Empty when the output holds no such list, which is every wave that failed
/// for a reason no package owns. The last list wins: a maintainer script is
/// free to run dpkg itself, and that dpkg writes to the stderr it inherited —
/// so its summary can precede the one the wave itself ends with.
fn failed_packages(stderr: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(stderr);
    let Some((_, list)) = text.rsplit_once(DPKG_ERROR_LIST) else {
        return Vec::new();
    };
    list.lines()
        .skip(1)
        .take_while(|line| line.starts_with(' ') && !line.trim().is_empty())
        .map(|line| line.trim().to_string())
        .collect()
}

/// Installs one core package by name, if it is in the selection.
fn core_install(
    name: &str,
    staging: &Path,
    wave: &Configure<'_>,
    observer: &mut dyn DebianObserver,
) -> Result<(), DebianError> {
    let installables = wave.installables;
    if let Some(package) = installables.iter().find(|p| p.name == name) {
        run_dpkg(
            "core install",
            staging,
            // The core waves are the full bootstrap's alone: a layered build
            // installs no base system, since its base already carries one.
            Rooting::Whole,
            &["--force-depends", "--install", &package.deb_path],
            wave,
            observer,
        )?;
    }
    Ok(())
}

/// Writes the derived dpkg statoverride. Called after base-passwd so `root`
/// resolves.
fn write_statoverride(tree: &Rooted, overrides: &StatOverride) -> Result<(), DebianError> {
    tree.write(STATOVERRIDE, overrides.render().as_bytes())
        .map_err(at("writing", tree, STATOVERRIDE))
}

/// Pre-creates `/etc/shadow` and `/etc/gshadow` as empty root-owned files,
/// for the single-identity map only.
///
/// The `passwd` package configures with `pwconv`/`grpconv`, compiled tools
/// that create these files owned `root:shadow` — a group the single-identity
/// map leaves unmapped, so the create-and-chown fails, and being compiled the
/// tools bypass the chown stubs. Shadow-utils copies an existing file's
/// ownership onto its replacement, so seeding the files root-owned makes
/// those tools preserve root ownership and succeed.
///
/// A range identity map retires this seeding along with the stubs: the
/// `shadow` gid is real there, and the create-and-chown genuinely happens.
/// What a range map still cannot cover is an id outside the caller's
/// delegated allocation; making those succeed would take a syscall-level
/// ownership fake — one that records the intended ownership rather than
/// enacting it — which is complementary future work, not this mechanism.
fn precreate_shadow(tree: &Rooted) -> Result<(), DebianError> {
    for file in ["etc/shadow", "etc/gshadow"] {
        if !tree.exists(file).map_err(at("inspecting", tree, file))? {
            tree.write_mode(file, b"", 0o640)
                .map_err(at("writing", tree, file))?;
        }
    }
    Ok(())
}

/// Runs one dpkg wave in a cage rooted for `staging`, under the bootstrap's
/// identity map.
///
/// `rooting` decides what the wave sees. A full bootstrap roots on the staging
/// tree alone; a layered build roots on an overlay of the pristine base and the
/// increment's upper, so dpkg reads the base's configured database and lands its
/// writes in the disposable upper.
///
/// The observer is asked whether to stop before the wave starts. A wave runs
/// for minutes and is not interrupted once begun, so the boundary between two
/// waves is where a cancelled bootstrap stops; the tree it leaves is discarded
/// whole, so a half-configured database is not a hazard.
fn run_dpkg(
    name: &'static str,
    staging: &Path,
    rooting: Rooting<'_>,
    args: &[&str],
    wave: &Configure<'_>,
    observer: &mut dyn DebianObserver,
) -> Result<(), DebianError> {
    if observer.cancelled() {
        return Err(DebianError::Cancelled);
    }
    let &Configure {
        archives_host,
        identity_map,
        id_mapper,
        env,
        // The wave's own selection is spelled out in `args` by the caller,
        // which is what dpkg is told to act on.
        installables: _,
        statoverride: _,
        // The scripts read it from `env`; the dates are the caller's to fix.
        source_date_epoch: _,
    } = wave;
    let cage = rooting
        .script_cage(staging, "/usr/bin/dpkg", identity_map, id_mapper)
        .args(args)
        // Read-only so a wave cannot rewrite the packages it installs, in the
        // ordinary course of unpacking or otherwise. The command enters a nested
        // user namespace before it execs, which locks the flag, so this holds
        // even though dpkg runs as namespace root — as a maintainer script needs
        // it to. See `CageBuilder::bind_ro`.
        .bind_ro(archives_host, ARCHIVES)
        .envs(
            env.iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
        )
        .build()
        .map_err(DebianError::Launch)?;
    // The tail of dpkg's stderr, bounded at `DPKG_STDERR_KEPT` and discarded
    // from the front: the list `failed_packages` reads is the last thing dpkg
    // writes, so what a bound drops is the unpack output ahead of it.
    let mut stderr_tail = Vec::new();
    let status = cage
        .run_with(&mut Forward(|stream, bytes: &[u8]| {
            observer.progress(DebianEvent::CommandOutput { stream, bytes });
            if stream == Stream::Stderr {
                stderr_tail.extend_from_slice(bytes);
                let excess = stderr_tail.len().saturating_sub(DPKG_STDERR_KEPT);
                stderr_tail.drain(..excess);
            }
        }))
        .map_err(DebianError::Launch)?;
    if status.success() {
        Ok(())
    } else {
        Err(DebianError::Configure {
            wave: name,
            status,
            packages: failed_packages(&stderr_tail),
        })
    }
}

/// The packages the tree's dpkg status database records as present and
/// configured, as [`is_configured`] reads a `Status` field.
fn installed_packages(tree: &Rooted) -> Result<HashSet<String>, DebianError> {
    let text = tree.read_text(STATUS, MAX_STATUS).map_err(at(
        "reading the dpkg status database",
        tree,
        STATUS,
    ))?;
    let mut installed = HashSet::new();
    for stanza in document::parse(&text) {
        if let (Some(name), Some(status)) = (stanza.get("Package"), stanza.get("Status"))
            && is_configured(&status)
        {
            installed.insert(name.into_owned());
        }
    }
    Ok(installed)
}

/// Whether a dpkg `Status` field describes a package present and configured in
/// the tree.
///
/// The field is three words, `<want> <error flag> <state>`. Only the last two
/// speak to what is on disk: the state must be `installed` — not `unpacked`,
/// `half-configured`, or `config-files` — and the error flag must be `ok`, since
/// a package awaiting reinstallation cannot be assumed whole. The want is the
/// administrator's intention rather than the tree's contents, so a held package
/// (`hold ok installed`) counts exactly as an `install ok installed` one does.
///
/// The one reading for every question this layer puts to a status database:
/// whether a bootstrap's packages reached the installed state, whether a root
/// holds the archive keyring package, and what a base layer already supplies.
pub(super) fn is_configured(status: &str) -> bool {
    let mut words = status.split_ascii_whitespace();
    let (_want, flag, state) = (words.next(), words.next(), words.next());
    words.next().is_none() && flag == Some("ok") && state == Some("installed")
}

/// Verifies every selected package reached the installed state, as
/// [`is_configured`] reads it.
fn verify_installed(tree: &Rooted, selected: &[String]) -> Result<(), DebianError> {
    let installed = installed_packages(tree)?;
    let mut missing: Vec<String> = selected
        .iter()
        .filter(|name| !installed.contains(*name))
        .cloned()
        .collect();
    missing.sort();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(DebianError::NotConfigured { packages: missing })
    }
}

/// Each account's last-change day before the scripts run, where an epoch is
/// given; see [`accounts::account_dates`]. `beneath` is a layered build's
/// base.
fn found_dates(
    epoch: Option<i64>,
    tree: &Rooted,
    beneath: Option<&Rooted>,
) -> Result<Option<accounts::Dates>, DebianError> {
    epoch
        .map(|_| accounts::account_dates(tree, beneath).map_err(DebianError::from))
        .transpose()
}

/// Records the epoch's day where `systemd-sysusers` wrote 1970's first day as
/// a zero.
///
/// The tools a Debian bootstrap creates accounts with all date them by
/// `SOURCE_DATE_EPOCH`, and they disagree about one day. shadow's `useradd`
/// and `pwconv` leave the field empty for an epoch in 1970's first day, since
/// a zero demands a new password at the next login. `systemd-sysusers` writes
/// the epoch's day as it is, zero included. So under such an epoch, a zero the
/// run wrote is that day, and it is recorded as
/// [`last_change_day`](accounts::last_change_day) records it. Only the fields
/// the run wrote are touched, as [`accounts::redate`] describes. Under a later
/// epoch every tool wrote the day itself, and nothing is rewritten.
fn date_accounts(tree: &Rooted, found: &accounts::Dates, epoch: i64) -> Result<(), DebianError> {
    if epoch / accounts::SECONDS_PER_DAY != 0 {
        return Ok(());
    }
    let day = accounts::last_change_day(epoch);
    accounts::redate(tree, found, day.as_bytes(), |field| field == b"0").map_err(DebianError::from)
}

/// Removes what the configure waves leave that belongs to their run rather
/// than to the root: the [run records](RUN_RECORDS) and the machine identity a
/// maintainer script generated.
///
/// Each step looks at what holds the path before it acts, without following
/// it. A record is removed whatever it is, a symbolic link as the name it is,
/// except for an overlay whiteout: in a layered build's upper that is the run
/// having deleted the base's copy, and removing it would bring the base's copy
/// back.
///
/// The machine id is emptied only where a script wrote one: a regular file
/// with something in it, emptied in place, so the owner and mode the script
/// gave it are the ones it keeps. A root without `systemd` carries no file, and
/// creating one would add state no package asked for. An empty file, a
/// symbolic link, and a whiteout are none of them an id this run generated,
/// and are left as they are.
///
/// The mechanism is Alpine's `clear_run_state` and the policy is not: an
/// Alpine root boots without `systemd`, and removes the id where this one
/// empties it.
fn clear_run_state(tree: &Rooted) -> Result<(), DebianError> {
    for path in RUN_RECORDS.into_iter().chain([DBUS_MACHINE_ID]) {
        tree.remove_if(path, |stat| !Rooted::is_whiteout(stat))
            .map_err(at("removing", tree, path))?;
    }
    tree.truncate_if(MACHINE_ID, Rooted::is_file_with_content)
        .map_err(at("emptying", tree, MACHINE_ID))
}

/// Writes `/usr/sbin/policy-rc.d` returning 101, so package installation does
/// not start services in the half-built rootfs.
fn write_policy_rc_d(tree: &Rooted) -> Result<(), DebianError> {
    write_script(tree, POLICY_RC_D, "#!/bin/sh\nexit 101\n")
}

/// Removes the daemon-startup policy after configuration.
fn remove_policy_rc_d(tree: &Rooted) -> Result<(), DebianError> {
    remove_if_present(tree, POLICY_RC_D)
}

/// The temporary programs the dpkg waves run with, set up and taken down around
/// the waves in one order for a full bootstrap and for an increment.
///
/// Under the single-identity map, the [ownership tools](OWNERSHIP_TOOLS) are
/// stubs from before the unpack wave, whose `preinst` scripts may run them, to
/// the end of the configure wave. The daemon launcher is the stand-in for the
/// configure wave alone. The unpack wave lays a package's files again, so a
/// package shipping one of these programs replaces its stub, and the stubs are
/// written again before the configure wave runs any `postinst`.
///
/// Each stub goes through [`stub_out`], so the program at the path before it,
/// in a whole tree or in an increment's upper, is set aside and put back. In an
/// upper only the upper's own file is the program: one only the base holds is
/// shadowed by the stub and revealed again when it is removed, since a
/// [`Rooted`] over a base reads the upper alone.
struct StandIns {
    /// Whether the waves run under the single-identity map.
    single: bool,
}

impl StandIns {
    /// Before the unpack wave, and before any package's script runs.
    fn before_unpack(&self, tree: &Rooted) -> Result<(), DebianError> {
        if self.single {
            install_ownership_stubs(tree)?;
        }
        Ok(())
    }

    /// After the unpack wave, which may have laid a package's real programs
    /// over the stubs, and before the configure wave, as debootstrap does.
    fn before_configure(&self, tree: &Rooted) -> Result<(), DebianError> {
        if self.single {
            install_ownership_stubs(tree)?;
        }
        stub_out(tree, START_STOP_DAEMON, START_STOP_DAEMON_STUB)
    }

    /// After the configure wave: the real programs back where they were.
    fn restore(&self, tree: &Rooted) -> Result<(), DebianError> {
        if self.single {
            restore_ownership_stubs(tree)?;
        }
        restore_stubbed(tree, START_STOP_DAEMON, START_STOP_DAEMON_STUB)
    }
}

/// Replaces the ownership tools with stubs that succeed, as [`stub_out`]
/// replaces a program.
fn install_ownership_stubs(tree: &Rooted) -> Result<(), DebianError> {
    for tool in OWNERSHIP_TOOLS {
        stub_out(tree, &format!("usr/bin/{tool}"), OWNERSHIP_STUB)?;
    }
    Ok(())
}

/// Restores the real ownership tools and removes the bootstrap-only copies, as
/// [`restore_stubbed`] restores a program.
///
/// A `chown` that silently succeeds is a worse outcome in a finished rootfs
/// than no `chown` at all, which is why a stub with no real tool to put back is
/// deleted rather than left.
fn restore_ownership_stubs(tree: &Rooted) -> Result<(), DebianError> {
    for tool in OWNERSHIP_TOOLS {
        restore_stubbed(tree, &format!("usr/bin/{tool}"), OWNERSHIP_STUB)?;
    }
    Ok(())
}

/// Replaces the program at `path` with the script `stub` for the configure
/// waves, keeping the real one beside it under a `.fcage-real` suffix.
///
/// The first program found at the path is the one moved aside, and only once:
/// a later call, after an unpack wave re-lays the same program from the same
/// package, only rewrites the stub. A path holding the stub already has no
/// program to move, so a stub is never taken for one, which is what keeps a
/// second call from setting the stub aside where the first found nothing.
/// Presence is asked of the name rather than of what it resolves to, so a
/// symbolic link occupying either path counts as the program being there and
/// is moved aside as one, never followed.
fn stub_out(tree: &Rooted, path: &str, stub: &str) -> Result<(), DebianError> {
    let saved = format!("{path}.fcage-real");
    if !tree
        .exists(&saved)
        .map_err(at("inspecting", tree, &saved))?
        && tree.exists(path).map_err(at("inspecting", tree, path))?
        && !holds_stub(tree, path, stub)
    {
        tree.rename(path, &saved)
            .map_err(at("moving aside", tree, path))?;
    }
    write_script(tree, path, stub)
}

/// Puts back the program [`stub_out`] moved aside from `path`, or removes the
/// stub where there is no real program to put back.
///
/// Both are conditional on the file still holding `stub`. A program that
/// arrived after the stub was written, from a caller's pre-configure overlay
/// or a maintainer script, survives, and the copy set aside is removed, as is
/// anything else the read refuses to follow, a symbolic link at the path among
/// them.
fn restore_stubbed(tree: &Rooted, path: &str, stub: &str) -> Result<(), DebianError> {
    let saved = format!("{path}.fcage-real");
    let set_aside = tree
        .exists(&saved)
        .map_err(at("inspecting", tree, &saved))?;
    match (holds_stub(tree, path, stub), set_aside) {
        (true, true) => tree
            .rename(&saved, path)
            .map_err(at("restoring", tree, path))?,
        (true, false) => remove_if_present(tree, path)?,
        (false, true) => remove_if_present(tree, &saved)?,
        (false, false) => {}
    }
    Ok(())
}

/// Whether the file at `path` still holds `stub`.
///
/// Read no further than the stub's own length: a file longer than that is not
/// the stub, whatever it holds, and the read refuses it rather than holding it.
/// Anything the read refuses, a symbolic link at the path among them, is not
/// the stub either.
fn holds_stub(tree: &Rooted, path: &str, stub: &str) -> bool {
    tree.read(path, stub.len() as u64)
        .is_ok_and(|body| body == stub.as_bytes())
}

/// Points `/usr/bin/awk` at mawk for the core install, so the base packages'
/// dependency on the virtual `awk` is satisfiable before mawk is configured.
fn symlink_awk(tree: &Rooted) -> Result<(), DebianError> {
    tree.symlink("mawk", AWK).map_err(at("linking", tree, AWK))
}

/// Removes the temporary awk symlink before the real mawk is installed.
fn remove_awk_symlink(tree: &Rooted) -> Result<(), DebianError> {
    remove_if_present(tree, AWK)
}

/// Selects apt as dpkg's access method, as `debootstrap` does.
fn write_dselect_method(tree: &Rooted) -> Result<(), DebianError> {
    tree.write(CMETHOPT, b"apt apt\n")
        .map_err(at("writing", tree, CMETHOPT))
}

/// Writes every repository's apt source into the finished rootfs.
///
/// The primary repository (index zero) owns `/etc/apt/sources.list`. Each
/// additional repository writes `/etc/apt/sources.list.d/<name>.list` and, when
/// signed, its own `/usr/share/keyrings/<name>.gpg`, referenced by a
/// `signed-by` so an in-rootfs `apt-get update` verifies it against the keyring
/// the bootstrap verified it against. An unsigned repository writes a
/// `[trusted=yes]` line and no keyring, apt's own posture for a source under
/// the caller's control. Each source names the repository's primary mirror; a
/// snapshot backstop is a fetch-time concern and is not written into the
/// installed system.
///
/// The primary's keyring depends on where it came from. A keyring of the
/// caller's is written at [`TRUST_ANCHOR_STEM`], a path no package ships, so
/// it stays the caller's to rotate. Where the bootstrap verified against the
/// embedded archive keyring, the line names the keyring the
/// `debian-archive-keyring` package installed instead, and writes nothing: the
/// package carries the same keys and its upgrades deliver the ones the archive
/// rotates to, which a copy written now would never learn. A root that does
/// not hold the package, which is one without `apt`, gets the embedded keyring
/// at [`TRUST_ANCHOR_STEM`], so its line still verifies.
///
/// Each line carries the posture the bootstrap verified its repository under,
/// so the root's `apt` accepts what the bootstrap accepted. A repository that
/// [allows a stale release](Repository::allow_stale) gets `check-valid-until=no`,
/// which is what lets `apt-get update` read a snapshot's expired release.
///
/// A repository whose primary mirror is a `file://` URL gets no source at all,
/// nor a keyring. The URL names a path on the host the bootstrap ran on, which
/// a sandbox rooted at the finished tree does not see, and an unreachable
/// source fails every `apt-get update` in the root. A caller who binds the pool
/// into such a sandbox adds the line for the path it is bound at.
fn write_repository_sources(tree: &Rooted, repositories: &[Repository]) -> Result<(), DebianError> {
    for (index, repository) in repositories.iter().enumerate() {
        // The primary mirror; a snapshot backstop is not carried into the
        // installed system's apt configuration.
        let mirror = &repository.mirrors[0];
        if names_host_path(mirror) {
            continue;
        }
        let (list_path, anchor_path) = if index == 0 {
            (
                "etc/apt/sources.list".to_string(),
                keyring_path(TRUST_ANCHOR_STEM),
            )
        } else {
            // Distinct across the set, the primary's anchor included: the
            // configuration refuses two repositories that would write the same
            // keyring or the same sources file.
            let stem = repository.entry_stem(index);
            (
                format!("etc/apt/sources.list.d/{stem}.list"),
                keyring_path(&stem),
            )
        };

        let mut options = match &repository.trust {
            Trust::Archive if ships_archive_keyring(tree)? => {
                format!("signed-by={}", keyring_path(PACKAGE_KEYRING_STEM))
            }
            Trust::Archive => {
                write_keyring(tree, &anchor_path, super::EMBEDDED_KEYRING)?;
                format!("signed-by={anchor_path}")
            }
            Trust::Signed(keyring) => {
                write_keyring(tree, &anchor_path, keyring)?;
                format!("signed-by={anchor_path}")
            }
            Trust::Unsigned => "trusted=yes".to_string(),
        };
        if repository.allow_stale {
            options.push_str(" check-valid-until=no");
        }

        let line = format!(
            "deb [{options}] {mirror} {} {}\n",
            repository.suite,
            repository.components.join(" "),
        );
        write_sources_file(tree, &list_path, &line)?;
    }
    Ok(())
}

/// Whether `mirror` names a path on the host rather than a server: a `file://`
/// URL, scheme matched case-insensitively as RFC 3986 has it.
fn names_host_path(mirror: &str) -> bool {
    crate::provision::fetch::scheme_of(mirror)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("file"))
}

/// Whether the tree holds the archive keyring [`ARCHIVE_KEYRING_PACKAGE`]
/// ships, at the path a sources line names it by.
///
/// Asked of dpkg's own records rather than of the file. The status database
/// says whether the package is installed, and the package's file list says
/// whether it owns the path: a file a script left there, or one a later
/// release of the package stops shipping, is not one an upgrade keeps current.
///
/// It is asked of the package whichever repository supplied it. Any configured
/// repository can supersede the package by offering a higher version at the
/// primary's rank, and the keys its version installs are then the ones the
/// primary's source trusts. That is the trust a repository is given by being
/// configured at all, as [`DebianBuilder::repository`] documents, and the same
/// trust apt gives a source of equal priority.
///
/// [`DebianBuilder::repository`]: super::DebianBuilder::repository
fn ships_archive_keyring(tree: &Rooted) -> Result<bool, DebianError> {
    if !installed_packages(tree)?.contains(ARCHIVE_KEYRING_PACKAGE) {
        return Ok(false);
    }
    let list = format!("var/lib/dpkg/info/{ARCHIVE_KEYRING_PACKAGE}.list");
    let files = match tree.read_text_if_present(&list, MAX_FILE_LIST) {
        Ok(Some(files)) => files,
        Ok(None) => return Ok(false),
        Err(source) => return Err(at("reading the package's file list", tree, &list)(source)),
    };
    let keyring = keyring_path(PACKAGE_KEYRING_STEM);
    Ok(files.lines().any(|line| line == keyring))
}

/// Writes a keyring into the finished rootfs at an absolute in-rootfs path,
/// creating the keyrings directory as needed.
fn write_keyring(tree: &Rooted, rootfs_path: &str, keyring: &[u8]) -> Result<(), DebianError> {
    tree.write(rootfs_path, keyring)
        .map_err(at("writing", tree, rootfs_path))
}

/// Configures apt to run its download methods as root, for the single-identity
/// map only.
///
/// apt drops privileges to the `_apt` user before fetching, to sandbox the
/// download. Under the single-identity map that user does not exist — the one
/// mapped id is root — so the drop fails with `EINVAL` and `apt-get update`
/// cannot fetch. Because every id in that map is the same underlying caller
/// uid, the drop would isolate nothing anyway, so disabling it costs no
/// separation. A range map maps `_apt` to a real id, keeps the sandbox, and
/// needs no such file.
fn write_apt_sandbox_user(tree: &Rooted) -> Result<(), DebianError> {
    tree.write(APT_SANDBOX_USER, b"APT::Sandbox::User \"root\";\n")
        .map_err(at("writing", tree, APT_SANDBOX_USER))
}

/// Writes a single apt sources file (`sources.list` or a `sources.list.d`
/// entry) at a rootfs-relative path, creating its parent directory as needed.
fn write_sources_file(tree: &Rooted, rootfs_path: &str, line: &str) -> Result<(), DebianError> {
    tree.write(rootfs_path, line.as_bytes())
        .map_err(at("writing", tree, rootfs_path))
}

/// Writes an executable script.
fn write_script(tree: &Rooted, rootfs_path: &str, contents: &str) -> Result<(), DebianError> {
    tree.write_mode(rootfs_path, contents.as_bytes(), 0o755)
        .map_err(at("writing", tree, rootfs_path))
}

/// Removes a path if it exists, treating an already-absent path as success.
fn remove_if_present(tree: &Rooted, rootfs_path: &str) -> Result<(), DebianError> {
    tree.remove(rootfs_path)
        .map_err(at("removing", tree, rootfs_path))
}

/// Reads the dpkg status database of a caller-supplied base tree, anchored to
/// that tree so nothing in it can redirect the read.
///
/// The failure is the raw one, so the layered build can tell an absent database
/// — which it reports as a misconfigured base — from a read that failed.
pub(super) fn read_base_status(base: &Path) -> io::Result<String> {
    Rooted::open(base)?.read_text(STATUS, MAX_STATUS)
}

/// Opens a tree for the host-side steps that read and write inside it.
fn open_tree(root: &Path) -> Result<Rooted, DebianError> {
    Rooted::open(root).map_err(DebianError::at("opening the tree", root))
}

/// Builds an I/O error closure for a host-side step, naming the host path the
/// tree-relative one would compose to.
///
/// [`DebianError::at`] with the path composition every host-side step here
/// needs: the operation is asked for by its tree-relative name, and only the
/// error message names a host path.
fn at(op: &'static str, tree: &Rooted, rootfs_path: &str) -> impl FnOnce(io::Error) -> DebianError {
    DebianError::at(op, tree.path(rootfs_path))
}

#[cfg(test)]
mod tests;
