//! Stage two: turning an unpacked tree into a root `apk` recognizes.
//!
//! Every package's files are on disk by the time anything here runs. What is
//! left is what `apk` does between laying a file down and calling a package
//! installed: run the install scripts, fire the triggers they registered, and
//! write the state a later `apk` reads back.
//!
//! # Why the scripts run in a second wave
//!
//! `apk` interleaves: it unpacks one package, runs its scripts, and moves on.
//! This layer unpacks the whole closure and then runs every script, which is the
//! Debian layer's shape as well.
//!
//! The order the scripts run in is what makes the two equivalent. It is the
//! order `apk` installs the closure in, each package after what it depends on,
//! not the closure's name order, because Alpine's base packages depend on each
//! other's scripts having run: `alpine-baselayout`'s `.pre-install` calls
//! `addgroup`, which is a `busybox` applet that exists only once `busybox`'s
//! own `.post-install` has run `busybox --install -s`. Run in
//! name order, that `addgroup` finds no command, the `shadow` group is never
//! created, and the failure is silent — the script sends it to `/dev/null` and
//! exits zero.
//!
//! # The scripts are executed, not interpreted
//!
//! A script is written to `/lib/apk/exec` and run there, exactly as `apk` runs
//! it, so the `#!` line decides the interpreter. That matters: `busybox`'s own
//! scripts are `#!/bin/busybox sh`, which works before any applet link exists,
//! while the rest are `#!/bin/sh`, which is a link `busybox-binsh` ships. Naming
//! an interpreter here would override both.
//!
//! # What a script may not do
//!
//! Under the default single-identity map only root is representable, so a script
//! that assigns a system group fails: `alpine-baselayout`'s `.post-install`
//! does `chown root:shadow etc/shadow`, and it fails under `apk` in the same
//! situation for the same reason. Alpine's own scripts tolerate it — every one
//! in the base closure ends `exit 0` — so nothing is stubbed out on their
//! behalf. A range identity map makes the same call succeed.
//!
//! # The owner a package states
//!
//! The extraction lays every entry down as the calling user, whom the root's
//! identity map presents as root. An entry a package states another owner for —
//! `dbus-daemon-launch-helper`, `root:messagebus` and setuid — is given that
//! owner here, between the package's `.pre-install` and its `.post-install`,
//! which is where `apk` gives it: as it lays the entry down, after the
//! pre-install has created the accounts the owner is named by. The owner is
//! named the way `apk` names it, by the name the archive records, looked up in
//! the root's own `/etc/passwd` and `/etc/group`, with the archive's id where
//! the root has no such account. A child entered into the root's map applies
//! it, since nothing outside the map can, and the installed database records
//! the ids it applied.
//!
//! Under the single-identity map no id but root exists, so no entry is given
//! another owner, and the database records the root that every entry is.

use std::borrow::Cow;
use std::ffi::OsStr;
use std::path::Path;
use std::sync::Arc;

use super::error::AlpineError;
use super::event::{AlpineEvent, AlpineObserver};
use super::installed::{DB_DIR, Database, EXEC_DIR};
use super::repository::Repository;
use crate::provision::identity::Ownership;
use crate::provision::layer::{Forward, Rooting};
use crate::provision::rooted::Rooted;
use crate::provision::shadow;
use crate::provision::stated::{self, Stated};
use crate::provision::status::Status;
use crate::{IdMapper, IdentityMap, number};
use trigger::fire_triggers;

/// The set the caller asked for, as against the closure it resolved to.
pub(super) const WORLD: &str = "etc/apk/world";

/// The architecture the root was built for.
pub(super) const ARCH: &str = "etc/apk/arch";

/// The repositories a later `apk` fetches from, one URL per line.
pub(super) const REPOSITORIES: &str = "etc/apk/repositories";

/// The keys a later `apk` verifies those repositories against.
const KEYS_DIR: &str = "etc/apk/keys";

/// The environment `apk` gives an install script, less the two it varies per
/// script.
///
/// `apk` passes exactly this `PATH` and, unless the caller preserves the
/// environment, nothing else. So a script's sandbox is launched without the
/// base environment every other sandbox starts from: a script inherits no
/// locale, no `HOME` and no `TERM`, which is also what makes what it does a
/// function of the root rather than of the machine the bootstrap ran on.
const SCRIPT_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// The system's machine id.
///
/// `dbus`'s `.post-install` runs `dbus-uuidgen --ensure=/etc/machine-id`,
/// which writes a random id that every machine deployed from the root would
/// then share.
const MACHINE_ID: &str = "etc/machine-id";

/// The state a finished root hands back to `apk`, beside its database.
///
/// One value because a layered build supplies a different one of each: its
/// `world` and its repositories are the base's plus the increment's, and its
/// keys are written into an upper where the base's copies are already visible
/// through the overlay.
pub(super) struct State<'a> {
    /// What the root asked for, one entry per line in `/etc/apk/world`, each
    /// as the bytes apk writes it.
    pub(super) world: &'a [Vec<u8>],
    /// The architecture the root was built for.
    pub(super) architecture: &'a str,
    /// The directories a later `apk` fetches indexes and packages from, one URL
    /// per line.
    pub(super) sources: &'a [String],
    /// The repositories whose trust anchors the root is given.
    pub(super) repositories: &'a [Repository],
    /// A tree already holding keys that this one shadows rather than replaces,
    /// which is a layered build's base. `None` for a full bootstrap.
    pub(super) beneath: Option<&'a Rooted>,
    /// The identity map the tree is owned through, which a directory a write
    /// carries up from [`beneath`](Self::beneath) is given the base's
    /// ownership through.
    pub(super) ownership: &'a Ownership,
}

/// Where an install script runs: the tree, how a cage is rooted on it, the map
/// that cage runs under, and the epoch it is given.
///
/// The four travel together through every step of the configure wave. `Copy`,
/// because each is a borrow or a plain value and every step passes all of them
/// on.
#[derive(Clone, Copy)]
pub(super) struct Site<'a> {
    /// The tree the scripts run against.
    pub(super) staging: &'a Path,
    /// Whole, or over a base layer for a layered build.
    pub(super) rooting: Rooting<'a>,
    /// The map the script cages run under.
    pub(super) identity_map: &'a IdentityMap,
    /// The delegate a range map is established through, where the caller
    /// supplied one.
    pub(super) id_mapper: Option<&'a Arc<dyn IdMapper>>,
    /// The `SOURCE_DATE_EPOCH` every script is given, and the date the accounts
    /// the run creates are recorded at. `None` gives the scripts none and
    /// leaves the dates as they wrote them.
    pub(super) source_date_epoch: Option<i64>,
}

/// Runs every package's install scripts, fires the triggers they registered,
/// and writes the state the finished root hands back to `apk`.
///
/// `order` is the order `apk` installs the closure in, which it was laid down
/// in, and the one the scripts run in. Between a package's pre-install and its
/// post-install, the entries it states another owner for are
/// [given](reown_declared) that owner, and `database` records it. `carried` is
/// the trigger subjects of packages a layered build's base already holds, empty
/// for a full bootstrap; they fire for the directories this wave created
/// exactly as the closure's own do, because a trigger belongs to the installed
/// root rather than to the transaction that ran it.
///
/// Once the last trigger has run, the machine identity the scripts generated is
/// [cleared](clear_run_state), so the finished root carries none, and with an
/// epoch the accounts they created are [dated](date_accounts) by it. A layered
/// build does both in the upper.
pub(super) fn configure(
    site: Site<'_>,
    database: &mut Database,
    order: &[ScriptSubject<'_>],
    carried: &[ScriptSubject<'_>],
    state: &State<'_>,
    observer: &mut dyn AlpineObserver,
) -> Result<(), AlpineError> {
    let staging = site.staging;
    let tree = open_tree(staging, state)?;
    write_state(&tree, database, state)?;
    // What the accounts' dates were before any script ran, so that afterwards
    // the ones the run wrote can be told from the ones it found.
    let found = match site.source_date_epoch {
        Some(_) => Some(shadow::account_dates(&tree, state.beneath).map_err(AlpineError::from)?),
        None => None,
    };

    let mut owned = false;
    for subject in order {
        run_script(site, &tree, subject, ScriptKind::PreInstall, observer)?;
        owned |= reown_declared(site, &tree, state, database, &subject.declared)?;
        run_script(site, &tree, subject, ScriptKind::PostInstall, observer)?;
    }
    // Written before any script ran, so the scripts read the database of the
    // root they run in, and again here once it records owners other than root.
    if owned {
        write_installed(&tree, database)?;
    }

    fire_triggers(site, &tree, database, order, carried, observer)?;
    clear_run_state(&tree)?;
    match (site.source_date_epoch, found) {
        (Some(epoch), Some(found)) => date_accounts(&tree, &found, epoch),
        _ => Ok(()),
    }
}

/// Runs `subject`'s script of `kind`, where the package carries one, after
/// asking the observer whether to stop.
fn run_script(
    site: Site<'_>,
    tree: &Rooted,
    subject: &ScriptSubject<'_>,
    kind: ScriptKind,
    observer: &mut dyn AlpineObserver,
) -> Result<(), AlpineError> {
    let Some(body) = subject.script(kind) else {
        return Ok(());
    };
    if observer.cancelled() {
        return Err(AlpineError::Cancelled);
    }
    observer.progress(AlpineEvent::Script {
        package: &subject.name,
        script: kind.name(),
    });
    run(
        site,
        tree,
        subject,
        kind,
        body,
        &[OsStr::new(&subject.version)],
        observer,
    )
}

/// Gives each entry in `declared` the owner its package states, and records the
/// ids in `database`, reporting whether any was recorded.
///
/// The names are looked up in the root's accounts as they stand now, which is
/// after the package's pre-install, as `apk` looks them up. A layered build's
/// base is `state`'s `beneath`, whose accounts the root sees where its upper
/// holds none. An owner that resolves to root is the one the entry already
/// has. So is every owner under the single-identity map, which can represent no
/// other, and nothing is given there.
///
/// An entry is given its owner only while it is what the package laid down, still
/// the owner's it was laid down as ([`stated::give`]): a caller's pre-configure
/// overlay or an earlier script may have replaced it or given it an owner of its
/// own. One left alone for that keeps the record of root it was laid down with. A
/// directory another package's statement holds for is given nothing, and the
/// record of the package that states this one says so, which is what apk's record
/// says of it.
fn reown_declared(
    site: Site<'_>,
    tree: &Rooted,
    state: &State<'_>,
    database: &mut Database,
    declared: &[Declared],
) -> Result<bool, AlpineError> {
    if declared.is_empty() || matches!(site.identity_map, IdentityMap::Single) {
        return Ok(false);
    }
    let given = stated::give(
        declared.iter().map(|entry| &entry.stated),
        site.staging,
        tree,
        state.beneath,
        state.ownership,
        AlpineError::Ownership,
    )?;
    let mut recorded = false;
    for (entry, ids) in declared.iter().zip(given) {
        let Some((uid, gid)) = ids else {
            continue;
        };
        database
            .record(entry.record)
            .own(&entry.stated.path, entry.directory, uid, gid);
        recorded = true;
    }
    Ok(recorded)
}

/// Removes what the scripts leave that belongs to their run rather than to the
/// root: the [machine id](MACHINE_ID) a script generated.
///
/// Removed, where the Debian layer empties the same file, because the two roots
/// boot differently. `machine-id(5)` gives a generic image two states, missing
/// and empty, and `systemd` generates a fresh id from either. Alpine boots
/// OpenRC, and what generates the id there is `dbus`'s own service, whose
/// `start_pre` runs `dbus-uuidgen --ensure=/etc/machine-id`, and OpenRC's
/// `machine-id` service. Both generate an id where the file is missing, while
/// `dbus-uuidgen` refuses an empty file and fails, so an emptied id would stop
/// the system bus from starting.
///
/// Only a regular file with content is removed, since that is the shape an id
/// `dbus-uuidgen` writes has. An empty file, a symbolic link, and a layered
/// build's whiteout are none of them an id this run generated, and removing a
/// whiteout would reveal the base's id through the overlay.
fn clear_run_state(tree: &Rooted) -> Result<(), AlpineError> {
    tree.remove_if(MACHINE_ID, Status::is_file_with_content)
        .map_err(AlpineError::at(
            "removing the machine id",
            tree.path(MACHINE_ID),
        ))
}

/// Records every last-change day the run wrote as the day of `epoch`, in
/// `/etc/shadow` and in the previous version busybox keeps beside it.
///
/// busybox's `adduser` writes the day it ran there: it reads the clock and no
/// `SOURCE_DATE_EPOCH`. Every day the run wrote, and only those, is rewritten,
/// as [`shadow::redate`] describes, to the epoch's
/// [`last_change_day`](shadow::last_change_day). A field is a day where it
/// [holds one](is_day).
fn date_accounts(tree: &Rooted, found: &shadow::Dates, epoch: i64) -> Result<(), AlpineError> {
    let day = shadow::last_change_day(epoch);
    shadow::redate(tree, found, day.as_bytes(), is_day).map_err(AlpineError::from)
}

/// Whether a last-change field holds a day: a decimal number other than zero.
///
/// An empty field disables aging and a zero demands a new password at the next
/// login, so neither is a date. A script that expires a password writes the
/// zero, and dating it would withdraw the demand.
fn is_day(field: &[u8]) -> bool {
    number::is_digits(field) && field.iter().any(|&digit| digit != b'0')
}

/// Writes one script into the tree and runs it in a cage rooted there.
///
/// The script is removed afterwards whether it succeeded or not, so a finished
/// root carries none: `apk` removes its own the same way, and one left behind
/// would be an executable in the image that nothing installed.
fn run(
    site: Site<'_>,
    tree: &Rooted,
    subject: &ScriptSubject<'_>,
    kind: ScriptKind,
    body: &[u8],
    args: &[&OsStr],
    observer: &mut dyn AlpineObserver,
) -> Result<(), AlpineError> {
    // The name apk gives it, so a script that inspects `$0` sees what it would
    // see under apk.
    let relative = format!(
        "{EXEC_DIR}/{}-{}.{}",
        subject.name,
        subject.version,
        kind.name(),
    );
    tree.write_mode(&relative, body, 0o755)
        .map_err(AlpineError::at("writing a script", tree.path(&relative)))?;

    let outcome = launch(site, &format!("/{relative}"), subject, kind, args, observer);
    let removed = tree
        .remove(&relative)
        .map_err(AlpineError::at("removing a script", tree.path(&relative)));
    outcome.and(removed)
}

/// Builds and runs the cage one script executes in.
fn launch(
    site: Site<'_>,
    script: &str,
    subject: &ScriptSubject<'_>,
    kind: ScriptKind,
    args: &[&OsStr],
    observer: &mut dyn AlpineObserver,
) -> Result<(), AlpineError> {
    let Site {
        staging,
        rooting,
        identity_map,
        id_mapper,
        source_date_epoch,
    } = site;
    let mut builder = rooting
        .script_cage(staging, script, identity_map, id_mapper)
        .args(args)
        .base_env(false)
        .env("PATH", SCRIPT_PATH)
        .env("APK_SCRIPT", kind.name())
        .env("APK_PACKAGE", &subject.name);
    if let Some(epoch) = source_date_epoch {
        builder = builder.env("SOURCE_DATE_EPOCH", epoch.to_string());
    }
    let cage = builder.build().map_err(AlpineError::Launch)?;
    let mut output = Forward(|stream, bytes: &[u8]| {
        observer.progress(AlpineEvent::CommandOutput { stream, bytes });
    });
    let status = cage.run_with(&mut output).map_err(AlpineError::Launch)?;
    if status.success() {
        Ok(())
    } else {
        Err(AlpineError::Script {
            package: subject.name.clone(),
            script: kind.name(),
            status,
        })
    }
}

/// Writes the state a finished root hands back to `apk`, running nothing.
///
/// What an extract-only bootstrap does in place of [`configure`]. An apk
/// installed record is a file format rather than a program's output — unlike a
/// `dpkg` one, which is `dpkg`'s to write — so a root laid out for an
/// architecture the host cannot execute can still say exactly what it holds.
pub(super) fn register(
    staging: &Path,
    database: &Database,
    state: &State<'_>,
) -> Result<(), AlpineError> {
    write_state(&open_tree(staging, state)?, database, state)
}

/// Opens the tree a run writes, over the base beneath it in a layered build,
/// so a directory a write creates in the upper never hides a link the base
/// holds ([`Rooted::over`]).
fn open_tree(staging: &Path, state: &State<'_>) -> Result<Rooted, AlpineError> {
    Rooted::open(staging)
        .and_then(|tree| tree.over(state.beneath))
        .map(|tree| tree.owned_through(state.ownership.clone()).building())
        .map_err(AlpineError::at("opening the tree", staging))
}

/// Writes the installed database alone, for a run that has recorded owners in
/// it since [`write_state`] wrote it whole.
fn write_installed(tree: &Rooted, database: &Database) -> Result<(), AlpineError> {
    let path = format!("{DB_DIR}/installed");
    tree.write(&path, &database.installed())
        .map_err(AlpineError::at("writing the database", tree.path(&path)))
}

/// Writes the database and the `/etc/apk` state.
fn write_state(tree: &Rooted, database: &Database, state: &State<'_>) -> Result<(), AlpineError> {
    write_installed(tree, database)?;
    for (name, contents) in [
        ("triggers", database.triggers()),
        (
            "scripts.tar",
            database.scripts().map_err(AlpineError::at(
                "writing the script archive",
                tree.path(DB_DIR),
            ))?,
        ),
    ] {
        let path = format!("{DB_DIR}/{name}");
        tree.write(&path, &contents)
            .map_err(AlpineError::at("writing the database", tree.path(&path)))?;
    }

    // What the caller asked for, one per line and sorted, which is what apk
    // writes and what makes the file a function of the request.
    let mut world: Vec<&[u8]> = state.world.iter().map(Vec::as_slice).collect();
    world.sort_unstable();
    world.dedup();
    let mut text = world.join(&b'\n');
    text.push(b'\n');
    tree.write(WORLD, &text)
        .map_err(AlpineError::at("writing the world", tree.path(WORLD)))?;

    let mut architecture = state.architecture.to_string();
    architecture.push('\n');
    tree.write(ARCH, architecture.as_bytes())
        .map_err(AlpineError::at("writing the architecture", tree.path(ARCH)))?;

    // One URL per line, in the order the caller configured them.
    let mut sources = state.sources.join("\n");
    if !sources.is_empty() {
        sources.push('\n');
    }
    tree.write(REPOSITORIES, sources.as_bytes())
        .map_err(AlpineError::at(
            "writing the repositories",
            tree.path(REPOSITORIES),
        ))?;

    write_keys(tree, state)
}

/// Writes each repository's trust anchor into the finished root, leaving alone
/// any key a package already installed.
///
/// `alpine-keys` ships `/etc/apk/keys` itself, so a closure containing it has
/// already written every Alpine key — and overwriting one would be this
/// bootstrap colliding with a package it installed. What is written is what the
/// closure did not supply, which is how a caller's own repository key reaches a
/// root that never installs a package carrying it.
///
/// A layered build looks in its base too. The base's `etc/apk/keys` is visible
/// through the overlay, so a key written into the upper would shadow a file the
/// base already holds rather than add one.
fn write_keys(tree: &Rooted, state: &State<'_>) -> Result<(), AlpineError> {
    for repository in state.repositories {
        for (name, pem) in repository.keys.pems() {
            let path = format!("{KEYS_DIR}/{name}");
            let mut held = tree
                .exists(&path)
                .map_err(AlpineError::at("inspecting a key", tree.path(&path)))?;
            if let (false, Some(beneath)) = (held, state.beneath) {
                held = beneath
                    .exists(&path)
                    .map_err(AlpineError::at("inspecting a key", beneath.path(&path)))?;
            }
            if held {
                continue;
            }
            tree.write(&path, pem.as_bytes())
                .map_err(AlpineError::at("writing a key", tree.path(&path)))?;
        }
    }
    Ok(())
}

/// A package's scripts, and what a run of one needs to know about it.
///
/// Assembled during the extraction so the configure wave holds no package
/// container: everything below is a few kilobytes of shell per package. A
/// layered build's base contributes subjects too, which borrow their script and
/// their patterns from the base's own files rather than holding a copy each.
pub(super) struct ScriptSubject<'a> {
    /// The package name, which names the script file and reaches its scripts.
    pub(super) name: String,
    /// The version, which names the script file and is a script's one argument.
    pub(super) version: String,
    /// The scripts the package carried.
    pub(super) scripts: Vec<(ScriptKind, Cow<'a, [u8]>)>,
    /// The path patterns whose contents changing runs the trigger.
    pub(super) triggers: Vec<Cow<'a, str>>,
    /// The entries the package laid down that state an owner other than root,
    /// which are given it after the package's pre-install. Empty for a base's
    /// package, whose entries are the base's.
    pub(super) declared: Vec<Declared>,
}

/// An entry a package laid down that states an owner other than root, as the
/// package's archive states it.
///
/// See the [module documentation](self) for how the owner is resolved and
/// where it is applied.
#[derive(Debug, Clone)]
pub(super) struct Declared {
    /// The installed record of the package that laid it down.
    pub(super) record: usize,
    /// Whether it is a directory, which the database records apart from files.
    pub(super) directory: bool,
    /// The entry and its owner. Where nothing was laid down for it, its record
    /// states the owner its package does all the same, as apk's does.
    pub(super) stated: Stated,
}

impl ScriptSubject<'_> {
    /// The body of `kind`, where the package carries one.
    fn script(&self, kind: ScriptKind) -> Option<&[u8]> {
        self.scripts
            .iter()
            .find(|(carried, _)| *carried == kind)
            .map(|(_, body)| body.as_ref())
    }
}

/// The scripts `apk` knows, re-exported so this module names them without
/// reaching through the container reader.
pub(super) use super::apk::ScriptKind;
mod trigger;

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;
    use crate::provision::layer::scratch_tree;
    use crate::provision::stated::{Found, StatedOwner};

    #[test]
    fn a_script_cage_is_launched_through_the_callers_delegate() {
        // The map an install script runs under is established through the
        // delegate the caller supplied, or a map only it can establish could
        // not be used at all. The delegate here resolves the caller alone and
        // refuses to apply it, so the launch fails at the gate, before anything
        // runs in the tree, and the refusal is the delegate's.
        use crate::idmap::testing::{Asked, Scripted};

        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        let staging = Scratch::for_test("alpine-script", "delegate");
        let recording =
            Scripted::caller().refusing_to_apply("the caller's delegate will not apply");
        let delegate = Arc::new(recording.clone()) as Arc<dyn IdMapper>;
        let site = Site {
            staging: &staging,
            rooting: Rooting::over(None),
            identity_map: &IdentityMap::Subordinate,
            id_mapper: Some(&delegate),
            source_date_epoch: None,
        };
        let subject = ScriptSubject {
            name: "probe".to_string(),
            version: "1.0-r0".to_string(),
            scripts: Vec::new(),
            triggers: Vec::new(),
            declared: Vec::new(),
        };
        let mut observer = |_event: AlpineEvent<'_>| {};
        let err = launch(
            site,
            "/bin/true",
            &subject,
            ScriptKind::PostInstall,
            &[],
            &mut observer,
        )
        .expect_err("the delegate refuses to apply the map");
        assert!(
            matches!(&err, AlpineError::Launch(crate::Error::IdentityMap(_))),
            "{err}",
        );
        let applied = recording
            .asked()
            .into_iter()
            .filter(|asked| matches!(asked, Asked::Apply(_)));
        assert_eq!(applied.count(), 1);
    }

    /// One entry of `tree` stated owned by `uname`:`gname`, or by `uid`:`gid`
    /// where the root has no such names, as it is on disk now.
    fn stated(
        tree: &Rooted,
        path: &str,
        (uname, gname): (&str, &str),
        uid: u32,
        gid: u32,
    ) -> Declared {
        let stat = tree
            .stat(path)
            .expect("the entry stats")
            .expect("the entry is there");
        Declared {
            record: 0,
            directory: false,
            stated: Stated {
                path: path.as_bytes().to_vec(),
                owner: StatedOwner {
                    uname: uname.as_bytes().to_vec(),
                    gname: gname.as_bytes().to_vec(),
                    uid,
                    gid,
                },
                laid: Some(Found::of(&stat)),
            },
        }
    }

    /// A database of one package holding each of `files` as root, at `mode`.
    fn holding(files: &[(&str, u32)]) -> Database {
        let info = super::super::pkginfo::PkgInfo::parse(
            "the package",
            b"pkgname = dbus-daemon-launch-helper\npkgver = 1-r0\narch = x86_64\nsize = 1\n",
        )
        .expect("the member parses");
        let mut record = super::super::installed::Record::open(
            &info,
            "x86_64",
            1024,
            "Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
            format!("X1{}", "0".repeat(40)),
        );
        for (path, mode) in files {
            record.file(path.as_bytes(), 0, 0, *mode, None);
        }
        let mut database = Database::default();
        database.add(record);
        database
    }

    /// A full bootstrap's state, owned through `ownership`, which is the part
    /// of it an owner is given through.
    fn owned_through(ownership: &Ownership) -> State<'_> {
        State {
            world: &[],
            architecture: "x86_64",
            sources: &[],
            repositories: &[],
            beneath: None,
            ownership,
        }
    }

    #[test]
    fn the_database_is_written_beneath_directories_a_package_closed() {
        use std::os::unix::fs::PermissionsExt;

        use ferroday_cage_testkit::scratch::mode_of;

        let ownership = Ownership::default();
        for merged_usr in [false, true] {
            for closed in ["lib/apk", "lib/apk/db", "etc/apk"] {
                for mode in [0o555, 0o000] {
                    let root = Scratch::for_test("alpine-bootstrap", "closed-database");
                    if merged_usr {
                        std::fs::create_dir_all(root.join("usr/lib")).unwrap();
                        std::os::unix::fs::symlink("usr/lib", root.join("lib")).unwrap();
                    }
                    let shipped = root.join(closed);
                    std::fs::create_dir_all(&shipped).unwrap();
                    std::fs::set_permissions(&shipped, PermissionsExt::from_mode(mode)).unwrap();

                    register(&root, &Database::default(), &owned_through(&ownership))
                        .unwrap_or_else(|err| {
                            panic!("{closed} at {mode:o}: {}", crate::ErrorChain::new(&err))
                        });

                    assert_eq!(mode_of(&shipped), mode, "{closed}");
                    std::fs::set_permissions(&shipped, PermissionsExt::from_mode(0o700)).unwrap();
                    for written in ["lib/apk/db/installed", "lib/apk/db/triggers", WORLD] {
                        assert!(root.join(written).is_file(), "{closed}: {written}");
                    }
                }
            }
        }
    }

    #[test]
    fn under_the_single_identity_map_no_owner_is_given() {
        // Root is the only id the map holds, so every entry is the root it was
        // laid down as, and the database says so.
        let (staging, tree) = scratch_tree("alpine-bootstrap", "owners-single");
        tree.write_mode("usr/libexec/helper", b"#!/bin/sh\n", 0o4750)
            .unwrap();
        tree.write("etc/group", b"messagebus:x:101:\n").unwrap();
        let declared = [stated(
            &tree,
            "usr/libexec/helper",
            ("root", "messagebus"),
            0,
            0,
        )];
        let mut database = holding(&[("usr/libexec/helper", 0o4750)]);
        let site = Site {
            staging: &staging,
            rooting: Rooting::over(None),
            identity_map: &IdentityMap::Single,
            id_mapper: None,
            source_date_epoch: None,
        };
        let ownership = Ownership::default();
        assert!(
            !reown_declared(
                site,
                &tree,
                &owned_through(&ownership),
                &mut database,
                &declared
            )
            .expect("nothing to give")
        );
        let installed = String::from_utf8(database.installed()).expect("the database is text");
        assert!(installed.contains("R:helper\na:0:0:4750\n"), "{installed}");
    }

    #[test]
    fn a_directory_another_package_describes_is_recorded_as_stated_and_not_given() {
        // Its record says what its package states, resolved as any owner is,
        // and nothing on disk changes, so no child is asked for: the map here
        // could not be established.
        let (staging, tree) = scratch_tree("alpine-bootstrap", "owners-shared");
        tree.write("etc/passwd", b"svc:x:100:101::/:/sbin/nologin\n")
            .unwrap();
        tree.write("etc/group", b"svc:x:101:\n").unwrap();
        std::fs::create_dir_all(staging.join("var/lib/svc")).unwrap();
        let mut declared = [stated(&tree, "var/lib/svc", ("svc", "svc"), 0, 0)];
        declared[0].directory = true;
        declared[0].stated.laid = None;
        let mut database = holding(&[]);
        database.record(0).directory(b"var/lib/svc", 0, 0, 0o750);
        let site = Site {
            staging: &staging,
            rooting: Rooting::over(None),
            identity_map: &IdentityMap::Subordinate,
            id_mapper: None,
            source_date_epoch: None,
        };
        assert!(
            reown_declared(
                site,
                &tree,
                &owned_through(&Ownership::default()),
                &mut database,
                &declared
            )
            .expect("nothing is given"),
            "the database is written again with what it records"
        );
        let installed = String::from_utf8(database.installed()).expect("the database is text");
        assert!(
            installed.contains("F:var/lib/svc\nM:100:101:750\n"),
            "{installed}"
        );
    }

    #[cfg(feature = "subid")]
    #[test]
    fn an_entry_a_script_gave_an_owner_keeps_it() {
        // An earlier script owns a file of a package that is not configured
        // yet. The file is still the one the package laid down, and the owner is
        // no longer the one it was laid down as, so the script's holds and the
        // database keeps the root it was laid down with.
        use std::os::unix::fs::MetadataExt as _;

        use crate::provision::reown::{Owed, Owner, Reown};

        if !ferroday_cage_testkit::require::userns() || !ferroday_cage_testkit::require::range_map()
        {
            return;
        }
        let (staging, tree) = scratch_tree("alpine-bootstrap", "owners-scripted");
        tree.write("etc/passwd", b"").unwrap();
        tree.write("etc/group", b"").unwrap();
        tree.write("srv/scripted", b"").unwrap();
        tree.write("srv/untouched", b"").unwrap();
        let declared = [
            stated(&tree, "srv/scripted", ("", ""), 7, 8),
            stated(&tree, "srv/untouched", ("", ""), 7, 8),
        ];
        let ownership = Ownership::new(&IdentityMap::Subordinate, None);
        let scripted = tree.stat("srv/scripted").unwrap().unwrap();
        Reown::new(&staging, &ownership)
            .run(&[Owed::new(
                b"srv/scripted".to_vec(),
                Owner::Tree { uid: 5, gid: 6 },
                scripted.id(),
            )])
            .expect("the script's owner is given");

        let mut database = holding(&[("srv/scripted", 0o644), ("srv/untouched", 0o644)]);
        let site = Site {
            staging: &staging,
            rooting: Rooting::over(None),
            identity_map: &IdentityMap::Subordinate,
            id_mapper: None,
            source_date_epoch: None,
        };
        let state = owned_through(&ownership);
        assert!(
            reown_declared(site, &tree, &state, &mut database, &declared).expect("owners given")
        );

        let host = |path: &str| {
            let held = std::fs::symlink_metadata(staging.join(path)).unwrap();
            (held.uid(), held.gid())
        };
        let (scripted, untouched) = (host("srv/scripted"), host("srv/untouched"));
        assert_eq!(untouched.0 - scripted.0, 7 - 5, "the script's user holds");
        assert_eq!(untouched.1 - scripted.1, 8 - 6, "the script's group holds");
        let installed = String::from_utf8(database.installed()).expect("the database is text");
        assert!(
            installed.contains("R:scripted\nR:untouched\na:7:8:644\n"),
            "{installed}"
        );
    }

    #[cfg(feature = "subid")]
    #[test]
    fn an_entry_is_given_the_owner_its_package_names_in_the_roots_accounts() {
        // `dbus-daemon-launch-helper` as Alpine ships it: `root:messagebus` and
        // setuid, with 0 as the archive's gid, so only the name says which
        // group. The name is looked up in the root, an unknown name falls back
        // to the archive's id, and a replaced entry is left as it is.
        if !ferroday_cage_testkit::require::userns() || !ferroday_cage_testkit::require::range_map()
        {
            return;
        }
        let (staging, tree) = scratch_tree("alpine-bootstrap", "owners-subordinate");
        tree.write(
            "etc/passwd",
            b"root:x:0:0:root:/root:/bin/sh\nmessagebus:x:100:101::/:/sbin/nologin\n",
        )
        .unwrap();
        tree.write("etc/group", b"root:x:0:\nmessagebus:x:101:\n")
            .unwrap();
        tree.write_mode("usr/libexec/helper", b"#!/bin/sh\n", 0o4750)
            .unwrap();
        tree.write("usr/libexec/numeric", b"").unwrap();
        tree.write("usr/libexec/replaced", b"laid down").unwrap();
        let declared = [
            stated(&tree, "usr/libexec/helper", ("root", "messagebus"), 0, 0),
            stated(
                &tree,
                "usr/libexec/numeric",
                ("no-such-user", "no-such-group"),
                7,
                8,
            ),
            stated(
                &tree,
                "usr/libexec/replaced",
                ("messagebus", "messagebus"),
                0,
                0,
            ),
        ];
        // The last is replaced since, as a caller's overlay replaces a file.
        tree.rename("usr/libexec/replaced", "usr/libexec/kept")
            .unwrap();
        tree.write("usr/libexec/replaced", b"a replacement")
            .unwrap();

        let mut database = holding(&[
            ("usr/libexec/helper", 0o4750),
            ("usr/libexec/numeric", 0o644),
            ("usr/libexec/replaced", 0o644),
        ]);
        let site = Site {
            staging: &staging,
            rooting: Rooting::over(None),
            identity_map: &IdentityMap::Subordinate,
            id_mapper: None,
            source_date_epoch: None,
        };
        let ownership = Ownership::new(&IdentityMap::Subordinate, None);
        assert!(
            reown_declared(
                site,
                &tree,
                &owned_through(&ownership),
                &mut database,
                &declared
            )
            .expect("owners given")
        );

        let installed = String::from_utf8(database.installed()).expect("the database is text");
        for line in ["R:helper\na:0:101:4750\n", "R:numeric\na:7:8:644\n"] {
            assert!(installed.contains(line), "{line:?} in {installed}");
        }
        assert!(
            installed.ends_with("R:replaced\n\n"),
            "the replaced entry keeps root: {installed}",
        );

        // Read back through the map, which is what the root means by the
        // ownership on disk.
        let mut archive = Vec::new();
        crate::provision::export_tar(&*staging, &mut archive, IdentityMap::Subordinate)
            .expect("the tree exports");
        let mut reader = crate::provision::tar::TarReader::in_memory(&archive[..]);
        let mut owners = std::collections::HashMap::new();
        while let Some(entry) = reader.next_entry().expect("the archive reads") {
            owners.insert(
                entry.path().to_vec(),
                (entry.uid(), entry.gid(), entry.mode()),
            );
        }
        let owner = |path: &str| owners.get(path.as_bytes()).copied();
        assert_eq!(owner("./usr/libexec/helper"), Some((0, 101, 0o4750)));
        assert_eq!(owner("./usr/libexec/numeric"), Some((7, 8, 0o644)));
        assert_eq!(owner("./usr/libexec/replaced"), Some((0, 0, 0o644)));
    }

    /// The accounts `found` in a shadow file, as `shadow::account_dates`
    /// records them.
    fn found(lines: &[(&str, &str)]) -> shadow::Dates {
        lines
            .iter()
            .map(|(name, day)| (name.as_bytes().to_vec(), day.as_bytes().to_vec()))
            .collect()
    }

    /// Dates the shadow file `after` in a scratch tree as a run that found
    /// `before` and was given `epoch`, and returns what the file then holds.
    fn date(tag: &str, before: &shadow::Dates, after: &[u8], epoch: i64) -> Vec<u8> {
        let (staging, tree) = scratch_tree("alpine-bootstrap", tag);
        tree.write_mode("etc/shadow", after, 0o640).unwrap();
        date_accounts(&tree, before, epoch).expect("the accounts are dated");
        std::fs::read(staging.join("etc/shadow")).unwrap()
    }

    #[test]
    fn only_the_days_the_run_wrote_are_dated() {
        // root and bin as a package ships them, with no date and with one; klogd
        // created by the run; daemon's date changed by it.
        let before = found(&[("root", ""), ("bin", "0"), ("daemon", "19000")]);
        let after = b"root:::0:::::\nbin:!:0:0:::::\ndaemon:!:20722:0:::::\n\
                      klogd:!:20722:0:99999:7:::\n";
        assert_eq!(
            date("dated", &before, after, 1_700_000_000),
            b"root:::0:::::\nbin:!:0:0:::::\ndaemon:!:19675:0:::::\n\
              klogd:!:19675:0:99999:7:::\n"
        );
    }

    #[test]
    fn the_first_day_of_1970_records_no_date() {
        // A day of zero would demand every account's password be changed at
        // its next login; an empty field disables aging, as useradd writes.
        let after = b"root:::0:::::\nklogd:!:20722:0:99999:7:::\n";
        for epoch in [0, 86_399] {
            assert_eq!(
                date("dated-day-zero", &found(&[("root", "")]), after, epoch),
                b"root:::0:::::\nklogd:!::0:99999:7:::\n",
                "{epoch}",
            );
        }
    }

    #[test]
    fn a_demand_for_a_new_password_is_not_a_date() {
        // A script that expires a password writes a zero, which is not a day
        // the run happened on; dating it would withdraw the demand. Nor is
        // anything that is not a decimal number.
        for field in [&b"0"[..], b"00", b"", b"x1", b"-1"] {
            assert!(!is_day(field), "{:?}", String::from_utf8_lossy(field));
        }
        assert!(is_day(b"20722") && is_day(b"01"));
        let after = b"root:!:0:0:::::\nodd:!:x1:0:::::\n";
        assert_eq!(date("expired", &found(&[]), after, 1_700_000_000), after);
    }

    #[test]
    fn a_generated_machine_id_is_removed() {
        // What `dbus-uuidgen --ensure` leaves: 32 hex digits and a newline.
        let (staging, tree) = scratch_tree("alpine-bootstrap", "machine-id");
        tree.write_mode(MACHINE_ID, b"bab73fe9c7e4506ef70334906ab8378f\n", 0o444)
            .unwrap();

        clear_run_state(&tree).expect("the run state is cleared");

        assert!(std::fs::symlink_metadata(staging.join(MACHINE_ID)).is_err());
    }

    #[test]
    fn a_machine_id_the_run_did_not_generate_is_left_alone() {
        // No id: nothing is created, since dbus's service generates one from
        // the missing file at boot.
        let (staging, tree) = scratch_tree("alpine-bootstrap", "no-machine-id");
        clear_run_state(&tree).expect("an absent id clears");
        assert!(std::fs::symlink_metadata(staging.join(MACHINE_ID)).is_err());

        // An empty file is not what `dbus-uuidgen` writes.
        tree.write(MACHINE_ID, b"").unwrap();
        clear_run_state(&tree).expect("an empty id clears");
        assert_eq!(std::fs::read(staging.join(MACHINE_ID)).unwrap(), b"");

        // Nor is anything that is not a regular file. A directory would fail
        // the unlink outright if it were attempted.
        std::fs::remove_file(staging.join(MACHINE_ID)).unwrap();
        std::fs::create_dir(staging.join(MACHINE_ID)).unwrap();
        clear_run_state(&tree).expect("a directory is left alone");
        assert!(staging.join(MACHINE_ID).is_dir());
    }

    #[test]
    fn a_link_at_the_machine_id_is_neither_removed_nor_followed() {
        // The cleanup runs after every script, so a script can leave a link
        // there. It is not an id the run generated, and the file it names is
        // not inspected through it.
        let (staging, tree) = scratch_tree("alpine-bootstrap", "machine-id-link");
        let victim = staging.join("victim");
        std::fs::write(&victim, b"host contents\n").unwrap();
        std::fs::create_dir_all(staging.join("etc")).unwrap();
        std::os::unix::fs::symlink(&victim, staging.join(MACHINE_ID)).unwrap();

        clear_run_state(&tree).expect("the run state is cleared");

        assert_eq!(std::fs::read(&victim).unwrap(), b"host contents\n");
        assert_eq!(
            std::fs::read_link(staging.join(MACHINE_ID)).unwrap(),
            victim
        );
    }
}
