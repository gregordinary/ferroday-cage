//! The merge: laying a package's files into the root, and registering the entry
//! portage reads back.
//!
//! A stage3 arrives with a populated `/var/db/pkg`, so a root this layer
//! installs into and does not register is a root whose database is a lie:
//! portage would rebuild what is already there, and `--depclean` would remove
//! it. So the merge writes an entry, and it is held to the standard
//! `alpine/installed.rs` set — compared against one portage merged the same way.
//!
//! # An entry is the container's metadata plus three files portage computes
//!
//! Compared file by file against a stage3's own entries, a vdb entry is exactly
//! the container's `metadata/` directory with three additions:
//!
//! | File | What it is | Where it comes from |
//! | --- | --- | --- |
//! | `CONTENTS` | every installed path, with a digest and mtime per file | computed while merging |
//! | `COUNTER` | the global merge ordinal | the root's `/var/cache/edb/counter`, and every entry's own |
//! | `BINPKGMD5` | the MD5 of the container it came from | the container, as portage takes it |
//!
//! `BINPKGMD5` is taken over the container as it was read, which the plan's MD5
//! has already been held to. `CONTENTS` is computed while merging, and its
//! `obj` lines carry an MD5 too — a bookkeeping checksum portage compares to
//! decide whether a file has been edited since it was merged, never a trust
//! decision.
//!
//! # The one deliberate difference
//!
//! A `sym` line's timestamp. Portage records the mtime the filesystem gave the
//! link when it created it, because its own merge does not carry a symbolic
//! link's mtime across; this layer's extractor does, so the timestamp recorded
//! here is the archive's and it matches what is on disk. That is what the field
//! is *for* — portage reads it to tell a link that has been replaced from one
//! that has not — so recording the true mtime serves the purpose better, and it
//! makes a root this layer builds reproducible where portage's is not.
//!
//! # Phase functions are not run
//!
//! Around 30% of packages define a `pkg_postinst` or `pkg_preinst`, and they
//! live in `environment.bz2` as a serialized bash environment: running one means
//! running portage's `ebuild.sh` with the eclasses it was built against. This
//! layer merges files and registers the entry, and does neither.
//!
//! What that costs is worth naming rather than discovering. An
//! `acct-user`/`acct-group` package ships a `sysusers.d` fragment and creates
//! the account in `pkg_preinst`, so the account is not created;
//! `ca-certificates` does not regenerate its bundle; icon and font caches are
//! not rebuilt. It is the same seam Debian's layer has and the opposite
//! decision: Debian's maintainer scripts are executables the layer can run
//! inside the sandbox, so it runs them, while Gentoo's are bash functions that
//! need the guest's package manager. A caller who needs them has a root portage
//! can act on, which is the strongest argument for registering the entry
//! properly.
//!
//! Nor is `env-update`, which portage runs after a merge that changed
//! `/etc/env.d`: `/etc/ld.so.conf` and `/etc/profile.env` are not regenerated,
//! and `ldconfig` does not run, so a library in a directory only an `env.d`
//! `LDPATH` names is not found by the dynamic linker until `env-update` runs.
//!
//! # `CONFIG_PROTECT` is not honoured, nor are collisions refused
//!
//! An existing file under `/etc` is overwritten rather than given portage's
//! `._cfg0000_` treatment. The layer builds roots rather than upgrading live
//! systems, and a root whose configuration depends on merge order is not
//! reproducible.
//!
//! A file, link or pipe the root already holds at a path the image ships is
//! replaced, where portage's default `protect-owned` refuses the merge when
//! another package owns it. The entry that owned it keeps its `CONTENTS` line,
//! so two entries claim the path. The merge reports each path it replaced, so
//! a caller learns of it rather than finding it.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fmt::Write as _;
use std::path::Path;

use super::error::GentooError;
use super::gpkg::{IMAGE_DIR, Package};
use super::installed::MERGING_PREFIX;
use super::md5;
use super::plan::PlannedPackage;
use crate::path;
use crate::provision::ProvisionError;
use crate::provision::digest;
use crate::provision::extract::{Cancelled, Extraction, Placement};
use crate::provision::overlay::{AncestorLink, Merged, merged_lookup};
use crate::provision::rooted::Rooted;
use ferrotape::EntryKind;

/// The most paths one binary package may ship.
///
/// Every one becomes a line of the database entry's `CONTENTS`, held in memory
/// until the entry is written. The largest package Gentoo publishes ships tens
/// of thousands; this is an order above that, and it bounds what a container
/// whose length passed the index's `SIZE` can still make the merge spend.
const MAX_CONTENTS_ENTRIES: usize = 1_000_000;

/// Where portage keeps its database inside a root.
///
/// One name for both halves, because the pair is what must agree: the merge
/// writes an entry under this path and the reader of a root's database
/// ([`installed`](mod@crate::provision::gentoo::installed)) reads one back, and
/// a spelling that moved in one alone would register packages where the layer
/// will not find them — resolution would report a populated root as empty and
/// install every dependency it already had.
pub(super) const DB_DIR: &str = "var/db/pkg";

/// The file inside a database entry holding the ordinal the package's merge
/// was stamped with.
///
/// One name for the reason [`DB_DIR`] is: the merge writes it and the reader of
/// a root's database reads it back, and the merge ordinal continues from the
/// greatest one the entries record. A spelling that moved in one alone would
/// have a merge reissue an ordinal an entry already carries.
pub(super) const COUNTER_FILE: &str = "COUNTER";

/// The file inside a database entry naming the MD5 of the binary package it was
/// merged from, where it was merged from one.
///
/// One name for the reason [`COUNTER_FILE`] is: the merge writes it, and the
/// reader of a root's database reads it back to tell which build a replayed
/// plan finds the root already holding.
pub(super) const BINPKGMD5_FILE: &str = "BINPKGMD5";

/// Where portage keeps the ordinal it stamped the last merge into a root with:
/// one number for the whole root, beside the one each entry records in its
/// [`COUNTER_FILE`].
const ROOT_COUNTER: &str = "var/cache/edb/counter";

/// The most of [`ROOT_COUNTER`] this reads.
///
/// The ordinal is a `u64`, twenty digits at most; a file longer than this is
/// not a counter, and a root whose counter has been grown without being
/// written to is refused here rather than read into memory.
const MAX_COUNTER_BYTES: u64 = 64;

/// One of the three files a merge writes that the container does not carry.
/// The other two are [`COUNTER_FILE`] and [`BINPKGMD5_FILE`], which a root's
/// reader reads back.
const CONTENTS_FILE: &str = "CONTENTS";

/// One installed path, as the merge laid it down.
///
/// Collected while the image is extracted and rendered afterwards, because an
/// `obj` line carries the digest of what was written and the extractor's hook
/// runs before the bytes are.
enum Laid {
    /// A directory: `dir <path>`.
    Directory(String),
    /// A regular file, or anything the extractor writes as one: `obj <path>
    /// <md5> <mtime>`.
    File(String, i64),
    /// A symbolic link: `sym <path> -> <target> <mtime>`.
    Link(String, String, i64),
    /// A named pipe: `fif <path>`.
    ///
    /// Portage's own line type for one, and the reason this is a variant rather
    /// than an `obj`: a fifo has no contents to digest, and opening one to look
    /// for some blocks until something opens the write end — which, inside a
    /// provisioning run, nothing will. Recording it as a file would hang the
    /// merge rather than fail it.
    ///
    /// Character and block devices have a line type of portage's too, `dev`, and
    /// no variant here: the extractor skips them before the hook sees them,
    /// since laying one down needs privilege the layer does not have and the
    /// sandbox provides its own `/dev`.
    Fifo(String),
}

/// Merges `package` into the root and registers its database entry.
///
/// `over` is the base a layered build's root is an overlay upper over, which
/// the image is placed through ([`Extraction::over`]): an entry under `lib64/`,
/// over a base whose `lib64` is a link to `usr/lib64`, lands at `usr/lib64` in
/// the upper beside a copy of the link, rather than becoming a directory that
/// hides it. `CONTENTS` records each path as the image spells it, as portage
/// records a path it merged through a link to a directory, and the digest of
/// each file is read through the same link.
///
/// # Errors
///
/// Returns [`GentooError::Container`] for a container that ships something the
/// root's database cannot record: a metadata file whose name is not one path
/// component, more than [`MAX_CONTENTS_ENTRIES`] paths, or a path or a link
/// target that is not UTF-8 or that holds a line ending. Returns
/// [`GentooError::Io`] where the root could not be written or a merged file
/// could not be read back, and whatever the extractor reports for an image
/// archive it will not unpack, [`ProvisionError::Cancelled`] among it where
/// `cancelled` answers `true` part way through.
///
/// Answers the paths the image replaced something other than a directory at,
/// which the root already held, as the image names them.
///
/// The root comes three ways, its path, its base, and the tree held open, and
/// the package two, its container's path and what was read from it, so the
/// merge takes one argument more than the lint allows rather than a bundle
/// gathered for this call alone.
#[expect(clippy::too_many_arguments)]
pub(super) fn merge(
    root: &Path,
    over: Option<&Path>,
    rooted: &Rooted,
    container: &Path,
    package: &Package,
    planned: &PlannedPackage,
    counter: u64,
    cancelled: &mut Cancelled<'_>,
) -> Result<Vec<String>, ProvisionError> {
    let entry = entry_dir(planned, "");
    let merging = entry_dir(planned, MERGING_PREFIX);
    let lower = over
        .map(|over| Rooted::open(over).map_err(GentooError::at("opening", over)))
        .transpose()?;
    let layers: Vec<&Rooted> = std::iter::once(rooted).chain(lower.as_ref()).collect();
    let mut extraction = Extraction::new(root)?
        .over(over)?
        .under(IMAGE_DIR.as_bytes());
    let (laid, replaced) = extract_image(
        root,
        &mut extraction,
        &layers,
        container,
        package,
        cancelled,
    )?;
    // Read back before the directories are given their modes, one of which may
    // deny its owner the way to the files in it.
    let contents = render_contents(root, rooted, &laid)?;
    extraction.finalize()?;

    // The metadata files first, then the three portage computes. Written after
    // the image rather than before: an entry that named files the root does not
    // have would be worse than no entry, and a failure part way through an
    // extraction leaves the staging tree that `provision::ensure` removes.
    //
    // The entry is written under portage's `-MERGING-` name and renamed into
    // place whole, as portage writes one, so a merge that stops part way into a
    // tree that is kept, a layered build's upper, leaves a directory every
    // reader passes over rather than an entry missing its `SLOT`, which fails
    // every later read of the root, or its `CONTENTS`, which reads as installed.
    // One such a stopped merge left is removed first, as portage removes it.
    rooted
        .remove_dir_of_files(&merging)
        .map_err(GentooError::at(
            "removing an interrupted merge's entry",
            root,
        ))?;
    for (name, bytes) in package.metadata_files() {
        // A metadata file is a name from inside a verified container, and it
        // becomes a leaf of a path. The container's reader has already held it
        // to one ordinary component; this is the boundary it crosses, so the
        // rule is asked again here.
        if !path::is_ordinary_component(name.as_bytes()) {
            return Err(GentooError::container(
                container,
                format!("names a metadata file {name:?}, which is not one path component"),
            )
            .into());
        }
        rooted
            .write(format!("{merging}/{name}"), bytes)
            .map_err(GentooError::at("writing a package database entry", root))?;
    }
    rooted
        .write(format!("{merging}/{CONTENTS_FILE}"), contents.as_bytes())
        .map_err(GentooError::at("writing a package database entry", root))?;
    // Newline-terminated, as portage writes it, where COUNTER is not.
    rooted
        .write(
            format!("{merging}/{BINPKGMD5_FILE}"),
            format!("{}\n", package.md5()).as_bytes(),
        )
        .map_err(GentooError::at("writing a package database entry", root))?;
    // Written with no trailing newline, as portage writes it, where every other
    // one-line file it writes carries one.
    rooted
        .write(
            format!("{merging}/{COUNTER_FILE}"),
            counter.to_string().as_bytes(),
        )
        .map_err(GentooError::at("writing a package database entry", root))?;
    let registering = || GentooError::at("registering a package database entry", root);
    if let Some(lower) = &lower {
        // The base can hold an entry of the same name that the upper hides,
        // since the package was removed in the sandbox. What hides it, a
        // whiteout, gives way to the new entry, which then has to hide the
        // base's files itself. It is marked first, so a merge that stops
        // between the two steps leaves the old entry hidden.
        if lower.stat(&entry).map_err(registering())?.is_some() {
            rooted.mark_opaque(&merging).map_err(registering())?;
        }
        rooted
            .remove_if(&entry, |held| !held.is_directory())
            .map_err(registering())?;
    }
    rooted.rename(&merging, &entry).map_err(registering())?;
    // And the root's own counter advances with it, so the next merge -- this
    // layer's or portage's own, inside the finished sandbox -- takes the next
    // ordinal rather than reissuing this one.
    rooted
        .write(ROOT_COUNTER, counter.to_string().as_bytes())
        .map_err(GentooError::at("writing the merge counter", root))?;
    Ok(replaced)
}

/// The database directory this package's entry belongs at.
///
/// Composed from the plan rather than from the container. The two say the same
/// thing — [`Package::read`](super::gpkg::Package::read) refuses a container
/// whose `CATEGORY`, `PF` and `BUILD_ID` are not the ones the plan named — and
/// composing from the plan is what makes that a statement about one reading
/// instead of two: the bytes the identity check held are the bytes the path is
/// built from, with no second parse of the metadata to keep in step with the
/// first.
///
/// `PF` is the package's name and version with no category and no build id,
/// which is exactly what portage names an entry directory. The plan holds the
/// two halves separately, so the entry directory is the pair rejoined.
///
/// `prefix` goes before `PF`: none for the entry, and portage's
/// [`MERGING_PREFIX`] for the name the entry is written under before it is
/// renamed into place, in the same category.
fn entry_dir(planned: &PlannedPackage, prefix: &str) -> String {
    // Both halves passed `PlannedPackage::unusable` on the way in: the name is a
    // package the atom grammar admits, so it is one category and one name with
    // neither able to be `.`, `..`, or carry a separator, and the version parses
    // under the Gentoo grammar.
    let (category, name) = planned
        .name
        .split_once('/')
        .expect("a planned package names a category and a name");
    format!("{DB_DIR}/{category}/{prefix}{name}-{}", planned.version)
}

/// Extracts the container's image into `root` through `extraction`, which its
/// caller finalizes, recording what it laid down and the paths it replaced
/// something other than a directory at, which `layers`, the root's merged view,
/// held before: the root itself first.
///
/// tar permits an image to ship one path twice, and a database that recorded it
/// twice would describe one file by two. The path is recorded once, as the
/// entry that is there when the image is laid down, which is what portage
/// records: it unpacks the image and then reads what it unpacked. That is the
/// last entry the image ships at the path, except for a directory shipped where
/// the image shipped a link. The extraction keeps a link that resolves to a
/// directory and replaces one that does not, so the tree is asked which, once
/// the image is down.
fn extract_image(
    root: &Path,
    extraction: &mut Extraction,
    layers: &[&Rooted],
    container: &Path,
    package: &Package,
    cancelled: &mut Cancelled<'_>,
) -> Result<(Vec<Laid>, Vec<String>), ProvisionError> {
    let mut image = package.image(container)?;
    let mut laid: Vec<Laid> = Vec::new();
    // Where each of the image's own paths is described, so a path it ships
    // twice is described again rather than twice, and is not reported as one
    // the root held.
    let mut described: HashMap<String, usize> = HashMap::new();
    let mut shipped = 0;
    // The directories shipped where the image had shipped a link.
    let mut through: Vec<(String, usize)> = Vec::new();
    let mut replaced = Vec::new();
    extraction.extract(
        &mut image,
        &mut |entry, components| {
            if shipped >= MAX_CONTENTS_ENTRIES {
                // The extraction stops here rather than at the end: a container
                // that ships more paths than this is not one to keep unpacking
                // into a root while deciding what to do about it.
                return Err(GentooError::container(
                    container,
                    format!("ships more than {MAX_CONTENTS_ENTRIES} paths"),
                )
                .into());
            }
            shipped += 1;
            // A path is bytes and `CONTENTS` is a text file portage reads line by
            // line, so one it cannot read back as written cannot be recorded --
            // and a path in the database that does not describe what is on disk is
            // worse than a refusal. A link's target is recorded on the same line,
            // so it is held to the same rule.
            let path = recordable(components.join(&b'/').to_vec()).map_err(|why| {
                ProvisionError::from(GentooError::container(
                    container,
                    format!("ships a path that {why}"),
                ))
            })?;
            if entry.kind() != EntryKind::Directory
                && !described.contains_key(&path)
                && holds_other_than_a_directory(layers, &path)
                    .map_err(|err| GentooError::at("inspecting", root.join(&path))(err))?
            {
                replaced.push(path.clone());
            }
            let at = described.entry(path.clone());
            let line = match entry.kind() {
                EntryKind::Directory => Laid::Directory(path),
                EntryKind::Symlink => {
                    let target = recordable(entry.link_target().to_vec()).map_err(|why| {
                        ProvisionError::from(GentooError::container(
                            container,
                            format!("ships a link at {path:?} whose target {why}"),
                        ))
                    })?;
                    Laid::Link(path, target, entry.mtime().secs())
                }
                EntryKind::Fifo => Laid::Fifo(path),
                // Regular files, and what the reader reads as one -- which is
                // what the extractor writes them as too.
                _ => Laid::File(path, entry.mtime().secs()),
            };
            match at {
                Entry::Vacant(at) => {
                    at.insert(laid.len());
                    laid.push(line);
                }
                Entry::Occupied(at) => match (&laid[*at.get()], &line) {
                    (Laid::Link(..), Laid::Directory(path)) => {
                        through.push((path.clone(), *at.get()));
                    }
                    _ => laid[*at.get()] = line,
                },
            }
            Ok(Placement::Write)
        },
        cancelled,
    )?;
    for (path, at) in through {
        let is_directory = layers[0]
            .stat(&path)
            .map_err(GentooError::at("inspecting", root.join(&path)))?
            .is_some_and(|stat| stat.is_directory());
        if is_directory {
            laid[at] = Laid::Directory(path);
        }
    }
    Ok((laid, replaced))
}

/// Whether the merged view of `layers` holds something other than a
/// directory at `path`: what an image entry there replaces.
fn holds_other_than_a_directory(layers: &[&Rooted], path: &str) -> std::io::Result<bool> {
    let shown = merged_lookup(layers, Path::new(path), AncestorLink::PassesDown)?;
    Ok(matches!(shown, Merged::Entry { status, .. } if !status.is_directory()))
}

/// `bytes` as text a `CONTENTS` line can hold, or why it cannot hold it.
///
/// Portage reads the file a line at a time, with Python's universal newlines,
/// so a carriage return ends a line as a newline does. A path or a target
/// holding either would be read back as two lines, the second whatever the
/// container spelled after it: `usr/lib/x\nobj /etc/shadow ...` registers the
/// package as the owner of a file it never shipped, which an unmerge then
/// removes. Portage's own merge refuses a package whose paths hold either,
/// for the same reason. The text must also be UTF-8, which is what the file
/// is read as.
fn recordable(bytes: Vec<u8>) -> Result<String, &'static str> {
    let text = String::from_utf8(bytes).map_err(|_| "is not UTF-8")?;
    if text.contains(['\n', '\r']) {
        return Err("holds a line ending, which a database line cannot hold");
    }
    Ok(text)
}

/// Renders the entry's `CONTENTS` from the paths the merge laid down.
///
/// A file's digest is taken from what is on disk rather than from the archive,
/// because that is what the field describes: portage compares it against the
/// file to decide whether it has been edited since it was merged, so a value
/// that described the archive instead would report every file as edited the
/// moment the two could differ. It is streamed, so a hundred-megabyte binary
/// costs what a shell script costs.
fn render_contents(root: &Path, rooted: &Rooted, laid: &[Laid]) -> Result<String, GentooError> {
    let mut out = String::new();
    let mut chunk = digest::chunk();
    for entry in laid {
        match entry {
            Laid::Directory(path) => {
                let _ = writeln!(out, "dir /{path}");
            }
            Laid::Link(path, target, mtime) => {
                let _ = writeln!(out, "sym /{path} -> {target} {mtime}");
            }
            Laid::Fifo(path) => {
                let _ = writeln!(out, "fif /{path}");
            }
            Laid::File(path, mtime) => {
                // The path is composed only for a failure: a package can hold
                // thousands of files.
                let digesting =
                    |err| GentooError::at("digesting a merged file", root.join(path))(err);
                let mut file = rooted.reader(path).map_err(digesting)?;
                let (md5, _) = md5::stream_in(&mut file, &mut chunk).map_err(digesting)?;
                let _ = writeln!(out, "obj /{path} {md5} {mtime}");
            }
        }
    }
    Ok(out)
}

/// The ordinal the root's counter file says the last merge into `root` was
/// stamped with, or zero where it holds none.
///
/// Portage keeps one number per root and hands each merge the next, so the
/// database records the order things were installed in. A stage3 arrives with
/// its own -- 391 for the roots this was measured against -- and an increment
/// staged over one has to continue that sequence rather than start again: two
/// packages sharing an ordinal is a database that cannot say which was merged
/// first.
///
/// The file is half of where the sequence continues from. Portage takes the
/// greater of it and every ordinal its database's entries record, so a counter
/// file removed or rolled back does not reissue one, and the install wave does
/// the same with [`Installed::last_counter`](super::Installed::last_counter).
/// A layered build asks this of the base as well as of the upper, which is the
/// merged view's answer.
///
/// The value is read as portage reads it, with Python's `int()`, which takes
/// the whitespace around it and a sign, rather than through `number::digits`.
/// One that does not parse is read as zero rather than refused, as portage
/// reads one: it is a bookkeeping ordinal, and the entries' own still bound
/// where the sequence continues. A file past [`MAX_COUNTER_BYTES`] is refused,
/// since that is not a value at all.
pub(super) fn counter_of(root: &Path, rooted: &Rooted) -> Result<u64, GentooError> {
    match rooted.read_if_present(ROOT_COUNTER, MAX_COUNTER_BYTES) {
        Ok(Some(bytes)) => Ok(String::from_utf8_lossy(&bytes).trim().parse().unwrap_or(0)),
        Ok(None) => Ok(0),
        Err(err) => Err(GentooError::io("reading the merge counter", root, err)),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use ferroday_cage_testkit::scratch::{Scratch, mode_of};

    use super::super::gpkg::fixture::{Built, CHOST, CPV, metadata_named, planned_for};
    use super::*;
    use crate::provision::openpgp::fixture;

    /// Merges the fixture container into a fresh root and returns it.
    fn merged(tag: &str, counter: u64) -> Scratch {
        merged_container(tag, counter, Built::ordinary())
    }

    /// The same, for a container a test has bent.
    fn merged_container(tag: &str, counter: u64, built: Built) -> Scratch {
        let (dir, merged) = merging(tag, counter, built);
        assert_eq!(
            merged.expect("the package merges"),
            Vec::<String>::new(),
            "a fresh root holds nothing the image replaces"
        );
        dir
    }

    /// Merges a container a test has bent, and reports what happened.
    fn merging(
        tag: &str,
        counter: u64,
        built: Built,
    ) -> (Scratch, Result<Vec<String>, ProvisionError>) {
        merging_into(tag, counter, built, |_| {})
    }

    /// [`merging`], into a root `prepare` has put something in first.
    fn merging_into(
        tag: &str,
        counter: u64,
        built: Built,
        prepare: impl FnOnce(&Path),
    ) -> (Scratch, Result<Vec<String>, ProvisionError>) {
        let dir = Scratch::for_test("gentoo-vdb", tag);
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let container = dir.join("package.gpkg.tar");
        built.write(&container, &key);
        let root = dir.join("root");
        std::fs::create_dir_all(&root).expect("the root is created");
        prepare(&root);
        let rooted = Rooted::open(&root).expect("the root opens");
        let planned = planned_for(CPV, 1, &container);
        let package = Package::read(
            std::fs::File::open(&container).expect("the container opens"),
            &container,
            &planned,
            &BTreeSet::from([CHOST.to_string()]),
            &fixture::keyring(&key),
        )
        .expect("the container opens");
        let merged = merge(
            &root,
            None,
            &rooted,
            &container,
            &package,
            &planned,
            counter,
            &mut || false,
        );
        (dir, merged)
    }

    /// Merges a package of each of `images`, in turn, into `root`, over `over`
    /// where one is given. Each comes with its merge ordinal, which names it:
    /// `dev-libs/wave1-1` is the one merged first.
    /// `cancelled` is asked as a run's own check is.
    fn wave(
        dir: &Path,
        root: &Path,
        over: Option<&Path>,
        images: &[(u64, Vec<u8>)],
        cancelled: &mut Cancelled<'_>,
    ) -> Result<(), ProvisionError> {
        let key = fixture::signing_key("releng <releng@test.invalid>");
        std::fs::create_dir_all(root).expect("the root is created");
        let below = over.map(|base| Rooted::open(base).expect("the base opens"));
        let rooted = Rooted::open(root)
            .and_then(|rooted| rooted.over(below.as_ref()))
            .map(Rooted::building)
            .expect("the root opens");
        for (at, image) in images {
            let name = format!("wave{at}-1");
            let container = dir.join(format!("{name}.gpkg.tar"));
            Built {
                metadata: metadata_named("dev-libs", &name, "1"),
                image: Some(image.clone()),
                ..Built::ordinary()
            }
            .write(&container, &key);
            let planned = planned_for(&format!("dev-libs/{name}"), 1, &container);
            let package = Package::read(
                std::fs::File::open(&container).expect("the container opens"),
                &container,
                &planned,
                &BTreeSet::from([CHOST.to_string()]),
                &fixture::keyring(&key),
            )
            .expect("the container reads");
            merge(
                root, over, &rooted, &container, &package, &planned, *at, cancelled,
            )?;
        }
        Ok(())
    }

    /// Two packages' images. The first leaves directories that deny their owner
    /// write, search, and either, and the second places entries beneath them,
    /// one in place of the first's own.
    fn closed_and_reopened() -> [(u64, Vec<u8>); 2] {
        let mut first = ferroday_cage_testkit::tar::Tar::new().stamped(1_700_000_000);
        first
            .dir("image/usr/", 0o755)
            .dir("image/usr/share/", 0o555)
            .dir("image/usr/share/locked/", 0o555)
            .file("image/usr/share/locked/one", 0o444, b"one\n")
            .dir("image/usr/hidden/", 0o600)
            .file("image/usr/hidden/shared", 0o644, b"first\n")
            .dir("image/usr/restated/", 0o500);
        let mut second = ferroday_cage_testkit::tar::Tar::new().stamped(1_700_000_001);
        second
            .file("image/usr/share/locked/two", 0o444, b"two\n")
            .file("image/usr/hidden/shared", 0o644, b"second\n")
            .dir("image/usr/restated/", 0o700)
            .file("image/usr/restated/three", 0o644, b"three\n");
        [(1, first.finish()), (2, second.finish())]
    }

    /// The modes and times [`closed_and_reopened`]'s directories have in `root`
    /// once `packages` of the two are merged.
    fn assert_left_closed(root: &Path, packages: usize) {
        use std::os::unix::fs::MetadataExt;

        let restated = match packages {
            1 => (0o500, 1_700_000_000),
            _ => (0o700, 1_700_000_001),
        };
        for (path, (mode, mtime)) in [
            ("usr/share", (0o555, 1_700_000_000)),
            ("usr/share/locked", (0o555, 1_700_000_000)),
            ("usr/hidden", (0o600, 1_700_000_000)),
            ("usr/restated", restated),
        ] {
            let held = std::fs::symlink_metadata(root.join(path)).unwrap();
            assert_eq!(held.mode() & 0o7777, mode, "{path}");
            assert_eq!(held.mtime(), mtime, "{path}");
        }
    }

    #[test]
    fn a_package_merges_beneath_a_directory_another_left_closed_to_its_owner() {
        // Portage merges as root, whom no mode denies.
        for layered in [false, true] {
            let dir = Scratch::for_test("gentoo-vdb", "closed-directory");
            let (base, root) = (dir.join("base"), dir.join("root"));
            std::fs::create_dir_all(base.join("usr")).unwrap();
            let over = layered.then_some(base.as_path());
            wave(&dir, &root, over, &closed_and_reopened(), &mut || false)
                .unwrap_or_else(|err| panic!("both packages merge (layered: {layered}): {err}"));
            assert_left_closed(&root, 2);

            let contents = |package: &str| {
                std::fs::read_to_string(
                    root.join(DB_DIR)
                        .join("dev-libs")
                        .join(package)
                        .join("CONTENTS"),
                )
                .unwrap()
            };
            let md5 = md5::hex_of(b"second\n");
            assert!(
                contents("wave2-1").contains(&format!("obj /usr/hidden/shared {md5} 1700000001\n")),
                "{}",
                contents("wave2-1"),
            );
            for (path, holds) in [
                ("usr/share/locked/one", "one\n"),
                ("usr/share/locked/two", "two\n"),
                ("usr/restated/three", "three\n"),
            ] {
                assert_eq!(std::fs::read_to_string(root.join(path)).unwrap(), holds);
            }
        }
    }

    #[test]
    fn a_file_its_owner_cannot_read_is_digested_and_keeps_its_mode() {
        // Portage digests what it merged as root, whom no mode denies.
        for layered in [false, true] {
            let dir = Scratch::for_test("gentoo-vdb", "unreadable-file");
            let (base, root) = (dir.join("base"), dir.join("root"));
            std::fs::create_dir_all(&base).unwrap();
            let modes = [0o000, 0o111, 0o4111, 0o222];
            let mut image = ferroday_cage_testkit::tar::Tar::new().stamped(1_700_000_000);
            image.dir("image/closed", 0o000);
            for mode in modes {
                image.file(&format!("image/closed/{mode:o}"), mode, b"held\n");
            }
            let over = layered.then_some(base.as_path());
            wave(&dir, &root, over, &[(1, image.finish())], &mut || false)
                .unwrap_or_else(|err| panic!("it merges: {}", crate::ErrorChain::new(&err)));

            let contents =
                std::fs::read_to_string(root.join(DB_DIR).join("dev-libs/wave1-1/CONTENTS"))
                    .unwrap();
            let md5 = md5::hex_of(b"held\n");
            assert_eq!(mode_of(root.join("closed")), 0o000);
            std::fs::set_permissions(
                root.join("closed"),
                std::os::unix::fs::PermissionsExt::from_mode(0o700),
            )
            .unwrap();
            for mode in modes {
                let line = format!("obj /closed/{mode:o} {md5} 1700000000\n");
                assert!(contents.contains(&line), "{contents}");
                assert_eq!(mode_of(root.join(format!("closed/{mode:o}"))), mode);
            }
        }
    }

    #[test]
    fn the_database_is_written_beneath_directories_a_package_closed() {
        for (closed, mode) in [
            ("var", 0o555),
            ("var", 0o000),
            ("var/db", 0o555),
            ("var/db", 0o000),
            ("var/db/pkg", 0o555),
            ("var/db/pkg", 0o000),
            ("var/cache/edb", 0o444),
        ] {
            for layered in [false, true] {
                let what = format!("{closed} at {mode:o}, layered: {layered}");
                let dir = Scratch::for_test("gentoo-vdb", "closed-database");
                let (base, root) = (dir.join("base"), dir.join("root"));
                std::fs::create_dir_all(base.join("var/db/pkg")).unwrap();
                let mut first = ferroday_cage_testkit::tar::Tar::new().stamped(1_600_000_000);
                first.dir(&format!("image/{closed}"), mode);
                let mut second = ferroday_cage_testkit::tar::Tar::new();
                second.file("image/usr/file", 0o644, b"laid\n");
                let over = layered.then_some(base.as_path());
                let images = [(1, first.finish()), (2, second.finish())];
                wave(&dir, &root, over, &images, &mut || false).unwrap_or_else(|err| {
                    panic!("{what}: {}", crate::ErrorChain::new(&err));
                });

                assert_eq!(mode_of(root.join(closed)), mode, "{what}");
                let held = std::fs::symlink_metadata(root.join(closed)).unwrap();
                assert_eq!(
                    std::os::unix::fs::MetadataExt::mtime(&held),
                    1_600_000_000,
                    "{what}"
                );
                std::fs::set_permissions(
                    root.join(closed),
                    std::os::unix::fs::PermissionsExt::from_mode(0o700),
                )
                .unwrap();
                for package in ["wave1-1", "wave2-1"] {
                    let entry = root.join(DB_DIR).join("dev-libs").join(package);
                    assert!(entry.join("CONTENTS").is_file(), "{what}: {package}");
                }
                assert_eq!(
                    std::fs::read(root.join(ROOT_COUNTER)).unwrap(),
                    b"2",
                    "{what}"
                );
            }
        }
    }

    #[test]
    fn a_package_removed_from_the_upper_is_merged_again() {
        // Portage in the sandbox leaves a whiteout where it removed a package
        // the base holds, at the entry, or at the category once that is empty.
        // The base's build recorded a file that the new one does not.
        for removed in ["var/db/pkg/dev-libs/wave1-1", "var/db/pkg/dev-libs"] {
            let dir = Scratch::for_test("gentoo-vdb", "removed-entry");
            let (base, root) = (dir.join("base"), dir.join("root"));
            let below = base.join("var/db/pkg/dev-libs/wave1-1");
            std::fs::create_dir_all(&below).unwrap();
            for (name, holds) in [("SLOT", "7\n"), ("RDEPEND", "dev-libs/gone\n")] {
                std::fs::write(below.join(name), holds).unwrap();
            }
            let hidden = root.join(removed);
            std::fs::create_dir_all(hidden.parent().unwrap()).unwrap();
            if !ferroday_cage_testkit::overlay::whiteout(&hidden) {
                return;
            }

            let mut image = ferroday_cage_testkit::tar::Tar::new();
            image.file("image/usr/file", 0o644, b"laid\n");
            wave(
                &dir,
                &root,
                Some(&base),
                &[(1, image.finish())],
                &mut || false,
            )
            .unwrap_or_else(|err| panic!("{removed}: {}", crate::ErrorChain::new(&err)));

            let entry = "var/db/pkg/dev-libs/wave1-1";
            assert!(root.join(entry).join("CONTENTS").is_file(), "{removed}");
            // What the whiteout hid stays hidden beneath what replaced it.
            let upper = Rooted::open(&root).expect("the root opens");
            assert!(
                upper.is_opaque(removed).expect("the marker is read"),
                "{removed}: the base's files show through",
            );
        }
    }

    #[test]
    fn a_merge_that_is_cancelled_gives_back_the_directories_it_opened() {
        // Asked before each header, so each count stops the second package at
        // another entry of its image, or not at all.
        let dir = Scratch::for_test("gentoo-vdb", "closed-cancelled");
        let mut cancelled = 0;
        for at in 0.. {
            let root = dir.join(at.to_string());
            let images = closed_and_reopened();
            wave(&dir, &root, None, &images[..1], &mut || false).expect("the first package merges");
            assert_left_closed(&root, 1);
            let mut asked = 0;
            let outcome = wave(&dir, &root, None, &images[1..], &mut || {
                asked += 1;
                asked > at
            });
            // The last directory's own entry had been read by the third ask.
            match outcome {
                Err(ProvisionError::Cancelled) => {
                    cancelled += 1;
                    assert_left_closed(&root, if at < 3 { 1 } else { 2 });
                }
                other => {
                    other.expect("the whole image merges");
                    break;
                }
            }
        }
        assert!(cancelled >= 4, "{cancelled}");
    }

    /// The entry the fixture package registers.
    fn entry(dir: &Scratch) -> std::path::PathBuf {
        dir.join("root/var/db/pkg/sys-libs/zlib-1.3.2")
    }

    /// One file of that entry, as text.
    fn read(dir: &Scratch, name: &str) -> String {
        std::fs::read_to_string(entry(dir).join(name)).unwrap_or_else(|err| panic!("{name}: {err}"))
    }

    #[test]
    fn the_image_lands_in_the_root_with_its_wrapper_stripped() {
        let dir = merged("image", 1);
        let root = dir.join("root");
        assert_eq!(
            std::fs::read(root.join("usr/lib/libz.so.1.3.2")).expect("the file is merged"),
            b"ELF\n",
        );
        assert_eq!(
            std::fs::read_link(root.join("usr/lib/libz.so")).expect("the link is merged"),
            std::path::Path::new("libz.so.1.3.2"),
        );
        // The wrapper directory itself is not a path in the root.
        assert!(!root.join("image").exists());
    }

    #[test]
    fn what_the_root_held_at_a_path_the_image_ships_is_replaced_and_reported() {
        // The library is another package's in the root, and the image ships it
        // too; `usr/lib`, a directory both hold, is no replacement.
        let (dir, merged) = merging_into("replaced", 1, Built::ordinary(), |root| {
            std::fs::create_dir_all(root.join("usr/lib")).unwrap();
            std::fs::write(root.join("usr/lib/libz.so.1.3.2"), b"another's").unwrap();
        });
        assert_eq!(
            merged.expect("the package merges"),
            ["usr/lib/libz.so.1.3.2"]
        );
        assert_eq!(
            std::fs::read(dir.join("root/usr/lib/libz.so.1.3.2")).unwrap(),
            b"ELF\n"
        );
    }

    #[test]
    fn the_entry_is_the_containers_metadata_plus_the_three_portage_computes() {
        let dir = merged("entry", 42);
        let mut written: Vec<String> = std::fs::read_dir(entry(&dir))
            .expect("the entry is written")
            .map(|found| {
                found
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        written.sort();
        assert_eq!(
            written,
            [
                "BINPKGMD5",
                "BUILD_ID",
                "BUILD_TIME",
                "CATEGORY",
                "CHOST",
                "CONTENTS",
                "COUNTER",
                "PF",
                "RDEPEND",
                "SLOT",
                "USE",
            ],
        );
        // The metadata is written through verbatim.
        assert_eq!(read(&dir, "CATEGORY"), "sys-libs\n");
        assert_eq!(read(&dir, "SLOT"), "0/1\n");
        // BINPKGMD5 carries the container's MD5 and a trailing newline;
        // COUNTER carries the ordinal and none, which is how portage writes
        // each of them.
        let container = std::fs::read(dir.join("package.gpkg.tar")).expect("the container");
        assert_eq!(
            read(&dir, "BINPKGMD5"),
            format!("{}\n", md5::hex_of(&container)),
        );
        assert_eq!(read(&dir, "COUNTER"), "42");
        // And the root's own counter advances with it, so the next merge --
        // this layer's or portage's inside the finished sandbox -- takes the
        // next ordinal rather than reissuing this one.
        assert_eq!(
            std::fs::read_to_string(dir.join("root").join(ROOT_COUNTER)).expect("the counter"),
            "42",
        );
    }

    #[test]
    fn the_entry_is_written_apart_and_renamed_into_place() {
        // A merge that stopped part way left an entry under portage's
        // `-MERGING-` name, holding a file this build does not ship. It is
        // removed before the entry is written there, and the entry is renamed
        // into place whole, so nothing of the stopped merge reaches it.
        let stale = "root/var/db/pkg/sys-libs/-MERGING-zlib-1.3.2";
        let (dir, merged) = merging_into("merging", 1, Built::ordinary(), |root| {
            let stale = root.join("var/db/pkg/sys-libs/-MERGING-zlib-1.3.2");
            std::fs::create_dir_all(&stale).unwrap();
            std::fs::write(stale.join("PDEPEND"), b"dev-libs/stale\n").unwrap();
        });
        merged.expect("the package merges");
        assert!(
            !dir.join(stale).exists(),
            "the stopped merge's entry is gone"
        );
        assert!(entry(&dir).join("SLOT").is_file());
        assert!(!entry(&dir).join("PDEPEND").exists());

        // One holding a directory is no entry a merge left, and is refused
        // rather than walked.
        let (_dir, merged) = merging_into("merging-nested", 1, Built::ordinary(), |root| {
            let stale = root.join("var/db/pkg/sys-libs/-MERGING-zlib-1.3.2");
            std::fs::create_dir_all(stale.join("nested")).unwrap();
        });
        let err = merged.expect_err("a directory in the stopped merge's entry");
        assert!(
            crate::ErrorChain::new(&err)
                .to_string()
                .contains("interrupted merge"),
            "{err:?}"
        );
    }

    #[test]
    fn contents_describes_every_path_the_merge_laid_down() {
        // The file portage's own `qcheck` walks: an `obj` line's digest is of
        // what is on disk, and its timestamp is the one the file actually has.
        let dir = merged("contents", 1);
        let contents = read(&dir, CONTENTS_FILE);
        let lines: Vec<&str> = contents.lines().collect();
        assert_eq!(
            lines,
            [
                "dir /usr",
                "dir /usr/lib",
                // The MD5 of "ELF\n", which is what the file holds. Checked
                // against `md5sum` rather than against this layer's own
                // digester, so the test would catch the digester agreeing with
                // itself about the wrong algorithm.
                "obj /usr/lib/libz.so.1.3.2 c80b8c1c189e1d042d2eb8fce52af5f0 1700000000",
                "sym /usr/lib/libz.so -> libz.so.1.3.2 1700000000",
            ],
        );
    }

    #[test]
    fn a_path_the_image_ships_twice_is_recorded_as_what_is_there() {
        // tar permits it, and the entry that survives on disk is the last, as
        // it is when portage unpacks the image. So it is one line, and the one
        // that describes what is there: two would have portage check one path
        // against two files, and a file's line cannot be rendered over a link.
        let library = &b"image/usr/lib/libz.so.1.3.2"[..];
        let alias = &b"image/usr/lib64"[..];
        for (case, raw, path, line) in [
            (
                "a file over a file",
                vec![(library, b'0', &b""[..])],
                "/usr/lib/libz.so.1.3.2",
                "obj /usr/lib/libz.so.1.3.2 d41d8cd98f00b204e9800998ecf8427e 1700000000",
            ),
            (
                "a link over a file",
                vec![(library, b'2', &b"libz.so.2"[..])],
                "/usr/lib/libz.so.1.3.2",
                "sym /usr/lib/libz.so.1.3.2 -> libz.so.2 1700000000",
            ),
            (
                "a file over a link",
                vec![(&b"image/usr/lib/libz.so"[..], b'0', &b""[..])],
                "/usr/lib/libz.so",
                "obj /usr/lib/libz.so d41d8cd98f00b204e9800998ecf8427e 1700000000",
            ),
            (
                "a directory over a link that resolves to one, which the link satisfies",
                vec![(alias, b'2', &b"lib"[..]), (alias, b'5', &b""[..])],
                "/usr/lib64",
                "sym /usr/lib64 -> lib 1700000000",
            ),
            (
                "a directory over a link that resolves to none, which it replaces",
                vec![(alias, b'2', &b"nowhere"[..]), (alias, b'5', &b""[..])],
                "/usr/lib64",
                "dir /usr/lib64",
            ),
        ] {
            let dir = merged_container(
                case,
                1,
                Built {
                    raw,
                    ..Built::ordinary()
                },
            );
            let contents = read(&dir, CONTENTS_FILE);
            let found: Vec<&str> = contents
                .lines()
                .filter(|line| line.split(' ').nth(1) == Some(path))
                .collect();
            assert_eq!(found, [line], "{case}:\n{contents}");
        }
    }

    #[test]
    fn a_named_pipe_is_recorded_as_a_fifo_and_never_opened() {
        // A fifo reaches the merge because the extractor lays one down, where
        // it skips the character and block devices that would need privilege.
        // Recording it as an `obj` would mean digesting it, and opening a fifo
        // for reading blocks until something opens the write end -- so this
        // test would hang rather than fail, which is the argument for having
        // it. Portage's own line type for one carries no digest and no
        // timestamp.
        let dir = merged_container(
            "fifo",
            1,
            Built {
                fifo: true,
                ..Built::ordinary()
            },
        );
        let contents = read(&dir, CONTENTS_FILE);
        assert!(
            contents
                .lines()
                .any(|line| line == "fif /usr/lib/zlib.pipe"),
            "{contents}",
        );
        // And it is on disk as a fifo rather than as an empty file.
        let laid = std::fs::metadata(dir.join("root/usr/lib/zlib.pipe")).expect("the fifo is laid");
        assert!(
            std::os::unix::fs::FileTypeExt::is_fifo(&laid.file_type()),
            "{laid:?}",
        );
    }

    #[test]
    fn a_path_or_a_link_target_the_database_cannot_record_is_the_containers_failure() {
        // `CONTENTS` is a text file portage reads line by line, and a link's
        // target is on the same line as its path. Either one that is not UTF-8,
        // or that holds a line ending, is what the container ships, so it is
        // the container that is refused. A line ending is the dangerous one:
        // what follows it reads back as a line of its own, here claiming a
        // file the package never shipped, which an unmerge would remove.
        for (raw, why) in [
            (
                (&b"image/usr/lib/libz-\xff"[..], b'0', &b""[..]),
                "a path that is not UTF-8",
            ),
            (
                (&b"image/usr/lib/libz.so.1"[..], b'2', &b"libz-\xff"[..]),
                "whose target is not UTF-8",
            ),
            (
                (
                    &b"image/usr/lib/libz\nobj /etc/shadow d41d8cd98f00b204e9800998ecf8427e 0"[..],
                    b'0',
                    &b""[..],
                ),
                "a path that holds a line ending",
            ),
            (
                (
                    &b"image/usr/lib/libz\robj /etc/shadow d41d8cd98f00b204e9800998ecf8427e 0"[..],
                    b'0',
                    &b""[..],
                ),
                "a path that holds a line ending",
            ),
            (
                (
                    &b"image/usr/lib/libz.so.1"[..],
                    b'2',
                    &b"libz\nobj /etc/shadow d41d8cd98f00b204e9800998ecf8427e 0"[..],
                ),
                "whose target holds a line ending",
            ),
            (
                (
                    &b"image/usr/lib/libz.so.1"[..],
                    b'2',
                    &b"libz\robj /etc/shadow d41d8cd98f00b204e9800998ecf8427e 0"[..],
                ),
                "whose target holds a line ending",
            ),
        ] {
            let (dir, merged) = merging(
                why,
                1,
                Built {
                    raw: vec![raw],
                    ..Built::ordinary()
                },
            );
            let err = merged.expect_err(why);
            let inner = std::error::Error::source(&err)
                .and_then(|inner| inner.downcast_ref::<GentooError>());
            assert!(
                matches!(inner, Some(GentooError::Container { .. })),
                "{why}: {err:?}",
            );
            assert!(
                crate::ErrorChain::new(&err).to_string().contains(why),
                "{why}: {err}"
            );
            // Refused before it was laid down, so the root holds nothing the
            // database could not describe, and no entry claims anything.
            let root = dir.join("root");
            let held: Vec<_> = std::fs::read_dir(root.join("usr/lib"))
                .expect("the ordinary entries are laid")
                .map(|found| found.expect("an entry").file_name())
                .collect();
            assert!(
                !held
                    .iter()
                    .any(|name| name.as_encoded_bytes().starts_with(b"libz")
                        && !["libz.so.1.3.2", "libz.so"].contains(&name.to_str().unwrap_or(""))),
                "{why}: {held:?}",
            );
            assert!(!entry(&dir).exists(), "{why}");
        }
    }

    #[test]
    fn a_roots_counter_is_read_before_it_is_advanced() {
        let dir = Scratch::for_test("gentoo-vdb", "counter");
        let root = dir.join("root");
        std::fs::create_dir_all(root.join("var/cache/edb")).expect("the root is created");
        let rooted = Rooted::open(&root).expect("the root opens");
        // A root nothing has merged into yet answers zero, so the first merge
        // takes one.
        assert_eq!(counter_of(&root, &rooted).expect("an absent counter"), 0);
        // A stage3 arrives with its own, and an increment continues it.
        std::fs::write(root.join(ROOT_COUNTER), b"391").expect("the counter is written");
        assert_eq!(counter_of(&root, &rooted).expect("a counter"), 391);
        // A value a caller has damaged is continued from rather than refused:
        // it is a bookkeeping ordinal, not a trust decision.
        std::fs::write(root.join(ROOT_COUNTER), b"not a number").expect("written");
        assert_eq!(counter_of(&root, &rooted).expect("a damaged counter"), 0);
    }
}
