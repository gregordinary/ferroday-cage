//! The finished root's apt sources: an entry for every repository the
//! bootstrap resolved against, and the keyring each signed one is verified by
//! in the root.

use std::collections::HashSet;

use super::super::DebianError;
use super::super::repository::{Repository, Trust};
use super::{MAX_FILE_LIST, at};
use crate::provision::rooted::Rooted;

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
/// [`repository::validate_distinct_entries`]: crate::provision::debian::repository::validate_distinct_entries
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
pub(super) fn write_repository_sources(
    tree: &Rooted,
    repositories: &[Repository],
    installed: &HashSet<String>,
) -> Result<(), DebianError> {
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
            Trust::Archive(_) if ships_archive_keyring(tree, installed)? => {
                format!("signed-by={}", keyring_path(PACKAGE_KEYRING_STEM))
            }
            Trust::Archive(_) => {
                write_keyring(
                    tree,
                    &anchor_path,
                    crate::provision::debian::EMBEDDED_KEYRING,
                )?;
                format!("signed-by={anchor_path}")
            }
            Trust::Signed { bytes, .. } => {
                write_keyring(tree, &anchor_path, bytes)?;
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
/// `installed` is what the status database says, read once the waves are over.
///
/// It is asked of the package whichever repository supplied it. Any configured
/// repository can supersede the package by offering a higher version at the
/// primary's rank, and the keys its version installs are then the ones the
/// primary's source trusts. That is the trust a repository is given by being
/// configured at all, as [`DebianBuilder::repository`] documents, and the same
/// trust apt gives a source of equal priority.
///
/// [`DebianBuilder::repository`]: crate::provision::debian::DebianBuilder::repository
fn ships_archive_keyring(tree: &Rooted, installed: &HashSet<String>) -> Result<bool, DebianError> {
    if !installed.contains(ARCHIVE_KEYRING_PACKAGE) {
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

/// Writes a single apt sources file (`sources.list` or a `sources.list.d`
/// entry) at a rootfs-relative path, creating its parent directory as needed.
fn write_sources_file(tree: &Rooted, rootfs_path: &str, line: &str) -> Result<(), DebianError> {
    tree.write(rootfs_path, line.as_bytes())
        .map_err(at("writing", tree, rootfs_path))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::super::installed_packages;
    use super::*;
    use crate::provision::debian::installed::STATUS;
    use crate::provision::debian::repository::fixture::signed_repo;
    use crate::provision::layer::scratch_tree;

    /// Writes the sources as a bootstrap does, over the packages the tree's
    /// database records, where it has one.
    fn write_sources(tree: &Rooted, repositories: &[Repository]) -> Result<(), DebianError> {
        let installed = if tree.exists(STATUS).unwrap() {
            installed_packages(tree)?
        } else {
            HashSet::new()
        };
        write_repository_sources(tree, repositories, &installed)
    }

    #[test]
    fn the_primary_sources_list_is_signed_by_the_trust_anchor() {
        // The primary owns sources.list and the canonical keyring path; the deb
        // line must carry a signed-by naming it, or apt would reject the release
        // for want of a trusted keyring.
        let (staging, tree) = scratch_tree("bootstrap", "sources-list");
        let primary = signed_repo(
            "http://deb.debian.org/debian",
            "trixie",
            &["main", "contrib"],
            b"keyring-bytes",
            None,
        );
        write_sources(&tree, &[primary]).expect("the sources are written");

        // The keyring lands at the canonical anchor path.
        let anchor = staging.join(keyring_path(TRUST_ANCHOR_STEM).trim_start_matches('/'));
        assert_eq!(
            fs::read(&anchor).expect("the anchor exists"),
            b"keyring-bytes",
        );
        let sources = fs::read_to_string(staging.join("etc/apt/sources.list"))
            .expect("the sources.list exists");
        assert_eq!(
            sources,
            format!(
                "deb [signed-by={}] http://deb.debian.org/debian trixie main contrib\n",
                keyring_path(TRUST_ANCHOR_STEM)
            ),
        );
    }

    /// A primary verified against the embedded archive keyring, the default.
    fn archive_repo() -> Repository {
        Repository {
            mirrors: vec!["http://deb.debian.org/debian".to_string()],
            suite: "trixie".to_string(),
            components: vec!["main".to_string()],
            trust: Trust::archive().expect("the embedded keyring parses"),
            allow_stale: false,
            snapshots: Vec::new(),
            name: None,
            rank: None,
        }
    }

    /// Records the keyring package in the tree's dpkg database at `status`,
    /// owning `owns`, and lays its keyring where it ships one.
    fn record_keyring_package(tree: &Rooted, status: &str, owns: &[&str]) {
        tree.write(
            STATUS,
            format!(
                "Package: base-files\nStatus: install ok installed\nVersion: 13.8\n\n\
                 Package: {ARCHIVE_KEYRING_PACKAGE}\nStatus: {status}\nVersion: 2025.1\n"
            )
            .as_bytes(),
        )
        .unwrap();
        let mut list = String::from("/.\n/usr/share/keyrings\n");
        for path in owns {
            list.push_str(path);
            list.push('\n');
        }
        tree.write(
            format!("var/lib/dpkg/info/{ARCHIVE_KEYRING_PACKAGE}.list"),
            list.as_bytes(),
        )
        .unwrap();
        tree.write(
            keyring_path(PACKAGE_KEYRING_STEM),
            b"the keys the package keeps current",
        )
        .unwrap();
    }

    #[test]
    fn a_default_primary_names_the_keyring_its_package_keeps_current() {
        // The archive rotates its signing keys and delivers new ones through
        // the keyring package's upgrades, so a root verified against the
        // embedded keyring names the package's file rather than a copy that
        // would never learn them, and writes nothing over it.
        let (staging, tree) = scratch_tree("bootstrap", "sources-archive-keyring");
        record_keyring_package(
            &tree,
            "install ok installed",
            &[&keyring_path(PACKAGE_KEYRING_STEM)],
        );

        write_sources(&tree, &[archive_repo()]).expect("the sources are written");

        assert_eq!(
            fs::read_to_string(staging.join("etc/apt/sources.list")).unwrap(),
            format!(
                "deb [signed-by={}] http://deb.debian.org/debian trixie main\n",
                keyring_path(PACKAGE_KEYRING_STEM)
            ),
        );
        assert_eq!(
            fs::read(staging.join(keyring_path(PACKAGE_KEYRING_STEM).trim_start_matches('/')))
                .unwrap(),
            b"the keys the package keeps current",
            "the package's keyring is the package's",
        );
        assert!(
            fs::symlink_metadata(
                staging.join(keyring_path(TRUST_ANCHOR_STEM).trim_start_matches('/'))
            )
            .is_err(),
            "no copy of the keys is written",
        );
    }

    #[test]
    fn a_default_primary_without_the_keyring_package_gets_the_embedded_keyring() {
        // A root without apt holds no keyring package, or dpkg's records do not
        // say it ships the file a line would name. The embedded keyring is then
        // written at the private stem, so the line still verifies.
        let anchor = keyring_path(TRUST_ANCHOR_STEM);
        for (tag, status, owns) in [
            ("absent", None, &[][..]),
            (
                "unpacked",
                Some("install ok unpacked"),
                &[&*keyring_path(PACKAGE_KEYRING_STEM)][..],
            ),
            (
                "unowned",
                Some("install ok installed"),
                &["/usr/share/keyrings/other.pgp"][..],
            ),
        ] {
            let (staging, tree) = scratch_tree("bootstrap", &format!("sources-archive-{tag}"));
            match status {
                Some(status) => record_keyring_package(&tree, status, owns),
                None => tree
                    .write(
                        STATUS,
                        b"Package: base-files\nStatus: install ok installed\n",
                    )
                    .unwrap(),
            }

            write_sources(&tree, &[archive_repo()]).expect("the sources are written");

            assert_eq!(
                fs::read_to_string(staging.join("etc/apt/sources.list")).unwrap(),
                format!("deb [signed-by={anchor}] http://deb.debian.org/debian trixie main\n"),
                "{tag}",
            );
            assert_eq!(
                fs::read(staging.join(anchor.trim_start_matches('/'))).unwrap(),
                crate::provision::debian::EMBEDDED_KEYRING,
                "{tag}",
            );
        }
    }

    #[test]
    fn a_callers_keyring_stays_at_the_private_stem_beside_the_package() {
        // A caller's keyring is the caller's to rotate, and the package's
        // upgrades must not replace it, so it is written where no package
        // writes even when the keyring package is installed.
        let (staging, tree) = scratch_tree("bootstrap", "sources-caller-keyring");
        record_keyring_package(
            &tree,
            "install ok installed",
            &[&keyring_path(PACKAGE_KEYRING_STEM)],
        );
        let primary = signed_repo(
            "http://deb.debian.org/debian",
            "trixie",
            &["main"],
            b"the caller's keys",
            None,
        );

        write_sources(&tree, &[primary]).expect("the sources are written");

        let anchor = keyring_path(TRUST_ANCHOR_STEM);
        assert_eq!(
            fs::read_to_string(staging.join("etc/apt/sources.list")).unwrap(),
            format!("deb [signed-by={anchor}] http://deb.debian.org/debian trixie main\n"),
        );
        assert_eq!(
            fs::read(staging.join(anchor.trim_start_matches('/'))).unwrap(),
            b"the caller's keys",
        );
        assert_eq!(
            fs::read(staging.join(keyring_path(PACKAGE_KEYRING_STEM).trim_start_matches('/')))
                .unwrap(),
            b"the keys the package keeps current",
        );
    }

    #[test]
    fn an_additional_signed_repository_writes_its_own_entry_and_anchor() {
        // The second repository writes a named sources.list.d entry signed by
        // its own keyring, distinct from the primary's anchor.
        let (staging, tree) = scratch_tree("bootstrap", "sources-additional");
        let primary = signed_repo(
            "http://deb.debian.org/debian",
            "trixie",
            &["main"],
            b"archive-keyring",
            None,
        );
        let feature = signed_repo(
            "https://features.example/debian",
            "trixie",
            &["main"],
            b"feature-keyring",
            Some("features"),
        );
        write_sources(&tree, &[primary, feature]).expect("the sources are written");

        let entry = fs::read_to_string(staging.join("etc/apt/sources.list.d/features.list"))
            .expect("the additional entry exists");
        assert_eq!(
            entry,
            "deb [signed-by=/usr/share/keyrings/features.gpg] \
             https://features.example/debian trixie main\n",
        );
        assert_eq!(
            fs::read(staging.join("usr/share/keyrings/features.gpg")).expect("the keyring exists"),
            b"feature-keyring",
        );
    }

    #[test]
    fn an_unsigned_repository_writes_a_trusted_line_and_no_keyring() {
        // A trust_unsigned repository writes [trusted=yes] and lays down no
        // keyring, apt's posture for a source under the caller's control.
        let (staging, tree) = scratch_tree("bootstrap", "sources-unsigned");
        let primary = signed_repo(
            "http://deb.debian.org/debian",
            "trixie",
            &["main"],
            b"archive-keyring",
            None,
        );
        let local = Repository {
            mirrors: vec!["https://debs.example/local".to_string()],
            suite: "trixie".to_string(),
            components: vec!["main".to_string()],
            trust: Trust::Unsigned,
            allow_stale: false,
            snapshots: Vec::new(),
            name: Some("local".to_string()),
            rank: None,
        };
        write_sources(&tree, &[primary, local]).expect("the sources are written");

        let entry = fs::read_to_string(staging.join("etc/apt/sources.list.d/local.list"))
            .expect("the local entry exists");
        assert_eq!(
            entry,
            "deb [trusted=yes] https://debs.example/local trixie main\n",
        );
        assert!(
            !staging.join("usr/share/keyrings/local.gpg").exists(),
            "an unsigned repository writes no keyring",
        );
    }

    #[test]
    fn a_repository_on_a_host_path_writes_no_source() {
        // A file:// URL names a directory on the host the bootstrap ran on,
        // which a sandbox rooted at the finished tree does not see, and an
        // unreachable source fails every apt-get update there. Neither its
        // line nor its keyring is written; the other sources are.
        let (staging, tree) = scratch_tree("bootstrap", "sources-host-path");
        let primary = signed_repo(
            "http://deb.debian.org/debian",
            "trixie",
            &["main"],
            b"archive-keyring",
            None,
        );
        let pool = Repository {
            mirrors: vec!["file:///srv/local-debs".to_string()],
            suite: "trixie".to_string(),
            components: vec!["main".to_string()],
            trust: Trust::Unsigned,
            allow_stale: false,
            snapshots: Vec::new(),
            name: Some("local".to_string()),
            rank: None,
        };
        let signed_pool = signed_repo(
            "FILE:///srv/signed-debs",
            "trixie",
            &["main"],
            b"pool-keyring",
            Some("signed"),
        );
        write_sources(&tree, &[primary, pool, signed_pool]).expect("the sources are written");

        assert!(staging.join("etc/apt/sources.list").is_file());
        for absent in [
            "etc/apt/sources.list.d/local.list",
            "etc/apt/sources.list.d/signed.list",
            "usr/share/keyrings/signed.gpg",
        ] {
            assert!(
                fs::symlink_metadata(staging.join(absent)).is_err(),
                "{absent}"
            );
        }

        // A primary on a host path leaves the root no sources.list at all.
        let (staging, tree) = scratch_tree("bootstrap", "sources-host-path-primary");
        let primary = signed_repo("file:///srv/mirror", "trixie", &["main"], b"k", None);
        write_sources(&tree, &[primary]).expect("the sources are written");
        assert!(fs::symlink_metadata(staging.join("etc/apt/sources.list")).is_err());
        assert!(
            fs::symlink_metadata(
                staging.join(keyring_path(TRUST_ANCHOR_STEM).trim_start_matches('/'))
            )
            .is_err()
        );
    }

    #[test]
    fn a_repository_allowing_a_stale_release_lets_the_roots_apt_read_one() {
        // The bootstrap accepted the snapshot's expired release, so the root's
        // apt is told to as well, or its first update refuses the release the
        // root was built from.
        let (staging, tree) = scratch_tree("bootstrap", "sources-stale");
        let mut primary = signed_repo(
            "http://snapshot.debian.org/archive/debian/20250101T000000Z",
            "trixie",
            &["main"],
            b"keyring-bytes",
            None,
        );
        primary.allow_stale = true;
        write_sources(&tree, &[primary]).expect("the sources are written");
        assert_eq!(
            fs::read_to_string(staging.join("etc/apt/sources.list")).unwrap(),
            format!(
                "deb [signed-by={} check-valid-until=no] \
                 http://snapshot.debian.org/archive/debian/20250101T000000Z trixie main\n",
                keyring_path(TRUST_ANCHOR_STEM)
            ),
        );
    }
}
