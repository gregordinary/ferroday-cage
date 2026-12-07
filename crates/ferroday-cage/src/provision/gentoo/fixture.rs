//! What the Gentoo layer's tests share: a signed archive of one stage3 build
//! and a provisioner that trusts its key, a binhost's index, a binary package
//! with a plan that installs it, and a root holding what that package requires.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use pgp::composed::SignedSecretKey;

use super::vdb::DB_DIR;
use super::{DEFAULT_MAX_POINTER_AGE, DEFAULT_MIRROR, Gentoo, Plan, gpkg, index};
use crate::provision::Fetch;
use crate::provision::digest::{self, Algorithm};
use crate::provision::fetch::fixture::Canned;
use crate::provision::openpgp::fixture;
use crate::scratch::Scratch;

/// The architecture the layer's tests read.
pub(super) const ARCH: &str = "amd64";

/// The build the fixture pointer names.
pub(super) const BUILD: &str = "20260810T204554Z";

/// A one-file tar archive, as the layer will extract it.
pub(super) fn tarball_bytes() -> Vec<u8> {
    tarball_marking(b"a provisioned root\n")
}

/// A one-file tar archive whose `etc/marker` holds `body`.
pub(super) fn tarball_marking(body: &[u8]) -> Vec<u8> {
    ferroday_cage_testkit::tar::Tar::new()
        .dir("etc/", 0o755)
        .file("etc/marker", 0o644, body)
        .finish()
}

/// The digest the fixture digest document records for the tarball.
pub(super) fn tarball_sha512() -> String {
    Algorithm::Sha512.hex_of(&tarball_bytes())
}

/// A pointer body naming two variants of one build, stamped `published`.
pub(super) fn pointer_body(published: Option<i64>) -> String {
    let stamp = match published {
        Some(epoch) => format!("# ts={epoch}\n"),
        None => String::new(),
    };
    format!(
        "# Latest as of some time\n{stamp}\
             {BUILD}/stage3-amd64-openrc-{BUILD}.tar.xz 495865168\n\
             {BUILD}/stage3-amd64-openrc-splitusr-{BUILD}.tar.xz 494479304\n",
    )
}

/// A digest document for a variant's tarball, recording the sidecar's
/// SHA-512 first so a reader keying on the algorithm alone takes the wrong
/// one.
fn digests_body(variant: &str) -> String {
    format!(
        "# SHA512 HASH\n{sidecar}  stage3-{variant}-{BUILD}.tar.xz.CONTENTS.gz\n\
             # SHA512 HASH\n{tarball}  stage3-{variant}-{BUILD}.tar.xz\n\
             # BLAKE2B HASH\n{blake}  stage3-{variant}-{BUILD}.tar.xz\n",
        sidecar = "b".repeat(128),
        tarball = tarball_sha512(),
        blake = "c".repeat(128),
    )
}

/// The archive as the fixtures publish it, signed by `key`.
pub(super) fn archive(key: &SignedSecretKey, published: Option<i64>) -> Canned {
    let at = |suffix: &str| format!("{DEFAULT_MIRROR}/releases/{ARCH}/autobuilds/{suffix}");
    let mut served = HashMap::from([(
        at("latest-stage3.txt"),
        fixture::clearsign(key, &pointer_body(published)).into_bytes(),
    )]);
    for variant in ["amd64-openrc", "amd64-openrc-splitusr"] {
        served.insert(
            at(&format!("{BUILD}/stage3-{variant}-{BUILD}.tar.xz.DIGESTS")),
            fixture::clearsign(key, &digests_body(variant)).into_bytes(),
        );
        served.insert(
            at(&format!("{BUILD}/stage3-{variant}-{BUILD}.tar.xz")),
            tarball_bytes(),
        );
    }
    Canned::new(served)
}

/// A provisioner trusting `key` alone and reading `fetcher`.
///
/// Built as the value rather than through the builder, because what the
/// tests need is a keyring holding a key generated in the test, and the
/// public surface deliberately offers no way to replace the vendored one.
pub(super) fn provisioner(key: &SignedSecretKey, fetcher: Box<dyn Fetch>) -> Gentoo {
    Gentoo {
        architecture: ARCH.to_string(),
        variant: Some("amd64-openrc".to_string()),
        binhost: None,
        install: Vec::new(),
        prefer_use: Vec::new(),
        plan: None,
        base_layer: None,
        build_id: None,
        stage3: None,
        max_pointer_age: Some(DEFAULT_MAX_POINTER_AGE),
        mirrors: vec![DEFAULT_MIRROR.to_string()],
        cache_dir: None,
        keyring: fixture::keyring(key),
        fetcher,
    }
}

/// A provisioner over a freshly stamped archive signed by a fresh key.
pub(super) fn current() -> (SignedSecretKey, Gentoo) {
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let now = crate::provision::now_epoch().expect("the clock is after the epoch");
    let gentoo = provisioner(&key, Box::new(archive(&key, Some(now))));
    (key, gentoo)
}

/// The binhost sub-architecture the layer's tests read.
pub(super) const BINHOST: &str = "x86-64";

/// A two-record index document, enough to be a package set.
pub(super) fn index_body() -> String {
    format!(
        "TIMESTAMP: 1787145736\nCHOST: x86_64-pc-linux-gnu\nPACKAGES: 1\n\n\
             BUILD_ID: 1\nCPV: sys-libs/zlib-1.3.1-r1\n\
             MD5: 3a61f698748c7323c87081584f383b3c\n\
             PATH: sys-libs/zlib/zlib-1.3.1-r1-1.gpkg.tar\nSIZE: 204800\n\
             SLOT: 0/1\nUSE: amd64 minizip\nREPO: gentoo\n\n\
             BUILD_ID: 1\nCPV: dev-vcs/git-2.54.0\n\
             MD5: 6a539af72c5577fdce267834d3dfd2f1\n\
             PATH: dev-vcs/git/git-2.54.0-1.gpkg.tar\nSIZE: 8192000\n\
             RDEPEND: >={arch}/zlib-1.3\nUSE: amd64 curl\nREPO: gentoo\n",
        arch = "sys-libs",
    )
}

/// `body` as a gzip member, which is how the archive publishes the index.
pub(super) fn gzipped(body: &str) -> Vec<u8> {
    ferroday_cage_testkit::compress::gzip(body.as_bytes())
}

/// The mirror-relative URL of `name` in the binhost this test reads.
pub(super) fn binhost_url(name: &str) -> String {
    format!(
        "{DEFAULT_MIRROR}/{}/{name}",
        index::directory(ARCH, BINHOST),
    )
}

/// The architecture's binhost directory a fixture plan for `binhost` reads.
fn package_url(binhost: &str) -> String {
    format!(
        "{DEFAULT_MIRROR}/{}/sys-libs/zlib/zlib-1.3.2-1.gpkg.tar",
        index::directory(ARCH, binhost),
    )
}

/// A plan installing the fixture container `container` from `binhost`.
pub(super) fn plan_from(binhost: &str, container: &[u8]) -> Plan {
    let mut plan = Plan::parse_document(&format!(
        "Format: ferroday-cage-gentoo-plan 2\nArchitecture: {ARCH}\nBinhost: {binhost}\n",
    ))
    .expect("a fixture plan");
    let mut package = gpkg::fixture::planned(gpkg::fixture::CPV, 1);
    package.path = "sys-libs/zlib/zlib-1.3.2-1.gpkg.tar".to_string();
    package.size = 1_048_576;
    package.md5 = digest::md5::hex_of(container);
    plan.packages.push(package);
    plan
}

/// The bytes of the fixture container `built`, signed by `key`.
pub(super) fn container(key: &SignedSecretKey, built: gpkg::fixture::Built) -> Vec<u8> {
    let scratch = Scratch::for_test("gentoo", "container");
    let path = scratch.join("package.gpkg.tar");
    built.write(&path, key);
    std::fs::read(&path).expect("the container is written")
}

/// A provisioner trusting `key` that installs the fixture plan for
/// `binhost` into a root, from an archive serving `served` there.
pub(super) fn installing(
    key: &SignedSecretKey,
    binhost: &str,
    served: Vec<u8>,
    cache: &Path,
) -> Gentoo {
    let plan = plan_from(binhost, &served);
    let archive = Canned::new(HashMap::from([(package_url(binhost), served)]));
    let mut gentoo = provisioner(key, Box::new(archive));
    gentoo.plan = Some(plan);
    gentoo.cache_dir = Some(cache.to_path_buf());
    gentoo
}

/// A root holding what the fixture package requires of one, as a stage3
/// holds it, and nothing else.
pub(super) fn supplied_root(scratch: &Scratch, name: &str) -> PathBuf {
    let root = scratch.join(name);
    std::fs::create_dir_all(&root).expect("the root is created");
    supply(&root);
    root
}

/// Registers in `root` what the fixture package's `RDEPEND` asks for:
/// glibc, and xz-utils for its any-of group. Neither states a target, so
/// a root holding only these states none.
pub(super) fn supply(root: &Path) {
    registered(root, "sys-libs", "glibc-2.43", "2.2", &[]);
    registered(root, "app-arch", "xz-utils-5.8.1", "0", &[]);
}

/// Registers `pf` under `category` in `root`'s database, as a stage3
/// would, with `files` inside the entry beside its `SLOT`.
pub(super) fn registered(
    root: &Path,
    category: &str,
    pf: &str,
    slot: &str,
    files: &[(&str, &str)],
) {
    let entry = root.join(DB_DIR).join(category).join(pf);
    std::fs::create_dir_all(&entry).expect("the entry is created");
    std::fs::write(entry.join("SLOT"), format!("{slot}\n")).expect("SLOT is written");
    for (name, text) in files {
        std::fs::write(entry.join(name), text).expect("an entry file is written");
    }
}
