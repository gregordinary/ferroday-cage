mod blocking;
mod bounds;
mod choosing;
mod ordering;
mod passes;
mod replaying;
mod slots;

use super::refusal::Conflict;
use super::*;
use crate::provision::gentoo::plan::{Plan, PlannedPackage};
use crate::provision::gentoo::{atom, index};

/// The fixture archive every test below resolves against.
///
/// It holds the shapes the design's measurement separates: a package the
/// root already has, a version published as two builds differing in USE, an
/// any-of group, a blocker, and one of each unsatisfiable kind.
const ARCHIVE: &str = "\
TIMESTAMP: 1787145736

BUILD_ID: 5
BUILD_TIME: 100
CPV: dev-vcs/git-2.54.0
IUSE: +curl keyring
MD5: 6a539af72c5577fdce267834d3dfd2f1
PATH: dev-vcs/git/git-2.54.0-5.gpkg.tar
RDEPEND: >=sys-libs/zlib-1.3 || ( app-crypt/gnupg app-crypt/pinentry )
SIZE: 10
USE: amd64 curl

BUILD_ID: 8
BUILD_TIME: 200
CPV: dev-vcs/git-2.54.0
IUSE: +curl keyring
MD5: dadac993dfc5d6e6c0fbefbbb4093e0e
PATH: dev-vcs/git/git-2.54.0-8.gpkg.tar
RDEPEND: >=sys-libs/zlib-1.3 app-crypt/libsecret || ( app-crypt/gnupg app-crypt/pinentry )
SIZE: 10
USE: amd64 curl keyring

BUILD_ID: 1
BUILD_TIME: 50
CPV: sys-libs/zlib-1.3.1
MD5: 3a61f698748c7323c87081584f383b3c
PATH: sys-libs/zlib/zlib-1.3.1-1.gpkg.tar
SIZE: 10
SLOT: 0/1
USE: amd64

BUILD_ID: 1
BUILD_TIME: 60
CPV: sys-libs/zlib-1.3.2
MD5: b3ae71ef373f5aa4405e637a2d263f51
PATH: sys-libs/zlib/zlib-1.3.2-1.gpkg.tar
SIZE: 10
SLOT: 0/1
USE: amd64

BUILD_ID: 1
BUILD_TIME: 70
CPV: app-crypt/libsecret-0.21.7
MD5: 49c242775827cc9cdb5e308933d97d18
PATH: app-crypt/libsecret/libsecret-0.21.7-1.gpkg.tar
RDEPEND: dev-libs/glib:2
SIZE: 10
USE: amd64

BUILD_ID: 1
BUILD_TIME: 80
CPV: dev-libs/glib-2.86.0
MD5: 1fea75aab3015c66c56ca3efe50f0b9b
PATH: dev-libs/glib/glib-2.86.0-1.gpkg.tar
SIZE: 10
SLOT: 2
USE: amd64

BUILD_ID: 1
BUILD_TIME: 90
CPV: app-crypt/gnupg-2.4.9
MD5: ed8f7e7c5c4aa5dda85165f0dca871fd
PATH: app-crypt/gnupg/gnupg-2.4.9-1.gpkg.tar
SIZE: 10
USE: amd64

BUILD_ID: 1
BUILD_TIME: 95
CPV: www-client/firefox-145.0
MD5: 66dcb7730c8bcf40774639146d39fbf6
PATH: www-client/firefox/firefox-145.0-1.gpkg.tar
RDEPEND: !sys-apps/sysvinit
SIZE: 10
USE: amd64

BUILD_ID: 1
BUILD_TIME: 96
CPV: app-editors/vim-9.1
IUSE: +python
MD5: d742bb6b8540666df485536830c8fe25
PATH: app-editors/vim/vim-9.1-1.gpkg.tar
SIZE: 10
SLOT: 0
USE: amd64 python

BUILD_ID: 1
BUILD_TIME: 97
CPV: dev-lang/ruby-3.4.9
MD5: 3a61f698748c7323c87081584f383b3d
PATH: dev-lang/ruby/ruby-3.4.9-1.gpkg.tar
SIZE: 10
SLOT: 3.4
USE: amd64

BUILD_ID: 1
BUILD_TIME: 98
CPV: dev-lang/python-3.11.14
MD5: 4a61f698748c7323c87081584f383b3d
PATH: dev-lang/python/python-3.11.14-1.gpkg.tar
SIZE: 10
SLOT: 3.11
USE: amd64

BUILD_ID: 1
BUILD_TIME: 99
CPV: dev-lang/python-3.12.12
MD5: 5a61f698748c7323c87081584f383b3d
PATH: dev-lang/python/python-3.12.12-1.gpkg.tar
SIZE: 10
SLOT: 3.12
USE: amd64

BUILD_ID: 1
BUILD_TIME: 101
CPV: dev-python/two-slot-1.0
MD5: 6a61f698748c7323c87081584f383b3d
PATH: dev-python/two-slot/two-slot-1.0-1.gpkg.tar
RDEPEND: dev-lang/python:3.11 dev-lang/python:3.12
SIZE: 10
USE: amd64

BUILD_ID: 1
BUILD_TIME: 110
CPV: app-test/consumer-1
MD5: 000000000000000000000000b10c0000
PATH: app-test/consumer/consumer-1-1.gpkg.tar
RDEPEND: || ( !app-test/blocked app-test/fallback )
SIZE: 10
USE: amd64

BUILD_ID: 1
BUILD_TIME: 111
CPV: app-test/fallback-1
MD5: 000000000000000000000000b10c0001
PATH: app-test/fallback/fallback-1-1.gpkg.tar
SIZE: 10
USE: amd64

BUILD_ID: 1
BUILD_TIME: 112
CPV: app-test/blocked-1
MD5: 000000000000000000000000b10c0002
PATH: app-test/blocked/blocked-1-1.gpkg.tar
SIZE: 10
USE: amd64

BUILD_ID: 1
BUILD_TIME: 113
CPV: app-test/mixed-1
MD5: 000000000000000000000000b10c0003
PATH: app-test/mixed/mixed-1-1.gpkg.tar
RDEPEND: || ( ( !app-test/blocked app-test/extra ) app-test/fallback )
SIZE: 10
USE: amd64

BUILD_ID: 1
BUILD_TIME: 114
CPV: app-test/extra-1
MD5: 000000000000000000000000b10c0004
PATH: app-test/extra/extra-1-1.gpkg.tar
SIZE: 10
USE: amd64

BUILD_ID: 1
BUILD_TIME: 115
CPV: app-test/chooser-1
MD5: 000000000000000000000000b10c0005
PATH: app-test/chooser/chooser-1-1.gpkg.tar
RDEPEND: || ( ( !app-test/absent app-test/blocked ) app-test/other )
SIZE: 10
USE: amd64

BUILD_ID: 1
BUILD_TIME: 116
CPV: app-test/self-block-1
MD5: 000000000000000000000000b10c0006
PATH: app-test/self-block/self-block-1-1.gpkg.tar
RDEPEND: !app-test/self-block
SIZE: 10
SLOT: 1
USE: amd64

BUILD_ID: 1
BUILD_TIME: 117
CPV: app-test/strong-self-1
MD5: 000000000000000000000000b10c0007
PATH: app-test/strong-self/strong-self-1-1.gpkg.tar
RDEPEND: !!app-test/strong-self
SIZE: 10
USE: amd64
";

/// The fixture index.
fn archive() -> Index {
    Index::parse(ARCHIVE)
}

/// A root holding `entries`, each `category/name-version` in slot `0`.
fn root(entries: &[&str]) -> Installed {
    Installed::of(
        entries
            .iter()
            .map(|cpv| {
                let (category, package, version) = version::split_cpv(cpv).expect("a fixture CPV");
                (
                    format!("{category}/{package}"),
                    version.to_string(),
                    "0".to_string(),
                    String::new(),
                )
            })
            .collect(),
    )
}

/// Resolves `atoms` against the fixture archive and `installed`.
#[track_caller]
fn run(installed: &Installed, atoms: &[&str], prefer: &[&str]) -> (Resolved, Refusals) {
    let parsed: Vec<Atom> = atoms
        .iter()
        .map(|text| atom::parse(text).expect("a fixture atom"))
        .collect();
    let prefer: Vec<Preference> = prefer
        .iter()
        .map(|text| Preference::parse(text).expect("a fixture preference"))
        .collect();
    resolve(&archive(), installed, &parsed, &prefer)
}

/// The `CPV`s a resolution chose, in install order.
fn installing(resolved: &Resolved) -> Vec<String> {
    resolved.packages.iter().map(Record::cpv).collect()
}

/// The `CPV`s a resolution chose, in name order, for a test that asserts
/// what was chosen and not the order it merges in.
fn chosen(resolved: &Resolved) -> Vec<String> {
    let mut chosen = installing(resolved);
    chosen.sort();
    chosen
}

/// An index publishing `a/p000001` to `a/p{count}`, each depending on the
/// next, and the last on `closing` where a cycle is wanted.
fn chain(count: usize, closing: Option<usize>) -> Index {
    let mut text = String::from("TIMESTAMP: 1\n\n");
    for at in 1..=count {
        let next = if at < count { Some(at + 1) } else { closing };
        let rdepend = next.map_or(String::new(), |next| format!("RDEPEND: a/p{next:06}\n"));
        text.push_str(&format!(
            "BUILD_ID: 1\nCPV: a/p{at:06}-1\nMD5: d41d8cd98f00b204e9800998ecf8427e\n\
                 PATH: a/p{at:06}/p{at:06}-1-1.gpkg.tar\n{rdepend}SIZE: 1\nUSE: amd64\n\n"
        ));
    }
    Index::parse(&text)
}

/// Resolves `atoms` against `index` over an empty root.
#[track_caller]
fn run_over(index: &Index, installed: &Installed, atoms: &[&str]) -> (Resolved, Refusals) {
    let parsed: Vec<Atom> = atoms
        .iter()
        .map(|text| atom::parse(text).expect("a fixture atom"))
        .collect();
    resolve(index, installed, &parsed, &[])
}
