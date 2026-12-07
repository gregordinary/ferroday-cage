/// 1320 bytes, and its data segment is an empty tar: the degenerate case a
/// reader that treats an empty third segment as a missing one fails on.
pub(super) const ALPINE_BASE: &[u8] =
    include_bytes!("../../../tests/fixtures/alpine-archive/alpine-base-3.23.5-r0.apk");

/// A data segment of directories and regular files, and `arch = x86_64`
/// rather than `noarch`.
pub(super) const ALPINE_KEYS: &[u8] =
    include_bytes!("../../../tests/fixtures/alpine-archive/alpine-keys-2.6-r0.apk");

/// Carries a symbolic link, and is large enough that its data segment spans
/// many decoder buffers — the case that catches a reader which hashes the
/// wrong bytes or loses a boundary.
pub(super) const MUSL: &[u8] =
    include_bytes!("../../../tests/fixtures/alpine-archive/musl-1.2.5-r23.apk");

/// Four install scripts, a `replaces` with a priority, and a file tree deep
/// enough to exercise every line an installed record can carry.
pub(super) const ALPINE_BASELAYOUT: &[u8] =
    include_bytes!("../../../tests/fixtures/alpine-archive/alpine-baselayout-3.7.2-r0.apk");

/// The `installed` records `apk` itself wrote for `alpine-baselayout` and
/// `musl`, lifted from Alpine's own published minirootfs.
///
/// The database writer is measured against these rather than against its
/// own output: they are what the tool this layer has to agree with produced,
/// for two of the packages committed here.
pub(super) const MINIROOTFS_INSTALLED: &[u8] =
    include_bytes!("../../../tests/fixtures/alpine-archive/minirootfs-installed");

/// Alpine's `v3.23/main/x86_64` index.
pub(super) const INDEX: &[u8] =
    include_bytes!("../../../tests/fixtures/alpine-archive/APKINDEX.tar.gz");

/// postmarketOS's `v26.06/x86_64` index: the same container, a different
/// key, a path one level shallower.
pub(super) const POSTMARKETOS_INDEX: &[u8] =
    include_bytes!("../../../tests/fixtures/alpine-archive/pmos-APKINDEX.tar.gz");

/// A published postmarketOS package, signed by a key no trust anchor holds.
///
/// Its index is signed by `build.postmarketos.org` and the package by
/// `pmos@local-6a50011b`, which varies from one postmarketOS package to the
/// next. So it is the case that decides how a package is authenticated.
pub(super) const POSTMARKETOS_BASELAYOUT: &[u8] =
    include_bytes!("../../../tests/fixtures/alpine-archive/pmos-baselayout-62-r0.apk");

/// The name of the key that signs every Alpine x86_64 fixture here.
pub(super) const ALPINE_KEY_NAME: &str = "alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub";
