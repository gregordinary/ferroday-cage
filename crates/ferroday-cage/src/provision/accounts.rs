//! The id each account and group of a root is given in `/etc/passwd` and
//! `/etc/group`, and the reading of an accounts file from a tree that may be an
//! overlay's upper, which the dates in `/etc/shadow` are read through too.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

use super::overlay::{AncestorLink, Merged, merged_lookup};
use super::rooted::Rooted;
use super::status::Status;

/// The file a root names its users in, and the one it names its groups in.
pub(super) const ACCOUNTS: [&str; 2] = ["etc/passwd", "etc/group"];

/// The most of an accounts file a host-side step reads: `/etc/shadow`, or one
/// of [`ACCOUNTS`].
///
/// An account is one line of about a hundred bytes, so this is past a hundred
/// thousand of them. A script can make the file any length it likes without
/// writing to it, and this is what such a file meets.
pub(super) const MAX_SHADOW: u64 = 16 * 1024 * 1024;

/// A step on an accounts file that failed: what it was doing, the file's host
/// path, and the cause. Each format reports it as its own error's `Io`.
#[derive(Debug)]
#[non_exhaustive]
pub(super) struct Failure {
    /// What the step was doing.
    pub(super) op: &'static str,
    /// The file's host path.
    pub(super) path: PathBuf,
    /// The cause.
    pub(super) source: io::Error,
}

impl Failure {
    /// The same failure as a [`map_err`](Result::map_err) argument, for the
    /// file at `path` in `tree`.
    pub(super) fn at(
        op: &'static str,
        tree: &Rooted,
        path: &str,
    ) -> impl FnOnce(io::Error) -> Failure {
        let path = tree.path(path);
        move |source| Failure { op, path, source }
    }
}

/// The accounts file at `path` as the root `tree` belongs to sees it: the
/// merged view of `tree` over `beneath`, where the tree is a layered build's
/// upper, or `tree` alone.
///
/// `None` is a root that holds no such file: no layer holds one, or the tree
/// hides the base's, by a whiteout at the file, which is a layered build's
/// scripts removing it, or by a whiteout or an opaque directory at `/etc`.
/// [`merged_lookup`] reads the view, with a symbolic link at an ancestor passing
/// the question down, since every layer of a root that carries such a link
/// carries the same one. Whatever the view shows that is not a regular file is
/// refused as [`Rooted::read`] refuses it.
pub(super) fn read_accounts(
    tree: &Rooted,
    beneath: Option<&Rooted>,
    path: &str,
) -> Result<Option<Vec<u8>>, Failure> {
    let layers: Vec<&Rooted> = std::iter::once(tree).chain(beneath).collect();
    let merged = merged_lookup(&layers, Path::new(path), AncestorLink::PassesDown)
        .map_err(Failure::at("inspecting the accounts", tree, path))?;
    let Merged::Entry { layer } = merged else {
        return Ok(None);
    };
    let holder = layers[layer];
    holder.read(path, MAX_SHADOW).map(Some).map_err(Failure::at(
        "reading the accounts",
        holder,
        path,
    ))
}

/// What tells one version of the accounts file at `path`, as the root sees it
/// ([`read_accounts`]), from another: the layer that holds it, and the file's
/// device, inode, size and change time; `None` where the root holds none.
///
/// For a caller that keeps what it read of the file and asks again later
/// whether that still stands. A write to the file changes its change time, and
/// a file put in its place, or a layer that now holds or hides one, changes
/// the rest. Two files of one size written within one tick of the file
/// system's clock, the second at the inode the first freed, read as one.
pub(super) fn version(
    tree: &Rooted,
    beneath: Option<&Rooted>,
    path: &str,
) -> Result<Option<Version>, Failure> {
    let layers: Vec<&Rooted> = std::iter::once(tree).chain(beneath).collect();
    let merged = merged_lookup(&layers, Path::new(path), AncestorLink::PassesDown)
        .map_err(Failure::at("inspecting the accounts", tree, path))?;
    let Merged::Entry { layer } = merged else {
        return Ok(None);
    };
    let holder = layers[layer];
    let stat = holder
        .stat(path)
        .map_err(Failure::at("inspecting the accounts", holder, path))?;
    Ok(stat.as_ref().map(Status::stat).map(|stat| Version {
        layer,
        identity: [
            i128::from(stat.st_dev),
            i128::from(stat.st_ino),
            i128::from(stat.st_size),
            i128::from(stat.st_ctime),
            i128::from(stat.st_ctime_nsec),
        ],
    }))
}

/// One version of an accounts file; see [`version`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Version {
    /// The layer that holds the file.
    layer: usize,
    /// Its device, inode, size, and change time in seconds and nanoseconds,
    /// each widened to one type, since their own types differ by architecture.
    identity: [i128; 5],
}

/// The id each name in the accounts file at `path` is given, as the root sees
/// the file ([`read_accounts`]): the tree's, or where the tree holds none and
/// hides none, the one beneath it in a layered build. `path` is one of
/// [`ACCOUNTS`], both of which keep the id in a line's third field.
///
/// The first line naming an account is the one that counts, as `getpwnam(3)`
/// and `getgrnam(3)` read the files, and a line whose third field is not a
/// number names no id. No file is no accounts.
pub(super) fn ids(
    tree: &Rooted,
    beneath: Option<&Rooted>,
    path: &str,
) -> Result<HashMap<Vec<u8>, u32>, Failure> {
    let Some(contents) = read_accounts(tree, beneath, path)? else {
        return Ok(HashMap::new());
    };
    let mut ids = HashMap::new();
    for line in contents.split(|&byte| byte == b'\n') {
        let mut fields = line.split(|&byte| byte == b':');
        let (Some(name), Some(_password), Some(id)) = (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let Some(id) = crate::number::digits::<u32>(id) else {
            continue;
        };
        ids.entry(name.to_vec()).or_insert(id);
    }
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;

    #[test]
    fn a_name_is_given_the_id_its_first_line_states() {
        // As getpwnam reads the file: the first line naming an account counts,
        // and a line whose third field is no number names no id.
        let dir = Scratch::for_test("accounts", "ids");
        let tree = Rooted::open(&dir).expect("the scratch tree opens");
        let [passwd, group] = ACCOUNTS;
        tree.write(
            passwd,
            b"root:x:0:0:root:/root:/bin/sh\nmessagebus:x:100:101::/:/sbin/nologin\n\
              messagebus:x:7:7::/:/bin/sh\nbroken:x:+5:0::/:\nempty:x::0::/:\nshort:x\n",
        )
        .unwrap();
        let users = ids(&tree, None, passwd).expect("the file reads");
        let id = |name: &str| users.get(name.as_bytes()).copied();
        assert_eq!(id("root"), Some(0));
        assert_eq!(id("messagebus"), Some(100));
        assert_eq!((id("broken"), id("empty"), id("short")), (None, None, None));

        // No file is no names, and a layered build reads its base's where the
        // upper holds none.
        assert!(ids(&tree, None, group).expect("no file").is_empty());
        let upper_dir = Scratch::for_test("accounts", "ids-upper");
        let upper = Rooted::open(&upper_dir).expect("the scratch tree opens");
        tree.write(group, b"messagebus:x:101:\n").unwrap();
        let groups = ids(&upper, Some(&tree), group).expect("the base's file reads");
        assert_eq!(groups.get(&b"messagebus"[..]), Some(&101));
    }
}
