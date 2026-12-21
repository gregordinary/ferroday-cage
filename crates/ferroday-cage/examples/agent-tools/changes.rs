//! What becomes of an overlay's changes once the command has run: printed for
//! review with what an apply would refuse, written into the working tree, or
//! discarded.

use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use ferroday_cage::provision::{Change, ChangeKind, ChangeSet, Protected, ProvisionError, Remove};
use ferroday_cage::{ErrorChain, IdentityMap, Overlay};

use crate::Failure;

/// What becomes of an overlay's changes once the command, if any, has run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Settle {
    /// They stay in the upper, for review.
    Keep,
    /// They are written into the working tree, then discarded.
    Apply,
    /// They are discarded.
    Discard,
}

/// Settles the overlay whose upper is `upper` over `worktree` as `settle`
/// asks: prints its changes, and what an apply would refuse, for review;
/// writes them into the tree and discards them; or discards them.
///
/// An apply protects the library's default paths and `held`, the paths the
/// git session holds read-only, relative to the tree, and leaves out `skip`'s
/// paths and what lies beneath them ([`skipped`]). A skip that leaves out no
/// change is refused, with nothing written, since what the user meant to leave
/// out would be written otherwise. A refused apply writes nothing, keeps the
/// upper, and is the example's exit code, 1; otherwise the command's, `code`,
/// stands.
pub(crate) fn settle_overlay(
    worktree: &Path,
    upper: &Path,
    held: &[PathBuf],
    (settle, skip): (Settle, &[PathBuf]),
    code: ExitCode,
) -> Result<ExitCode, Failure> {
    let own = |err: ProvisionError| Failure::Own(ErrorChain::new(&err).to_string());
    if !upper.exists() {
        if settle != Settle::Keep {
            eprintln!(
                "agent-tools: no command has written into {}",
                upper.display()
            );
        }
        return Ok(code);
    }
    let overlay = Overlay::new().lower(worktree).upper(upper);
    let discard = || {
        Remove::overlay_upper(upper)
            .identity_map(IdentityMap::Single)
            .run()
            .map_err(own)
    };
    if settle == Settle::Discard {
        discard()?;
        eprintln!(
            "agent-tools: the changes in {} are discarded",
            upper.display()
        );
        return Ok(code);
    }
    let changes = ChangeSet::read(&overlay).map_err(own)?;
    let protected = || {
        Protected::defaults()
            .into_iter()
            .chain(held.iter().map(Protected::path))
    };
    let skip = skip
        .iter()
        .map(|given| skipped(worktree, given))
        .collect::<Result<Vec<PathBuf>, String>>()
        .map_err(Failure::Own)?;
    if let Some(unmatched) = skip.iter().find(|path| {
        !changes
            .changes()
            .iter()
            .any(|change| change.path().starts_with(path))
    }) {
        return Err(Failure::Own(format!(
            "--skip {} leaves out no change the command made; nothing is written, and the \
             changes stay in {}",
            worktree.join(unmatched).display(),
            upper.display()
        )));
    }
    let apply = changes
        .apply(worktree)
        .protected(protected())
        .filter(move |change| !skip.iter().any(|path| change.path().starts_with(path)));
    if settle == Settle::Keep {
        if changes.is_empty() {
            eprintln!("agent-tools: the command changed nothing in the working tree");
            return Ok(code);
        }
        eprintln!(
            "agent-tools: the command's changes to the working tree, in {}:",
            upper.display()
        );
        for change in changes.changes() {
            eprintln!("  {}", described_change(change));
        }
        for refusal in apply.check().map_err(own)? {
            eprintln!(
                "agent-tools: --apply would refuse {:?}: {}",
                refusal.path(),
                refusal.reason()
            );
        }
        return Ok(code);
    }
    match apply.run() {
        Ok(report) => {
            for path in report.skipped() {
                eprintln!(
                    "agent-tools: {path:?} is a pipe, a socket or a device, and is not written"
                );
            }
            eprintln!(
                "agent-tools: {} changes written into the working tree",
                report.applied().len()
            );
            discard()?;
            Ok(code)
        }
        Err(ProvisionError::ApplyRefused { refusals, .. }) => {
            for refusal in &refusals {
                eprintln!(
                    "agent-tools: --apply refuses {:?}: {}",
                    refusal.path(),
                    refusal.reason()
                );
            }
            eprintln!(
                "agent-tools: nothing is written, and the changes stay in {}",
                upper.display()
            );
            Ok(ExitCode::from(1))
        }
        Err(err) => Err(own(err)),
    }
}

/// The path `given` to `--skip` names, as one from the top of the working tree
/// `worktree`, which is a canonical path.
///
/// Read as the library reads a protected path ([`Protected::path`]): a `.` and
/// a trailing `/` say nothing, and a `..` climbs back over the name before it.
/// A relative path is from the tree's top, and an absolute one from the host's
/// root, which must then lie in the tree. One that climbs out of the tree, or
/// lies outside it, is refused.
fn skipped(worktree: &Path, given: &Path) -> Result<PathBuf, String> {
    let settled = |path: &Path| match Protected::path(path) {
        Protected::Path(path)
            if path
                .components()
                .all(|component| matches!(component, Component::Normal(_))) =>
        {
            Some(path)
        }
        _ => None,
    };
    let outside = || {
        format!(
            "--skip {} lies outside the working tree, {}",
            given.display(),
            worktree.display()
        )
    };
    let within = match given.is_absolute() {
        true => settled(given)
            .zip(settled(worktree))
            .and_then(|(given, tree)| given.strip_prefix(tree).ok().map(Path::to_path_buf)),
        false => settled(given),
    };
    within.ok_or_else(outside)
}

/// A change, as the review lists it: what kind, where, and what differs.
fn described_change(change: &Change) -> String {
    let kind = match change.kind() {
        ChangeKind::Added => "added",
        ChangeKind::Removed => "removed",
        ChangeKind::Replaced => "replaced",
        _ => "modified",
    };
    let differs: Vec<&str> = [
        (change.content_differs(), "content"),
        (change.mode_differs(), "mode"),
        (change.owner_differs(), "owner"),
        (change.attributes_differ(), "attributes"),
    ]
    .into_iter()
    .filter_map(|(differs, name)| differs.then_some(name))
    .collect();
    let mut line = format!("{kind} {:?}", change.path());
    if !differs.is_empty() {
        line.push_str(&format!(" ({})", differs.join(", ")));
    }
    if !change.is_readable() {
        line.push_str(", not readable whole");
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A skip is read from the tree's top as a protected path is, an absolute
    /// one from the host's root, and one outside the tree is refused.
    #[test]
    fn a_skip_is_read_from_the_tree_s_top() {
        let tree = Path::new("/home/user/project");
        for (given, within) in [
            ("build", "build"),
            ("./build", "build"),
            ("build/", "build"),
            ("src/../build", "build"),
            ("/home/user/project/build", "build"),
            ("/home/user/other/../project/build/./x", "build/x"),
            (".", ""),
        ] {
            assert_eq!(
                skipped(tree, Path::new(given)),
                Ok(PathBuf::from(within)),
                "{given}"
            );
        }
        for given in ["..", "../project/build", "/home/user/other", "/home/user"] {
            assert!(skipped(tree, Path::new(given)).is_err(), "{given}");
        }
    }
}
