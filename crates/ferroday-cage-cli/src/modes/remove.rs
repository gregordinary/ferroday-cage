//! `--remove-rootfs` and `--remove-overlay-upper`: the tree a launch left,
//! removed with what the library keeps beside it, a published root file
//! system's lock file unless `--keep-lock` declines it, and an overlay upper's
//! work directory.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use ferroday_cage::IdentityMap;

use crate::args::{Invocation, Options, tree_value};
use crate::exit::fail;

/// What a removal deletes, besides the tree it is named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Removal {
    /// A published rootfs, with its `<dest>.lock` sibling unless `--keep-lock`
    /// declines it.
    Rootfs { remove_lock: bool },
    /// An overlay upper, with the work directory the library keeps beside it.
    OverlayUpper,
}

/// What a removal takes of its own: the tree, with the flag that named it and
/// what it removes, and whether `--keep-lock` spares a rootfs's lock.
///
/// The identity map the tree was written under is a launch's flag, meaning the
/// same in both, and is read from the options a launch reads it from.
#[derive(Default)]
pub(crate) struct RemovalArgs {
    target: Option<(&'static str, Removal, PathBuf)>,
    pub(crate) keep_lock: bool,
}

impl RemovalArgs {
    /// Records the tree `flag` names, refusing one the other removal flag
    /// named. Exactly one of them names the tree.
    pub(crate) fn target(
        &mut self,
        flag: &'static str,
        removal: Removal,
        value: OsString,
    ) -> Result<(), String> {
        if let Some((named, _, _)) = self.target
            && named != flag
        {
            return Err(format!("{named} and {flag} are alternatives"));
        }
        self.target = Some((flag, removal, removal_target(flag, value)?));
        Ok(())
    }
}

/// What `--remove-rootfs` and `--remove-overlay-upper` ask for: the tree,
/// the identity map it was written under, and what the tree is.
pub(crate) struct RemoveRequest {
    pub(crate) dest: PathBuf,
    pub(crate) map: IdentityMap,
    /// What the tree at `dest` is, which decides what goes with it.
    pub(crate) removal: Removal,
}

/// A `--remove-rootfs` or `--remove-overlay-upper` invocation, from the
/// options its command line gave.
///
/// A removal takes the tree, the identity map it was written under, and for a
/// rootfs whether the lock sibling goes with it. Every other flag configures a
/// launch that does not happen here, so naming one is a usage error rather than
/// a setting with no effect. So is `--keep-lock` beside an overlay upper, whose
/// removal never takes a lock.
pub(crate) fn removal_invocation(options: Options) -> Result<Invocation, String> {
    let RemovalArgs { target, keep_lock } = options.removal;
    // The walk established that a removal flag is present, so this is a guard
    // rather than a live path: the only value-taking flag here would reject a
    // removal flag as a map spelling before reaching it. It stays a usage
    // error rather than an `expect` because what upholds it is the shape of
    // the argument vector, not an invariant of this module.
    let (flag, removal, dest) =
        target.ok_or_else(|| "--remove-rootfs requires a value".to_string())?;
    // The same default the library's own removal carries: a tree written by a
    // bundled-delegate sandbox is the case that needs the escalation at all.
    let map = options.identity_map.unwrap_or(IdentityMap::Subordinate);
    // The library's default is to take the lock. Provisioning wrote
    // `<dest>.lock`, so for the published rootfs `--remove-rootfs` is named on,
    // the two round-trip together; `--keep-lock` is for the `dest` that merely
    // holds such trees.
    let removal = match removal {
        Removal::Rootfs { .. } => Removal::Rootfs {
            remove_lock: !keep_lock,
        },
        Removal::OverlayUpper if keep_lock => {
            return Err(format!(
                "--keep-lock cannot be used with {flag}, which leaves any lock beside the upper \
                 in place"
            ));
        }
        Removal::OverlayUpper => Removal::OverlayUpper,
    };
    Ok(Invocation::Remove(RemoveRequest { dest, map, removal }))
}

/// The tree a removal flag names, refusing a value that names none.
///
/// Beyond [`tree_value`]'s refusal, a path with no final component, such as
/// `.`, `..` or `/`, names no tree of its own to remove from its parent, and no
/// lock file beside one. The library's removal refuses both shapes too, as
/// [`ProvisionError::RemoveDestInvalid`]; checking them here makes them usage
/// errors, reported before anything runs, as every other malformed flag value
/// is.
///
/// [`ProvisionError::RemoveDestInvalid`]: ferroday_cage::provision::ProvisionError::RemoveDestInvalid
fn removal_target(flag: &str, value: OsString) -> Result<PathBuf, String> {
    let dest = tree_value(flag, value)?;
    if dest.file_name().is_none() {
        return Err(format!(
            "{flag}: {} names no directory of its own; name the tree itself, as in \
             /srv/roots/trixie",
            dest.display(),
        ));
    }
    Ok(dest)
}

impl RemoveRequest {
    /// Deletes the provisioned rootfs or the overlay upper at `dest`, under the
    /// identity map it was written under.
    ///
    /// A tree a range-mapped sandbox wrote carries subordinate ownership that a
    /// plain `rm -rf` cannot delete; the library re-enters the same map to
    /// remove it. A failure exits 125, the code every other setup failure uses:
    /// nothing ran, so there is no command status to report.
    ///
    /// A rootfs removal's `remove_lock` carries `--keep-lock` through to the
    /// library's own setting. Deleting `<dest>.lock` is right for the published
    /// rootfs this command is usually named on, and a deletion outside what the
    /// caller named for a `dest` that merely holds such trees, which is a
    /// distinction only the caller can make. An overlay upper's removal is
    /// [`Remove::overlay_upper`](ferroday_cage::provision::Remove::overlay_upper),
    /// which takes the work directory the library manages beside the upper with
    /// it.
    pub(crate) fn run(self) -> ExitCode {
        use ferroday_cage::provision::Remove;

        let RemoveRequest { dest, map, removal } = self;
        let remove = match removal {
            Removal::Rootfs { remove_lock } => Remove::new(&dest).remove_lock(remove_lock),
            Removal::OverlayUpper => Remove::overlay_upper(&dest),
        };
        match remove.identity_map(map).run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => fail(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use ferroday_cage::IdentityMap;

    use super::*;

    #[test]
    fn remove_overlay_upper_takes_the_work_directory_beside_the_upper() {
        // The library keeps an overlay's work directory as a hidden sibling of
        // the upper, and this removal is how a caller at a shell prompt takes
        // both. A tree the calling user owns needs no map to be entered.
        let base = ferroday_cage_testkit::scratch::scratch_dir("fcage-remove-overlay-upper");
        let upper = base.join("run-42");
        let work = base.join(".run-42.work");
        std::fs::create_dir_all(upper.join("etc")).expect("the upper is laid out");
        std::fs::write(upper.join("etc/hostname"), b"run-42\n").expect("a file in the upper");
        std::fs::create_dir_all(work.join("work")).expect("the work directory is laid out");
        std::fs::write(base.join("run-42.lock"), b"").expect("a lock beside the upper");

        let code = RemoveRequest {
            dest: upper.clone(),
            map: IdentityMap::Single,
            removal: Removal::OverlayUpper,
        }
        .run();
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(!upper.exists(), "the upper is removed");
        assert!(!work.exists(), "the work directory goes with it");
        assert!(
            base.join("run-42.lock").exists(),
            "a lock beside an upper is not the removal's to take"
        );
        // Removing what is no longer there succeeds, so the call is repeatable.
        let code = RemoveRequest {
            dest: upper.clone(),
            map: IdentityMap::Single,
            removal: Removal::OverlayUpper,
        }
        .run();
        assert_eq!(code, ExitCode::SUCCESS);
    }
}
