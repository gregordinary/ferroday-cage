//! A host directory the profile shows twice: once where the command can write
//! it and once where the command can run what is in it.
//!
//! `noexec` is a flag of a mount, so a program written through a `noexec` bind
//! runs wherever another mount shows the same directory without the flag. The
//! build refuses such a profile where no writable mount is to run a program,
//! through [`Landings::executable_alias`], which reads where each view comes to
//! rest from the [`Landings`] of the profile. A read-only bind the caller made
//! `noexec` is neither view.
//!
//! It compares host paths, each with no link on it. Two paths of the host's that
//! lead to one directory or file without a link, as a bind mount of the host's
//! or a hard link does, are not told to be the same, and neither is what a raw
//! mount shows.

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use super::{Landings, Shows};
use crate::error::ConfigError;
use crate::mechanism::{MountAction, MountOp, frozen_path};
use crate::spec::target::{join_target, sandbox_path};

/// One mount's showing of a host path, with everything beneath it.
struct View<'a> {
    /// The host path, with no link on it.
    shows: PathBuf,
    /// The op whose mount shows it, or `None` for the root.
    by: Option<usize>,
    /// The root-relative path the mount stands at.
    at: &'a CStr,
    /// Whether `at` is where the mount comes to rest, rather than the target of
    /// one the build could not place.
    placed: bool,
}

impl View<'_> {
    /// Where the sandbox's tree shows the host path `path`, which is at or
    /// beneath the one this view shows.
    fn place(&self, path: &Path) -> Option<CString> {
        let beneath = path.strip_prefix(&self.shows).ok()?;
        match beneath.as_os_str().as_bytes() {
            [] => Some(self.at.to_owned()),
            beneath => Some(join_target(self.at, &CString::new(beneath).ok()?)),
        }
    }
}

/// The latest op to come to rest at each path, by which the mount in view at a
/// path is found without reading the whole profile for each: a profile nothing
/// vouches for chooses how many views there are to compare.
struct InView<'a>(HashMap<&'a [u8], usize>);

impl InView<'_> {
    /// The op whose mount is in view at the root-relative `path`, or `None` for
    /// the root: the latest that came to rest at the path or above it, as
    /// [`Landings::top`] finds it.
    fn top(&self, path: &CStr) -> Option<usize> {
        let path = path.to_bytes();
        let ends = path.iter().enumerate().filter(|(_, byte)| **byte == b'/');
        [0, path.len()]
            .into_iter()
            .chain(ends.map(|(end, _)| end))
            .filter_map(|end| self.0.get(&path[..end]).copied())
            .max()
    }

    /// Whether `view` is what the command reaches at `path`. One the build could
    /// not place is taken to be.
    fn shows(&self, view: &View<'_>, path: &CStr) -> bool {
        !view.placed || self.top(path) == view.by
    }
}

impl Landings {
    /// The refusal of a profile that shows one host path at two places, one
    /// where the command can write it and one where it can run it, once all of
    /// `ops` are in place, or `None` where it shows none.
    ///
    /// The two overlap in the deeper of the paths they show, where one is at or
    /// beneath the other, and count only where each is what the command reaches
    /// at that path: a writable bind over the part of the root it is made from,
    /// and a read-only one over a part of a writable bind, each cover the other
    /// view.
    pub(in crate::spec) fn executable_alias(&self, ops: &[MountOp]) -> Option<ConfigError> {
        let in_view = InView(
            self.placed
                .iter()
                .enumerate()
                .filter_map(|(at, placed)| Some((placed.landing.path()?.to_bytes(), at)))
                .collect(),
        );
        let reached = |view: &View<'_>| in_view.shows(view, view.at);
        let written: Vec<View<'_>> = self.written(ops).filter(reached).collect();
        let run: Vec<View<'_>> = self.run(ops).filter(reached).collect();
        written.iter().find_map(|written| {
            run.iter().find_map(|run| {
                let path = if written.shows.starts_with(&run.shows) {
                    &written.shows
                } else {
                    &run.shows
                };
                let written_at = written.place(path)?;
                let run_at = run.place(path)?;
                let aliased = in_view.shows(written, &written_at) && in_view.shows(run, &run_at);
                aliased.then(|| ConfigError::NoexecWritableAliased {
                    path: path.clone(),
                    written_at: sandbox_path(&written_at),
                    run_at: sandbox_path(&run_at),
                })
            })
        })
    }

    /// The host paths the command can write: each writable bind's source, and
    /// each mounted overlay's upper. A procfs runs nothing, so the host's bound
    /// writable is none of them.
    fn written<'a>(&'a self, ops: &'a [MountOp]) -> impl Iterator<Item = View<'a>> {
        ops.iter().enumerate().filter_map(|(at, op)| {
            let shows = match &op.action {
                MountAction::Bind { source, noexec, .. } if *noexec => {
                    frozen_path(source).to_path_buf()
                }
                MountAction::Overlay { overlay, .. } => overlay.upper_path().to_path_buf(),
                _ => return None,
            };
            let read_only = matches!(
                op.action,
                MountAction::Bind {
                    read_only: true,
                    ..
                }
            );
            (!read_only && !shows.starts_with("/proc")).then(|| self.view(shows, at, op))
        })
    }

    /// The host paths the command can run programs from: every layer of the
    /// root, whichever it is made of, and each read-only bind's source.
    fn run<'a>(&'a self, ops: &'a [MountOp]) -> impl Iterator<Item = View<'a>> {
        let layers = match &self.root.shows {
            Shows::Layers { layers, .. } => layers.as_slice(),
            Shows::Own | Shows::File | Shows::Unseen => &[],
        };
        let root = layers.iter().map(|layer| View {
            shows: layer.clone(),
            by: None,
            at: c"",
            placed: true,
        });
        root.chain(
            ops.iter()
                .enumerate()
                .filter_map(|(at, op)| match &op.action {
                    MountAction::Bind {
                        source,
                        read_only: true,
                        noexec: false,
                        ..
                    } => Some(self.view(frozen_path(source).to_path_buf(), at, op)),
                    _ => None,
                }),
        )
    }

    /// The view the `at`th op, `op`, gives of the host path `shows`.
    fn view<'a>(&'a self, shows: PathBuf, at: usize, op: &'a MountOp) -> View<'a> {
        let landing = self.placed[at].landing.path();
        View {
            shows,
            by: Some(at),
            at: landing.unwrap_or_else(|| op.action.anchored_path()),
            placed: landing.is_some(),
        }
    }
}
