//! `--export-rootfs`: a provisioned root file system written to a tar
//! archive, in a file or on standard output, under the identity map the
//! tree was written under and a modification-time ceiling.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ferroday_cage::provision::ProvisionError;
use ferroday_cage::{ErrorChain, IdentityMap};

use super::tree_value;
use crate::args::{
    Invocation, help_or_version, into_string, mode_conflict, mode_value, parse_epoch,
    parse_identity_map,
};
use crate::exit::{USAGE, fail};
use crate::output;

/// Parses an `--export-rootfs` command line, excluding the program name.
///
/// An export takes the tree to read, where to write it, the identity map the
/// tree was written under, and the modification-time ceiling. As with a
/// removal, every other flag configures a launch that does not happen here, so
/// naming one is a usage error rather than a setting with no effect — and
/// parsing the mode separately is what keeps that true of a flag added to a
/// launch later, since the vocabulary is closed by exhaustion rather than by a
/// list kept in step by hand.
pub(crate) fn parse_export(args: Vec<OsString>) -> Result<Invocation, String> {
    if let Some(answer) = help_or_version(&args) {
        return Ok(answer);
    }
    let mut source: Option<PathBuf> = None;
    let mut dest: Option<PathBuf> = None;
    // The map a bundled-delegate sandbox writes under, as removal defaults to.
    let mut map = IdentityMap::Subordinate;
    let mut clamp_mtime: Option<i64> = None;
    let mut args = args.into_iter();

    while let Some(arg) = args.next() {
        if let Some(value) = mode_value("--export-rootfs", &arg, &mut args)? {
            source = Some(tree_value("--export-rootfs", value)?);
        } else if let Some(value) = mode_value("--export-to", &arg, &mut args)? {
            dest = Some(PathBuf::from(value));
        } else if let Some(value) = mode_value("--identity-map", &arg, &mut args)? {
            map = parse_identity_map("--identity-map", &into_string("--identity-map", value)?)?;
        } else if let Some(value) = mode_value("--clamp-mtime", &arg, &mut args)? {
            clamp_mtime = Some(parse_epoch(
                "--clamp-mtime",
                &into_string("--clamp-mtime", value)?,
            )?);
        } else {
            return Err(mode_conflict(
                &arg,
                "--export-rootfs",
                &[
                    "--export-rootfs",
                    "--export-to",
                    "--identity-map",
                    "--clamp-mtime",
                ],
            ));
        }
    }

    // As for a removal, the caller established that the flag is present, so
    // this is a guard rather than a live path.
    let source = source.ok_or_else(|| "--export-rootfs requires a value".to_string())?;
    Ok(Invocation::Export {
        source,
        dest,
        map,
        clamp_mtime,
    })
}

/// Writes a provisioned rootfs to a tar archive, to a file or to standard
/// output.
///
/// A named destination appears complete or not at all: the library stages the
/// archive beside it and renames, so a run that fails part-way leaves whatever
/// archive was already there. Standard output has no such staging, and a
/// pipeline that consumes a partial stream is the caller's to arrange.
///
/// The terminal refusal is here rather than in the parser, so that parsing a
/// command line stays a function of the command line: whether standard output
/// is a terminal is a property of how `fcage` was invoked, not of what was
/// typed, and a parser that consulted it would answer differently under a test
/// harness than at a prompt. It is still the usage error it looks like, exit
/// code and all.
///
/// Both paths are checked before the walk begins, for the reason a launch
/// checks its rootfs before building anything: without it a typo surfaces from
/// wherever the walk happened to meet it, described in the walk's own
/// vocabulary ("while opening an entry in the exported tree"), which names the
/// step rather than the mistake.
pub(crate) fn export_rootfs(
    source: &Path,
    dest: Option<&Path>,
    map: IdentityMap,
    clamp_mtime: Option<i64>,
) -> ExitCode {
    use std::io::IsTerminal as _;

    if dest.is_none() && std::io::stdout().is_terminal() {
        output::report(format_args!(
            "fcage: refusing to write an archive to the terminal"
        ));
        output::report(format_args!(
            "Try '--export-to FILE', or pipe the output into a compressor."
        ));
        return ExitCode::from(USAGE);
    }

    match std::fs::metadata(source) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            return fail(format_args!(
                "cannot export {}: it is not a directory",
                source.display(),
            ));
        }
        Err(error) => {
            return fail(format_args!(
                "cannot export {}: {}",
                source.display(),
                ErrorChain::new(&error),
            ));
        }
    }
    // Only a directory standing where the archive goes is refused here. Every
    // other destination failure belongs to the publish step, which stages beside
    // the destination and renames: it learns about a read-only parent or a full
    // filesystem by trying, and a check that raced it would report on a state
    // that no longer held.
    if let Some(path) = dest
        && std::fs::metadata(path).is_ok_and(|meta| meta.is_dir())
    {
        return fail(format_args!(
            "cannot write the archive to {}: it is a directory",
            path.display(),
        ));
    }

    let mut export = ferroday_cage::provision::Export::new(source).identity_map(map);
    if let Some(epoch) = clamp_mtime {
        export = export.clamp_mtime(epoch);
    }

    // To a file the library stages and renames, so a failed export leaves an
    // existing archive at the destination exactly as it found it; to standard
    // output there is nothing to stage onto, and the library buffers the writer
    // itself, so neither arm wraps it again.
    let written = match dest {
        Some(path) => export.write_to_path(path),
        None => export.write_to(std::io::stdout().lock()),
    };

    match written {
        Ok(()) => ExitCode::SUCCESS,
        // A reader that stopped early — `fcage --export-rootfs X | head -c 512`
        // — is not a failure of the export. The conventional ending is a quiet
        // one, so it is reported as the signal a writer to a closed pipe would
        // ordinarily die of rather than as noise on stderr.
        Err(ProvisionError::Io { source, .. })
            if dest.is_none() && source.kind() == std::io::ErrorKind::BrokenPipe =>
        {
            ExitCode::from(output::broken_pipe())
        }
        Err(error) => fail(error),
    }
}
