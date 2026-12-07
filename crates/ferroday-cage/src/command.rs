//! A command as a launch executes it: its program, arguments, environment,
//! working directory and resource limits, each checked and marshaled into the
//! form a launch replays. A sandbox's command, a restriction's, and a further
//! command run in a sandbox already started are all lowered through these, so
//! the three accept the same commands and refuse them in the same words.

use std::collections::BTreeMap;
use std::ffi::{CString, OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use crate::error::{ConfigError, Error};
use crate::limits::{Limit, Resource};
use crate::mechanism::RlimitPlan;
use crate::path;

/// Converts an `OsStr` to a `CString`, rejecting interior NUL bytes.
pub(crate) fn cstring(value: &OsStr) -> Result<CString, ConfigError> {
    CString::new(value.as_bytes()).map_err(|err| embedded_nul(err.into_vec()))
}

/// The refusal of a configured value that holds a NUL, naming the value.
pub(crate) fn embedded_nul(value: Vec<u8>) -> ConfigError {
    ConfigError::EmbeddedNul {
        value: OsString::from_vec(value),
    }
}

/// The deterministic base `PATH`, shared by the cage's and the restriction's
/// base environments.
pub(crate) const BASE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// The base environment a sandboxed command starts with, where it runs as
/// uid 0 of its namespace.
///
/// Deterministic: nothing is read from the host. Caller-supplied variables
/// are added on top and override these on collision. `HOME` is `/root`,
/// root's home. A command running as another identity starts from
/// [`BASE_ENV_UNPRIVILEGED`] instead.
pub(crate) const BASE_ENV: [(&str, &str); 2] = [("PATH", BASE_PATH), ("HOME", "/root")];

/// The base environment of a command running as an identity other than uid 0:
/// a sandbox's under a
/// [presented identity](crate::spec::CageBuilder::present_as) or a non-root
/// [run-as identity](crate::spec::CageBuilder::run_as), and a restriction's,
/// which runs as the calling user.
///
/// It carries no `HOME`. The library cannot know where that identity's home is
/// in a sandbox, and reading the host's for a restriction would leave the
/// environment no longer deterministic, so it contributes nothing rather than
/// something wrong: a program that needs one falls back to its passwd entry,
/// and the caller sets `HOME` where it knows better. `USER` and `LOGNAME` are
/// the caller's to set for every identity.
pub(crate) const BASE_ENV_UNPRIVILEGED: [(&str, &str); 1] = [("PATH", BASE_PATH)];

/// Composes a command's environment: the given deterministic base plus the
/// caller's variables, later entries overriding earlier ones, frozen as
/// sorted `NAME=value` strings.
pub(crate) fn compose_env(
    base: &[(&str, &str)],
    vars: &[(OsString, OsString)],
) -> Result<Vec<CString>, Error> {
    let mut env: BTreeMap<OsString, OsString> = base
        .iter()
        .map(|(name, value)| (OsString::from(name), OsString::from(value)))
        .collect();
    for (name, value) in vars {
        // A NUL in the name is the name's fault, and is reported against it; a
        // NUL in the value is reported as the value it is.
        if name.is_empty() || name.as_bytes().contains(&b'=') || cstring(name).is_err() {
            return Err(ConfigError::EnvNameInvalid { name: name.clone() }.into());
        }
        cstring(value)?;
        env.insert(name.clone(), value.clone());
    }
    env.iter()
        .map(|(name, value)| {
            let mut entry = Vec::with_capacity(name.len() + value.len() + 1);
            entry.extend_from_slice(name.as_bytes());
            entry.push(b'=');
            entry.extend_from_slice(value.as_bytes());
            CString::new(entry).map_err(|err| embedded_nul(err.into_vec()).into())
        })
        .collect()
}

/// The variables of a composed environment, each `NAME=value` entry split at
/// its first `=`, which no composed name contains; see [`compose_env`].
pub(crate) fn env_pairs(env: &[CString]) -> Vec<(OsString, OsString)> {
    env.iter()
        .map(|entry| {
            let bytes = entry.as_bytes();
            let split = bytes
                .iter()
                .position(|&byte| byte == b'=')
                .unwrap_or(bytes.len());
            let (name, value) = bytes.split_at(split);
            (
                OsStr::from_bytes(name).to_os_string(),
                OsStr::from_bytes(value.get(1..).unwrap_or_default()).to_os_string(),
            )
        })
        .collect()
}

/// A command validated for execution.
pub(crate) struct ValidCommand {
    /// The command as it was configured, for the label a failed exec reports.
    pub(crate) path: PathBuf,
    /// The command as `execve` is handed it, and as `argv[0]`.
    pub(crate) program: CString,
    /// Whether the command is a bare name, resolved against the sandbox's
    /// `PATH` rather than executed as a path.
    pub(crate) searched: bool,
}

/// Validates the command a builder was given: present, not empty, holding no
/// NUL, and either an absolute path or a bare name that `path_lookup` resolves.
///
/// [`CageBuilder::build`] and `RestrictionBuilder::build` both read their
/// command through this, so the two accept the same commands. `path_lookup` is
/// the builder's setting, or `None` for a builder that has none: a restriction
/// never searches the host's `PATH`, and its refusal of a bare name says so
/// rather than offering a lookup it cannot do.
///
/// An empty path is the absence of a command written down, and every later
/// check reads it as something else: it carries no slash, so a path lookup takes
/// it for a bare name to search, and joining it onto a `PATH` entry yields that
/// entry. What would survive is an `execve` of a directory at launch, reported
/// as a failure of the sandbox rather than of the configuration.
///
/// A bare name is one ordinary path component, as
/// [`path::is_ordinary_component`] defines it. `.` and `..` carry no slash and
/// are still not names: joined onto a `PATH` entry, each names a directory,
/// which `execve` refuses only at launch. They are relative paths, and are
/// refused as one whether path lookup is on or not.
///
/// [`CageBuilder::build`]: crate::spec::CageBuilder::build
pub(crate) fn validate_command(
    command: Option<PathBuf>,
    path_lookup: Option<bool>,
) -> Result<ValidCommand, Error> {
    let command = command.ok_or(ConfigError::CommandMissing)?;
    if command.as_os_str().is_empty() {
        return Err(ConfigError::CommandMissing.into());
    }
    let program = cstring(command.as_os_str())?;
    // The execvp rule plus the absolute-path requirement: a bare name is
    // resolved against `PATH` only when path lookup is opted into, and anything
    // else must be absolute. A relative path is never searched.
    let searched = path_lookup == Some(true) && is_command_name(&command);
    if !command.is_absolute() && !searched {
        return Err(ConfigError::CommandNotAbsolute {
            command,
            lookup_offered: path_lookup.is_some(),
        }
        .into());
    }
    Ok(ValidCommand {
        path: command,
        program,
        searched,
    })
}

/// Whether a command is a bare name, which path lookup resolves against `PATH`,
/// rather than a path naming a location.
pub(crate) fn is_command_name(command: &Path) -> bool {
    path::is_ordinary_component(command.as_os_str().as_bytes())
}

/// The candidates a command is executed through: none for a command given as a
/// path, and for a bare name one per absolute directory of the `PATH` its
/// composed environment carries, in order.
///
/// The `PATH` searched is the one the command's own environment will carry, so
/// lookup and the running command agree on it: the caller's last, or the base
/// environment's, or none where the base is opted out of and the caller set
/// none. A `PATH` with no absolute entry leaves nothing to search, and is
/// refused with [`ConfigError::SearchPathUnusable`] rather than fall through to
/// an `execve` of the bare name, which the kernel would resolve against the
/// sandbox's working directory, the relative resolution path lookup exists to
/// avoid.
pub(crate) fn lookup_candidates(
    command: &ValidCommand,
    env: &[CString],
) -> Result<Vec<CString>, Error> {
    if !command.searched {
        return Ok(Vec::new());
    }
    let path = env_pairs(env)
        .into_iter()
        .find(|(name, _)| name == "PATH")
        .map(|(_, value)| value)
        .unwrap_or_default();
    let candidates = search_candidates(&path, &command.path)?;
    if candidates.is_empty() {
        return Err(ConfigError::SearchPathUnusable { path }.into());
    }
    Ok(candidates)
}

/// The candidate absolute paths a bare `command` resolves to: one per absolute
/// directory in `path`, in order. Empty and relative `PATH` entries are
/// skipped rather than resolved against the working directory, so lookup never
/// depends on the sandbox's current directory. The candidates are executed in
/// order by the command stage.
///
/// The list may come back empty, when `path` holds no absolute entry at all;
/// [`CageBuilder::build`] turns that into a configuration error rather than
/// letting the command stage fall back to the bare name.
///
/// [`CageBuilder::build`]: crate::spec::CageBuilder::build
fn search_candidates(path: &OsStr, command: &Path) -> Result<Vec<CString>, ConfigError> {
    path.as_bytes()
        .split(|byte| *byte == b':')
        .filter_map(|entry| {
            let dir = Path::new(OsStr::from_bytes(entry));
            dir.is_absolute()
                .then(|| cstring(dir.join(command).as_os_str()))
        })
        .collect()
}

/// The label a failed exec step reports as its subject.
///
/// For an ordinary command it is the path that was executed. For a path lookup
/// it is the bare name followed by every candidate the search tried, since the
/// reported errno is the search's verdict rather than any one candidate's.
///
/// Each is named with `{:?}`, as every configured path a setup error names is:
/// a profile nothing vouches for can supply the command and the `PATH` the
/// candidates come from.
pub(crate) fn exec_label(command: &Path, search: &[CString]) -> String {
    if search.is_empty() {
        return format!("{command:?}");
    }
    let candidates: Vec<String> = search
        .iter()
        .map(|candidate| format!("{:?}", Path::new(OsStr::from_bytes(candidate.as_bytes()))))
        .collect();
    format!("{command:?}, searched {}", candidates.join(", "))
}

/// Validates a working directory: an absolute path of plain components, as
/// [`path::absolute_components`] holds every configured absolute path, with no
/// NUL. Returns `None` for the root, where no `chdir` is needed.
///
/// A `..` is refused rather than left to `chdir`, as it is in a mount target:
/// nothing composes a working directory with one on purpose.
pub(crate) fn validate_workdir(path: &Path) -> Result<Option<CString>, Error> {
    let components =
        path::absolute_components(path).map_err(|_| ConfigError::WorkdirNotAbsolute {
            path: path.to_path_buf(),
        })?;
    if components.is_empty() {
        return Ok(None);
    }
    Ok(Some(cstring(path.as_os_str())?))
}

/// Validates the configured resource limits and lowers them into the plan's
/// frozen form, paired with the labels that name each in a setup error.
///
/// The map's iteration order is the resource's own, so the applied order does
/// not depend on the order the caller configured them in.
pub(crate) fn lower_rlimits(
    rlimits: &BTreeMap<Resource, (Limit, Limit)>,
) -> Result<(Vec<RlimitPlan>, Vec<String>), Error> {
    let mut plans = Vec::with_capacity(rlimits.len());
    let mut labels = Vec::with_capacity(rlimits.len());
    for (resource, (soft, hard)) in rlimits {
        if !soft.fits_within(*hard) {
            return Err(ConfigError::RlimitInvalid {
                resource: *resource,
                soft: *soft,
                hard: *hard,
            }
            .into());
        }
        plans.push(RlimitPlan {
            resource: *resource,
            kernel: resource.to_kernel(),
            limit: rustix::process::Rlimit {
                current: soft.amount(),
                maximum: hard.amount(),
            },
        });
        labels.push(format!("{resource} soft {soft}, hard {hard}"));
    }
    Ok((plans, labels))
}

/// Refuses a process-count limit on a command whose host user, `host_uid`, is
/// root: the kernel lets such a process fork past `RLIMIT_NPROC` in whatever
/// user namespace it runs, and a limit that holds nothing is refused rather
/// than set. An unlimited one asks for nothing and passes.
pub(crate) fn ensure_rlimits_hold(
    rlimits: &BTreeMap<Resource, (Limit, Limit)>,
    host_uid: u32,
) -> Result<(), ConfigError> {
    match rlimits.get(&Resource::Processes) {
        Some((soft, hard))
            if host_uid == 0 && (soft.amount().is_some() || hard.amount().is_some()) =>
        {
            Err(ConfigError::RlimitRootExempt {
                resource: Resource::Processes,
            })
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_count_limit_on_the_host_s_root_user_is_refused() {
        // The kernel lets a process whose real user is the host's root fork
        // past `RLIMIT_NPROC`, so a limit there would hold nothing.
        let limited = BTreeMap::from([(Resource::Processes, (Limit::of(64), Limit::of(64)))]);
        assert!(matches!(
            ensure_rlimits_hold(&limited, 0),
            Err(ConfigError::RlimitRootExempt {
                resource: Resource::Processes
            })
        ));
        assert!(ensure_rlimits_hold(&limited, 1000).is_ok());
        // An unlimited one asks for nothing, and other limits hold for root.
        let unlimited =
            BTreeMap::from([(Resource::Processes, (Limit::UNLIMITED, Limit::UNLIMITED))]);
        assert!(ensure_rlimits_hold(&unlimited, 0).is_ok());
        let files = BTreeMap::from([(Resource::OpenFiles, (Limit::of(64), Limit::of(64)))]);
        assert!(ensure_rlimits_hold(&files, 0).is_ok());
    }
}
