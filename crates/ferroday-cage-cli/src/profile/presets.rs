//! The profiles `fcage` holds itself, which `--profile` and `extends` name with
//! a leading colon. An installed `fcage` has no example beside it to extend, so
//! the sandbox the shipped profiles share is one of these.

use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

/// A profile built into `fcage`.
#[derive(Debug)]
pub(super) struct Preset {
    /// Its name, with the colon that tells it from a path.
    pub(super) name: &'static str,
    /// The profile, as TOML.
    pub(super) text: &'static str,
}

/// Every preset, in the order `--profile`'s help and an error list them.
const PRESETS: &[Preset] = &[
    Preset {
        name: ":confined",
        text: include_str!("presets/confined.toml"),
    },
    Preset {
        name: ":registries",
        text: include_str!("presets/registries.toml"),
    },
];

/// The presets' names, which `--profile`'s entry in the help lists.
pub(crate) fn preset_names() -> Vec<&'static str> {
    PRESETS.iter().map(|preset| preset.name).collect()
}

/// Whether `path` is a preset's name rather than a file's. A file whose name
/// begins with a colon is named by a path that does not, `./:name`.
pub(super) fn is_a_name(path: &Path) -> bool {
    path.as_os_str().as_bytes().starts_with(b":")
}

/// The preset `path` names, or `None` where it names a file.
///
/// # Errors
///
/// Returns the refusal of a name that no preset has.
pub(super) fn named(path: &Path) -> Result<Option<&'static Preset>, String> {
    if !is_a_name(path) {
        return Ok(None);
    }
    match PRESETS.iter().find(|preset| Path::new(preset.name) == path) {
        Some(preset) => Ok(Some(preset)),
        None => Err(format!(
            "no preset is named {}: fcage has {}, and a file of that name is ./{}",
            path.display(),
            preset_names().join(", "),
            path.display()
        )),
    }
}
