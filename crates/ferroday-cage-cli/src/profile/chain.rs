//! The profiles a run is given, with every profile each extends, in the order
//! they compose: a base before whatever builds on it.
//!
//! A base several profiles share is taken once, where the first of them names
//! it. A second time it would lay its own settings back over those of the
//! profiles between the two, and its mounts over theirs.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use super::presets::{self, Preset};
use super::{Document, parse_profile, read_profile};
use crate::events::Fault;

/// The most profiles in a chain, each extending the next, the one the command
/// line names included.
const LONGEST: usize = 8;

/// One of the profiles a run is composed of.
pub(super) struct Layer {
    /// What it is called: the path of a file as it was named, or a preset's
    /// name.
    pub(super) name: PathBuf,
    pub(super) document: Document,
}

/// The profiles at `paths` and all they extend, in the order they compose.
///
/// # Errors
///
/// Returns the [`Fault`] of the first profile that cannot be read or is
/// refused, of a name no preset has, of a chain that comes back to itself or is
/// longer than [`LONGEST`], or of a path that names a profile already taken,
/// which would add nothing where it is given.
pub(super) fn layers<P: AsRef<Path>>(paths: &[P], restricted: bool) -> Result<Vec<Layer>, Fault> {
    let mut taking = Taking {
        restricted,
        taken: Vec::new(),
        layers: Vec::new(),
    };
    for path in paths {
        taking.take(path.as_ref(), &mut Vec::new())?;
    }
    Ok(taking.layers)
}

/// Which profile one is, however it is named.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Identity {
    /// A file's device and inode.
    File(u64, u64),
    Preset(&'static str),
}

/// The profiles taken so far.
struct Taking {
    restricted: bool,
    /// Each profile taken, with the one that extends it, or `None` where the
    /// command line names it.
    taken: Vec<(Identity, Option<PathBuf>)>,
    layers: Vec<Layer>,
}

impl Taking {
    /// Takes the profile `path` names, whatever it extends first. `chain` holds
    /// the profiles being taken, from the one the command line names to the
    /// one that extends this.
    fn take(&mut self, path: &Path, chain: &mut Vec<(Identity, PathBuf)>) -> Result<(), Fault> {
        let by = chain.last().map(|(_, path)| path.clone());
        let unread = |err: std::io::Error| match &by {
            None => super::unread(path, &err),
            Some(by) => Fault::doing(
                "fcage",
                format_args!(
                    "cannot read profile {}, which {} extends",
                    path.display(),
                    by.display()
                ),
                &err,
            ),
        };
        let refused = |why: String| Err(Fault::plain("fcage", why));
        let preset = match presets::named(path) {
            Ok(preset) => preset,
            Err(why) => {
                return refused(match &by {
                    None => format!("cannot load profile {}: {why}", path.display()),
                    Some(by) => format!("cannot load profile {}: {why}", by.display()),
                });
            }
        };
        let identity = match preset {
            Some(preset) => Identity::Preset(preset.name),
            None => {
                let file = std::fs::metadata(path).map_err(unread)?;
                Identity::File(file.dev(), file.ino())
            }
        };
        if chain.iter().any(|(open, _)| *open == identity) {
            return refused(format!(
                "a profile cannot extend itself: {}",
                spelled(chain, path)
            ));
        }
        if let Some((_, earlier)) = self.taken.iter().find(|(taken, _)| *taken == identity) {
            return match (&by, earlier) {
                (Some(_), _) => Ok(()),
                (None, None) => refused(format!("--profile is given {} twice", path.display())),
                (None, Some(earlier)) => refused(format!(
                    "--profile is given {}, which is already beneath {}, given before it",
                    path.display(),
                    earlier.display()
                )),
            };
        }
        if chain.len() == LONGEST {
            return refused(format!(
                "profiles extend one another more than {LONGEST} deep: {}",
                spelled(chain, path)
            ));
        }
        let document = match preset {
            Some(preset) => self.preset(preset)?,
            None => read_profile(path, unread, self.restricted)?,
        };
        chain.push((identity, path.to_path_buf()));
        if let Some(base) = &document.extends {
            let base = resolved(path, base).map_err(|why| {
                Fault::plain(
                    "fcage",
                    format!("cannot load profile {}: {why}", path.display()),
                )
            })?;
            self.take(&base, chain)?;
        }
        chain.pop();
        self.taken.push((identity, by));
        self.layers.push(Layer {
            name: path.to_path_buf(),
            document,
        });
        Ok(())
    }

    /// Reads `preset`, which a run that trusts its profiles alone can name.
    fn preset(&self, preset: &Preset) -> Result<Document, Fault> {
        let read = match self.restricted {
            false => parse_profile(Path::new(preset.name), preset.text, false),
            true => Err(format!(
                "--restricted-profile names a file; {} is a preset, which --profile loads",
                preset.name
            )),
        };
        read.map_err(|why| Fault::plain("fcage", why))
    }
}

/// `chain` and the profile it comes to at `path`, as an error spells them.
fn spelled(chain: &[(Identity, PathBuf)], path: &Path) -> String {
    let mut spelled = String::new();
    for (_, profile) in chain {
        spelled.push_str(&format!("{} extends ", profile.display()));
    }
    spelled + &path.display().to_string()
}

/// What the `extends` of the profile at `path` names, `named`, as a path the
/// command line could give: a preset as it is, and a relative path taken from
/// that profile's directory.
fn resolved(path: &Path, named: &str) -> Result<PathBuf, String> {
    let named = Path::new(named);
    if presets::is_a_name(named) {
        return Ok(named.to_path_buf());
    }
    if named.is_relative() && names_a_descriptor(path) {
        return Err(format!(
            "it is read from a descriptor, so it has no directory for {named:?}, which it extends, \
             to be relative to; an absolute path names it"
        ));
    }
    // Joining an absolute path answers that path.
    Ok(path.parent().unwrap_or(Path::new("")).join(named))
}

/// Whether `path` is one of those that open a descriptor `fcage` was started
/// with, whose directory says nothing of where the document came from.
fn names_a_descriptor(path: &Path) -> bool {
    path == Path::new("/dev/stdin")
        || ["/dev/fd", "/proc"]
            .iter()
            .any(|directory| path.starts_with(directory))
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd as _;

    use super::*;

    /// Writes each of `profiles`, a name and its text, in the scratch
    /// directory `name`, and answers the directory.
    fn written(name: &str, profiles: &[(&str, &str)]) -> PathBuf {
        let dir = ferroday_cage_testkit::scratch::scratch_dir(name);
        for (file, text) in profiles {
            let path = dir.join(file);
            std::fs::create_dir_all(path.parent().expect("a directory"))
                .expect("the directory is made");
            std::fs::write(&path, text).expect("the profile is written");
        }
        dir
    }

    /// The names of the files `given` in `dir` compose of, in order.
    fn order(dir: &Path, given: &[&str]) -> Vec<String> {
        let paths: Vec<PathBuf> = given.iter().map(|name| dir.join(name)).collect();
        layers(&paths, false)
            .unwrap_or_else(|fault| panic!("{given:?}: {}", fault.message))
            .iter()
            .map(|layer| {
                let name = layer.name.file_name().expect("a file");
                name.to_str().expect("a UTF-8 name").to_string()
            })
            .collect()
    }

    fn refusal(dir: &Path, given: &[&str]) -> String {
        let paths: Vec<PathBuf> = given.iter().map(|name| dir.join(name)).collect();
        match layers(&paths, false) {
            Err(fault) => fault.message,
            Ok(_) => panic!("{given:?} loaded"),
        }
    }

    #[test]
    fn a_base_comes_before_what_extends_it_and_is_taken_once() {
        let dir = written(
            "fcage-extends-order",
            &[
                ("base.toml", ""),
                // Relative to the file that names it, whichever directory
                // that is, and in either format.
                ("deeper/middle.json", r#"{"extends": "../base.toml"}"#),
                ("top.toml", "extends = \"deeper/middle.json\"\n"),
                ("other.toml", "extends = \"./base.toml\"\n"),
            ],
        );
        assert_eq!(
            order(&dir, &["top.toml"]),
            ["base.toml", "middle.json", "top.toml"]
        );
        // The base the two share stays where the first of them put it.
        assert_eq!(
            order(&dir, &["top.toml", "other.toml"]),
            ["base.toml", "middle.json", "top.toml", "other.toml"]
        );
        // A base given first is the base of what follows.
        assert_eq!(
            order(&dir, &["base.toml", "other.toml"]),
            ["base.toml", "other.toml"]
        );
        // Given after, it would add nothing, and says so.
        let error = refusal(&dir, &["other.toml", "base.toml"]);
        assert!(
            error.contains("already beneath") && error.contains("other.toml"),
            "{error}"
        );
    }

    #[test]
    fn a_chain_ends_where_it_closes_and_at_its_bound() {
        let dir = written(
            "fcage-extends-chain",
            &[
                ("itself.toml", "extends = \"itself.toml\"\n"),
                ("a.toml", "extends = \"b.toml\"\n"),
                ("b.toml", "extends = \"a.toml\"\n"),
            ],
        );
        for (given, chain) in [
            ("itself.toml", &["itself.toml", "itself.toml"][..]),
            ("a.toml", &["a.toml", "b.toml", "a.toml"]),
        ] {
            let error = refusal(&dir, &[given]);
            let chain: Vec<String> = chain
                .iter()
                .map(|name| dir.join(name).display().to_string())
                .collect();
            assert_eq!(
                error,
                format!(
                    "a profile cannot extend itself: {}",
                    chain.join(" extends ")
                )
            );
        }

        // A chain of LONGEST loads, and one more is refused.
        for at in 0..=LONGEST {
            let text = match at {
                0 => String::new(),
                at => format!("extends = \"{}.toml\"\n", at - 1),
            };
            std::fs::write(dir.join(format!("{at}.toml")), text).expect("the profile is written");
        }
        let longest = format!("{}.toml", LONGEST - 1);
        assert_eq!(order(&dir, &[&longest]).len(), LONGEST);
        let error = refusal(&dir, &[&format!("{LONGEST}.toml")]);
        assert!(error.contains("more than 8 deep"), "{error}");
    }

    #[test]
    fn an_extends_that_names_no_profile_is_refused() {
        let dir = written(
            "fcage-extends-refused",
            &[
                ("list.toml", "extends = [\"a.toml\"]\n"),
                ("empty.toml", "extends = \"\"\n"),
                ("missing.toml", "extends = \"nowhere.toml\"\n"),
                ("typo.toml", "rootsf = \"/srv\"\n"),
                ("child.toml", "extends = \"typo.toml\"\n"),
            ],
        );
        for (given, said) in [
            ("list.toml", "extends names one profile"),
            ("empty.toml", "extends names one profile"),
            ("missing.toml", "nowhere.toml, which "),
            // What is wrong in a base is said of the base.
            ("child.toml", "typo.toml: unknown field `rootsf`"),
        ] {
            let error = refusal(&dir, &[given]);
            assert!(error.contains(said), "{given}: {error}");
        }
    }

    #[test]
    fn a_name_with_a_leading_colon_is_a_preset() {
        let dir = written(
            "fcage-extends-preset",
            &[
                ("mine.toml", "extends = \":registries\"\n"),
                ("typo.toml", "extends = \":confind\"\n"),
                (":confined", "hostname = \"mine\"\n"),
                ("beside.toml", "extends = \"./:confined\"\n"),
            ],
        );
        assert_eq!(
            order(&dir, &["mine.toml"]),
            [":confined", ":registries", "mine.toml"]
        );
        // A file of a preset's name is told from it by its path.
        let layers_of = |given: &Path| layers(&[given], false).map(|layers| layers.len());
        assert!(matches!(layers_of(&dir.join("beside.toml")), Ok(2)));
        assert!(matches!(layers_of(&dir.join(":confined")), Ok(1)));
        assert!(matches!(layers_of(Path::new(":registries")), Ok(2)));

        let error = refusal(&dir, &["typo.toml"]);
        assert!(
            error.contains("typo.toml: no preset is named :confind")
                && error.contains(":confined, :registries"),
            "{error}"
        );
        // Named before a profile that extends it, a preset is laid once.
        let both = [PathBuf::from(":confined"), dir.join("mine.toml")];
        assert_eq!(layers(&both, false).map(|l| l.len()).ok(), Some(3));
        // A preset maps the host in, so nothing restricted names one.
        let Err(fault) = layers(&[":confined"], true) else {
            panic!("a preset loaded as a restricted profile");
        };
        assert!(fault.message.contains("is a preset"), "{}", fault.message);
    }

    #[test]
    fn a_restricted_profile_extends_nothing() {
        // Its author would choose which of the caller's files are read, and
        // what is wrong in one is quoted.
        let dir = written(
            "fcage-extends-restricted",
            &[
                ("base.toml", "hostname = \"box\"\n"),
                ("child.toml", "extends = \"base.toml\"\n"),
            ],
        );
        let child = [dir.join("child.toml")];
        assert!(layers(&child, false).is_ok());
        let Err(fault) = layers(&child, true) else {
            panic!("a restricted profile extended another");
        };
        assert!(
            fault.message.contains("cannot extend another"),
            "{}",
            fault.message
        );
    }

    #[test]
    fn a_profile_from_a_descriptor_extends_by_an_absolute_path() {
        let dir = written(
            "fcage-extends-descriptor",
            &[
                ("base.toml", ""),
                ("relative.toml", "extends = \"base.toml\"\n"),
            ],
        );
        let absolute = dir.join("absolute.toml");
        let base = dir.join("base.toml");
        std::fs::write(&absolute, format!("extends = {base:?}\n")).expect("the profile is written");
        for (name, loads) in [("relative.toml", false), ("absolute.toml", true)] {
            let file = std::fs::File::open(dir.join(name)).expect("the profile opens");
            for given in [
                format!("/dev/fd/{}", file.as_raw_fd()),
                format!("/proc/self/fd/{}", file.as_raw_fd()),
            ] {
                match layers(&[&given], false) {
                    Ok(layers) => assert!(loads && layers.len() == 2, "{given}: {name}"),
                    Err(fault) => assert!(
                        !loads && fault.message.contains("no directory"),
                        "{given}: {}",
                        fault.message
                    ),
                }
            }
        }
    }
}
