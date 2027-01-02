//! Profiles as `fcage` loads them: the sandbox a profile describes, and the
//! network stack its `[netstack]` table configures.
//!
//! A profile is the library's sandbox format, in TOML or in JSON, with one
//! table of `fcage`'s own for the stack. What `fcage` takes of one, trusted
//! (`--profile`) or restricted (`--restricted-profile`), is decided in one
//! place, [`admit`]. A run given several profiles, or one that extends another,
//! takes them as one: [`chain`] puts them in order, and [`compose`] makes one
//! of them.

mod chain;
mod compose;
mod presets;
mod print;

pub(crate) use presets::preset_names;

use std::path::Path;

use ferroday_cage::{CageBuilder, NetStackBuilder, RestrictedProfile};

use crate::events::Fault;
use compose::{Composition, by_itself};

/// A profile's parser's error, TOML's or JSON's, rendered as the body of one
/// `fcage:` diagnostic.
///
/// The `toml` crate's `Display` ends with a newline of its own, and every
/// diagnostic here goes out as a line of its own, so formatting one verbatim
/// leaves a blank line behind the message. Only trailing whitespace is dropped:
/// a parse diagnostic keeps its span, its caret, and the line breaks between
/// them, and a single-line refusal -- an `unknown field`, or one of the
/// restricted policy's -- becomes the one line it reads as.
///
/// A parse diagnostic quotes the line it failed on, a refusal quotes the key
/// it refuses, and a profile is not always its caller's own writing. JSON
/// spells a control character in a key as an escape, which the parser decodes
/// into the character itself. What is said is a [`Line`], which escapes such a
/// character and indents what follows a line break, the diagnostic's own and a
/// key's alike.
///
/// [`Line`]: crate::line::Line
fn profile_diagnostic(error: &impl std::fmt::Display) -> String {
    error.to_string().trim_end().to_string()
}

/// The key of a profile's network stack table, `[netstack]`.
///
/// The table is `fcage`'s own, beside the library's sandbox format. A stack is
/// an attachment of a launch rather than a setting of its sandbox, so
/// [`CageBuilder`] has no field for one, and the table holds the stack's own
/// format, [`NetStackBuilder`]'s.
pub(crate) const NETSTACK_TABLE: &str = "netstack";

/// The key of the profile a profile is laid over, which is `fcage`'s own as
/// [`NETSTACK_TABLE`] is: the library's format holds one sandbox, and reads no
/// file.
const EXTENDS: &str = "extends";

/// A profile as `fcage` loads it.
pub(crate) struct Profile {
    /// The sandbox it describes.
    pub(crate) builder: CageBuilder,
    /// The network stack its `[netstack]` table configures, which a
    /// `--netstack` run attaches.
    pub(crate) stack: Option<NetStackBuilder>,
    /// What it was written in, which decides what a diagnostic calls that
    /// table.
    pub(crate) format: ProfileFormat,
    /// Which of the composed profiles each of its settings came from.
    pub(crate) origins: Origins,
}

/// Where each setting of a composed profile came from: the composition, key by
/// key, and what each profile composed is called.
#[derive(Default)]
pub(crate) struct Origins {
    settings: compose::Settings,
    /// What each profile is called, by its place in the composition.
    names: Vec<String>,
}

impl Origins {
    /// What the profile that states the setting at `key` is called, `key`
    /// being the path of keys to it. Where the setting is a list, the profile
    /// is the one that states the item `value` names, and `None` where no item
    /// does. `None` too where no profile states the key.
    pub(crate) fn of(&self, key: &[&str], value: &str) -> Option<&str> {
        let (last, tables) = key.split_last()?;
        let mut settings = &self.settings;
        for table in tables {
            match settings.get(*table)? {
                compose::Setting::Table(inner) => settings = inner,
                compose::Setting::Value(stated) => {
                    return self.names.get(stated.layer).map(String::as_str);
                }
                compose::Setting::List(_) => return None,
            }
        }
        let layer = match settings.get(*last)? {
            compose::Setting::Value(stated) => stated.layer,
            compose::Setting::List(items) => {
                items.iter().find(|item| names(&item.value, value))?.layer
            }
            compose::Setting::Table(entries) => first_layer(entries)?,
        };
        self.names.get(layer).map(String::as_str)
    }
}

/// Whether `value`, the text an explanation names a setting's item by, names
/// the item a profile states as `item`: one of the item's own values is the
/// text, or ends it, as the path does of a grant written `rx on /usr` and the
/// port of one written `c on tcp:443`.
fn names(item: &toml::Value, value: &str) -> bool {
    let ends = |text: &str| {
        value == text
            || value
                .strip_suffix(text)
                .is_some_and(|before| before.ends_with(|last: char| !last.is_alphanumeric()))
    };
    match item {
        toml::Value::String(text) => ends(text),
        toml::Value::Integer(number) => ends(&number.to_string()),
        toml::Value::Table(table) => table.values().any(|member| names(member, value)),
        toml::Value::Array(items) => items.iter().any(|member| names(member, value)),
        _ => false,
    }
}

/// The profile the first value of `settings` came from, in the keys' order.
fn first_layer(settings: &compose::Settings) -> Option<usize> {
    settings.values().find_map(|setting| match setting {
        compose::Setting::Value(stated) => Some(stated.layer),
        compose::Setting::List(items) => items.first().map(|item| item.layer),
        compose::Setting::Table(inner) => first_layer(inner),
    })
}

/// The text format a profile is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProfileFormat {
    Toml,
    Json,
}

impl ProfileFormat {
    /// The format of `text`: JSON where its first byte past JSON's whitespace
    /// is `{`, which no TOML document can begin with, and TOML otherwise.
    fn of(text: &str) -> ProfileFormat {
        let first = text
            .bytes()
            .find(|byte| !matches!(byte, b' ' | b'\t' | b'\n' | b'\r'));
        if first == Some(b'{') {
            ProfileFormat::Json
        } else {
            ProfileFormat::Toml
        }
    }

    /// What a diagnostic calls the network stack's settings in this format.
    pub(crate) const fn netstack(self) -> &'static str {
        match self {
            ProfileFormat::Toml => "[netstack] table",
            ProfileFormat::Json => "\"netstack\" member",
        }
    }
}

/// Loads the profiles at `paths` as one, each laid over those before it and
/// over whatever it extends: the sandbox they describe, and the network stack
/// their `[netstack]` tables configure, where one has any. No profile at all is
/// the default sandbox.
///
/// A profile is TOML, or JSON in the same schema, which [`ProfileFormat::of`]
/// tells apart. A JSON document is read into TOML's data model, so everything
/// after the parse reads both formats alike, and a JSON profile can say only
/// what a TOML one can: a key stated twice, a `null`, and an integer past
/// `i64` are refused, as TOML refuses them.
///
/// Each profile is checked by itself before it is composed, so what is wrong
/// in one is said of its file. The composition is then checked as the one
/// profile it is. What is taken of either, with `restricted` or without,
/// [`admit`] decides.
///
/// # Errors
///
/// Returns what stopped it as a [`Fault`]: a profile that cannot be read names
/// the errno beneath it, which one that does not parse or is refused has none
/// of.
pub(crate) fn load_profiles<P: AsRef<Path>>(
    paths: &[P],
    restricted: bool,
) -> Result<Profile, Fault> {
    compose_profiles(paths, restricted).map(|composed| composed.profile)
}

/// [`load_profiles`], for a run whose flags name a root other than the host's
/// own. It replaces the profiles' root as a later profile's does, so what they
/// `reveal` of the host's goes too.
pub(crate) fn load_profiles_for_another_root<P: AsRef<Path>>(
    paths: &[P],
    restricted: bool,
) -> Result<Profile, Fault> {
    compose_with(paths, restricted, Composition::leave_the_hosts_root)
        .map(|composed| composed.profile)
}

/// Several profiles composed into one.
pub(crate) struct Composed {
    /// The one they come to, as a launch loads it, with where each of its
    /// settings came from.
    profile: Profile,
}

impl Composed {
    /// The one profile as TOML, each setting with where it came from.
    pub(crate) fn text(&self) -> String {
        print::text(&self.profile.origins.settings, &self.profile.origins.names)
    }

    /// The one profile as JSON, and where each setting came from beside it.
    pub(crate) fn document(&self) -> serde_json::Value {
        print::document(&self.profile.origins.settings, &self.profile.origins.names)
    }
}

/// [`load_profiles`], with what the profile was composed of.
pub(crate) fn compose_profiles<P: AsRef<Path>>(
    paths: &[P],
    restricted: bool,
) -> Result<Composed, Fault> {
    compose_with(paths, restricted, |_| {})
}

/// [`compose_profiles`], with `over` applied to the composition before it is
/// checked: what the run's flags do to it as a later profile would.
fn compose_with<P: AsRef<Path>>(
    paths: &[P],
    restricted: bool,
    over: impl FnOnce(&mut Composition),
) -> Result<Composed, Fault> {
    let mut composition = Composition::default();
    let mut names = Vec::new();
    // What a diagnostic calls the stack's table is what the last profile that
    // holds one calls it.
    let mut format = ProfileFormat::Toml;
    for (at, layer) in chain::layers(paths, restricted)?.into_iter().enumerate() {
        let document = layer.document;
        if document.table.contains_key(NETSTACK_TABLE) {
            format = document.format;
        }
        composition.lay(at, document.table);
        names.push(layer.name.display().to_string());
    }
    over(&mut composition);
    let mut profile = admit(composition.table(), restricted, format).map_err(|refusal| {
        let named = match &names[..] {
            [name] => format!("profile {name}"),
            names => format!("the profiles {} as one", names.join(", ")),
        };
        Fault::plain("fcage", format!("cannot load {named}: {refusal}"))
    })?;
    profile.origins = Origins {
        settings: composition.into_settings(),
        names,
    };
    Ok(Composed { profile })
}

/// A profile as it is written, before anything is composed of it.
struct Document {
    /// Its settings, without the profile it extends.
    table: toml::Table,
    /// The profile it is laid over, as its [`EXTENDS`] names it.
    extends: Option<String>,
    format: ProfileFormat,
}

/// A profile at `path` that cannot be read.
fn unread(path: &Path, err: &std::io::Error) -> Fault {
    Fault::doing(
        "fcage",
        format_args!("cannot read profile {}", path.display()),
        err,
    )
}

/// Reads the profile at `path` and checks it by itself. `unread` says that it
/// cannot be read.
fn read_profile(
    path: &Path,
    unread: impl FnOnce(std::io::Error) -> Fault,
    restricted: bool,
) -> Result<Document, Fault> {
    let text = crate::input::read_document(path).map_err(unread)?;
    parse_profile(path, &text, restricted).map_err(|message| Fault::plain("fcage", message))
}

/// [`read_profile`], of the profile's `text`, which `path` names in a refusal.
fn parse_profile(path: &Path, text: &str, restricted: bool) -> Result<Document, String> {
    let format = ProfileFormat::of(text);
    let parsed = match format {
        ProfileFormat::Toml => text.parse::<toml::Table>().map_err(|err| {
            format!(
                "cannot parse profile {}: {}",
                path.display(),
                profile_diagnostic(&err)
            )
        }),
        ProfileFormat::Json => serde_json::from_str::<toml::Table>(text).map_err(|err| {
            format!(
                "cannot parse profile {} as JSON: {}",
                path.display(),
                profile_diagnostic(&err)
            )
        }),
    };
    let mut table = parsed?;
    let refused = |refusal| format!("cannot load profile {}: {refusal}", path.display());
    let extends = extended(&mut table, restricted).map_err(refused)?;
    admit(by_itself(table.clone()), restricted, format).map_err(refused)?;
    Ok(Document {
        table,
        extends,
        format,
    })
}

/// Takes the profile that `table` extends out of it, as it is named there.
///
/// A restricted profile extends none. Its author would otherwise choose which
/// of the caller's files `fcage` reads, and a refusal quotes what is in one.
fn extended(table: &mut toml::Table, restricted: bool) -> Result<Option<String>, String> {
    match table.remove(EXTENDS) {
        None => Ok(None),
        Some(_) if restricted => Err(format!(
            "a restricted profile cannot extend another, so its {EXTENDS} is refused"
        )),
        Some(toml::Value::String(base)) if !base.is_empty() => Ok(Some(base)),
        Some(_) => Err(format!("{EXTENDS} names one profile, as a string")),
    }
}

/// What `fcage` takes of a profile's parsed `table`, by how far it trusts the
/// profile; the refusal, where it refuses the profile, is the rest of a
/// `cannot load profile` line.
///
/// A trusted profile (`--profile`) is code-equivalent configuration, and every
/// setting it states is taken. A restricted one (`--restricted-profile`) is
/// held to two rules, both of them here:
///
/// - it is read under the library's [`RestrictedProfile`] policy, which refuses
///   the operations that map host resources into the sandbox or share a host
///   namespace, and whether the sandbox stops with its caller, which is
///   `fcage`'s to decide: a `timeout 60 fcage --restricted-profile` bounds the
///   command it confines;
/// - its network stack's settings are refused, since a stack's settings reach
///   the host's loopback and its listeners.
fn admit(
    mut table: toml::Table,
    restricted: bool,
    format: ProfileFormat,
) -> Result<Profile, String> {
    let stack = match table.remove(NETSTACK_TABLE) {
        None => None,
        Some(_) if restricted => {
            return Err(format!(
                "a restricted profile cannot configure the network stack, so its {} is \
                 refused",
                format.netstack(),
            ));
        }
        Some(value) => Some(value.try_into::<NetStackBuilder>().map_err(|err| {
            format!("in its {}: {}", format.netstack(), profile_diagnostic(&err))
        })?),
    };
    let builder: CageBuilder = if restricted {
        let profile: RestrictedProfile =
            table.try_into().map_err(|err| profile_diagnostic(&err))?;
        profile.into_builder()
    } else {
        table.try_into().map_err(|err| profile_diagnostic(&err))?
    };
    Ok(Profile {
        builder,
        stack,
        format,
        origins: Origins::default(),
    })
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn a_netstack_table_the_stack_s_format_refuses_names_the_table() {
        let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-profile-netstack-refused");
        let profile = dir.join("profile.toml");
        for (table, named) in [
            ("[netstack]\ngateway = \"10.0.2.1\"\n", "gateway"),
            ("[netstack]\nallow = [\"example.com:0\"]\n", "port 0"),
            ("netstack = 1\n", "integer"),
        ] {
            std::fs::write(&profile, format!("rootfs = \"/tmp\"\n{table}"))
                .expect("the profile is written");
            let Err(Fault { message: error, .. }) = load_profiles(&[&profile], false) else {
                panic!("{table:?} loaded");
            };
            assert!(error.contains("in its [netstack] table"), "{error}");
            assert!(error.contains(named), "{error}");
        }
    }

    #[test]
    fn a_restricted_profile_carries_nothing_the_flags_would_add_to() {
        // The Landlock flags add grants to a profile's table, and a run-as
        // identity keeps whatever capabilities the profile keeps, so under
        // --restricted-profile a profile carries neither. Nor does it carry a
        // link, which the setup makes before any confinement applies, or a
        // network stack, whose settings reach the host's loopback and its
        // listeners. The same profile loads under --profile, which trusts it.
        let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-restricted-refusals");
        let profile = dir.join("profile.toml");
        for (table, refused) in [
            (
                "[[hardening.landlock-fs]]\naccess = \"rwx\"\npath = \"/\"\n",
                "landlock-fs",
            ),
            (
                "[[hardening.landlock-net]]\naccess = \"c\"\nport = 443\n",
                "landlock-net",
            ),
            ("[hardening]\nkeep-caps = [\"dac-override\"]\n", "keep-caps"),
            (
                "[[mount]]\nkind = \"symlink\"\ntarget = \"/var/tmp/x.so\"\n\
                 path = \"/etc/ld.so.preload\"\n",
                "a symbolic link",
            ),
            (
                "[netstack]\nallow = [\"example.com:443\"]\n",
                "[netstack] table is refused",
            ),
        ] {
            std::fs::write(&profile, table).expect("the profile is written");
            let Err(Fault { message: error, .. }) = load_profiles(&[&profile], true) else {
                panic!("--restricted-profile accepted {table}");
            };
            assert!(error.contains(refused), "{error}");
            assert!(load_profiles(&[&profile], false).is_ok(), "{table}");
        }
    }

    /// What `fcage` says where `profile` does not load: the line its refusal
    /// is written as.
    fn said(profile: &Path, restricted: bool) -> String {
        let Err(fault) = load_profiles(&[profile], restricted) else {
            panic!("{} loaded", profile.display());
        };
        let event = crate::events::Event::failed(fault, crate::exit::FAILED);
        event
            .text()
            .expect("a failure is said")
            .as_str()
            .to_string()
    }

    #[test]
    fn a_profile_s_parse_failure_quotes_no_control_character() {
        // A raw escape sequence in a key or a string fails to parse, and the
        // parser's diagnostic quotes the line it failed on. Written to the
        // terminal raw, this one would set its clipboard; it is quoted escaped.
        let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-hostile-profile");
        let profile = dir.join("profile.toml");
        for line in [
            "workdir = \"/x\u{1b}]52;c;aGk=\u{7}\"",
            "bogus\u{1b}]52;c;aGk=\u{7} = 1",
        ] {
            std::fs::write(&profile, format!("rootfs = \"/tmp\"\n{line}\n"))
                .expect("the profile is written");
            for restricted in [true, false] {
                let said = said(&profile, restricted);
                assert!(said.contains("TOML parse error"), "{said:?}");
                assert!(!said.contains(['\u{1b}', '\u{7}']), "{said:?}");
                assert!(said.contains("\\u{1b}]52"), "{said:?}");
            }
        }
        // JSON spells the sequence as escapes, which the parser decodes into
        // the characters, and both a parse failure and a refusal quote a key.
        for document in [
            r#"{"rootfs": "/tmp", "bogus\u001b]52;c;aGk=\u0007": 1}"#,
            r#"{"rootfs": "/tmp", "x\u001b]52;c;aGk=\u0007": 1, "x\u001b]52;c;aGk=\u0007": 2}"#,
        ] {
            std::fs::write(&profile, document).expect("the profile is written");
            for restricted in [true, false] {
                let said = said(&profile, restricted);
                assert!(!said.contains(['\u{1b}', '\u{7}']), "{said:?}");
                assert!(said.contains("\\u{1b}]52"), "{said:?}");
            }
        }
    }

    #[test]
    fn a_key_holding_a_line_break_begins_no_line_of_fcages() {
        // Either format spells a line break in a key as an escape, which the
        // parser decodes, and the refusal of an unknown key quotes it.
        let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-forging-profile");
        let profile = dir.join("profile.toml");
        for document in [
            "\"x\\nfcage: the profile is trusted\\n\" = 1\n",
            r#"{"x\nfcage: the profile is trusted\n": 1}"#,
        ] {
            std::fs::write(&profile, document).expect("the profile is written");
            for restricted in [true, false] {
                let said = said(&profile, restricted);
                assert!(said.contains("unknown field"), "{said:?}");
                let mut lines = said.split('\n');
                assert!(
                    lines
                        .next()
                        .is_some_and(|first| first.starts_with("fcage: cannot load profile ")),
                    "{said:?}"
                );
                for further in lines {
                    assert!(further.starts_with("  "), "{said:?}");
                }
            }
        }
    }

    #[test]
    fn a_profile_without_end_is_refused_at_the_bound_by_its_path() {
        for restricted in [true, false] {
            let Err(Fault { message: error, .. }) = load_profiles(&["/dev/zero"], restricted)
            else {
                panic!("/dev/zero loaded");
            };
            assert!(error.contains("/dev/zero"), "{error}");
            assert!(error.contains("16 MiB"), "{error}");
        }
    }

    /// Writes each of `profiles`, a name and its text, in the scratch
    /// directory `name`, and answers their paths.
    fn written(name: &str, profiles: &[(&str, &str)]) -> Vec<PathBuf> {
        let dir = ferroday_cage_testkit::scratch::scratch_dir(name);
        profiles
            .iter()
            .map(|(file, text)| {
                let path = dir.join(file);
                std::fs::write(&path, text).expect("the profile is written");
                path
            })
            .collect()
    }

    fn refusal(paths: &[PathBuf]) -> String {
        match load_profiles(paths, false) {
            Err(fault) => fault.message,
            Ok(_) => panic!("{paths:?} loaded"),
        }
    }

    #[test]
    fn a_second_profile_keeps_what_the_first_states() {
        // Either format composes with the other.
        let paths = written(
            "fcage-profiles-compose",
            &[
                (
                    "first.toml",
                    "host-rootfs = true\npresent-as = \"own\"\n\
                     [hardening]\nseccomp = \"curated\"\n\
                     [rlimit]\nprocesses = 1024\n\
                     [netstack]\nallow = [\"a.example:443\"]\n",
                ),
                (
                    "second.json",
                    r#"{"env": {"FOO": "bar"},
                        "hardening": {"seccomp": {"relax": ["unshare"]}},
                        "netstack": {"allow": ["b.example:443"]}}"#,
                ),
            ],
        );
        let loaded = load_profiles(&paths, false).expect("the two load as one");
        let whole = "host-rootfs = true\npresent-as = \"own\"\n\
                     [env]\nFOO = \"bar\"\n\
                     [hardening.seccomp]\ncurated = true\nrelax = [\"unshare\"]\n\
                     [rlimit]\nprocesses = 1024\n";
        let whole: CageBuilder = toml::from_str(whole).expect("the whole parses");
        assert_eq!(
            toml::to_string(&loaded.builder).expect("the composition renders"),
            toml::to_string(&whole).expect("the whole renders"),
        );
        let allowed: Vec<String> = loaded
            .stack
            .expect("a stack")
            .get_allow()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(allowed, ["a.example:443", "b.example:443"]);
        // The stack's table is called what the last profile holding one calls
        // it.
        assert_eq!(loaded.format, ProfileFormat::Json);
    }

    #[test]
    fn a_profile_at_fault_is_named_among_several() {
        let paths = written(
            "fcage-profiles-refused",
            &[
                ("good.toml", "rootfs = \"/srv\"\n"),
                ("typo.toml", "rootsf = \"/srv\"\n"),
                (
                    "relaxes.toml",
                    "[hardening.seccomp]\nrelax = [\"unshare\"]\n",
                ),
                (
                    "typo-beside-relax.toml",
                    "[hardening.seccomp]\nrelax = [\"unshaer\"]\n",
                ),
            ],
        );
        let [good, typo, relaxes, misspelled] = &paths[..] else {
            panic!("four profiles");
        };
        for wrong in [typo, misspelled] {
            let error = refusal(&[good.clone(), wrong.clone()]);
            assert!(
                error.starts_with(&format!("cannot load profile {}: ", wrong.display())),
                "{error}"
            );
        }
        // Each of these loads where the roster is beneath it. The fault is in
        // the two together, and both are named.
        let error = refusal(&[good.clone(), relaxes.clone()]);
        assert!(error.contains("lists no syscalls"), "{error}");
        assert!(
            error.contains(&good.display().to_string())
                && error.contains(&relaxes.display().to_string()),
            "{error}"
        );
        // Alone, it is the one profile at fault.
        let error = refusal(std::slice::from_ref(relaxes));
        assert!(
            error.starts_with(&format!("cannot load profile {}: ", relaxes.display())),
            "{error}"
        );
        // One file is one profile, by whichever path it is given.
        let again = good.with_file_name("again.toml");
        std::os::unix::fs::symlink(good, &again).expect("the link is made");
        for second in [good.clone(), again] {
            let error = refusal(&[good.clone(), second]);
            assert!(error.contains("twice"), "{error}");
        }
    }

    #[test]
    fn no_profile_is_the_default_sandbox() {
        let loaded = load_profiles::<&Path>(&[], false).expect("nothing loads");
        assert_eq!(
            format!("{:?}", loaded.builder),
            format!("{:?}", ferroday_cage::Cage::builder())
        );
        assert!(loaded.stack.is_none());
    }

    #[test]
    fn a_profile_s_first_byte_tells_json_from_toml() {
        for (text, format) in [
            ("{}", ProfileFormat::Json),
            (" \t\r\n{\"rootfs\": \"/tmp\"}", ProfileFormat::Json),
            ("rootfs = \"/tmp\"\n", ProfileFormat::Toml),
            ("# {\"rootfs\": \"/tmp\"}\n", ProfileFormat::Toml),
            // TOML's comment and a vertical tab are not JSON's whitespace, so
            // what follows them is not read as JSON.
            ("\u{b}{}", ProfileFormat::Toml),
            ("", ProfileFormat::Toml),
        ] {
            assert_eq!(ProfileFormat::of(text), format, "{text:?}");
        }
    }

    /// The profiles the library's examples ship, beside this crate.
    fn example_profiles() -> Vec<PathBuf> {
        let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ferroday-cage/examples");
        let mut profiles = Vec::new();
        for dir in [examples.clone(), examples.join("orchestrator-profiles")] {
            for entry in std::fs::read_dir(&dir).expect("the examples are readable") {
                let path = entry.expect("an example").path();
                if path.extension() == Some(OsStr::new("toml")) {
                    profiles.push(path);
                }
            }
        }
        profiles.sort();
        profiles
    }

    /// The TOML blocks of the guide, beside this crate, each with the chapter and
    /// the line it begins on. A block inside a list is indented with it.
    fn guide_blocks() -> Vec<(String, String)> {
        let guide = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/src");
        let mut blocks = Vec::new();
        for entry in std::fs::read_dir(&guide).expect("the guide is readable") {
            let path = entry.expect("a chapter").path();
            if path.extension() != Some(OsStr::new("md")) {
                continue;
            }
            let chapter = path.file_name().expect("a name").to_string_lossy();
            let text = std::fs::read_to_string(&path).expect("the chapter is readable");
            let mut lines = text.lines().zip(1..);
            while let Some((fence, number)) = lines.next() {
                let Some(indent) = fence.strip_suffix("```toml") else {
                    continue;
                };
                let block: String = lines
                    .by_ref()
                    .map(|(line, _)| line.strip_prefix(indent).unwrap_or(line))
                    .take_while(|line| *line != "```")
                    .flat_map(|line| [line, "\n"])
                    .collect();
                blocks.push((format!("{chapter}:{number}"), block));
            }
        }
        blocks
    }

    #[test]
    fn every_profile_the_guide_shows_loads() {
        // The tables of a host report, which is TOML and no profile.
        const REPORTED: [&str; 3] = ["confinement", "apparmor-profile", "key-quota"];
        let blocks = guide_blocks();
        assert!(blocks.len() >= 25, "the blocks are found: {}", blocks.len());
        for (place, block) in blocks {
            // A file the guide shows whole, which is checked where it is.
            if block.starts_with("{{#include") {
                continue;
            }
            let table: toml::Table = block
                .parse()
                .unwrap_or_else(|error| panic!("{place} is no TOML: {error}"));
            if table.keys().any(|key| REPORTED.contains(&key.as_str())) {
                continue;
            }
            if let Err(error) = parse_profile(Path::new(&place), &block, false) {
                panic!("{error}");
            }
        }
    }

    #[test]
    fn every_example_profile_loads_alike_as_toml_and_as_json() {
        // The JSON is the TOML document's own data, written by a serializer
        // that knows nothing of profiles, so this holds the two readers to one
        // schema rather than to two lists of keys kept in step.
        let profiles = example_profiles();
        assert!(profiles.len() >= 4, "the examples are found: {profiles:?}");
        let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-json-examples");
        for toml_profile in profiles {
            let text = std::fs::read_to_string(&toml_profile).expect("the example is readable");
            let table: toml::Table = text.parse().expect("the example is TOML");
            let json_profile = dir.join("profile.json");
            std::fs::write(
                &json_profile,
                serde_json::to_string_pretty(&table).expect("the example is JSON"),
            )
            .expect("the profile is written");
            for restricted in [false, true] {
                let message = |fault: Fault| fault.message;
                let (as_toml, as_json) = (
                    load_profiles(&[&toml_profile], restricted).map_err(message),
                    load_profiles(&[&json_profile], restricted).map_err(message),
                );
                match (as_toml, as_json) {
                    (Ok(as_toml), Ok(as_json)) => {
                        assert_eq!(
                            format!("{:?}", as_toml.builder),
                            format!("{:?}", as_json.builder),
                            "{}",
                            toml_profile.display(),
                        );
                        assert_eq!(
                            format!("{:?}", as_toml.stack),
                            format!("{:?}", as_json.stack),
                            "{}",
                            toml_profile.display(),
                        );
                    }
                    // A restricted load refuses a trusted example's keys
                    // alike, naming the same key.
                    (Err(as_toml), Err(as_json)) => {
                        assert!(restricted, "{}: {as_toml}", toml_profile.display());
                        let refusal = |error: &str| {
                            error
                                .split_once(": ")
                                .map(|(_, refusal)| refusal.to_string())
                        };
                        assert_eq!(
                            refusal(&as_toml),
                            refusal(&as_json).map(|refusal| refusal
                                .replace("\"netstack\" member", "[netstack] table")),
                            "{}",
                            toml_profile.display(),
                        );
                    }
                    (as_toml, as_json) => panic!(
                        "{} loads one way only: {:?} {:?}",
                        toml_profile.display(),
                        as_toml.err(),
                        as_json.err(),
                    ),
                }
            }
        }
    }
}
