//! Profiles as `fcage` loads them: the sandbox a profile describes, and the
//! network stack its `[netstack]` table configures.
//!
//! A profile is the library's sandbox format, in TOML or in JSON, with one
//! table of `fcage`'s own for the stack. What `fcage` takes of one, trusted
//! (`--profile`) or restricted (`--restricted-profile`), is decided in one
//! place, [`admit`].

use std::path::Path;

use ferroday_cage::{CageBuilder, NetStackBuilder, RestrictedProfile};

use crate::events::Fault;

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

/// Loads a profile: the sandbox it describes, and the network stack its
/// `[netstack]` table configures, where it has one.
///
/// A profile is TOML, or JSON in the same schema, which [`ProfileFormat::of`]
/// tells apart. A JSON document is read into TOML's data model, so everything
/// after the parse reads both formats alike, and a JSON profile can say only
/// what a TOML one can: a key stated twice, a `null`, and an integer past
/// `i64` are refused, as TOML refuses them.
///
/// What is taken of it, with `restricted` or without, [`admit`] decides.
///
/// # Errors
///
/// Returns what stopped it as a [`Fault`]: a profile that cannot be read names
/// the errno beneath it, which one that does not parse or is refused has none
/// of.
pub(crate) fn load_profile(path: &Path, restricted: bool) -> Result<Profile, Fault> {
    let text = crate::input::read_document(path).map_err(|err| {
        Fault::doing(
            "fcage",
            format_args!("cannot read profile {}", path.display()),
            &err,
        )
    })?;
    read_profile(path, &text, restricted).map_err(|message| Fault::plain("fcage", message))
}

/// [`load_profile`], of the profile's `text`, which `path` names in a refusal.
fn read_profile(path: &Path, text: &str, restricted: bool) -> Result<Profile, String> {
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
    admit(parsed?, restricted, format)
        .map_err(|refusal| format!("cannot load profile {}: {refusal}", path.display()))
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
            let Err(Fault { message: error, .. }) = load_profile(&profile, false) else {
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
            let Err(Fault { message: error, .. }) = load_profile(&profile, true) else {
                panic!("--restricted-profile accepted {table}");
            };
            assert!(error.contains(refused), "{error}");
            assert!(load_profile(&profile, false).is_ok(), "{table}");
        }
    }

    /// What `fcage` says where `profile` does not load: the line its refusal
    /// is written as.
    fn said(profile: &Path, restricted: bool) -> String {
        let Err(fault) = load_profile(profile, restricted) else {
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
            let Err(Fault { message: error, .. }) =
                load_profile(Path::new("/dev/zero"), restricted)
            else {
                panic!("/dev/zero loaded");
            };
            assert!(error.contains("/dev/zero"), "{error}");
            assert!(error.contains("16 MiB"), "{error}");
        }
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
                    load_profile(&toml_profile, restricted).map_err(message),
                    load_profile(&json_profile, restricted).map_err(message),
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
