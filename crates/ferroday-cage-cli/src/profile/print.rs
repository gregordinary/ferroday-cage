//! A composition as `--print-profile` prints it: the one profile the composed
//! ones come to, with where each setting came from, as TOML or as JSON.
//!
//! The TOML is written here rather than by the `toml` crate, whose serializer
//! writes no comments. Each setting is on a line of its own, and its comment
//! ends the line. A string is written with every control character escaped, so
//! neither a value nor a path begins a line, ends a comment, or drives the
//! terminal it is printed to.

use std::fmt::Write as _;

use serde_json::json;
use toml::Value;

use super::compose::{Setting, Settings};
use crate::line::escaped;

/// `settings` as a TOML profile, each setting followed by a comment that names
/// the profile it came from, by its place in `names`.
pub(super) fn text(settings: &Settings, names: &[String]) -> String {
    let mut text = String::new();
    write_table(&mut text, "", settings, names);
    text
}

/// The document `--print-profile --json` prints: the profile that [`text`] is,
/// and beside it where each setting came from, in the same shape. A list's
/// entries each have their own there.
pub(super) fn document(settings: &Settings, names: &[String]) -> serde_json::Value {
    json!({
        "profile": super::compose::lower(settings),
        "origins": origins(settings, names),
    })
}

fn origins(settings: &Settings, names: &[String]) -> serde_json::Value {
    settings
        .iter()
        .map(|(key, setting)| {
            let origin = match setting {
                Setting::Value(stated) => json!(names[stated.layer]),
                Setting::List(entries) => {
                    entries.iter().map(|entry| &*names[entry.layer]).collect()
                }
                Setting::Table(settings) => origins(settings, names),
            };
            (key.clone(), origin)
        })
        .collect()
}

/// Writes the table at the dotted path `at`, its header written already.
///
/// What is on a line of its own goes first, since a line after another table's
/// header would be read into that table.
fn write_table(text: &mut String, at: &str, settings: &Settings, names: &[String]) {
    let from = |layer: usize| escaped(&names[layer]);
    // Writing to a `String` does not fail.
    for (key, setting) in settings {
        match setting {
            Setting::Value(stated) => {
                let _ = writeln!(
                    text,
                    "{} = {}  # {}",
                    spelled_key(key),
                    inline(&stated.value),
                    from(stated.layer)
                );
            }
            Setting::List(entries) if !holds_tables(setting) => {
                let _ = writeln!(text, "{} = [", spelled_key(key));
                for entry in entries {
                    let _ = writeln!(
                        text,
                        "    {},  # {}",
                        inline(&entry.value),
                        from(entry.layer)
                    );
                }
                text.push_str("]\n");
            }
            _ => {}
        }
    }
    for (key, setting) in settings {
        let path = match at {
            "" => spelled_key(key),
            at => format!("{at}.{}", spelled_key(key)),
        };
        match setting {
            Setting::Table(settings) => {
                let _ = writeln!(text, "\n[{path}]");
                write_table(text, &path, settings, names);
            }
            Setting::List(entries) if holds_tables(setting) => {
                for entry in entries {
                    let _ = writeln!(text, "\n[[{path}]]  # {}", from(entry.layer));
                    for (key, value) in entry.value.as_table().into_iter().flatten() {
                        let _ = writeln!(text, "{} = {}", spelled_key(key), inline(value));
                    }
                }
            }
            _ => {}
        }
    }
}

/// Whether `setting` is a list whose entries are written as tables under a
/// header each.
fn holds_tables(setting: &Setting) -> bool {
    matches!(setting, Setting::List(entries)
        if !entries.is_empty() && entries.iter().all(|entry| entry.value.is_table()))
}

/// `value` on one line.
fn inline(value: &Value) -> String {
    match value {
        Value::String(value) => quoted(value),
        Value::Array(values) => {
            let values: Vec<String> = values.iter().map(inline).collect();
            format!("[{}]", values.join(", "))
        }
        Value::Table(table) if table.is_empty() => "{}".to_string(),
        Value::Table(table) => {
            let entries: Vec<String> = table
                .iter()
                .map(|(key, value)| format!("{} = {}", spelled_key(key), inline(value)))
                .collect();
            format!("{{ {} }}", entries.join(", "))
        }
        Value::Integer(_) | Value::Float(_) | Value::Boolean(_) | Value::Datetime(_) => {
            value.to_string()
        }
    }
}

/// `key` as TOML spells it, bare where it can be.
fn spelled_key(key: &str) -> String {
    let bare = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
    if !key.is_empty() && key.bytes().all(bare) {
        key.to_string()
    } else {
        quoted(key)
    }
}

/// `text` as a TOML basic string.
fn quoted(text: &str) -> String {
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    for character in text.chars() {
        match character {
            '"' | '\\' => {
                quoted.push('\\');
                quoted.push(character);
            }
            character if character.is_control() => {
                let _ = write!(quoted, "\\u{:04X}", u32::from(character));
            }
            character => quoted.push(character),
        }
    }
    quoted.push('"');
    quoted
}

#[cfg(test)]
mod tests {
    use toml::Table;

    use super::*;
    use crate::profile::compose::Composition;

    /// `profiles` composed in order, each named for its place: `p0`, `p1`.
    fn composed(profiles: &[&str]) -> (Composition, Vec<String>) {
        let mut composition = Composition::default();
        for (layer, profile) in profiles.iter().enumerate() {
            let table = profile
                .parse()
                .unwrap_or_else(|err| panic!("{profile}: {err}"));
            composition.lay(layer, table);
        }
        let names = (0..profiles.len())
            .map(|layer| format!("p{layer}"))
            .collect();
        (composition, names)
    }

    #[test]
    fn each_setting_is_printed_with_the_profile_it_came_from() {
        let (composition, names) = composed(&[
            "host-rootfs = true\nnetwork = \"none\"\n\
             [env]\nHOME = \"/tmp\"\n\
             [[mount]]\nkind = \"hide\"\ntarget = \"/a\"\n\
             [hardening]\nseccomp = \"curated\"\n\
             [netstack]\nallow = [\"a.example:443\"]\n",
            "network = \"isolated\"\n\
             [env]\nFOO = \"bar\"\n\
             [[mount]]\nkind = \"hide\"\ntarget = \"/b\"\n\
             [hardening.seccomp]\nerrno = { clone3 = \"ENOSYS\" }\n\
             [netstack]\nallow = [\"b.example:443\"]\n",
        ]);
        assert_eq!(
            text(composition.settings(), &names),
            r#"host-rootfs = true  # p0
network = "isolated"  # p1

[env]
FOO = "bar"  # p1
HOME = "/tmp"  # p0

[hardening]

[hardening.seccomp]
curated = true  # p0

[hardening.seccomp.errno]
clone3 = "ENOSYS"  # p1

[[mount]]  # p0
kind = "hide"
target = "/a"

[[mount]]  # p1
kind = "hide"
target = "/b"

[netstack]
allow = [
    "a.example:443",  # p0
    "b.example:443",  # p1
]
"#
        );
        assert_eq!(
            document(composition.settings(), &names)["origins"],
            json!({
                "host-rootfs": "p0",
                "network": "p1",
                "env": {"FOO": "p1", "HOME": "p0"},
                "hardening": {"seccomp": {"curated": "p0", "errno": {"clone3": "p1"}}},
                "mount": ["p0", "p1"],
                "netstack": {"allow": ["p0", "p1"]},
            })
        );
    }

    #[test]
    fn what_is_printed_reads_back_as_the_composition() {
        let hostile = "[env]\n\"a.b\" = \"quote \\\" and \\\\ and '\"\n\"\" = \"\"\n\
                       \"x\\n[hardening]\" = \"\\u001b]52;c;aGk=\\u0007\\u009b\\u007f\\n# line\"\n\
                       \"na\\u00efve\" = \"\\u03c0\\t\"\n";
        let every_shape = "identity-map = { uid = [{ inside = 0, outside = 1, count = 1 }] }\n\
                           nameservers = []\nreveal = []\ntmp-size = 9223372036854775807\n\
                           [run-as]\nuid = 250\ngid = 250\ngroups = [1, 2]\n\
                           [cgroup]\ncpu-max = { quota = 1, period = 2 }\n\
                           [hardening.seccomp]\nallow = [\"read\"]\n\
                           [[hardening.seccomp.allow-rule]]\nsyscall = \"ioctl\"\n\
                           arg = [{ index = 1, len = \"dword\", op = \"eq\", value = 21523 }]\n\
                           [netstack]\nhost-loopback-ports = [80]\n\
                           [[netstack.publish]]\nhost = \"127.0.0.1:0\"\nguest-port = 80\n";
        for profiles in [&[hostile][..], &[every_shape], &[every_shape, hostile]] {
            let (composition, _) = composed(profiles);
            // A path is a name of the caller's or of a profile's, and may hold
            // whatever a file name does.
            let names = vec!["a\nnetwork = \"host\"\u{1b}[2J".to_string(); profiles.len()];
            let printed = text(composition.settings(), &names);
            let read: Table = printed
                .parse()
                .unwrap_or_else(|err| panic!("{err}\n{printed}"));
            assert_eq!(read, composition.table(), "{printed}");
            assert!(
                !printed.contains(|c: char| c.is_control() && c != '\n'),
                "{printed:?}"
            );
            let document = document(composition.settings(), &names);
            assert_eq!(
                document["profile"],
                serde_json::to_value(composition.table()).expect("the table is JSON")
            );
        }
    }
}
