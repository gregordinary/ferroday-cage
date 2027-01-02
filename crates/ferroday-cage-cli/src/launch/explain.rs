//! What `--explain` prints in place of a launch: what the launch would decide
//! about each thing asked, and which setting decides it.

use std::process::ExitCode;

use ferroday_cage::{DestinationQuery, Explanation, PathQuery, Setting, SettingKind, SyscallQuery};
use serde_json::{Value, json};

use super::Launch;
use super::start::{Launcher, build};
use crate::args::parsed;
use crate::events::Fault;
use crate::exit::{Diagnostic, fail};
use crate::output;
use crate::profile::Origins;

/// One thing `--explain` asks about, as `KIND:VALUE` names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Query {
    /// `syscall:`, a system call and the arguments that are known.
    Syscall(SyscallQuery),
    /// `destination:`, a flow or a name.
    Destination(DestinationQuery),
    /// `path:`, a path the command could open.
    Path(PathQuery),
}

/// The kinds a query is one of, as `--explain` spells them.
const KINDS: &str = "path, syscall or destination";

/// Parses a `--explain` value, `KIND:VALUE`, the value by the library's own
/// reading of that kind of query.
pub(crate) fn parse_query(flag: &str, value: &str) -> Result<Query, String> {
    let (kind, asked) = value.split_once(':').ok_or_else(|| {
        format!("{flag} takes KIND:VALUE, the kind {KINDS}, and {value:?} names no kind")
    })?;
    match kind {
        "syscall" => parsed(flag, asked).map(Query::Syscall),
        "destination" => parsed(flag, asked).map(Query::Destination),
        "path" => parsed(flag, asked).map(Query::Path),
        other => Err(format!("{flag} explains a {KINDS}, and {other:?} is none")),
    }
}

/// How `fcage` spells a kind of setting: the flags that set it, and the path
/// of keys to it in a profile.
struct Spelled {
    /// The flags, each by its name in the flag table.
    flags: &'static [&'static str],
    /// The profile key, as a path of keys from the profile's top.
    key: &'static [&'static str],
    /// Whether the key holds a list, an item of which the setting is.
    listed: bool,
}

/// How `fcage` spells `kind`, or `None` for a kind it has no name for, which
/// is then named as the library names it.
fn spelled(kind: SettingKind) -> Option<Spelled> {
    let (flags, key, listed): (&'static [&'static str], &'static [&'static str], bool) = match kind
    {
        SettingKind::AllowVsock => (
            &["--allow-vsock", "--no-allow-vsock"],
            &["allow-vsock"],
            false,
        ),
        SettingKind::PidNamespace => (&["--pid-ns", "--share-pid"], &["pid-namespace"], false),
        SettingKind::MountFilter => (
            &["--mount-filter", "--no-mount-filter"],
            &["mount-filter"],
            false,
        ),
        SettingKind::NoexecWritable => (
            &["--noexec-writable", "--no-noexec-writable"],
            &["noexec-writable"],
            false,
        ),
        SettingKind::MountProc => (&["--proc", "--no-proc"], &["mount-proc"], false),
        SettingKind::MountDev => (&["--dev", "--no-dev"], &["mount-dev"], false),
        SettingKind::MountTmp => (&["--tmp", "--no-tmp"], &["mount-tmp"], false),
        SettingKind::Bind => (&["--bind", "--ro-bind"], &["mount"], true),
        SettingKind::OverlayAt => (&["--overlay-tree"], &["mount"], true),
        SettingKind::RawMount => (&["--raw-mount"], &["mount"], true),
        SettingKind::Hide => (&["--hide"], &["mount"], true),
        SettingKind::HideMatching => (&["--hide-matching"], &["mount"], true),
        SettingKind::ReadOnly => (&["--read-only"], &["mount"], true),
        SettingKind::Symlink => (&["--symlink"], &["mount"], true),
        SettingKind::Nameservers => (&["--nameserver"], &["nameservers"], false),
        SettingKind::ResolvConf => (
            &["--resolv-conf", "--no-resolv-conf"],
            &["resolv-conf"],
            false,
        ),
        SettingKind::Rootfs => (&["--rootfs"], &["rootfs"], false),
        SettingKind::EmptyRootfs => (&["--empty-rootfs"], &["empty-rootfs"], false),
        SettingKind::HostRootfs => (&["--host-rootfs"], &["host-rootfs"], false),
        SettingKind::Overlay => (
            &["--overlay-lower", "--overlay-upper", "--overlay-work"],
            &["overlay"],
            false,
        ),
        SettingKind::ReadOnlyRootfs => (
            &["--read-only-rootfs", "--no-read-only-rootfs"],
            &["read-only-rootfs"],
            false,
        ),
        SettingKind::Network => (
            &["--share-net", "--isolate-net", "--deny-net"],
            &["network"],
            false,
        ),
        SettingKind::LandlockFs => (
            &[
                "--landlock-ro",
                "--landlock-rw",
                "--landlock-fs",
                "--landlock-unix",
            ],
            &["hardening", "landlock-fs"],
            true,
        ),
        SettingKind::LandlockNet => (
            &["--landlock-bind", "--landlock-connect"],
            &["hardening", "landlock-net"],
            true,
        ),
        SettingKind::LandlockScope => (
            &["--landlock-scope"],
            &["hardening", "landlock-scope"],
            false,
        ),
        SettingKind::SeccompRoster => (&["--seccomp"], &["hardening", "seccomp"], false),
        SettingKind::SeccompRule | SettingKind::SeccompDefault => (
            &[
                "--seccomp-allow",
                "--seccomp-deny",
                "--seccomp-allow-rule",
                "--seccomp-deny-rule",
                "--seccomp",
            ],
            &["hardening", "seccomp"],
            false,
        ),
        SettingKind::SeccompErrno => (
            &["--seccomp-errno"],
            &["hardening", "seccomp", "errno"],
            false,
        ),
        SettingKind::SeccompRelax => (
            &["--seccomp-relax"],
            &["hardening", "seccomp", "relax"],
            true,
        ),
        SettingKind::Allow => (&["--netstack-allow"], &["netstack", "allow"], true),
        SettingKind::Deny => (&["--netstack-deny"], &["netstack", "deny"], true),
        SettingKind::Ask => (
            &["--netstack-ask", "--netstack-ask-timeout"],
            &["netstack", "ask"],
            false,
        ),
        SettingKind::HostLoopback => (
            &[
                "--netstack-host-loopback",
                "--netstack-no-host-loopback",
                "--netstack-host-port",
            ],
            &["netstack", "host-loopback"],
            false,
        ),
        SettingKind::Nameserver => (
            &["--netstack-no-nameserver", "--netstack-nameserver"],
            &["netstack", "nameserver"],
            false,
        ),
        // A precompiled program is the library's alone, and a kind a later
        // library names is one this table has yet to learn.
        _ => return None,
    };
    Some(Spelled { flags, key, listed })
}

/// Where a setting of a launch came from, as `fcage` knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Origin {
    /// A flag of the command line.
    Flag(&'static str),
    /// A key of a profile, and what the profile is called.
    Profile { key: String, profile: String },
    /// Neither: the value the setting has where nothing states it.
    Default { key: String },
    /// A setting `fcage` has no name for.
    Unnamed,
}

/// What names the settings of a launch: the flags it was given, and where each
/// key of its composed profiles came from.
#[derive(Default)]
pub(crate) struct Named {
    /// Every flag given, by its name in the flag table.
    pub(crate) given: Vec<&'static str>,
    /// The profiles' settings, each with the profile that states it.
    pub(crate) origins: Origins,
}

impl Named {
    /// Where `setting` came from.
    ///
    /// A flag stands over a profile's key, so a flag given is the origin of a
    /// setting with one value. A list is the profiles' items and then the
    /// flags', so an item is a profile's where a profile states it, and a
    /// flag's otherwise.
    fn origin(&self, setting: &Setting) -> Origin {
        let Some(spelled) = spelled(setting.kind) else {
            return Origin::Unnamed;
        };
        let flag = (spelled.flags.iter()).find(|flag| self.given.contains(flag));
        let key = spelled.key.join(".");
        let profile = self.origins.of(spelled.key, &setting.value);
        let stated = |profile: &str| Origin::Profile {
            key: key.clone(),
            profile: profile.to_string(),
        };
        match (flag, profile, spelled.listed) {
            (_, Some(profile), true) | (None, Some(profile), false) => stated(profile),
            (Some(flag), _, _) => Origin::Flag(flag),
            (None, None, _) => Origin::Default { key },
        }
    }

    /// `setting` as an explanation's text names it: by its flag, by its
    /// profile key and the profile, or as the default, with the value the
    /// library names it by where that says more than the name does.
    fn name(&self, setting: &Setting) -> String {
        let said = setting.to_string();
        // What the library says of the setting past its builder method: the
        // part of a seccomp policy, in words, or the value alone.
        let value = match (said.strip_prefix("seccomp: "), setting.value.as_str()) {
            (Some(part), _) => format!(" ({part})"),
            (None, "" | "true" | "false") => String::new(),
            // A root's own hides are named by the path, which no flag takes.
            (None, _) if setting.kind == SettingKind::HostRootfs => String::new(),
            (None, value) => format!(" {value}"),
        };
        let hides = match setting.kind {
            SettingKind::HostRootfs if setting.value != "true" => {
                format!(", which hides {}", setting.value)
            }
            _ => String::new(),
        };
        match self.origin(setting) {
            Origin::Flag(flag) => format!("{flag}{value}{hides}"),
            Origin::Profile { key, profile } => format!("{key}{value} in {profile}{hides}"),
            Origin::Default { key } => format!("{key}{value}, the default{hides}"),
            Origin::Unnamed => said,
        }
    }

    /// `explanation` as JSON, each of its settings with a `from` member that
    /// says where it came from: `{"flag": ...}`, `{"profile": ..., "key":
    /// ...}` or `{"default": ...}`.
    fn document(&self, explanation: &Explanation) -> serde_json::Result<Value> {
        let mut document = serde_json::to_value(explanation)?;
        let findings = document
            .get_mut("findings")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten();
        for (finding, found) in findings.zip(&explanation.findings) {
            let settings = finding
                .get_mut("settings")
                .and_then(Value::as_array_mut)
                .into_iter()
                .flatten();
            for (written, setting) in settings.zip(&found.settings) {
                let from = match self.origin(setting) {
                    Origin::Flag(flag) => json!({ "flag": flag }),
                    Origin::Profile { key, profile } => json!({ "profile": profile, "key": key }),
                    Origin::Default { key } => json!({ "default": key }),
                    Origin::Unnamed => continue,
                };
                if let Some(written) = written.as_object_mut() {
                    written.insert("from".to_string(), from);
                }
            }
        }
        Ok(document)
    }
}

impl<B: Launcher> Launch<B> {
    /// Builds the launch and prints what it would decide about each of
    /// `queries`, without starting it: `--explain`.
    ///
    /// A destination is explained with the launch's network stack attached,
    /// where it has one. The stack reads the host's own networks first, where
    /// a rule decides by them, as an attachment made now would.
    ///
    /// Each setting behind a finding is named as the run spelled it: by its
    /// flag, by its profile key and the profile it came from, or as the
    /// default.
    ///
    /// With `json`, the explanations are one document, a list in the order
    /// asked.
    pub(super) fn explain(self, queries: &[Query], json: bool) -> ExitCode {
        let stack = match self.beside.stack.map(|stack| stack.with_own_networks()) {
            Some(Ok(stack)) => Some(stack),
            Some(Err(err)) => {
                return fail(Diagnostic(Fault::doing(
                    "fcage",
                    "cannot read the host's networks for the network stack's rules",
                    &err,
                )));
            }
            None => None,
        };
        let built = match build(self.builder) {
            Ok(built) => built,
            Err(failure) => return failure.report(),
        };
        let explanations: Vec<Explanation> = queries
            .iter()
            .map(|query| match query {
                Query::Syscall(call) => B::explain_syscall(&built, call),
                Query::Destination(to) => B::explain_destination(&built, stack.as_ref(), to),
                Query::Path(path) => B::explain_path(&built, path),
            })
            .collect();
        let named = self.named;
        if json {
            let documents: serde_json::Result<Vec<Value>> = (explanations.iter())
                .map(|explanation| named.document(explanation))
                .collect();
            return match documents {
                Ok(explanations) => {
                    output::print_json("the explanations", &json!({ "explanations": explanations }))
                }
                Err(err) => fail(Diagnostic(Fault::doing(
                    "fcage",
                    "cannot render the explanations as JSON",
                    &err,
                ))),
            };
        }
        output::print_stdout("the explanations", |out| {
            for (at, explanation) in explanations.iter().enumerate() {
                if at > 0 {
                    writeln!(out)?;
                }
                let name = |setting: &Setting| named.name(setting);
                writeln!(out, "{}", explanation.display_with(&name))?;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    /// Every kind of setting the table spells.
    const KINDS: &[SettingKind] = &[
        SettingKind::AllowVsock,
        SettingKind::PidNamespace,
        SettingKind::MountFilter,
        SettingKind::NoexecWritable,
        SettingKind::MountProc,
        SettingKind::MountDev,
        SettingKind::MountTmp,
        SettingKind::Bind,
        SettingKind::OverlayAt,
        SettingKind::RawMount,
        SettingKind::Hide,
        SettingKind::HideMatching,
        SettingKind::ReadOnly,
        SettingKind::Symlink,
        SettingKind::Nameservers,
        SettingKind::ResolvConf,
        SettingKind::Rootfs,
        SettingKind::EmptyRootfs,
        SettingKind::HostRootfs,
        SettingKind::Overlay,
        SettingKind::ReadOnlyRootfs,
        SettingKind::Network,
        SettingKind::LandlockFs,
        SettingKind::LandlockNet,
        SettingKind::LandlockScope,
        SettingKind::SeccompRoster,
        SettingKind::SeccompRule,
        SettingKind::SeccompDefault,
        SettingKind::SeccompErrno,
        SettingKind::SeccompRelax,
        SettingKind::Allow,
        SettingKind::Deny,
        SettingKind::Ask,
        SettingKind::HostLoopback,
        SettingKind::Nameserver,
    ];

    /// The settings of the parity record whose flags a kind's own are among:
    /// the one of the kind's builder method, and for a kind that is one of
    /// several the record spells apart, those.
    fn recorded(kind: SettingKind) -> Vec<&'static str> {
        match kind {
            SettingKind::Bind => vec!["bind", "bind_ro"],
            SettingKind::SeccompRule | SettingKind::SeccompDefault | SettingKind::SeccompRoster => {
                vec!["seccomp", "rule"]
            }
            SettingKind::SeccompErrno => vec!["errno_for"],
            SettingKind::SeccompRelax => vec!["relax"],
            SettingKind::HostLoopback => vec!["host_loopback", "host_loopback_port"],
            kind => vec![kind.method()],
        }
    }

    #[test]
    fn each_kind_s_flags_are_the_ones_the_parity_record_gives_its_setting() {
        let record = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/parity.toml");
        let record: toml::Table = std::fs::read_to_string(record)
            .expect("the parity record is readable")
            .parse()
            .expect("the parity record is TOML");
        // Every flag the record gives a setting of that name, whichever
        // builder has it.
        let flags_of = |name: &str| -> Vec<String> {
            let builders = record["builder"].as_array().expect("the builders");
            let settings = builders
                .iter()
                .flat_map(|builder| builder["setting"].as_array().into_iter().flatten());
            settings
                .filter(|setting| setting["name"].as_str() == Some(name))
                .flat_map(|setting| setting.get("flags").and_then(toml::Value::as_array))
                .flatten()
                .filter_map(|flag| flag.as_str().map(str::to_owned))
                .collect()
        };
        for kind in KINDS {
            let spelled = spelled(*kind).unwrap_or_else(|| panic!("{kind:?} is spelled"));
            let recorded: Vec<String> = recorded(*kind)
                .into_iter()
                .flat_map(|name| {
                    let flags = flags_of(name);
                    assert!(!flags.is_empty(), "the record gives {name} no flag");
                    flags
                })
                .collect();
            assert!(
                !spelled.flags.is_empty() && !spelled.key.is_empty(),
                "{kind:?}"
            );
            for flag in spelled.flags {
                assert!(
                    recorded.iter().any(|recorded| recorded == flag),
                    "{kind:?}: {flag} is not among {recorded:?}"
                );
            }
        }
        // A precompiled program has no flag and no profile key.
        assert!(spelled(SettingKind::SeccompProgram).is_none());
    }

    /// The names of a run given `flags`, with no profile.
    fn given(flags: &[&'static str]) -> Named {
        Named {
            given: flags.to_vec(),
            ..Named::default()
        }
    }

    /// A setting of `kind` at `value`, as the library hands one over.
    fn setting(kind: SettingKind, value: &str) -> Setting {
        Setting::new(kind, value)
    }

    #[test]
    fn a_setting_is_named_by_its_flag_or_as_the_default() {
        let none = given(&[]);
        let named = |names: &Named, kind, value| names.name(&setting(kind, value));
        assert_eq!(
            named(&none, SettingKind::AllowVsock, "false"),
            "allow-vsock, the default"
        );
        assert_eq!(
            named(
                &given(&["--no-allow-vsock"]),
                SettingKind::AllowVsock,
                "false"
            ),
            "--no-allow-vsock"
        );
        assert_eq!(
            named(&given(&["--hide"]), SettingKind::Hide, "/etc/shadow"),
            "--hide /etc/shadow"
        );
        assert_eq!(
            named(&given(&["--ro-bind"]), SettingKind::Bind, "/work"),
            "--ro-bind /work"
        );
        // A part of the seccomp policy is said in the library's words.
        assert_eq!(
            named(&given(&["--seccomp"]), SettingKind::SeccompRoster, "mount"),
            "--seccomp (the curated roster's entry for mount)"
        );
        assert_eq!(
            named(&given(&["--seccomp"]), SettingKind::SeccompDefault, ""),
            "--seccomp (the default action)"
        );
        // A host root's own hide is the root's flag, and the path it hides.
        assert_eq!(
            named(&given(&["--host-rootfs"]), SettingKind::HostRootfs, "/home"),
            "--host-rootfs, which hides /home"
        );
        assert_eq!(
            named(&given(&["--host-rootfs"]), SettingKind::HostRootfs, "true"),
            "--host-rootfs"
        );
        // A kind the table does not spell keeps the library's name.
        assert_eq!(
            named(&none, SettingKind::SeccompProgram, ""),
            "seccomp: a precompiled program"
        );
    }

    #[test]
    fn a_query_is_a_kind_and_what_the_library_reads_of_it() {
        let query = |value| parse_query("--explain", value);
        assert_eq!(
            query("syscall:socket,16"),
            Ok(Query::Syscall("socket,16".parse().expect("a query")))
        );
        assert_eq!(
            query("destination:tcp:192.0.2.7:443"),
            Ok(Query::Destination(
                "tcp:192.0.2.7:443".parse().expect("a query")
            ))
        );
        // The value's own colons are its own.
        assert_eq!(
            query("destination:example.com"),
            Ok(Query::Destination("example.com".parse().expect("a query")))
        );
        let refused = |value| query(value).expect_err(value);
        assert!(refused("mount").contains("names no kind"));
        assert!(refused("file:/etc/passwd").contains("\"file\" is none"));
        assert_eq!(
            query("path:/etc/passwd"),
            Ok(Query::Path("/etc/passwd".parse().expect("a query")))
        );
        assert!(refused("path:etc/passwd").contains("is no path to explain"));
        // The library's own refusal, behind the flag's name.
        assert!(refused("syscall:nosuchcall").starts_with("--explain: \"nosuchcall\" names no"));
        assert!(refused("destination:192.0.2.7").contains("an address needs a port"));
    }
}
