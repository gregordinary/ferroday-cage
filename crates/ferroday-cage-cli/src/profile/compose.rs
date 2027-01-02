//! Several profiles as one: each laid over the ones before it, a setting at a
//! time.
//!
//! The merge is of documents rather than of builders. A
//! [`CageBuilder`](ferroday_cage::CageBuilder) holds most settings as plain
//! values, so a loaded one does not tell a setting its profile left out from
//! one it stated at the default.
//!
//! [`KEYS`] says what a later profile does to each key, by the rules the
//! command line's flags follow over a profile. Three groups of keys have a
//! further rule, since each spells one setting in more than one key: the root
//! ([`ROOTS`]), the command with its arguments, and the capability posture
//! ([`CAPABILITIES`]).

use std::collections::BTreeMap;

use toml::{Table, Value};

use super::NETSTACK_TABLE;

/// What a later profile's value does to an earlier one's.
#[derive(Clone, Copy)]
enum Kind {
    /// Replaces it, a table or a list as a whole.
    Value,
    /// A list, whose entries are added after the earlier ones. Restating a
    /// list therefore never shortens it, so a profile that adds a deny rule
    /// keeps the ones beneath it.
    List,
    /// A table whose keys are its own, each entry replacing the earlier one
    /// of its name.
    Entries,
    /// A table of keys each with a kind of its own.
    Table(&'static [(&'static str, Kind)]),
    /// The seccomp policy, which is replaced as a whole, but by a table of
    /// [`JOINING`] keys alone.
    Seccomp,
}

/// Every key of a profile that a later one does not simply replace, and the
/// tables that hold keys.
///
/// A key left out is a [`Kind::Value`]. A test holds this to the keys the
/// formats declare, those it leaves out by name, so a key either format gains
/// is one somebody has classified.
const KEYS: &[(&str, Kind)] = &[
    ("reveal", Kind::List),
    ("env", Kind::Entries),
    ("rlimit", Kind::Entries),
    ("cgroup", Kind::Entries),
    ("mount", Kind::List),
    (
        "hardening",
        Kind::Table(&[
            ("seccomp", Kind::Seccomp),
            ("landlock-fs", Kind::List),
            ("landlock-net", Kind::List),
        ]),
    ),
    (
        NETSTACK_TABLE,
        Kind::Table(&[
            ("allow", Kind::List),
            ("deny", Kind::List),
            ("publish", Kind::List),
            ("host-loopback-ports", Kind::List),
        ]),
    ),
];

/// The keys of a seccomp table that join the policy that stands, as
/// `--seccomp-errno` and `--seccomp-relax` do. A table with any other key is a
/// policy of its own.
const JOINING: &[(&str, Kind)] = &[("errno", Kind::Entries), ("relax", Kind::List)];

/// The host's own root, whose default hides `reveal` takes back.
const HOST_ROOT: &str = "host-rootfs";

/// The keys that each name the sandbox's root, of which a sandbox has one.
const ROOTS: &[&str] = &["rootfs", "empty-rootfs", HOST_ROOT, "overlay"];

/// The `[hardening]` keys that each state the capability posture.
const CAPABILITIES: &[&str] = &["drop-caps", "keep-caps"];

/// A value a profile states, and which of the composed profiles does.
pub(super) struct Stated {
    pub(super) value: Value,
    pub(super) layer: usize,
}

/// One key of the composition, taken apart as far as profiles compose it.
pub(super) enum Setting {
    Value(Stated),
    List(Vec<Stated>),
    Table(Settings),
}

pub(super) type Settings = BTreeMap<String, Setting>;

/// Profiles composed in order, each value of the result with the profile it
/// came from.
#[derive(Default)]
pub(super) struct Composition {
    settings: Settings,
}

impl Composition {
    /// Lays the profile `table`, the one numbered `layer`, over those before
    /// it.
    ///
    /// Each profile loads by itself first, so a value is of the type its key
    /// takes. One that is not replaces what stands, for the load of the whole
    /// to refuse.
    pub(super) fn lay(&mut self, layer: usize, table: Table) {
        let states_a_root = ROOTS.iter().any(|key| table.contains_key(*key));
        replace_alternatives(&mut self.settings, ROOTS, &table);
        if states_a_root {
            let hosted = match table.get(HOST_ROOT) {
                Some(value) => names_one(value),
                None => self.settings.contains_key(HOST_ROOT),
            };
            if !hosted {
                self.leave_the_hosts_root();
            }
        }
        // A command's arguments are its own. Arguments alone are given to the
        // command that stands.
        if table.contains_key("command") {
            self.settings.remove("args");
        }
        if let (Some(Value::Table(over)), Some(Setting::Table(hardening))) =
            (table.get("hardening"), self.settings.get_mut("hardening"))
        {
            replace_alternatives(hardening, CAPABILITIES, over);
        }
        merge(&mut self.settings, KEYS, layer, table);
    }

    /// Drops what is said of the host's own root, for a sandbox that has
    /// another. What `reveal` takes back is that root's default hides: another
    /// root hides nothing, and a build refuses a `reveal` over one.
    pub(super) fn leave_the_hosts_root(&mut self) {
        self.settings.remove("reveal");
    }

    /// The composition's settings, each with the profile it came from.
    pub(super) fn into_settings(self) -> Settings {
        self.settings
    }

    #[cfg(test)]
    pub(super) fn settings(&self) -> &Settings {
        &self.settings
    }

    /// The composition as one profile's document.
    pub(super) fn table(&self) -> Table {
        lower(&self.settings)
    }
}

/// Whether `value`, of a key that is one of a set of alternatives, names that
/// alternative. `false` names none, and replaces its own key alone.
fn names_one(value: &Value) -> bool {
    value != &Value::Boolean(false)
}

/// Removes every one of the `alternatives` from `settings` where `over` names
/// one, which is then the one that stands.
fn replace_alternatives(settings: &mut Settings, alternatives: &[&str], over: &Table) {
    if alternatives
        .iter()
        .any(|key| over.get(*key).is_some_and(names_one))
    {
        settings.retain(|key, _| !alternatives.contains(&key.as_str()));
    }
}

/// Lays each entry of `over` on `settings`, as `kinds` says of its key.
fn merge(settings: &mut Settings, kinds: &[(&str, Kind)], layer: usize, over: Table) {
    for (key, value) in over {
        let kind = kinds
            .iter()
            .find_map(|(name, kind)| (*name == key).then_some(*kind))
            .unwrap_or(Kind::Value);
        let beneath = settings.remove(&key);
        settings.insert(key, laid(beneath, kind, layer, value));
    }
}

/// `value` laid over what stands `beneath` it at a key of this `kind`.
fn laid(beneath: Option<Setting>, kind: Kind, layer: usize, value: Value) -> Setting {
    let table = |beneath, kinds, over| {
        let mut settings = match beneath {
            Some(Setting::Table(settings)) => settings,
            _ => Settings::new(),
        };
        merge(&mut settings, kinds, layer, over);
        Setting::Table(settings)
    };
    match (kind, value) {
        (Kind::List, Value::Array(over)) => {
            let mut entries = match beneath {
                Some(Setting::List(entries)) => entries,
                _ => Vec::new(),
            };
            entries.extend(over.into_iter().map(|value| Stated { value, layer }));
            Setting::List(entries)
        }
        (Kind::Entries, Value::Table(over)) => table(beneath, &[], over),
        (Kind::Table(kinds), Value::Table(over)) => table(beneath, kinds, over),
        (Kind::Seccomp, Value::Table(over)) => {
            let beneath = beneath.filter(|_| joins(&over)).map(as_a_policy_table);
            table(beneath, JOINING, over)
        }
        (_, value) => Setting::Value(Stated { value, layer }),
    }
}

/// Whether the seccomp table `over` joins the policy beneath it rather than
/// being one of its own.
fn joins(over: &Table) -> bool {
    over.keys()
        .all(|key| JOINING.iter().any(|(joining, _)| joining == key))
}

/// The seccomp policy `policy` in its table form, which an errno or a
/// relaxation can join. `"curated"` is `curated = true` there.
fn as_a_policy_table(policy: Setting) -> Setting {
    match policy {
        Setting::Value(Stated {
            value: Value::String(_),
            layer,
        }) => {
            let curated = Setting::Value(Stated {
                value: Value::Boolean(true),
                layer,
            });
            Setting::Table(Settings::from([("curated".to_string(), curated)]))
        }
        policy => policy,
    }
}

/// `table`, one profile's document, as it is checked by itself before it is
/// composed.
///
/// A profile whose seccomp table only relaxes the curated roster relaxes the
/// one beneath it, and by itself has none. It is given the roster here, so the
/// check reads the rest of the table. The composed document is checked as it
/// is, so a relaxation with no roster beneath it is refused there.
pub(super) fn by_itself(mut table: Table) -> Table {
    if let Some(Value::Table(hardening)) = table.get_mut("hardening")
        && let Some(Value::Table(seccomp)) = hardening.get_mut("seccomp")
        && seccomp.contains_key("relax")
        && joins(seccomp)
    {
        seccomp.insert("curated".to_string(), true.into());
    }
    table
}

/// `settings` as a profile's document holds them.
pub(super) fn lower(settings: &Settings) -> Table {
    settings
        .iter()
        .map(|(key, setting)| {
            let value = match setting {
                Setting::Value(stated) => stated.value.clone(),
                Setting::List(entries) => {
                    Value::Array(entries.iter().map(|entry| entry.value.clone()).collect())
                }
                Setting::Table(settings) => Value::Table(lower(settings)),
            };
            (key.clone(), value)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use ferroday_cage::{CageBuilder, NetStackBuilder};

    use super::*;

    /// `profiles` composed in order.
    fn composed(profiles: &[&str]) -> Table {
        let mut composition = Composition::default();
        for (layer, profile) in profiles.iter().enumerate() {
            composition.lay(layer, parsed(profile));
        }
        composition.table()
    }

    fn parsed(profile: &str) -> Table {
        profile
            .parse()
            .unwrap_or_else(|err| panic!("{profile}: {err}"))
    }

    /// Holds `profiles`, composed in order, to the one profile `expected`.
    #[track_caller]
    fn compose_to(profiles: &[&str], expected: &str) {
        assert_eq!(composed(profiles), parsed(expected), "{profiles:?}");
    }

    /// The keys a table of a format declares, from what the format says of one
    /// it does not have.
    fn declared<T: serde::de::DeserializeOwned>(document: &str) -> Vec<String> {
        let Err(refusal) = toml::from_str::<T>(document) else {
            panic!("{document} loaded");
        };
        let refusal = refusal.to_string();
        let (_, keys) = refusal
            .split_once("expected one of ")
            .unwrap_or_else(|| panic!("the refusal lists the keys: {refusal}"));
        keys.trim_end()
            .split(", ")
            .map(|key| key.trim_matches('`').to_string())
            .collect()
    }

    /// Holds `kinds` to the keys `declared`: each is classified there or among
    /// the `replaced`, and in one of the two alone.
    #[track_caller]
    fn classified(kinds: &[(&str, Kind)], replaced: &[&str], mut declared: Vec<String>) {
        let mut classified: Vec<String> = kinds
            .iter()
            .map(|(key, _)| *key)
            .chain(replaced.iter().copied())
            .map(str::to_string)
            .collect();
        classified.sort();
        declared.sort();
        assert_eq!(classified, declared);
    }

    fn table_of(kinds: &[(&str, Kind)], key: &str) -> &'static [(&'static str, Kind)] {
        match kinds.iter().find(|(name, _)| *name == key) {
            Some((_, Kind::Table(kinds))) => kinds,
            _ => panic!("{key} is a table of keys"),
        }
    }

    #[test]
    fn every_key_of_a_profile_is_classified() {
        // A key added to either format fails here until somebody has said what
        // a later profile does to it: added to KEYS, or named here as one that
        // is replaced.
        classified(
            KEYS,
            &[
                "rootfs",
                "empty-rootfs",
                "host-rootfs",
                "read-only-rootfs",
                "noexec-writable",
                "command",
                "args",
                "network",
                "hostname",
                "workdir",
                "stdin",
                "stdout",
                "stderr",
                "pid-namespace",
                "managed-mounts",
                "mount-proc",
                "mount-dev",
                "mount-tmp",
                "tmp-size",
                "shm-size",
                "resolv-conf",
                "nameservers",
                "resolver-wait",
                "allow-vsock",
                "mount-filter",
                "base-env",
                "stop-with-caller",
                "path-lookup",
                "present-as",
                "identity-map",
                "run-as",
                "overlay",
            ],
            // The library declares every key of a profile but the stack's.
            declared::<CageBuilder>("unknown = 1")
                .into_iter()
                .chain([NETSTACK_TABLE.to_string()])
                .collect(),
        );
        classified(
            table_of(KEYS, "hardening"),
            &[
                "drop-caps",
                "keep-caps",
                "landlock-scope",
                "resolve-unix",
                "seccomp-reports",
            ],
            declared::<CageBuilder>("[hardening]\nunknown = 1"),
        );
        classified(
            JOINING,
            &["curated", "allow", "deny", "allow-rule", "deny-rule"],
            declared::<CageBuilder>("[hardening.seccomp]\nunknown = 1"),
        );
        classified(
            table_of(KEYS, NETSTACK_TABLE),
            &[
                "ipv4",
                "ipv6",
                "ipv4-cidr",
                "ipv6-cidr",
                "mtu",
                "interface",
                "host-loopback",
                "nameserver",
                "upstream",
                "report-servers",
            ],
            declared::<NetStackBuilder>("unknown = 1"),
        );
    }

    #[test]
    fn a_later_profile_replaces_a_value_and_adds_to_a_list_or_a_table() {
        compose_to(
            &[
                "network = \"none\"\nstdin = \"null\"\nnameservers = [\"10.0.2.3\"]\n\
                 [env]\nA = \"1\"\nB = \"1\"\n\
                 [rlimit]\nprocesses = 64\ncpu-time = { soft = 1, hard = 2 }\n\
                 [cgroup]\npids-max = 64\nrequired = false\n\
                 [[mount]]\nkind = \"hide\"\npath = \"/a\"\n\
                 [[hardening.landlock-fs]]\naccess = \"rx\"\npath = \"/usr\"\n\
                 [netstack]\nmtu = 1400\nallow = [\"a.example:443\"]\n",
                "network = \"isolated\"\nnameservers = [\"10.0.2.4\"]\n\
                 [env]\nB = \"2\"\nC = \"2\"\n\
                 [rlimit]\ncpu-time = 5\n\
                 [cgroup]\npids-max = 128\n\
                 [[mount]]\nkind = \"hide\"\npath = \"/b\"\n\
                 [[hardening.landlock-fs]]\naccess = \"rw\"\npath = \"/work\"\n\
                 [netstack]\nallow = [\"b.example:443\"]\ndeny = [\"192.0.2.7\"]\n",
            ],
            "network = \"isolated\"\nstdin = \"null\"\nnameservers = [\"10.0.2.4\"]\n\
             [env]\nA = \"1\"\nB = \"2\"\nC = \"2\"\n\
             [rlimit]\nprocesses = 64\ncpu-time = 5\n\
             [cgroup]\npids-max = 128\nrequired = false\n\
             [[mount]]\nkind = \"hide\"\npath = \"/a\"\n\
             [[mount]]\nkind = \"hide\"\npath = \"/b\"\n\
             [[hardening.landlock-fs]]\naccess = \"rx\"\npath = \"/usr\"\n\
             [[hardening.landlock-fs]]\naccess = \"rw\"\npath = \"/work\"\n\
             [netstack]\nmtu = 1400\nallow = [\"a.example:443\", \"b.example:443\"]\n\
             deny = [\"192.0.2.7\"]\n",
        );
        // An empty list is one with nothing to add.
        compose_to(
            &[
                "[netstack]\ndeny = [\"192.0.2.7\"]",
                "[netstack]\ndeny = []",
            ],
            "[netstack]\ndeny = [\"192.0.2.7\"]",
        );
    }

    #[test]
    fn a_later_root_stands_alone() {
        let hosted = "host-rootfs = true\nreveal = [\"/run\"]\n";
        for root in [
            "rootfs = \"/srv\"",
            "empty-rootfs = true",
            "[overlay]\nlower = [\"/srv\"]\nupper = \"/up\"",
        ] {
            // What was taken back from the host's root goes with it.
            compose_to(&[hosted, root], root);
            compose_to(&[root, hosted], hosted);
        }
        // Over the host's root again, it adds up, as every list does.
        compose_to(
            &[hosted, "host-rootfs = true\nreveal = [\"/home\"]"],
            "host-rootfs = true\nreveal = [\"/run\", \"/home\"]",
        );
        compose_to(
            &[hosted, "reveal = [\"/home\"]"],
            "host-rootfs = true\nreveal = [\"/run\", \"/home\"]",
        );
        // `false` names no root, so it takes off its own kind alone.
        compose_to(&[hosted, "host-rootfs = false"], "host-rootfs = false");
        compose_to(
            &[hosted, "empty-rootfs = false"],
            "host-rootfs = true\nempty-rootfs = false\nreveal = [\"/run\"]",
        );
    }

    #[test]
    fn a_later_command_takes_none_of_the_earlier_ones_arguments() {
        let make = "command = \"/bin/make\"\nargs = [\"-j4\"]";
        compose_to(
            &[make, "command = \"/bin/true\""],
            "command = \"/bin/true\"",
        );
        compose_to(
            &[make, "args = [\"all\"]"],
            "command = \"/bin/make\"\nargs = [\"all\"]",
        );
    }

    #[test]
    fn a_later_capability_posture_stands_alone() {
        let drops = "[hardening]\ndrop-caps = true";
        let keeps = "[hardening]\nkeep-caps = [\"chown\"]";
        compose_to(&[drops, keeps], keeps);
        compose_to(&[keeps, drops], drops);
        let neither = "[hardening]\ndrop-caps = false";
        compose_to(&[drops, neither], neither);
        compose_to(
            &[keeps, neither],
            "[hardening]\nkeep-caps = [\"chown\"]\ndrop-caps = false",
        );
    }

    #[test]
    fn an_errno_or_a_relaxation_joins_the_policy_and_any_other_replaces_it() {
        let curated = "[hardening]\nseccomp = \"curated\"";
        let errno = "[hardening.seccomp.errno]\nclone3 = \"ENOSYS\"";
        let relax = "[hardening.seccomp]\nrelax = [\"unshare\"]";
        let allow = "[hardening.seccomp]\nallow = [\"read\"]";
        compose_to(
            &[curated, errno, relax],
            "[hardening.seccomp]\ncurated = true\nrelax = [\"unshare\"]\n\
             errno = { clone3 = \"ENOSYS\" }",
        );
        compose_to(
            &[allow, errno],
            "[hardening.seccomp]\nallow = [\"read\"]\nerrno = { clone3 = \"ENOSYS\" }",
        );
        compose_to(
            &[
                errno,
                "[hardening.seccomp.errno]\nclone3 = \"EPERM\"\nclone = \"EPERM\"",
            ],
            "[hardening.seccomp.errno]\nclone3 = \"EPERM\"\nclone = \"EPERM\"",
        );
        // With no policy beneath them, the errnos are one.
        compose_to(
            &["network = \"none\"", errno],
            &format!("network = \"none\"\n{errno}"),
        );
        // A policy of its own leaves nothing of the one before, its errnos and
        // relaxations included.
        for whole in [curated, allow] {
            compose_to(&[curated, errno, relax, whole], whole);
        }
        // What stands beside the policy is not part of it.
        compose_to(
            &[
                "[hardening]\nseccomp = \"curated\"\nseccomp-reports = true",
                allow,
            ],
            "[hardening]\nseccomp-reports = true\nseccomp = { allow = [\"read\"] }",
        );
    }

    #[test]
    fn a_profile_alone_composes_to_itself() {
        // Taken apart and put back, whatever a profile states is what it
        // stated, so a run of one profile loads the profile.
        let examples =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ferroday-cage/examples");
        let mut held = 0;
        for entry in std::fs::read_dir(examples).expect("the examples are readable") {
            let path = entry.expect("an example").path();
            if path.extension().is_none_or(|extension| extension != "toml") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("the example is readable");
            compose_to(&[&text], &text);
            // Nor does laying nothing over it change anything.
            compose_to(&[&text, ""], &text);
            compose_to(&["", &text], &text);
            held += 1;
        }
        assert!(held >= 5, "the examples are found: {held}");
    }
}
