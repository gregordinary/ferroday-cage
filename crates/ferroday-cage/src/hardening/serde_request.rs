//! The serde adapter bridging the in-memory [`Request`] and a profile's
//! hardening representation.
//!
//! The programmatic API works in the request's own terms — real
//! [`SeccompPolicy`] values (raw syscall numbers, the precompiled escape
//! hatch), [`FsAccess`] bitsets, and [`Capability`] values. A profile is
//! written in a reviewable form instead: `rwx` access strings, syscalls and
//! capabilities by name, and no place for a precompiled program. This module
//! converts between the two through a mirror struct, so [`Request`] stays the
//! single in-memory representation and serde is only an adapter, as the
//! `serde_os` adapters are for the builder's `OsString` fields.
//!
//! The `[hardening]` table this produces is:
//!
//! ```toml
//! [hardening]
//! drop-caps = true                 # or: keep-caps = ["net-bind-service"]
//! landlock-scope = ["signal"]      # or: ["signal", "abstract-unix-socket"]
//! seccomp-reports = true           # report each call the policy refuses
//! seccomp = "curated"              # or a [hardening.seccomp] deny/allow table
//!
//! [[hardening.landlock-fs]]
//! access = "rx"
//! path = "/usr"
//!
//! [[hardening.landlock-net]]
//! access = "c"
//! port = 443
//! ```
//!
//! A seccomp allow- or denylist may narrow a syscall by its arguments through
//! an `allow-rule` or `deny-rule` array-of-tables, each naming a syscall and
//! the argument conditions its listed action requires, and may answer a
//! syscall with an errno of its own through an `errno` table:
//!
//! ```toml
//! [hardening.seccomp]
//! allow = ["execve", "read", "write", "exit_group"]
//! errno = { clone3 = "ENOSYS" }
//!
//! [[hardening.seccomp.allow-rule]]
//! syscall = "ioctl"
//! [[hardening.seccomp.allow-rule.arg]]
//! index = 1
//! len = "dword"
//! op = "eq"
//! value = 21523            # TIOCGWINSZ
//! ```
//!
//! Names resolve for the host architecture: syscall names through the
//! `syscalls` crate, capability names through [`Capability`]'s `FromStr`. An
//! unknown name is a deserialization error; a policy a profile cannot express
//! — a precompiled program, or rules with a custom action — is a
//! serialization error, never a silent omission.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::de::Error as _;
use serde::ser::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use syscalls::Sysno;

use super::capability::Capability;
use super::landlock::{FsAccess, LandlockScope, NetAccess};
use super::seccomp::{
    SeccompAction, SeccompArg, SeccompArgLen, SeccompCompare, SeccompPolicy, SeccompRules,
};
use super::{CapabilityPosture, Grant, NetGrant, Request};
use crate::mechanism::seccomp::EPERM;

/// The profile form of a hardening request: the `[hardening]` table.
///
/// The two capability keys, the scope list, and the seccomp key precede the
/// `landlock-fs` and `landlock-net` arrays so the serialized table is valid
/// TOML in field order — a bare key after an array-of-tables header would
/// bind to the wrong table, the same ordering constraint the top-level
/// builder observes. The scope list precedes the seccomp key for the same
/// reason, since that key may be a table of its own.
#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case", deny_unknown_fields, default)]
struct HardeningProfile {
    /// Drop every capability. Mutually exclusive with `keep-caps`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    drop_caps: bool,
    /// Keep only these capabilities, by name, dropping the rest. Mutually
    /// exclusive with `drop-caps`. An empty list is rejected rather than
    /// read as a drop-all, which `drop-caps` expresses.
    #[serde(skip_serializing_if = "Option::is_none")]
    keep_caps: Option<Vec<String>>,
    /// The Landlock scopes, by name.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    landlock_scope: Vec<String>,
    /// The unix-socket restriction, where the profile sets it.
    #[serde(skip_serializing_if = "Option::is_none")]
    resolve_unix: Option<bool>,
    /// Whether the seccomp policy's refusals are reported.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    seccomp_reports: bool,
    /// The seccomp policy, when one is configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    seccomp: Option<SeccompProfile>,
    /// The Landlock filesystem grants.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    landlock_fs: Vec<GrantProfile>,
    /// The Landlock network (TCP port) grants.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    landlock_net: Vec<NetGrantProfile>,
}

/// One Landlock filesystem grant in a profile: an `rwx` access string and a
/// path.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct GrantProfile {
    access: FsAccess,
    path: PathBuf,
}

/// One Landlock network grant in a profile: a `bc` access string and a TCP
/// port.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct NetGrantProfile {
    access: NetAccess,
    port: u16,
}

/// The seccomp policy in a profile. The precompiled-program escape hatch is
/// deliberately absent: a profile is declarative and reviewable.
///
/// Written either as the string `"curated"` or as a table naming syscalls
/// to allow or deny, which `curated = true` starts from the curated roster.
/// The two forms are different TOML types — a string and a table — so the
/// (de)serialization is written by hand rather than derived: the derive for
/// a mixed string-or-table shape (an untagged enum) would silently drop the
/// `deny_unknown_fields` strictness the rest of the profile keeps.
enum SeccompProfile {
    /// The curated roster with nothing added. Written as the string
    /// `"curated"`.
    Curated,
    /// An allow- or denylist, with optional per-syscall argument rules.
    Lists(SeccompLists),
}

impl Serialize for SeccompProfile {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            SeccompProfile::Curated => serializer.serialize_str("curated"),
            SeccompProfile::Lists(lists) => lists.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for SeccompProfile {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{self, MapAccess, Visitor};

        struct SeccompProfileVisitor;

        impl<'de> Visitor<'de> for SeccompProfileVisitor {
            type Value = SeccompProfile;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("the string \"curated\" or a seccomp allow/deny table")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<SeccompProfile, E> {
                match value {
                    "curated" => Ok(SeccompProfile::Curated),
                    other => Err(E::custom(format!(
                        "unknown seccomp policy {other:?}, expected \"curated\" or a table"
                    ))),
                }
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<SeccompProfile, A::Error> {
                SeccompLists::deserialize(de::value::MapAccessDeserializer::new(map))
                    .map(SeccompProfile::Lists)
            }
        }

        deserializer.deserialize_any(SeccompProfileVisitor)
    }
}

/// The table form of a seccomp policy: bare syscall names in `allow` or
/// `deny`, argument-conditioned entries in `allow-rule` or `deny-rule`, and
/// syscalls answered with an errno of their own in `errno`, a table of
/// syscall names to errno names. The allow and deny sides are mutually
/// exclusive; a table must set one side, and `errno` alone counts as the
/// deny side, since what it does is refuse. `curated = true` is a deny side
/// of its own, the curated roster, which the table's deny side extends and
/// `relax` takes entries out of.
///
/// `curated` and `errno` precede the two rule arrays so the serialized
/// table is valid TOML in field order, as [`HardeningProfile`] keeps its
/// own.
#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case", deny_unknown_fields, default)]
struct SeccompLists {
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    curated: bool,
    /// The syscalls whose curated entries are left out; see
    /// [`SeccompRules::relax`].
    #[serde(skip_serializing_if = "Vec::is_empty")]
    relax: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    allow: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    deny: Vec<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    errno: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    allow_rule: Vec<RuleProfile>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    deny_rule: Vec<RuleProfile>,
}

/// One argument-conditioned syscall entry: a syscall name and the argument
/// conditions its listed action requires (all of which must hold).
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct RuleProfile {
    syscall: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    arg: Vec<ArgProfile>,
}

/// One argument condition in a profile: an argument index, the width to
/// compare, the comparison, and a value. `mask` is set only for the
/// `masked-eq` comparison. The width is required rather than defaulted,
/// since neither width is a safe default.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct ArgProfile {
    index: u8,
    len: ArgLenProfile,
    op: ArgOp,
    value: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mask: Option<u64>,
}

/// The argument width in a profile.
#[derive(Serialize, Deserialize, Clone, Copy)]
#[serde(rename_all = "kebab-case")]
enum ArgLenProfile {
    Dword,
    Qword,
}

/// The comparison operator in a profile. `MaskedEq` takes its mask from the
/// entry's `mask` field.
#[derive(Serialize, Deserialize, Clone, Copy)]
#[serde(rename_all = "kebab-case")]
enum ArgOp {
    Eq,
    Ne,
    Ge,
    Gt,
    Le,
    Lt,
    MaskedEq,
}

/// Serializes a request through its profile form.
pub(crate) fn serialize<S: serde::Serializer>(
    request: &Request,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    HardeningProfile::from_request(request)
        .map_err(S::Error::custom)?
        .serialize(serializer)
}

/// Deserializes a request from its profile form.
pub(crate) fn deserialize<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Request, D::Error> {
    HardeningProfile::deserialize(deserializer)?
        .into_request()
        .map_err(D::Error::custom)
}

impl HardeningProfile {
    /// Lowers the profile into the in-memory request, resolving capability
    /// names for the host and rejecting a contradictory capability posture.
    fn into_request(self) -> Result<Request, String> {
        let capabilities = match (self.drop_caps, self.keep_caps) {
            (true, Some(_)) => {
                return Err(
                    "drop-caps and keep-caps cannot both be set in a hardening profile".to_string(),
                );
            }
            (true, None) => CapabilityPosture::Reduce(Vec::new()),
            (false, Some(names)) if names.is_empty() => {
                return Err("keep-caps is empty; use drop-caps = true to drop every \
                                capability"
                    .to_string());
            }
            (false, Some(names)) => CapabilityPosture::Reduce(
                names
                    .iter()
                    .map(|name| name.parse::<Capability>().map_err(|err| err.to_string()))
                    .collect::<Result<Vec<_>, _>>()?,
            ),
            (false, None) => CapabilityPosture::Keep,
        };

        let scope = LandlockScope::bits_of(
            self.landlock_scope
                .iter()
                .map(|name| name.parse::<LandlockScope>().map_err(|err| err.to_string()))
                .collect::<Result<Vec<_>, _>>()?,
        );

        let seccomp = self.seccomp.map(SeccompProfile::into_policy).transpose()?;

        let landlock = self
            .landlock_fs
            .into_iter()
            .map(|grant| Grant {
                access: grant.access,
                path: grant.path,
            })
            .collect();

        let landlock_net = self
            .landlock_net
            .into_iter()
            .map(|grant| NetGrant {
                access: grant.access,
                port: grant.port,
            })
            .collect();

        Ok(Request {
            landlock,
            landlock_net,
            scope,
            resolve_unix: self.resolve_unix,
            seccomp,
            seccomp_reports: self.seccomp_reports,
            capabilities,
        })
    }

    /// Raises the in-memory request into its profile form, rejecting the
    /// parts a profile cannot represent.
    fn from_request(request: &Request) -> Result<HardeningProfile, String> {
        let (drop_caps, keep_caps) = match request.kept_capabilities() {
            None => (false, None),
            Some([]) => (true, None),
            Some(caps) => (
                false,
                Some(caps.iter().map(|cap| cap.to_string()).collect()),
            ),
        };

        let landlock_scope = request.scopes().map(|scope| scope.to_string()).collect();

        let seccomp = request
            .seccomp
            .as_ref()
            .map(SeccompProfile::from_policy)
            .transpose()?;

        let landlock_fs = request
            .landlock
            .iter()
            .map(|grant| GrantProfile {
                access: grant.access,
                path: grant.path.clone(),
            })
            .collect();

        let landlock_net = request
            .landlock_net
            .iter()
            .map(|grant| NetGrantProfile {
                access: grant.access,
                port: grant.port,
            })
            .collect();

        Ok(HardeningProfile {
            drop_caps,
            keep_caps,
            landlock_scope,
            resolve_unix: request.resolve_unix,
            seccomp_reports: request.seccomp_reports,
            seccomp,
            landlock_fs,
            landlock_net,
        })
    }
}

impl SeccompProfile {
    /// Resolves the profile's seccomp policy to a [`SeccompPolicy`],
    /// translating syscall names to numbers for the host architecture.
    fn into_policy(self) -> Result<SeccompPolicy, String> {
        let lists = match self {
            SeccompProfile::Curated => SeccompLists {
                curated: true,
                ..SeccompLists::default()
            },
            SeccompProfile::Lists(lists) => lists,
        };
        Ok(SeccompPolicy::Rules(lists.into_rules()?))
    }

    /// Raises a [`SeccompPolicy`] into its profile form, rejecting a
    /// precompiled program and any rules a profile cannot express — a
    /// custom action, or a shape that is neither a plain allow- nor
    /// denylist.
    fn from_policy(policy: &SeccompPolicy) -> Result<SeccompProfile, String> {
        match policy {
            SeccompPolicy::Rules(rules) if rules.is_plain_curated() => Ok(SeccompProfile::Curated),
            SeccompPolicy::Rules(rules) => {
                Ok(SeccompProfile::Lists(SeccompLists::from_rules(rules)?))
            }
            SeccompPolicy::Program(_) => {
                Err("a precompiled seccomp program cannot be represented in a profile".to_string())
            }
        }
    }
}

impl SeccompLists {
    /// Lowers the table into a [`SeccompRules`], choosing the allow or deny
    /// side and attaching each entry's argument conditions. A table that
    /// sets both sides, or neither, is rejected.
    fn into_rules(self) -> Result<SeccompRules, String> {
        let allow_side = !self.allow.is_empty() || !self.allow_rule.is_empty();
        let deny_side = self.curated || !self.deny.is_empty() || !self.deny_rule.is_empty();
        let (mut rules, rule_profiles) = match (allow_side, deny_side) {
            (true, true) if self.curated => {
                return Err("the curated roster is a deny side, which an allow side \
                                cannot extend"
                    .to_string());
            }
            (true, true) => {
                return Err(
                    "a seccomp profile cannot set both an allow and a deny side".to_string()
                );
            }
            (false, false) if self.errno.is_empty() => {
                return Err("a seccomp table lists no syscalls; set allow, allow-rule, \
                                deny, deny-rule, errno, or curated"
                    .to_string());
            }
            (true, false) => (
                SeccompRules::allowing(resolve_syscalls(&self.allow)?),
                self.allow_rule,
            ),
            // The deny side, the curated roster's or the table's own,
            // including a table whose only entries are errnos: what those
            // do is refuse, and everything else runs.
            (false, _) => {
                let base = match self.curated {
                    true => SeccompRules::curated(),
                    false => SeccompRules::denying([]),
                };
                let denied = resolve_syscalls(&self.deny)?;
                let rules = denied
                    .into_iter()
                    .fold(base, |rules, syscall| rules.rule(syscall, []));
                (rules, self.deny_rule)
            }
        };
        for profile in rule_profiles {
            let syscall = resolve_syscall(&profile.syscall)?;
            let conditions = profile
                .arg
                .iter()
                .map(ArgProfile::to_arg)
                .collect::<Result<Vec<_>, _>>()?;
            rules = rules.rule(syscall, conditions);
        }
        for (syscall, errno) in &self.errno {
            rules = rules.errno_for(resolve_syscall(syscall)?, resolve_errno(errno)?);
        }
        if !self.relax.is_empty() && !self.curated {
            return Err(
                "relax takes entries out of the curated roster, which this table \
                            does not start from (curated = true)"
                    .to_string(),
            );
        }
        for syscall in &self.relax {
            rules = rules.relax(resolve_syscall(syscall)?);
        }
        Ok(rules)
    }

    /// Raises a [`SeccompRules`] into its table form, partitioning the
    /// listed syscalls into bare names and argument-conditioned entries.
    /// Rejects a policy with a custom action, which a profile cannot name.
    ///
    /// A rule set listing no syscall at all is rejected here for the same
    /// reason. The table tells its allow side from its deny side by which
    /// of them is non-empty, so a policy with neither has no table that
    /// says which it was — it renders as a bare `[hardening.seccomp]` that
    /// [`into_rules`](SeccompLists::into_rules) then refuses. Reporting it
    /// on the way out is what keeps the promise that a policy a profile
    /// cannot express is a serialization error rather than a document that
    /// will not read back.
    fn from_rules(rules: &SeccompRules) -> Result<SeccompLists, String> {
        let errno = rules
            .errnos
            .iter()
            .map(|(&syscall, &errno)| Ok((name_syscall(syscall)?, name_errno(errno)?)))
            .collect::<Result<BTreeMap<_, _>, String>>()?;
        if !rules.relaxed.is_empty() && !rules.curated {
            return Err(
                "relaxed syscalls are the curated roster's, and these rules do not \
                     start from it"
                    .to_string(),
            );
        }
        let relax = rules
            .relaxed
            .iter()
            .map(|&syscall| name_syscall(syscall))
            .collect::<Result<Vec<_>, String>>()?;
        // A table that answers syscalls with an errno and lists none reads
        // back as a denylist, so that one shape is representable, and so
        // does the curated roster with no listing of the caller's.
        if rules.rules.is_empty()
            && (!errno.is_empty() || rules.curated)
            && rules.default_action == SeccompAction::Allow
            && rules.listed_action == SeccompAction::Errno(EPERM)
        {
            return Ok(SeccompLists {
                curated: rules.curated,
                relax,
                errno,
                ..SeccompLists::default()
            });
        }
        if rules.rules.is_empty() {
            return Err(
                "a seccomp policy listing no syscall cannot be represented in a \
                            profile: the table names its side by listing one"
                    .to_string(),
            );
        }
        let mut bare: Vec<String> = Vec::new();
        let mut rule_profiles: Vec<RuleProfile> = Vec::new();
        for rule in &rules.rules {
            let syscall = name_syscall(rule.syscall)?;
            if rule.conditions.is_empty() {
                bare.push(syscall);
            } else {
                rule_profiles.push(RuleProfile {
                    syscall,
                    arg: rule.conditions.iter().map(ArgProfile::from_arg).collect(),
                });
            }
        }
        match (rules.default_action, rules.listed_action) {
            (SeccompAction::Allow, SeccompAction::Errno(EPERM)) => Ok(SeccompLists {
                curated: rules.curated,
                relax,
                deny: bare,
                deny_rule: rule_profiles,
                errno,
                ..SeccompLists::default()
            }),
            // The curated roster is a deny side, so rules that start from it
            // and allow what they list have no table to say so.
            (SeccompAction::Errno(EPERM), SeccompAction::Allow) if !rules.curated => {
                Ok(SeccompLists {
                    allow: bare,
                    allow_rule: rule_profiles,
                    errno,
                    ..SeccompLists::default()
                })
            }
            _ => Err(
                "a seccomp policy with custom actions cannot be represented in a profile"
                    .to_string(),
            ),
        }
    }
}

impl ArgProfile {
    /// Lowers one profile argument condition to a [`SeccompArg`], checking
    /// that `mask` is present exactly when the comparison is `masked-eq`.
    ///
    /// The names and the mask rule are also [`SeccompArgLen`]'s `FromStr` and
    /// [`SeccompCompare::named`], which read a condition from text. The
    /// profile keeps serde enums of its own, which write the names back as
    /// well as read them; `a_profiles_condition_reads_as_text_does` holds the
    /// two to one answer.
    fn to_arg(&self) -> Result<SeccompArg, String> {
        let len = match self.len {
            ArgLenProfile::Dword => SeccompArgLen::Dword,
            ArgLenProfile::Qword => SeccompArgLen::Qword,
        };
        let compare = match self.op {
            ArgOp::MaskedEq => {
                let mask = self
                    .mask
                    .ok_or_else(|| "op = \"masked-eq\" requires a mask".to_string())?;
                SeccompCompare::MaskedEq(mask)
            }
            other => {
                if self.mask.is_some() {
                    return Err("mask is only valid with op = \"masked-eq\"".to_string());
                }
                match other {
                    ArgOp::Eq => SeccompCompare::Eq,
                    ArgOp::Ne => SeccompCompare::Ne,
                    ArgOp::Ge => SeccompCompare::Ge,
                    ArgOp::Gt => SeccompCompare::Gt,
                    ArgOp::Le => SeccompCompare::Le,
                    ArgOp::Lt => SeccompCompare::Lt,
                    ArgOp::MaskedEq => unreachable!("masked-eq handled above"),
                }
            }
        };
        Ok(SeccompArg::new(self.index, len, compare, self.value))
    }

    /// Raises one [`SeccompArg`] into its profile form.
    fn from_arg(arg: &SeccompArg) -> ArgProfile {
        let len = match arg.len {
            SeccompArgLen::Dword => ArgLenProfile::Dword,
            SeccompArgLen::Qword => ArgLenProfile::Qword,
        };
        let (op, mask) = match arg.compare {
            SeccompCompare::Eq => (ArgOp::Eq, None),
            SeccompCompare::Ne => (ArgOp::Ne, None),
            SeccompCompare::Ge => (ArgOp::Ge, None),
            SeccompCompare::Gt => (ArgOp::Gt, None),
            SeccompCompare::Le => (ArgOp::Le, None),
            SeccompCompare::Lt => (ArgOp::Lt, None),
            SeccompCompare::MaskedEq(mask) => (ArgOp::MaskedEq, Some(mask)),
        };
        ArgProfile {
            index: arg.index,
            len,
            op,
            value: arg.value,
            mask,
        }
    }
}

/// Resolves syscall names to their numbers for the host architecture.
fn resolve_syscalls(names: &[String]) -> Result<Vec<i64>, String> {
    names.iter().map(|name| resolve_syscall(name)).collect()
}

/// Resolves one syscall name to its number for the host architecture.
fn resolve_syscall(name: &str) -> Result<i64, String> {
    SeccompRules::syscall(name).ok_or_else(|| format!("unknown syscall {name:?}"))
}

/// Resolves an errno name, such as `ENOSYS`, to its number, in any letter
/// case. A profile names an errno and does not number one.
fn resolve_errno(name: &str) -> Result<u16, String> {
    super::seccomp::errno_named(name).ok_or_else(|| format!("unknown errno {name:?}"))
}

/// Names one errno, for serialization.
fn name_errno(errno: u16) -> Result<String, String> {
    syscalls::Errno::new(i32::from(errno))
        .name()
        .map(str::to_string)
        .ok_or_else(|| format!("errno {errno} has no name a profile can spell"))
}

/// Names one syscall number for the host architecture, for serialization.
fn name_syscall(number: i64) -> Result<String, String> {
    usize::try_from(number)
        .ok()
        .and_then(Sysno::new)
        .map(|sysno| sysno.name().to_string())
        .ok_or_else(|| format!("syscall number {number} has no name on this architecture"))
}

/// The tables of the `[hardening]` profile this module spells, each at the
/// key path a rendering names it by and with the keys its type declares, for
/// the test that holds the profile fixture to rendering every key. An argument
/// condition is placed under `allow-rule`, where the fixture states a mask.
#[cfg(test)]
pub(crate) fn profile_tables() -> [(&'static str, &'static [&'static str]); 6] {
    use crate::spec::fixture::declared_keys;
    [
        ("hardening", declared_keys::<HardeningProfile>()),
        ("hardening.landlock-fs[]", declared_keys::<GrantProfile>()),
        (
            "hardening.landlock-net[]",
            declared_keys::<NetGrantProfile>(),
        ),
        ("hardening.seccomp", declared_keys::<SeccompLists>()),
        (
            "hardening.seccomp.deny-rule[]",
            declared_keys::<RuleProfile>(),
        ),
        (
            "hardening.seccomp.allow-rule[].arg[]",
            declared_keys::<ArgProfile>(),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use crate::CageBuilder;

    #[test]
    fn the_documented_hardening_table_parses_and_round_trips() {
        // The example the profile adapter's documentation shows, with the keys
        // a sandbox needs around it.
        let profile = r#"
rootfs = "/srv/rootfs"
command = "/bin/sh"

[hardening]
drop-caps = true
landlock-scope = ["signal"]

[hardening.seccomp]
allow = ["execve", "read", "write", "exit_group"]
errno = { clone3 = "ENOSYS" }

[[hardening.seccomp.allow-rule]]
syscall = "ioctl"
[[hardening.seccomp.allow-rule.arg]]
index = 1
len = "dword"
op = "eq"
value = 21523
"#;
        let builder: CageBuilder = toml::from_str(profile).expect("the example parses");
        let written = toml::to_string(&builder).expect("the profile serializes");
        assert!(
            written.contains("landlock-scope = [\"signal\"]"),
            "{written}"
        );
        assert!(written.contains("clone3 = \"ENOSYS\""), "{written}");
        let reread: CageBuilder = toml::from_str(&written).expect("it reads back");
        assert_eq!(toml::to_string(&reread).unwrap(), written);
    }

    /// An errno with no name, such as 200, is refused where a profile is
    /// written: a profile names an errno, and could not read a number back.
    #[test]
    fn an_errno_with_no_name_is_refused_in_a_written_profile() {
        use crate::{SeccompPolicy, SeccompRules};

        let clone3 = SeccompRules::syscall("clone3").expect("clone3 has a number");
        let builder = crate::Cage::builder()
            .rootfs("/srv/rootfs")
            .command("/bin/sh")
            .seccomp(SeccompPolicy::Rules(
                SeccompRules::curated().errno_for(clone3, 200),
            ));
        let err = toml::to_string(&builder).expect_err("errno 200 has no name");
        assert!(
            err.to_string()
                .contains("errno 200 has no name a profile can spell"),
            "{err}"
        );
    }

    #[test]
    fn an_errno_table_alone_is_a_denylist() {
        let profile = r#"
rootfs = "/srv/rootfs"
command = "/bin/sh"

[hardening.seccomp]
errno = { clone3 = "enosys" }
"#;
        let builder: CageBuilder = toml::from_str(profile).expect("an errno alone parses");
        let written = toml::to_string(&builder).unwrap();
        assert!(written.contains("clone3 = \"ENOSYS\""), "{written}");
        assert!(!written.contains("allow"), "{written}");
    }

    /// The seccomp policy a profile's `[hardening.seccomp]` value reads as, and
    /// the profile it writes back.
    #[cfg(target_pointer_width = "64")]
    fn seccomp_round_trip(value: &str) -> (crate::SeccompPolicy, String) {
        let profile =
            format!("rootfs = \"/r\"\ncommand = \"/c\"\n[hardening]\nseccomp = {value}\n");
        let builder: CageBuilder = toml::from_str(&profile).expect("the profile parses");
        let written = toml::to_string(&builder).expect("the profile serializes");
        let policy = builder.get_seccomp().expect("a policy").clone();
        (policy, written)
    }

    // Names its syscalls by libc's numbers, the `i64` a rule takes on a 64-bit
    // target alone.
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn the_curated_roster_reads_and_writes_by_name() {
        use crate::{SeccompPolicy, SeccompRules};

        // The string, and the table naming the roster and nothing else, are
        // the plain roster, which writes back as the string.
        for value in ["\"curated\"", "{ curated = true }"] {
            let (policy, written) = seccomp_round_trip(value);
            let SeccompPolicy::Rules(rules) = policy else {
                panic!("the curated roster is a rule set");
            };
            assert_eq!(
                format!("{rules:?}"),
                format!("{:?}", SeccompRules::curated())
            );
            assert!(written.contains("seccomp = \"curated\""), "{written}");
        }

        // An extended roster writes the table, naming the roster rather than
        // listing it, so a later release's additions reach the profile.
        let (policy, written) = seccomp_round_trip(
            "{ curated = true, deny = [\"sethostname\"], errno = { io_uring_setup = \"ENOSYS\" } }",
        );
        assert_eq!(
            format!("{policy:?}"),
            format!(
                "{:?}",
                SeccompPolicy::Rules(
                    SeccompRules::curated()
                        .rule(libc::SYS_sethostname, [])
                        .errno_for(libc::SYS_io_uring_setup, libc::ENOSYS as u16)
                )
            )
        );
        assert!(written.contains("curated = true"), "{written}");
        assert!(written.contains("deny = [\"sethostname\"]"), "{written}");
        assert!(
            !written.contains("mount"),
            "the roster was listed out: {written}"
        );
        let reread: CageBuilder = toml::from_str(&written).expect("it reads back");
        assert_eq!(toml::to_string(&reread).unwrap(), written);
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn a_relaxed_roster_reads_and_writes_by_name() {
        use crate::{SeccompPolicy, SeccompRules};

        let (policy, written) =
            seccomp_round_trip("{ curated = true, relax = [\"unshare\", \"ptrace\"] }");
        assert_eq!(
            format!("{policy:?}"),
            format!(
                "{:?}",
                SeccompPolicy::Rules(
                    SeccompRules::curated()
                        .relax(libc::SYS_ptrace)
                        .relax(libc::SYS_unshare)
                )
            )
        );
        assert!(written.contains("curated = true"), "{written}");
        assert!(written.contains("relax = ["), "{written}");
        let reread: CageBuilder = toml::from_str(&written).expect("it reads back");
        assert_eq!(toml::to_string(&reread).unwrap(), written);
        // A relaxation is the roster's, so a table without it is refused.
        let profile = "rootfs = \"/r\"\ncommand = \"/c\"\n[hardening.seccomp]\n\
                       deny = [\"ptrace\"]\nrelax = [\"ptrace\"]\n";
        let err = toml::from_str::<CageBuilder>(profile).unwrap_err();
        assert!(err.to_string().contains("curated roster"), "{err}");
    }

    #[test]
    fn the_curated_roster_is_a_deny_side_only() {
        use crate::{SeccompAction, SeccompPolicy, SeccompRules};

        let profile = "rootfs = \"/r\"\ncommand = \"/c\"\n[hardening.seccomp]\n\
                       curated = true\nallow = [\"read\"]\n";
        let err = toml::from_str::<CageBuilder>(profile).unwrap_err();
        assert!(err.to_string().contains("curated roster"), "{err}");

        // Rules that start from the roster and change its actions have no
        // table to say so, and are refused rather than written as a plain list.
        for rules in [
            SeccompRules::curated().listed_action(SeccompAction::KillProcess),
            SeccompRules::curated()
                .default_action(SeccompAction::Errno(1))
                .listed_action(SeccompAction::Allow),
        ] {
            let builder = CageBuilder::default()
                .rootfs("/r")
                .seccomp(SeccompPolicy::Rules(rules));
            assert!(toml::to_string(&builder).is_err());
        }
    }

    #[test]
    fn a_profiles_condition_reads_as_text_does() {
        use serde::Deserialize as _;

        use super::{ArgLenProfile, ArgOp, ArgProfile};
        use crate::{SeccompArgLen, SeccompCompare, SeccompCompareError};

        let read = |name| serde::de::value::StrDeserializer::<serde::de::value::Error>::new(name);
        let condition = |len, op, mask| ArgProfile {
            index: 0,
            len,
            op,
            value: 0,
            mask,
        };
        for name in ["dword", "qword", "Dword", "word"] {
            let profile = ArgLenProfile::deserialize(read(name))
                .ok()
                .map(|len| condition(len, ArgOp::Eq, None).to_arg().unwrap().len);
            assert_eq!(profile, name.parse::<SeccompArgLen>().ok(), "{name}");
        }
        // Each reading as: not a name, a name the mask does not fit, or the
        // comparison.
        for name in [
            "eq",
            "ne",
            "ge",
            "gt",
            "le",
            "lt",
            "masked-eq",
            "EQ",
            "masked_eq",
        ] {
            for mask in [None, Some(3)] {
                let profile = ArgOp::deserialize(read(name)).ok().map(|op| {
                    condition(ArgLenProfile::Qword, op, mask)
                        .to_arg()
                        .ok()
                        .map(|arg| arg.compare)
                });
                let text = match SeccompCompare::named(name, mask) {
                    Err(SeccompCompareError::Unknown { .. }) => None,
                    Err(_) => Some(None),
                    Ok(compare) => Some(Some(compare)),
                };
                assert_eq!(profile, text, "{name} {mask:?}");
            }
        }
    }

    #[test]
    fn an_unknown_errno_or_scope_is_refused() {
        // A profile names an errno and does not number one, so no table can
        // spell zero or a number past the range a failed syscall reports.
        for profile in [
            "rootfs = \"/r\"\ncommand = \"/c\"\n[hardening.seccomp]\nerrno = { clone3 = \"ENOPE\" }\n",
            "rootfs = \"/r\"\ncommand = \"/c\"\n[hardening.seccomp]\nerrno = { clone3 = \"0\" }\n",
            "rootfs = \"/r\"\ncommand = \"/c\"\n[hardening.seccomp]\nerrno = { getpid = \"4096\" }\n",
            "rootfs = \"/r\"\ncommand = \"/c\"\n[hardening]\nlandlock-scope = [\"signals\"]\n",
        ] {
            assert!(toml::from_str::<CageBuilder>(profile).is_err(), "{profile}");
        }
    }
}
