//! The seccomp flags' values, and the policy they compose: the syscalls
//! `--seccomp-allow` and `--seccomp-deny` name, the argument conditions of
//! their `-rule` forms, `--seccomp-errno`'s answers, and how the result joins
//! the policy a profile or the curated roster sets.

use ferroday_cage::{SeccompArg, SeccompArgLen, SeccompCompare, SeccompPolicy, SeccompRules};

/// Parses a `--seccomp` value, which selects the curated posture.
pub(super) fn parse_seccomp(value: &str, curated: &mut bool) -> Result<(), String> {
    match value {
        "curated" => {
            *curated = true;
            Ok(())
        }
        other => Err(format!(
            "--seccomp accepts 'curated', not {other:?}; name syscalls with \
             --seccomp-allow/--seccomp-deny or condition them with \
             --seccomp-allow-rule/--seccomp-deny-rule"
        )),
    }
}

/// Appends the comma-separated syscall names in `value` to `target`, resolved
/// to their numbers for the host architecture.
///
/// A value that names no syscall is refused, as `--seccomp-allow-rule ""` is.
/// It is almost always a variable that was never set, as in
/// `--seccomp-allow "$SYSCALLS"`, and reading it as an empty list would launch
/// without the filter the flag asked for, or under a profile's in its place.
pub(super) fn parse_seccomp_names(
    flag: &str,
    value: &str,
    target: &mut Vec<i64>,
) -> Result<(), String> {
    let names: Vec<&str> = value
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .collect();
    if names.is_empty() {
        return Err(format!(
            "{flag} requires at least one syscall name, and {value:?} names none; an empty \
             value is what an unset variable expands to"
        ));
    }
    for name in names {
        target.push(resolve_syscall_name(flag, name)?);
    }
    Ok(())
}

/// Parses one `--seccomp-*-rule` value into a syscall number and its argument
/// conditions.
///
/// The value is a syscall name followed by comma-separated conditions, each a
/// space-separated set of `key=value` pairs mirroring a profile's `arg` entry:
/// `arg` (0 through 5, the entry's `index`), `len` (`dword` or `qword`), `op`
/// (`eq`, `ne`, `ge`, `gt`, `le`, `lt`, or `masked-eq`), `value`, and `mask`
/// (required only for `masked-eq`). Values are decimal or `0x`-prefixed hexadecimal. A rule
/// without conditions lists the syscall unconditionally.
pub(super) fn parse_seccomp_rule(
    flag: &str,
    value: &str,
) -> Result<(i64, Vec<SeccompArg>), String> {
    let value = value.trim();
    let (name, rest) = match value.split_once(char::is_whitespace) {
        Some((name, rest)) => (name, rest.trim()),
        None => (value, ""),
    };
    if name.is_empty() {
        return Err(format!("{flag} requires a syscall name"));
    }
    let syscall = resolve_syscall_name(flag, name)?;
    let conditions = rest
        .split(',')
        .map(str::trim)
        .filter(|clause| !clause.is_empty())
        .map(|clause| parse_seccomp_condition(flag, clause))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((syscall, conditions))
}

/// Parses one `key=value` condition clause into a [`SeccompArg`].
fn parse_seccomp_condition(flag: &str, clause: &str) -> Result<SeccompArg, String> {
    let mut index: Option<u8> = None;
    let mut len: Option<SeccompArgLen> = None;
    let mut op: Option<String> = None;
    let mut value: Option<u64> = None;
    let mut mask: Option<u64> = None;

    for field in clause.split_whitespace() {
        let (key, raw) = field
            .split_once('=')
            .ok_or_else(|| format!("{flag}: expected key=value, not {field:?}"))?;
        match key {
            "arg" => {
                // A syscall has six argument registers; the library rejects a
                // larger index at build, but a parse-time check reports it
                // where the other usage errors are reported.
                let parsed = raw
                    .parse::<u8>()
                    .ok()
                    .filter(|index| *index <= 5)
                    .ok_or_else(|| format!("{flag}: arg must be 0 through 5, not {raw:?}"))?;
                index = Some(parsed);
            }
            "len" => {
                len = Some(match raw {
                    "dword" => SeccompArgLen::Dword,
                    "qword" => SeccompArgLen::Qword,
                    other => {
                        return Err(format!("{flag}: len must be dword or qword, not {other:?}"));
                    }
                });
            }
            "op" => op = Some(raw.to_string()),
            "value" => value = Some(parse_u64_literal(flag, "value", raw)?),
            "mask" => mask = Some(parse_u64_literal(flag, "mask", raw)?),
            other => return Err(format!("{flag}: unknown condition key {other:?}")),
        }
    }

    let index = index.ok_or_else(|| format!("{flag}: a condition needs arg="))?;
    let len = len.ok_or_else(|| format!("{flag}: a condition needs len= (dword or qword)"))?;
    let op = op.ok_or_else(|| format!("{flag}: a condition needs op="))?;
    let value = value.ok_or_else(|| format!("{flag}: a condition needs value="))?;

    // The mask belongs to masked-eq alone: required there, rejected elsewhere,
    // the same rule the profile applies.
    let compare = match op.as_str() {
        "masked-eq" => SeccompCompare::MaskedEq(
            mask.ok_or_else(|| format!("{flag}: op=masked-eq needs mask="))?,
        ),
        simple => {
            if mask.is_some() {
                return Err(format!("{flag}: mask= is only valid with op=masked-eq"));
            }
            match simple {
                "eq" => SeccompCompare::Eq,
                "ne" => SeccompCompare::Ne,
                "ge" => SeccompCompare::Ge,
                "gt" => SeccompCompare::Gt,
                "le" => SeccompCompare::Le,
                "lt" => SeccompCompare::Lt,
                other => {
                    return Err(format!(
                        "{flag}: op must be eq, ne, ge, gt, le, lt, or masked-eq, not {other:?}"
                    ));
                }
            }
        }
    };

    Ok(SeccompArg::new(index, len, compare, value))
}

/// Parses a decimal or `0x`-prefixed hexadecimal `u64` for a condition field.
pub(super) fn parse_u64_literal(flag: &str, field: &str, raw: &str) -> Result<u64, String> {
    let parsed = match raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => raw.parse::<u64>(),
    };
    parsed.map_err(|_| format!("{flag}: {field} must be a number (decimal or 0x hex), not {raw:?}"))
}

/// Resolves a syscall name to its number for the host architecture, through
/// [`SeccompRules::syscall`], the table a profile's names resolve through.
fn resolve_syscall_name(flag: &str, name: &str) -> Result<i64, String> {
    SeccompRules::syscall(name).ok_or_else(|| format!("{flag}: unknown syscall {name:?}"))
}

/// Reconciles the seccomp flags into a single policy, or `None` when none were
/// given.
///
/// The curated roster is a deny-list, which the deny flags extend. An allow-list
/// and a deny-list are opposite postures and cannot be combined, the curated
/// roster included, the same constraint a profile enforces.
pub(super) fn assemble_seccomp(
    curated: bool,
    allow: Vec<i64>,
    deny: Vec<i64>,
    allow_rules: Vec<(i64, Vec<SeccompArg>)>,
    deny_rules: Vec<(i64, Vec<SeccompArg>)>,
) -> Result<Option<SeccompPolicy>, String> {
    let allow_side = !allow.is_empty() || !allow_rules.is_empty();
    let deny_side = !deny.is_empty() || !deny_rules.is_empty();

    if curated && allow_side {
        return Err(
            "--seccomp curated is a deny-list, which --seccomp-allow and \
             --seccomp-allow-rule cannot extend"
                .to_string(),
        );
    }
    if allow_side && deny_side {
        return Err(
            "--seccomp-allow/--seccomp-allow-rule cannot be combined with \
             --seccomp-deny/--seccomp-deny-rule"
                .to_string(),
        );
    }

    let (bare, rules) = if allow_side {
        (SeccompRules::allowing(allow), allow_rules)
    } else if curated {
        let rules = deny
            .into_iter()
            .fold(SeccompRules::curated(), |rules, syscall| {
                rules.rule(syscall, [])
            });
        (rules, deny_rules)
    } else if deny_side {
        (SeccompRules::denying(deny), deny_rules)
    } else {
        return Ok(None);
    };
    let policy = rules
        .into_iter()
        .fold(bare, |rules, (syscall, conditions)| {
            rules.rule(syscall, conditions)
        });
    Ok(Some(SeccompPolicy::Rules(policy)))
}

/// What the seccomp flags add to whichever policy stands, rather than
/// replacing it: `--seccomp-errno`'s answers and `--seccomp-relax`'s
/// relaxations.
#[derive(Debug, Default)]
pub(crate) struct Joining {
    /// The `--seccomp-errno` answers.
    pub(crate) errnos: Vec<(i64, u16)>,
    /// The syscalls `--seccomp-relax` takes out of the curated roster.
    pub(crate) relaxed: Vec<i64>,
}

impl Joining {
    /// Whether nothing joins.
    fn is_empty(&self) -> bool {
        self.errnos.is_empty() && self.relaxed.is_empty()
    }
}

/// The seccomp policy a launch sets, or `None` to leave the one it has.
///
/// `flags` is the policy the allow, deny and curated flags assembled, which
/// replaces a profile's as every flag given beside a profile overrides it.
/// `joining` joins whichever policy then stands: the flags', or else the
/// profile's, `beneath`. An errno beside a profile's allow-list therefore
/// answers its syscall without discarding the list, and a relaxation beside a
/// profile's curated roster relaxes it. With neither policy, the errnos make a
/// deny side of their own, refusing only what they name; a relaxation needs a
/// roster to relax. A precompiled program, which neither the flags nor a
/// profile spell, cannot be extended by either.
pub(crate) fn compose_seccomp(
    flags: Option<SeccompPolicy>,
    joining: Joining,
    beneath: Option<&SeccompPolicy>,
) -> Result<Option<SeccompPolicy>, String> {
    if joining.is_empty() {
        return Ok(flags);
    }
    let rules = match (flags, beneath) {
        (Some(SeccompPolicy::Rules(rules)), _) => rules,
        (None, Some(SeccompPolicy::Rules(rules))) => rules.clone(),
        (None, None) if joining.relaxed.is_empty() => SeccompRules::denying([]),
        (None, None) => {
            return Err(
                "--seccomp-relax relaxes the curated roster: give --seccomp curated, \
                        or a profile whose seccomp policy starts from it"
                    .to_string(),
            );
        }
        _ => {
            return Err(
                "--seccomp-errno and --seccomp-relax cannot be added to a precompiled seccomp \
                 program"
                    .to_string(),
            );
        }
    };
    let rules = joining
        .errnos
        .into_iter()
        .fold(rules, |rules, (syscall, errno)| {
            rules.errno_for(syscall, errno)
        });
    let rules = joining
        .relaxed
        .into_iter()
        .fold(rules, |rules, syscall| rules.relax(syscall));
    Ok(Some(SeccompPolicy::Rules(rules)))
}

/// Parses one `--seccomp-errno` value, `SYSCALL=ERRNO`, into the syscall's
/// number and the errno's.
///
/// The errno is read by [`SeccompRules::errno`]: a name such as `ENOSYS`, in
/// any letter case, through the table a profile's `errno` entries resolve
/// through, or a number a failed syscall can report. Zero is refused, since the
/// command would read it as a success the syscall never performed.
pub(super) fn parse_seccomp_errno(flag: &str, value: &str) -> Result<(i64, u16), String> {
    let (name, errno) = value
        .split_once('=')
        .ok_or_else(|| format!("{flag} expects SYSCALL=ERRNO, not {value:?}"))?;
    let syscall = resolve_syscall_name(flag, name.trim())?;
    let errno = errno.trim();
    let number = SeccompRules::errno(errno).ok_or_else(|| {
        format!(
            "{flag}: {errno:?} is not an errno a syscall can fail with; name one, such as \
             ENOSYS, or give its number, from 1 to 4095"
        )
    })?;
    Ok((syscall, number))
}

/// Helpers the unit tests of the seccomp flags, and the launch's, share:
/// a syscall's number by its name.
#[cfg(test)]
pub(super) mod fixture {
    use super::resolve_syscall_name;

    /// The syscall number for a name on the host, for test expectations.
    pub(crate) fn sysno(name: &str) -> i64 {
        resolve_syscall_name("--test", name).expect("a known syscall name")
    }
}

#[cfg(test)]
mod tests {
    use ferroday_cage::Restriction;

    use super::fixture::sysno;
    use super::*;
    use crate::args::fixture::run_options;

    #[test]
    fn seccomp_names_resolve_and_accumulate() {
        let mut target = Vec::new();
        parse_seccomp_names("--seccomp-allow", "read, write ,exit_group", &mut target).unwrap();
        assert_eq!(
            target,
            vec![sysno("read"), sysno("write"), sysno("exit_group")]
        );
        parse_seccomp_names("--seccomp-allow", "ioctl", &mut target).unwrap();
        assert_eq!(target.last(), Some(&sysno("ioctl")));
    }

    #[test]
    fn seccomp_rule_parses_a_simple_condition() {
        let (syscall, conditions) = parse_seccomp_rule(
            "--seccomp-allow-rule",
            "ioctl arg=1 len=dword op=eq value=0x5413",
        )
        .unwrap();
        assert_eq!(syscall, sysno("ioctl"));
        assert_eq!(conditions, vec![SeccompArg::eq_dword(1, 0x5413)]);
    }

    #[test]
    fn seccomp_rule_parses_masked_eq_and_decimal() {
        let (syscall, conditions) = parse_seccomp_rule(
            "--seccomp-allow-rule",
            "clone arg=0 len=qword op=masked-eq value=0 mask=268435456",
        )
        .unwrap();
        assert_eq!(syscall, sysno("clone"));
        assert_eq!(
            conditions,
            vec![SeccompArg::masked_eq_qword(0, 0x1000_0000, 0)]
        );
    }

    #[test]
    fn seccomp_rule_parses_anded_conditions() {
        let (_, conditions) = parse_seccomp_rule(
            "--seccomp-deny-rule",
            "socket arg=0 len=dword op=eq value=2, arg=1 len=dword op=eq value=1",
        )
        .unwrap();
        assert_eq!(
            conditions,
            vec![SeccompArg::eq_dword(0, 2), SeccompArg::eq_dword(1, 1)]
        );
    }

    #[test]
    fn seccomp_rule_without_conditions_lists_the_syscall() {
        let (syscall, conditions) = parse_seccomp_rule("--seccomp-deny-rule", "ptrace").unwrap();
        assert_eq!(syscall, sysno("ptrace"));
        assert!(conditions.is_empty());
    }

    #[test]
    fn seccomp_rule_reads_each_comparison_by_its_name() {
        for (op, compare) in [
            ("eq", SeccompCompare::Eq),
            ("ne", SeccompCompare::Ne),
            ("ge", SeccompCompare::Ge),
            ("gt", SeccompCompare::Gt),
            ("le", SeccompCompare::Le),
            ("lt", SeccompCompare::Lt),
        ] {
            let (_, conditions) = parse_seccomp_rule(
                "--seccomp-allow-rule",
                &format!("ioctl arg=1 len=qword op={op} value=7"),
            )
            .unwrap();
            assert_eq!(
                conditions,
                vec![SeccompArg::new(1, SeccompArgLen::Qword, compare, 7)],
                "{op}"
            );
        }
        let refused = |rule: &str| parse_seccomp_rule("--seccomp-deny-rule", rule).unwrap_err();
        assert_eq!(
            refused("ioctl arg=1 len=Dword op=eq value=1"),
            "--seccomp-deny-rule: len must be dword or qword, not \"Dword\""
        );
        assert_eq!(
            refused("ioctl arg=1 len=dword op=EQ value=1"),
            "--seccomp-deny-rule: op must be eq, ne, ge, gt, le, lt, or masked-eq, not \"EQ\""
        );
        assert_eq!(
            refused("clone arg=0 len=qword op=masked-eq value=0"),
            "--seccomp-deny-rule: op=masked-eq needs mask="
        );
        assert_eq!(
            refused("ioctl arg=1 len=dword op=ne value=1 mask=3"),
            "--seccomp-deny-rule: mask= is only valid with op=masked-eq"
        );
    }

    #[test]
    fn seccomp_rule_rejects_malformed_conditions() {
        let cases = [
            ("ioctl arg=1 op=eq value=1", "len"),     // missing width
            ("ioctl len=dword op=eq value=1", "arg"), // missing index
            ("ioctl arg=1 len=dword value=1", "op"),  // missing op
            ("ioctl arg=1 len=dword op=eq", "value"), // missing value
            ("ioctl arg=1 len=dword op=eq value=1 mask=3", "masked-eq"), // stray mask
            ("clone arg=0 len=qword op=masked-eq value=0", "mask"), // masked-eq needs mask
            ("ioctl arg=9 len=dword op=eq value=1", "0 through 5"), // bad index
            ("ioctl arg=1 len=word op=eq value=1", "dword"), // bad width
            ("ioctl arg=1 len=dword op=lol value=1", "op must be"), // bad op
            ("ioctl arg=1 len=dword op=eq value=xyz", "number"), // bad value
            ("ioctl arg=1 len=dword eq value=1", "key=value"), // bare token
            (
                "ioctl arg=1 len=dword op=eq value=1 extra=2",
                "unknown condition key",
            ),
            ("nope arg=1 len=dword op=eq value=1", "unknown syscall"),
        ];
        for (input, needle) in cases {
            let err = parse_seccomp_rule("--seccomp-allow-rule", input)
                .expect_err(&format!("{input:?} must be rejected"));
            assert!(
                err.contains(needle),
                "error {err:?} for {input:?} should mention {needle:?}"
            );
        }
    }

    #[test]
    fn u64_literals_accept_decimal_and_hex() {
        assert_eq!(parse_u64_literal("--f", "value", "42").unwrap(), 42);
        assert_eq!(parse_u64_literal("--f", "value", "0x2a").unwrap(), 42);
        assert_eq!(parse_u64_literal("--f", "value", "0X2A").unwrap(), 42);
        assert!(parse_u64_literal("--f", "value", "").is_err());
        assert!(parse_u64_literal("--f", "value", "0xzz").is_err());
    }

    #[test]
    fn assemble_seccomp_reconciles_the_flags() {
        // Nothing given: no policy.
        assert!(
            assemble_seccomp(false, vec![], vec![], vec![], vec![])
                .unwrap()
                .is_none()
        );
        // Curated alone is the roster, and beside a deny side extends it.
        let curated = |policy: Option<SeccompPolicy>| match policy {
            Some(SeccompPolicy::Rules(rules)) => format!("{rules:?}"),
            other => panic!("expected rules, got {other:?}"),
        };
        assert_eq!(
            curated(assemble_seccomp(true, vec![], vec![], vec![], vec![]).unwrap()),
            format!("{:?}", SeccompRules::curated()),
        );
        let condition = SeccompArg::eq_dword(0, 2);
        assert_eq!(
            curated(
                assemble_seccomp(
                    true,
                    vec![],
                    vec![sysno("acct")],
                    vec![],
                    vec![(sysno("socket"), vec![condition])],
                )
                .unwrap()
            ),
            format!(
                "{:?}",
                SeccompRules::curated()
                    .rule(sysno("acct"), [])
                    .rule(sysno("socket"), [condition])
            ),
        );
        // An allow side (bare plus a rule) yields Rules.
        assert!(matches!(
            assemble_seccomp(
                false,
                vec![sysno("read")],
                vec![],
                vec![(sysno("ioctl"), vec![SeccompArg::eq_dword(1, 0x5413)])],
                vec![],
            )
            .unwrap(),
            Some(SeccompPolicy::Rules(_))
        ));
    }

    #[test]
    fn assemble_seccomp_rejects_contradictions() {
        // The curated roster is a deny side, which an allow side cannot
        // extend.
        assert!(
            assemble_seccomp(true, vec![sysno("read")], vec![], vec![], vec![])
                .unwrap_err()
                .contains("curated")
        );
        // An allow side and a deny side cannot be combined.
        assert!(
            assemble_seccomp(
                false,
                vec![sysno("read")],
                vec![sysno("write")],
                vec![],
                vec![]
            )
            .unwrap_err()
            .contains("cannot be combined")
        );
    }

    #[test]
    fn seccomp_errnos_join_a_policy_or_make_one() {
        // By name in any case, or by number.
        assert_eq!(
            parse_seccomp_errno("--seccomp-errno", "clone3=enosys"),
            Ok((sysno("clone3"), 38)),
        );
        assert_eq!(
            parse_seccomp_errno("--seccomp-errno", "clone3=38"),
            Ok((sysno("clone3"), 38)),
        );
        for bad in ["clone3", "clone3=ENOPE", "nosuchcall=ENOSYS"] {
            assert!(
                parse_seccomp_errno("--seccomp-errno", bad).is_err(),
                "{bad}"
            );
        }
        // Only an errno a failed syscall can report. Zero answers a call with a
        // success it never performed, so `getpid=0` reports pid 0 and
        // `clone3=0` tells the parent it is the child; past 4095 the C library
        // reads the result as a value rather than a failure.
        for out_of_range in ["clone3=0", "getpid=4096", "getpid=65535", "getpid=-1"] {
            let error =
                parse_seccomp_errno("--seccomp-errno", out_of_range).expect_err(out_of_range);
            assert!(error.contains("1 to 4095"), "{out_of_range}: {error}");
        }
        assert_eq!(
            parse_seccomp_errno("--seccomp-errno", "getpid=4095"),
            Ok((sysno("getpid"), 4095)),
        );

        // An errno alone is a restriction's whole grant, so it is accepted.
        let alone = run_options(&[
            "--restrict",
            "--seccomp-errno",
            "clone3=ENOSYS",
            "/bin/true",
        ]);
        assert_eq!(alone.seccomp_errno, [(sysno("clone3"), 38)]);
        // Beside the curated roster it joins the roster, which it extends as
        // a deny flag would.
        let beside = run_options(&[
            "--restrict",
            "--seccomp",
            "curated",
            "--seccomp-errno",
            "io_uring_setup=ENOSYS",
            "/bin/true",
        ]);
        assert!(matches!(beside.seccomp, Some(SeccompPolicy::Rules(_))));
        assert_eq!(beside.seccomp_errno, [(sysno("io_uring_setup"), 38)]);
    }

    #[test]
    fn an_errno_parses_exactly_where_the_library_builds_it() {
        // A usage error at parse is the library's own refusal at build, met
        // earlier: both read the range through the library, at each of its
        // edges.
        for errno in [0, 1, 4095, 4096, u16::MAX] {
            let parsed = parse_seccomp_errno("--seccomp-errno", &format!("getpid={errno}"));
            let built = Restriction::builder()
                .command("/bin/true")
                .seccomp(SeccompPolicy::Rules(
                    SeccompRules::denying([]).errno_for(sysno("getpid"), errno),
                ))
                .build();
            assert_eq!(parsed.is_ok(), built.is_ok(), "errno {errno}");
        }
    }
}
