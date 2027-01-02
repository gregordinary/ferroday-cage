//! What `fcage` tells its caller of its command line: `--help`, rendered from
//! the flag table, and what a usage error says of an argument it does not
//! take, naming the mode a flag belongs to or the documented flag nearest the
//! spelling given.

use std::ffi::OsStr;

use super::flags::{FLAGS, Mode, Section};

/// What `--help` prints above the option sections.
const SYNOPSIS: &str = "\
Run a command inside an unprivileged Linux sandbox.

Usage: fcage [--rootfs DIR | --empty-rootfs | --host-rootfs | --overlay-lower DIR | --profile FILE | --restricted-profile FILE | --restrict] [OPTIONS] [--] [COMMAND [ARGS...]]
       fcage --remove-rootfs DIR [--identity-map M] [--keep-lock]
       fcage --remove-overlay-upper DIR [--identity-map M]
       fcage --export-rootfs DIR [--export-to FILE] [--identity-map M] [--clamp-mtime EPOCH]
       fcage --changes UPPER --overlay-lower DIR... [--json]
       fcage --apply-changes UPPER --overlay-lower DIR... --to DIR [--only PATH] [--protect PATH] [--protect-name NAME] [--no-protection] [--since EPOCH] [--links-leading-out] [--json]
       fcage --exec SOCKET [--chdir DIR] [--setenv NAME VALUE]... [--path-lookup | --no-path-lookup] [--stdin MODE] [--terminal] [--timeout SECS] [--kill-after SECS] [--die-with-parent] [--events PATH] [--] COMMAND [ARGS...]
       fcage --approve SOCKET
       fcage --gentoo-variants ARCH [--gentoo-mirror URL] [--gentoo-mirror-fallback URL] [--gentoo-max-pointer-age DAYS]
       fcage --gentoo-packages ARCH --gentoo-binhost SUBARCH [--gentoo-mirror URL] [--gentoo-mirror-fallback URL]
       fcage --gentoo-installed ROOT
       fcage --gentoo-keyring-horizon
       fcage --debian-keyring-horizon [--debian-keyring FILE]
       fcage --host-report [--json]
       fcage --apparmor-profile
       fcage --print-profile --profile FILE... [--json]
";

/// What `--help` prints below them.
///
/// Prose rather than entries, so it stays written out: it names flags in
/// sentences, and the nineteen counterpart toggles are documented here rather
/// than listed above. A test holds every name it uses to [`FLAGS`], which is
/// what stops it drifting from the vocabulary it describes.
const CLOSING: &str = "\
Each toggle has a counterpart to override a profile in the other direction:
--isolate-net, --pid-ns, --proc, --dev, --tmp, --resolv-conf,
--managed-mounts, --mount-filter, --base-env, --no-allow-vsock,
--no-stop-with-caller, --no-read-only-rootfs, --no-noexec-writable, --no-path-lookup,
--netstack-ipv4, --netstack-ipv6, --netstack-nameserver,
--netstack-no-host-loopback, and --netstack-no-report-servers.
A profile's [hardening] table composes with the hardening flags:
--landlock-ro, --landlock-rw, --landlock-fs, --landlock-unix,
--landlock-bind, and --landlock-connect add grants to it, while
--landlock-scope, --landlock-resolve-unix and
--no-landlock-resolve-unix, --drop-caps,
--keep-caps, --seccomp-reports and --no-seccomp-reports, and the seccomp
flags that set a posture replace its scopes, unix-socket restriction,
capability posture, reports, or seccomp policy. Those
seccomp flags are mutually constrained: an allow side (--seccomp-allow,
--seccomp-allow-rule) cannot be mixed with a deny side (--seccomp-deny,
--seccomp-deny-rule), and --seccomp curated is a deny side the deny flags
extend. --seccomp-errno joins whichever policy stands, the flags' or else
the profile's, and with neither denies only what it names. --seccomp-relax
joins it the same way, and needs it to be the curated roster. A profile's
[netstack] table configures the stack --netstack attaches, and is unused
without it. --netstack-allow, --netstack-deny, --netstack-host-port, and
--netstack-publish add to its lists, and the other --netstack-* flags
replace its settings.

The command path is interpreted inside the sandbox (with --restrict, on the
host) and must be absolute, unless --path-lookup resolves a name with no
slash against the sandbox's PATH; a command given on the command line
replaces one named by the profile. The command runs with inherited standard
streams and a clean environment: PATH, HOME=/root where the command runs as
root in the sandbox, the host TERM when set, profile variables, and the
--setenv values. A command run as another identity (--run-as, --present-as)
gets no HOME, which fcage cannot know: a program that needs one reads its
passwd entry, or --setenv names it. With --restrict the base is PATH alone,
there being no sandbox root for HOME to name. --no-base-env drops the base,
and the host TERM with it, either way.

A standard stream that is a regular file or a block device is not handed
to the command. It gets a pipe instead, and fcage copies between the pipe
and the file, so the command cannot reopen the file through /proc/self/fd
with more access than the stream carried. The command cannot seek such a
stream or read its size. Input it does not read stays in the file for the
next reader, and a relayed standard input puts the command in a session
of its own, as --stdin null does. A pipe, a socket, or a character device
is handed over as it is, and any other kind of stream, such as a
directory, is refused.

Exit status: the command's own exit code, or 128 plus the signal number
when it is terminated by a signal, or 124 when --timeout expires. fcage
itself exits 125 when the sandbox cannot be built or launched, when a
standard stream is refused, or when a relayed stream could not be read or
delivered; 126 when the command exists but cannot be executed; 127 when
the command does not exist; 141 when a reader of fcage's own output or
diagnostics goes away before fcage is done; and 2 on usage errors.
";

/// The help text, with its generated rosters filled in.
pub(crate) fn usage() -> String {
    /// The column an entry's description starts in, and the widest name that
    /// still shares a line with it.
    const DESCRIPTION: usize = 24;
    const NAME_ROOM: usize = DESCRIPTION - 2 - 1;

    let mut out = String::from(SYNOPSIS);
    for section in Section::ALL {
        let Some(heading) = section.heading() else {
            continue;
        };
        out.push('\n');
        out.push_str(heading);
        out.push_str(":\n");
        for flag in FLAGS.iter().filter(|flag| flag.section == *section) {
            let name = flag.spelled();
            let mut body = flag.help.iter();
            // A name too wide to leave room takes a line of its own, and the
            // description begins on the next.
            if name.len() <= NAME_ROOM
                && let Some(first) = body.next()
            {
                out.push_str(&format!(
                    "  {name:<width$}{first}\n",
                    width = DESCRIPTION - 2
                ));
            } else {
                out.push_str(&format!("  {name}\n"));
            }
            for line in body {
                out.push_str(&format!("{:DESCRIPTION$}{line}\n", ""));
            }
            if let Some(roster) = flag.roster {
                out.push_str(&wrapped(&roster()));
                out.push('\n');
            }
        }
    }
    out.push('\n');
    out.push_str(CLOSING);
    out
}

/// The usage error for an option a launch does not take, offering the nearest
/// flag the help documents when one is close.
///
/// The message may span two lines: the report, then the suggestion, which
/// [`main`] prints above its own `Try 'fcage --help'`. Nothing is offered when
/// nothing is close, so a string that resembles no flag is reported plainly
/// rather than answered with an arbitrary one.
///
/// [`main`]: crate::main
pub(super) fn unrecognized_option(arg: &OsStr) -> String {
    let given = arg.to_string_lossy();
    // A `--flag=value` argument names its flag before the `=`; matching the
    // whole of it would weigh a value against a roster of flags and find
    // nothing near.
    let name = flag_name(&given);
    // A flag of another mode is not a misspelling. Suggesting it would offer
    // the spelling just refused; naming the mode that accepts it will not.
    if let Some(owner) = owning_mode_flag(name) {
        return format!(
            "unrecognized option {given}\n{name} is an option of {owner}, which is a mode of \
             its own.",
        );
    }
    // The candidates are the table itself, which the help is rendered from, so
    // the roster and the vocabulary are one list rather than two that have to
    // agree.
    let candidates: Vec<&str> = FLAGS
        .iter()
        .map(|flag| flag.long)
        .filter(|flag| owning_mode_flag(flag).is_none())
        .collect();
    match nearest_flag(name, &candidates) {
        Some(flag) => format!("unrecognized option {given}\nTry 'fcage {flag}'."),
        None => format!("unrecognized option {given}"),
    }
}

/// The flag an argument names: everything before a `=`, so the joined and
/// separated spellings of one option compare alike.
fn flag_name(arg: &str) -> &str {
    arg.split_once('=').map_or(arg, |(name, _)| name)
}

/// The mode flag that owns `flag`, when a mode of its own takes `flag` and a
/// launch does not.
///
/// A flag of another mode is not a misspelling, so the suggester never offers
/// one; naming the flag that selects the owning mode is the useful answer.
fn owning_mode_flag(flag: &str) -> Option<&'static str> {
    let entry = FLAGS.iter().find(|entry| entry.long == flag)?;
    // A flag that *selects* its mode is not an option of another mode: it is
    // the mode, and typing it is how a caller asks for one. Only a flag that
    // belongs to a mode without selecting it -- `--export-to`, `--keep-lock`
    // -- is the case this answers.
    if entry.modes.contains(&Mode::Launch) || entry.selects {
        return None;
    }
    let mode = entry.modes.first()?;
    FLAGS
        .iter()
        .find(|other| other.selected() == Some(*mode))
        .map(|other| other.long)
}

/// The usage error for an argument a mode other than a launch does not take.
///
/// A mode takes only its own options, so an unexpected one is usually a launch
/// flag given to the wrong invocation — reported as the conflict it is. A near
/// miss of one of the mode's own flags is a misspelling instead, and is answered
/// as a launch answers one: the same suggestion, over this mode's vocabulary.
pub(super) fn mode_conflict(arg: &OsStr, mode: &str, vocabulary: &[&'static str]) -> String {
    let given = arg.to_string_lossy();
    match nearest_flag(flag_name(&given), vocabulary) {
        Some(flag) => format!("unrecognized option {given}\nTry 'fcage {flag}'."),
        None => format!("{given} cannot be used with {mode}"),
    }
}

/// The documented flag nearest `given`, or `None` when none is near enough to
/// be worth offering.
///
/// A candidate qualifies on a small edit distance or on a prefix relationship.
/// The prefix rule carries the cases the distance bound misses on a long name:
/// a flag typed short, and one typed with something appended. Ties break on the
/// flag's own spelling, so the suggestion for a given input never depends on
/// the order the help happens to list its options in.
fn nearest_flag<'a>(given: &str, flags: &[&'a str]) -> Option<&'a str> {
    /// Two edits is a transposition, a doubled letter, or a wrong one — the
    /// typos worth guessing at. Beyond it a suggestion is noise.
    const FURTHEST: usize = 2;

    // A run of dashes with nothing after it is every flag's prefix and names
    // none of them. The prefix rule below is about a flag typed short, and this
    // is not one typed at all: without this a mode that takes no command,
    // meeting a bare `--`, answers it with whichever flag happens to sort
    // first.
    if given.trim_start_matches('-').is_empty() {
        return None;
    }

    flags
        .iter()
        .filter_map(|flag| {
            let distance = edit_distance(given, flag);
            // An abbreviation of a flag outranks any small distance: `--net`
            // names `--netstack`, and answering it with the two-edit `--dev`
            // is worse than useless. A flag typed with something appended is
            // the weaker signal — `--seccomp-alow` extends `--seccomp` and
            // misspells `--seccomp-allow` — so it merely qualifies a
            // candidate, leaving the distance to choose.
            let abbreviates = flag.starts_with(given);
            let extends = given.starts_with(flag);
            (abbreviates || extends || distance <= FURTHEST).then_some((
                usize::from(!abbreviates),
                distance,
                *flag,
            ))
        })
        .min()
        .map(|(_, _, flag)| flag)
}

/// The Levenshtein distance between two strings: the fewest single-character
/// insertions, deletions, and substitutions that turn one into the other.
///
/// Two rows rather than the full matrix, since only the previous one is ever
/// read. Both inputs are short — a flag and something someone typed instead of
/// one — so this runs once, against a couple of hundred candidates, on a path
/// that is about to exit.
fn edit_distance(left: &str, right: &str) -> usize {
    let right: Vec<char> = right.chars().collect();
    // Row zero: turning an empty prefix of `left` into each prefix of `right`
    // costs one insertion per character.
    let mut previous: Vec<usize> = (0..=right.len()).collect();
    let mut current = vec![0; right.len() + 1];
    for (row, from) in left.chars().enumerate() {
        current[0] = row + 1;
        for (column, to) in right.iter().enumerate() {
            let substitute = previous[column] + usize::from(from != *to);
            let delete = previous[column + 1] + 1;
            let insert = current[column] + 1;
            current[column + 1] = substitute.min(delete).min(insert);
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous[right.len()]
}

/// Renders `items` as a comma-separated list, wrapped to the option-help
/// column and indented to it.
fn wrapped(items: &[&str]) -> String {
    /// The column option descriptions start in, and the width they wrap at.
    const INDENT: usize = 24;
    const WIDTH: usize = 78;

    let mut lines = vec![String::new()];
    for (position, item) in items.iter().enumerate() {
        let separator = if position + 1 == items.len() { "" } else { "," };
        let line = lines.last_mut().expect("the first line is always present");
        if !line.is_empty() && INDENT + line.len() + 1 + item.len() + separator.len() > WIDTH {
            lines.push(String::new());
        }
        let line = lines.last_mut().expect("a line was just ensured");
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(item);
        line.push_str(separator);
    }
    lines
        .iter()
        .map(|line| format!("{:INDENT$}{line}", ""))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::Invocation;
    use crate::args::fixture::{given, parse_args, parse_error};
    use crate::args::flags::{Arity, Flag};

    #[test]
    fn every_option_of_a_mode_is_refused_by_a_launch_and_taken_by_its_mode() {
        // The roster is the table's `modes`, so this is what keeps that
        // honest: every flag it files under a mode must be one a launch
        // refuses and that mode accepts, or the suggester attributes a flag to
        // the wrong mode.
        let options: Vec<&Flag> = FLAGS
            .iter()
            .filter(|flag| {
                !flag.modes.is_empty() && !flag.modes.contains(&Mode::Launch) && !flag.selects
            })
            .collect();
        assert!(!options.is_empty(), "the roster is not empty");
        for flag in options {
            let long = flag.long;
            let owner = owning_mode_flag(long).expect("a mode's option names its mode");
            let selected = FLAGS
                .iter()
                .find(|entry| entry.long == owner)
                .and_then(Flag::selected);
            assert!(
                selected.is_some_and(|mode| flag.modes.contains(&mode)),
                "{long} is attributed to {owner}, which selects another mode",
            );
            let launch = parse_error(&["--rootfs", "/srv/alpine", long, "/bin/sh"]);
            assert!(
                launch.contains("unrecognized option"),
                "a launch accepts {long}, which the roster calls {owner}'s: {launch:?}",
            );
            let mut args = vec![owner, "/roots/a"];
            args.extend_from_slice(mode_companions(owner));
            args.push(long);
            if flag.arity() != Arity::Bare {
                args.push("1700000000");
            }
            let taken = parse_args(&args);
            assert!(
                taken.is_ok(),
                "{owner} refuses {long}, which the roster calls its own: {:?}",
                taken.err(),
            );
        }
    }

    #[test]
    fn the_synopsis_gives_each_mode_every_flag_it_takes() {
        // A launch's line names what roots it and leaves the rest to OPTIONS.
        // Every other mode's names all it takes, over both lines where two
        // flags select it.
        let usages: Vec<&str> = SYNOPSIS
            .lines()
            .filter_map(|line| line.split_once("fcage ").map(|(_, usage)| usage))
            .filter(|usage| usage.starts_with("--"))
            .collect();
        for selecting in FLAGS.iter().filter(|flag| flag.selects) {
            let mode = selecting.selected().expect("it selects a mode");
            let of_mode = |usage: &&&str| {
                let named = usage.split(' ').next();
                FLAGS
                    .iter()
                    .any(|flag| Some(flag.long) == named && flag.selected() == Some(mode))
            };
            let named: Vec<&str> = usages
                .iter()
                .filter(of_mode)
                .flat_map(|usage| usage.split(['[', ']', ' ']))
                .filter(|word| word.starts_with("--") && *word != "--")
                .collect();
            for flag in FLAGS.iter().filter(|flag| flag.modes.contains(&mode)) {
                assert!(
                    named.contains(&flag.long),
                    "the synopsis of {} leaves out {}",
                    selecting.long,
                    flag.long,
                );
            }
        }
    }

    /// The flags a mode requires beside the one that selects it, given so a
    /// test of one of its options reaches that option rather than the
    /// refusal of what is missing.
    fn mode_companions(owner: &str) -> &'static [&'static str] {
        match owner {
            "--apply-changes" => &["--overlay-lower", "/roots/l", "--to", "/roots/t"],
            "--changes" => &["--overlay-lower", "/roots/l"],
            _ => &[],
        }
    }

    #[test]
    fn a_string_resembling_no_flag_is_reported_without_a_guess() {
        // A suggestion is worth having only where it is likely to be right.
        for typed in ["--qqqzzz", "--", "-x", "--wildly-unlike-anything"] {
            let error = parse_error(&[typed]);
            assert!(
                !error.contains("Try 'fcage --"),
                "{typed} drew a suggestion out of nothing: {error:?}",
            );
        }
        // The other modes ask the same question of their own vocabularies, and
        // a run of dashes is every flag's prefix: the abbreviation rule would
        // otherwise answer a bare `--` with whichever flag sorts first.
        for typed in ["--", "-", "---"] {
            assert_eq!(
                nearest_flag(typed, &["--identity-map", "--remove-rootfs"]),
                None
            );
            let error = parse_error(&["--remove-rootfs=/roots/a", typed]);
            assert!(
                !error.contains("Try 'fcage --"),
                "{typed} drew a suggestion out of nothing: {error:?}",
            );
        }
        // And a flag genuinely typed short still draws one.
        assert_eq!(
            nearest_flag("--remove", &["--identity-map", "--remove-rootfs"]),
            Some("--remove-rootfs"),
        );
    }

    #[test]
    fn edit_distance_counts_single_character_edits() {
        assert_eq!(edit_distance("", ""), 0);
        assert_eq!(edit_distance("--rootfs", "--rootfs"), 0);
        // One substitution, one deletion, one insertion.
        assert_eq!(edit_distance("--rootfs", "--roatfs"), 1);
        assert_eq!(edit_distance("--rootfs", "--rootf"), 1);
        assert_eq!(edit_distance("--rootfs", "--rootfss"), 1);
        // A transposition costs two: the distance does not model a swap, which
        // is why two is the bound worth offering a suggestion at.
        assert_eq!(edit_distance("--rootfs", "--rootsf"), 2);
        // Against an empty string the distance is the length, from either
        // side, so the two rows are indexed the same way round.
        assert_eq!(edit_distance("--bind", ""), 6);
        assert_eq!(edit_distance("", "--bind"), 6);
    }

    #[test]
    fn a_restriction_takes_exactly_the_flags_its_help_lists() {
        // The table's field is the parser's rule and the help's list both, so
        // this holds the two to what a command line actually does: every
        // launch flag, given beside --restrict with a value it accepts, either
        // parses or is refused by name, and the ones that parse are the ones
        // --restrict's entry lists.
        let mut taken = Vec::new();
        for flag in FLAGS
            .iter()
            .filter(|flag| flag.modes.contains(&Mode::Launch))
        {
            let mut args = vec!["--restrict", "--landlock-ro", "/usr"];
            args.extend(given(flag));
            args.push("/bin/true");
            match parse_args(&args) {
                Ok(Invocation::Run(_)) => taken.push(flag.long),
                Ok(_) => panic!("{args:?} parses as another mode"),
                Err(error) => assert_eq!(
                    error,
                    format!("{} cannot be used with --restrict", flag.long),
                    "{args:?}",
                ),
            }
            assert_eq!(
                taken.last() == Some(&flag.long),
                flag.restriction,
                "{} is taken or refused against what the table says",
                flag.long,
            );
        }
        // What --restrict's entry lists is its roster, which the help renders.
        let listed = FLAGS
            .iter()
            .find(|flag| flag.long == "--restrict")
            .and_then(|flag| flag.roster)
            .expect("--restrict's entry lists the flags it takes")();
        taken.retain(|flag| *flag != "--restrict");
        assert_eq!(taken, listed);
        assert!(
            usage().contains(&wrapped(&listed)),
            "--restrict's entry does not list the flags it takes",
        );
    }
}
