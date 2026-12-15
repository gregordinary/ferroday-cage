//! A package's trigger: the path patterns it watches, matched as `fnmatch(3)`
//! with `FNM_PATHNAME` matches them in the C locale ([`Glob`]), the directories
//! of an install they match, and the run of each trigger over its matches once
//! every package is laid down ([`fire_triggers`]).

use super::super::apk::ScriptKind;
use super::super::error::AlpineError;
use super::super::event::{AlpineEvent, AlpineObserver};
use super::super::installed::Database;
use super::{ScriptSubject, Site, run};
use crate::provision::rooted::Rooted;

/// The most directories one run of a trigger is handed.
///
/// A trigger's matches are its arguments, one per directory, so a run past
/// this would near the kernel's ceiling on a command's arguments and fail to
/// launch rather than run. A trigger in a real root matches a handful of
/// directories: Alpine's patterns name a directory, or one directory's
/// immediate subdirectories. The refusal names the package, where a failed
/// launch would name nothing useful.
const MAX_TRIGGER_MATCHES: usize = 16 * 1024;

/// A directory a root's packages hold, as a trigger is told of it.
struct Watched {
    /// Its path, rooted.
    path: String,
    /// Whether a package this run installed describes it, where one only a
    /// layered build's base describes is as the base left it.
    changed: bool,
}

/// Runs the `.trigger` script of every package whose watched paths the install
/// touched, and of every package it installed whose watched paths the root
/// holds.
///
/// A trigger fires once, at the end of the whole install, with the directories
/// it matched as its arguments — which is what `apk` does, and why `busybox`'s
/// trigger is safe to run after every package's files are down even though it
/// relinks every applet.
///
/// The patterns are matched against the directories the database records rather
/// than against the filesystem, as `apk` matches them. Which of those a package
/// is run for depends on when it was installed, as apk 3.0.11 was measured:
///
/// - One this run installs is run for every directory its patterns match,
///   whoever ships it. A layered build's increment so acts on what the base
///   already holds: `mandoc` indexes the pages the base ships.
/// - One the base holds is run for the directories the increment's packages
///   describe, and not at all where its patterns match none of those.
/// - A pattern with a leading `+` is given only the directories the run's own
///   packages describe, whichever of the two its package is. Where such a
///   pattern of a package this run installs matches only others, the trigger
///   still runs, with no argument.
///
/// A whole root has no base, so there every directory is one the run changed.
///
/// A layered build's `carried` subjects are the base's own trigger-watching
/// packages, and they run first: they were installed first, and a base's trigger
/// is the one that knows what to do about the directory it watches.
///
/// The directories are spelled as a trigger receives them once, here, rather
/// than once per pattern that is matched against them. A base's patterns come
/// from a file its own scripts could have rewritten, and what holds the work to
/// the size of the root is that every subject is matched against this one
/// list.
pub(super) fn fire_triggers(
    site: Site<'_>,
    tree: &Rooted,
    database: &Database,
    order: &[ScriptSubject<'_>],
    carried: &[ScriptSubject<'_>],
    observer: &mut dyn AlpineObserver,
) -> Result<(), AlpineError> {
    let mut directories: Vec<Watched> = database
        .directories()
        .map(|(path, changed)| Watched {
            path: format!("/{}", String::from_utf8_lossy(path)),
            changed,
        })
        .collect();
    directories.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    let carried = carried.iter().map(|subject| (subject, false));
    let installed = order.iter().map(|subject| (subject, true));
    for (subject, installed) in carried.chain(installed) {
        let Some(body) = subject.script(ScriptKind::Trigger) else {
            continue;
        };
        let Some(matched) = subject.triggered_by(&directories, installed)? else {
            continue;
        };
        if observer.cancelled() {
            return Err(AlpineError::Cancelled);
        }
        observer.progress(AlpineEvent::Script {
            package: &subject.name,
            script: ScriptKind::Trigger.name(),
        });
        run(
            site,
            tree,
            subject,
            ScriptKind::Trigger,
            body,
            &matched,
            observer,
        )?;
    }
    Ok(())
}

impl ScriptSubject<'_> {
    /// The `directories` this package's trigger is run for, each once and in the
    /// order given, which [`fire_triggers`] makes path order, or `None` where it
    /// is not run. `installed` says whether this run installed the package,
    /// rather than a layered build's base holding it.
    ///
    /// A pattern must be absolute — `apk` skips one that is not — and a leading
    /// `+` gives it only the directories that changed, as [`fire_triggers`] has
    /// it. A directory is taken at the first pattern it matches, as `apk` takes
    /// it, so the result is never longer than the list it is drawn from however
    /// many patterns there are, and a `+` before a pattern is not undone by a
    /// later one that matches the same directory.
    ///
    /// # Errors
    ///
    /// [`AlpineError::Config`] when more than [`MAX_TRIGGER_MATCHES`]
    /// directories match, which is more than one run of the trigger is handed.
    fn triggered_by<'d>(
        &self,
        directories: &'d [Watched],
        installed: bool,
    ) -> Result<Option<Vec<&'d str>>, AlpineError> {
        let patterns: Vec<(bool, Glob<'_>)> = self
            .triggers
            .iter()
            .map(|pattern| match pattern.strip_prefix('+') {
                Some(pattern) => (true, pattern),
                None => (false, pattern.as_ref()),
            })
            .filter(|(_, pattern)| pattern.starts_with('/'))
            .map(|(only_changed, pattern)| (only_changed, Glob::parse(pattern.as_bytes())))
            .collect();
        let mut runs = false;
        let mut matched = Vec::new();
        for directory in directories {
            if !directory.changed && !installed {
                continue;
            }
            let Some((only_changed, _)) = patterns
                .iter()
                .find(|(_, pattern)| pattern.matches(directory.path.as_bytes()))
            else {
                continue;
            };
            runs = true;
            if directory.changed || !only_changed {
                matched.push(directory.path.as_str());
            }
        }
        if matched.len() > MAX_TRIGGER_MATCHES {
            return Err(AlpineError::config(format!(
                "the {} trigger matches {} directories, and a trigger runs with at most \
                     {MAX_TRIGGER_MATCHES} of them as its arguments",
                self.name,
                matched.len(),
            )));
        }
        Ok(runs.then_some(matched))
    }
}

/// A trigger's path pattern, read once and matched against every directory.
///
/// `fnmatch(3)` with `FNM_PATHNAME` in the C locale, which is what `apk` matches
/// a trigger with: `*` and `?` stop at a `/`, `[...]` names a set, a class such
/// as `[:digit:]` among its members, and a `\` outside one takes the next byte
/// as itself. The whole of what Alpine's published triggers use is a trailing
/// `*` on one path component — `/lib/modules/*` — but the rest is implemented
/// because a pattern is a repository's to write and half a matcher would
/// silently fire the wrong triggers. Each rule is apk 3.0.11's, as measured. A
/// collating symbol, `[.m.]`, matches nothing there, and is not read here.
///
/// A pattern comes from a signed `.PKGINFO`, or from a layered base's
/// `triggers` file, which that base's own scripts could have rewritten. So
/// matching costs at most the product of a component's pattern and name
/// lengths, whatever the pattern: every `/` fixes where a component begins, and
/// within one component only the last `*` is ever widened.
struct Glob<'a> {
    /// The pattern's components, split at every `/` that is not inside a set.
    components: Vec<Vec<Element<'a>>>,
}

/// One position of a [`Glob`] component.
#[derive(Clone, Copy)]
enum Element<'a> {
    /// `*`: any run of bytes within the component, including none.
    Star,
    /// `?`: any one byte.
    Any,
    /// `[...]`: one byte the set accepts.
    Set(Set<'a>),
    /// Any other byte, which matches only itself.
    Literal(u8),
}

impl<'a> Glob<'a> {
    /// Reads `pattern` into its components.
    ///
    /// A `[` that opens a set is one; an unterminated `[` is the literal it
    /// looks like, which is how a name such as `cmd:[` matches itself. A `/`
    /// inside a set does not divide a component, and since a path component
    /// holds no `/`, such a set never matches one.
    fn parse(pattern: &'a [u8]) -> Glob<'a> {
        let mut components = Vec::new();
        let mut component = Vec::new();
        let mut rest = pattern;
        while let Some((&byte, after)) = rest.split_first() {
            rest = after;
            match byte {
                b'/' => components.push(std::mem::take(&mut component)),
                b'*' => component.push(Element::Star),
                b'?' => component.push(Element::Any),
                b'\\' if !rest.is_empty() => {
                    component.push(Element::Literal(rest[0]));
                    rest = &rest[1..];
                }
                b'[' => match Set::parse(rest) {
                    Some((set, after_set)) => {
                        component.push(Element::Set(set));
                        rest = after_set;
                    }
                    None => component.push(Element::Literal(byte)),
                },
                literal => component.push(Element::Literal(literal)),
            }
        }
        components.push(component);
        Glob { components }
    }

    /// Whether `path` matches the whole pattern: the two hold the same number
    /// of components, and each of the path's matches the pattern's at the same
    /// position.
    fn matches(&self, path: &[u8]) -> bool {
        let mut names = path.split(|&byte| byte == b'/');
        self.components.iter().all(|pattern| {
            names
                .next()
                .is_some_and(|name| component_matches(pattern, name))
        }) && names.next().is_none()
    }
}

/// Whether one path component, `name`, matches one pattern component.
///
/// The two-pointer match: elements are consumed one byte at a time, and on a
/// mismatch the most recent `*` takes one more byte and the elements after it
/// are tried again from there. An earlier `*` never needs widening, because
/// whatever it could absorb the later one can absorb instead. So the work is at
/// most the product of the two lengths, where trying every split for every
/// `*` would be exponential in their count.
fn component_matches(pattern: &[Element<'_>], name: &[u8]) -> bool {
    let (mut at, mut byte) = (0, 0);
    // The element after the most recent `*`, and where in `name` that star's
    // run ends.
    let mut widen: Option<(usize, usize)> = None;
    while at < pattern.len() || byte < name.len() {
        match pattern.get(at) {
            Some(Element::Star) => {
                at += 1;
                widen = Some((at, byte));
                continue;
            }
            Some(element) if name.get(byte).is_some_and(|&found| element.accepts(found)) => {
                at += 1;
                byte += 1;
                continue;
            }
            _ => {}
        }
        match widen {
            Some((after, end)) if end < name.len() => {
                widen = Some((after, end + 1));
                at = after;
                byte = end + 1;
            }
            _ => return false,
        }
    }
    true
}

impl Element<'_> {
    /// Whether this element can match `byte`. A `*` can match any, as part of
    /// its run, though the match widens a star's run rather than asking it.
    fn accepts(self, byte: u8) -> bool {
        match self {
            Element::Star | Element::Any => true,
            Element::Set(set) => set.accepts(byte),
            Element::Literal(literal) => literal == byte,
        }
    }
}

/// A `[...]` set: the bytes between the brackets, and whether it accepts them
/// or everything else.
#[derive(Clone, Copy)]
struct Set<'a> {
    /// Whether a leading `!` or `^` inverted it.
    negated: bool,
    /// The bytes between the brackets, after any inversion, ranges unexpanded.
    members: &'a [u8],
}

impl<'a> Set<'a> {
    /// Reads a `[...]` set, returning it and the pattern after it.
    ///
    /// `rest` begins just after the `[`. A set that is never closed is not a
    /// set: the caller then treats the `[` as the literal it is, which is what
    /// `fnmatch(3)` does and what makes `cmd:[` — a name Alpine really
    /// publishes — match itself.
    fn parse(rest: &'a [u8]) -> Option<(Set<'a>, &'a [u8])> {
        let (negated, rest) = match rest.first() {
            Some(b'!' | b'^') => (true, &rest[1..]),
            _ => (false, rest),
        };
        // A `]` first is the literal, not the terminator, and one that ends a
        // class ends no set.
        let mut close = usize::from(rest.first() == Some(&b']'));
        while *rest.get(close)? != b']' {
            close += class(&rest[close..]).map_or(1, |(_, length)| length);
        }
        let members = &rest[..close];
        Some((Set { negated, members }, &rest[close + 1..]))
    }

    /// Whether the set accepts `byte`: a member, an `a-z` range, or a class
    /// naming it. A class of no name this knows names nothing.
    fn accepts(self, byte: u8) -> bool {
        let members = self.members;
        let mut at = 0;
        let mut found = false;
        while at < members.len() {
            if let Some((name, length)) = class(&members[at..]) {
                found |= class_holds(name, byte);
                at += length;
            } else if at + 2 < members.len() && members[at + 1] == b'-' {
                found |= (members[at]..=members[at + 2]).contains(&byte);
                at += 3;
            } else {
                found |= members[at] == byte;
                at += 1;
            }
        }
        found != self.negated
    }
}

/// The class `members` begins with, such as `[:digit:]`: its name, and how many
/// bytes the whole of it takes.
fn class(members: &[u8]) -> Option<(&[u8], usize)> {
    let name = members.strip_prefix(b"[:")?;
    let end = name.windows(2).position(|pair| pair == b":]")?;
    Some((&name[..end], end + 4))
}

/// Whether the class `name` holds `byte`, as `ctype.h` has it in the C locale.
fn class_holds(name: &[u8], byte: u8) -> bool {
    match name {
        b"alnum" => byte.is_ascii_alphanumeric(),
        b"alpha" => byte.is_ascii_alphabetic(),
        b"blank" => matches!(byte, b' ' | b'\t'),
        b"cntrl" => byte.is_ascii_control(),
        b"digit" => byte.is_ascii_digit(),
        b"graph" => byte.is_ascii_graphic(),
        b"lower" => byte.is_ascii_lowercase(),
        b"print" => byte.is_ascii_graphic() || byte == b' ',
        b"punct" => byte.is_ascii_punctuation(),
        // `is_ascii_whitespace` leaves out the vertical tab, which `isspace`
        // counts.
        b"space" => byte.is_ascii_whitespace() || byte == 0x0b,
        b"upper" => byte.is_ascii_uppercase(),
        b"xdigit" => byte.is_ascii_hexdigit(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::*;

    #[test]
    fn a_pattern_matches_the_way_fnmatch_with_pathname_does() {
        for (pattern, path, expected) in [
            (&b"/bin"[..], &b"/bin"[..], true),
            (b"/bin", b"/binary", false),
            (b"/lib/modules/*", b"/lib/modules/6.12.0", true),
            // FNM_PATHNAME: a star stops at a separator.
            (b"/lib/modules/*", b"/lib/modules/6.12.0/kernel", false),
            (b"/lib/*", b"/lib", false),
            (b"/usr/*/bin", b"/usr/local/bin", true),
            (b"/etc/rc?.d", b"/etc/rcS.d", true),
            (b"/etc/rc?.d", b"/etc/rc.d", false),
            (b"/etc/rc[SL].d", b"/etc/rcL.d", true),
            (b"/etc/rc[SL].d", b"/etc/rcX.d", false),
            (b"/etc/rc[!SL].d", b"/etc/rcX.d", true),
            (b"/etc/[a-c]", b"/etc/b", true),
            (b"/etc/[a-c]", b"/etc/d", false),
            // An unterminated set is the literal bracket, which is how a name
            // like `cmd:[` matches itself.
            (b"/usr/bin/[", b"/usr/bin/[", true),
            // A `/` inside a set does not divide the component, and a set
            // never matches a separator.
            (b"/usr/[a/b]x", b"/usr/ax", true),
            (b"/usr/[a/b]x", b"/usr/b/x", false),
            // A star widens past a false start within its component.
            (b"/lib/*x", b"/lib/axbx", true),
            (b"/lib/*x/y", b"/lib/axbx/y", true),
            (b"/lib/*a*", b"/lib/bbb", false),
            // The rest as apk 3.0.11 answers, each measured with a trigger of
            // the pattern over a root holding the directory. A `\\` takes the
            // next byte as itself, and is an ordinary member of a set.
            (br"/usr/share/m\an", b"/usr/share/man", true),
            (br"/usr/share/\*", b"/usr/share/man", false),
            (br"/usr/share/\*", b"/usr/share/*", true),
            (br"/usr/cls/\]", b"/usr/cls/]", true),
            (br"/usr/cls/[a\]", br"/usr/cls/\", true),
            (br"/usr/share/[\m]an", b"/usr/share/man", true),
            (b"/usr/share/[[:alpha:]]an", b"/usr/share/man", true),
            (b"/usr/cls/[[:upper:][:digit:]]", b"/usr/cls/3", true),
            (b"/usr/cls/[[:upper:][:digit:]]", b"/usr/cls/A", true),
            (b"/usr/cls/[[:upper:][:digit:]]", b"/usr/cls/b", false),
            (b"/usr/cls/[![:alnum:]]", b"/usr/cls/_", true),
            (b"/usr/cls/[![:alnum:]]", b"/usr/cls/f", false),
            (b"/usr/cls/[[:nope:]]", b"/usr/cls/f", false),
            (b"/usr/cls/[a[:digit:]-]", b"/usr/cls/-", true),
            (b"/usr/cls/[a[:digit:]-]", b"/usr/cls/b", false),
            (b"/usr/share/[[.m.]]an", b"/usr/share/man", false),
            // FNM_PERIOD is not asked for, so a star takes a leading dot.
            (b"/usr/share/*", b"/usr/share/.hidden", true),
        ] {
            assert_eq!(
                Glob::parse(pattern).matches(path),
                expected,
                "{} against {}",
                String::from_utf8_lossy(pattern),
                String::from_utf8_lossy(path),
            );
        }
    }

    #[test]
    fn a_pattern_of_many_stars_is_matched_in_polynomial_time() {
        // Trying every split for every star costs the number of ways to place
        // the stars, which for this pattern is beyond any time limit. A star
        // widened only when it is the latest costs a pass per byte.
        let mut pattern = b"/".to_vec();
        for _ in 0..64 {
            pattern.extend_from_slice(b"*a");
        }
        pattern.push(b'b');
        let mut path = b"/".to_vec();
        path.extend(std::iter::repeat_n(b'a', 200));
        assert!(!Glob::parse(&pattern).matches(&path));
        path.push(b'b');
        assert!(Glob::parse(&pattern).matches(&path));
    }

    /// A subject watching `patterns`, with no scripts.
    fn watching<'a>(patterns: &[&'a str]) -> ScriptSubject<'a> {
        ScriptSubject {
            name: "busybox".to_string(),
            version: "1.37.0-r30".to_string(),
            scripts: Vec::new(),
            triggers: patterns.iter().copied().map(Cow::Borrowed).collect(),
            declared: Vec::new(),
        }
    }

    /// Root-relative directories as `fire_triggers` hands them over, rooted and
    /// in path order: those the run's packages describe, and those only a base's
    /// do.
    fn rooted(changed: &[&str], held: &[&str]) -> Vec<Watched> {
        let watched = |path: &&str, changed| Watched {
            path: format!("/{path}"),
            changed,
        };
        let mut rooted: Vec<Watched> = changed
            .iter()
            .map(|path| watched(path, true))
            .chain(held.iter().map(|path| watched(path, false)))
            .collect();
        rooted.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        rooted
    }

    #[test]
    fn a_trigger_matches_the_directories_the_install_created() {
        let subject = watching(&["/bin", "/usr/bin", "/lib/modules/*", "relative/path"]);
        let directories = rooted(&["bin", "usr/bin", "usr/lib", "lib/modules/6.12.0"], &[]);
        assert_eq!(
            subject
                .triggered_by(&directories, true)
                .expect("a handful match"),
            Some(vec!["/bin", "/lib/modules/6.12.0", "/usr/bin"]),
            "in path order, and a relative pattern matches nothing",
        );
    }

    #[test]
    fn an_increment_s_trigger_is_run_for_what_the_base_already_holds() {
        // Each as apk 3.0.11 runs the trigger, over a root that holds man1 and
        // man5 and an install that ships a page into man1 or ships none.
        let held = ["usr/share/man/man1", "usr/share/man/man5"];
        let quiet = rooted(&["usr"], &held);
        let touched = rooted(&["usr", held[0]], &held[1..]);
        let man1 = "/usr/share/man/man1";
        let man5 = "/usr/share/man/man5";
        let plain = "/usr/share/man/*";
        let changed = "+/usr/share/man/*";
        for (patterns, directories, installed, expected) in [
            // A package the install brings is run for every directory, and one
            // the root held only for those the install touched.
            (&[plain][..], &quiet, true, Some(vec![man1, man5])),
            (&[plain], &touched, true, Some(vec![man1, man5])),
            (&[plain], &quiet, false, None),
            (&[plain], &touched, false, Some(vec![man1])),
            // A `+` gives it the touched ones, and runs it even for none of
            // them where it matches another.
            (&[changed], &quiet, true, Some(vec![])),
            (&[changed], &touched, true, Some(vec![man1])),
            (&[changed], &quiet, false, None),
            (&["+/usr/share/nowhere/*"], &quiet, true, None),
            // The first pattern a directory matches is the one it is taken at.
            (&[changed, plain], &quiet, true, Some(vec![])),
            (&[plain, changed], &quiet, true, Some(vec![man1, man5])),
        ] {
            assert_eq!(
                watching(patterns)
                    .triggered_by(directories, installed)
                    .expect("two match at most"),
                expected,
                "{patterns:?}, installed by the run: {installed}",
            );
        }
    }

    #[test]
    fn a_directory_is_handed_to_a_trigger_once_however_many_patterns_match_it() {
        // apk takes a directory at the first pattern that matches it. Matching
        // every pattern instead makes the list a product of the two, and a
        // base's patterns are a file its own scripts could have rewritten.
        let mut patterns = vec!["/*"; 10_000];
        patterns.extend(["/usr/*", "+/usr/bin"]);
        let subject = watching(&patterns);
        let directories = rooted(&["bin", "usr", "usr/bin", "etc"], &[]);
        assert_eq!(
            subject
                .triggered_by(&directories, true)
                .expect("four match"),
            Some(vec!["/bin", "/etc", "/usr", "/usr/bin"]),
        );
    }

    #[test]
    fn a_trigger_matching_more_directories_than_it_is_handed_is_refused() {
        // Every match is an argument to the script, so past the ceiling the
        // refusal names the package rather than a launch failing to say why.
        let subject = watching(&["/many/*"]);
        let names: Vec<String> = (0..=MAX_TRIGGER_MATCHES)
            .map(|at| format!("many/{at}"))
            .collect();
        let directories = rooted(&names.iter().map(String::as_str).collect::<Vec<_>>(), &[]);
        let Err(err) = subject.triggered_by(&directories, true) else {
            panic!("one directory past the ceiling");
        };
        assert!(
            matches!(&err, AlpineError::Config { reason } if reason.contains("busybox")),
            "{err}",
        );
        assert_eq!(
            subject
                .triggered_by(&directories[1..], true)
                .expect("the ceiling itself is handed over")
                .map(|matched| matched.len()),
            Some(MAX_TRIGGER_MATCHES),
        );
    }
}
