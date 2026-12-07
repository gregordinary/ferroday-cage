//! A package's trigger: the path patterns it watches, matched as `fnmatch(3)`
//! with `FNM_PATHNAME` matches them ([`Glob`]), the directories of an install
//! they match, and the run of each trigger over its matches once every package
//! is laid down ([`fire_triggers`]).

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

/// Runs the `.trigger` script of every package whose watched paths the finished
/// root contains.
///
/// A trigger fires once, at the end of the whole install, with the directories
/// it matched as its arguments — which is what `apk` does, and why `busybox`'s
/// trigger is safe to run after every package's files are down even though it
/// relinks every applet.
///
/// The patterns are matched against the directories the database records rather
/// than against the filesystem: those are the directories the install created,
/// which is exactly what "changed" means for a root that did not exist before —
/// and, for a layered build, exactly the directories the increment added to a
/// base that already existed.
///
/// A layered build's `carried` subjects are the base's own trigger-watching
/// packages, and they run first: they were installed first, and a base's trigger
/// is the one that knows what to do about the directory it watches.
///
/// The directories are spelled as a trigger receives them once, here, rather
/// than once per pattern that is matched against them. A base's patterns come
/// from a file its own scripts could have rewritten, and what holds the work to
/// the size of the install is that every subject is matched against this one
/// list.
pub(super) fn fire_triggers(
    site: Site<'_>,
    tree: &Rooted,
    database: &Database,
    order: &[ScriptSubject<'_>],
    carried: &[ScriptSubject<'_>],
    observer: &mut dyn AlpineObserver,
) -> Result<(), AlpineError> {
    let mut directories: Vec<String> = database
        .directories()
        .into_iter()
        .map(|directory| format!("/{}", String::from_utf8_lossy(&directory)))
        .collect();
    directories.sort_unstable();
    for subject in carried.iter().chain(order) {
        let Some(body) = subject.script(ScriptKind::Trigger) else {
            continue;
        };
        let matched = subject.triggered_by(&directories)?;
        if matched.is_empty() {
            continue;
        }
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
    /// The `directories` this package's triggers match, each once and in the
    /// order given, which [`fire_triggers`] makes path order.
    ///
    /// A pattern must be absolute — `apk` skips one that is not — and a leading
    /// `+` marks it as firing only for a directory that changed, which for a
    /// root being created is every directory it holds. A directory is taken at
    /// the first pattern it matches, as `apk` takes it, so the result is never
    /// longer than the list it is drawn from however many patterns there are.
    ///
    /// # Errors
    ///
    /// [`AlpineError::Config`] when more than [`MAX_TRIGGER_MATCHES`]
    /// directories match, which is more than one run of the trigger is handed.
    fn triggered_by<'d>(&self, directories: &'d [String]) -> Result<Vec<&'d str>, AlpineError> {
        let patterns: Vec<Glob<'_>> = self
            .triggers
            .iter()
            .map(|pattern| pattern.strip_prefix('+').unwrap_or(pattern))
            .filter(|pattern| pattern.starts_with('/'))
            .map(|pattern| Glob::parse(pattern.as_bytes()))
            .collect();
        let matched: Vec<&str> = directories
            .iter()
            .filter(|directory| {
                patterns
                    .iter()
                    .any(|pattern| pattern.matches(directory.as_bytes()))
            })
            .map(String::as_str)
            .collect();
        if matched.len() > MAX_TRIGGER_MATCHES {
            return Err(AlpineError::config(format!(
                "the {} trigger matches {} directories, and a trigger runs with at most \
                     {MAX_TRIGGER_MATCHES} of them as its arguments",
                self.name,
                matched.len(),
            )));
        }
        Ok(matched)
    }
}

/// A trigger's path pattern, read once and matched against every directory.
///
/// `fnmatch(3)` with `FNM_PATHNAME`, which is what `apk` matches a trigger
/// with: `*` and `?` stop at a `/`, and `[...]` names a set. The whole of what
/// Alpine's published triggers use is a trailing `*` on one path component —
/// `/lib/modules/*` — but the set is implemented because a pattern is a
/// repository's to write and half a matcher would silently fire the wrong
/// triggers.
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
        // A `]` first is the literal, not the terminator.
        let leading = usize::from(rest.first() == Some(&b']'));
        let close = leading + rest[leading..].iter().position(|byte| *byte == b']')?;
        let members = &rest[..close];
        Some((Set { negated, members }, &rest[close + 1..]))
    }

    /// Whether the set accepts `byte`, a member or an `a-z` range naming it.
    fn accepts(self, byte: u8) -> bool {
        let members = self.members;
        let mut at = 0;
        let mut found = false;
        while at < members.len() {
            if at + 2 < members.len() && members[at + 1] == b'-' {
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

    /// Root-relative directories as `fire_triggers` hands them over: rooted,
    /// and in path order.
    fn rooted(directories: &[&str]) -> Vec<String> {
        let mut rooted: Vec<String> = directories.iter().map(|path| format!("/{path}")).collect();
        rooted.sort_unstable();
        rooted
    }

    #[test]
    fn a_trigger_matches_the_directories_the_install_created() {
        let subject = watching(&["/bin", "/usr/bin", "/lib/modules/*", "relative/path"]);
        let directories = rooted(&["bin", "usr/bin", "usr/lib", "lib/modules/6.12.0"]);
        assert_eq!(
            subject.triggered_by(&directories).expect("a handful match"),
            ["/bin", "/lib/modules/6.12.0", "/usr/bin"],
            "in path order, and a relative pattern matches nothing",
        );
    }

    #[test]
    fn a_directory_is_handed_to_a_trigger_once_however_many_patterns_match_it() {
        // apk takes a directory at the first pattern that matches it. Matching
        // every pattern instead makes the list a product of the two, and a
        // base's patterns are a file its own scripts could have rewritten.
        let mut patterns = vec!["/*"; 10_000];
        patterns.extend(["/usr/*", "+/usr/bin"]);
        let subject = watching(&patterns);
        let directories = rooted(&["bin", "usr", "usr/bin", "etc"]);
        assert_eq!(
            subject.triggered_by(&directories).expect("four match"),
            ["/bin", "/etc", "/usr", "/usr/bin"],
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
        let directories = rooted(&names.iter().map(String::as_str).collect::<Vec<_>>());
        let Err(err) = subject.triggered_by(&directories) else {
            panic!("one directory past the ceiling");
        };
        assert!(
            matches!(&err, AlpineError::Config { reason } if reason.contains("busybox")),
            "{err}",
        );
        assert_eq!(
            subject
                .triggered_by(&directories[1..])
                .expect("the ceiling itself is handed over")
                .len(),
            MAX_TRIGGER_MATCHES,
        );
    }
}
