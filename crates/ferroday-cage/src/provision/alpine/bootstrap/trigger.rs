//! A package's trigger: the path patterns it watches, matched as `fnmatch(3)`
//! with `FNM_PATHNAME` matches them in the C locale ([`Glob`]), the directories
//! of an install they match, and the run of each trigger over its matches once
//! every package is laid down ([`fire_triggers`]).

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

use super::super::apk::ScriptKind;
use super::super::error::AlpineError;
use super::super::event::{AlpineEvent, AlpineObserver};
use super::super::glob::Glob;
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
    /// Its path, rooted, as the bytes the database holds: a name need not be
    /// text, and the trigger is handed one that is there.
    path: OsString,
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
    let directories = watched(database);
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

/// Every directory `database` holds, as a trigger is told of it, in path order.
fn watched(database: &Database) -> Vec<Watched> {
    let mut directories: Vec<Watched> = database
        .directories()
        .map(|(path, changed)| Watched {
            path: OsString::from_vec([b"/", path].concat()),
            changed,
        })
        .collect();
    directories.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    directories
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
    ) -> Result<Option<Vec<&'d OsStr>>, AlpineError> {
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
                matched.push(directory.path.as_os_str());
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

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::*;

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
            path: format!("/{path}").into(),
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

    /// What `subject`'s trigger is run for of `directories`, each of which is
    /// text.
    fn matched<'d>(
        subject: &ScriptSubject<'_>,
        directories: &'d [Watched],
        installed: bool,
    ) -> Option<Vec<&'d str>> {
        let matched = subject
            .triggered_by(directories, installed)
            .expect("the matches are within the ceiling")?;
        Some(
            matched
                .into_iter()
                .map(|path| path.to_str().expect("the directory is text"))
                .collect(),
        )
    }

    #[test]
    fn a_directory_whose_name_is_not_text_is_matched_and_handed_on_as_its_bytes() {
        let mut database = Database::default();
        let info = super::super::super::pkginfo::PkgInfo::parse(
            "the package",
            b"pkgname = fonts\npkgver = 1-r0\narch = x86_64\nsize = 1\n",
        )
        .expect("the member parses");
        let identity = super::super::super::sign::sha1(b"fonts");
        let at = database.add(super::super::super::installed::Record::open(
            &info,
            "x86_64",
            1024,
            super::super::super::sign::identity(&identity),
            super::super::super::sign::identity_hex(&identity),
        ));
        database
            .record(at)
            .directory(b"usr/share/caf\xe9", 0, 0, 0o755);
        let directories = watched(&database);
        assert_eq!(
            watching(&["/usr/share/caf?"])
                .triggered_by(&directories, true)
                .expect("one matches"),
            Some(vec![OsStr::from_bytes(b"/usr/share/caf\xe9")]),
        );
    }

    #[test]
    fn a_trigger_matches_the_directories_the_install_created() {
        let subject = watching(&["/bin", "/usr/bin", "/lib/modules/*", "relative/path"]);
        let directories = rooted(&["bin", "usr/bin", "usr/lib", "lib/modules/6.12.0"], &[]);
        assert_eq!(
            matched(&subject, &directories, true),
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
                matched(&watching(patterns), directories, installed),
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
            matched(&subject, &directories, true),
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
