//! The paths of a root `apk` protects ([`ProtectedPaths`]): where an entry
//! something other than a package wrote stays, and a package's goes beside it.
//!
//! `apk` has built-in rules, which protect `/etc`, and reads more from the
//! files `/etc/apk/protected_paths.d/*.list`. What this module does with one is
//! what `apk.static` 3.0.13 was measured to do with it when it installs a
//! package, and 3.0.11 and 3.0.10 gave the same answers:
//!
//! - A rule is a line: a pattern, after `+`, `-`, `@` or `!`, or after nothing,
//!   which is `+`. `-` leaves what it names unprotected. The others all protect
//!   it: what tells them apart is what `apk audit` reports, and an install
//!   treats a file and a symbolic link alike under each.
//! - A line beginning with `#` and an empty one are no rule. A line ends at its
//!   first NUL. Nothing else is trimmed: a space or a carriage return is part
//!   of the pattern.
//! - A pattern names directories, by [`Glob::by_component`], relative to the
//!   root, with any `/` at either end left off. It never names a file: a
//!   pattern that matches one says nothing of it.
//! - A rule holds for everything beneath the directory it names, until a rule
//!   names a directory further down, whichever of the two is stated first. Of
//!   the rules naming one directory in a file, the last holds, and the
//!   built-in ones come before every file's.
//! - The path matched is the one the package spells, whatever links lead there.
//! - A file is read where its name ends in `.list` and does not begin with a
//!   `.`, through a symbolic link as well. One that leads nowhere, and a
//!   directory, is passed over.
//! - The files are read before anything is installed, so one a package ships is
//!   for the next install.
//!
//! `apk` reads the files in the order the filesystem lists them, and the rule
//! it reads last holds, so where two files disagree about one directory its
//! answer differs from one filesystem to another. Here the directory is
//! protected where any file has it so: an answer `apk` gives in one of those
//! orders, the same on every host, and the one that loses nothing.
//!
//! `apk` passes over a file it cannot open, and waits for a writer on a named
//! pipe. Either refuses the build here. The `apk` whose answer matters runs as
//! the root's own root, whom no mode denies, and what a file holds that this
//! process cannot read is not known to say nothing.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rustix::fs::FileType;

use super::super::overlay::{self, AncestorLink, Merged, merged_lookup};
use super::super::rooted::Rooted;
use super::error::AlpineError;
use super::glob::Glob;

/// The directory whose `.list` files hold a root's own rules.
const RULES_DIR: &str = "etc/apk/protected_paths.d";

/// The end of the name of a file that holds rules.
const RULES_SUFFIX: &[u8] = b".list";

/// The rules `apk` has before it reads a root's own, in the form of a file's.
///
/// They say of an install that all of `/etc` is protected, `/etc/init.d` and
/// `/etc/apk` by rules of their own, so that one for `/etc` alone leaves the two
/// as they are.
const BUILT_IN: &[u8] = b"+etc\n@etc/init.d\n!etc/apk\n";

/// The most a root's rule files may hold, their names among it.
///
/// Every directory a package writes in is held against every rule, and the
/// files are a root's to shape, which its own scripts could have written. A
/// file that says anything of use is some hundreds of bytes.
const MAX_RULES: u64 = 64 * 1024;

/// A root's own rule files, as text.
#[derive(Debug, Default)]
pub(super) struct RuleFiles {
    /// What each file holds. Their order says nothing.
    files: Vec<Vec<u8>>,
}

impl RuleFiles {
    /// Reads the rule files the merged view of `layers` shows, a layered build's
    /// upper and its base, as [`merged_lookup`] takes them.
    ///
    /// # Errors
    ///
    /// [`AlpineError::Io`] where one cannot be read, or they hold more than
    /// [`MAX_RULES`], and [`AlpineError::Config`] for one that is neither a file
    /// nor a directory.
    pub(super) fn read(layers: &[&Rooted]) -> Result<RuleFiles, AlpineError> {
        let base = layers.last().expect("a merged view has a base");
        let at = |op, path: &Path| AlpineError::at(op, base.path(path));
        let directory = Path::new(RULES_DIR);
        let Some(directory) = overlay::merged_resolve(layers, directory)
            .map_err(at("resolving the protected paths in", directory))?
        else {
            return Ok(RuleFiles::default());
        };

        let mut left = MAX_RULES;
        let mut names = BTreeSet::new();
        for layer in layers {
            let listed = layer
                .names(&directory, &mut |name| {
                    let Some(rest) = left.checked_sub(name.len() as u64) else {
                        return false;
                    };
                    left = rest;
                    true
                })
                .map_err(at("listing the protected paths in", &directory))?
                .ok_or_else(|| {
                    AlpineError::config(format!(
                        "{} lists more than the {MAX_RULES} bytes this layer reads of a root's \
                         protected paths",
                        base.path(&directory).display(),
                    ))
                })?;
            names.extend(
                listed
                    .into_iter()
                    .filter(|name| name.ends_with(RULES_SUFFIX) && !name.starts_with(b".")),
            );
        }

        let mut files = Vec::new();
        for name in names {
            let path = directory.join(OsStr::from_bytes(&name));
            let reading = "reading the protected paths in";
            // A link that leads nowhere, and a name the upper hides.
            let Some(found) =
                overlay::merged_resolve(layers, &path).map_err(at("resolving", &path))?
            else {
                continue;
            };
            let Merged::Entry { layer } =
                merged_lookup(layers, &found, AncestorLink::Hides).map_err(at(reading, &path))?
            else {
                continue;
            };
            let holder = layers[layer];
            let Some(stat) = holder.stat(&found).map_err(at(reading, &path))? else {
                continue;
            };
            match FileType::from_raw_mode(stat.st_mode) {
                FileType::RegularFile => {}
                FileType::Directory => continue,
                _ => {
                    return Err(AlpineError::config(format!(
                        "{:?} names protected paths and is neither a file nor a directory",
                        base.path(&path),
                    )));
                }
            }
            let contents = holder.read(&found, left).map_err(at(reading, &path))?;
            left -= contents.len() as u64;
            files.push(contents);
        }
        Ok(RuleFiles { files })
    }
}

/// One rule: the directories it names, and whether they are protected.
struct Rule<'a> {
    protects: bool,
    directories: Glob<'a>,
}

impl<'a> Rule<'a> {
    /// Reads the rules `text`, a rule file's contents, states, in its order.
    fn all(text: &'a [u8]) -> Vec<Rule<'a>> {
        text.split(|byte| *byte == b'\n')
            .filter_map(Rule::of)
            .collect()
    }

    /// Reads the rule on `line`, or `None` where it states none, one naming the
    /// root itself among them, which protects nothing.
    fn of(line: &'a [u8]) -> Option<Rule<'a>> {
        let line = line.split(|byte| *byte == 0).next().unwrap_or_default();
        let (protects, mut pattern) = match line.split_first()? {
            (b'#', _) => return None,
            (b'-', pattern) => (false, pattern),
            (b'+' | b'@' | b'!', pattern) => (true, pattern),
            _ => (true, line),
        };
        while let Some(rest) = pattern.strip_prefix(b"/") {
            pattern = rest;
        }
        while let Some(rest) = pattern.strip_suffix(b"/") {
            pattern = rest;
        }
        (!pattern.is_empty()).then(|| Rule {
            protects,
            directories: Glob::by_component(pattern),
        })
    }
}

/// Which directories of a root protect what is in them, by its rules.
pub(super) struct ProtectedPaths<'a> {
    built_in: Vec<Rule<'a>>,
    /// Each file's rules.
    files: Vec<Vec<Rule<'a>>>,
    /// What was answered of each directory asked about, which packages ship many
    /// entries in.
    answered: RefCell<HashMap<Vec<u8>, bool>>,
}

impl<'a> ProtectedPaths<'a> {
    /// The built-in rules, and the ones `files` hold after them.
    pub(super) fn of(files: &'a RuleFiles) -> ProtectedPaths<'a> {
        ProtectedPaths {
            built_in: Rule::all(BUILT_IN),
            files: files.files.iter().map(|text| Rule::all(text)).collect(),
            answered: RefCell::default(),
        }
    }

    /// Whether the entry at `path`, one that is not a directory, is protected.
    pub(super) fn protects(&self, path: &[u8]) -> bool {
        let Some(slash) = path.iter().rposition(|byte| *byte == b'/') else {
            // No rule names the root.
            return false;
        };
        let directory = &path[..slash];
        if let Some(&answer) = self.answered.borrow().get(directory) {
            return answer;
        }
        // From the directory up to the first one a rule names.
        let mut above = Some(directory);
        let mut answer = None;
        while let (Some(at), None) = (above, answer) {
            answer = self.stated(at);
            above = at
                .iter()
                .rposition(|byte| *byte == b'/')
                .map(|slash| &at[..slash]);
        }
        let answer = answer.unwrap_or(false);
        self.answered
            .borrow_mut()
            .insert(directory.to_vec(), answer);
        answer
    }

    /// What the rules that name `directory` itself say of it, `None` where none
    /// does.
    fn stated(&self, directory: &[u8]) -> Option<bool> {
        let last = |rules: &[Rule<'_>]| {
            rules
                .iter()
                .rev()
                .find(|rule| rule.directories.matches(directory))
                .map(|rule| rule.protects)
        };
        self.files
            .iter()
            .filter_map(|rules| last(rules))
            .reduce(|one, other| one || other)
            .or_else(|| last(&self.built_in))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use ferroday_cage_testkit::overlay::whiteout;
    use ferroday_cage_testkit::require;
    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;

    /// The rules of files holding each of `texts`.
    fn files(texts: &[&str]) -> RuleFiles {
        RuleFiles {
            files: texts.iter().map(|text| text.as_bytes().to_vec()).collect(),
        }
    }

    /// The paths of `asked` that `files` protects.
    fn protected<'p>(files: &RuleFiles, asked: &[&'p str]) -> Vec<&'p str> {
        let rules = ProtectedPaths::of(files);
        let of = |path: &&&str| rules.protects(path.as_bytes());
        asked.iter().filter(of).copied().collect()
    }

    #[test]
    fn a_rule_says_of_an_install_what_apk_does() {
        // Each measured with apk.static 3.0.13: a package shipping the paths into
        // a root that holds other files there, with the rules in one file.
        const ALL: [&str; 4] = ["opt/a/x", "opt/a/sub/y", "opt/a/sub/deep/z", "opt/b/x"];
        const BENEATH_A: &[&str] = &["opt/a/x", "opt/a/sub/y", "opt/a/sub/deep/z"];
        const BENEATH_SUB: &[&str] = &["opt/a/sub/y", "opt/a/sub/deep/z"];
        for (rules, expected) in [
            // The prefixes. A byte that is none of them begins the pattern.
            ("opt/a\n", BENEATH_A),
            ("+opt/a\n", BENEATH_A),
            ("@opt/a\n", BENEATH_A),
            ("!opt/a\n", BENEATH_A),
            ("-opt/a\n", &[]),
            ("=opt/a\n", &[]),
            ("++opt/a\n", &[]),
            ("+ opt/a\n", &[]),
            (" +opt/a\n", &[]),
            // Slashes, at the ends and not between.
            ("+/opt/a\n", BENEATH_A),
            ("+//opt/a//\n", BENEATH_A),
            ("+opt//a\n", &[]),
            ("+./opt/a\n", &[]),
            ("+opt/b/../a\n", &[]),
            // A file is not a rule's to name.
            ("+opt/a/x\n", &[]),
            ("+opt/a/*\n", BENEATH_SUB),
            // Patterns.
            ("+opt/*\n", &ALL),
            ("+opt/[!a]\n", &["opt/b/x"]),
            ("+*/a\n", BENEATH_A),
            ("+opt/a/s*b\n", BENEATH_SUB),
            ("+opt/{a,b}\n", &[]),
            // The root is named by nothing.
            ("+\n+/\n+.\n", &[]),
            // Which rule holds.
            ("+opt/a\n-opt/a\n", &[]),
            ("-opt/a\n+opt/a\n", BENEATH_A),
            ("+opt/a\n-opt/a/sub\n", &["opt/a/x"]),
            ("-opt/a/sub\n+opt/a\n", &["opt/a/x"]),
            ("+opt/a/sub\n-opt/a\n", BENEATH_SUB),
            ("-opt/a\n+opt/*\n", &ALL),
            // Lines.
            ("#+opt/a\n+opt/b\n", &["opt/b/x"]),
            ("\n\n+opt/a\n\n", BENEATH_A),
            ("+opt/a", BENEATH_A),
            ("+opt/a\r\n", &[]),
            ("+opt/a \n", &[]),
            ("+opt/a # a comment\n", &[]),
            ("+opt/a\0junk\n", BENEATH_A),
        ] {
            assert_eq!(protected(&files(&[rules]), &ALL), expected, "{rules:?}");
        }
    }

    #[test]
    fn the_built_in_rules_hold_until_a_file_names_their_own_directory() {
        const ALL: [&str; 7] = [
            "etc/x",
            "etc/sub/y",
            "etc/init.d/s",
            "etc/apk/w",
            "etc/apk/sub/v",
            "etcx/y",
            "x",
        ];
        for (rules, expected) in [
            ("", &ALL[..5]),
            ("-etc\n", &ALL[2..5]),
            ("-*\n", &ALL[2..5]),
            (
                "-etc/sub\n",
                &["etc/x", "etc/init.d/s", "etc/apk/w", "etc/apk/sub/v"],
            ),
            ("-etc/*\n", &["etc/x"]),
            ("-etc/apk\n", &ALL[..3]),
        ] {
            assert_eq!(protected(&files(&[rules]), &ALL), expected, "{rules:?}");
        }
    }

    #[test]
    fn files_that_disagree_protect_whichever_way_they_are_read() {
        // apk's answer is the file the filesystem lists last.
        for texts in [
            ["+opt/a\n", "-opt/a\n"],
            ["-opt/a\n", "+opt/a\n"],
            ["-opt/a\n+opt/a\n", "-opt/*\n"],
        ] {
            assert_eq!(protected(&files(&texts), &["opt/a/x"]), ["opt/a/x"]);
        }
        // One that names the directory overrules what is built in, alone or
        // beside one that names another.
        assert!(protected(&files(&["-etc\n", "+opt\n"]), &["etc/x"]).is_empty());
    }

    /// The base and the upper of a layered build, each holding [`RULES_DIR`].
    fn layers(scratch: &Scratch) -> (std::path::PathBuf, std::path::PathBuf) {
        let (upper, base) = (scratch.join("upper"), scratch.join("base"));
        for layer in [&upper, &base] {
            fs::create_dir_all(layer.join(RULES_DIR)).unwrap();
        }
        (upper, base)
    }

    /// What the rule files of `upper` over `base` hold.
    fn read(upper: &Path, base: &Path) -> Result<Vec<String>, AlpineError> {
        let (upper, base) = (Rooted::open(upper).unwrap(), Rooted::open(base).unwrap());
        let files = RuleFiles::read(&[&upper, &base])?.files;
        let text = |file: Vec<u8>| String::from_utf8(file).unwrap();
        Ok(files.into_iter().map(text).collect())
    }

    #[test]
    fn the_files_read_are_the_lists_the_merged_view_shows() {
        let scratch = Scratch::new("alpine-protected-lists");
        let (upper, base) = layers(&scratch);
        let write = |layer: &Path, name: &str| {
            fs::write(layer.join(RULES_DIR).join(name), name).unwrap();
        };
        for name in [
            "a.list",
            "b.list",
            ".hidden.list",
            ".list",
            "c",
            "d.conf",
            "e.list.apk-new",
            "F.LIST",
        ] {
            write(&base, name);
        }
        // Linked to, by a path from the root and by one from the directory.
        fs::create_dir_all(base.join("usr/share/rules")).unwrap();
        fs::write(base.join("usr/share/rules/linked"), "linked").unwrap();
        let rules = base.join(RULES_DIR);
        symlink("/usr/share/rules/linked", rules.join("g.list")).unwrap();
        symlink("../../../usr/share/rules/linked", rules.join("h.list")).unwrap();
        symlink("nowhere", rules.join("i.list")).unwrap();
        symlink("j.list", rules.join("j.list")).unwrap();
        fs::create_dir(rules.join("k.list")).unwrap();
        assert_eq!(
            read(&upper, &base).unwrap(),
            ["a.list", "b.list", "linked", "linked"]
        );

        // The upper's own shows with them, and in place of one of the same name.
        write(&upper, "l.list");
        fs::write(upper.join(RULES_DIR).join("a.list"), "the upper's").unwrap();
        assert_eq!(
            read(&upper, &base).unwrap(),
            ["the upper's", "b.list", "linked", "linked", "l.list"]
        );
        if whiteout(&upper.join(RULES_DIR).join("b.list")) {
            assert_eq!(
                read(&upper, &base).unwrap(),
                ["the upper's", "linked", "linked", "l.list"]
            );
        }
    }

    #[test]
    fn the_directory_is_read_through_a_link_and_need_not_be_there() {
        let scratch = Scratch::new("alpine-protected-directory");
        let (upper, base) = (scratch.join("upper"), scratch.join("base"));
        fs::create_dir_all(&upper).unwrap();
        fs::create_dir_all(base.join("etc/apk")).unwrap();
        assert!(read(&upper, &base).unwrap().is_empty());
        fs::write(base.join(RULES_DIR), "+opt\n").unwrap();
        assert!(read(&upper, &base).unwrap().is_empty(), "a file");
        fs::remove_file(base.join(RULES_DIR)).unwrap();
        fs::create_dir_all(base.join("usr/share/rules")).unwrap();
        fs::write(base.join("usr/share/rules/a.list"), "+opt\n").unwrap();
        symlink("/usr/share/rules", base.join(RULES_DIR)).unwrap();
        assert_eq!(read(&upper, &base).unwrap(), ["+opt\n"]);
    }

    #[test]
    fn a_list_that_cannot_be_read_is_refused_rather_than_passed_over() {
        let scratch = Scratch::new("alpine-protected-refused");
        let (upper, base) = layers(&scratch);
        let list = base.join(RULES_DIR).join("a.list");

        rustix::fs::mknodat(
            rustix::fs::CWD,
            &list,
            FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )
        .unwrap();
        let refused = read(&upper, &base).unwrap_err();
        assert!(matches!(refused, AlpineError::Config { .. }), "{refused}");
        fs::remove_file(&list).unwrap();

        fs::write(&list, vec![b'#'; MAX_RULES as usize]).unwrap();
        let refused = read(&upper, &base).unwrap_err();
        assert!(matches!(refused, AlpineError::Io { .. }), "{refused}");
        fs::write(&list, vec![b'#'; MAX_RULES as usize - "a.list".len()]).unwrap();
        read(&upper, &base).expect("the bound itself is read");

        if require::not_root("no mode denies root") {
            fs::set_permissions(&list, fs::Permissions::from_mode(0o000)).unwrap();
            let refused = read(&upper, &base).unwrap_err();
            assert!(matches!(refused, AlpineError::Io { .. }), "{refused}");
        }
    }
}
