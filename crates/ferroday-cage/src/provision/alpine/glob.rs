//! The path patterns apk matches ([`Glob`]): those a package's trigger watches,
//! and those naming the directories a root protects.

use crate::glob::NamePattern;

/// A path pattern, read once and matched against every directory.
///
/// `fnmatch(3)` with `FNM_PATHNAME` in the C locale, which is what `apk` matches
/// one with: `*` and `?` stop at a `/`, `[...]` names a set, a class such
/// as `[:digit:]` among its members, and a `\` outside one takes the next byte
/// as itself. The whole of what Alpine's published triggers use is a trailing
/// `*` on one path component — `/lib/modules/*` — but the rest is implemented
/// because a pattern is a repository's to write and half a matcher would
/// silently fire the wrong triggers. Each rule is apk 3.0.13's, as measured.
///
/// A pattern comes from a signed `.PKGINFO`, or from a layered base's
/// `triggers` file, which that base's own scripts could have rewritten. So
/// matching costs at most the product of a component's pattern and name
/// lengths, whatever the pattern: every `/` fixes where a component begins, and
/// within one component only the last `*` is ever widened.
pub(super) struct Glob<'a> {
    /// The pattern's components.
    components: Vec<NamePattern<'a>>,
}

impl<'a> Glob<'a> {
    /// Reads `pattern`, a trigger's, into its components.
    ///
    /// A `[` that opens a set is one; an unterminated `[` is the literal it
    /// looks like, which is how a name such as `cmd:[` matches itself. A `/`
    /// inside a set does not divide a component, and since a path component
    /// holds no `/`, the set never matches one.
    pub(super) fn parse(pattern: &'a [u8]) -> Glob<'a> {
        let mut components = Vec::new();
        let mut rest = Some(pattern);
        while let Some(pattern) = rest {
            let (component, after) = NamePattern::first(pattern);
            components.push(component);
            rest = after;
        }
        Glob { components }
    }

    /// Reads `pattern`, a protected path's, into its components.
    ///
    /// apk matches one a directory at a time, so every `/` divides a component,
    /// one between brackets or after a `\` included: `[a/b]` is the two
    /// components `[a` and `b]`, and neither holds a set.
    pub(super) fn by_component(pattern: &'a [u8]) -> Glob<'a> {
        let components = pattern.split(|&byte| byte == b'/');
        Glob {
            components: components
                .map(|component| NamePattern::first(component).0)
                .collect(),
        }
    }

    /// Whether `path` matches the whole pattern: the two hold the same number
    /// of components, and each of the path's matches the pattern's at the same
    /// position.
    pub(super) fn matches(&self, path: &[u8]) -> bool {
        let mut names = path.split(|&byte| byte == b'/');
        self.components
            .iter()
            .all(|pattern| names.next().is_some_and(|name| pattern.matches(name)))
            && names.next().is_none()
    }
}

#[cfg(test)]
mod tests {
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
            // The rest as apk 3.0.13 answers, each measured with a trigger of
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
            // A range runs on from the end of another, one that ends before it
            // starts holds its two ends, and a collating symbol or an
            // equivalence class is a member that holds nothing.
            (b"/usr/[a-c-z]", b"/usr/x", true),
            (b"/usr/[a-c-z]", b"/usr/-", false),
            (b"/usr/[z-a]", b"/usr/z", true),
            (b"/usr/[z-a]", b"/usr/m", false),
            (b"/usr/[[.a.]]", b"/usr/a]", false),
            (b"/usr/[[=a=]b]", b"/usr/b", true),
            (b"/usr/[[.a]", b"/usr/[a", true),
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

    #[test]
    fn a_pattern_read_by_component_is_divided_at_every_slash() {
        // As apk 3.0.13 answers, each measured with a protected path of the
        // pattern over a root holding the directory.
        for (pattern, path, expected) in [
            (&b"opt/[a/b]x"[..], &b"opt/ax"[..], false),
            (b"opt/[a/b]x", b"opt/[a/b]x", true),
            (b"opt[/]a", b"opt[/]a", true),
            (br"opt/a\/x", br"opt/a\/x", true),
            (br"opt/a\/x", b"opt/a/x", false),
            (br"opt/a\*b", b"opt/a*b", true),
            (br"opt/a\*b", b"opt/axb", false),
            (b"opt/[a", b"opt/[a", true),
            (b"opt/?", "opt/\u{e9}".as_bytes(), false),
            (b"opt/*", b"opt/a/b", false),
        ] {
            assert_eq!(
                Glob::by_component(pattern).matches(path),
                expected,
                "{} against {}",
                String::from_utf8_lossy(pattern),
                String::from_utf8_lossy(path),
            );
        }
    }
}
