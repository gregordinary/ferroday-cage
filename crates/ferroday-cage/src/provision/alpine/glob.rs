//! The path patterns apk matches ([`Glob`]): those a package's trigger watches,
//! and those naming the directories a root protects.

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
    /// Reads `pattern`, a trigger's, into its components.
    ///
    /// A `[` that opens a set is one; an unterminated `[` is the literal it
    /// looks like, which is how a name such as `cmd:[` matches itself. A `/`
    /// inside a set does not divide a component, and since a path component
    /// holds no `/`, the set never matches one.
    pub(super) fn parse(pattern: &'a [u8]) -> Glob<'a> {
        let mut components = Vec::new();
        let mut component = Vec::new();
        let mut rest = pattern;
        while let Some(&byte) = rest.first() {
            if byte == b'/' {
                components.push(std::mem::take(&mut component));
                rest = &rest[1..];
                continue;
            }
            let (element, after) = Element::parse(byte, &rest[1..]);
            component.push(element);
            rest = after;
        }
        components.push(component);
        Glob { components }
    }

    /// Reads `pattern`, a protected path's, into its components.
    ///
    /// apk matches one a directory at a time, so every `/` divides a component,
    /// one between brackets or after a `\` included: `[a/b]` is the two
    /// components `[a` and `b]`, and neither holds a set.
    pub(super) fn by_component(pattern: &'a [u8]) -> Glob<'a> {
        let components = pattern.split(|&byte| byte == b'/').map(|mut rest| {
            let mut component = Vec::new();
            while let Some((&byte, after)) = rest.split_first() {
                let (element, after) = Element::parse(byte, after);
                component.push(element);
                rest = after;
            }
            component
        });
        Glob {
            components: components.collect(),
        }
    }

    /// Whether `path` matches the whole pattern: the two hold the same number
    /// of components, and each of the path's matches the pattern's at the same
    /// position.
    pub(super) fn matches(&self, path: &[u8]) -> bool {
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

impl<'a> Element<'a> {
    /// Reads the element that begins with `byte`, `rest` following it, and
    /// returns it with what follows.
    fn parse(byte: u8, rest: &'a [u8]) -> (Element<'a>, &'a [u8]) {
        match byte {
            b'*' => (Element::Star, rest),
            b'?' => (Element::Any, rest),
            b'\\' if !rest.is_empty() => (Element::Literal(rest[0]), &rest[1..]),
            b'[' => match Set::parse(rest) {
                Some((set, after)) => (Element::Set(set), after),
                None => (Element::Literal(byte), rest),
            },
            literal => (Element::Literal(literal), rest),
        }
    }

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
        // class or a symbol ends no set.
        let mut close = usize::from(rest.first() == Some(&b']'));
        while *rest.get(close)? != b']' {
            close += named(&rest[close..])?.map_or(1, |named| named.length);
        }
        let members = &rest[..close];
        Some((Set { negated, members }, &rest[close + 1..]))
    }

    /// Whether the set accepts `byte`: a member, an `a-z` range, or a class
    /// naming it. A class of no name this knows names nothing, and neither does
    /// a collating symbol or an equivalence class.
    ///
    /// A range begins at the byte before its `-`, a name passed over, which may
    /// be the end of another range, so `a-c-z` runs on to `z`. Its end is read
    /// again as a member of its own, so a range whose end sorts before its start
    /// holds the two and nothing between them.
    fn accepts(self, byte: u8) -> bool {
        let members = self.members;
        let mut at = 0;
        let mut before = members.first().copied();
        let mut found = false;
        while let Some(&member) = members.get(at) {
            let range = members[at + 1..]
                .first()
                .zip(before)
                .filter(|_| at > 0 && member == b'-');
            at += match (named(&members[at..]), range) {
                (Some(Some(named)), _) => {
                    found |= named.kind == b':' && class_holds(named.name, byte);
                    named.length
                }
                (_, Some((&end, start))) => {
                    found |= (start..=end).contains(&byte);
                    1
                }
                (_, None) => {
                    found |= member == byte;
                    before = Some(member);
                    1
                }
            };
        }
        found != self.negated
    }
}

/// A member of a set spelled by a name: a class such as `[:digit:]`, a collating
/// symbol, `[.a.]`, or an equivalence class, `[=a=]`.
struct Named<'a> {
    /// The byte inside each bracket, which says which of the three it is.
    kind: u8,
    /// The name between them.
    name: &'a [u8],
    /// How many bytes the whole of it takes.
    length: usize,
}

/// The name `members` begins with, `Some(None)` where it begins with none, and
/// `None` where it begins one that is never closed, which leaves the set it is
/// in unclosed too.
fn named(members: &[u8]) -> Option<Option<Named<'_>>> {
    let &[b'[', kind @ (b':' | b'.' | b'='), ref rest @ ..] = members else {
        return Some(None);
    };
    let end = rest.windows(2).position(|pair| pair == [kind, b']'])?;
    Some(Some(Named {
        kind,
        name: &rest[..end],
        length: end + 4,
    }))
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
