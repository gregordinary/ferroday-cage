//! A pattern of one name ([`NamePattern`]), in the language of `fnmatch(3)`: what
//! a hide by pattern gives, and each component of a path pattern apk reads.

/// A pattern of one path component, read once and matched against every name.
///
/// `fnmatch(3)` in the C locale: `*` is any run of bytes, none and a leading dot
/// included, `?` any one byte, `[...]` a set, a class such as `[:digit:]` among
/// its members, and a `\` outside one takes the next byte as itself. A `[` whose
/// set is never closed is the literal it looks like. A `\` in a set is a member
/// of it like any other, as apk has it; see
/// [`has_backslash_in_a_set`](Self::has_backslash_in_a_set).
///
/// Matching costs at most the product of the pattern's and the name's lengths,
/// whatever the pattern: only the last `*` is ever widened.
#[derive(Debug)]
pub(crate) struct NamePattern<'a> {
    /// The pattern's elements, in order.
    elements: Vec<Element<'a>>,
}

impl<'a> NamePattern<'a> {
    /// Reads the pattern of the first component of `pattern`, and returns it
    /// with what follows the `/` that ends it, or `None` where none does.
    ///
    /// A `/` inside a set or after a `\` does not end a component, and since a
    /// name holds no `/`, neither ever matches one.
    pub(crate) fn first(pattern: &'a [u8]) -> (NamePattern<'a>, Option<&'a [u8]>) {
        let mut elements = Vec::new();
        let mut rest = pattern;
        while let Some((&byte, after)) = rest.split_first() {
            if byte == b'/' {
                return (NamePattern { elements }, Some(after));
            }
            let (element, after) = Element::parse(byte, after);
            elements.push(element);
            rest = after;
        }
        (NamePattern { elements }, None)
    }

    /// Whether a set of the pattern holds a `\`, which `fnmatch(3)` is not of one
    /// mind on: glibc's takes the byte after it as itself, so `[\-_]` holds a `-`,
    /// and apk's takes it as a member, so the same set is the range from `\` to `_`.
    ///
    /// For a caller whose pattern's writer may have meant either.
    pub(crate) fn has_backslash_in_a_set(&self) -> bool {
        self.elements
            .iter()
            .any(|element| matches!(element, Element::Set(set) if set.members.contains(&b'\\')))
    }

    /// Whether `name`, one path component, matches the whole pattern.
    ///
    /// The two-pointer match: elements are consumed one byte at a time, and on a
    /// mismatch the most recent `*` takes one more byte and the elements after it
    /// are tried again from there. An earlier `*` never needs widening, because
    /// whatever it could absorb the later one can absorb instead. So the work is at
    /// most the product of the two lengths, where trying every split for every
    /// `*` would be exponential in their count.
    pub(crate) fn matches(&self, name: &[u8]) -> bool {
        let pattern = self.elements.as_slice();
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
}

/// One position of a [`NamePattern`].
#[derive(Debug, Clone, Copy)]
enum Element<'a> {
    /// `*`: any run of bytes within the component, none included.
    Star,
    /// `?`: any one byte.
    Any,
    /// `[...]`: one byte the set accepts.
    Set(Set<'a>),
    /// Any other byte, which matches only itself.
    Literal(u8),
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
#[derive(Debug, Clone, Copy)]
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
