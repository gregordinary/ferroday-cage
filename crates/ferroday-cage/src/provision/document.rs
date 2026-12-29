//! Fields and stanzas: the syntax this crate's plan documents are written in,
//! and the one Debian's control files are published in.
//!
//! A document is a sequence of stanzas separated by blank lines, each a set of
//! `Name: value` lines:
//!
//! ```text
//! Format: ferroday-cage-plan 3
//! Kind: whole-root
//! Suite: trixie
//!
//! Package: base-files
//! Version: 13.6
//! ```
//!
//! # Whose syntax this is
//!
//! It is the crate's own. Debian's deb822 *is* this shape, so a Debian control
//! file reads here and a plan document written here reads in any deb822 tool —
//! but that is a property of field-and-stanza being the plainest way to write a
//! record, not a debt every other layer owes to Debian. Every layer's
//! plan is written this way, each with its own field vocabulary and its own
//! format version, and no layer's document is written in the record syntax of
//! the archive it provisions from. An apk `APKINDEX` is single letters and a
//! colon, and a plan document that looked like one would invite being fed to
//! `apk`, which is a worse failure than being unfamiliar.
//!
//! The reader is deliberately permissive and the writer deliberately strict.
//! Reading has to cope with what an archive publishes: folded continuation
//! lines, whitespace-only separators, fields in any order and any case. Writing
//! produces a document a caller may commit, diff, and pin a digest on, so a
//! value the format cannot carry back unchanged refuses the whole document
//! rather than being written and read as something else.
//!
//! # Fields a reader does not know
//!
//! A plan document is meant to outlive the program that wrote it, so a reader
//! ignores a field it does not know rather than refusing the document. Ignoring
//! it on the way in and dropping it on the way out are different things: a
//! consumer that reads a plan and writes it back would silently discard whatever
//! a newer writer had added. [`carried`] collects those fields and
//! [`Draft::put_carried`] re-emits them, so a round trip preserves every field.
//!
//! A folded field is carried the same way: the reader joins its continuation
//! lines with newlines and the writer folds them back, so a document holding a
//! multi-line field a later version added reads and writes without loss. A
//! field *this* version knows is one it composed rather than read, and none of
//! them is multi-line, so a newline in one is refused rather than encoded.
//!
//! It does not promise byte identity across versions: a future writer may
//! interleave its own fields with these rather than append them, and this
//! version cannot know where they belong. What it does mean is that a field
//! added to a stanza belongs *after* every field the format's first readers
//! knew, since that is where an older reader puts back what it carried.

use std::borrow::Cow;
use std::fmt;
use std::fmt::Write as _;

use super::digest::{Algorithm, Digest};

/// The stanzas of a document, in order, each read only as it is reached.
///
/// Nothing is read ahead and nothing is copied out of the document, so reading
/// every stanza of a large one holds one stanza at a time, and costs only what
/// its reader keeps of each.
pub(super) fn parse(text: &str) -> Stanzas<'_> {
    Stanzas { rest: text }
}

/// The stanzas a document holds, as [`parse`] yields them.
pub(super) struct Stanzas<'a> {
    /// What is left of the document.
    rest: &'a str,
}

impl<'a> Iterator for Stanzas<'a> {
    type Item = Stanza<'a>;

    fn next(&mut self) -> Option<Stanza<'a>> {
        loop {
            // A blank line ends a stanza. Whitespace-only counts as blank: deb822
            // readers treat it so, and a continuation line is one that starts
            // with a space *and* carries content.
            while let Some((line, after)) = split_line(self.rest)
                && line.trim_matches(SPACE).is_empty()
            {
                self.rest = after;
            }
            if self.rest.is_empty() {
                return None;
            }
            let start = self.rest;
            while let Some((line, after)) = split_line(self.rest)
                && !line.trim_matches(SPACE).is_empty()
            {
                self.rest = after;
            }
            let stanza = Stanza {
                text: &start[..start.len() - self.rest.len()],
            };
            // A run of lines holding no field is no stanza: there is nothing in
            // it a reader could ask for.
            if stanza.spelled().next().is_some() {
                return Some(stanza);
            }
        }
    }
}

/// One stanza as read: the lines it spans, borrowed from the document.
///
/// A field is found by walking those lines when it is asked for, so holding a
/// stanza costs nothing beyond the document however its fields are laid out:
/// a stanza of a million one-character fields is the same two words as one of
/// a dozen.
///
/// Field names are matched case-insensitively. A folded value keeps its
/// continuation lines joined with newlines, so a multi-line field such as a
/// Debian `Release` file's `SHA256` list is read line by line by the caller.
#[derive(Clone, Copy)]
pub(super) struct Stanza<'a> {
    /// The stanza's lines, each with its line ending.
    text: &'a str,
}

impl<'a> Stanza<'a> {
    /// The value of `key`, matched case-insensitively, or `None`.
    ///
    /// Where the stanza names a field twice, the first answers. The value
    /// borrows the document, and is copied only where it is folded, which
    /// joining its lines requires.
    pub(super) fn get(&self, key: &str) -> Option<Cow<'a, str>> {
        self.spelled()
            .find(|(name, _)| name.eq_ignore_ascii_case(key))
            .map(|(_, value)| value.unfolded())
    }

    /// Reads a required field of a plan document, naming the stanza, `at`, it
    /// was missing from.
    ///
    /// # Errors
    ///
    /// Refuses the document where the field is absent or empty.
    pub(super) fn required(&self, field: &str, at: &str) -> Result<String, Refused> {
        match self.get(field) {
            Some(value) if !value.is_empty() => Ok(value.into_owned()),
            Some(_) => Err(Refused(format!("{at} has an empty {field} field"))),
            None => Err(Refused(format!("{at} has no {field} field"))),
        }
    }

    /// Reads a required numeric field of a plan document, as
    /// [`number`](Self::number) reads one.
    ///
    /// # Errors
    ///
    /// Refuses the document where the field is absent, or is no such number.
    pub(super) fn required_number<T: std::str::FromStr + fmt::Display>(
        &self,
        field: &str,
        at: &str,
    ) -> Result<T, Refused> {
        self.number(field, at)?
            .ok_or_else(|| Refused(format!("{at} has no {field} field")))
    }

    /// Reads a required digest field of a plan document, in hex, as `algorithm`
    /// makes one.
    ///
    /// # Errors
    ///
    /// Refuses the document where the field is absent or empty, or is not such a
    /// digest. The value is quoted, since nothing has admitted it.
    pub(super) fn required_digest(
        &self,
        field: &str,
        algorithm: Algorithm,
        at: &str,
    ) -> Result<Digest, Refused> {
        let value = self.required(field, at)?;
        Digest::new(algorithm, &value).ok_or_else(|| {
            Refused(format!(
                "{at} states the {field} {value:?}, which is not a {} digest in lowercase hex",
                algorithm.name(),
            ))
        })
    }

    /// Reads an optional numeric field of a plan document, absent giving no
    /// value, naming the stanza, `at`, a malformed one was found in.
    ///
    /// A value that is not a number refuses the document rather than reading as
    /// absent. Reading it as absent would drop it on the way out, and a document
    /// that came back missing a line it was given is the one failure the carried
    /// fields exist to prevent.
    ///
    /// # Errors
    ///
    /// Refuses the document where the field is present and is not a number of
    /// type `T` as [`number`] reads one.
    pub(super) fn number<T: std::str::FromStr + fmt::Display>(
        &self,
        field: &str,
        at: &str,
    ) -> Result<Option<T>, Refused> {
        self.get(field)
            .map(|value| number(&value, field, at))
            .transpose()
    }

    /// The values of `keys`, each as [`get`](Self::get) answers it, from one
    /// walk of the stanza.
    ///
    /// For a reader taking several fields from every stanza of a large
    /// document, where asking for each in turn would walk the stanza once per
    /// field: an apt archive's `Packages`, or a binhost's.
    pub(super) fn get_each<const N: usize>(&self, keys: [&str; N]) -> [Option<Cow<'a, str>>; N] {
        let mut found: [Option<Spelling<'a>>; N] = [None; N];
        let mut missing = N;
        for (name, value) in self.spelled() {
            if missing == 0 {
                break;
            }
            if let Some(at) = keys.iter().position(|key| name.eq_ignore_ascii_case(key))
                && found[at].is_none()
            {
                found[at] = Some(value);
                missing -= 1;
            }
        }
        found.map(|value| value.map(Spelling::unfolded))
    }

    /// Every field, in the order the stanza wrote them.
    ///
    /// For a reader that has to account for fields it does not itself
    /// understand, rather than only look up the ones it does.
    pub(super) fn fields(&self) -> impl Iterator<Item = (&'a str, Cow<'a, str>)> + use<'a> {
        self.spelled().map(|(name, value)| (name, value.unfolded()))
    }

    /// The stanza as the document wrote it: its lines, each with its line
    /// ending, from its first line to its last, with no blank line on either
    /// side.
    ///
    /// For a reader that carries a stanza on whole rather than taking fields
    /// out of it, as a Debian pool keeps the entries of the index it extends.
    /// What it carries is what a reader of the document finds there: a run of
    /// lines holding no field is no stanza, so it is in none of these.
    pub(super) fn text(&self) -> &'a str {
        self.text
    }

    /// Every field, each value as the stanza spells it.
    fn spelled(&self) -> Spelled<'a> {
        Spelled { rest: self.text }
    }
}

/// The fields of a stanza in order, each value as the stanza spells it, so a
/// field passed over on the way to another is never unfolded.
///
/// A line that starts with a space or a tab continues the field above it. A
/// line that is neither that nor a field is passed over, and leaves the field
/// above it the continuation lines that follow. A continuation line with no
/// field above it continues nothing.
struct Spelled<'a> {
    /// The stanza's lines not yet read.
    rest: &'a str,
}

impl<'a> Iterator for Spelled<'a> {
    type Item = (&'a str, Spelling<'a>);

    fn next(&mut self) -> Option<Self::Item> {
        let (name, first) = loop {
            let (line, after) = split_line(self.rest)?;
            self.rest = after;
            if line.starts_with([' ', '\t']) {
                continue;
            }
            if let Some((name, value)) = line.split_once(':') {
                break (name.trim_matches(SPACE), value.trim_matches(SPACE));
            }
        };
        let below = self.rest;
        while let Some((line, after)) = split_line(self.rest)
            && (line.starts_with([' ', '\t']) || !line.contains(':'))
        {
            self.rest = after;
        }
        let below = &below[..below.len() - self.rest.len()];
        Some((name, Spelling { first, below }))
    }
}

/// A field's value as the stanza spells it.
#[derive(Clone, Copy)]
struct Spelling<'a> {
    /// The value on the field's own line, trimmed.
    first: &'a str,
    /// The lines between the field and the next, which hold its continuation
    /// lines among any that are not fields at all.
    below: &'a str,
}

impl<'a> Spelling<'a> {
    /// The value with its continuation lines joined on, each with the single
    /// leading space removed and the newline kept, so a multi-line list splits.
    fn unfolded(self) -> Cow<'a, str> {
        let mut joined: Option<String> = None;
        let mut rest = self.below;
        while let Some((line, after)) = split_line(rest) {
            rest = after;
            if line.starts_with([' ', '\t']) {
                let value = joined.get_or_insert_with(|| self.first.to_string());
                value.push('\n');
                value.push_str(line.strip_prefix(' ').unwrap_or(line));
            }
        }
        joined.map_or(Cow::Borrowed(self.first), Cow::Owned)
    }
}

/// The whitespace of the format: what a reader strips around a field's name
/// and value, and all a blank line may hold.
///
/// Space and tab alone, as apt reads a document. Rust's own `trim` takes every
/// Unicode space, so a continuation line holding a no-break space would end the
/// stanza and split it in two, where apt reads it as part of the value.
const SPACE: [char; 2] = [' ', '\t'];

/// Splits the first line off `text` as [`str::lines`] yields it, without its
/// line ending, and returns it with what follows; `None` where nothing is left.
fn split_line(text: &str) -> Option<(&str, &str)> {
    if text.is_empty() {
        return None;
    }
    Some(match text.split_once('\n') {
        Some((line, rest)) => (line.strip_suffix('\r').unwrap_or(line), rest),
        None => (text, ""),
    })
}

/// The fields of one stanza that the reading version did not recognize, in the
/// order the document wrote them.
///
/// See the module documentation for why they are kept rather than dropped.
pub(super) type Carried = Vec<(String, String)>;

/// Collects the stanza's fields that `known` does not name, in document order.
///
/// Matched case-insensitively, as every other lookup in this format is, so a
/// document spelling `sha256` does not have that field both read as known and
/// carried as unknown — which would write it out twice.
pub(super) fn carried(stanza: &Stanza<'_>, known: &[&str]) -> Carried {
    stanza
        .fields()
        .filter(|(name, _)| {
            !known
                .iter()
                .any(|candidate| candidate.eq_ignore_ascii_case(name))
        })
        .map(|(name, value)| (name.to_string(), value.into_owned()))
        .collect()
}

/// Why a plan document is refused: one a reader cannot take, or a plan a
/// writer cannot write as one.
///
/// The layers do not share an error type, so each reports the reason as its
/// own plan-document failure, through the conversion
/// [`layer_error!`](super::layer_error::layer_error) declares.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Refused(pub(super) String);

/// Reads `value`, the value of the field `field` in the stanza `at`, as a
/// number of type `T`.
///
/// A number is read only as the writer spells one: ASCII digits with no
/// leading zero, after a `-` for a negative value of a type that has them.
/// Rust's own integer parser also takes a leading `+`, leading zeros, and
/// `-0`. A document read that way would be written back without them, as a
/// document other than the one that was read, and a committed plan's digest
/// would change with nothing in it changed. So a value is read only where
/// writing the number back gives the same text.
///
/// # Errors
///
/// Refuses the document where `value` is not a number of type `T` in that
/// spelling, one out of its range included.
fn number<T: std::str::FromStr + fmt::Display>(
    value: &str,
    field: &str,
    at: &str,
) -> Result<T, Refused> {
    match value.parse::<T>() {
        Ok(number) if number.to_string() == value => Ok(number),
        _ => Err(Refused(format!(
            "{at} has a {field} of {value:?}, which is not a number"
        ))),
    }
}

/// Stanzas a plan numbers from zero in the order it writes them, for each
/// package stanza to name the one it came from: the archives or the indexes the
/// plan was resolved against.
///
/// The numbered stanzas come before the packages, so a reader resolves each
/// package's origin as it reads the package. Each number is written out, so
/// the document reads on its own, and checked rather than trusted: a document
/// whose numbered stanzas were out of order would silently attribute packages
/// to the wrong one, and so to the wrong mirror.
pub(super) struct Numbered {
    /// The field stating the number, in a numbered stanza and in each
    /// package's.
    pub(super) field: &'static str,
    /// What a refusal calls a numbered stanza.
    pub(super) noun: &'static str,
}

impl Numbered {
    /// Holds a package's origin, the number of the stanza it came from, to the
    /// `recorded` stanzas a plan writes.
    ///
    /// # Errors
    ///
    /// Refuses the plan where `origin` is not one of them.
    pub(super) fn check_written(
        &self,
        package: &str,
        origin: usize,
        recorded: usize,
    ) -> Result<(), Refused> {
        if origin >= recorded {
            return Err(Refused(format!(
                "the package {package} names {} {origin}, and the plan records {recorded}",
                self.noun,
            )));
        }
        Ok(())
    }

    /// Reads the origin a package stanza, `at`, names, held to the `read`
    /// numbered stanzas before it.
    ///
    /// # Errors
    ///
    /// Refuses the document where the stanza names no origin, or one it has
    /// not read.
    pub(super) fn origin(
        &self,
        stanza: &Stanza<'_>,
        at: &str,
        read: usize,
    ) -> Result<usize, Refused> {
        let noun = self.noun;
        let origin = stanza
            .number::<usize>(self.field, at)?
            .ok_or_else(|| Refused(format!("{at} names no {noun}")))?;
        if origin >= read {
            return Err(Refused(format!(
                "{at} names {noun} {origin}, which the document does not carry — {noun} stanzas \
                 must precede the packages that refer to them",
            )));
        }
        Ok(origin)
    }

    /// Takes `stanza` as the next numbered one, `read` of them having been read
    /// before it, and returns what a refusal calls it: its noun and its number.
    /// The number is held to the spelling the writer gives it, as every number
    /// is.
    ///
    /// # Errors
    ///
    /// Refuses the document where the stanza states no number, so that it is
    /// neither a numbered one nor a package's, or states another than its place.
    pub(super) fn next(&self, stanza: &Stanza<'_>, read: usize) -> Result<String, Refused> {
        let noun = self.noun;
        let found = stanza
            .get(self.field)
            .ok_or_else(|| Refused(format!("a stanza is neither a package nor an {noun}")))?;
        if found != read.to_string() {
            return Err(Refused(format!(
                "the {noun} stanzas are numbered out of order: expected {read}, found {found:?}",
            )));
        }
        Ok(format!("{noun} {read}"))
    }
}

/// Splits a plan document's stanzas into its header and the stanzas after it,
/// holding the header to `format`.
///
/// Every layer's plan opens with a header stanza whose `Format` names the
/// document's format and its version, and a reader reads only the one it was
/// written for: a document of another format, or of a later version of this
/// one, is refused rather than read as far as its fields happen to overlap.
///
/// # Errors
///
/// Refuses the document where it holds no stanza, where its first states no
/// `Format`, or where the format is not `format`.
pub(super) fn header<'a>(
    mut stanzas: Stanzas<'a>,
    format: &str,
) -> Result<(Stanza<'a>, Stanzas<'a>), Refused> {
    let header = stanzas
        .next()
        .ok_or_else(|| Refused("the document holds no stanzas".to_string()))?;
    let found = header
        .get("Format")
        .ok_or_else(|| Refused("the first stanza has no Format field".to_string()))?;
    if found != format {
        return Err(Refused(format!(
            "the document is in format {found:?}, and this library reads {format:?}; \
             resolve the plan again with this library to write one it reads",
        )));
    }
    Ok((header, stanzas))
}

/// Reads a space-separated list field, absent or empty giving no entries.
///
/// The separators are ASCII whitespace. The format's own syntax is ASCII, so a
/// character outside it, a non-breaking space among them, is part of an entry
/// rather than the end of one.
pub(super) fn list(value: Option<&str>) -> Vec<String> {
    value
        .unwrap_or_default()
        .split_ascii_whitespace()
        .map(str::to_string)
        .collect()
}

/// A field's name: one this version writes, or one it is only passing through.
enum Name {
    Known(&'static str),
    Carried(String),
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Name::Known(name) => f.write_str(name),
            Name::Carried(name) => f.write_str(name),
        }
    }
}

/// One field of a stanza being written.
struct Field {
    name: Name,
    value: String,
    /// Whether an empty value is an answer here rather than a missing one. An
    /// unsigned repository's `Signed-By` is empty and means it; a `Suite` that
    /// came out empty is a plan that cannot be written.
    may_be_empty: bool,
}

/// One stanza being written: its fields in the order they will appear.
///
/// Collected before anything is written, so a value the format cannot carry
/// stops the whole document rather than truncating it mid-stanza.
pub(super) struct Draft {
    fields: Vec<Field>,
}

impl Draft {
    /// A stanza with no fields yet.
    pub(super) fn new() -> Draft {
        Draft { fields: Vec::new() }
    }

    /// Adds a field that must carry a value.
    pub(super) fn put(&mut self, name: &'static str, value: &str) {
        self.fields.push(Field {
            name: Name::Known(name),
            value: value.to_string(),
            may_be_empty: false,
        });
    }

    /// Adds a field whose value may be empty, where empty is itself the answer.
    ///
    /// An unsigned repository's `Signed-By` is one: it is empty and means it. A
    /// value that is merely absent is [`put_optional`](Self::put_optional)'s.
    pub(super) fn put_allowing_empty(&mut self, name: &'static str, value: &str) {
        self.fields.push(Field {
            name: Name::Known(name),
            value: value.to_string(),
            may_be_empty: true,
        });
    }

    /// Adds a field only when the source carries one, so an absent value reads
    /// back as absent rather than as empty.
    pub(super) fn put_optional(&mut self, name: &'static str, value: Option<&str>) {
        if let Some(value) = value {
            self.put(name, value);
        }
    }

    /// Adds a numeric field only when the source carries one, spelled as
    /// [`Stanza::number`] reads it.
    pub(super) fn put_number(&mut self, name: &'static str, value: Option<impl fmt::Display>) {
        self.put_optional(name, value.map(|value| value.to_string()).as_deref());
    }

    /// Adds a space-separated list field, which may be empty.
    pub(super) fn put_list(&mut self, name: &'static str, values: &[String]) {
        self.put_allowing_empty(name, &values.join(" "));
    }

    /// Appends the fields a document carried that this version does not know,
    /// after every field it does.
    ///
    /// Their names are owned rather than static, since they came off a document
    /// rather than out of this crate. An empty value is written as one, because
    /// the writer that produced it meant it.
    pub(super) fn put_carried(&mut self, carried: &Carried) {
        for (name, value) in carried {
            self.fields.push(Field {
                name: Name::Carried(name.clone()),
                value: value.clone(),
                may_be_empty: true,
            });
        }
    }

    /// Writes the stanza and the blank line that ends it.
    ///
    /// # Errors
    ///
    /// Refuses the plan where a name or a value cannot be written and read
    /// back as itself: a name holding a colon or whitespace, a value carrying a
    /// carriage return or one of the whitespace runs a reader would strip, a
    /// folded value with a blank continuation, or an empty value where empty is
    /// not an answer.
    pub(super) fn render(&self, out: &mut String) -> Result<(), Refused> {
        for field in &self.fields {
            let name = &field.name;
            // A carried name came off a document rather than out of this crate,
            // so it is checked as the values are: a name holding a colon or
            // whitespace would read back as a different field, or as no field
            // at all.
            if let Name::Carried(carried) = name
                && (carried.is_empty()
                    || carried.contains([':', '\n', '\r'])
                    || carried.trim_matches(SPACE) != carried)
            {
                return Err(Refused(format!(
                    "the document carried a field named {carried:?}, which cannot be written \
                     back as a field name",
                )));
            }
            // A field this version knows is one it composed, and none of them is
            // multi-line: a newline in one is a value the layer should have
            // refused, and writing it folded would encode it rather than report
            // it. A carried field's value came off a document instead, where a
            // folded one is ordinary — the reader accepts it, so refusing to
            // write it back would read a document this crate cannot re-emit,
            // which is the one thing carrying an unknown field is for.
            let unwritable = match name {
                Name::Known(_) => unwritable(&field.value),
                Name::Carried(_) => field.value.contains('\r').then_some(CARRIAGE_RETURN),
            };
            if let Some(reason) = unwritable {
                return Err(Refused(format!("the {name} value {reason}")));
            }
            // A carried value the reader folded holds its continuation lines
            // joined with newlines, and is written back folded.
            let mut lines = field.value.split('\n');
            let first = lines.next().unwrap_or_default();
            // A reader strips the whitespace around a field's own line, so a
            // value carrying any of its own would not survive being written and
            // read back. A leading one is worse still: the continuation marker
            // is a leading space, so such a value would be folded into the
            // field above it.
            if first.trim_matches(SPACE) != first {
                return Err(Refused(format!(
                    "the {name} value begins or ends with whitespace, which a reader strips, so \
                     the document would not read back as what wrote it",
                )));
            }
            if first.is_empty() && !field.may_be_empty {
                return Err(Refused(format!("the {name} value is empty")));
            }
            let continuations: Vec<&str> = lines.collect();
            // A blank continuation cannot be written: a line of whitespace ends
            // the stanza, so the rest of the value would read as a stanza of its
            // own. Nothing this crate reads produces one — a blank line ends the
            // stanza there too — so this is about a value assembled rather than
            // read.
            if continuations
                .iter()
                .any(|line| line.trim_matches(SPACE).is_empty())
            {
                return Err(Refused(format!(
                    "the {name} value folds onto a blank line, which ends a stanza rather than \
                     continuing a field",
                )));
            }
            // An empty value is written as a bare `Name:`, with no space after
            // the colon. `Name: ` would be the only line the format can produce
            // that ends in whitespace, and it would appear exactly where a
            // repository is trusted unsigned — so a committed plan would stop
            // matching its own digest the first time an editor or a pre-commit
            // hook stripped the line, without the plan changing.
            if first.is_empty() {
                let _ = writeln!(out, "{name}:");
            } else {
                let _ = writeln!(out, "{name}: {first}");
            }
            // The single space the reader strips from a continuation, put back.
            for line in continuations {
                let _ = writeln!(out, " {line}");
            }
        }
        out.push('\n');
        Ok(())
    }
}

/// Why [`unwritable`] refuses a value holding a carriage return.
const CARRIAGE_RETURN: &str = "carries a carriage return, which a document cannot carry";

/// What keeps `value` from being written as one line of a document and read
/// back as itself, or `None` where nothing does: a carriage return, a newline,
/// or whitespace at either end, which a reader strips.
///
/// The rule a field this crate composes is written by, so a layer reading a
/// value it will later write into a plan asks it here, rather than resolving
/// to a record whose plan would then be refused. Whether a value may be empty
/// is the field's own answer, and is not asked here.
pub(super) fn unwritable(value: &str) -> Option<&'static str> {
    if value.contains('\r') {
        Some(CARRIAGE_RETURN)
    } else if value.contains('\n') {
        Some("spans more than one line, which a document cannot carry")
    } else if value.trim_matches(SPACE) != value {
        Some(
            "begins or ends with whitespace, which a reader strips, so the document would not \
             read back as what wrote it",
        )
    } else {
        None
    }
}

/// `text` as a document records it on one line: each run of whitespace in it,
/// a line break included, one space, and none at either end. `None` where it
/// holds nothing but whitespace.
///
/// For a value whose words are its meaning and whose spacing is not, a date or
/// a description, which its archive may fold over several lines and no value
/// of which [`unwritable`] then refuses. A value whose spacing is part of it is
/// asked of [`unwritable`] instead, and refused.
pub(super) fn on_one_line(text: &str) -> Option<String> {
    let words: Vec<&str> = text.split_whitespace().collect();
    (!words.is_empty()).then(|| words.join(" "))
}

/// Reads `text` as a field-and-stanza document, every field of every stanza,
/// for a fuzz target: it may not panic, and each field a stanza lists is one
/// it answers for by name.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise(text: &[u8]) {
    let Ok(text) = std::str::from_utf8(text) else {
        return;
    };
    for stanza in parse(text) {
        let _ = stanza.text();
        for (name, _) in stanza.fields() {
            assert!(
                stanza.get(name).is_some(),
                "{name:?} is listed and not found"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_header_is_the_first_stanza_and_names_the_format_read() {
        let stanzas = parse("Format: plan 1\nSuite: x\n\nPackage: a\n\nPackage: b\n");
        let (first, rest) = header(stanzas, "plan 1").expect("the header reads");
        assert_eq!(first.get("Suite").as_deref(), Some("x"));
        assert_eq!(rest.count(), 2);

        let refusal = |text: &str| {
            header(parse(text), "plan 1")
                .map(|_| ())
                .expect_err("the document is refused")
                .0
        };
        assert!(refusal("").contains("holds no stanzas"));
        assert!(refusal("Suite: x\n").contains("no Format field"));
        assert!(refusal("Format: plan 2\n").contains("\"plan 2\""));
        // Matched exactly: a reader of one version does not read another's, and
        // the comparison is not loosened by case or by a suffix.
        assert!(refusal("Format: PLAN 1\n").contains("format"));
        assert!(refusal("Format: plan 10\n").contains("format"));
    }

    #[test]
    fn a_line_of_another_space_continues_a_value_as_apt_reads_it() {
        // A no-break space is no deb822 whitespace: a continuation line of
        // one carries content, and the stanza goes on past it, as apt reads it.
        let text = "Package: one\nDescription: short\n \u{a0}\n more\nVersion: 1\n";
        let stanzas: Vec<Stanza<'_>> = parse(text).collect();
        assert_eq!(stanzas.len(), 1);
        assert_eq!(stanzas[0].get("Version").as_deref(), Some("1"));
        assert_eq!(
            stanzas[0].get("Description").as_deref(),
            Some("short\n\u{a0}\nmore")
        );
        // And a value ending in one keeps it, as the writer writes it back.
        let value = parse("Package: one\u{a0}\n").next().unwrap();
        assert_eq!(value.get("Package").as_deref(), Some("one\u{a0}"));
    }

    #[test]
    fn a_stanza_is_read_where_it_lies_and_copies_only_a_folded_value() {
        // Reading holds nothing per field: a stanza is where it lies in the
        // document, however many fields it has.
        assert_eq!(size_of::<Stanza<'_>>(), size_of::<&str>());

        let text = "\
Package: one
Depends: a,
 b,
\tc
Description: short
 first line
not a field
 second line
Package: shadowed

 \t
no field here

  stray continuation
Package: two\r
Version: 1.0\r
";
        let stanzas: Vec<Stanza<'_>> = parse(text).collect();
        // The blank and whitespace-only lines end a stanza, and a run of lines
        // holding no field is no stanza at all.
        assert_eq!(stanzas.len(), 2);
        let one = stanzas[0];
        // A value on one line borrows the document.
        assert!(matches!(one.get("package"), Some(Cow::Borrowed("one"))));
        // A folded value joins its continuation lines, each with one leading
        // space removed, and only it is copied to do so.
        assert!(matches!(one.get("Depends"), Some(Cow::Owned(_))));
        assert_eq!(one.get("Depends").as_deref(), Some("a,\nb,\n\tc"));
        // A line that is not a field leaves the field above it its
        // continuation lines.
        assert_eq!(
            one.get("Description").as_deref(),
            Some("short\nfirst line\nsecond line"),
        );
        assert_eq!(one.get("Version"), None);
        // The fields in order, a name given twice included.
        let names: Vec<&str> = one.fields().map(|(name, _)| name).collect();
        assert_eq!(names, ["Package", "Depends", "Description", "Package"]);

        // A continuation with no field above it continues nothing, and a line
        // ending CR LF reads as one ending LF.
        let two = stanzas[1];
        assert_eq!(two.fields().count(), 2);
        assert_eq!(two.get("Package").as_deref(), Some("two"));
        assert_eq!(two.get("version").as_deref(), Some("1.0"));
    }

    #[test]
    fn a_number_is_digits_spelled_as_the_writer_spells_them() {
        let read = |value: &str| number::<u64>(value, "Size", "the package a");
        assert_eq!(read("0"), Ok(0));
        assert_eq!(read("1024"), Ok(1024));
        assert_eq!(read(&u64::MAX.to_string()), Ok(u64::MAX));
        let stanza = parse(
            "Package: a
Size: 1024
",
        )
        .next()
        .expect("a stanza");
        assert_eq!(
            stanza.number::<u64>("Size", "the package a"),
            Ok(Some(1024))
        );
        assert_eq!(
            stanza.number::<u64>("Installed-Size", "the package a"),
            Ok(None),
            "absent is no value"
        );

        // Rust's parser takes a leading `+` and leading zeros, neither of which
        // the writer writes, so a document reading them would not write back as
        // itself.
        for refused in [
            "+5",
            "0010",
            "00",
            "",
            "-",
            "5 ",
            "0x10",
            "1e3",
            "-5",
            "18446744073709551616",
        ] {
            let reason = read(refused).expect_err(refused);
            assert_eq!(
                reason.0,
                format!("the package a has a Size of {refused:?}, which is not a number"),
            );
        }

        // A signed type takes the sign it can hold, and only that one.
        let signed = |value: &str| number::<i64>(value, "Index-Timestamp", "the header");
        assert_eq!(signed("-42"), Ok(-42));
        assert_eq!(signed(&i64::MIN.to_string()), Ok(i64::MIN));
        assert!(signed("+42").is_err());
        assert!(signed("--42").is_err());
        // Zero has one spelling, and a negative number none with a leading
        // zero.
        assert_eq!(signed("0"), Ok(0));
        for refused in ["-0", "-042", "007"] {
            assert!(signed(refused).is_err(), "{refused}");
        }
    }
}
