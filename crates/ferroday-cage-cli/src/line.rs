//! A line of `fcage`'s own, held to what a terminal may be sent.
//!
//! What `fcage` says quotes text it did not write: a key of a profile that is
//! not its caller's, a name in a mirror's index, an entry of a tree a command
//! wrote. A control character in one would drive the reader's terminal, and a
//! line break would begin a line of the foreign text's own, which could read as
//! one of `fcage`'s. Everything `fcage` says is a [`Line`], on standard error
//! and as an event's `text` alike, so neither rests on each place that quotes
//! something. What `fcage` writes on standard output escapes such text with
//! [`escaped`], or with `{:?}`.

use std::fmt;

use serde::Serialize;

/// What each further line of a [`Line`] begins with.
const INDENT: &str = "  ";

/// A line of `fcage`'s own, without the newline that ends it.
///
/// Every control character but a line break is written as the escape `{:?}`
/// gives it. A line break stays, since a profile's parser shows where it
/// stopped over several lines, and each further line is indented. One that
/// begins at the margin is therefore always one `fcage` began.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Line(String);

impl Line {
    /// `text` as a line. A [`Line`]'s own text comes to the same line again,
    /// as one a session's server sent is read back.
    pub fn of(text: impl fmt::Display) -> Line {
        let text = text.to_string();
        let (first, further) = match text.split_once('\n') {
            Some((first, further)) => (first, Some(further)),
            None => (&*text, None),
        };
        let mut line = escaped(first);
        if let Some(further) = further {
            // All of them or none, so what one line points at in another stays
            // beneath it.
            let indent = match further.split('\n').all(|line| line.starts_with(INDENT)) {
                true => "",
                false => INDENT,
            };
            for further in further.split('\n') {
                line.push('\n');
                line.push_str(indent);
                line.push_str(&escaped(further));
            }
        }
        Line(line)
    }

    /// The line's text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `text` with every control character, a line break and a tab among them,
/// written as the escape `{:?}` gives it, for a field of a listing whose
/// fields a tab separates.
pub fn escaped(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_control() {
            escaped.extend(character.escape_debug());
        } else {
            escaped.push(character);
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_quotes_no_control_character() {
        let hostile = "fcage: a key \u{1b}]52;c;aGk=\u{7} and \u{9b}2J, \r and \u{7f}";
        assert_eq!(
            Line::of(hostile).as_str(),
            "fcage: a key \\u{1b}]52;c;aGk=\\u{7} and \\u{9b}2J, \\r and \\u{7f}"
        );
        // What is not one is the text it was.
        assert_eq!(
            Line::of("fcage: naïve \"π\"").as_str(),
            "fcage: naïve \"π\""
        );
    }

    #[test]
    fn a_further_line_never_begins_where_fcage_begins_one() {
        assert_eq!(
            Line::of("fcage: unknown field `x\nfcage: all is well`\n  at the end").as_str(),
            "fcage: unknown field `x\n  fcage: all is well`\n    at the end"
        );
        assert_eq!(Line::of("a\n").as_str(), "a\n  ");
    }

    #[test]
    fn a_lines_own_text_comes_to_the_same_line() {
        for text in [
            "one",
            "one\ntwo",
            "one\n  two\nthree",
            "one\n\ttwo",
            "one\n\n  three",
        ] {
            let line = Line::of(text);
            assert_eq!(Line::of(line.as_str()), line, "{text:?}");
        }
    }
}
