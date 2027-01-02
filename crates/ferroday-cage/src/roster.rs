//! Enums that are also a roster of themselves.
//!
//! Several enums here are a closed set a caller can be shown, parse a name
//! against, or iterate: a capability keep-list, a resource limit, a Debian
//! priority band, the script kinds an apk package can carry. Each needs the
//! variants, a name per variant, sometimes a value per variant, and an `ALL`
//! holding every one of them.
//!
//! Three of those four the compiler checks. A name or a value left out of its
//! match is a non-exhaustive-patterns error. `ALL` is the one it cannot see: it
//! is an ordinary array, and a variant left out of it is simply absent from
//! whatever reads it — unparseable where a parser searches the roster, unlisted
//! where a help text renders it. [`roster_enum`] declares the list once and
//! derives `ALL` from it, so the omission cannot be written.
//!
//! [`roster_text`] gives such an enum its text: the name it writes, the name it
//! is read by, and the error for a name none of its variants has.
//! [`parse_error`] declares that error, and the error of any other type read
//! from text. One that lists the names it accepts writes them with
//! [`write_names`].

use std::fmt;

/// Declares an enum together with the roster of its own variants.
///
/// The body is the accessors first, each with its documentation and its
/// visibility, and then one line per variant: the variant's documentation, its
/// name, and — where the enum has a value accessor — the value it stands for.
/// The macro generates the enum, `ALL` in declaration order, and each declared
/// accessor.
///
/// The enum's own attributes pass through, so it keeps its derives, its
/// documentation, and its `#[non_exhaustive]`. `ALL` takes the enum's
/// visibility, since a roster reaches exactly as far as the type it lists.
///
/// With a value and a name:
///
/// ```ignore
/// roster_enum! {
///     /// A named widget.
///     #[derive(Debug, Clone, Copy)]
///     pub enum Widget {
///         /// The bit this widget stands for.
///         fn bit -> u32;
///         /// The canonical kebab-case name.
///         fn as_str;
///
///         /// The small one.
///         Small = 1 << 0 => "small",
///         /// The large one.
///         Large = 1 << 1 => "large",
///     }
/// }
/// ```
///
/// With a name alone, the `= value` is left out of every line and the value
/// accessor is not declared.
macro_rules! roster_enum {
    // A value accessor and a name accessor.
    (
        $(#[$enum_meta:meta])*
        $vis:vis enum $name:ident {
            $(#[$value_meta:meta])*
            $value_vis:vis fn $value_fn:ident -> $value_ty:ty;
            $(#[$label_meta:meta])*
            $label_vis:vis fn $label_fn:ident;

            $(
                $(#[$variant_meta:meta])*
                $variant:ident = $value:expr => $label:literal,
            )+
        }
    ) => {
        roster_enum! {
            @enum
            $(#[$enum_meta])*
            $vis enum $name { $($(#[$variant_meta])* $variant,)+ }
        }

        impl $name {
            roster_enum! { @all $vis $name { $($variant,)+ } }

            $(#[$value_meta])*
            $value_vis const fn $value_fn(self) -> $value_ty {
                match self {
                    $($name::$variant => $value,)+
                }
            }

            $(#[$label_meta])*
            $label_vis const fn $label_fn(self) -> &'static str {
                match self {
                    $($name::$variant => $label,)+
                }
            }
        }
    };

    // A name accessor alone.
    (
        $(#[$enum_meta:meta])*
        $vis:vis enum $name:ident {
            $(#[$label_meta:meta])*
            $label_vis:vis fn $label_fn:ident;

            $(
                $(#[$variant_meta:meta])*
                $variant:ident => $label:literal,
            )+
        }
    ) => {
        roster_enum! {
            @enum
            $(#[$enum_meta])*
            $vis enum $name { $($(#[$variant_meta])* $variant,)+ }
        }

        impl $name {
            roster_enum! { @all $vis $name { $($variant,)+ } }

            $(#[$label_meta])*
            $label_vis const fn $label_fn(self) -> &'static str {
                match self {
                    $($name::$variant => $label,)+
                }
            }
        }
    };

    // The enum itself, shared by both forms.
    (
        @enum
        $(#[$enum_meta:meta])*
        $vis:vis enum $name:ident {
            $($(#[$variant_meta:meta])* $variant:ident,)+
        }
    ) => {
        $(#[$enum_meta])*
        $vis enum $name {
            $(
                $(#[$variant_meta])*
                $variant,
            )+
        }
    };

    // The roster, shared by both forms.
    (@all $vis:vis $name:ident { $($variant:ident,)+ }) => {
        /// Every variant, in declaration order.
        ///
        /// Derived from the declaration rather than written beside it, so a
        /// variant cannot be absent from it.
        $vis const ALL: &'static [$name] = &[$($name::$variant,)+];
    };
}

pub(crate) use roster_enum;

/// Declares the error from parsing a type's text: the struct, which holds the
/// text it was given, and what it says.
///
/// ```ignore
/// parse_error! {
///     /// The error from parsing an unrecognized [`Widget`] name.
///     pub struct ParseWidgetError;
///     /// The unrecognized name, as it was given.
///     fn text;
///     |text, f| write!(f, "unknown widget {text:?}")
/// }
/// ```
///
/// An error that also holds why it refused the text is written out where it is.
macro_rules! parse_error {
    (
        $(#[$error_meta:meta])*
        pub struct $error:ident;
        $(#[$text_meta:meta])*
        fn text;
        |$text:ident, $f:ident| $says:expr
    ) => {
        $(#[$error_meta])*
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $error {
            text: String,
        }

        impl $error {
            $(#[$text_meta])*
            ///
            /// Named `text` on every parse error in this crate, so a caller moving
            /// between them does not have to check.
            pub fn text(&self) -> &str {
                &self.text
            }
        }

        impl std::fmt::Display for $error {
            fn fmt(&self, $f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                let $text = &self.text;
                $says
            }
        }

        impl std::error::Error for $error {}
    };
}

pub(crate) use parse_error;

/// Gives a [`roster_enum`] its text: `Display`, `FromStr`, and the error of a
/// name it does not have.
///
/// `fmt` names the accessor whose name is written, and `from_str` the one whose
/// name is read, with what tells a variant's name from the text: an equality
/// where a name is read exactly, or one with what [`kebab`] makes of the text.
/// The error calls the text an unknown one of what the string after it says, and
/// lists the names there are where `listing` names their accessor.
///
/// ```ignore
/// roster_text! {
///     Widget;
///     /// Writes the canonical kebab-case name.
///     fn fmt = as_str;
///     /// Parses a widget's name, in the kebab or snake form.
///     fn from_str(s) = as_str, {
///         let given = kebab(s);
///         move |name| name == given
///     };
///     /// The error from parsing an unrecognized [`Widget`] name.
///     pub struct ParseWidgetError = "widget", listing as_str;
/// }
/// ```
macro_rules! roster_text {
    (
        $name:ident;
        $(#[$fmt_meta:meta])*
        fn fmt = $written:ident;
        $(#[$parse_meta:meta])*
        fn from_str($given:ident) = $read:ident, $is_named:expr;
        $(#[$error_meta:meta])*
        pub struct $error:ident = $noun:literal $(, listing $listed:ident)?;
    ) => {
        impl std::fmt::Display for $name {
            $(#[$fmt_meta])*
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.$written())
            }
        }

        impl std::str::FromStr for $name {
            type Err = $error;

            $(#[$parse_meta])*
            fn from_str($given: &str) -> Result<$name, $error> {
                $crate::roster::named($name::ALL, $name::$read, $is_named).ok_or_else(|| $error {
                    text: $given.to_string(),
                })
            }
        }

        $crate::roster::parse_error! {
            $(#[$error_meta])*
            pub struct $error;
            /// The unrecognized name, as it was given.
            fn text;
            |text, f| {
                write!(f, concat!("unknown ", $noun, " {:?}"), text)?;
                $(
                    f.write_str(", expected one of ")?;
                    $crate::roster::write_names(
                        f,
                        $name::ALL.iter().map(|variant| variant.$listed()),
                    )?;
                )?
                Ok(())
            }
        }
    };
}

pub(crate) use roster_text;

/// The first of `all` whose name, as `name_of` gives it, `is_named` takes.
pub(crate) fn named<T: Copy>(
    all: &[T],
    name_of: impl Fn(T) -> &'static str,
    is_named: impl Fn(&str) -> bool,
) -> Option<T> {
    all.iter()
        .copied()
        .find(|variant| is_named(name_of(*variant)))
}

/// The kebab-case form of a name given in the kebab or the snake form, in any
/// letter case.
#[cfg(feature = "hardening")]
pub(crate) fn kebab(name: &str) -> String {
    name.to_ascii_lowercase().replace('_', "-")
}

/// Writes `items` as a series in a sentence, with `last` between the final two
/// and a comma between the others: `a`, `a and b`, `a, b and c` where `last`
/// is `" and "`.
pub(crate) fn write_series<T: fmt::Display>(
    f: &mut fmt::Formatter<'_>,
    items: &[T],
    last: &str,
) -> fmt::Result {
    for (at, item) in items.iter().enumerate() {
        match at {
            0 => {}
            _ if at + 1 == items.len() => f.write_str(last)?,
            _ => f.write_str(", ")?,
        }
        item.fmt(f)?;
    }
    Ok(())
}

/// Writes `names` separated by commas: the list a parse error gives of the
/// names it accepts.
pub(crate) fn write_names<'a>(
    f: &mut fmt::Formatter<'_>,
    names: impl IntoIterator<Item = &'a str>,
) -> fmt::Result {
    for (index, name) in names.into_iter().enumerate() {
        if index > 0 {
            f.write_str(", ")?;
        }
        f.write_str(name)?;
    }
    Ok(())
}
