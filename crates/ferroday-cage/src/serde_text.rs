//! Values a profile writes as their text.
//!
//! A destination rule, a presented identity and a Landlock access set each
//! have a grammar of their own, which their `Display` writes and their
//! `FromStr` reads. A profile holds each as that text: it serializes through
//! `Display`, deserializes from a string through `FromStr`, and a value of
//! another type is refused naming the grammar. [`serde_text`] declares the two
//! impls once, so the types cannot drift apart in how they are read.

/// Declares a type's serde form as its text.
///
/// `Serialize` writes the value through its `Display`; `Deserialize` reads a
/// string through its `FromStr`, whose error's `Display` is the message, and
/// refuses a value of any other type naming what was expected, which the
/// invocation gives after the type as a format string and its arguments. Both
/// impls are behind the `serde` feature.
///
/// The impls are the type's own rather than a `#[serde(with = ..)]` module, as
/// the types are public: a caller embeds them in its own serde structs, a `Vec`
/// of them included, and a `with` module serves only the field it is named on.
///
/// ```ignore
/// serde_text!(DestinationRule, "a destination rule: an address, a network or a name");
/// ```
macro_rules! serde_text {
    ($type:ty, $($expected:tt)+) => {
        #[cfg(feature = "serde")]
        impl serde::Serialize for $type {
            /// Serializes as the value's text, through its `Display`.
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        #[cfg(feature = "serde")]
        impl<'de> serde::Deserialize<'de> for $type {
            /// Deserializes from the value's text, through its `FromStr`; a
            /// value of another type is refused naming the grammar.
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                /// Reads the text.
                struct Text;

                impl serde::de::Visitor<'_> for Text {
                    type Value = $type;

                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        write!(f, $($expected)+)
                    }

                    fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<$type, E> {
                        text.parse().map_err(E::custom)
                    }
                }

                deserializer.deserialize_str(Text)
            }
        }
    };
}

pub(crate) use serde_text;
