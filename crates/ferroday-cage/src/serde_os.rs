//! Serde adapters for the `OsString`-typed builder fields.
//!
//! Profiles are text files, so these fields serialize through `String`: a
//! non-UTF-8 value is a serialization error, and the programmatic builder
//! API keeps its full `OsStr` capability.

use std::ffi::OsStr;

/// `value` as the string a profile holds it as, or the serialization error
/// for one that is not UTF-8, naming it as `what`: the one refusal every
/// adapter here makes.
fn text<'a, E: serde::ser::Error>(value: &'a OsStr, what: &str) -> Result<&'a str, E> {
    value
        .to_str()
        .ok_or_else(|| E::custom(format_args!("a non-UTF-8 {what} cannot be serialized")))
}

/// `Vec<OsString>` as a sequence of strings.
pub(crate) mod string_vec {
    use std::ffi::OsString;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(crate) fn serialize<S: Serializer>(
        values: &[OsString],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let strings = values
            .iter()
            .map(|value| super::text(value, "value"))
            .collect::<Result<Vec<&str>, S::Error>>()?;
        strings.serialize(serializer)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<OsString>, D::Error> {
        Ok(Vec::<String>::deserialize(deserializer)?
            .into_iter()
            .map(OsString::from)
            .collect())
    }
}

/// `OsString` as a string, for a record that only serializes.
// The resolved-inputs record's hostname is one.
pub(crate) mod string {
    use std::ffi::OsStr;

    use serde::{Serialize, Serializer};

    pub(crate) fn serialize<S: Serializer>(
        value: &OsStr,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        super::text::<S::Error>(value, "value")?.serialize(serializer)
    }
}

/// `Option<OsString>` as an optional string.
pub(crate) mod string_opt {
    use std::ffi::OsString;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(crate) fn serialize<S: Serializer>(
        value: &Option<OsString>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(value) => super::text::<S::Error>(value, "value")?.serialize(serializer),
            None => serializer.serialize_none(),
        }
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<OsString>, D::Error> {
        Ok(Option::<String>::deserialize(deserializer)?.map(OsString::from))
    }
}

/// Environment pairs as a name-to-value map.
///
/// Serialization folds the pairs through a map, so a later duplicate
/// overrides an earlier one — the same override the builder applies.
// The resolved-inputs record serializes its environment through this same
// adapter, so the two agree on how an environment appears in text.
pub(crate) mod string_map {
    use std::collections::BTreeMap;
    use std::ffi::OsString;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(crate) fn serialize<S: Serializer>(
        pairs: &[(OsString, OsString)],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let mut map = BTreeMap::new();
        for (name, value) in pairs {
            map.insert(
                super::text::<S::Error>(name, "name")?,
                super::text::<S::Error>(value, "value")?,
            );
        }
        map.serialize(serializer)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<(OsString, OsString)>, D::Error> {
        Ok(BTreeMap::<String, String>::deserialize(deserializer)?
            .into_iter()
            .map(|(name, value)| (OsString::from(name), OsString::from(value)))
            .collect())
    }
}
