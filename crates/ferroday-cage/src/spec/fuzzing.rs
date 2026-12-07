//! The reader of a profile from a source nothing vouches for, for the fuzz
//! targets alone, and for the crate's test that runs every target over the
//! committed fixtures.

/// A text format a profile is written in. The library reads a profile through
/// serde and leaves the format to its caller, so a target over a profile is
/// given the one it reads.
pub trait ProfileFormat {
    /// `text` read as a `T`, or the format's refusal as its message.
    fn read<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, String>;

    /// `value` written in the format, or why the format cannot write it.
    fn write<T: serde::Serialize>(value: &T) -> Result<String, String>;
}

/// Reads `bytes` in the format `F` as a profile from a source nothing vouches
/// for, as a [`RestrictedProfile`](crate::RestrictedProfile) and as a builder
/// held to the restricted policy after it is read.
pub fn restricted_profile<F: ProfileFormat>(bytes: &[u8]) {
    super::restricted::exercise::<F>(bytes);
}

/// TOML, the format `fcage` reads a profile in, for the crate's tests.
#[cfg(test)]
pub(crate) struct Toml;

#[cfg(test)]
impl ProfileFormat for Toml {
    fn read<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, String> {
        toml::from_str(text).map_err(|err| err.to_string())
    }

    fn write<T: serde::Serialize>(value: &T) -> Result<String, String> {
        toml::to_string(value).map_err(|err| err.to_string())
    }
}
