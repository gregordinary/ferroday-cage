//! A profile from a source nothing vouches for, read in TOML as `fcage` reads
//! one, over arbitrary input: no panic, the text reads as a restricted profile
//! exactly where it reads as a builder the restricted policy admits, a refusal
//! names the operation refused, and an admitted profile writes back and reads
//! back the same.

#![no_main]

use ferroday_cage::fuzzing::ProfileFormat;
use libfuzzer_sys::fuzz_target;

/// TOML, the format `fcage` reads a profile in.
struct Toml;

impl ProfileFormat for Toml {
    fn read<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, String> {
        toml::from_str(text).map_err(|err| err.to_string())
    }

    fn write<T: serde::Serialize>(value: &T) -> Result<String, String> {
        toml::to_string(value).map_err(|err| err.to_string())
    }
}

fuzz_target!(|bytes: &[u8]| ferroday_cage::fuzzing::restricted_profile::<Toml>(bytes));
