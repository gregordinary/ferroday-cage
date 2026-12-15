//! A base root's dpkg status database over arbitrary input: no panic, and no
//! more packages than it has stanzas.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &[u8]| ferroday_cage::fuzzing::dpkg_status(text));
