//! A Gentoo binhost's `Packages` index over arbitrary input: no panic.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &[u8]| ferroday_cage::fuzzing::gentoo_index(text));
