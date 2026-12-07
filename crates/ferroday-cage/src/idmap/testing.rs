//! The identity-map delegate this crate's unit tests script.
//!
//! The testkit's `delegate::Scripted` implements the trait of the library's
//! ordinary build, which a unit test cannot hand a builder, so the same
//! definition is expanded here over this build: `Scripted`, and `Asked`, the
//! record of what it was asked. The testkit's documentation describes both.

ferroday_cage_testkit::scripted_delegate!(crate);
