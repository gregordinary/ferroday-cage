//! Integration tests for `fcage --apparmor-profile`.

use crate::common::fcage;

/// The profile is printed as the repository holds it, to the byte, so the
/// file a host installs from its `fcage` compares equal to the release's.
#[test]
fn the_apparmor_profile_is_printed_as_the_repository_holds_it() {
    let held = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/apparmor/fcage"))
        .expect("the repository holds the profile");
    let output = fcage(&["--apparmor-profile"]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert!(
        output.stdout == held,
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}
