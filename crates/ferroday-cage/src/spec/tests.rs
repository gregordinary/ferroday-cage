use super::fixture::{open_null, sh_in};
use super::*;

#[test]
fn a_cage_without_a_command_builds_and_only_starts() {
    let cage = Cage::builder()
        .rootfs("/tmp")
        .build()
        .expect("a cage without a command builds");
    assert!(!cage.plan.runs_command);
    assert!(matches!(
        cage.spawn(),
        Err(Error::Config(ConfigError::CommandMissing))
    ));
    assert!(matches!(
        cage.output(),
        Err(Error::Config(ConfigError::CommandMissing))
    ));
    assert!(matches!(
        cage.spawn_pending(),
        Err(Error::Config(ConfigError::CommandMissing))
    ));
    let shared = Cage::builder()
        .rootfs("/tmp")
        .pid_namespace(false)
        .build()
        .expect("a cage without a command builds");
    assert!(matches!(
        shared.start(),
        Err(Error::Config(ConfigError::StartWithoutPidNamespace))
    ));
}

#[test]
fn a_capturing_launch_is_refused_against_a_directed_output_stream() {
    // Capture supplies a pipe, which is a destination; a plan naming one of
    // its own means the caller asked for two different things. Refused at
    // the launch rather than at build, because the same sandbox launches
    // without contradiction through an entry point that captures nothing —
    // and refused before anything is forked, which is what lets this assert
    // it without a rootfs to launch into.
    for builder in [
        sh_in("/tmp").stdout(Stdio::Null),
        sh_in("/tmp").stderr(Stdio::from_fd(open_null())),
    ] {
        let cage = builder.build().expect("the sandbox itself is valid");
        let err = cage.output().unwrap_err();
        assert!(
            matches!(
                err,
                Error::Config(ConfigError::StreamAttachmentConflict { .. })
            ),
            "{err:?}",
        );
    }
}

#[test]
fn a_capturing_launch_is_indifferent_to_standard_input() {
    // Capture never touches standard input, so no disposition of it
    // contradicts a capturing launch. The launch below gets as far as
    // trying to build a sandbox over `/tmp`, which is exactly the point:
    // whatever it fails with, it is not the stream refusal.
    let cage = sh_in("/tmp")
        .stdin(Stdio::from_fd(open_null()))
        .build()
        .unwrap();
    assert!(!matches!(
        cage.output(),
        Err(Error::Config(ConfigError::StreamAttachmentConflict { .. })),
    ));
}

#[test]
fn a_presented_identity_parses_and_renders_its_two_forms() {
    for (text, presented) in [
        ("own", PresentedIdentity::Own),
        (
            "1000:100",
            PresentedIdentity::Ids {
                uid: 1000,
                gid: 100,
            },
        ),
        ("0:0", PresentedIdentity::Ids { uid: 0, gid: 0 }),
    ] {
        assert_eq!(text.parse::<PresentedIdentity>(), Ok(presented));
        assert_eq!(presented.to_string(), text);
    }
    for text in [
        "",
        "OWN",
        "1000",
        "1000:",
        ":1000",
        "1000:100:10",
        "-1:0",
        "a:b",
    ] {
        let err = text.parse::<PresentedIdentity>().unwrap_err();
        assert_eq!(err.text(), text);
    }
}
