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
fn the_last_root_call_wins_among_all_three() {
    let empty = Cage::builder()
        .rootfs("/srv/rootfs")
        .overlay_rootfs("/srv/base", "/tmp/upper")
        .empty_rootfs();
    assert!(empty.get_empty_rootfs());
    assert!(empty.get_rootfs().is_none() && empty.get_overlay().is_none());

    let plain = empty.clone().rootfs("/srv/rootfs");
    assert!(!plain.get_empty_rootfs());
    let overlaid = empty.overlay_rootfs("/srv/base", "/tmp/upper");
    assert!(!overlaid.get_empty_rootfs());
}

#[test]
fn a_symlink_at_or_above_resolv_conf_claims_it() {
    let host = Cage::builder().rootfs("/tmp").network(Network::Host);
    assert!(host.get_resolv_conf());
    for path in ["/etc/resolv.conf", "/etc"] {
        let linked = host.clone().symlink("/run/resolver", path);
        assert!(!linked.get_resolv_conf(), "{path}");
    }
    assert!(host.symlink("/run/x", "/etc/hosts").get_resolv_conf());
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

/// The same signal answers for the caller's own claim on the target, so a
/// consumer composing its own bind yields to exactly the mounts the
/// library's bind yields to.
#[test]
fn a_callers_claim_on_the_target_turns_the_resolv_conf_bind_off() {
    for claimed in [
        Cage::builder().bind_ro("/etc/hosts", "/etc/resolv.conf"),
        Cage::builder().bind_ro("/etc/hosts", "/etc/./resolv.conf"),
        Cage::builder().raw_mount(
            RawMount::new("/etc/resolv.conf")
                .source("/etc/hosts")
                .flags(0x1000), // MS_BIND
        ),
        // Any kind of mount at the target itself claims it.
        Cage::builder().raw_mount(RawMount::new("/etc/resolv.conf").fstype("tmpfs")),
        // A host tree over a directory above it: a bind, a raw bind, a move.
        Cage::builder().bind("/srv/etc", "/etc"),
        Cage::builder().bind_ro("/srv/etc", "/etc"),
        Cage::builder().raw_mount(RawMount::new("/etc").source("/srv/etc").flags(0x1000)),
        Cage::builder().raw_mount(RawMount::new("/etc").source("/srv/etc").flags(0x2000)),
    ] {
        assert!(!claimed.get_resolv_conf(), "{:?}", claimed.get_mounts());
    }

    for unclaimed in [
        Cage::builder(),
        Cage::builder().bind_ro("/etc/hosts", "/etc/hosts"),
        // A fresh filesystem above the target is the sandbox's own.
        Cage::builder().raw_mount(RawMount::new("/etc").fstype("tmpfs")),
        // A remount and a propagation change bring no mount at all.
        Cage::builder().raw_mount(RawMount::new("/etc/resolv.conf").flags(0x20)),
        Cage::builder().raw_mount(RawMount::new("/etc").flags(1 << 18)),
        // A target the build refuses names nothing.
        Cage::builder().bind_ro("/etc/hosts", "etc/resolv.conf"),
    ] {
        assert!(unclaimed.get_resolv_conf(), "{:?}", unclaimed.get_mounts());
    }
}

#[test]
fn overriding_the_rootfs_clears_an_overlay() {
    // A consumer overriding an untrusted profile's rootfs must not be left
    // with the overlay that profile configured; the last root call wins.
    let builder = Cage::builder()
        .overlay_rootfs("/srv/base", "/tmp/upper")
        .rootfs("/srv/rootfs/alpine");
    assert_eq!(builder.overlay, None);
    assert_eq!(
        builder.rootfs.as_deref(),
        Some(Path::new("/srv/rootfs/alpine"))
    );
}
